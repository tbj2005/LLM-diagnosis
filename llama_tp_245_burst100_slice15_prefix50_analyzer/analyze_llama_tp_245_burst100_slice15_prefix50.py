from __future__ import annotations

import argparse
import csv
import heapq
import json
import math
import re
import socket
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

import dpkt
import matplotlib.pyplot as plt


ROUND_RE = re.compile(r"cap_q(\d+)", re.IGNORECASE)


# ============================================================
# Basic helpers
# ============================================================

def natural_key(path_or_name) -> List[object]:
    s = str(path_or_name)
    return [int(x) if x.isdigit() else x.lower() for x in re.split(r"(\d+)", s)]


def parse_queue_id(path: Path) -> Optional[int]:
    m = ROUND_RE.search(path.stem)
    return int(m.group(1)) if m else None


def open_pcap_reader(path: Path):
    """Supports classic pcap and pcapng."""
    f = open(path, "rb")
    magic = f.read(4)
    f.seek(0)
    try:
        if magic == b"\x0a\x0d\x0d\x0a":
            return f, dpkt.pcapng.Reader(f)
        return f, dpkt.pcap.Reader(f)
    except Exception:
        f.close()
        raise


def inet_to_str(raw: bytes) -> str:
    if len(raw) == 4:
        return socket.inet_ntop(socket.AF_INET, raw)
    if len(raw) == 16:
        return socket.inet_ntop(socket.AF_INET6, raw)
    return ""


def safe_div(a: float, b: float, default: float = math.nan) -> float:
    return default if b == 0 else a / b


def sanitize_filename(s: str) -> str:
    return re.sub(r'[\\/:*?"<>|]+', "_", str(s))


def write_rows_csv(rows: List[Dict[str, Any]], path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)

    if not rows:
        path.write_text("", encoding="utf-8")
        return

    fieldnames: List[str] = []
    seen = set()
    for row in rows:
        for key in row.keys():
            if key not in seen:
                seen.add(key)
                fieldnames.append(key)

    with path.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def percentile(values: List[float], q: float) -> float:
    xs = sorted(float(v) for v in values if v is not None and not math.isnan(float(v)))
    if not xs:
        return math.nan
    if len(xs) == 1:
        return xs[0]
    pos = (q / 100.0) * (len(xs) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return xs[lo]
    frac = pos - lo
    return xs[lo] * (1.0 - frac) + xs[hi] * frac


# ============================================================
# Directory / pcap discovery
# ============================================================

def default_llama_tp_245_names() -> List[str]:
    """
    Final requested default:
      only analyze 245 upper/lower ports for pure TP traffic.

    Expected folders:
      llama_tp_245上
      llama_tp_245下
    """
    return [
        "llama_tp_245上",
        "llama_tp_245下",
    ]


def find_capture_dirs(source_root: Path, include_dirs: List[str]) -> List[Path]:
    """
    source_root:
      E:/pcap/llama/llama_tp

    Each matched folder is treated as one independent measurement.
    No cross-folder timestamp merge is performed.
    """
    if not source_root.exists():
        return []

    subdirs = sorted([p for p in source_root.iterdir() if p.is_dir()], key=lambda p: natural_key(p.name))

    if not include_dirs:
        return subdirs

    selected = []
    for p in subdirs:
        if any(k in p.name for k in include_dirs):
            selected.append(p)

    return sorted(selected, key=lambda p: natural_key(p.name))


def resolve_analysis_dir(capture_dir: Path, inner_dir_name: str) -> Path:
    """
    For Llama TP, each selected capture folder is expected to contain:
      0-10/
    representing iteration 1-10.

    If inner_dir_name is empty, use capture_dir directly.
    If inner_dir_name does not exist, fallback to capture_dir and warn.
    """
    if not inner_dir_name:
        return capture_dir

    candidate = capture_dir / inner_dir_name
    if candidate.exists() and candidate.is_dir():
        return candidate

    print(
        f"[WARN] expected inner dir not found: {candidate}. "
        f"Fallback to capture folder itself: {capture_dir}",
        file=sys.stderr,
    )
    return capture_dir


def find_pcap_files(folder: Path, recursive: bool = False) -> List[Path]:
    """
    Locate cap_qx.pcap / pcapng files.

    Default is non-recursive.
    If no direct pcap files are found, fallback to recursive search.
    """
    if recursive:
        files = list(folder.rglob("*.pcap")) + list(folder.rglob("*.pcapng"))
    else:
        files = list(folder.glob("*.pcap")) + list(folder.glob("*.pcapng"))
        if not files:
            files = list(folder.rglob("*.pcap")) + list(folder.rglob("*.pcapng"))

    return sorted(files, key=lambda p: (
        parse_queue_id(p) if parse_queue_id(p) is not None else 10**9,
        natural_key(str(p.relative_to(folder))),
    ))


# ============================================================
# Prefix scan: first 50% by time range per selected 245 folder
# ============================================================

def scan_pcap_timestamp_range(pcap_path: Path) -> Tuple[Optional[float], Optional[float], int]:
    first_ts = None
    last_ts = None
    count = 0

    f, reader = open_pcap_reader(pcap_path)
    try:
        for ts, _buf in reader:
            ts = float(ts)
            if first_ts is None:
                first_ts = ts
            last_ts = ts
            count += 1
    finally:
        f.close()

    return first_ts, last_ts, count


def build_time_prefix_plan(
    capture_dir: Path,
    analysis_dir: Path,
    prefix_ratio: float,
    recursive: bool = False,
) -> Dict[str, Any]:
    """
    For one independent measurement:
      scan timestamp range across all cap_qx.pcap files under analysis_dir;
      keep packets with ts <= folder_start + prefix_ratio * (folder_end - folder_start).
    """
    pcaps = find_pcap_files(analysis_dir, recursive=recursive)
    capture_group = capture_dir.name

    start_ts = None
    end_ts = None
    total_packets_scanned = 0
    pcap_infos = []

    print(f"[PREFIX] {capture_group}: scanning time range under {analysis_dir}, pcaps={len(pcaps)}", flush=True)

    for pcap_path in pcaps:
        rel_name = str(pcap_path.relative_to(analysis_dir))
        try:
            first_ts, last_ts, count = scan_pcap_timestamp_range(pcap_path)
        except Exception as e:
            print(f"[WARN] failed to scan timestamp range: {pcap_path}: {repr(e)}", file=sys.stderr)
            first_ts, last_ts, count = None, None, 0

        if first_ts is not None:
            start_ts = first_ts if start_ts is None else min(start_ts, first_ts)
        if last_ts is not None:
            end_ts = last_ts if end_ts is None else max(end_ts, last_ts)

        total_packets_scanned += count

        pcap_infos.append({
            "pcap_file": str(pcap_path),
            "pcap_file_relative": rel_name,
            "queue_id": parse_queue_id(pcap_path),
            "first_ts": first_ts,
            "last_ts": last_ts,
            "packet_count_scanned": count,
        })

    if start_ts is not None and end_ts is not None:
        duration_s = max(0.0, end_ts - start_ts)
        cutoff_ts = start_ts + prefix_ratio * duration_s
    else:
        duration_s = 0.0
        cutoff_ts = None

    plan = {
        "capture_group": capture_group,
        "capture_dir": str(capture_dir),
        "analysis_dir": str(analysis_dir),
        "inner_dir_used": str(analysis_dir.relative_to(capture_dir)) if analysis_dir != capture_dir else "",
        "prefix_mode": "time",
        "prefix_ratio": prefix_ratio,
        "start_ts": start_ts,
        "end_ts": end_ts,
        "duration_s": duration_s,
        "cutoff_ts": cutoff_ts,
        "pcap_count": len(pcaps),
        "packet_count_scanned_for_prefix": total_packets_scanned,
        "pcaps": pcap_infos,
    }

    print(
        f"[PREFIX] {capture_group}: start={start_ts}, end={end_ts}, "
        f"duration={duration_s:.6f}s, cutoff={cutoff_ts}",
        flush=True,
    )

    return plan


# ============================================================
# Packet parser and per-folder merge
# ============================================================

@dataclass
class PacketRecord:
    ts: float
    frame_len: int
    payload_len: int
    capture_group: str
    queue_id: Optional[int]
    pcap_file: str
    packet_index_in_pcap: int
    src_addr: str = ""
    dst_addr: str = ""
    l4_proto: str = "NON_IP"
    parse_error: str = ""


def parse_packet(
    *,
    ts: float,
    buf: bytes,
    capture_group: str,
    queue_id: Optional[int],
    pcap_file: str,
    packet_index_in_pcap: int,
) -> PacketRecord:
    rec = PacketRecord(
        ts=float(ts),
        frame_len=int(len(buf)),
        payload_len=0,
        capture_group=capture_group,
        queue_id=queue_id,
        pcap_file=pcap_file,
        packet_index_in_pcap=packet_index_in_pcap,
    )

    try:
        eth = dpkt.ethernet.Ethernet(buf)
        ip = eth.data

        # Try to unwrap VLAN-like layers.
        guard = 0
        while not isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)) and hasattr(ip, "data") and guard < 4:
            ip = ip.data
            guard += 1

        if isinstance(ip, dpkt.ip.IP):
            rec.src_addr = inet_to_str(ip.src)
            rec.dst_addr = inet_to_str(ip.dst)
            proto = ip.p
            l4 = ip.data
        elif isinstance(ip, dpkt.ip6.IP6):
            rec.src_addr = inet_to_str(ip.src)
            rec.dst_addr = inet_to_str(ip.dst)
            proto = ip.nxt
            l4 = ip.data
        else:
            return rec

        if proto == dpkt.ip.IP_PROTO_TCP and isinstance(l4, dpkt.tcp.TCP):
            rec.l4_proto = "TCP"
            rec.payload_len = int(len(l4.data))
        elif proto == dpkt.ip.IP_PROTO_UDP and isinstance(l4, dpkt.udp.UDP):
            rec.l4_proto = "RoCEv2_UDP" if (l4.sport == 4791 or l4.dport == 4791) else "UDP"
            rec.payload_len = int(len(l4.data))
        elif proto == dpkt.ip.IP_PROTO_ICMP:
            rec.l4_proto = "ICMP"
        elif proto == dpkt.ip.IP_PROTO_ICMP6:
            rec.l4_proto = "ICMPv6"
        else:
            rec.l4_proto = f"IP_PROTO_{proto}"

    except Exception as e:
        rec.parse_error = repr(e)

    return rec


class PcapStream:
    """
    One cap_qx.pcap stream.
    Stops early when packet timestamp exceeds folder-level cutoff_ts.
    """
    def __init__(
        self,
        pcap_path: Path,
        capture_group: str,
        cutoff_ts: Optional[float],
        analysis_dir: Path,
    ):
        self.pcap_path = pcap_path
        self.capture_group = capture_group
        self.cutoff_ts = cutoff_ts
        self.analysis_dir = analysis_dir
        self.queue_id = parse_queue_id(pcap_path)
        self.rel_name = str(pcap_path.relative_to(analysis_dir))
        self.f = None
        self.reader = None
        self.iterator = None
        self.packet_index = 0
        self.opened = False

    def open(self):
        self.f, self.reader = open_pcap_reader(self.pcap_path)
        self.iterator = iter(self.reader)
        self.opened = True

    def close(self):
        if self.f is not None:
            self.f.close()
        self.opened = False

    def next_record(self) -> Optional[PacketRecord]:
        if not self.opened:
            self.open()

        try:
            ts, buf = next(self.iterator)
        except StopIteration:
            return None

        ts = float(ts)

        # PCAP files are normally timestamp ordered. Stop early at prefix cutoff.
        if self.cutoff_ts is not None and ts > self.cutoff_ts:
            return None

        rec = parse_packet(
            ts=ts,
            buf=buf,
            capture_group=self.capture_group,
            queue_id=self.queue_id,
            pcap_file=self.rel_name,
            packet_index_in_pcap=self.packet_index,
        )
        self.packet_index += 1
        return rec


def iter_capture_group_merged_packets(
    capture_dir: Path,
    analysis_dir: Path,
    prefix_plan: Dict[str, Any],
    recursive: bool = False,
) -> Iterator[PacketRecord]:
    """
    Merge all cap_qx.pcap files inside one independent measurement by timestamp.
    This function does NOT merge different folders together.
    """
    capture_group = capture_dir.name
    cutoff_ts = prefix_plan.get("cutoff_ts")

    streams: List[PcapStream] = []
    heap: List[Tuple[float, int, PacketRecord, PcapStream]] = []
    counter = 0

    try:
        for pcap_path in find_pcap_files(analysis_dir, recursive=recursive):
            st = PcapStream(
                pcap_path=pcap_path,
                capture_group=capture_group,
                cutoff_ts=cutoff_ts,
                analysis_dir=analysis_dir,
            )
            streams.append(st)

            try:
                rec = st.next_record()
            except Exception as e:
                print(f"[WARN] failed to open/read first packet: {pcap_path}: {repr(e)}", file=sys.stderr)
                continue

            if rec is not None:
                heapq.heappush(heap, (rec.ts, counter, rec, st))
                counter += 1

        while heap:
            _ts, _c, rec, st = heapq.heappop(heap)
            yield rec

            try:
                nxt = st.next_record()
            except Exception as e:
                print(f"[WARN] failed while reading {st.pcap_path}: {repr(e)}", file=sys.stderr)
                nxt = None

            if nxt is not None:
                heapq.heappush(heap, (nxt.ts, counter, nxt, st))
                counter += 1

    finally:
        for st in streams:
            st.close()


# ============================================================
# Burst + slice analyzer
# ============================================================

@dataclass
class BurstState:
    capture_group: str
    burst_id: int
    start_ts: float
    end_ts: float
    gap_before_ms: Optional[float]
    slice_ms: float

    packets: int = 0
    bytes: int = 0
    payload_bytes: int = 0
    max_intra_gap_ms: float = 0.0

    queue_ids: set = field(default_factory=set)
    pcap_files: set = field(default_factory=set)
    proto_packets: Counter = field(default_factory=Counter)

    slice_bytes: Dict[int, int] = field(default_factory=lambda: defaultdict(int))
    slice_packets: Dict[int, int] = field(default_factory=lambda: defaultdict(int))
    slice_payload_bytes: Dict[int, int] = field(default_factory=lambda: defaultdict(int))
    slice_queue_ids: Dict[int, set] = field(default_factory=lambda: defaultdict(set))
    slice_pcap_files: Dict[int, set] = field(default_factory=lambda: defaultdict(set))

    def update(self, rec: PacketRecord):
        self.end_ts = rec.ts
        self.packets += 1
        self.bytes += rec.frame_len
        self.payload_bytes += rec.payload_len
        self.proto_packets[rec.l4_proto] += 1

        if rec.queue_id is not None:
            self.queue_ids.add(rec.queue_id)
        self.pcap_files.add(rec.pcap_file)

        slice_s = self.slice_ms / 1000.0
        sid = int(math.floor((rec.ts - self.start_ts) / slice_s))
        if sid < 0:
            sid = 0

        self.slice_bytes[sid] += rec.frame_len
        self.slice_packets[sid] += 1
        self.slice_payload_bytes[sid] += rec.payload_len
        if rec.queue_id is not None:
            self.slice_queue_ids[sid].add(rec.queue_id)
        self.slice_pcap_files[sid].add(rec.pcap_file)

    def to_burst_row(self, group_start_ts: float) -> Dict[str, Any]:
        duration_s = max(0.0, self.end_ts - self.start_ts)
        rate_bps = self.bytes * 8.0 / duration_s if duration_s > 0 else math.nan

        return {
            "capture_group": self.capture_group,
            "burst_id": self.burst_id,
            "iteration_id": self.burst_id,
            "burst_start_ts": self.start_ts,
            "burst_end_ts": self.end_ts,
            "burst_start_rel_s": self.start_ts - group_start_ts,
            "burst_end_rel_s": self.end_ts - group_start_ts,
            "burst_duration_s": duration_s,
            "burst_duration_ms": duration_s * 1000.0,
            "burst_packets": self.packets,
            "burst_bytes": self.bytes,
            "burst_payload_bytes": self.payload_bytes,
            "burst_avg_rate_bps": rate_bps,
            "burst_avg_rate_gbps": rate_bps / 1e9 if not math.isnan(rate_bps) else math.nan,
            "gap_before_ms": self.gap_before_ms if self.gap_before_ms is not None else math.nan,
            "max_intra_gap_ms": self.max_intra_gap_ms,
            "queue_count": len(self.queue_ids),
            "queue_ids": ",".join(map(str, sorted(self.queue_ids))),
            "pcap_file_count": len(self.pcap_files),
            "pcap_files": ",".join(sorted(self.pcap_files, key=natural_key)),
            "slice_ms": self.slice_ms,
            "slice_count": len(self.slice_bytes),
            "protocols": json.dumps(dict(self.proto_packets), ensure_ascii=False),
        }

    def to_slice_rows(self, group_start_ts: float) -> List[Dict[str, Any]]:
        rows = []
        slice_s = self.slice_ms / 1000.0
        burst_end_ts = self.end_ts

        for sid in sorted(self.slice_bytes.keys()):
            start_ts = self.start_ts + sid * slice_s
            end_ts = start_ts + slice_s
            effective_end_ts = min(end_ts, burst_end_ts)
            effective_duration_s = max(0.0, effective_end_ts - start_ts)

            bytes_sum = self.slice_bytes[sid]
            payload_sum = self.slice_payload_bytes[sid]
            packets = self.slice_packets[sid]

            fixed_rate = bytes_sum * 8.0 / slice_s if slice_s > 0 else math.nan
            effective_rate = bytes_sum * 8.0 / effective_duration_s if effective_duration_s > 0 else math.nan

            rows.append({
                "capture_group": self.capture_group,
                "burst_id": self.burst_id,
                "iteration_id": self.burst_id,
                "slice_id": sid,
                "slice_start_ts": start_ts,
                "slice_end_ts": end_ts,
                "slice_start_rel_s": start_ts - group_start_ts,
                "slice_end_rel_s": end_ts - group_start_ts,
                "slice_start_in_burst_ms": sid * self.slice_ms,
                "slice_end_in_burst_ms": (sid + 1) * self.slice_ms,
                "slice_window_s": slice_s,
                "slice_effective_duration_s": effective_duration_s,
                "slice_packets": packets,
                "slice_bytes": bytes_sum,
                "slice_payload_bytes": payload_sum,
                # Main rate field: always divide by fixed 15ms window.
                "slice_rate_bps_fixed_window": fixed_rate,
                "slice_rate_gbps_fixed_window": fixed_rate / 1e9 if not math.isnan(fixed_rate) else math.nan,
                # Optional for last partial slice.
                "slice_rate_bps_effective_window": effective_rate,
                "slice_rate_gbps_effective_window": effective_rate / 1e9 if not math.isnan(effective_rate) else math.nan,
                "queue_count": len(self.slice_queue_ids.get(sid, set())),
                "queue_ids": ",".join(map(str, sorted(self.slice_queue_ids.get(sid, set())))),
                "pcap_file_count": len(self.slice_pcap_files.get(sid, set())),
                "pcap_files": ",".join(sorted(self.slice_pcap_files.get(sid, set()), key=natural_key)),
            })

        return rows


class LlamaTP245BurstAnalyzer:
    """
    One folder = one independent TP measurement for 245上 or 245下.
      1. enter inner 0-10 folder;
      2. merge cap_qx packets by timestamp;
      3. split burst by adjacent packet gap > burst_gap_ms, default 100ms;
      4. slice each burst by slice_ms, default 15ms.
    """
    def __init__(self, capture_group: str, burst_gap_ms: float, slice_ms: float):
        self.capture_group = capture_group
        self.burst_gap_ms = burst_gap_ms
        self.slice_ms = slice_ms

        self.group_start_ts: Optional[float] = None
        self.group_end_ts: Optional[float] = None
        self.prev_ts: Optional[float] = None

        self.total_packets = 0
        self.total_bytes = 0
        self.total_payload_bytes = 0
        self.parse_error_packets = 0

        self.queue_packets: Counter = Counter()
        self.queue_bytes: Counter = Counter()
        self.protocols: Counter = Counter()

        self.current_burst: Optional[BurstState] = None
        self.bursts: List[BurstState] = []

    def update(self, rec: PacketRecord):
        if self.group_start_ts is None:
            self.group_start_ts = rec.ts
        self.group_end_ts = rec.ts

        self.total_packets += 1
        self.total_bytes += rec.frame_len
        self.total_payload_bytes += rec.payload_len
        self.protocols[rec.l4_proto] += 1

        if rec.parse_error:
            self.parse_error_packets += 1

        if rec.queue_id is not None:
            self.queue_packets[rec.queue_id] += 1
            self.queue_bytes[rec.queue_id] += rec.frame_len

        if self.current_burst is None:
            self.current_burst = BurstState(
                capture_group=self.capture_group,
                burst_id=1,
                start_ts=rec.ts,
                end_ts=rec.ts,
                gap_before_ms=None,
                slice_ms=self.slice_ms,
            )
            self.current_burst.update(rec)
            self.prev_ts = rec.ts
            return

        gap_ms = (rec.ts - self.prev_ts) * 1000.0 if self.prev_ts is not None else 0.0

        if gap_ms > self.burst_gap_ms:
            self.bursts.append(self.current_burst)
            self.current_burst = BurstState(
                capture_group=self.capture_group,
                burst_id=len(self.bursts) + 1,
                start_ts=rec.ts,
                end_ts=rec.ts,
                gap_before_ms=gap_ms,
                slice_ms=self.slice_ms,
            )
        else:
            self.current_burst.max_intra_gap_ms = max(self.current_burst.max_intra_gap_ms, gap_ms)

        self.current_burst.update(rec)
        self.prev_ts = rec.ts

    def finalize(self):
        if self.current_burst is not None:
            self.bursts.append(self.current_burst)
            self.current_burst = None

    def burst_rows(self) -> List[Dict[str, Any]]:
        if self.group_start_ts is None:
            return []
        return [b.to_burst_row(self.group_start_ts) for b in self.bursts]

    def slice_rows(self) -> List[Dict[str, Any]]:
        if self.group_start_ts is None:
            return []
        rows = []
        for b in self.bursts:
            rows.extend(b.to_slice_rows(self.group_start_ts))
        return rows

    def iteration_rows(self) -> List[Dict[str, Any]]:
        rows = []
        if self.group_start_ts is None:
            return rows

        for i, b in enumerate(self.bursts):
            if i == 0:
                iteration_time_s = math.nan
                inter_iteration_gap_s = math.nan
                prev_burst_id = math.nan
            else:
                prev = self.bursts[i - 1]
                iteration_time_s = b.start_ts - prev.start_ts
                inter_iteration_gap_s = b.start_ts - prev.end_ts
                prev_burst_id = prev.burst_id

            duration_s = max(0.0, b.end_ts - b.start_ts)

            rows.append({
                "capture_group": self.capture_group,
                "iteration_id": b.burst_id,
                "burst_id": b.burst_id,
                "prev_burst_id": prev_burst_id,
                "iteration_start_ts": b.start_ts,
                "iteration_end_ts": b.end_ts,
                "iteration_start_rel_s": b.start_ts - self.group_start_ts,
                "iteration_end_rel_s": b.end_ts - self.group_start_ts,
                "iteration_duration_s": duration_s,
                "iteration_duration_ms": duration_s * 1000.0,
                "iteration_time_from_prev_start_s": iteration_time_s,
                "iteration_time_from_prev_start_ms": iteration_time_s * 1000.0 if not math.isnan(iteration_time_s) else math.nan,
                "inter_iteration_gap_s": inter_iteration_gap_s,
                "inter_iteration_gap_ms": inter_iteration_gap_s * 1000.0 if not math.isnan(inter_iteration_gap_s) else math.nan,
                "iteration_packets": b.packets,
                "iteration_bytes": b.bytes,
                "iteration_avg_rate_bps": b.bytes * 8.0 / duration_s if duration_s > 0 else math.nan,
            })

        return rows

    def summary_row(self, prefix_plan: Dict[str, Any], burst_rows: List[Dict[str, Any]], slice_rows: List[Dict[str, Any]]) -> Dict[str, Any]:
        duration_s = 0.0
        if self.group_start_ts is not None and self.group_end_ts is not None:
            duration_s = max(0.0, self.group_end_ts - self.group_start_ts)

        active_duration_s = max(duration_s, 1e-12)
        burst_rates = [float(r["burst_avg_rate_bps"]) for r in burst_rows if not math.isnan(float(r["burst_avg_rate_bps"]))]
        slice_rates = [float(r["slice_rate_bps_fixed_window"]) for r in slice_rows if not math.isnan(float(r["slice_rate_bps_fixed_window"]))]

        return {
            "capture_group": self.capture_group,
            "analysis_inner_dir": prefix_plan.get("inner_dir_used"),
            "prefix_mode": "time",
            "prefix_ratio": prefix_plan.get("prefix_ratio"),
            "prefix_original_start_ts": prefix_plan.get("start_ts"),
            "prefix_original_end_ts": prefix_plan.get("end_ts"),
            "prefix_cutoff_ts": prefix_plan.get("cutoff_ts"),
            "selected_start_ts": self.group_start_ts if self.group_start_ts is not None else math.nan,
            "selected_end_ts": self.group_end_ts if self.group_end_ts is not None else math.nan,
            "selected_duration_s": duration_s,
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "total_payload_bytes": self.total_payload_bytes,
            "avg_rate_bps_over_selected_range": self.total_bytes * 8.0 / active_duration_s,
            "burst_gap_ms": self.burst_gap_ms,
            "slice_ms": self.slice_ms,
            "burst_count": len(self.bursts),
            "iteration_count": len(self.bursts),
            "slice_count": len(slice_rows),
            "burst_rate_p50_bps": percentile(burst_rates, 50),
            "burst_rate_p95_bps": percentile(burst_rates, 95),
            "slice_rate_p50_bps": percentile(slice_rates, 50),
            "slice_rate_p95_bps": percentile(slice_rates, 95),
            "slice_rate_peak_bps": max(slice_rates) if slice_rates else math.nan,
            "queue_count": len(self.queue_packets),
            "parse_error_packets": self.parse_error_packets,
            "protocols": json.dumps(dict(self.protocols), ensure_ascii=False),
        }

    def queue_summary_rows(self) -> List[Dict[str, Any]]:
        rows = []
        for q in sorted(self.queue_packets.keys()):
            packets = self.queue_packets[q]
            bytes_sum = self.queue_bytes[q]
            rows.append({
                "capture_group": self.capture_group,
                "queue_id": q,
                "packets": packets,
                "bytes": bytes_sum,
                "packet_ratio_in_group": safe_div(packets, self.total_packets),
                "byte_ratio_in_group": safe_div(bytes_sum, self.total_bytes),
            })
        return rows


# ============================================================
# Plotting
# ============================================================

def plot_slice_rate(slice_rows: List[Dict[str, Any]], out_path: Path, capture_group: str, slice_ms: float):
    if not slice_rows:
        return

    x = [float(r["slice_start_rel_s"]) for r in slice_rows]
    y = [float(r["slice_rate_bps_fixed_window"]) for r in slice_rows]

    if not x:
        return

    plt.figure(figsize=(14, 6))
    plt.plot(x, y, linewidth=1.0)
    plt.xlabel("Time since this measurement starts (s)")
    plt.ylabel(f"Rate per {slice_ms:g}ms slice (bps)")
    plt.title(f"Llama TP 245 Burst Slice Rate - {capture_group} ({slice_ms:g}ms slices)")
    plt.grid(True, linestyle="--", linewidth=0.5)
    plt.tight_layout()
    plt.savefig(out_path, dpi=200)
    plt.close()


def plot_burst_avg_rate(burst_rows: List[Dict[str, Any]], out_path: Path, capture_group: str):
    if not burst_rows:
        return

    valid = [
        r for r in burst_rows
        if r.get("burst_avg_rate_bps") is not None
        and not math.isnan(float(r.get("burst_avg_rate_bps")))
    ]
    if not valid:
        return

    x = [int(r["burst_id"]) for r in valid]
    y = [float(r["burst_avg_rate_bps"]) for r in valid]

    plt.figure(figsize=(12, 6))
    plt.plot(x, y, marker="o", markersize=3)
    plt.xlabel("Burst / Iteration ID")
    plt.ylabel("Burst average rate (bps)")
    plt.title(f"Llama TP 245 Burst Average Rate - {capture_group}")
    plt.grid(True, linestyle="--", linewidth=0.5)
    plt.tight_layout()
    plt.savefig(out_path, dpi=200)
    plt.close()


def plot_overlay_relative(slice_rows_all: List[Dict[str, Any]], out_path: Path, slice_ms: float):
    """
    Optional comparison plot.
    This does NOT mean the folders were captured simultaneously.
    It overlays each independent measurement on its own relative time axis.
    """
    if not slice_rows_all:
        return

    by_group: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in slice_rows_all:
        by_group[r["capture_group"]].append(r)

    plt.figure(figsize=(14, 6))
    for group, rows in sorted(by_group.items(), key=lambda kv: natural_key(kv[0])):
        x = [float(r["slice_start_rel_s"]) for r in rows]
        y = [float(r["slice_rate_bps_fixed_window"]) for r in rows]
        if x:
            plt.plot(x, y, linewidth=1.0, label=str(group))

    plt.xlabel("Relative time inside each independent measurement (s)")
    plt.ylabel(f"Rate per {slice_ms:g}ms slice (bps)")
    plt.title(f"Llama TP 245 Slice Rate Curves, Independent Measurements ({slice_ms:g}ms)")
    plt.grid(True, linestyle="--", linewidth=0.5)
    plt.legend()
    plt.tight_layout()
    plt.savefig(out_path, dpi=200)
    plt.close()


# ============================================================
# Main workflow
# ============================================================

def analyze_llama_tp_245(
    source_root: Path,
    output_dir: Path,
    include_dirs: List[str],
    inner_dir: str,
    prefix_ratio: float,
    burst_gap_ms: float,
    slice_ms: float,
    recursive: bool,
    make_overlay_plot: bool,
) -> Dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)

    capture_dirs = find_capture_dirs(source_root, include_dirs)
    if not capture_dirs:
        raise RuntimeError(
            f"No matching llama tp 245 folders found under {source_root}. include_dirs={include_dirs}"
        )

    print(f"[INFO] Source root: {source_root}")
    print(f"[INFO] Selected llama tp 245 folders: {[p.name for p in capture_dirs]}")
    print(f"[INFO] inner_dir={inner_dir}, prefix_ratio={prefix_ratio}, burst_gap_ms={burst_gap_ms}, slice_ms={slice_ms}")
    print("[INFO] Each folder is processed independently. No cross-folder timestamp merge is used.")

    wall_start = time.time()

    all_summary_rows: List[Dict[str, Any]] = []
    all_queue_rows: List[Dict[str, Any]] = []
    all_burst_rows: List[Dict[str, Any]] = []
    all_iteration_rows: List[Dict[str, Any]] = []
    all_slice_rows: List[Dict[str, Any]] = []
    prefix_plans: Dict[str, Any] = {}
    plot_files: List[str] = []

    outputs: Dict[str, Any] = {
        "capture_group_summary": str(output_dir / "capture_group_summary.csv"),
        "queue_summary": str(output_dir / "queue_summary.csv"),
        "burst_summary": str(output_dir / "burst_summary.csv"),
        "iteration_summary": str(output_dir / "iteration_summary.csv"),
        "burst_slice_rate": str(output_dir / "burst_slice_rate.csv"),
        "prefix_plans": str(output_dir / "prefix_plans.json"),
    }

    for capture_dir in capture_dirs:
        group = capture_dir.name
        analysis_dir = resolve_analysis_dir(capture_dir, inner_dir)
        group_out_dir = output_dir / sanitize_filename(group)
        group_out_dir.mkdir(parents=True, exist_ok=True)

        print(f"\n[GROUP] {group}", flush=True)
        print(f"[GROUP] analysis_dir: {analysis_dir}", flush=True)
        print(f"[GROUP] cap_qx files: {len(find_pcap_files(analysis_dir, recursive=recursive))}", flush=True)

        prefix_plan = build_time_prefix_plan(
            capture_dir=capture_dir,
            analysis_dir=analysis_dir,
            prefix_ratio=prefix_ratio,
            recursive=recursive,
        )
        prefix_plans[group] = prefix_plan

        analyzer = LlamaTP245BurstAnalyzer(
            capture_group=group,
            burst_gap_ms=burst_gap_ms,
            slice_ms=slice_ms,
        )

        packet_counter = 0
        for rec in iter_capture_group_merged_packets(
            capture_dir=capture_dir,
            analysis_dir=analysis_dir,
            prefix_plan=prefix_plan,
            recursive=recursive,
        ):
            analyzer.update(rec)
            packet_counter += 1
            if packet_counter % 1_000_000 == 0:
                print(f"[GROUP] {group}: processed {packet_counter:,} packets", flush=True)

        analyzer.finalize()

        burst_rows = analyzer.burst_rows()
        slice_rows = analyzer.slice_rows()
        iteration_rows = analyzer.iteration_rows()
        queue_rows = analyzer.queue_summary_rows()
        summary_row = analyzer.summary_row(prefix_plan, burst_rows, slice_rows)

        all_summary_rows.append(summary_row)
        all_queue_rows.extend(queue_rows)
        all_burst_rows.extend(burst_rows)
        all_iteration_rows.extend(iteration_rows)
        all_slice_rows.extend(slice_rows)

        # Per-folder outputs.
        group_outputs = {
            "summary": group_out_dir / "summary.csv",
            "queue_summary": group_out_dir / "queue_summary.csv",
            "burst_summary": group_out_dir / "burst_summary.csv",
            "iteration_summary": group_out_dir / "iteration_summary.csv",
            "burst_slice_rate": group_out_dir / "burst_slice_rate.csv",
            "prefix_plan": group_out_dir / "prefix_plan.json",
            "plot_slice_rate": group_out_dir / f"plot_slice_rate_{int(slice_ms)}ms.png",
            "plot_burst_avg_rate": group_out_dir / "plot_burst_avg_rate.png",
        }

        write_rows_csv([summary_row], group_outputs["summary"])
        write_rows_csv(queue_rows, group_outputs["queue_summary"])
        write_rows_csv(burst_rows, group_outputs["burst_summary"])
        write_rows_csv(iteration_rows, group_outputs["iteration_summary"])
        write_rows_csv(slice_rows, group_outputs["burst_slice_rate"])
        Path(group_outputs["prefix_plan"]).write_text(
            json.dumps(prefix_plan, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

        plot_slice_rate(slice_rows, group_outputs["plot_slice_rate"], group, slice_ms)
        if group_outputs["plot_slice_rate"].exists():
            plot_files.append(str(group_outputs["plot_slice_rate"]))

        plot_burst_avg_rate(burst_rows, group_outputs["plot_burst_avg_rate"], group)
        if group_outputs["plot_burst_avg_rate"].exists():
            plot_files.append(str(group_outputs["plot_burst_avg_rate"]))

        print(
            f"[DONE GROUP] {group}: packets={packet_counter:,}, "
            f"bursts={len(burst_rows)}, slices={len(slice_rows)}",
            flush=True,
        )

    # Combined CSVs are concatenations only.
    # They do NOT imply simultaneous capture.
    write_rows_csv(all_summary_rows, Path(outputs["capture_group_summary"]))
    write_rows_csv(all_queue_rows, Path(outputs["queue_summary"]))
    write_rows_csv(all_burst_rows, Path(outputs["burst_summary"]))
    write_rows_csv(all_iteration_rows, Path(outputs["iteration_summary"]))
    write_rows_csv(all_slice_rows, Path(outputs["burst_slice_rate"]))
    Path(outputs["prefix_plans"]).write_text(
        json.dumps(prefix_plans, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    if make_overlay_plot:
        overlay_path = output_dir / f"plot_slice_rate_overlay_relative_{int(slice_ms)}ms.png"
        plot_overlay_relative(all_slice_rows, overlay_path, slice_ms)
        if overlay_path.exists():
            outputs["plot_slice_rate_overlay_relative"] = str(overlay_path)
            plot_files.append(str(overlay_path))

    manifest = {
        "task": "llama_tp_245_burst100_slice15_prefix50_time_separate_measurements",
        "source_root": str(source_root),
        "output_dir": str(output_dir),
        "inner_dir": inner_dir,
        "include_dirs": include_dirs,
        "selected_capture_dirs": [p.name for p in capture_dirs],
        "measurement_assumption": (
            "Only 245 upper/lower TP capture folders are selected. "
            "They are independent measurements, not simultaneous captures. "
            "Each folder is analyzed separately."
        ),
        "processing_policy": (
            "For each selected 245 folder: enter inner_dir if present, scan full timestamp range, "
            "keep first prefix_ratio time range, merge cap_qx packets by timestamp within the folder only, "
            "split burst by packet gap, slice each burst, and plot separately."
        ),
        "prefix_mode": "time",
        "prefix_ratio": prefix_ratio,
        "prefix_definition": "keep packets with ts <= start_ts + prefix_ratio * (end_ts - start_ts) for each folder independently",
        "burst_gap_ms": burst_gap_ms,
        "burst_definition": f"Within each folder's merged packet sequence, new burst starts when adjacent packet gap > {burst_gap_ms} ms.",
        "slice_ms": slice_ms,
        "slice_definition": f"Each burst is divided into fixed {slice_ms} ms slices; rate_bps = slice_bytes * 8 / ({slice_ms} ms).",
        "recursive": recursive,
        "make_overlay_plot": make_overlay_plot,
        "outputs": outputs,
        "plot_files": plot_files,
        "elapsed_s": time.time() - wall_start,
    }

    manifest_path = output_dir / "analysis_manifest.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n[DONE] Outputs written to:", output_dir)
    for k, v in outputs.items():
        print(f"  {k}: {v}")
    print(f"  manifest: {manifest_path}")
    for p in plot_files:
        print(f"  plot: {p}")

    return manifest


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Llama pure-TP 245 traffic analyzer: process llama_tp_245上/下 independently, "
            "enter 0-10 folder, take first 50% timestamp range, split burst by 100ms gap, "
            "slice each burst by 15ms, and plot rate curves."
        )
    )
    parser.add_argument(
        "--source-root",
        type=Path,
        default=Path(r"E:/pcap/llama/llama_tp"),
        help=r"Root directory containing llama_tp folders. Default: E:/pcap/llama/llama_tp",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(r"D:/pythonproject/hyper-optical/llama/tp_245_burst100_slice15_prefix50"),
        help=r"Output directory. Default: D:/pythonproject/hyper-optical/llama/tp_245_burst100_slice15_prefix50",
    )
    parser.add_argument(
        "--include-dir",
        action="append",
        default=None,
        help=(
            "Keyword of immediate subfolder to include. "
            "Default: llama_tp_245上 and llama_tp_245下 only."
        ),
    )
    parser.add_argument(
        "--inner-dir",
        type=str,
        default="0-10",
        help="Inner folder under each capture folder to analyze. Default: 0-10.",
    )
    parser.add_argument(
        "--prefix-ratio",
        type=float,
        default=0.50,
        help="Keep first prefix ratio by timestamp range for each folder. Default: 0.50.",
    )
    parser.add_argument(
        "--burst-gap-ms",
        type=float,
        default=100.0,
        help="Gap threshold for burst split. Default: 100 ms.",
    )
    parser.add_argument(
        "--slice-ms",
        type=float,
        default=15.0,
        help="Fixed slice size inside each burst for rate calculation. Default: 15 ms.",
    )
    parser.add_argument(
        "--recursive",
        action="store_true",
        help="Search pcap files recursively under each selected inner folder. By default, search direct files and fallback recursive if direct files are absent.",
    )
    parser.add_argument(
        "--overlay-relative-plot",
        action="store_true",
        help=(
            "Also create an overlay comparison plot using each folder's own relative time axis. "
            "This is NOT a simultaneous total-rate plot."
        ),
    )
    return parser.parse_args()


def main():
    args = parse_args()

    include_dirs = args.include_dir if args.include_dir else default_llama_tp_245_names()

    if not (0.0 < args.prefix_ratio <= 1.0):
        raise ValueError("--prefix-ratio must be in (0, 1].")
    if args.burst_gap_ms <= 0:
        raise ValueError("--burst-gap-ms must be positive.")
    if args.slice_ms <= 0:
        raise ValueError("--slice-ms must be positive.")

    print("=== Llama TP 245 Burst100 + Slice15 + Prefix50 Analyzer ===")
    print(f"source_root          = {args.source_root}")
    print(f"output_dir           = {args.output_dir}")
    print(f"include_dirs         = {include_dirs}")
    print(f"inner_dir            = {args.inner_dir}")
    print(f"prefix_ratio         = {args.prefix_ratio}")
    print(f"burst_gap_ms         = {args.burst_gap_ms}")
    print(f"slice_ms             = {args.slice_ms}")
    print(f"recursive            = {args.recursive}")
    print(f"overlay_relative     = {args.overlay_relative_plot}")
    print()
    print("Workflow:")
    print("  1. Read only llama_tp_245上 and llama_tp_245下 under source-root by default.")
    print("  2. Treat these two folders as independent measurements, not simultaneous captures.")
    print("  3. Enter inner folder 0-10 by default, representing iterations 1-10.")
    print("  4. For each folder independently: scan timestamp range and keep first 50% time.")
    print("  5. Merge this folder's cap_qx.pcap packets by timestamp.")
    print("  6. Split burst when adjacent packet gap > 100ms.")
    print("  7. Slice each burst into fixed 15ms windows and compute rate.")
    print("  8. Save per-folder CSVs/PNGs and concatenated summary CSVs.")
    print()

    analyze_llama_tp_245(
        source_root=args.source_root,
        output_dir=args.output_dir,
        include_dirs=include_dirs,
        inner_dir=args.inner_dir,
        prefix_ratio=args.prefix_ratio,
        burst_gap_ms=args.burst_gap_ms,
        slice_ms=args.slice_ms,
        recursive=args.recursive,
        make_overlay_plot=args.overlay_relative_plot,
    )


if __name__ == "__main__":
    main()
