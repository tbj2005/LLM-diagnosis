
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


def natural_key(x) -> List[object]:
    s = str(x)
    return [int(t) if t.isdigit() else t.lower() for t in re.split(r"(\d+)", s)]


def parse_queue_id(path: Path) -> Optional[int]:
    m = ROUND_RE.search(path.stem)
    return int(m.group(1)) if m else None


def open_pcap_reader(path: Path):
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
    fields, seen = [], set()
    for r in rows:
        for k in r.keys():
            if k not in seen:
                seen.add(k)
                fields.append(k)
    with path.open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def find_port_dirs(source_root: Path, include_keywords: List[str]) -> List[Path]:
    if not source_root.exists():
        return []
    dirs = sorted([p for p in source_root.iterdir() if p.is_dir()], key=lambda p: natural_key(p.name))
    if not include_keywords:
        return dirs
    return sorted([p for p in dirs if any(k in p.name for k in include_keywords)], key=lambda p: natural_key(p.name))


def find_pcap_files(port_dir: Path) -> List[Path]:
    files = list(port_dir.glob("*.pcap")) + list(port_dir.glob("*.pcapng"))
    files = [p for p in files if parse_queue_id(p) is not None]
    return sorted(files, key=lambda p: (parse_queue_id(p), natural_key(p.name)))


def scan_pcap_timestamp_range(path: Path) -> Tuple[Optional[float], Optional[float], int]:
    first, last, n = None, None, 0
    f, reader = open_pcap_reader(path)
    try:
        for ts, _buf in reader:
            ts = float(ts)
            if first is None:
                first = ts
            last = ts
            n += 1
    finally:
        f.close()
    return first, last, n


def count_pcap_packets(path: Path) -> int:
    n = 0
    f, reader = open_pcap_reader(path)
    try:
        for _ts, _buf in reader:
            n += 1
    finally:
        f.close()
    return n


def build_prefix_plan_for_port(port_dir: Path, prefix_ratio: float, prefix_mode: str) -> Dict[str, Any]:
    pcaps = find_pcap_files(port_dir)
    plan = {
        "capture_port": port_dir.name,
        "source_dir": str(port_dir),
        "prefix_mode": prefix_mode,
        "prefix_ratio": prefix_ratio,
        "pcap_count": len(pcaps),
        "pcaps": [],
        "port_start_ts": None,
        "port_end_ts": None,
        "port_duration_s": None,
        "cutoff_ts": None,
    }
    if prefix_mode == "time":
        port_start, port_end, total_scan = None, None, 0
        items = []
        print(f"[PREFIX] scanning timestamp range for {port_dir.name}, pcaps={len(pcaps)}", flush=True)
        for p in pcaps:
            try:
                first, last, n = scan_pcap_timestamp_range(p)
            except Exception as e:
                print(f"[WARN] scan failed: {p}: {repr(e)}", file=sys.stderr)
                first, last, n = None, None, 0
            if first is not None:
                port_start = first if port_start is None else min(port_start, first)
            if last is not None:
                port_end = last if port_end is None else max(port_end, last)
            total_scan += n
            items.append({"pcap_file": str(p), "queue_id": parse_queue_id(p), "first_ts": first, "last_ts": last, "packet_count_scanned": n})
        if port_start is not None and port_end is not None:
            duration = max(0.0, port_end - port_start)
            cutoff = port_start + prefix_ratio * duration
        else:
            duration, cutoff = 0.0, None
        plan.update({"port_start_ts": port_start, "port_end_ts": port_end, "port_duration_s": duration, "cutoff_ts": cutoff, "packet_count_scanned_for_prefix": total_scan, "pcaps": items})
        print(f"[PREFIX] {port_dir.name}: start={port_start}, end={port_end}, duration={duration:.6f}s, cutoff={cutoff}", flush=True)
    elif prefix_mode == "packet":
        total_scan, items = 0, []
        print(f"[PREFIX] counting packets for {port_dir.name}, pcaps={len(pcaps)}", flush=True)
        for p in pcaps:
            try:
                n = count_pcap_packets(p)
            except Exception as e:
                print(f"[WARN] count failed: {p}: {repr(e)}", file=sys.stderr)
                n = 0
            keep = int(math.ceil(prefix_ratio * n))
            total_scan += n
            items.append({"pcap_file": str(p), "queue_id": parse_queue_id(p), "packet_count": n, "keep_count": keep})
        plan.update({"packet_count_scanned_for_prefix": total_scan, "pcaps": items})
    else:
        raise ValueError(f"Unsupported prefix_mode={prefix_mode}")
    return plan


@dataclass
class PacketRecord:
    ts: float
    frame_len: int
    payload_len: int
    capture_port: str
    queue_id: Optional[int]
    pcap_file: str
    packet_index: int
    src_addr: str = ""
    dst_addr: str = ""
    l4_proto: str = "NON_IP"
    parse_error: str = ""


def parse_packet(*, ts: float, buf: bytes, capture_port: str, queue_id: Optional[int], pcap_file: str, packet_index: int) -> PacketRecord:
    rec = PacketRecord(ts=float(ts), frame_len=int(len(buf)), payload_len=0, capture_port=capture_port, queue_id=queue_id, pcap_file=pcap_file, packet_index=packet_index)
    try:
        eth = dpkt.ethernet.Ethernet(buf)
        ip = eth.data
        guard = 0
        while not isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)) and hasattr(ip, "data") and guard < 4:
            ip = ip.data
            guard += 1
        if isinstance(ip, dpkt.ip.IP):
            rec.src_addr = inet_to_str(ip.src)
            rec.dst_addr = inet_to_str(ip.dst)
            proto, l4 = ip.p, ip.data
        elif isinstance(ip, dpkt.ip6.IP6):
            rec.src_addr = inet_to_str(ip.src)
            rec.dst_addr = inet_to_str(ip.dst)
            proto, l4 = ip.nxt, ip.data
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
    def __init__(self, pcap_path: Path, capture_port: str, prefix_mode: str, cutoff_ts: Optional[float], keep_count: Optional[int]):
        self.pcap_path = pcap_path
        self.capture_port = capture_port
        self.prefix_mode = prefix_mode
        self.cutoff_ts = cutoff_ts
        self.keep_count = keep_count
        self.queue_id = parse_queue_id(pcap_path)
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
        if self.prefix_mode == "packet" and self.keep_count is not None and self.packet_index >= self.keep_count:
            return None
        try:
            ts, buf = next(self.iterator)
        except StopIteration:
            return None
        ts = float(ts)
        if self.prefix_mode == "time" and self.cutoff_ts is not None and ts > self.cutoff_ts:
            return None
        rec = parse_packet(ts=ts, buf=buf, capture_port=self.capture_port, queue_id=self.queue_id, pcap_file=self.pcap_path.name, packet_index=self.packet_index)
        self.packet_index += 1
        return rec


def get_keep_count(plan: Dict[str, Any], pcap_path: Path) -> Optional[int]:
    if plan.get("prefix_mode") != "packet":
        return None
    s = str(pcap_path)
    for item in plan.get("pcaps", []):
        if item.get("pcap_file") == s:
            return item.get("keep_count")
    return None


def iter_port_merged_packets(port_dir: Path, plan: Dict[str, Any]) -> Iterator[PacketRecord]:
    capture_port = port_dir.name
    mode = plan["prefix_mode"]
    cutoff = plan.get("cutoff_ts")
    streams: List[PcapStream] = []
    heap: List[Tuple[float, int, PacketRecord, PcapStream]] = []
    counter = 0
    try:
        for p in find_pcap_files(port_dir):
            st = PcapStream(p, capture_port, mode, cutoff, get_keep_count(plan, p))
            streams.append(st)
            try:
                rec = st.next_record()
            except Exception as e:
                print(f"[WARN] failed to open/read first packet: {p}: {repr(e)}", file=sys.stderr)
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



@dataclass
class PauseEvent:
    capture_port: str
    pause_id: int
    prev_packet_ts: float
    next_packet_ts: float
    gap_s: float
    prev_burst_id: int
    next_burst_id: int
    block_id_before: int
    block_id_after: int

    def to_row(self, global_start: float) -> Dict[str, Any]:
        return {
            "capture_port": self.capture_port,
            "pause_id": self.pause_id,
            "prev_packet_ts": self.prev_packet_ts,
            "next_packet_ts": self.next_packet_ts,
            "prev_packet_rel_s": self.prev_packet_ts - global_start,
            "next_packet_rel_s": self.next_packet_ts - global_start,
            "gap_s": self.gap_s,
            "gap_ms": self.gap_s * 1000.0,
            "prev_burst_id": self.prev_burst_id,
            "next_burst_id": self.next_burst_id,
            "block_id_before": self.block_id_before,
            "block_id_after": self.block_id_after,
        }


@dataclass
class BurstState:
    capture_port: str
    block_id: int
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

    def update(self, rec: PacketRecord):
        self.end_ts = rec.ts
        self.packets += 1
        self.bytes += rec.frame_len
        self.payload_bytes += rec.payload_len
        self.proto_packets[rec.l4_proto] += 1
        if rec.queue_id is not None:
            self.queue_ids.add(rec.queue_id)
        self.pcap_files.add(rec.pcap_file)
        sid = int(math.floor((rec.ts - self.start_ts) / (self.slice_ms / 1000.0)))
        if sid < 0:
            sid = 0
        self.slice_bytes[sid] += rec.frame_len
        self.slice_packets[sid] += 1
        self.slice_payload_bytes[sid] += rec.payload_len
        if rec.queue_id is not None:
            self.slice_queue_ids[sid].add(rec.queue_id)

    def to_burst_row(self, global_start: float) -> Dict[str, Any]:
        dur = max(0.0, self.end_ts - self.start_ts)
        return {
            "capture_port": self.capture_port,
            "block_id": self.block_id,
            "burst_id": self.burst_id,
            "iteration_id": self.burst_id,
            "burst_start_ts": self.start_ts,
            "burst_end_ts": self.end_ts,
            "burst_start_rel_s": self.start_ts - global_start,
            "burst_end_rel_s": self.end_ts - global_start,
            "burst_duration_s": dur,
            "burst_duration_ms": dur * 1000.0,
            "burst_packets": self.packets,
            "burst_bytes": self.bytes,
            "burst_payload_bytes": self.payload_bytes,
            "burst_avg_rate_bps": self.bytes * 8.0 / dur if dur > 0 else math.nan,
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

    def to_slice_rows(self, global_start: float) -> List[Dict[str, Any]]:
        rows = []
        win_s = self.slice_ms / 1000.0
        for sid in sorted(self.slice_bytes.keys()):
            start = self.start_ts + sid * win_s
            end = start + win_s
            eff_end = min(end, self.end_ts)
            eff_dur = max(0.0, eff_end - start)
            b = self.slice_bytes[sid]
            rows.append({
                "capture_port": self.capture_port,
                "block_id": self.block_id,
                "burst_id": self.burst_id,
                "iteration_id": self.burst_id,
                "slice_id": sid,
                "slice_start_ts": start,
                "slice_end_ts": end,
                "slice_start_rel_s": start - global_start,
                "slice_end_rel_s": end - global_start,
                "slice_start_in_burst_ms": sid * self.slice_ms,
                "slice_end_in_burst_ms": (sid + 1) * self.slice_ms,
                "slice_window_s": win_s,
                "slice_effective_duration_s": eff_dur,
                "slice_packets": self.slice_packets[sid],
                "slice_bytes": b,
                "slice_payload_bytes": self.slice_payload_bytes[sid],
                "slice_rate_bps_fixed_window": b * 8.0 / win_s if win_s > 0 else math.nan,
                "slice_rate_bps_effective_window": b * 8.0 / eff_dur if eff_dur > 0 else math.nan,
                "queue_count": len(self.slice_queue_ids.get(sid, set())),
                "queue_ids": ",".join(map(str, sorted(self.slice_queue_ids.get(sid, set())))),
            })
        return rows


class PortTPGapBurstAnalyzer:
    def __init__(self, capture_port: str, burst_gap_ms: float, slice_ms: float, manual_pause_gap_s: float):
        self.capture_port = capture_port
        self.burst_gap_ms = burst_gap_ms
        self.slice_ms = slice_ms
        self.manual_pause_gap_s = manual_pause_gap_s
        self.global_start_ts = None
        self.global_end_ts = None
        self.prev_ts = None
        self.current_block_id = 1
        self.total_packets = 0
        self.total_bytes = 0
        self.total_payload_bytes = 0
        self.parse_error_packets = 0
        self.queue_packets = Counter()
        self.queue_bytes = Counter()
        self.protocols = Counter()
        self.current_burst: Optional[BurstState] = None
        self.bursts: List[BurstState] = []
        self.pause_events: List[PauseEvent] = []

    def update(self, rec: PacketRecord):
        if self.global_start_ts is None:
            self.global_start_ts = rec.ts
        self.global_end_ts = rec.ts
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
            self.current_burst = BurstState(self.capture_port, self.current_block_id, 1, rec.ts, rec.ts, None, self.slice_ms)
            self.current_burst.update(rec)
            self.prev_ts = rec.ts
            return

        gap_s = rec.ts - self.prev_ts if self.prev_ts is not None else 0.0
        gap_ms = gap_s * 1000.0
        is_pause = gap_s > self.manual_pause_gap_s

        if gap_ms > self.burst_gap_ms:
            prev_burst_id = self.current_burst.burst_id
            self.bursts.append(self.current_burst)
            if is_pause:
                before = self.current_block_id
                self.current_block_id += 1
                self.pause_events.append(PauseEvent(
                    capture_port=self.capture_port,
                    pause_id=len(self.pause_events) + 1,
                    prev_packet_ts=self.prev_ts,
                    next_packet_ts=rec.ts,
                    gap_s=gap_s,
                    prev_burst_id=prev_burst_id,
                    next_burst_id=len(self.bursts) + 1,
                    block_id_before=before,
                    block_id_after=self.current_block_id,
                ))
            self.current_burst = BurstState(self.capture_port, self.current_block_id, len(self.bursts) + 1, rec.ts, rec.ts, gap_ms, self.slice_ms)
        else:
            self.current_burst.max_intra_gap_ms = max(self.current_burst.max_intra_gap_ms, gap_ms)

        self.current_burst.update(rec)
        self.prev_ts = rec.ts

    def finalize(self):
        if self.current_burst is not None:
            self.bursts.append(self.current_burst)
            self.current_burst = None

    def burst_rows(self) -> List[Dict[str, Any]]:
        if self.global_start_ts is None:
            return []
        return [b.to_burst_row(self.global_start_ts) for b in self.bursts]

    def slice_rows(self) -> List[Dict[str, Any]]:
        if self.global_start_ts is None:
            return []
        rows = []
        for b in self.bursts:
            rows.extend(b.to_slice_rows(self.global_start_ts))
        return rows

    def pause_rows(self) -> List[Dict[str, Any]]:
        if self.global_start_ts is None:
            return []
        return [p.to_row(self.global_start_ts) for p in self.pause_events]

    def iteration_rows(self) -> List[Dict[str, Any]]:
        rows = []
        if self.global_start_ts is None:
            return rows
        for i, b in enumerate(self.bursts):
            if i == 0:
                period, idle_gap, prev_id = math.nan, math.nan, math.nan
            else:
                prev = self.bursts[i-1]
                period = b.start_ts - prev.start_ts
                idle_gap = b.start_ts - prev.end_ts
                prev_id = prev.burst_id
            dur = max(0.0, b.end_ts - b.start_ts)
            rows.append({
                "capture_port": self.capture_port,
                "block_id": b.block_id,
                "iteration_id": b.burst_id,
                "burst_id": b.burst_id,
                "prev_burst_id": prev_id,
                "iteration_start_ts": b.start_ts,
                "iteration_end_ts": b.end_ts,
                "iteration_start_rel_s": b.start_ts - self.global_start_ts,
                "iteration_end_rel_s": b.end_ts - self.global_start_ts,
                "iteration_duration_s": dur,
                "iteration_duration_ms": dur * 1000.0,
                "iteration_time_from_prev_start_s": period,
                "iteration_time_from_prev_start_ms": period * 1000.0 if not math.isnan(period) else math.nan,
                "inter_iteration_gap_s": idle_gap,
                "inter_iteration_gap_ms": idle_gap * 1000.0 if not math.isnan(idle_gap) else math.nan,
                "iteration_packets": b.packets,
                "iteration_bytes": b.bytes,
                "iteration_avg_rate_bps": b.bytes * 8.0 / dur if dur > 0 else math.nan,
            })
        return rows

    def summary_row(self, plan: Dict[str, Any]) -> Dict[str, Any]:
        dur = 0.0
        if self.global_start_ts is not None and self.global_end_ts is not None:
            dur = max(0.0, self.global_end_ts - self.global_start_ts)
        return {
            "capture_port": self.capture_port,
            "prefix_mode": plan.get("prefix_mode"),
            "prefix_ratio": plan.get("prefix_ratio"),
            "cutoff_ts": plan.get("cutoff_ts"),
            "selected_start_ts": self.global_start_ts if self.global_start_ts is not None else math.nan,
            "selected_end_ts": self.global_end_ts if self.global_end_ts is not None else math.nan,
            "selected_duration_s": dur,
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "total_payload_bytes": self.total_payload_bytes,
            "avg_rate_bps_over_selected_range": self.total_bytes * 8.0 / max(dur, 1e-12),
            "burst_gap_ms": self.burst_gap_ms,
            "manual_pause_gap_s": self.manual_pause_gap_s,
            "slice_ms": self.slice_ms,
            "burst_count": len(self.bursts),
            "iteration_count": len(self.bursts),
            "manual_pause_count": len(self.pause_events),
            "block_count": self.current_block_id,
            "parse_error_packets": self.parse_error_packets,
            "protocols": json.dumps(dict(self.protocols), ensure_ascii=False),
        }

    def queue_summary_rows(self) -> List[Dict[str, Any]]:
        return [{
            "capture_port": self.capture_port,
            "queue_id": q,
            "packets": self.queue_packets[q],
            "bytes": self.queue_bytes[q],
            "packet_ratio": safe_div(self.queue_packets[q], self.total_packets),
            "byte_ratio": safe_div(self.queue_bytes[q], self.total_bytes),
        } for q in sorted(self.queue_packets.keys())]


def plot_slice_rate(rows: List[Dict[str, Any]], out_path: Path, port: str):
    if not rows:
        return
    x = [float(r["slice_start_rel_s"]) for r in rows]
    y = [float(r["slice_rate_bps_fixed_window"]) for r in rows]
    plt.figure(figsize=(14, 6))
    plt.plot(x, y, linewidth=1.0)
    plt.xlabel("Time since selected-port start (s)")
    plt.ylabel("Rate per 20ms slice (bps)")
    plt.title(f"20ms Slice Rate - {port}")
    plt.grid(True, linestyle="--", linewidth=0.5)
    plt.tight_layout()
    plt.savefig(out_path, dpi=200)
    plt.close()


def plot_burst_avg_rate(rows: List[Dict[str, Any]], out_path: Path, port: str):
    valid = [r for r in rows if r.get("burst_avg_rate_bps") is not None and not math.isnan(float(r.get("burst_avg_rate_bps")))]
    if not valid:
        return
    x = [int(r["burst_id"]) for r in valid]
    y = [float(r["burst_avg_rate_bps"]) for r in valid]
    plt.figure(figsize=(12, 6))
    plt.plot(x, y, marker="o", markersize=3)
    plt.xlabel("Burst / Iteration ID")
    plt.ylabel("Burst average rate (bps)")
    plt.title(f"Burst Average Rate - {port}")
    plt.grid(True, linestyle="--", linewidth=0.5)
    plt.tight_layout()
    plt.savefig(out_path, dpi=200)
    plt.close()


def analyze_selected_ports(source_root: Path, output_dir: Path, include_ports: List[str], prefix_ratio: float, prefix_mode: str, burst_gap_ms: float, manual_pause_gap_s: float, slice_ms: float) -> Dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    port_dirs = find_port_dirs(source_root, include_ports)
    if not port_dirs:
        raise RuntimeError(f"No matching TP capture directory found under {source_root}. include_ports={include_ports}")
    print(f"[INFO] Source root: {source_root}")
    print(f"[INFO] Selected TP capture folders: {[p.name for p in port_dirs]}")
    print(f"[INFO] prefix_mode={prefix_mode}, prefix_ratio={prefix_ratio}")
    print(f"[INFO] burst_gap_ms={burst_gap_ms}, manual_pause_gap_s={manual_pause_gap_s}, slice_ms={slice_ms}")

    all_port_summary, all_queue_summary, all_bursts, all_iters, all_slices, all_pauses = [], [], [], [], [], []
    prefix_plans, plot_files = {}, []
    t0 = time.time()

    for port_dir in port_dirs:
        port = port_dir.name
        port_out = output_dir / sanitize_filename(port)
        port_out.mkdir(parents=True, exist_ok=True)
        print(f"\n[PORT] {port}: cap_qx files={len(find_pcap_files(port_dir))}", flush=True)
        plan = build_prefix_plan_for_port(port_dir, prefix_ratio, prefix_mode)
        prefix_plans[port] = plan
        analyzer = PortTPGapBurstAnalyzer(port, burst_gap_ms, slice_ms, manual_pause_gap_s)
        n = 0
        for rec in iter_port_merged_packets(port_dir, plan):
            analyzer.update(rec)
            n += 1
            if n % 1_000_000 == 0:
                print(f"[PORT] {port}: processed {n:,} packets", flush=True)
        analyzer.finalize()
        port_summary = analyzer.summary_row(plan)
        queue_rows = analyzer.queue_summary_rows()
        burst_rows = analyzer.burst_rows()
        iter_rows = analyzer.iteration_rows()
        slice_rows = analyzer.slice_rows()
        pause_rows = analyzer.pause_rows()
        all_port_summary.append(port_summary)
        all_queue_summary.extend(queue_rows)
        all_bursts.extend(burst_rows)
        all_iters.extend(iter_rows)
        all_slices.extend(slice_rows)
        all_pauses.extend(pause_rows)
        write_rows_csv([port_summary], port_out / "port_summary.csv")
        write_rows_csv(queue_rows, port_out / "queue_summary.csv")
        write_rows_csv(burst_rows, port_out / "burst_summary.csv")
        write_rows_csv(iter_rows, port_out / "iteration_summary.csv")
        write_rows_csv(slice_rows, port_out / "burst_slice_rate.csv")
        write_rows_csv(pause_rows, port_out / "manual_pause_summary.csv")
        (port_out / "prefix_plan.json").write_text(json.dumps(plan, ensure_ascii=False, indent=2), encoding="utf-8")
        p1 = port_out / "plot_slice_rate_20ms.png"
        p2 = port_out / "plot_burst_avg_rate.png"
        plot_slice_rate(slice_rows, p1, port)
        plot_burst_avg_rate(burst_rows, p2, port)
        if p1.exists():
            plot_files.append(str(p1))
        if p2.exists():
            plot_files.append(str(p2))
        print(f"[PORT DONE] {port}: packets={n:,}, bursts={len(burst_rows)}, pauses={len(pause_rows)}, slices={len(slice_rows)}", flush=True)

    outputs = {
        "port_summary": str(output_dir / "port_summary.csv"),
        "queue_summary": str(output_dir / "queue_summary.csv"),
        "burst_summary": str(output_dir / "burst_summary.csv"),
        "iteration_summary": str(output_dir / "iteration_summary.csv"),
        "burst_slice_rate": str(output_dir / "burst_slice_rate.csv"),
        "manual_pause_summary": str(output_dir / "manual_pause_summary.csv"),
        "prefix_plans": str(output_dir / "prefix_plans.json"),
    }
    write_rows_csv(all_port_summary, Path(outputs["port_summary"]))
    write_rows_csv(all_queue_summary, Path(outputs["queue_summary"]))
    write_rows_csv(all_bursts, Path(outputs["burst_summary"]))
    write_rows_csv(all_iters, Path(outputs["iteration_summary"]))
    write_rows_csv(all_slices, Path(outputs["burst_slice_rate"]))
    write_rows_csv(all_pauses, Path(outputs["manual_pause_summary"]))
    Path(outputs["prefix_plans"]).write_text(json.dumps(prefix_plans, ensure_ascii=False, indent=2), encoding="utf-8")
    manifest = {
        "task": "gpt2_tp_gap25_pause3s_prefix20_slice20",
        "source_root": str(source_root),
        "output_dir": str(output_dir),
        "include_ports": include_ports,
        "selected_ports": [p.name for p in port_dirs],
        "prefix_mode": prefix_mode,
        "prefix_ratio": prefix_ratio,
        "burst_definition": f"For each TP folder, merge selected cap_qx packets by timestamp; new burst/iteration starts when adjacent packet gap > {burst_gap_ms} ms.",
        "manual_pause_definition": f"Adjacent packet gap > {manual_pause_gap_s} seconds is recorded as manual pause caused by ten-round-stop collection.",
        "slice_definition": f"Each burst is divided into fixed {slice_ms} ms slices; rate = slice_bytes * 8 / fixed_slice_window.",
        "outputs": outputs,
        "plot_files": plot_files,
        "elapsed_s": time.time() - t0,
    }
    (output_dir / "analysis_manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    print("\n[DONE] Outputs written to:", output_dir)
    for k, v in outputs.items():
        print(f"  {k}: {v}")
    print(f"  manifest: {output_dir / 'analysis_manifest.json'}")
    for p in plot_files:
        print(f"  plot: {p}")
    return manifest


def parse_args():
    p = argparse.ArgumentParser(description="GPT2-TP analyzer: first 20% packets, 25ms burst gap, >3s manual pause, 20ms slice rates.")
    p.add_argument("--source-root", type=Path, default=Path(r"E:/pcap/训练/TP"), help=r"Root containing GPT2-TP capture folders. Default: E:/pcap/训练/TP")
    p.add_argument("--output-dir", type=Path, default=Path(r"D:/pythonproject/hyper-optical/gpt2/tp_gap25_pause3s_prefix20_slice20"), help="Output directory.")
    p.add_argument("--include-port", action="append", default=None, help="Keyword of TP capture folder to include. Default: 训练TP 1-前50 and 训练TP 30-前50. Can be repeated.")
    p.add_argument("--prefix-ratio", type=float, default=0.20, help="Analyze first prefix ratio. Default 0.20.")
    p.add_argument("--prefix-mode", choices=["packet", "time"], default="packet", help="packet: first 20% packets in each cap_qx; time: first 20% timestamp range. Default: packet.")
    p.add_argument("--burst-gap-ms", type=float, default=25.0, help="Gap threshold for TP burst/iteration. Default 25ms.")
    p.add_argument("--manual-pause-gap-s", type=float, default=3.0, help="Gap threshold for manual ten-round-stop. Default 3s.")
    p.add_argument("--slice-ms", type=float, default=20.0, help="Fixed slice size inside burst. Default 20ms.")
    return p.parse_args()


def main():
    args = parse_args()
    include_ports = args.include_port if args.include_port else ["训练TP 1-前50", "训练TP 30-前50"]
    if not (0.0 < args.prefix_ratio <= 1.0):
        raise ValueError("--prefix-ratio must be in (0, 1].")
    if args.burst_gap_ms <= 0 or args.slice_ms <= 0 or args.manual_pause_gap_s <= 0:
        raise ValueError("--burst-gap-ms, --slice-ms, and --manual-pause-gap-s must be positive.")
    print("=== GPT2 TP Gap25 + Pause3s + Slice20 Analyzer ===")
    print(f"source_root        = {args.source_root}")
    print(f"output_dir         = {args.output_dir}")
    print(f"include_ports      = {include_ports}")
    print(f"prefix_mode        = {args.prefix_mode}")
    print(f"prefix_ratio       = {args.prefix_ratio}")
    print(f"burst_gap_ms       = {args.burst_gap_ms}")
    print(f"manual_pause_gap_s = {args.manual_pause_gap_s}")
    print(f"slice_ms           = {args.slice_ms}\n")
    analyze_selected_ports(args.source_root, args.output_dir, include_ports, args.prefix_ratio, args.prefix_mode, args.burst_gap_ms, args.manual_pause_gap_s, args.slice_ms)


if __name__ == "__main__":
    main()
