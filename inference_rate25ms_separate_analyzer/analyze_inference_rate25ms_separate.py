from __future__ import annotations

import argparse
import csv
import json
import math
import re
import socket
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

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
    """
    Supports classic pcap and pcapng.
    """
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
# Directory discovery
# ============================================================

def find_capture_dirs(source_root: Path, include_dirs: List[str]) -> List[Path]:
    """
    Default:
      source_root = E:/pcap/推理
      include_dirs = ["推理1", "推理30"]

    IMPORTANT:
      These folders are analyzed independently.
      They are NOT assumed to be measured at the same time.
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


def find_pcap_files(capture_dir: Path, recursive: bool = False) -> List[Path]:
    """
    Locate cap_qx.pcap / pcapng files.

    Default is non-recursive, same as previous training scripts.
    If no direct pcap files are found, fallback to recursive search.
    """
    if recursive:
        files = list(capture_dir.rglob("*.pcap")) + list(capture_dir.rglob("*.pcapng"))
    else:
        files = list(capture_dir.glob("*.pcap")) + list(capture_dir.glob("*.pcapng"))
        if not files:
            files = list(capture_dir.rglob("*.pcap")) + list(capture_dir.rglob("*.pcapng"))

    return sorted(files, key=lambda p: (
        parse_queue_id(p) if parse_queue_id(p) is not None else 10**9,
        natural_key(str(p.relative_to(capture_dir))),
    ))


# ============================================================
# Packet parsing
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


def read_all_packets_from_capture_dir(capture_dir: Path, recursive: bool = False) -> Tuple[List[PacketRecord], Dict[str, Any]]:
    """
    Read all packets from all pcap files under one inference capture group.
    Data size is expected to be small, so we intentionally collect all records
    and sort within this capture group only.
    """
    capture_group = capture_dir.name
    pcap_files = find_pcap_files(capture_dir, recursive=recursive)

    records: List[PacketRecord] = []
    pcap_infos = []

    print(f"[READ] {capture_group}: pcaps={len(pcap_files)}", flush=True)

    for pcap_path in pcap_files:
        queue_id = parse_queue_id(pcap_path)
        rel_name = str(pcap_path.relative_to(capture_dir))
        packet_count = 0
        first_ts = None
        last_ts = None

        try:
            f, reader = open_pcap_reader(pcap_path)
            try:
                for idx, (ts, buf) in enumerate(reader):
                    ts = float(ts)
                    if first_ts is None:
                        first_ts = ts
                    last_ts = ts
                    rec = parse_packet(
                        ts=ts,
                        buf=buf,
                        capture_group=capture_group,
                        queue_id=queue_id,
                        pcap_file=rel_name,
                        packet_index_in_pcap=idx,
                    )
                    records.append(rec)
                    packet_count += 1
            finally:
                f.close()
        except Exception as e:
            print(f"[WARN] failed to read pcap {pcap_path}: {repr(e)}", file=sys.stderr)

        pcap_infos.append({
            "pcap_file": str(pcap_path),
            "pcap_file_relative": rel_name,
            "queue_id": queue_id,
            "packet_count": packet_count,
            "first_ts": first_ts,
            "last_ts": last_ts,
        })

        print(f"  - {rel_name}: packets={packet_count}", flush=True)

    info = {
        "capture_group": capture_group,
        "source_dir": str(capture_dir),
        "pcap_count": len(pcap_files),
        "packet_count": len(records),
        "pcaps": pcap_infos,
    }
    return records, info


# ============================================================
# Per-folder rate calculation
# ============================================================

class SingleInferenceRateAnalyzer:
    """
    One folder = one independent measurement.
    Sorting, binning, and rate calculation are all done inside this folder only.
    """
    def __init__(self, capture_group: str, bin_ms: float):
        self.capture_group = capture_group
        self.bin_ms = bin_ms
        self.bin_s = bin_ms / 1000.0

        self.start_ts: Optional[float] = None
        self.end_ts: Optional[float] = None

        self.total_packets = 0
        self.total_bytes = 0
        self.total_payload_bytes = 0
        self.parse_error_packets = 0

        self.queue_packets: Counter = Counter()
        self.queue_bytes: Counter = Counter()
        self.protocols: Counter = Counter()

        self.bin_packets: Dict[int, int] = defaultdict(int)
        self.bin_bytes: Dict[int, int] = defaultdict(int)
        self.bin_payload_bytes: Dict[int, int] = defaultdict(int)
        self.bin_queue_ids: Dict[int, set] = defaultdict(set)

    def update_sorted_packets(self, records: List[PacketRecord]):
        if not records:
            return

        self.start_ts = records[0].ts
        self.end_ts = records[-1].ts

        for rec in records:
            self.update(rec)

    def update(self, rec: PacketRecord):
        if self.start_ts is None:
            self.start_ts = rec.ts
        self.end_ts = rec.ts

        bin_id = int(math.floor((rec.ts - self.start_ts) / self.bin_s))
        if bin_id < 0:
            bin_id = 0

        self.total_packets += 1
        self.total_bytes += rec.frame_len
        self.total_payload_bytes += rec.payload_len

        if rec.parse_error:
            self.parse_error_packets += 1

        if rec.queue_id is not None:
            self.queue_packets[rec.queue_id] += 1
            self.queue_bytes[rec.queue_id] += rec.frame_len
            self.bin_queue_ids[bin_id].add(rec.queue_id)

        self.protocols[rec.l4_proto] += 1

        self.bin_packets[bin_id] += 1
        self.bin_bytes[bin_id] += rec.frame_len
        self.bin_payload_bytes[bin_id] += rec.payload_len

    def max_bin_id(self) -> int:
        if not self.bin_bytes:
            return -1
        return max(self.bin_bytes.keys())

    def rate_rows(self, fill_zero_bins: bool = True) -> List[Dict[str, Any]]:
        if self.start_ts is None:
            return []

        if fill_zero_bins:
            bin_ids = range(0, self.max_bin_id() + 1)
        else:
            bin_ids = sorted(self.bin_bytes.keys())

        rows = []
        for b in bin_ids:
            bytes_sum = self.bin_bytes.get(b, 0)
            packets = self.bin_packets.get(b, 0)
            payload = self.bin_payload_bytes.get(b, 0)
            start_rel_s = b * self.bin_s
            end_rel_s = (b + 1) * self.bin_s

            rows.append({
                "capture_group": self.capture_group,
                "bin_id": b,
                "bin_start_ts": self.start_ts + start_rel_s,
                "bin_end_ts": self.start_ts + end_rel_s,
                "bin_start_rel_s": start_rel_s,
                "bin_end_rel_s": end_rel_s,
                "bin_ms": self.bin_ms,
                "packets": packets,
                "bytes": bytes_sum,
                "payload_bytes": payload,
                "rate_bps": bytes_sum * 8.0 / self.bin_s,
                "rate_gbps": bytes_sum * 8.0 / self.bin_s / 1e9,
                "pps": packets / self.bin_s,
                "queue_count": len(self.bin_queue_ids.get(b, set())),
                "queue_ids": ",".join(map(str, sorted(self.bin_queue_ids.get(b, set())))),
            })
        return rows

    def summary_row(self, rate_rows: List[Dict[str, Any]]) -> Dict[str, Any]:
        duration_s = 0.0
        if self.start_ts is not None and self.end_ts is not None:
            duration_s = max(0.0, self.end_ts - self.start_ts)

        active_duration_s = max(duration_s, 1e-12)
        rates = [float(r["rate_bps"]) for r in rate_rows]

        return {
            "capture_group": self.capture_group,
            "bin_ms": self.bin_ms,
            "start_ts": self.start_ts if self.start_ts is not None else math.nan,
            "end_ts": self.end_ts if self.end_ts is not None else math.nan,
            "duration_s": duration_s,
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "total_payload_bytes": self.total_payload_bytes,
            "avg_rate_bps_over_this_measurement": self.total_bytes * 8.0 / active_duration_s,
            "mean_bin_rate_bps": sum(rates) / len(rates) if rates else math.nan,
            "p50_bin_rate_bps": percentile(rates, 50),
            "p95_bin_rate_bps": percentile(rates, 95),
            "p99_bin_rate_bps": percentile(rates, 99),
            "peak_bin_rate_bps": max(rates) if rates else math.nan,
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


def packet_sequence_rows(records: List[PacketRecord], group_start_ts: float) -> List[Dict[str, Any]]:
    rows = []
    for i, rec in enumerate(records):
        rows.append({
            "group_packet_index": i,
            "ts": rec.ts,
            "rel_s": rec.ts - group_start_ts,
            "capture_group": rec.capture_group,
            "queue_id": rec.queue_id,
            "pcap_file": rec.pcap_file,
            "packet_index_in_pcap": rec.packet_index_in_pcap,
            "frame_len": rec.frame_len,
            "payload_len": rec.payload_len,
            "l4_proto": rec.l4_proto,
            "src_addr": rec.src_addr,
            "dst_addr": rec.dst_addr,
            "parse_error": rec.parse_error,
        })
    return rows


# ============================================================
# Plotting
# ============================================================

def plot_group_rate(rate_rows: List[Dict[str, Any]], out_path: Path, capture_group: str, bin_ms: float):
    if not rate_rows:
        return

    x = [float(r["bin_start_rel_s"]) for r in rate_rows]
    y = [float(r["rate_bps"]) for r in rate_rows]

    plt.figure(figsize=(14, 6))
    plt.plot(x, y, linewidth=1.0)
    plt.xlabel("Time since this measurement starts (s)")
    plt.ylabel(f"Rate per {bin_ms:g}ms bin (bps)")
    plt.title(f"Inference Rate Curve - {capture_group} ({bin_ms:g}ms bins)")
    plt.grid(True, linestyle="--", linewidth=0.5)
    plt.tight_layout()
    plt.savefig(out_path, dpi=200)
    plt.close()


def plot_overlay_relative(rate_rows_all: List[Dict[str, Any]], out_path: Path, bin_ms: float):
    """
    Optional comparison plot.

    This does NOT mean the two folders were captured simultaneously.
    It overlays each independent measurement on its own relative time axis.
    """
    if not rate_rows_all:
        return

    by_group: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in rate_rows_all:
        by_group[r["capture_group"]].append(r)

    plt.figure(figsize=(14, 6))
    for group, rows in sorted(by_group.items(), key=lambda kv: natural_key(kv[0])):
        x = [float(r["bin_start_rel_s"]) for r in rows]
        y = [float(r["rate_bps"]) for r in rows]
        if x:
            plt.plot(x, y, linewidth=1.0, label=str(group))

    plt.xlabel("Relative time inside each independent measurement (s)")
    plt.ylabel(f"Rate per {bin_ms:g}ms bin (bps)")
    plt.title(f"Inference Rate Curves, Independent Measurements ({bin_ms:g}ms bins)")
    plt.grid(True, linestyle="--", linewidth=0.5)
    plt.legend()
    plt.tight_layout()
    plt.savefig(out_path, dpi=200)
    plt.close()


# ============================================================
# Main workflow
# ============================================================

def analyze_inference_rate_separate(
    source_root: Path,
    output_dir: Path,
    include_dirs: List[str],
    bin_ms: float,
    recursive: bool,
    fill_zero_bins: bool,
    save_packet_sequence: bool,
    make_overlay_plot: bool,
) -> Dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)

    capture_dirs = find_capture_dirs(source_root, include_dirs)
    if not capture_dirs:
        raise RuntimeError(
            f"No matching inference folders found under {source_root}. include_dirs={include_dirs}"
        )

    print(f"[INFO] Source root: {source_root}")
    print(f"[INFO] Selected inference folders: {[p.name for p in capture_dirs]}")
    print(f"[INFO] bin_ms={bin_ms}, recursive={recursive}, fill_zero_bins={fill_zero_bins}")
    print("[INFO] Each folder is processed independently. No global timestamp merge is used.")

    wall_start = time.time()

    all_summary_rows: List[Dict[str, Any]] = []
    all_queue_rows: List[Dict[str, Any]] = []
    all_rate_rows: List[Dict[str, Any]] = []
    input_manifest: List[Dict[str, Any]] = []
    plot_files: List[str] = []
    outputs: Dict[str, Any] = {
        "capture_group_summary": str(output_dir / "capture_group_summary.csv"),
        "queue_summary": str(output_dir / "queue_summary.csv"),
        "rate_timeseries_by_folder": str(output_dir / "rate_timeseries_by_folder.csv"),
        "capture_input_manifest": str(output_dir / "capture_input_manifest.json"),
    }

    for capture_dir in capture_dirs:
        group = capture_dir.name
        group_out_dir = output_dir / sanitize_filename(group)
        group_out_dir.mkdir(parents=True, exist_ok=True)

        records, info = read_all_packets_from_capture_dir(capture_dir, recursive=recursive)
        input_manifest.append(info)

        print(f"[SORT] {group}: packets before sort = {len(records):,}", flush=True)
        records.sort(key=lambda r: (
            r.ts,
            r.queue_id if r.queue_id is not None else 10**9,
            natural_key(r.pcap_file),
            r.packet_index_in_pcap,
        ))
        print(f"[SORT] {group}: packets after sort = {len(records):,}", flush=True)

        analyzer = SingleInferenceRateAnalyzer(capture_group=group, bin_ms=bin_ms)
        analyzer.update_sorted_packets(records)

        rate_rows = analyzer.rate_rows(fill_zero_bins=fill_zero_bins)
        summary_row = analyzer.summary_row(rate_rows)
        queue_rows = analyzer.queue_summary_rows()

        all_summary_rows.append(summary_row)
        all_queue_rows.extend(queue_rows)
        all_rate_rows.extend(rate_rows)

        # Per-folder outputs.
        group_outputs = {
            "summary": group_out_dir / "summary.csv",
            "queue_summary": group_out_dir / "queue_summary.csv",
            "rate_timeseries": group_out_dir / "rate_timeseries_25ms.csv",
            "plot_rate": group_out_dir / "plot_rate_25ms.png",
        }

        if save_packet_sequence:
            group_outputs["merged_packet_sequence"] = group_out_dir / "merged_packet_sequence.csv"

        write_rows_csv([summary_row], group_outputs["summary"])
        write_rows_csv(queue_rows, group_outputs["queue_summary"])
        write_rows_csv(rate_rows, group_outputs["rate_timeseries"])

        if save_packet_sequence and records:
            write_rows_csv(packet_sequence_rows(records, records[0].ts), group_outputs["merged_packet_sequence"])

        plot_group_rate(rate_rows, group_outputs["plot_rate"], group, bin_ms)
        if group_outputs["plot_rate"].exists():
            plot_files.append(str(group_outputs["plot_rate"]))

        print(
            f"[DONE GROUP] {group}: packets={len(records):,}, bins={len(rate_rows)}, "
            f"plot={group_outputs['plot_rate']}",
            flush=True,
        )

    # Combined tables are concatenations only. They do NOT imply simultaneous capture.
    write_rows_csv(all_summary_rows, Path(outputs["capture_group_summary"]))
    write_rows_csv(all_queue_rows, Path(outputs["queue_summary"]))
    write_rows_csv(all_rate_rows, Path(outputs["rate_timeseries_by_folder"]))

    Path(outputs["capture_input_manifest"]).write_text(
        json.dumps(input_manifest, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    if make_overlay_plot:
        overlay_path = output_dir / f"plot_rate_overlay_relative_{int(bin_ms)}ms.png"
        plot_overlay_relative(all_rate_rows, overlay_path, bin_ms)
        if overlay_path.exists():
            outputs["plot_rate_overlay_relative"] = str(overlay_path)
            plot_files.append(str(overlay_path))

    manifest = {
        "task": "inference_rate25ms_separate_measurements",
        "source_root": str(source_root),
        "output_dir": str(output_dir),
        "include_dirs": include_dirs,
        "selected_capture_dirs": [p.name for p in capture_dirs],
        "measurement_assumption": (
            "Selected folders are independent measurements of the same workload on different ports. "
            "They are NOT simultaneous captures."
        ),
        "processing_policy": (
            "Each folder is loaded, sorted, binned, and plotted independently. "
            "No cross-folder timestamp merge, no total rate curve."
        ),
        "bin_ms": bin_ms,
        "bin_definition": f"rate_bps = bytes * 8 / ({bin_ms} ms)",
        "burst_detection": "disabled",
        "iteration_detection": "disabled",
        "fill_zero_bins": fill_zero_bins,
        "save_packet_sequence": save_packet_sequence,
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
            "Inference traffic analyzer for separate port measurements: "
            "process 推理1 and 推理30 independently, sort each folder separately, "
            "compute 25ms rate curves, and plot separately."
        )
    )
    parser.add_argument(
        "--source-root",
        type=Path,
        default=Path(r"E:/pcap/推理"),
        help=r"Root directory containing inference folders. Default: E:/pcap/推理",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(r"D:/pythonproject/hyper-optical/inference/rate25ms_separate"),
        help=r"Output directory. Default: D:/pythonproject/hyper-optical/inference/rate25ms_separate",
    )
    parser.add_argument(
        "--include-dir",
        action="append",
        default=None,
        help=(
            "Keyword of immediate subfolder to include. "
            "Default: 推理1 and 推理30. Use multiple --include-dir arguments to customize."
        ),
    )
    parser.add_argument(
        "--bin-ms",
        type=float,
        default=25.0,
        help="Rate bin size in milliseconds. Default: 25.",
    )
    parser.add_argument(
        "--recursive",
        action="store_true",
        help="Search pcap files recursively under each selected folder. By default, search direct files and fallback recursive if direct files are absent.",
    )
    parser.add_argument(
        "--no-fill-zero-bins",
        action="store_true",
        help="Do not fill zero-rate bins. By default, zero bins are filled for continuous curves.",
    )
    parser.add_argument(
        "--no-save-packet-sequence",
        action="store_true",
        help="Do not write each folder's merged_packet_sequence.csv. By default, it is saved because inference data is small.",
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

    include_dirs = args.include_dir if args.include_dir else ["推理1", "推理30"]

    if args.bin_ms <= 0:
        raise ValueError("--bin-ms must be positive.")

    print("=== Inference 25ms Separate-Measurement Rate Analyzer ===")
    print(f"source_root          = {args.source_root}")
    print(f"output_dir           = {args.output_dir}")
    print(f"include_dirs         = {include_dirs}")
    print(f"bin_ms               = {args.bin_ms}")
    print(f"recursive            = {args.recursive}")
    print(f"fill_zero_bins       = {not args.no_fill_zero_bins}")
    print(f"save_packet_sequence = {not args.no_save_packet_sequence}")
    print(f"overlay_relative     = {args.overlay_relative_plot}")
    print()
    print("Workflow:")
    print("  1. Read E:/pcap/推理/推理1 and E:/pcap/推理/推理30 by default.")
    print("  2. Treat them as independent measurements, not simultaneous ports.")
    print("  3. For each folder independently: read all packets, sort by timestamp, compute 25ms rate.")
    print("  4. Plot each folder separately.")
    print("  5. Do not compute total rate and do not globally merge timestamps across folders.")
    print()

    analyze_inference_rate_separate(
        source_root=args.source_root,
        output_dir=args.output_dir,
        include_dirs=include_dirs,
        bin_ms=args.bin_ms,
        recursive=args.recursive,
        fill_zero_bins=not args.no_fill_zero_bins,
        save_packet_sequence=not args.no_save_packet_sequence,
        make_overlay_plot=args.overlay_relative_plot,
    )


if __name__ == "__main__":
    main()
