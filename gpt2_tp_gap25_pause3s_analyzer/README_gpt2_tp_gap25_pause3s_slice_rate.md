# GPT2 TP Gap25 + Pause3s + Slice20 Analyzer

## 默认数据

```text
E:\pcap\训练\TP
```

默认分析两个子文件夹：

```text
训练TP 1-前50
训练TP 30-前50
```

它们会被视为 245 的两个采集口，各自独立分析，不会混成一条包序列。

## 默认分析口径

```text
每个端口目录分别遍历所有 cap_qx.pcap
每个 cap_qx 默认取前 20% 数据包
按时间戳归并为一个端口级大包序列
相邻包间隔 > 25ms => 新 burst / iteration
相邻包间隔 > 3s => 记录为十轮一停的人工暂停
每个 burst 切成 20ms 小片并计算速率
```

## 安装依赖

```bat
cd /d D:\pythonproject\hyper-optical
python -m pip install dpkt matplotlib
```

## 运行

```bat
python analyze_gpt2_tp_gap25_pause3s_slice_rate.py ^
  --source-root E:\pcap\训练\TP ^
  --output-dir D:\pythonproject\hyper-optical\gpt2\tp_gap25_pause3s_prefix20_slice20 ^
  --prefix-ratio 0.20 ^
  --prefix-mode packet ^
  --burst-gap-ms 25 ^
  --manual-pause-gap-s 3 ^
  --slice-ms 20
```

默认已经包含：

```text
训练TP 1-前50
训练TP 30-前50
```

所以通常不需要手动写 `--include-port`。

## 手动指定目录关键词

```bat
python analyze_gpt2_tp_gap25_pause3s_slice_rate.py ^
  --source-root E:\pcap\训练\TP ^
  --output-dir D:\pythonproject\hyper-optical\gpt2\tp_custom ^
  --include-port "训练TP 1-前50" ^
  --include-port "训练TP 30-前50" ^
  --prefix-ratio 0.20 ^
  --burst-gap-ms 25 ^
  --manual-pause-gap-s 3 ^
  --slice-ms 20
```

## 输出文件

总目录下：

```text
port_summary.csv
queue_summary.csv
burst_summary.csv
iteration_summary.csv
burst_slice_rate.csv
manual_pause_summary.csv
prefix_plans.json
analysis_manifest.json
```

每个端口子目录下也会有独立结果和图：

```text
训练TP 1-前50\
  port_summary.csv
  queue_summary.csv
  burst_summary.csv
  iteration_summary.csv
  burst_slice_rate.csv
  manual_pause_summary.csv
  prefix_plan.json
  plot_slice_rate_20ms.png
  plot_burst_avg_rate.png

训练TP 30-前50\
  ...
```

## 关键表说明

### burst_slice_rate.csv

每一行是某个 burst 内部的 20ms 小片：

```text
capture_port
block_id
burst_id
iteration_id
slice_id
slice_start_ts
slice_end_ts
slice_start_rel_s
slice_start_in_burst_ms
slice_bytes
slice_packets
slice_rate_bps_fixed_window
slice_rate_bps_effective_window
queue_ids
```

主速率字段：

```text
slice_rate_bps_fixed_window = slice_bytes * 8 / 0.02
```

### manual_pause_summary.csv

记录十轮一停带来的大 gap：

```text
capture_port
pause_id
prev_packet_ts
next_packet_ts
gap_s
gap_ms
prev_burst_id
next_burst_id
block_id_before
block_id_after
```

### burst_summary.csv

每一行是一个由 25ms 阈值切出的 burst / iteration：

```text
capture_port
block_id
burst_id
iteration_id
burst_start_ts
burst_end_ts
burst_duration_ms
burst_packets
burst_bytes
burst_avg_rate_bps
gap_before_ms
max_intra_gap_ms
queue_ids
pcap_files
```
