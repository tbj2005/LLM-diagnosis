# Two-Port Gap Burst + 20ms Slice Rate Analyzer

## 这版改了什么

上一版默认只分析一个端口，例如 `245上`。  
这版默认一次性分析两个端口：

```text
245上
245下
```

也就是会匹配你的目录，例如：

```text
训练DP245上
训练DP245下
```

其他要求保持不变：

```text
每个端口分别遍历所有 cap_qx.pcap
每个端口分别取前 10%
每个端口分别按时间戳归并成一个大包序列
每个端口分别用 200ms 阈值切 burst / iteration
每个 burst 再切成 20ms 小片计算速率
```

注意：这版**不会把 245上 和 245下 混成一条包序列**。  
它会在同一次运行中分别分析两个端口，然后把结果合并到总 CSV 中。

## 默认输入

```text
E:\pcap\训练\DP
```

## 默认输出

```text
D:\pythonproject\hyper-optical\gpt2\dp_245updown_gap200_slice20
```

## 安装依赖

```bat
cd /d D:\pythonproject\hyper-optical
python -m pip install dpkt matplotlib
```

## 运行

```bat
python analyze_two_port_gap_burst_slice_rate.py ^
  --source-root E:\pcap\训练\DP ^
  --output-dir D:\pythonproject\hyper-optical\gpt2\dp_245updown_gap200_slice20 ^
  --prefix-ratio 0.10 ^
  --prefix-mode time ^
  --burst-gap-ms 200 ^
  --slice-ms 20
```

由于默认已经是两个端口，所以不需要写：

```bat
--include-port 245上 --include-port 245下
```

当然，如果你想自定义端口，也可以手动指定：

```bat
python analyze_two_port_gap_burst_slice_rate.py ^
  --source-root E:\pcap\训练\DP ^
  --output-dir D:\pythonproject\hyper-optical\gpt2\custom_ports ^
  --include-port 245上 ^
  --include-port 245下 ^
  --prefix-ratio 0.10 ^
  --burst-gap-ms 200 ^
  --slice-ms 20
```

## 前 10% 的定义

默认：

```bat
--prefix-mode time
```

表示取该端口时间戳范围最前 10%：

```text
cutoff_ts = port_start_ts + 0.10 * (port_end_ts - port_start_ts)
```

如果你想改成每个 cap_qx 文件按包数量取前 10%，可以用：

```bat
--prefix-mode packet
```

此时：

```text
每个 cap_qx 保留前 ceil(0.10 * packet_count) 个包
```

## 输出结构

总目录下：

```text
D:\pythonproject\hyper-optical\gpt2\dp_245updown_gap200_slice20
  port_summary.csv
  queue_summary.csv
  burst_summary.csv
  iteration_summary.csv
  burst_slice_rate.csv
  prefix_plans.json
  analysis_manifest.json
```

每个端口也有单独目录：

```text
训练DP245上\
  port_summary.csv
  queue_summary.csv
  burst_summary.csv
  iteration_summary.csv
  burst_slice_rate.csv
  prefix_plan.json
  plot_slice_rate_20ms.png
  plot_burst_avg_rate.png

训练DP245下\
  port_summary.csv
  queue_summary.csv
  burst_summary.csv
  iteration_summary.csv
  burst_slice_rate.csv
  prefix_plan.json
  plot_slice_rate_20ms.png
  plot_burst_avg_rate.png
```

## 最重要的表

### burst_slice_rate.csv

每一行是某个端口、某个 burst 内部的 20ms 小片：

```text
capture_port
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

主速率字段是：

```text
slice_rate_bps_fixed_window = slice_bytes * 8 / 0.02
```

也就是严格按 20ms 时间窗计算。

### burst_summary.csv

每一行是某个端口的一个 burst / iteration：

```text
capture_port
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

### iteration_summary.csv

这版中：

```text
iteration_id = burst_id
```

同时输出：

```text
iteration_time_from_prev_start_s
inter_iteration_gap_s
```

## 图

每个端口目录下自动输出：

```text
plot_slice_rate_20ms.png
plot_burst_avg_rate.png
```
