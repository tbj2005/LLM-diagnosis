# Llama PP Burst100 + Slice15 + Prefix20 Analyzer

## 用途

这版用于分析 **Llama 纯 PP 流量** 的 burst 特征。

默认数据目录：

```text
E:\pcap\llama\llama_pp
```

默认分析六个子文件夹：

```text
llama_pp_245上
llama_pp_245下
llama_pp_246上
llama_pp_246下
llama_pp_247上
llama_pp_247下
```

这六个文件夹是**不同时间测量**的，所以代码会分开分析：

```text
每个文件夹独立排序
每个文件夹独立切 burst
每个文件夹独立切 15ms 速率片
每个文件夹独立画图
```

不会做跨文件夹全局合并，也不会计算六个目录合起来的总速率。

## 核心口径

每个子文件夹单独执行：

```text
扫描该文件夹内所有 cap_qx.pcap 的时间戳范围
  ↓
只保留前 20% 时间范围内的数据包
  ↓
将该文件夹内所有 cap_qx.pcap 按时间戳归并
  ↓
相邻包时间间隔 > 100ms => 新 burst
  ↓
每个 burst 内部按 15ms 切片
  ↓
每个 15ms 小片计算速率并画图
```

前 20% 时间范围定义：

```text
cutoff_ts = start_ts + 0.20 * (end_ts - start_ts)
```

burst 速率切片：

```text
slice_rate_bps_fixed_window = slice_bytes * 8 / 0.015
```

## 默认输出

```text
D:\pythonproject\hyper-optical\llama\pp_burst100_slice15_prefix20
```

## 安装依赖

```bat
cd /d D:\pythonproject\hyper-optical
python -m pip install dpkt matplotlib
```

## 运行

```bat
python analyze_llama_pp_burst100_slice15.py ^
  --source-root E:\pcap\llama\llama_pp ^
  --output-dir D:\pythonproject\hyper-optical\llama\pp_burst100_slice15_prefix20 ^
  --prefix-ratio 0.20 ^
  --burst-gap-ms 100 ^
  --slice-ms 15
```

默认已经包含六个目录，所以不需要手动写 `--include-dir`。

## 如果想手动指定目录

```bat
python analyze_llama_pp_burst100_slice15.py ^
  --source-root E:\pcap\llama\llama_pp ^
  --output-dir D:\pythonproject\hyper-optical\llama\pp_custom ^
  --include-dir llama_pp_245上 ^
  --include-dir llama_pp_245下 ^
  --prefix-ratio 0.20 ^
  --burst-gap-ms 100 ^
  --slice-ms 15
```

## 输出结构

总目录下有拼接汇总表：

```text
capture_group_summary.csv
queue_summary.csv
burst_summary.csv
iteration_summary.csv
burst_slice_rate.csv
prefix_plans.json
analysis_manifest.json
```

注意：这些总表只是把六个文件夹的独立结果拼接在一起，**不代表六个文件夹共享真实时间轴**。

每个文件夹会有自己的独立目录，例如：

```text
llama_pp_245上\
  summary.csv
  queue_summary.csv
  burst_summary.csv
  iteration_summary.csv
  burst_slice_rate.csv
  prefix_plan.json
  plot_slice_rate_15ms.png
  plot_burst_avg_rate.png
```

六个文件夹都会有相同结构的输出。

## 最重要的表

### burst_summary.csv

每一行是一个 burst：

```text
capture_group
burst_id
burst_start_rel_s
burst_end_rel_s
burst_duration_ms
burst_packets
burst_bytes
burst_avg_rate_bps
gap_before_ms
max_intra_gap_ms
queue_ids
pcap_files
```

### burst_slice_rate.csv

每一行是某个 burst 内部的 15ms 小片：

```text
capture_group
burst_id
slice_id
slice_start_rel_s
slice_start_in_burst_ms
slice_bytes
slice_packets
slice_rate_bps_fixed_window
slice_rate_gbps_fixed_window
queue_ids
pcap_files
```

主速率字段是：

```text
slice_rate_bps_fixed_window
```

它严格使用 15ms 作为分母。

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

每个文件夹独立输出两张图：

```text
plot_slice_rate_15ms.png
plot_burst_avg_rate.png
```

如果想把六个文件夹按各自相对时间轴叠在一张图里比较形状，可以加：

```bat
--overlay-relative-plot
```

这会生成：

```text
plot_slice_rate_overlay_relative_15ms.png
```

注意：这张图只是相对时间轴叠加比较，不是同时测量的总流量图。
