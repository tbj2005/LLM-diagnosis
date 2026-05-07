# Llama TP 245 Burst100 + Slice15 + Prefix50 Analyzer

## 这版修正了什么

最终口径：

```text
Llama 纯 TP 只分析 245 的两个采集口：
llama_tp_245上
llama_tp_245下
```

虽然 TP 业务实际在 245 和 246 两个节点上，但这份分析脚本只看你要求的 **245 上/下两个口**。

不会再默认匹配：

```text
llama_tp_246上
llama_tp_246下
llama_tp_247上
llama_tp_247下
```

也不会兼容 `llama_pp_*` 命名，避免误读 PP 数据。

## 默认输入

```text
E:\pcap\llama\llama_tp
```

默认分析：

```text
llama_tp_245上
llama_tp_245下
```

每个目录下默认进入：

```text
0-10
```

例如：

```text
E:\pcap\llama\llama_tp\llama_tp_245上\0-10
E:\pcap\llama\llama_tp\llama_tp_245下\0-10
```

## 独立测量口径

这两个文件夹是不同时间测量的，所以代码会分开分析：

```text
llama_tp_245上：独立排序、独立切 burst、独立切 15ms 速率片、独立画图
llama_tp_245下：独立排序、独立切 burst、独立切 15ms 速率片、独立画图
```

不会跨文件夹合并时间戳，也不会计算两个口的总速率。

## 核心分析口径

每个目录单独执行：

```text
进入 0-10 子目录
  ↓
扫描所有 cap_qx.pcap 的时间戳范围
  ↓
只保留前 50% 时间范围内的数据包
  ↓
将所有 cap_qx.pcap 按时间戳归并
  ↓
相邻包时间间隔 > 100ms => 新 burst
  ↓
每个 burst 内部按 15ms 切片
  ↓
每个 15ms 小片计算速率并画图
```

前 50% 时间范围定义：

```text
cutoff_ts = start_ts + 0.50 * (end_ts - start_ts)
```

15ms 小片速率：

```text
slice_rate_bps_fixed_window = slice_bytes * 8 / 0.015
```

## 默认输出

```text
D:\pythonproject\hyper-optical\llama\tp_245_burst100_slice15_prefix50
```

## 安装依赖

```bat
cd /d D:\pythonproject\hyper-optical
python -m pip install dpkt matplotlib
```

## 运行

```bat
python analyze_llama_tp_245_burst100_slice15_prefix50.py ^
  --source-root E:\pcap\llama\llama_tp ^
  --output-dir D:\pythonproject\hyper-optical\llama\tp_245_burst100_slice15_prefix50 ^
  --inner-dir 0-10 ^
  --prefix-ratio 0.50 ^
  --burst-gap-ms 100 ^
  --slice-ms 15
```

默认已经只包含 `llama_tp_245上` 和 `llama_tp_245下`，所以不需要手动写 `--include-dir`。

## 如果你的目录名不同

比如实际目录名不是 `llama_tp_245上`，可以手动指定：

```bat
python analyze_llama_tp_245_burst100_slice15_prefix50.py ^
  --source-root E:\pcap\llama\llama_tp ^
  --output-dir D:\pythonproject\hyper-optical\llama\tp_245_custom ^
  --include-dir 你的245上目录名 ^
  --include-dir 你的245下目录名 ^
  --inner-dir 0-10 ^
  --prefix-ratio 0.50 ^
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

注意：这些总表只是把两个独立测量目录的结果拼接在一起，**不代表两个目录共享真实时间轴**。

每个文件夹会有自己的独立目录：

```text
llama_tp_245上\
  summary.csv
  queue_summary.csv
  burst_summary.csv
  iteration_summary.csv
  burst_slice_rate.csv
  prefix_plan.json
  plot_slice_rate_15ms.png
  plot_burst_avg_rate.png

llama_tp_245下\
  summary.csv
  queue_summary.csv
  burst_summary.csv
  iteration_summary.csv
  burst_slice_rate.csv
  prefix_plan.json
  plot_slice_rate_15ms.png
  plot_burst_avg_rate.png
```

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

如果想把两个口按各自相对时间轴叠在一张图里比较形状，可以加：

```bat
--overlay-relative-plot
```

这会生成：

```text
plot_slice_rate_overlay_relative_15ms.png
```

注意：这张图只是相对时间轴叠加比较，不是同时测量的总流量图。
