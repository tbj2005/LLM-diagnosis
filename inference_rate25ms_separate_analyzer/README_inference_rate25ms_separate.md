# Inference 25ms Separate-Measurement Rate Analyzer

## 这版修正了什么

`推理1` 和 `推理30` 是同一个业务在两个口上**分别测量**得到的数据，不是同时测量的两个端口。

所以这一版严格按下面方式处理：

```text
推理1：单独读取、单独排序、单独 25ms 分箱、单独画图
推理30：单独读取、单独排序、单独 25ms 分箱、单独画图
```

不会再做：

```text
推理1 + 推理30 全局时间戳混排
推理1 + 推理30 总速率曲线
```

## 默认输入

```text
E:\pcap\推理
```

默认分析两个子文件夹：

```text
推理1
推理30
```

## 核心处理逻辑

对每个文件夹分别执行：

```text
读取该文件夹内所有 cap_qx.pcap / pcapng
  ↓
把该文件夹内所有包收集起来
  ↓
只在该文件夹内部按时间戳排序
  ↓
以该文件夹第一个包为 t=0
  ↓
按 25ms 时间窗计算速率
  ↓
单独输出 CSV 和 PNG
```

速率计算：

```text
rate_bps = bin_bytes * 8 / 0.025
```

## 默认输出

```text
D:\pythonproject\hyper-optical\inference\rate25ms_separate
```

## 安装依赖

```bat
cd /d D:\pythonproject\hyper-optical
python -m pip install dpkt matplotlib
```

## 运行

```bat
python analyze_inference_rate25ms_separate.py ^
  --source-root E:\pcap\推理 ^
  --output-dir D:\pythonproject\hyper-optical\inference\rate25ms_separate ^
  --bin-ms 25
```

## 如果想手动指定目录

```bat
python analyze_inference_rate25ms_separate.py ^
  --source-root E:\pcap\推理 ^
  --output-dir D:\pythonproject\hyper-optical\inference\rate25ms_separate ^
  --include-dir 推理1 ^
  --include-dir 推理30 ^
  --bin-ms 25
```

## 输出结构

总目录下会有汇总表：

```text
capture_group_summary.csv
queue_summary.csv
rate_timeseries_by_folder.csv
capture_input_manifest.json
analysis_manifest.json
```

注意：

```text
rate_timeseries_by_folder.csv
```

只是把两个文件夹的独立结果拼在一起方便查看，并不代表它们共享同一个真实时间轴。

每个文件夹有自己的独立目录：

```text
推理1\
  summary.csv
  queue_summary.csv
  rate_timeseries_25ms.csv
  merged_packet_sequence.csv
  plot_rate_25ms.png

推理30\
  summary.csv
  queue_summary.csv
  rate_timeseries_25ms.csv
  merged_packet_sequence.csv
  plot_rate_25ms.png
```

## 最重要的文件

### 推理1/rate_timeseries_25ms.csv

`推理1` 单独测量得到的 25ms 速率曲线。

### 推理30/rate_timeseries_25ms.csv

`推理30` 单独测量得到的 25ms 速率曲线。

### 推理1/plot_rate_25ms.png

`推理1` 单独速率曲线。

### 推理30/plot_rate_25ms.png

`推理30` 单独速率曲线。

### merged_packet_sequence.csv

每个文件夹内部按时间戳排序后的包序列，用于检查排序是否正确：

```text
group_packet_index
ts
rel_s
capture_group
queue_id
pcap_file
packet_index_in_pcap
frame_len
payload_len
l4_proto
src_addr
dst_addr
parse_error
```

如果后面数据变大，可以加：

```bat
--no-save-packet-sequence
```

## 可选：相对时间轴叠加图

如果你只是想比较两个口的速率形状，可以加：

```bat
--overlay-relative-plot
```

这会输出一张：

```text
plot_rate_overlay_relative_25ms.png
```

注意它使用的是每个文件夹自己的相对时间轴，不代表两个端口同时采集，也不是总速率。
