分支下所有文件都是业务训练代码，文件夹是pcap测量脚本与输出。


业务训练部分：

GPT:
1. DP:exp_job_hybrid_245_246_v3.py
2. TP:exp_job_tp_only_245_246_gpu0.py,exp_job_tp_only_245_246_gpu0_pause.py(pause带十轮一停)

llama3:
1. 纯DP:llama3_dp_tp_pause_launcher.py
2. 纯TP:exp_job_tp_only_245_246_gpu0_pause_llama32.py
3. 纯PP:llama_tp_pp_245_246_247.py
4. TP+PP:llama32_tp_pp_pause_perrank_nic.py

pcap测量部分：

gpt2,inference,llama为测量结果输出，其他为测试脚本所在文件夹

gpt2_dp...文件夹为 GPT-DP
gpt2_tp...文件夹为 GPT-TP
inference_...文件夹为推理
llama_pp_...文件夹为 Llama-纯PP
llama_tp_...文件夹为 Llama-纯TP

尚缺两类：Llama 纯DP和TP+PP
