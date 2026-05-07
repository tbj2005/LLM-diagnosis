import paramiko
import time

def start_remote_training():
    # --- 网络配置 ---
    ssh_host_ipv4 = '192.168.104.245'
    ssh_port = 22
    username = 'tbj' 
    password = 'ustcipl' 
    
    # PyTorch 集合通信配置
    master_addr_ipv6 = "::1" 
    master_port = "29500"

    # --- 路径配置 ---
    remote_script_path = '/home/tbj/dml_code/tp_example.py'
    python_bin = '/home/tbj/conda_envs/py310/bin/python' 
    data_path = '/data02/tbj/data/wikitext-103'
    
    # --- Nsight Systems (nsys) 配置 ---
    # 输出文件名 (会自动加上后缀 .nsys-rep)
    output_filename = "gpt2_tp_nvlink_profile"
    
    # nsys 路径 (通常在 path 中，如果找不到请填绝对路径，如 /usr/local/cuda/bin/nsys)
    nsys_bin = "nsys"  # <--- 请根据实际情况修改路径
    
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    
    try:
        print(f"Connecting to {ssh_host_ipv4} via IPv4...")
        client.connect(ssh_host_ipv4, ssh_port, username, password)
        
        # --- 构建启动命令 ---
        # 解释：
        # 1. nsys profile: 启动性能分析
        # 2. --trace=cuda,nvtx,osrt,cudnn,nccl: 关键参数！
        #    - cuda: 抓取底层 CUDA API (这是看到 memcpy/传输 的基础)
        #    - nccl: 抓取集合通信操作 (AllReduce 等高层语义)
        #    - nvtx: 抓取 PyTorch 的注解范围
        # 3. --stats=true: 结束后在终端打印简单的统计信息
        # 4. --output: 结果文件保存路径
        # 5. --force-overwrite: 覆盖旧文件
        # 6. python ... : 被分析的目标程序
        
        cmd = (
            f"cd /data02/tbj/gpt/ && "
            f"export OMP_NUM_THREADS=4 && "
            f"export NCCL_SOCKET_FAMILY=AF_INET6 && "
            f"export NCCL_DEBUG=INFO && "
            f"{nsys_bin} profile "  # <--- 在这里插入 nsys
            f"--trace=cuda,nvtx,osrt,cudnn " # <--- 抓取通信的关键
            f"--stats=true "
            f"--force-overwrite=true "
            f"--output={output_filename} "
            f"{python_bin} -m torch.distributed.run "
            f"--nproc_per_node=2 "
            f"--nnodes=1 "
            f"--rdzv_endpoint='[{master_addr_ipv6}]:{master_port}' "
            f"--rdzv_backend=c10d "
            f"--rdzv_conf=is_host=1 "  # 显式指定 host (推荐)
            f"{remote_script_path} "
            f"--master-addr '{master_addr_ipv6}' "
            f"--master-port {master_port} "
            f"--data-path {data_path} "
            f"--batch-size 8 "    # 建议减小 batch 以便快速看到结果
            f"--epochs 1 "        # 跑一轮就够了，文件会很大
            f"--seq-len 64 "
            f"--lr 0.000001 "
        )
        
        print(f"Executing command:\n{cmd}\n")
        
        # 执行命令
        stdin, stdout, stderr = client.exec_command(cmd, get_pty=True)
        
        # 实时输出
        while True:
            line = stdout.readline()
            if not line:
                break
            print(line, end="")
            
        # 检查错误流
        err = stderr.read().decode()
        if err:
            print(f"Error output: {err}")
            
    except Exception as e:
        print(f"Connection failed: {e}")
    finally:
        client.close()
        print("Connection closed.")

if __name__ == '__main__':
    start_remote_training()