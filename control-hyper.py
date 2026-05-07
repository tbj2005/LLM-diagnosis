import paramiko
import threading

def start_hybrid_training_cluster_stream():
    servers = [
        {"host_ipv4": "192.168.104.245", "node_rank": 0},
        {"host_ipv4": "192.168.104.246", "node_rank": 1},
        {"host_ipv4": "192.168.104.247", "node_rank": 2},
    ]

    ssh_port = 22
    username = "tbj"
    password = "ustcipl"

    master_addr_ipv6 = "192.168.104.245"
    master_port = "29500"

    nnodes = 3
    nproc_per_node = 2

    remote_workdir = "/data02/tbj/gpt/"
    remote_script_path = "/home/tbj/llm-pcap/tp-dp.py"
    python_bin = "/home/tbj/conda_envs/py310/bin/python"
    data_path = "/data02/tbj/data/wikitext-103"

    batch_size = 8
    epochs = 1
    seq_len = 64
    lr = 0.000001

    def build_remote_cmd(node_rank: int):
        if node_rank != 2:
            cmd = (
                f"cd {remote_workdir} && "
                f"export OMP_NUM_THREADS=4 && "
                f"export NCCL_SOCKET_FAMILY=AF_INET6 && "
                f"export NCCL_DEBUG=INFO && "
                f"export TORCH_DISTRIBUTED_DEBUG=DETAIL && "
                f"export CUDA_DEVICE_MAX_CONNECTIONS=1 && "
                f"{python_bin} -m torch.distributed.run "
                f"--nproc_per_node={nproc_per_node} "
                f"--nnodes={nnodes} "
                f"--node_rank={node_rank} "
                f"--rdzv_backend=c10d "
                f"--rdzv_endpoint='[{master_addr_ipv6}]:{master_port}' "
                f"{remote_script_path} "
                f"--master-addr '{master_addr_ipv6}' "
                f"--master-port {master_port} "
                f"--data-path {data_path} "
                f"--batch-size {batch_size} "
                f"--epochs {epochs} "
                f"--seq-len {seq_len} "
                f"--lr {lr}"
            )
        else:
            cmd = (
                f"cd {'/home/tbj/model_data/gpt/'} && "
                f"export OMP_NUM_THREADS=4 && "
                f"export NCCL_SOCKET_FAMILY=AF_INET6 && "
                f"export NCCL_DEBUG=INFO && "
                f"export TORCH_DISTRIBUTED_DEBUG=DETAIL && "
                f"export CUDA_DEVICE_MAX_CONNECTIONS=1 && "
                f"{python_bin} -m torch.distributed.run "
                f"--nproc_per_node={nproc_per_node} "
                f"--nnodes={nnodes} "
                f"--node_rank={node_rank} "
                f"--rdzv_backend=c10d "
                f"--rdzv_endpoint='[{master_addr_ipv6}]:{master_port}' "
                f"{remote_script_path} "
                f"--master-addr '{master_addr_ipv6}' "
                f"--master-port {master_port} "
                f"--data-path {'/home/tbj/model_data/data/wikitext-103'} "
                f"--batch-size {batch_size} "
                f"--epochs {epochs} "
                f"--seq-len {seq_len} "
                f"--lr {lr}"
            )
        return cmd

    def worker(server):
        host = server["host_ipv4"]
        node_rank = server["node_rank"]

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        try:
            print(f"[INFO][{host}] Connecting...")
            client.connect(host, ssh_port, username, password, timeout=20)

            cmd = build_remote_cmd(node_rank)
            print(f"[INFO][{host}] Executing:\n{cmd}\n")

            stdin, stdout, stderr = client.exec_command(cmd, get_pty=True)

            def read_stdout():
                while True:
                    line = stdout.readline()
                    if not line:
                        break
                    print(f"[{host}][OUT] {line}", end="")

            def read_stderr():
                while True:
                    line = stderr.readline()
                    if not line:
                        break
                    print(f"[{host}][ERR] {line}", end="")

            t1 = threading.Thread(target=read_stdout)
            t2 = threading.Thread(target=read_stderr)
            t1.start()
            t2.start()
            t1.join()
            t2.join()

        except Exception as e:
            print(f"[ERROR][{host}] {e}")
        finally:
            client.close()
            print(f"[INFO][{host}] Connection closed.")

    threads = []
    for server in servers:
        t = threading.Thread(target=worker, args=(server,))
        t.start()
        threads.append(t)

    for t in threads:
        t.join()

    print("[INFO] All jobs finished.")


if __name__ == "__main__":
    start_hybrid_training_cluster_stream()