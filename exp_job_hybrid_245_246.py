import paramiko
import time
import select
import sys
import copy

# ============================================================
# Hybrid launcher: TP inside each node (245 / 246), DP across nodes
# Ranks layout:
#   245: global ranks 0,1  -> local ranks 0,1
#   246: global ranks 2,3  -> local ranks 0,1
# TP groups: [0,1], [2,3]
# DP groups: [0,2], [1,3]
# ============================================================

job_conf = [
    [
        {
            'host': '192.168.104.245',
            'port': 22,
            'username': 'tbj',
            'password': 'ustcipl',
            'env_python': '/home/tbj/conda_envs/py310/bin/python',
            'code_dir': '/home/tbj/llm-pcap',
            'network_interface': 'ens24f0np0,ens24f1np1',
            'ib_device': 'mlx5_2,mlx5_3',
            'data_path': '/data02/tbj/data/wikitext-103/wiki.train.tokens',
            'model_path': '/data02/tbj/gpt',
            'visible_gpus': '0,1',
        },
        {
            'host': '192.168.104.246',
            'port': 22,
            'username': 'tbj',
            'password': 'ustcipl',
            'env_python': '/home/tbj/conda_envs/py310/bin/python',
            'code_dir': '/home/tbj/llm-pcap',
            'network_interface': 'ens24f0np0,ens24f1np1',
            'ib_device': 'mlx5_2,mlx5_3',
            'data_path': '/home/tbj/model_data/data/wikitext-103/wiki.train.tokens',
            'model_path': '/data02/tbj/gpt',
            'visible_gpus': '0,1',
        },
    ]
]

# Training parameters (keep your original basic settings)
seq_len = 1
learning_rate = 1e-7
gpu_percentage = 100  # kept for compatibility / record, not consumed by hybrid script
batch_size = 2
epochs = 3
accumulation_steps = 1
master_port = '29500'
tp_size = 2
use_amp = False
load_pretrained = True


def execute_remote_command(ssh, command):
    transport = ssh.get_transport()
    channel = transport.open_session()
    channel.get_pty()
    channel.exec_command(command)
    return channel


def monitor_channels(channels):
    print("\nHybrid training started on all ranks. Monitoring progress.\n")
    while True:
        alive = False
        for item in channels:
            channel = item['channel']
            tag = item['tag']

            if channel.exit_status_ready():
                continue

            alive = True
            rl, _, _ = select.select([channel], [], [], 0.1)
            if channel in rl:
                if channel.recv_ready():
                    output = channel.recv(4096).decode('utf-8', errors='replace')
                    print(f"[{tag}] {output}", end='')
                    sys.stdout.flush()
                if channel.recv_stderr_ready():
                    error = channel.recv_stderr(4096).decode('utf-8', errors='replace')
                    print(f"[{tag} ERROR] {error}", end='')
                    sys.stdout.flush()

        if not alive:
            print("\nAll hybrid training processes completed.")
            break


def build_remote_command(server, global_rank, world_size, local_rank, master_addr, time_start):
    amp_flag = '--use-amp' if use_amp else ''
    pretrained_flag = '--load-pretrained' if load_pretrained else ''

    # Notes:
    # 1) NCCL_SOCKET_IFNAME / NCCL_IB_HCA constrain the cross-node network path.
    # 2) NCCL_P2P_LEVEL=NVL requests NVLink/P2P for intra-node TP communication.
    # 3) CUDA_VISIBLE_DEVICES keeps the local rank mapping stable as 0,1 on each node.
    cmd = f"""
set -e
export PYTHONUNBUFFERED=1
export MASTER_ADDR={master_addr}
export MASTER_PORT={master_port}
export RANK={global_rank}
export WORLD_SIZE={world_size}
export LOCAL_RANK={local_rank}
export CUDA_VISIBLE_DEVICES={server['visible_gpus']}
export NCCL_SOCKET_IFNAME={server['network_interface']}
export NCCL_IB_HCA={server['ib_device']}
export NCCL_IB_GID_INDEX=1
export NCCL_IB_TIMEOUT=23
export NCCL_CROSS_NIC=0
export NCCL_IB_MERGE_NICS=0
export NCCL_NET_GDR_LEVEL=PIX
export NCCL_NETDEVS_POLICY=AUTO
export NCCL_SOCKET_NTHREADS=16
export NCCL_NSOCKS_PERTHREAD=4
export NCCL_BUFFSIZE=8388608
export NCCL_NTHREADS=512
export NCCL_IB_QPS_PER_CONNECTION=128
export NCCL_IB_SPLIT_DATA_ON_QPS=1
export NCCL_NET_MERGE_LEVEL=LOC
export NCCL_IB_OOB_ADDR_FAMILY=AF_INET6
export NCCL_SOCKET_FAMILY=AF_INET6
export NCCL_DEBUG=INFO
export NCCL_DEBUG_SUBSYS=INIT,GRAPH,P2P,NET
export NCCL_P2P_DISABLE=0
export NCCL_P2P_LEVEL=NVL
cd {server['code_dir']}
{server['env_python']} hybrid_tp_dp_train.py \
  --master-addr {master_addr} \
  --master-port {master_port} \
  --data-path {server['data_path']} \
  --model-path {server['model_path']} \
  --tp-size {tp_size} \
  --batch-size {batch_size} \
  --epochs {epochs} \
  --lr {learning_rate} \
  --seq-len {seq_len} \
  --accumulation-steps {accumulation_steps} \
  --num-workers 2 \
  --seed 42 \
  --grad-clip 1.0 \
  --log-interval 10 \
  --dist-timeout 300 \
  {amp_flag} \
  {pretrained_flag}
"""
    return f"bash -lc {cmd!r}"


def main():
    ssh_connections = []
    launched = []
    sys.stdout.reconfigure(line_buffering=True)
    sys.stderr.reconfigure(line_buffering=True)

    try:
        time_start = copy.deepcopy(time.time())
        servers = job_conf[0]
        master_addr = servers[0]['host']
        world_size = len(servers) * tp_size

        # One SSH connection per server
        ssh_map = {}
        for server in servers:
            print(f"Connecting to {server['host']}...")
            ssh = paramiko.SSHClient()
            ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            ssh.connect(
                hostname=server['host'],
                port=server['port'],
                username=server['username'],
                password=server['password'],
                timeout=10,
            )
            ssh_connections.append(ssh)
            ssh_map[server['host']] = ssh

        # Launch 2 local ranks on each node
        for node_idx, server in enumerate(servers):
            for local_rank in range(tp_size):
                global_rank = node_idx * tp_size + local_rank
                tag = f"{server['host']}|rank{global_rank}|local{local_rank}"
                command = build_remote_command(
                    server=server,
                    global_rank=global_rank,
                    world_size=world_size,
                    local_rank=local_rank,
                    master_addr=master_addr,
                    time_start=time_start,
                )

                print(f"\nLaunching {tag} with command:\n{'=' * 80}\n{command}\n{'=' * 80}\n")
                channel = execute_remote_command(ssh_map[server['host']], command)
                launched.append({
                    'host': server['host'],
                    'tag': tag,
                    'channel': channel,
                })
                time.sleep(1.0)

        monitor_channels(launched)

    except KeyboardInterrupt:
        print("\nReceived keyboard interrupt. Stopping launcher...")
    except Exception as e:
        print(f"\nError occurred: {str(e)}")
    finally:
        for ssh in ssh_connections:
            try:
                ssh.close()
            except Exception:
                pass
        print("All SSH connections closed.")


if __name__ == '__main__':
    main()
