import paramiko
import time
import select
import sys
import shlex

# ============================================================
# Hybrid launcher v2: better monitoring + exit code reporting
# Topology:
#   245: global ranks 0,1 -> local ranks 0,1
#   246: global ranks 2,3 -> local ranks 0,1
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

seq_len = 1
learning_rate = 1e-7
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


def _drain_channel(item):
    channel = item['channel']
    tag = item['tag']
    made_progress = False

    while channel.recv_ready():
        output = channel.recv(4096).decode('utf-8', errors='replace')
        if output:
            print(f"[{tag}] {output}", end='')
            sys.stdout.flush()
            made_progress = True

    while channel.recv_stderr_ready():
        error = channel.recv_stderr(4096).decode('utf-8', errors='replace')
        if error:
            print(f"[{tag} ERROR] {error}", end='')
            sys.stdout.flush()
            made_progress = True

    return made_progress


def monitor_channels(channels):
    print("\nHybrid training started on all ranks. Monitoring progress.\n")
    for item in channels:
        item['done'] = False
        item['exit_code'] = None

    while True:
        unfinished = 0
        any_progress = False

        for item in channels:
            channel = item['channel']
            if item['done']:
                continue

            unfinished += 1

            # Try to read whatever is available, even if process may already have exited.
            rl, _, _ = select.select([channel], [], [], 0.2)
            if channel in rl:
                any_progress = _drain_channel(item) or any_progress
            else:
                # still try once; Paramiko readiness can lag around process exit
                any_progress = _drain_channel(item) or any_progress

            # Only mark finished after we have drained buffered output.
            if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                code = channel.recv_exit_status()
                item['done'] = True
                item['exit_code'] = code
                unfinished -= 1
                status = 'OK' if code == 0 else f'FAILED (exit={code})'
                print(f"\n[{item['tag']}] process finished: {status}\n")
                sys.stdout.flush()

        if unfinished == 0:
            print("\nAll hybrid training processes completed.\n")
            break

        if not any_progress:
            time.sleep(0.2)


def build_remote_command(server, global_rank, world_size, local_rank, master_addr):
    amp_flag = '--use-amp' if use_amp else ''
    pretrained_flag = '--load-pretrained' if load_pretrained else ''

    log_name = f"hybrid_rank{global_rank}_local{local_rank}.launcher.log"

    script = f"""
set -u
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
printf '=== launch rank=%s local_rank=%s host=%s cwd=%s ===\n' "$RANK" "$LOCAL_RANK" "$(hostname)" "$(pwd)"
printf '=== python=%s ===\n' "{server['env_python']}"
ls -l hybrid_tp_dp_train.py
{{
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
}} 2>&1 | tee {log_name}
rc=${{PIPESTATUS[0]}}
printf '\n=== rank=%s local_rank=%s exit_code=%s ===\n' "$RANK" "$LOCAL_RANK" "$rc"
exit "$rc"
"""
    return f"bash -lc {script!r}"


def main():
    ssh_connections = []
    launched = []
    sys.stdout.reconfigure(line_buffering=True)
    sys.stderr.reconfigure(line_buffering=True)

    try:
        servers = job_conf[0]
        master_addr = servers[0]['host']
        world_size = len(servers) * tp_size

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
                )
                print(f"\nLaunching {tag} with command:\n{'=' * 80}\n{command}\n{'=' * 80}\n")
                channel = execute_remote_command(ssh_map[server['host']], command)
                launched.append({'host': server['host'], 'tag': tag, 'channel': channel})
                time.sleep(1.0)

        monitor_channels(launched)

        failed = [x for x in launched if x.get('exit_code', 0) != 0]
        if failed:
            print("Launcher detected failures on these ranks:")
            for item in failed:
                print(f"  - {item['tag']}: exit={item['exit_code']}")
        else:
            print("Launcher detected success on all ranks.")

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
