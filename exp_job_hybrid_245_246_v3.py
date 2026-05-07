import paramiko
import time
import select
import sys
import shlex

# ============================================================
# Hybrid launcher v3: fixed shell quoting and more robust command building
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
            'data_path': '/data02/tbj/data/wikitext-103/wiki.train.tokens',
            'model_path': '/data02/tbj/gpt',
            'visible_gpus': '0,1',
        },
        {
            'host': '192.168.104.247',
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
    ]
]

seq_len = 1024
learning_rate = 1e-7
batch_size = 16
epochs = 10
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

            rl, _, _ = select.select([channel], [], [], 0.2)
            if channel in rl:
                any_progress = _drain_channel(item) or any_progress
            else:
                any_progress = _drain_channel(item) or any_progress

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


def shell_export_line(key, value):
    return f"export {key}={shlex.quote(str(value))}"


def build_remote_command(server, global_rank, world_size, local_rank, master_addr):
    log_name = f"hybrid_rank{global_rank}_local{local_rank}.launcher.log"

    cmd_parts = [
        shlex.quote(server['env_python']),
        'hybrid_tp_dp_train.py',
        '--master-addr', shlex.quote(master_addr),
        '--master-port', shlex.quote(master_port),
        '--data-path', shlex.quote(server['data_path']),
        '--model-path', shlex.quote(server['model_path']),
        '--tp-size', str(tp_size),
        '--batch-size', str(batch_size),
        '--epochs', str(epochs),
        '--lr', str(learning_rate),
        '--seq-len', str(seq_len),
        '--accumulation-steps', str(accumulation_steps),
        '--num-workers', '2',
        '--seed', '42',
        '--grad-clip', '1.0',
        '--log-interval', '1',
        '--dist-timeout', '300',
    ]
    if use_amp:
        cmd_parts.append('--use-amp')
    if load_pretrained:
        cmd_parts.append('--load-pretrained')
    train_cmd = ' '.join(cmd_parts)

    lines = [
        'set -u',
        'set -o pipefail',
        shell_export_line('PYTHONUNBUFFERED', 1),
        shell_export_line('MASTER_ADDR', master_addr),
        shell_export_line('MASTER_PORT', master_port),
        shell_export_line('RANK', global_rank),
        shell_export_line('WORLD_SIZE', world_size),
        shell_export_line('LOCAL_RANK', local_rank),
        shell_export_line('CUDA_VISIBLE_DEVICES', server['visible_gpus']),
        shell_export_line('NCCL_SOCKET_IFNAME', server['network_interface']),
        shell_export_line('NCCL_IB_HCA', server['ib_device']),
        shell_export_line('NCCL_IB_GID_INDEX', 1),
        shell_export_line('NCCL_IB_TIMEOUT', 23),
        shell_export_line('NCCL_CROSS_NIC', 0),
        shell_export_line('NCCL_IB_MERGE_NICS', 1),
        # shell_export_line('NCCL_NET_GDR_LEVEL', 'PIX'),
        # shell_export_line('NCCL_NETDEVS_POLICY', 'AUTO'),
        shell_export_line('NCCL_SOCKET_NTHREADS', 8),
        shell_export_line('NCCL_NSOCKS_PERTHREAD', 8),
        shell_export_line('NCCL_BUFFSIZE', 8388608),
        shell_export_line('NCCL_NTHREADS', 512),
        shell_export_line('NCCL_IB_QPS_PER_CONNECTION', 4),
        shell_export_line('NCCL_IB_SPLIT_DATA_ON_QPS', 1),
        # shell_export_line('NCCL_NET_MERGE_LEVEL', 'LOC'),
        shell_export_line('NCCL_IB_OOB_ADDR_FAMILY', 'AF_INET6'),
        shell_export_line('NCCL_MAX_CTAS', 16),
        shell_export_line('NCCL_MIN_CTAS', 16),
        shell_export_line('NCCL_SOCKET_FAMILY', 'AF_INET6'),
        shell_export_line('NCCL_DEBUG', 'INFO'),
        shell_export_line('NCCL_DEBUG_SUBSYS', 'INIT,GRAPH,P2P,NET'),
        shell_export_line('NCCL_P2P_DISABLE', 0),
        shell_export_line('NCCL_P2P_LEVEL', 'NVL'),
        f"cd {shlex.quote(server['code_dir'])}",
        'printf "=== launch rank=%s local_rank=%s host=%s cwd=%s ===\\n" "$RANK" "$LOCAL_RANK" "$(hostname)" "$(pwd)"',
        f'printf "=== python=%s ===\\n" {shlex.quote(server["env_python"])}',
        'ls -l hybrid_tp_dp_train.py',
        f'{{ {train_cmd}; }} 2>&1 | tee {shlex.quote(log_name)}',
        'rc=${PIPESTATUS[0]}',
        'printf "\\n=== rank=%s local_rank=%s exit_code=%s ===\\n" "$RANK" "$LOCAL_RANK" "$rc"',
        'exit "$rc"',
    ]

    script = '\n'.join(lines)
    return f"bash -lc {shlex.quote(script)}"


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
