import os
import re
import time
import select
import sys
import shlex
import paramiko

# ============================================================
# TP-DP pause launcher for Llama3.2-1B
# Based on the original TP-PP launcher style, but changed to TP-DP:
#   245: global ranks 0,1 -> DP replica 0, local gpu0,gpu1 (TP=2)
#   246: global ranks 2,3 -> DP replica 1, local gpu0,gpu1 (TP=2)
#   247: global ranks 4,5 -> DP replica 2, local gpu0,gpu1 (TP=2)
# TP groups: [0,1], [2,3], [4,5]
# DP groups: [0,2,4], [1,3,5]
#
# Works with:
#   llama3_dp_tp_pause_control.py
#
# Behavior:
# - Launches 6 ranks across 3 hosts.
# - Trains at most max_steps=100 optimizer steps.
# - Pauses every pause_every=10 completed steps.
# - When rank0 prints [PAUSE_REQUEST] ... continue_file=..., this launcher
#   waits for local Enter, then creates the continue file on the same host.
# ============================================================

job_conf = [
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
        'model_path': '/data02/tbj/Llama3.2-1B',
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
        'model_path': '/data02/tbj/Llama3.2-1B',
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
        'model_path': '/data02/tbj/Llama3.2-1B',
        'visible_gpus': '0,1',
    },
]

# ---- Training defaults, kept close to your original launcher ----
train_script = 'llama3_dp_tp_pause_control.py'
seq_len = 2
learning_rate = 1e-7
batch_size = 2048
epochs = 1
master_port = '29520'
tp_size = 2
load_pretrained = True
use_amp = True

# ---- Pause control ----
max_steps = 100
pause_every = 10
control_dir = '/tmp/tp_dp_pause_control'
pause_poll_interval = 0.5

PAUSE_RE = re.compile(r"\[PAUSE_REQUEST\].*continue_file=(\S+)")


def execute_remote_command(ssh, command):
    transport = ssh.get_transport()
    channel = transport.open_session()
    channel.get_pty()
    channel.exec_command(command)
    return channel


def run_ssh_command(ssh, command):
    stdin, stdout, stderr = ssh.exec_command(command)
    out = stdout.read().decode('utf-8', errors='replace')
    err = stderr.read().decode('utf-8', errors='replace')
    code = stdout.channel.recv_exit_status()
    return code, out, err


def _handle_pause_request(item, line, ssh_map, handled_pause_files):
    match = PAUSE_RE.search(line)
    if not match:
        return

    continue_file = match.group(1)
    if continue_file in handled_pause_files:
        return
    handled_pause_files.add(continue_file)

    pause_host = item['host']
    tag = item['tag']
    print(
        f"\n[CONTROL] {tag} requested pause.\n"
        f"[CONTROL] Pause host: {pause_host}\n"
        f"[CONTROL] Continue file: {continue_file}\n"
        f"[CONTROL] Press Enter on the control machine to resume training.\n"
    )
    sys.stdout.flush()
    input()

    ssh = ssh_map[pause_host]
    remote_cmd = (
        f"mkdir -p {shlex.quote(os.path.dirname(continue_file))}; "
        f"touch {shlex.quote(continue_file)}; "
        f"ls -l {shlex.quote(continue_file)}"
    )
    code, out, err = run_ssh_command(ssh, f"bash -lc {shlex.quote(remote_cmd)}")
    print(f"[CONTROL] touch exit_code={code} on host={pause_host}")
    if out:
        print(f"[CONTROL][STDOUT]\n{out}")
    if err:
        print(f"[CONTROL][STDERR]\n{err}")
    sys.stdout.flush()

    if code != 0:
        raise RuntimeError(
            f"Failed to send continue signal on {pause_host} for {continue_file}: {err}"
        )

    print(f"[CONTROL] Resume signal sent to {pause_host}: {continue_file}\n")
    sys.stdout.flush()


def _consume_text(item, text, ssh_map, handled_pause_files, is_stderr=False):
    if not text:
        return False

    key = 'stderr_buffer' if is_stderr else 'stdout_buffer'
    prefix = ' ERROR' if is_stderr else ''
    item[key] += text
    made_progress = False

    while '\n' in item[key]:
        line, item[key] = item[key].split('\n', 1)
        print(f"[{item['tag']}{prefix}] {line}")
        sys.stdout.flush()
        made_progress = True
        if not is_stderr:
            _handle_pause_request(item, line, ssh_map, handled_pause_files)

    return made_progress


def _flush_partial_buffers(item):
    for key, prefix in [('stdout_buffer', ''), ('stderr_buffer', ' ERROR')]:
        if item[key]:
            print(f"[{item['tag']}{prefix}] {item[key]}")
            sys.stdout.flush()
            item[key] = ''


def _drain_channel(item, ssh_map, handled_pause_files):
    channel = item['channel']
    made_progress = False

    while channel.recv_ready():
        output = channel.recv(4096).decode('utf-8', errors='replace')
        made_progress = _consume_text(item, output, ssh_map, handled_pause_files, is_stderr=False) or made_progress

    while channel.recv_stderr_ready():
        error = channel.recv_stderr(4096).decode('utf-8', errors='replace')
        made_progress = _consume_text(item, error, ssh_map, handled_pause_files, is_stderr=True) or made_progress

    return made_progress


def monitor_channels(channels, ssh_map):
    print("\nTP-DP pause training started on all ranks. Monitoring progress.\n")
    handled_pause_files = set()

    for item in channels:
        item['done'] = False
        item['exit_code'] = None
        item['stdout_buffer'] = ''
        item['stderr_buffer'] = ''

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
                any_progress = _drain_channel(item, ssh_map, handled_pause_files) or any_progress
            else:
                any_progress = _drain_channel(item, ssh_map, handled_pause_files) or any_progress

            if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                _flush_partial_buffers(item)
                code = channel.recv_exit_status()
                item['done'] = True
                item['exit_code'] = code
                unfinished -= 1
                status = 'OK' if code == 0 else f'FAILED (exit={code})'
                print(f"\n[{item['tag']}] process finished: {status}\n")
                sys.stdout.flush()

        if unfinished == 0:
            print("\nAll TP-DP pause processes completed.\n")
            break

        if not any_progress:
            time.sleep(0.2)


def shell_export_line(key, value):
    return f"export {key}={shlex.quote(str(value))}"


def build_remote_command(server, global_rank, world_size, local_rank, master_addr):
    log_name = f"tp_dp_pause_rank{global_rank}_local{local_rank}.launcher.log"

    cmd_parts = [
        shlex.quote(server['env_python']),
        train_script,
        '--master-addr', shlex.quote(master_addr),
        '--master-port', shlex.quote(master_port),
        '--data-path', shlex.quote(server['data_path']),
        '--model-path', shlex.quote(server['model_path']),
        '--tp-size', str(tp_size),
        '--batch-size', str(batch_size),
        '--epochs', str(epochs),
        '--lr', str(learning_rate),
        '--seq-len', str(seq_len),
        '--num-workers', '2',
        '--seed', '42',
        '--grad-clip', '1.0',
        '--log-interval', '1',
        '--dist-timeout', '300',
        '--max-steps', str(max_steps),
        '--pause-every', str(pause_every),
        '--control-dir', shlex.quote(control_dir),
        '--pause-poll-interval', str(pause_poll_interval),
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
        shell_export_line('NCCL_SOCKET_NTHREADS', 8),
        shell_export_line('NCCL_NSOCKS_PERTHREAD', 8),
        shell_export_line('NCCL_BUFFSIZE', 8388608),
        shell_export_line('NCCL_NTHREADS', 512),
        shell_export_line('NCCL_IB_QPS_PER_CONNECTION', 60),
        shell_export_line('NCCL_IB_SPLIT_DATA_ON_QPS', 1),
        shell_export_line('NCCL_IB_OOB_ADDR_FAMILY', 'AF_INET6'),
        shell_export_line('NCCL_SOCKET_FAMILY', 'AF_INET6'),
        shell_export_line('NCCL_DEBUG', 'INFO'),
        shell_export_line('NCCL_DEBUG_SUBSYS', 'INIT,GRAPH,NET,P2P'),
        f"mkdir -p {shlex.quote(control_dir)}",
        f"cd {shlex.quote(server['code_dir'])}",
        'printf "=== launch TP-DP rank=%s local_rank=%s host=%s cwd=%s ===\\n" "$RANK" "$LOCAL_RANK" "$(hostname)" "$(pwd)"',
        f'ls -l {shlex.quote(train_script)}',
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
        master_addr = job_conf[0]['host']
        world_size = len(job_conf) * tp_size

        ssh_map = {}
        for server in job_conf:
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

        for node_idx, server in enumerate(job_conf):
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

        monitor_channels(launched, ssh_map)

        failed = [x for x in launched if x.get('exit_code', 0) != 0]
        if failed:
            print('Launcher detected failures on these ranks:')
            for item in failed:
                print(f"  - {item['tag']}: exit={item['exit_code']}")
        else:
            print('Launcher detected success on all ranks.')

    except KeyboardInterrupt:
        print('\nReceived keyboard interrupt. Stopping launcher...')
    except Exception as e:
        print(f'\nError occurred: {str(e)}')
    finally:
        for ssh in ssh_connections:
            try:
                ssh.close()
            except Exception:
                pass
        print('All SSH connections closed.')


if __name__ == '__main__':
    main()
