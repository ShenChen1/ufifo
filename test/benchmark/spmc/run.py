import ctypes
import json
import os
from pathlib import Path
import re
import resource
import secrets
import signal
import subprocess
import time

PR_SET_CHILD_SUBREAPER = 36
WORKERS = 9
STRIDE = 127
TIMEOUT = 25


def setup():
    if ctypes.CDLL(None, use_errno=True).prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0):
        raise OSError(ctypes.get_errno(), "subreaper")
    cores = {}
    for cpu in sorted(os.sched_getaffinity(0)):
        path = Path(f'/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list')
        cores.setdefault(path.read_text().strip(), cpu)
    cpus = list(cores.values())
    if len(cpus) <= WORKERS:
        raise RuntimeError("需要至少 10 个可用物理核")
    os.sched_setaffinity(0, [cpus[-1]])
    return cpus[:WORKERS]


def children():
    return list(map(int, Path('/proc/thread-self/children').read_text().split()))


def reap():
    statuses = []
    deadline = time.monotonic() + 3
    forced = False
    while children():
        pid, status = os.waitpid(-1, os.WNOHANG)
        if pid:
            statuses.append([pid, os.waitstatus_to_exitcode(status)])
            continue
        if time.monotonic() >= deadline:
            if forced:
                raise RuntimeError('回收后代超时')
            for child in children():
                os.kill(child, signal.SIGKILL)
            forced = True
            deadline = time.monotonic() + 2
        time.sleep(0.002)
    return statuses, forced


def cpu_ns():
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return round((usage.ru_utime + usage.ru_stime) * 1e9)


def execute(command, paths, timeout):
    if children() or any(path.exists() for path in paths):
        raise RuntimeError('运行前存在子进程或同名共享对象')
    start, before = time.time_ns(), cpu_ns()
    proc = subprocess.Popen(command, env={'PATH': '/usr/bin:/bin'}, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)
    stdout, stderr, timed_out, leftovers, statuses, forced = communicate(proc, timeout, paths)
    metadata = dict(start_ns=start, end_ns=time.time_ns(), task_cpu_ns=cpu_ns() - before,
                    descendants=statuses, forced=forced, leftovers=leftovers, pid=proc.pid)
    if timed_out or proc.returncode or forced or leftovers or stderr:
        error = 'timeout' if timed_out else 'worker failure'
        raise RuntimeError(f'{error} rc={proc.returncode} {metadata} {stderr} {stdout}')
    return metadata, stdout


def parameters(key, label):
    if not re.fullmatch(r'[248]-(64|1024|4096)-(tight|sparse|native)', key):
        raise ValueError(key)
    readers, size, layout = key.split('-')
    if label not in (('N',) if layout == 'native' else ('A', 'B', 'M')):
        raise ValueError(label)
    n = int(readers)
    return n, int(size), dict(native=n, tight=n + 1, sparse=64)[layout]


def configuration(dump, result, slots, legacy):
    workers = result['workers']
    pids = [w['pid'] for w in workers]
    registered = list(map(int, re.findall(r'User\[\d+\]: pid = (\d+), out = 0 ', dump)))
    if len(set(pids)) != len(pids) or pids[0] != result['pid']:
        raise ValueError('进程身份不符')
    if registered != (pids if legacy else pids[1:]):
        raise ValueError('读者登记不符')
    expected = [f'Max Users: {slots}, Num Users: {len(registered)}\n',
                'Data Mode: SHARED\n', 'Lock Mode: NONE\n']
    if not all(field in dump for field in expected):
        raise ValueError('实际配置不符')
    return len(registered)


def validate(row, cpus):
    n, _, slots = parameters(row['case'], row['label'])
    legacy = row['label'] == 'M'
    workers, count = row['workers'], row['messages']
    if [w['cpu'] for w in workers] != cpus[:n + 1] or len(workers) != n + 1:
        raise ValueError('绑核或参与者数量不符')
    if [status for _, status in row['descendants']] != ([0] if legacy else []):
        raise ValueError('broker 回收异常')
    if row['registered'] != n + legacy or row['slots'] != slots:
        raise ValueError('槽数不符')
    check_counts(row, workers, count, legacy)
    check_timing(row)


def check_counts(row, workers, count, legacy):
    if workers[0]['calls'] != count or any(w['calls'] < count for w in workers):
        raise ValueError('传输计数不符')
    if row['samples'] != (count + STRIDE - 1) // STRIDE:
        raise ValueError('延迟采样数不符')
    if row['timed_gets'] != (count + STRIDE // 2) // STRIDE * legacy:
        raise ValueError('生产者自读采样数不符')


def check_timing(row):
    elapsed = max(w['elapsed_ns'] for w in row['workers'][1:])
    for item in [row, *row['workers'][1:]]:
        if not 0 < item['p50_ns'] <= item['p99_ns'] <= elapsed:
            raise ValueError('延迟越界')
    if row['forced'] or row['leftovers'] or row['end_ns'] <= row['start_ns']:
        raise ValueError('进程或共享对象回收异常')


def sample(root, job, mode, cpus):
    key, label, count = job['case'], job['label'], job['messages']
    n, size, slots = parameters(key, label)
    legacy = label == 'M'
    token = secrets.token_hex(12)
    paths = [Path('/dev/shm') / f'spmc_{token}{suffix}' for suffix in ('', '_ctrl')]
    binary = root / ('master' if legacy else 'dev') / 'broadcast'
    args = [str(binary), token, str(n), str(size), str(slots), str(count), mode]
    command = ['taskset', '-c', ','.join(map(str, cpus)), *args]
    meta, stdout = execute(command, paths, 0.5 if mode == 'stall' else TIMEOUT)
    dump, line = stdout.rstrip().rsplit('\n', 1)
    row = dict(json.loads(line), **meta, case=key, label=label, slots=slots, mode=mode)
    if row['messages'] != count:
        raise ValueError('工作量不符')
    row['registered'] = configuration(dump + '\n', row, slots, legacy)
    validate(row, cpus)
    return row


def communicate(proc, timeout, paths):
    timed_out = False
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        proc.kill()
        stdout, stderr = proc.communicate(timeout=3)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2)
        leftovers = [p.name for p in paths if p.exists()]
        for path in paths:
            path.unlink(missing_ok=True)
        statuses, forced = reap()
    return stdout, stderr, timed_out, leftovers, statuses, forced
