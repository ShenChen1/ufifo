import argparse
import ctypes
from collections import defaultdict
import json
import os
from pathlib import Path
import platform
import re
import secrets
import subprocess

import matrix
import report
import run

CHECK_MESSAGES = 8195
DEFAULT_MESSAGES = 262144
MAX_ROUNDS = 20


def positive(value, maximum):
    if not re.fullmatch('[0-9]+', value) or len(value) > len(str(maximum)) or not 1 <= int(value) <= maximum:
        raise argparse.ArgumentTypeError(f'请输入 1 到 {maximum} 的整数')
    return int(value)


def parse_args(argv):
    parser = argparse.ArgumentParser(description='当前构建的跨进程 SHARED/NONE 逐条广播', allow_abbrev=False)
    parser.add_argument('build', type=Path, help='已构建 ufifo_spmc 的 CMake 目录')
    parser.add_argument('--full', action='store_true', help='测量全部 18 组，默认 2 名读者、64 B、2 槽')
    parser.add_argument('--rounds', type=lambda n: positive(n, MAX_ROUNDS), default=3, help='计时轮数，默认 3')
    parser.add_argument('--messages', type=lambda n: positive(n, matrix.MAX_WORK), default=DEFAULT_MESSAGES,
                        help=f'每组每轮消息数，默认 {DEFAULT_MESSAGES}')
    parser.add_argument('--output', type=Path, help='保存预检、计时原始记录与汇总的新 JSON 文件')
    args = parser.parse_args(argv)
    if args.output and (args.output.exists() or args.output.is_symlink() or not args.output.parent.is_dir()):
        parser.error('输出文件必须是已有目录下的新路径')
    return args


def plan(args):
    keys = [k for k in matrix.cases() if not k.endswith('-tight')] if args.full else ['2-64-native']
    jobs = []
    for index in range(args.rounds + 1):
        for key in keys if index % 2 else reversed(keys):
            jobs.append(dict(case=key, label='N' if key.endswith('-native') else 'A', round=index,
                             messages=args.messages if index else CHECK_MESSAGES,
                             mode='measure' if index else 'check'))
    return jobs


def setup(readers):
    if ctypes.CDLL(None, use_errno=True).prctl(run.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0):
        raise OSError(ctypes.get_errno(), '无法接管本次测试的子进程')
    cores = {}
    for cpu in sorted(os.sched_getaffinity(0)):
        siblings = Path(f'/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list')
        cores.setdefault(siblings.read_text().strip(), cpu)
    cpus = list(cores.values())
    if len(cpus) < readers + 2:
        raise RuntimeError(f'写者、读者和采集器需至少 {readers + 2} 个物理核，目前可用 {len(cpus)} 个')
    os.sched_setaffinity(0, [cpus[-1]])
    return cpus[:readers + 1]


def inputs(driver, library):
    if not driver.is_file() or not os.access(driver, os.X_OK):
        raise ValueError(f'请先构建 ufifo_spmc，找不到可执行文件 {driver}')
    linked = subprocess.run(['ldd', driver], env={'PATH': '/usr/bin:/bin'}, text=True,
                            capture_output=True, check=True, timeout=5)
    match = re.search(r'libufifo\.so(?:\.\d+)* => (.+) \(0x[\da-f]+\)', linked.stdout)
    if not match or not library.samefile(match[1]):
        raise ValueError(f'驱动没有链接指定构建目录的库 {library}')
    return dict(driver_sha256=matrix.digest(driver), library_sha256=matrix.digest(library))


def sample(driver, job, cpus):
    readers, size, slots = run.parameters(job['case'], job['label'])
    token = secrets.token_hex(12)
    cmd = ['taskset', '-c', ','.join(map(str, cpus)), str(driver), token,
           str(readers), str(size), str(slots), str(job['messages']), job['mode']]
    timeout = 0.5 if job['mode'] == 'stall' else run.TIMEOUT
    meta, stdout = run.execute(cmd, [Path('/dev/shm') / f'spmc_{token}'], timeout)
    dump, line = stdout.rstrip().rsplit('\n', 1)
    version = re.search(r'^Lib Version: (.+)$', dump, re.MULTILINE)
    if not version:
        raise ValueError('无法确认本轮动态库版本')
    data = json.loads(line)
    if not isinstance(data, dict) or data.get('messages') != job['messages']:
        raise ValueError('实际发送条数与计划不符')
    row = {**data, **job, **meta, 'slots': slots, 'lib_version': version[1]}
    try:
        row['registered'] = run.configuration(dump + '\n', row, slots, False)
        run.validate(row, cpus)
    except (KeyError, IndexError, TypeError) as error:
        raise ValueError(f'驱动记录格式错误，{error}') from error
    return row


def summaries(rows):
    groups = defaultdict(list)
    for row in rows:
        if row['mode'] == 'measure':
            groups[row['case']].append(row)
    result = []
    for group in groups.values():
        level = report.levels(group)
        level['spread_pct'] = 100 * (level['max_msg_s'] - level['min_msg_s']) / level['msg_s']
        level['min_worker_cpu_pct'] = min(100 * w['loop_cpu_ns'] / w['elapsed_ns']
                                          for row in group for w in row['workers'])
        result.append(level)
    return result


def collect(args):
    root = args.build.resolve()
    driver, library = root / 'bin/ufifo_spmc', root / 'lib/libufifo.so'
    identity = inputs(driver, library)
    cpus = setup(8 if args.full else 2)
    jobs = plan(args)
    rows = []
    for job in jobs:
        try:
            rows.append(sample(driver, job, cpus))
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            raise RuntimeError(f"{job['case']} {job['mode']} 第 {job['round']} 轮，{error}") from error
    matrix.check_order(jobs, rows)
    if inputs(driver, library) != identity or len({r['lib_version'] for r in rows}) != 1:
        raise ValueError('采集过程中驱动或库发生变化')
    return dict(**identity, lib_version=rows[0]['lib_version'], cpus=cpus,
                collector=sorted(os.sched_getaffinity(0)), kernel=platform.release(),
                machine=platform.machine(), rounds=args.rounds, messages=args.messages,
                stride=run.STRIDE, raw=rows, summary=summaries(rows))


def main(argv=None):
    args = parse_args(argv)
    try:
        result = collect(args)
        if args.output:
            matrix.write(args.output, result)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        raise SystemExit(f'广播测量失败，{error}') from error
    print(f"{result['lib_version']}  {args.rounds} 轮中位数，每轮 {args.messages} 条")
    print('读者-字节-布局       槽数     广播条/秒     CPU ns/条   最晚读者 p99 µs   吞吐极差/中位数   最低 CPU 占比')
    for row in result['summary']:
        print(f"{row['case']:<19} {row['slots']:>4} {row['msg_s']:>14.0f}"
              f" {row['cpu_ns_msg']:>12.1f} {row['p99_ns'] / 1000:>15.2f}"
              f" {row['spread_pct']:>15.1f}% {row['min_worker_cpu_pct']:>14.1f}%")


if __name__ == '__main__':
    main()
