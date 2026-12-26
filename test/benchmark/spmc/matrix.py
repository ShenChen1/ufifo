import argparse
import hashlib
from itertools import permutations, product
import json
import os
from pathlib import Path
import platform
from statistics import median
import subprocess

import run

ROOT = Path(__file__).resolve().parent
ROUNDS = tuple(permutations('ABM'))
PILOT = 65536
MIN_WORK = 131072
MAX_WORK = 16000000


def cases():
    return [f'{r}-{size}-{layout}' for r, size, layout in
            product((2, 4, 8), (64, 1024, 4096), ('tight', 'sparse', 'native'))]


def plan(work):
    jobs = []
    for index, order in enumerate(ROUNDS):
        keys = cases()
        offset = index * 5
        keys = keys[offset:] + keys[:offset]
        if index % 2:
            keys.reverse()
        for key in keys:
            for label in ('N' if key.endswith('native') else order):
                jobs.append(dict(case=key, label=label, messages=work[key], round=index + 1))
    return jobs


def preliminary(check):
    for key in cases():
        labels = 'N' if key.endswith('native') else ('AM' if check else 'AMB')
        for label in labels:
            yield dict(case=key, label=label, messages=8192 if check else PILOT, round=0)


def check_order(jobs, rows):
    if len(jobs) != len(rows):
        raise ValueError('缺轮或多余样本')
    for job, row in zip(jobs, rows):
        if any(row[k] != value for k, value in job.items()):
            raise ValueError(f'顺序或工作量不符 {job}')


def ratio(left, right):
    return median(a / b for a, b in zip(left, right, strict=True))


def elapsed(row):
    return max(worker['elapsed_ns'] for worker in row['workers'][1:])


def rate(row):
    return row['messages'] * 1e9 / elapsed(row)


def load(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def write(path, value):
    with path.open('x') as stream:
        print(json.dumps(value, ensure_ascii=False, sort_keys=True), file=stream)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def identity(out, cpus):
    subprocess.run(['sha256sum', '--quiet', '-c', 'inputs.sha256'], cwd=ROOT, check=True)
    return dict(inputs=digest(ROOT / 'inputs.sha256'), cpus=cpus,
                collector=sorted(os.sched_getaffinity(0)), kernel=platform.release(),
                machine=platform.machine(), host=digest(out / 'cpu.txt'))


def collect(out, stage, jobs, cpus):
    mode = 'check' if stage == 'preflight' else 'measure'
    with (out / f'{stage}.jsonl').open('x') as stream:
        for index, job in enumerate(jobs, 1):
            try:
                row = run.sample(ROOT, job, mode, cpus)
            except (ValueError, RuntimeError, OSError, subprocess.TimeoutExpired) as error:
                write(out / f'{stage}-failure.json', dict(job=job, error=str(error)))
                raise
            print(json.dumps(dict(row, round=job['round']), separators=(',', ':')), file=stream, flush=True)
            if index % 18 == 0:
                print(stage, index, job['case'], flush=True)


def verify(rows, jobs, cpus, mode):
    check_order(jobs, rows)
    previous = 0
    for row in rows:
        run.validate(row, cpus)
        if row['start_ns'] < previous or row['mode'] != mode:
            raise ValueError('重叠采集或错误模式')
        previous = row['end_ns']


def calibration(out, cpus):
    preflight = load(out / 'preflight.jsonl')
    pilot = load(out / 'pilot.jsonl')
    verify(preflight, list(preliminary(True)), cpus, 'check')
    verify(pilot, list(preliminary(False)), cpus, 'measure')
    rates = {key: {r['label']: rate(r) for r in pilot if r['case'] == key} for key in cases()}
    noise = [abs(r['B'] / r['A'] - 1) for r in rates.values() if 'A' in r]
    print('pilot absolute B/A drift (median, max)', median(noise), max(noise))
    print('pilot rates', json.dumps(rates, indent=2))
    return rates


def freeze(out, cpus, target):
    if not 0.1 <= target <= 5:
        raise ValueError('校准秒数越界')
    rates = calibration(out, cpus)
    work = {key: max(MIN_WORK, min(MAX_WORK, round(max(values.values()) * target)))
            for key, values in rates.items()}
    for key in cases():
        if key.endswith('native'):
            tight = key.replace('native', 'tight')
            work[tight] = work[key] = max(work[tight], work[key])
    frozen = dict(target=target, work=work, identity=identity(out, cpus),
                  preflight=digest(out / 'preflight.jsonl'), pilot=digest(out / 'pilot.jsonl'),
                  jobs=plan(work))
    write(out / 'plan.json', frozen)
    write(out / 'plan.sha256', digest(out / 'plan.json'))


def frozen_plan(out, cpus):
    frozen = json.loads((out / 'plan.json').read_text())
    if digest(out / 'plan.json') != json.loads((out / 'plan.sha256').read_text()):
        raise ValueError('冻结计划发生变化')
    if identity(out, cpus) != frozen['identity'] or plan(frozen['work']) != frozen['jobs']:
        raise ValueError('输入、轮序或环境不符')
    for stage in ('preflight', 'pilot'):
        if digest(out / f'{stage}.jsonl') != frozen[stage]:
            raise ValueError('预检或校准数据已变化')
    return frozen['jobs']


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('stage', choices=['prepare', 'freeze', 'collect'])
    parser.add_argument('out', type=Path)
    parser.add_argument('--seconds', type=float, default=0)
    args = parser.parse_args()
    out = args.out.resolve()
    cpus = run.setup()
    if args.stage == 'prepare':
        with (out / 'cpu.txt').open('x') as stream:
            subprocess.run(['lscpu', '-e=CPU,NODE,SOCKET,CORE,ONLINE'], stdout=stream, check=True)
        write(out / 'environment.json', identity(out, cpus))
        collect(out, 'preflight', preliminary(True), cpus)
        collect(out, 'pilot', preliminary(False), cpus)
        calibration(out, cpus)
        return
    if identity(out, cpus) != json.loads((out / 'environment.json').read_text()):
        raise ValueError('与预检环境不符')
    if args.stage == 'freeze':
        freeze(out, cpus, args.seconds)
        return
    collect(out, 'raw', frozen_plan(out, cpus), cpus)
    verify(load(out / 'raw.jsonl'), frozen_plan(out, cpus), cpus, 'measure')


if __name__ == '__main__':
    main()
