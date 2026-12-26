import argparse
import csv
import json
from pathlib import Path
from statistics import median

import matrix

TARGET = .95
MIN_SECONDS = .75


def verify_pids(row):
    pids = [worker['pid'] for worker in row['workers']]
    if pids[0] != row['pid'] or len(set(pids)) != len(pids):
        raise ValueError('进程身份不符')


def verified_rows(folder):
    plan_file = folder / 'plan.json'
    if matrix.digest(plan_file) != json.loads((folder / 'plan.sha256').read_text()):
        raise ValueError('计划摘要不符')
    plan = json.loads(plan_file.read_text())
    for name, source in [('preflight.jsonl', 'preflight'), ('pilot.jsonl', 'pilot')]:
        if matrix.digest(folder / name) != plan[source]:
            raise ValueError(name)
    if matrix.digest(folder / 'inputs.sha256') != plan['identity']['inputs']:
        raise ValueError('输入摘要不符')
    jobs = matrix.plan(plan['work'])
    if jobs != plan['jobs']:
        raise ValueError('轮序与计划不符')
    rows = matrix.load(folder / 'raw.jsonl')
    matrix.verify(rows, jobs, plan['identity']['cpus'], 'measure')
    for row in rows:
        verify_pids(row)
    return rows


def metrics(row):
    count = row['messages']
    workers = row['workers']
    self_reads = count if row['label'] == 'M' else 0
    extra = row['maintenance_ns'] / row['timed_gets'] if row['timed_gets'] else 0
    finish = [r['elapsed_ns'] for r in workers[1:]]
    rate = matrix.rate(row)
    size = int(row['case'].split('-')[1])
    return dict(msg_s=rate, payload_MiB_s=rate * size / 2**20,
                cpu_ns_msg=sum(w['loop_cpu_ns'] for w in workers) / count,
                task_cpu_ns_msg=row['task_cpu_ns'] / count,
                p50_ns=row['p50_ns'], p99_ns=row['p99_ns'],
                reader_spread_ns=max(finish) - min(finish),
                success_api=sum(w['calls'] for w in workers) + self_reads,
                retries=sum(w['retries'] for w in workers),
                put_retries=workers[0]['retries'], self_get_ns=extra)


def levels(rows):
    values = [metrics(row) for row in rows]
    summary = {field: median(v[field] for v in values) for field in values[0]}
    first = rows[0]
    return dict(case=first['case'], label=first['label'], slots=first['slots'],
                registered=first['registered'], messages=first['messages'],
                min_msg_s=min(v['msg_s'] for v in values), max_msg_s=max(v['msg_s'] for v in values),
                **summary)


def position(a, b):
    if min(a, b) >= TARGET:
        return '线上'
    if max(a, b) < TARGET:
        return '线下'
    return '分歧'


def flags(ratios, control, seconds):
    warnings = []
    if min(ratios) < TARGET <= max(ratios):
        warnings.append('跨线')
    if not .95 <= control <= 1.05:
        warnings.append('位置差')
    if seconds < MIN_SECONDS:
        warnings.append('短样本')
    return warnings


def paired_rates(numerator, denominator):
    return [x / y for x, y in zip(numerator, denominator, strict=True)]


def compare(key, rows):
    rates = {label: [matrix.rate(r) for r in rows if r['label'] == label] for label in 'ABM'}
    a = paired_rates(rates['A'], rates['M'])
    b = paired_rates(rates['B'], rates['M'])
    control = paired_rates(rates['B'], rates['A'])
    seconds = min(matrix.elapsed(r) for r in rows) / 1e9
    a_m, b_m, b_a = median(a), median(b), median(control)
    warnings = flags(a + b, b_a, seconds)
    return dict(case=key, A_M=a_m, B_M=b_m, B_A=b_a,
                min_A_M=min(a), max_A_M=max(a), min_B_M=min(b), max_B_M=max(b),
                min_B_A=min(control), max_B_A=max(control),
                above_A=sum(x >= TARGET for x in a), above_B=sum(x >= TARGET for x in b),
                min_seconds=seconds, position=position(a_m, b_m), review='、'.join(warnings))


def summaries(rows):
    absolute, comparisons = [], []
    for key in matrix.cases():
        group = [row for row in rows if row['case'] == key]
        for label in ('N' if key.endswith('native') else 'MAB'):
            absolute.append(levels([row for row in group if row['label'] == label]))
        if not key.endswith('native'):
            comparisons.append(compare(key, group))
    return absolute, comparisons


def write_csv(path, records):
    with path.open('x', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(records[0]), lineterminator='\n')
        writer.writeheader()
        writer.writerows(records)


def table(absolute, comparisons):
    yield '# 跨进程广播逐项结果\n'
    yield '每个配置为读者数、消息字节数和槽位类型。tight 为读者数加一，sparse 为 64，native 为读者数。'
    yield 'M 为旧 master，A 和 B 为同一 dev 的两个位置，N 为 dev 原生紧凑配置。\n'
    yield '## 共同配置与 95% 参考线\n'
    yield '先逐轮相除再取中位数。线上含等号。复核标记保留逐轮跨线、同库位置差或短样本。各标签有六轮。\n'
    yield '| 配置 | A/M | B/M | B/A | A、B 达线轮数 | 中位数 | 复核 |'
    yield '|---|---:|---:|---:|---:|---|---|'
    for r in comparisons:
        yield (f"| {r['case']} | {r['A_M']:.2%} | {r['B_M']:.2%} | {r['B_A']:.2%} | "
               f"{r['above_A']}、{r['above_B']} | {r['position']} | {r['review'] or '—'} |")
    yield '\n## 六轮绝对值中位数\n'
    yield '速率单位为百万条广播每秒，CPU 为工作进程合计 ns/条，延迟为逐条最晚读者的 µs。'
    yield '自读为旧版采样读调用均值的六轮中位数，单位 ns。N 无公平旧版分母。\n'
    yield '| 配置 | 标签 | 速率 | CPU | p50 | p99 | 自读 |'
    yield '|---|---|---:|---:|---:|---:|---:|'
    for r in absolute:
        own = f"{r['self_get_ns']:.1f}" if r['label'] == 'M' else '—'
        yield (f"| {r['case']} | {r['label']} | {r['msg_s'] / 1e6:.3f} | {r['cpu_ns_msg']:.1f} | "
               f"{r['p50_ns'] / 1000:.2f} | {r['p99_ns'] / 1000:.2f} | {own} |")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('folder', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    rows = verified_rows(args.folder)
    absolute, comparisons = summaries(rows)
    write_csv(args.output / 'levels.csv', absolute)
    write_csv(args.output / 'comparisons.csv', comparisons)
    with (args.output / 'results.md').open('x') as stream:
        print(*table(absolute, comparisons), sep='\n', file=stream)


if __name__ == '__main__':
    main()
