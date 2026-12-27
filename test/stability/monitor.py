"""Read-only resource sampling for a running P3 supervisor."""

import argparse
import json
from pathlib import Path
import re
from statistics import median
import sys
import time

PROC = Path('/proc')
SHM = Path('/dev/shm')
WORKERS = 3
STOP_SECONDS = 5
WINDOW = 3
LOG_TAIL = 4096
PROGRESS = re.compile(rb'elapsed_ms=\d+ messages=\d+ rejoins=(\d+)\n')


def identify(pid, *, include_zombie=False):
    try:
        fields = (PROC / str(pid) / 'stat').read_bytes().split()
    except (FileNotFoundError, ProcessLookupError):
        return None
    if len(fields) < 22 or fields[1] != b'(ufifo_soak)' or (fields[2] == b'Z' and not include_zombie):
        return None
    return int(fields[21])


def group(pid):
    started = identify(pid)
    folder = PROC / str(pid) / 'task' / str(pid)
    if started is None or not (folder / 'children').exists():
        raise ValueError('expected a running ufifo_soak supervisor')
    children = [int(item) for item in (folder / 'children').read_bytes().split()]
    members = {child: identify(child) for child in children}
    if len(members) != WORKERS or None in members.values():
        raise ValueError('expected three active ufifo_soak workers')
    return {pid: started, **members}


def metrics(pid, started):
    folder = PROC / str(pid)
    status = (folder / 'status').read_bytes().splitlines()
    values = {line.split(b':')[0]: line.split()[1] for line in status
              if line.startswith((b'VmRSS:', b'RssAnon:', b'Threads:'))}
    fds = len(list((folder / 'fd').iterdir()))
    if identify(pid) != started or len(values) != 3:
        raise ValueError('participant changed during sample')
    return dict(fds=fds, rss_kib=int(values[b'VmRSS']), anon_kib=int(values[b'RssAnon']),
                threads=int(values[b'Threads']))


def progress(log, service=False):
    with log.open('rb') as stream:
        stream.seek(max(0, stream.seek(0, 2) - LOG_TAIL))
        lines = stream.read(LOG_TAIL).splitlines(keepends=True)
    for index in reversed(range(len(lines))):
        if lines[index].startswith(b'start='):
            break
        match = PROGRESS.fullmatch(lines[index])
        if match:
            tail = b''.join(lines[index + 1:])
            passed = re.fullmatch(rb'mode=broadcast result=passed\n(end=\S+ duration=\d+ exit=0\n)?', tail)
            return int(match[1]), passed is not None and (not service or passed[1] is not None)
    raise ValueError('missing complete P3 progress record')


def objects(pid):
    pattern = re.compile(rf'ufifo_soak_{pid}_[0-9a-f]{{16}}')
    return sum(bool(pattern.fullmatch(item.name)) for item in SHM.iterdir())


def change(values):
    delta = None
    if len(values) >= 2 * WINDOW:
        delta = median(values[-WINDOW:]) - median(values[:WINDOW])
    return dict(delta=values[-1] - values[0], peak=max(values), median_delta=delta)


def changes(samples):
    return {pid: {key: change([sample[pid][key] for sample in samples]) for key in record}
            for pid, record in samples[0].items()}


def verify_exit(members, remaining, passed):
    if any(identify(pid, include_zombie=True) == start for pid, start in members.items()):
        raise ValueError('participants remain after supervisor exit')
    if remaining:
        raise ValueError('shared memory remains after supervisor exit')
    if not passed:
        raise ValueError('missing final P3 success record')


def emit(**record):
    print(json.dumps(dict(timestamp=int(time.time()), **record)), flush=True)


def sample(members):
    if group(next(iter(members))) != members:
        raise ValueError('participant set changed')
    return {pid: metrics(pid, started) for pid, started in members.items()}


def initial_progress(pid, log):
    if not log.samefile(PROC / str(pid) / 'fd/1'):
        raise ValueError('expected log receiving supervisor stdout')
    first, completed = progress(log)
    if completed:
        raise ValueError('wait for a progress record from the current run')
    return first


def stopped(pid, started):
    for _ in range(WORKERS * STOP_SECONDS):
        if identify(pid) != started:
            return True
        time.sleep(1)
    return identify(pid) != started


def final_progress(log, service):
    count, passed = progress(log, service)
    if service and not passed:
        for _ in range(STOP_SECONDS):
            time.sleep(1)
            count, passed = progress(log, True)
            if passed:
                break
    return count, passed


def observe(pid, log, interval, service=False):
    members = group(pid)
    first = initial_progress(pid, log)
    last = first
    samples = []
    while identify(pid) == members[pid]:
        try:
            stats = sample(members)
        except (FileNotFoundError, ProcessLookupError, ValueError):
            # Workers normally exit just before the supervisor.
            if not stopped(pid, members[pid]):
                raise
            break
        count = objects(pid)
        current, _ = progress(log)
        if current < last:
            raise ValueError('P3 progress reset')
        last = current
        samples.append(stats)
        emit(event='sample', pid=pid, rejoins=last, objects=count, processes=stats)
        time.sleep(interval)

    final, passed = final_progress(log, service)
    remaining = objects(pid)
    if not samples or final < last:
        raise ValueError('incomplete sampling window')
    verify_exit({child: start for child, start in members.items() if child != pid}, remaining, passed)
    emit(event='end', pid=pid, samples=len(samples), objects=remaining, rejoins_delta=final - first,
         final_rejoins=final, changes=changes(samples))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pid', type=int)
    parser.add_argument('log', type=Path)
    parser.add_argument('--interval', type=int, default=60)
    parser.add_argument('--service', action='store_true', help='require the wrapper exit record')
    args = parser.parse_args()
    if args.pid <= 0 or not 1 <= args.interval <= 3600 or not args.log.is_file():
        parser.error('expected positive PID, regular log and interval of 1 to 3600 seconds')
    try:
        observe(args.pid, args.log, args.interval, args.service)
    except (OSError, ValueError) as exc:
        reason = exc.strerror if isinstance(exc, OSError) else str(exc)
        print(json.dumps(dict(event='error', pid=args.pid, reason=reason)), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
