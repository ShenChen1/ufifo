import contextlib
import io
import json
import os
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import patch

import current
import run


class CurrentTest(unittest.TestCase):
    def test_default_plan(self):
        jobs = current.plan(current.parse_args(['build']))
        self.assertEqual(['check', 'measure', 'measure', 'measure'], [j['mode'] for j in jobs])
        self.assertEqual({'2-64-native'}, {j['case'] for j in jobs})
        self.assertEqual([8195, 262144, 262144, 262144], [j['messages'] for j in jobs])

    def test_full_plan(self):
        full = current.plan(current.parse_args(['build', '--full', '--rounds', '2', '--messages', '128']))
        self.assertEqual(54, len(full))
        self.assertEqual({'check'}, {j['mode'] for j in full[:18]})
        self.assertEqual({128}, {j['messages'] for j in full[18:]})
        for index in range(3):
            cases = [run.parameters(j['case'], j['label']) for j in full if j['round'] == index]
            self.assertCountEqual(cases, [(r, s, u) for r in (2, 4, 8)
                                          for s in (64, 1024, 4096) for u in (r, 64)])

    def test_arguments_fail_before_launch(self):
        with patch.object(current, 'collect') as collect, contextlib.redirect_stderr(io.StringIO()):
            for arg in ('--rounds=0', '--rounds=21', '--messages=16000001', '--messages=-1',
                        '--messages=1.5', '--messages=0', '--rounds=+2', '--mess=5'):
                with self.subTest(arg=arg), self.assertRaises(SystemExit):
                    current.main(['build', arg])
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp, 'out.json')
                path.write_text('existing')
                with self.assertRaises(SystemExit):
                    current.main(['build', '--output', str(path)])
                self.assertEqual('existing', path.read_text())
            collect.assert_not_called()

    def test_missing_message_count_is_not_replaced_by_the_plan(self):
        job = current.plan(current.parse_args(['build']))[0]
        output = 'Lib Version: v2.0.0\n{}\n'
        with patch.object(run, 'execute', return_value=({}, output)):
            with self.assertRaisesRegex(ValueError, '发送条数'):
                current.sample('driver', job, [0, 1, 2])

    def test_rejects_changed_build(self):
        args = current.parse_args(['build'])
        rows = [dict(job, lib_version='v2.0.0') for job in current.plan(args)]
        with patch.object(current, 'inputs', side_effect=[{'library_sha256': 'old'}, {'library_sha256': 'new'}]), \
                patch.object(current, 'setup'), patch.object(current, 'sample', side_effect=rows):
            with self.assertRaisesRegex(ValueError, '发生变化'):
                current.collect(args)

    def test_preflight_failure_identifies_case_and_stops_before_timing(self):
        args = current.parse_args(['build'])
        with patch.object(current, 'inputs'), patch.object(current, 'setup'), \
                patch.object(current, 'sample', side_effect=RuntimeError('timeout')) as launch:
            with self.assertRaisesRegex(RuntimeError, '2-64-native.*check.*0.*timeout'):
                current.collect(args)
            launch.assert_called_once()

    def test_output_excludes_preflight_from_summary(self):
        args = current.parse_args(['build', '--rounds', '1', '--messages', '127'])
        jobs = current.plan(args)
        raw = []
        for job in jobs:
            workers = [dict(calls=job['messages'], elapsed_ns=t, loop_cpu_ns=127, retries=0)
                       for t in (10000, 500, 1000)]
            row = dict(job, slots=2, registered=2, task_cpu_ns=500, workers=workers,
                       p50_ns=50, p99_ns=70, maintenance_ns=0, timed_gets=0)
            raw.append(row)
        summary = current.summaries(raw)
        self.assertEqual(1, len(summary))
        self.assertEqual(127000000, summary[0]['msg_s'])
        self.assertEqual(3, summary[0]['cpu_ns_msg'])
        self.assertEqual(0, summary[0]['spread_pct'])
        self.assertAlmostEqual(1.27, summary[0]['min_worker_cpu_pct'])
        with tempfile.TemporaryDirectory() as tmp, patch.object(current, 'collect') as collect:
            path = Path(tmp, 'out.json')
            collect.return_value = dict(raw=raw, summary=summary, lib_version='v2.0.0')
            with contextlib.redirect_stdout(io.StringIO()):
                current.main(['build', '--output', str(path)])
            self.assertEqual(collect.return_value, json.loads(path.read_text()))


@unittest.skipUnless(os.environ.get('UFIFO_SPMC_BUILD'), '需设置 UFIFO_SPMC_BUILD')
class ProcessTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.addClassCleanup(os.sched_setaffinity, 0, os.sched_getaffinity(0))
        cls.cpus = current.setup(2)
        cls.driver = Path(os.environ['UFIFO_SPMC_BUILD']).resolve() / 'bin/ufifo_spmc'

    def exercise(self, mode):
        token = secrets.token_hex(12)
        job = dict(case='2-64-native', label='N', mode=mode, messages=64, round=0)
        try:
            with patch.object(current.secrets, 'token_hex', return_value=token):
                return current.sample(self.driver, job, self.cpus)
        finally:
            self.assertFalse(run.children())
            self.assertFalse((Path('/dev/shm') / f'spmc_{token}').exists())

    def test_check(self):
        row = self.exercise('check')
        self.assertEqual(2, row['registered'])
        self.assertEqual([64, 64, 64], [w['calls'] for w in row['workers']])

    def test_corrupt(self):
        with self.assertRaisesRegex(RuntimeError, 'payload'):
            self.exercise('corrupt')

    def test_stall(self):
        with self.assertRaisesRegex(RuntimeError, 'timeout'):
            self.exercise('stall')


if __name__ == '__main__':
    unittest.main()
