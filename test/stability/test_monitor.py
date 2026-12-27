import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import monitor


class MonitorTest(unittest.TestCase):
    def setUp(self):
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        self.log = self.root / 'run.log'
        self.log.write_text('elapsed_ms=60001 messages=10240 rejoins=10\n')
        self.shm = self.root / 'ufifo_soak_20_0123456789abcdef'
        self.shm.touch()
        (self.root / 'ufifo_soak_201_0123456789abcdef').touch()
        for pid in range(20, 24):
            self.process(pid)
        with_children = self.root / '20/task/20/children'
        with_children.parent.mkdir(parents=True)
        with_children.write_text('21 22 23 ')
        self.patch_paths = patch.multiple(monitor, PROC=self.root, SHM=self.root)
        self.patch_paths.start()
        self.addCleanup(self.patch_paths.stop)

    def process(self, pid):
        folder = self.root / str(pid)
        (folder / 'fd').mkdir(parents=True)
        (folder / 'fd/1').symlink_to(self.log)
        self.stat(pid)
        (folder / 'status').write_text('Threads:\t1\nVmRSS:\t200 kB\nRssAnon:\t50 kB\n')

    def stat(self, pid, start=100):
        fields = [str(pid), '(ufifo_soak)', 'S', '20'] + ['0'] * 17 + [str(start)]
        (self.root / str(pid) / 'stat').write_text(' '.join(fields))

    def test_growth_and_cleanup(self):
        def advance(_):
            if (self.root / '21/fd/2').exists():
                for pid in range(20, 24):
                    (self.root / str(pid) / 'stat').unlink()
                self.shm.unlink()
                with self.log.open('a') as out:
                    out.write('mode=broadcast result=passed\n')
            else:
                (self.root / '21/fd/2').touch()
                self.log.write_text('elapsed_ms=120000 messages=20480 rejoins=20\n')

        data = io.StringIO()
        with patch.object(monitor.time, 'sleep', advance), redirect_stdout(data):
            monitor.observe(20, self.log, 60)
        first, second, end = map(json.loads, data.getvalue().splitlines())
        self.assertEqual(1, first['objects'])
        self.assertEqual(200, first['processes']['21']['rss_kib'])
        self.assertEqual(2, second['processes']['21']['fds'])
        self.assertEqual(10, end['rejoins_delta'])
        self.assertEqual(1, end['changes']['21']['fds']['delta'])
        self.assertEqual(0, end['objects'])

    def test_wrong_supervisor(self):
        with self.assertRaises(ValueError):
            monitor.observe(21, self.log, 60)

    def test_wrong_log(self):
        wrong = self.root / 'another.log'
        wrong.write_bytes(self.log.read_bytes())
        with patch.object(monitor.time, 'sleep', side_effect=AssertionError):
            with self.assertRaisesRegex(ValueError, 'stdout'):
                monitor.observe(20, wrong, 60)

    def test_previous_run_is_not_accepted(self):
        with self.log.open('a') as out:
            out.write('mode=broadcast result=passed\n')
        with patch.object(monitor.time, 'sleep', side_effect=AssertionError):
            with self.assertRaisesRegex(ValueError, 'current'):
                monitor.observe(20, self.log, 60)

    def test_reused_pid_is_not_sampled(self):
        event = monitor.identify(21)
        self.stat(21, start=101)
        self.assertNotEqual(event, monitor.identify(21))
        with self.assertRaises(ValueError):
            monitor.metrics(21, event)

    def test_incomplete_log_record(self):
        with self.log.open('a') as out:
            out.write('elapsed_ms=120000 messages=20480 rejoins=2')
        self.assertEqual(10, monitor.progress(self.log)[0])

    def test_service_appends_exit_record(self):
        prefix = self.log.read_text() + 'mode=broadcast result=passed\n'
        self.log.write_text(prefix + 'end=timestamp duration=86400 exit=0\n')
        self.assertEqual((10, True), monitor.progress(self.log))
        self.log.write_text(prefix + 'end=timestamp duration=86400 exit=1\n')
        self.assertEqual((10, False), monitor.progress(self.log))

    def test_new_phase_needs_new_progress(self):
        with self.log.open('a') as out:
            out.write('mode=broadcast result=passed\nend=timestamp duration=3600 exit=0\n')
            out.write('ufifo_soak: OK\nstart=timestamp duration=86400\n')
        with self.assertRaises(ValueError):
            monitor.progress(self.log)

    def test_service_waits_for_wrapper(self):
        prefix = self.log.read_text() + 'mode=broadcast result=passed\n'
        self.log.write_text(prefix)
        with patch.object(monitor.time, 'sleep', lambda _: None):
            self.assertEqual((10, False), monitor.final_progress(self.log, True))
        with patch.object(monitor.time, 'sleep', lambda _: self.log.write_text(
                prefix + 'end=timestamp duration=86400 exit=0\n')):
            self.assertEqual((10, True), monitor.final_progress(self.log, True))

    def test_shutdown_waits_for_workers(self):
        with patch.object(monitor, 'identify', side_effect=[100, 100, None]), \
                patch.object(monitor.time, 'sleep'):
            self.assertTrue(monitor.stopped(20, 100))

    def test_extra_child_fails(self):
        members = monitor.group(20)
        (self.root / '20/task/20/children').write_text('21 22 23 24 ')
        with self.assertRaises(ValueError):
            monitor.sample(members)

    def test_leftovers_and_failed_runs_are_rejected(self):
        with self.assertRaises(ValueError):
            monitor.verify_exit({21: monitor.identify(21)}, 0, True)
        with self.assertRaises(ValueError):
            monitor.verify_exit({}, 1, True)
        with self.assertRaises(ValueError):
            monitor.verify_exit({}, 0, False)

    def test_zombie_is_a_remaining_worker(self):
        stat = self.root / '21/stat'
        stat.write_text(stat.read_text().replace(' S ', ' Z '))
        self.assertIsNone(monitor.identify(21))
        with self.assertRaises(ValueError):
            monitor.verify_exit({21: 100}, 0, True)

    def test_single_spike_is_not_sustained_growth(self):
        self.assertEqual(0, monitor.change([1, 1, 1, 8, 1, 1, 1])['median_delta'])
        self.assertEqual(2, monitor.change([1, 1, 1, 2, 3, 3, 3])['median_delta'])
        self.assertIsNone(monitor.change([1, 2])['median_delta'])
