import os
from pathlib import Path
import unittest

import matrix
import run


class PlanTest(unittest.TestCase):
    def test_balanced_order(self):
        jobs = matrix.plan({key: 100000 for key in matrix.cases()})
        self.assertEqual(378, len(jobs))
        for key in matrix.cases():
            labels = [job['label'] for job in jobs if job['case'] == key]
            if key.endswith('native'):
                self.assertEqual(['N'] * 6, labels)
                continue
            for pos in range(3):
                self.assertEqual(sorted('AABBMM'), sorted(labels[pos::3]))

    def test_missing_and_duplicate(self):
        jobs = [{'label': 'A'}, {'label': 'B'}]
        with self.assertRaises(ValueError):
            matrix.check_order(jobs, jobs[:-1])
        with self.assertRaises(ValueError):
            matrix.check_order(jobs, [jobs[0], jobs[0]])

    def test_paired_ratios(self):
        self.assertEqual(2, matrix.ratio([1, 20, 300], [1, 10, 150]))
        self.assertEqual(1, matrix.ratio([1, 2, 30], [1, 20, 30]))


@unittest.skipUnless(os.environ.get('SPMC_BIN'), 'set SPMC_BIN to a fresh build')
class ProcessTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(os.environ['SPMC_BIN'])
        cls.cpus = run.setup()

    def sample(self, label, mode):
        job = dict(case='2-64-tight', label=label, messages=4096)
        return run.sample(self.root, job, mode, self.cpus)

    def test_real_broadcast(self):
        for label in 'AM':
            row = self.sample(label, 'check')
            self.assertEqual(3, row['slots'])
            self.assertEqual(2 + (label == 'M'), row['registered'])
            self.assertEqual(3, len(row['workers']))
            self.assertEqual(33, row['samples'])
            self.assertGreater(row['p99_ns'], 0)
            self.assertFalse(row['leftovers'])

    def test_corruption(self):
        for label in 'AM':
            with self.assertRaisesRegex(RuntimeError, 'payload'):
                self.sample(label, 'corrupt')
            self.assertFalse(run.children())

    def test_timeout(self):
        for label in 'AM':
            with self.assertRaisesRegex(RuntimeError, 'timeout'):
                self.sample(label, 'stall')
            self.assertFalse(run.children())

    def test_invalid_configuration(self):
        for key in ('1-64-tight', '2-32-tight', '2-64-unknown'):
            with self.assertRaises(ValueError):
                run.parameters(key, 'A')
        with self.assertRaises(ValueError):
            run.parameters('2-64-native', 'M')


if __name__ == '__main__':
    unittest.main()
