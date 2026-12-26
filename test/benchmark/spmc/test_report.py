import unittest

import report


def observation(count, elapsed, legacy=False):
    workers = [dict(calls=count, elapsed_ns=duration, loop_cpu_ns=duration, retries=1)
               for duration in (elapsed + 1, elapsed // 2, elapsed)]
    return dict(case='2-64-tight', label='M' if legacy else 'A', workers=workers,
                messages=count, maintenance_ns=42 if legacy else 0, timed_gets=int(legacy),
                task_cpu_ns=elapsed * 4, p50_ns=25, p99_ns=100)


class ReportingTest(unittest.TestCase):
    def test_denominator_is_last_reader(self):
        actual = report.metrics(observation(100, 1000))
        self.assertEqual(1e8, actual['msg_s'])
        self.assertEqual(300, actual['success_api'])
        self.assertEqual(25.01, actual['cpu_ns_msg'])
        self.assertEqual(40, actual['task_cpu_ns_msg'])
        self.assertEqual(500, actual['reader_spread_ns'])
        self.assertEqual(3, actual['retries'])

    def test_extra_get_does_not_increase_rate(self):
        actual = report.metrics(observation(100, 1000, True))
        self.assertEqual(1e8, actual['msg_s'])
        self.assertEqual(400, actual['success_api'])
        self.assertEqual(42, actual['self_get_ns'])

    def test_flags(self):
        self.assertEqual('分歧', report.position(.94, .95))
        self.assertEqual('线上', report.position(.95, .96))
        self.assertEqual('线下', report.position(.92, .94))
        self.assertEqual([], report.flags([.96, 1.0], 1.01, 1))
        self.assertEqual(['跨线', '位置差', '短样本'], report.flags([.94, .96], 1.1, .6))

    def test_standalone_report_does_not_require_an_external_adr(self):
        self.assertNotIn('(ADR.md)', '\n'.join(report.table([], [])))

    def test_extremes_use_paired_rounds(self):
        rows = []
        for label, timings in {'M': [1000, 2000], 'A': [500, 4000], 'B': [1000, 1000]}.items():
            for elapsed in timings:
                row = observation(100, elapsed, label == 'M')
                row['label'] = label
                rows.append(row)
        result = report.compare('2-64-tight', rows)
        self.assertEqual((0.5, 4), (result['min_B_A'], result['max_B_A']))
        self.assertEqual((1, 2), (result['above_A'], result['above_B']))
        with self.assertRaises(ValueError):
            report.compare('2-64-tight', rows[:-1])

    def test_bad_reader_pid(self):
        row = observation(100, 1000)
        row['pid'] = 1
        for worker in row['workers']:
            worker['pid'] = 1
        with self.assertRaises(ValueError):
            report.verify_pids(row)


if __name__ == '__main__':
    unittest.main()
