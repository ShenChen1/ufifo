import os
from pathlib import Path
import secrets
import subprocess
import unittest


@unittest.skipUnless(os.environ.get('SPMC_BIN'), 'set SPMC_BIN to a fresh build')
class DriverArgumentsTest(unittest.TestCase):
    def check_invalid(self, variant, args, error):
        executable = Path(os.environ['SPMC_BIN']) / variant / 'broadcast'
        token = secrets.token_hex(12)
        command = [executable, token, *args, 'check']
        result = subprocess.run(command, capture_output=True, text=True, timeout=3)
        self.assertEqual(1, result.returncode)
        self.assertIn(error, result.stderr)
        self.assertFalse((Path('/dev/shm') / f'spmc_{token}').exists())

    def test_legacy_requires_extra_slot(self):
        self.check_invalid('master', ['2', '64', '2', '1'], 'configuration out of range')

    def test_bad_limits(self):
        for variant in ('dev', 'master'):
            self.check_invalid(variant, ['2', '64', '4', '500'], 'slot count')
            self.check_invalid(variant, ['4', '64', '5', '16000001'], 'configuration out of range')
            self.check_invalid(variant, ['2', '64', '3', '-1'], 'invalid number')


if __name__ == '__main__':
    unittest.main()
