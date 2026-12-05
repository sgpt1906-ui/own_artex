import subprocess
import unittest
from unittest.mock import patch

import android_fixture_test as fixture


class SnapshotTests(unittest.TestCase):
    def test_console_ack_required(self):
        for reply in (b'KO: snapshot missing\r\n', b'', b'OK\nKO: failure\n'):
            with self.subTest(reply=reply), patch.object(fixture, 'command', return_value=reply):
                with self.assertRaises(RuntimeError):
                    fixture.emulator_snapshot('load', 'fixture')
        with patch.object(fixture, 'command', return_value=b'OK\r\n') as command:
            fixture.emulator_snapshot('save', 'fixture')
            command.assert_called_once()

    def test_ambiguous_load_is_not_retried(self):
        with patch.object(fixture, 'command', side_effect=subprocess.TimeoutExpired('adb', 180)) as command:
            with self.assertRaises(subprocess.TimeoutExpired):
                fixture.emulator_snapshot('load', 'fixture')
            command.assert_called_once()

    def test_ready_requires_boot_and_package_service(self):
        with patch.object(fixture, 'command', side_effect=[b'1\n', b'package:/system/framework/framework-res.apk\n']):
            fixture.wait_android_ready(seconds=1)

    def test_zero_readiness_deadline_fails(self):
        with patch.object(fixture, 'command') as command:
            with self.assertRaises(RuntimeError): fixture.wait_android_ready(seconds=0)
            command.assert_not_called()


if __name__ == '__main__': unittest.main()
