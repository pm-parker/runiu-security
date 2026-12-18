"""Driver-only tests; never start a worker."""
import subprocess
import unittest
from unittest.mock import patch

import demo


class DriverTests(unittest.TestCase):
    def test_wire(self):
        self.assertEqual(demo.frame(b''), bytes(4))
        self.assertEqual(demo.frame(b'\xff'), b'\0\0\0\1\xff')
        self.assertEqual(demo.frame(bytes(65536))[:4], b'\0\1\0\0')
        with self.assertRaises(ValueError):
            demo.frame(bytes(65537))

    @patch('demo.subprocess.run')
    def test_batch(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, b'hit\nno_match\n')
        data = demo.frame(demo.MARKER) + demo.frame(b'')
        self.assertEqual(demo.check(data, b'hit\nno_match\n', 0), ['hit', 'no_match'])
        run.assert_called_once()
        self.assertEqual(run.call_args.kwargs['input'], data)
        self.assertGreater(run.call_args.kwargs['timeout'], 0)

    @patch('demo.subprocess.run')
    def test_reject_extra_or_missing_reply_and_wrong_exit(self, run):
        _, data, expected, code = list(demo.cases())[2]
        self.assertEqual(data, b'\0\1\0\1' + bytes(4))
        for rc, out in [(1, b'unknown\nno_match\n'), (1, b''), (0, b'unknown\n'),
                        (1, b'unknown'), (-9, b'unknown\n')]:
            run.return_value = subprocess.CompletedProcess([], rc, out)
            with self.assertRaises(RuntimeError):
                demo.check(data, expected, code)

    @patch('demo.sys.stderr')
    @patch('demo.subprocess.run')
    def test_timeout_stops_demo(self, run, stderr):
        run.side_effect = subprocess.TimeoutExpired('worker', 15)
        self.assertEqual(demo.main(), 1)
        run.assert_called_once()
        self.assertIn('unknown', str(stderr.write.call_args_list))


if __name__ == '__main__':
    unittest.main()
