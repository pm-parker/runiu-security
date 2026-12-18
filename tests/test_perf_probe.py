"""Exercise _inspect through the real INSTREAM writer, with no daemon."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import call, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'fpk/app'))
import engine

clamd = engine.clamd


class SinglePingTests(unittest.TestCase):
    def setUp(self):
        tmp = ROOT / 'tmp'
        tmp.mkdir(exist_ok=True)
        directory = tempfile.TemporaryDirectory(dir=tmp)
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / 'note.txt'
        self.path.write_bytes(b'hello')
        self.eng = engine.Engine(directory.name)
        self.opts = {'use_heuri': False, 'use_yara': False}
        env = patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop('RUNIU_SINGLE_PING', None)
        sockets = patch.object(clamd.socket, 'socket')
        self.factory = sockets.start()
        self.addCleanup(sockets.stop)
        self.sock = self.factory.return_value.__enter__.return_value

    def inspect(self, flag, pings, response=b'stream: OK', av_error=''):
        if flag is not None:
            os.environ['RUNIU_SINGLE_PING'] = flag
        else:
            os.environ.pop('RUNIU_SINGLE_PING', None)
        self.factory.reset_mock()
        self.sock.recv.side_effect = [response, b'']
        ctl = engine.Control([], self.opts, None, None)
        ctl.av_error = av_error
        with patch.object(clamd, 'ping', side_effect=pings) as ping:
            hit = self.eng._inspect(str(self.path), self.path.stat(), None, self.opts, ctl)
        self.assertEqual(ping.call_count, len(pings))
        return hit, ctl

    def test_stream_and_verdict(self):
        for flag in (None, '0', 'true', '1'):
            for reply, checked, infected in ((b'stream: OK', 1, False),
                                             (b'stream: Fixture FOUND', 1, True),
                                             (b'stream: failed ERROR', 0, False),
                                             (b'', 0, False),
                                             (clamd.socket.timeout(), 0, False)):
                with self.subTest(flag=flag, reply=reply):
                    hit, ctl = self.inspect(flag, [True] * (1 if flag == '1' else 2), reply)
                    self.sock.connect.assert_called_once_with(clamd.SOCK)
                    self.sock.settimeout.assert_called_once_with(30)
                    self.assertEqual(self.sock.sendall.call_args_list, [
                        call(b'zINSTREAM\0'), call(b'\0\0\0\x05hello'), call(b'\0\0\0\0')])
                    self.assertEqual((ctl.av_checked, ctl.av_errors, ctl.av_skipped, ctl.av_pending),
                                     (checked, 1 - checked, 0, []))
                    self.assertEqual(hit is not None, infected)
                    if infected:
                        self.assertEqual(hit['signature'], 'Fixture')

    def test_cold_start_and_permanent_failure(self):
        for flag in (None, '1'):
            for error in ('', 'disabled'):
                hit, ctl = self.inspect(flag, [] if error else [False], av_error=error)
                self.factory.assert_not_called()
                self.assertIsNone(hit)
                self.assertEqual((ctl.av_checked, ctl.av_errors), (0, 1))
                self.assertEqual(ctl.av_pending, [] if error else [str(self.path)])

    def test_daemon_lost_after_outer_ping(self):
        self.sock.connect.side_effect = ConnectionRefusedError()
        for flag, pings in ((None, [True, False]), (None, [True, True]), ('1', [True])):
            hit, ctl = self.inspect(flag, pings)
            self.assertEqual(self.sock.connect.call_count, int(pings[-1]))
            self.sock.sendall.assert_not_called()
            self.assertIsNone(hit)
            self.assertEqual((ctl.av_checked, ctl.av_errors, ctl.av_pending), (0, 1, []))

    def test_size_limit(self):
        with patch.object(clamd, 'MAX_STREAM', 4):
            for flag in (None, '1'):
                hit, ctl = self.inspect(flag, [True] * (1 if flag else 2))
                self.factory.assert_not_called()
                self.assertEqual((hit, ctl.av_checked, ctl.av_skipped), (None, 0, 1))

    def test_changed_during_stream(self):
        self.sock.connect.side_effect = lambda _: self.path.write_bytes(b'changed')
        hit, ctl = self.inspect('1', [True])
        self.assertEqual((hit, ctl.av_checked, ctl.av_errors, ctl.identity_errors), (None, 0, 1, 1))

    def test_standalone_keeps_ping(self):
        os.environ['RUNIU_SINGLE_PING'] = '1'
        with patch.object(clamd, 'ping', side_effect=[False, True]) as ping:
            self.assertEqual(clamd.scan_file(str(self.path)), ('unavailable', ''))
            self.factory.assert_not_called()
            self.sock.recv.side_effect = [b'stream: OK', b'']
            self.assertEqual(clamd.scan_file(str(self.path), timeout=7), ('clean', ''))
            self.sock.settimeout.assert_called_once_with(7)
            self.assertEqual(ping.call_count, 2)


if __name__ == '__main__':
    unittest.main()
