"""Exercise _inspect through the real INSTREAM writer, with no daemon.

4.2.36：_inspect 不再用 keepalive.is_live()/ping() 门禁，scan_file 内部也不 ping。
存活只看连接：拒连 → unavailable（单文件准确计数，不重试）；INSTREAM 响应决定 verdict。
RUNIU_SINGLE_PING flag 随门禁一起删除（它省的就是门禁那次 ping）。
"""
import os
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import call, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'fpk/app'))
import engine

clamd = engine.clamd


class InspectInstreamTests(unittest.TestCase):
    def setUp(self):
        tmp = ROOT / 'tmp'
        tmp.mkdir(exist_ok=True)
        directory = tempfile.TemporaryDirectory(dir=tmp)
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / 'note.txt'
        self.path.write_bytes(b'hello')
        self.eng = engine.Engine(directory.name)
        self.opts = {'use_heuri': False, 'use_yara': False}
        sockets = patch.object(clamd.socket, 'socket')
        self.factory = sockets.start()
        self.addCleanup(sockets.stop)
        self.sock = self.factory.return_value.__enter__.return_value
        # scan_file 连接级 error 重试内置 sleep(0.5)，测试不等真实时间
        sleeps = patch.object(clamd.time, 'sleep')
        self.sleeps = sleeps.start()
        self.addCleanup(sleeps.stop)

    def inspect(self, response=b'stream: OK', av_error=''):
        self.factory.reset_mock()
        self.sock.recv.side_effect = [response, b'']
        ctl = engine.Control([], self.opts, None, None)
        ctl.av_error = av_error
        # 4.2.45：超时预算随 av_workers() 缩放，而 av_workers() 读 CPU/env。本用例锁「单线程 → 30s」的
        # 基线，所以显式钉 N=1；否则 CI runner 与本机核数不同会让 settimeout(30) 的断言随机红。
        with patch.object(engine, 'av_workers', return_value=1), \
             patch.object(clamd, 'ping', side_effect=AssertionError("_inspect 路径不应再 ping")) as ping:
            hit = self.eng._inspect(str(self.path), self.path.stat(), None, self.opts, ctl)
        ping.assert_not_called()
        return hit, ctl

    def test_stream_and_verdict(self):
        # 不可重试的 reply：单次 INSTREAM 即出终态（b'' → 空响应文案非空、"failed" 无关键字 → 不重试）
        for reply, checked, infected in ((b'stream: OK', 1, False),
                                         (b'stream: Fixture FOUND', 1, True),
                                         (b'stream: failed ERROR', 0, False),
                                         (b'', 0, False)):
            with self.subTest(reply=reply):
                hit, ctl = self.inspect(reply)
                self.sock.connect.assert_called_once_with(clamd.SOCK)
                self.sock.settimeout.assert_called_once_with(30)
                self.assertEqual(self.sock.sendall.call_args_list, [
                    call(b'zINSTREAM\0'), call(b'\0\0\0\x05hello'), call(b'\0\0\0\0')])
                self.assertEqual((ctl.av_checked, ctl.av_errors, ctl.av_skipped),
                                 (checked, 1 - checked, 0))
                self.assertEqual(hit is not None, infected)
                if infected:
                    self.assertEqual(hit['signature'], 'Fixture')

    def test_timeout_retryable_then_error(self):
        # socket.timeout（「超时」可重试）：重试一次仍超时 → error，单文件计数
        self.sock.recv.side_effect = clamd.socket.timeout()
        ctl = engine.Control([], self.opts, None, None)
        with patch.object(clamd, 'ping', side_effect=AssertionError("不应 ping")) as ping:
            hit = self.eng._inspect(str(self.path), self.path.stat(), None, self.opts, ctl)
        ping.assert_not_called()
        self.assertEqual(self.sock.connect.call_count, 2)
        self.sleeps.assert_called_once_with(0.5)
        self.assertEqual((ctl.av_checked, ctl.av_errors), (0, 1))
        self.assertIsNone(hit)

    def test_engine_error_skips_without_connecting(self):
        # 引擎整体不可用（ensure_av 失败写了 av_error）：不连 clamd，但计 av_errors——与修前一致，
        # 不能静默退化到启发式+YARA 而调用方不知情
        hit, ctl = self.inspect(av_error='disabled')
        self.factory.assert_not_called()
        self.assertIsNone(hit)
        self.assertEqual((ctl.av_checked, ctl.av_errors, ctl.av_skipped), (0, 1, 0))
        self.assertEqual(ctl.av_error_kinds.get('unavailable'), 1)

    def test_av_off_skips_without_connecting(self):
        self.opts = {'use_av': False, 'use_heuri': False, 'use_yara': False}
        hit, ctl = self.inspect()
        self.factory.assert_not_called()
        self.assertIsNone(hit)
        self.assertEqual((ctl.av_checked, ctl.av_errors, ctl.av_skipped), (0, 0, 1))

    def test_connect_refused_is_unavailable_not_retried(self):
        # clamd 真没在跑：connect 拒 → unavailable，不重试（拉 clamd 是 ensure_av/保活层的事）
        self.sock.connect.side_effect = ConnectionRefusedError()
        hit, ctl = self.inspect()
        self.assertEqual(self.sock.connect.call_count, 1)
        self.sock.sendall.assert_not_called()
        self.sleeps.assert_not_called()
        self.assertIsNone(hit)
        self.assertEqual((ctl.av_checked, ctl.av_errors), (0, 1))
        self.assertEqual(ctl.av_error_kinds.get('unavailable'), 1)

    def test_size_limit(self):
        with patch.object(clamd, 'MAX_STREAM', 4):
            hit, ctl = self.inspect()
            self.factory.assert_not_called()
            self.assertEqual((hit, ctl.av_checked, ctl.av_skipped), (None, 0, 1))

    def test_changed_during_stream(self):
        self.sock.connect.side_effect = lambda _: self.path.write_bytes(b'changed')
        hit, ctl = self.inspect()
        self.assertEqual((hit, ctl.av_checked, ctl.av_errors, ctl.identity_errors), (None, 0, 1, 1))

    def test_busy_clamd_still_scans(self):
        """根因回归：clamd 忙（ping 会 1s 超时）但 INSTREAM 正常 → 必须 clean。
        旧代码 keepalive.is_live() 在这里判 False → unavailable → 不扫 → av_errors+1。"""
        self.sock.recv.side_effect = [b'stream: OK', b'']
        ctl = engine.Control([], self.opts, None, None, engine=self.eng)
        self.eng._keepalive = engine.scan_cache.ClamdKeepalive(interval=0.05)
        self.eng._keepalive._live = False
        self.eng._keepalive._last_check = float('inf')   # 缓存永远「新鲜」且 False = clamd 永远判死
        with patch.object(clamd, 'ping', return_value=False) as ping:
            hit = self.eng._inspect(str(self.path), self.path.stat(), None, self.opts, ctl)
        ping.assert_not_called()
        self.assertEqual((hit, ctl.av_checked, ctl.av_errors), (None, 1, 0))


if __name__ == '__main__':
    unittest.main()
