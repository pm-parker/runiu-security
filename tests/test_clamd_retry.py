"""scan_file 瞬断重试（CI E2E 3 连红 av_errors=2 的自愈加固）。

真踩：CI runner 上 INSTREAM 偶发连接级失败（rerun 同 commit 绿、本机 16 核打满不复现），
av_error 文本为空 = 连接被断拿不到响应。重试成本 0.5-1s，远低于 0 检出误报一次 CI。
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "fpk", "app"))

import clamd  # noqa: E402


class RetryableErrTest(unittest.TestCase):
    def test_empty_is_retryable(self):
        """空响应 = 连接被断（_scan_fallback 也没拿到结论）→ 重试。"""
        self.assertTrue(clamd._retryable_err(""))

    def test_connection_level_retryable(self):
        for s in ("Connection reset by peer", "Broken pipe", "connection refused", "timed out", "clamd 响应超时"):
            self.assertTrue(clamd._retryable_err(s), s)

    def test_content_level_not_retryable(self):
        """大小上限/权限是内容级错误，重试没意义。"""
        for s in ("Instream size limit exceeded. ERROR", "Permission denied", "stat 失败"):
            self.assertFalse(clamd._retryable_err(s), s)


class ScanFileRetryTest(unittest.TestCase):
    def test_ping_fail_then_success(self):
        """首次 ping 失败（clamd 重启窗口）→ 等 1s 重试 → 成功。"""
        with mock.patch.object(clamd.time, "sleep") as ms, \
             mock.patch.object(clamd, "ping", side_effect=[False, True]), \
             mock.patch.object(clamd, "_scan_file_after_ping", return_value=("clean", "")) as sp:
            verdict, sig = clamd.scan_file("/tmp/x")
        self.assertEqual((verdict, sig), ("clean", ""))
        ms.assert_called_once_with(1.0)
        sp.assert_called_once_with("/tmp/x", None)

    def test_ping_fail_twice_unavailable(self):
        """两次 ping 都失败 → unavailable（不再无限重试）。"""
        with mock.patch.object(clamd.time, "sleep"), \
             mock.patch.object(clamd, "ping", return_value=False), \
             mock.patch.object(clamd, "_scan_file_after_ping") as sp:
            verdict, _ = clamd.scan_file("/tmp/x")
        self.assertEqual(verdict, "unavailable")
        sp.assert_not_called()

    def test_error_retryable_then_clean(self):
        """首次 INSTREAM 空响应 error → 重试 → clean。"""
        with mock.patch.object(clamd.time, "sleep") as ms, \
             mock.patch.object(clamd, "ping", return_value=True), \
             mock.patch.object(clamd, "_scan_file_after_ping", side_effect=[("error", ""), ("clean", "")]) as sp:
            verdict, sig = clamd.scan_file("/tmp/x")
        self.assertEqual((verdict, sig), ("clean", ""))
        ms.assert_called_once_with(0.5)
        self.assertEqual(sp.call_count, 2)

    def test_error_content_level_no_retry(self):
        """内容级 error（大小上限误落 error 分类等）不重试。"""
        with mock.patch.object(clamd.time, "sleep") as ms, \
             mock.patch.object(clamd, "ping", return_value=True), \
             mock.patch.object(clamd, "_scan_file_after_ping", return_value=("error", "Permission denied")) as sp:
            verdict, sig = clamd.scan_file("/tmp/x")
        self.assertEqual((verdict, sig), ("error", "Permission denied"))
        ms.assert_not_called()
        self.assertEqual(sp.call_count, 1)


if __name__ == "__main__":
    unittest.main()
