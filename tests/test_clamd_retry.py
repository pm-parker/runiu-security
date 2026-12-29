"""scan_file 重试契约（4.2.36 去 ping 门禁后）。

历史：scan_file 以 ping() 门禁，ping(1.0) 在 clamd 忙时（真机 2 核 load 12，accept 新连接 >1s）失败
→ 文件记 unavailable 且不扫 → 4.2.33/34 真机 33k 文件扫描 1248/1549 个 av_errors，clamd 刚重启时为 0。

现在：存活由连接结果说话。socket 不在 → ECONNREFUSED/FileNotFoundError → unavailable（不重试：clamd 没在跑，
重试 0.5s 也没用，交给 ensure_av/保活层去拉）。连接级 error（空响应/reset/timeout）→ 重试一次。
"""
import os
import socket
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


class ScanFileNoPingGateTest(unittest.TestCase):
    """根因回归：clamd 忙到 ping 超时，但扫描连接本身正常 → 必须 clean，而不是 unavailable。"""

    def test_busy_clamd_ping_times_out_but_scan_succeeds(self):
        """ping 返回 False（模拟 1s 超时）但 _scan_file_after_ping 能拿到结论 → clean。
        旧代码：ping 门禁 → sleep(1) → 再 ping → unavailable（文件不扫，记 av_errors）。
        新代码：根本不调 ping。"""
        with mock.patch.object(clamd.time, "sleep") as ms, \
             mock.patch.object(clamd, "ping", return_value=False) as pg, \
             mock.patch.object(clamd, "_scan_file_after_ping", return_value=("clean", "")) as sp:
            verdict, sig = clamd.scan_file("/tmp/x")
        self.assertEqual((verdict, sig), ("clean", ""))
        pg.assert_not_called()
        sp.assert_called_once_with("/tmp/x", None)
        ms.assert_not_called()


class ScanFileRetryTest(unittest.TestCase):
    def test_unavailable_not_retried(self):
        """socket 拒连两次也没用：clamd 没在跑 → unavailable 直接返回，不 sleep。
        （拉 clamd 是 ensure_av / 保活层的事，单文件扫描层重试 0.5s 救不了。）"""
        with mock.patch.object(clamd.time, "sleep") as ms, \
             mock.patch.object(clamd, "_scan_file_after_ping", return_value=("unavailable", "clamd 未运行")) as sp:
            verdict, sig = clamd.scan_file("/tmp/x")
        self.assertEqual((verdict, sig), ("unavailable", "clamd 未运行"))
        ms.assert_not_called()
        self.assertEqual(sp.call_count, 1)

    def test_error_retryable_then_clean(self):
        """首次 INSTREAM 空响应 error → 重试 → clean。"""
        with mock.patch.object(clamd.time, "sleep") as ms, \
             mock.patch.object(clamd, "_scan_file_after_ping", side_effect=[("error", ""), ("clean", "")]) as sp:
            verdict, sig = clamd.scan_file("/tmp/x")
        self.assertEqual((verdict, sig), ("clean", ""))
        ms.assert_called_once_with(0.5)
        self.assertEqual(sp.call_count, 2)

    def test_error_content_level_no_retry(self):
        """内容级 error（大小上限误落 error 分类等）不重试。"""
        with mock.patch.object(clamd.time, "sleep") as ms, \
             mock.patch.object(clamd, "_scan_file_after_ping", return_value=("error", "Permission denied")) as sp:
            verdict, sig = clamd.scan_file("/tmp/x")
        self.assertEqual((verdict, sig), ("error", "Permission denied"))
        ms.assert_not_called()
        self.assertEqual(sp.call_count, 1)


class ConnectRefusedIsUnavailableTest(unittest.TestCase):
    """unix socket 不在 / 拒连是「unavailable」唯一准确的来源——比 ping 准：ping 1s 超时分不清忙与死。"""

    def _refused(self, exc):
        real = socket.socket
        cfg = {"t": 0.0}

        class FakeSock:
            def __init__(self, *a, **k):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def settimeout(self, t):
                cfg["t"] = t

            def connect(self, addr):
                raise exc

            def sendall(self, b):
                raise AssertionError("拒连后不应再写")

            def recv(self, n):
                raise AssertionError("拒连后不应再读")

        with mock.patch.object(clamd.socket, "socket", FakeSock), \
             mock.patch.object(clamd.os.path, "getsize", return_value=1024):
            return clamd._scan_file_after_ping("/tmp/x"), cfg["t"]

    def test_econnrefused(self):
        (verdict, sig), t = self._refused(ConnectionRefusedError(111, "Connection refused"))
        self.assertEqual((verdict, sig), ("unavailable", "clamd 未运行"))
        self.assertGreaterEqual(t, 30, "timeout 仍按文件大小估算，拒连是立刻抛的")

    def test_socket_file_missing(self):
        (verdict, sig), _ = self._refused(FileNotFoundError(2, "No such file or directory"))
        self.assertEqual((verdict, sig), ("unavailable", "clamd 未运行"))



class StreamTimeoutConcurrencyTest(unittest.TestCase):
    """4.2.45 方案 A：INSTREAM 超时预算随并发放大。

    实测（生产机 16 核 / 12 并发，4.2.44 首扫）：49MB 文件 60.8s 才扫完（0.81MB/s），
    旧公式 max(30, min(900, size/2MB)) 给 30s → 必超时 → av_errors=7「ClamAV 未完成」。
    新公式：solo × √N，N=av_workers()。本用例把实测点锁进预算，防止再回到单线程常量。"""

    MB = 1024 * 1024

    def _budget(self, size, workers):
        import engine
        with mock.patch.object(engine, "av_workers", return_value=workers):
            return clamd._stream_timeout(size)

    def test_single_thread_unchanged(self):
        """N=1 时与旧公式逐字相同（30 下限 / 900 上限 / 2MB/s）。"""
        self.assertEqual(self._budget(49 * self.MB, 1), 30.0)
        self.assertEqual(self._budget(5.9 * self.MB, 1), 30.0)
        self.assertEqual(self._budget(200 * self.MB, 1), 100.0)
        self.assertEqual(self._budget(50 * 1024, 1), 30.0)

    def test_measured_point_49MB_at_12_workers(self):
        """49MB 在 12 并发下实测 60.8s → 预算必须 ≥ 60.8s 且 ≤ 2×（不能靠无限宽松蒙混）。"""
        t = self._budget(49 * self.MB, 12)
        self.assertGreaterEqual(t, 60.8, "12 并发 49MB 预算 %.1fs < 实测 60.8s，会复现 av_errors" % t)
        self.assertLessEqual(t, 120.0, "预算 %.1fs 过宽，公式可能退化" % t)

    def test_scales_with_sqrt(self):
        """N=4 → ×2，N=12 → ×√12 ≈ 3.46（对同一 49MB：30→49→84.9）。"""
        self.assertAlmostEqual(self._budget(49 * self.MB, 4), 49.0, places=0)
        self.assertAlmostEqual(self._budget(49 * self.MB, 12), 84.9, places=0)

    def test_floor_and_cap_held(self):
        """小文件仍 30s 下限；200MB 在 12 并发下 ≈ 346s 仍 < 900 上限；超大不超 900。"""
        self.assertEqual(self._budget(0.1 * self.MB, 12), 30.0)
        self.assertAlmostEqual(self._budget(200 * self.MB, 12), 346.4, places=0)
        self.assertEqual(self._budget(2 * 1024 * self.MB, 12), 900.0)

    def test_import_failure_falls_back(self):
        """engine 导入失败（独立工具链跑 clamd 模块）→ 单线程预算，不抛。"""
        with mock.patch.dict("sys.modules", {"engine": None}):
            t = clamd._stream_timeout(200 * self.MB)
        self.assertEqual(t, 100.0)

    def test_scan_file_uses_budget(self):
        """scan_file 真把预算传给 settimeout（不是只算不用）。"""
        cfg = {"t": 0.0}

        class FakeSock:
            def __init__(self, *a, **k):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def settimeout(self, t):
                cfg["t"] = t

            def connect(self, addr):
                pass

            def sendall(self, b):
                pass

            def recv(self, n):
                return b""

        import tempfile
        d = tempfile.mkdtemp()
        p = os.path.join(d, "big.bin")
        self.addCleanup(os.rmdir, d)
        self.addCleanup(os.unlink, p)
        with open(p, "wb") as f:
            f.truncate(49 * self.MB)
        with mock.patch.object(clamd.socket, "socket", FakeSock), \
             mock.patch.object(engine_mod(), "av_workers", return_value=12):
            clamd.scan_file(p)
        self.assertGreaterEqual(cfg["t"], 60.8, "settimeout 收到 %.1fs，预算没传下去" % cfg["t"])


def engine_mod():
    import engine
    return engine

if __name__ == "__main__":
    unittest.main()
