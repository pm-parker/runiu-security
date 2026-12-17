"""clamd.start() 并发调用只能拉起一个 clamd（4.2.0 真机回归：av_errors 全量）。

时间线（fnos-testbox 19:20）：engine._run 与 server._ensure_av_async 同时触发按需启动 →
两个 clamd 实例抢 clamd.log 锁 → 先起的退出 → engine 侧 start() 的 poll() 看到退出 → 走重试分支
→ 扫描线程在 clamd 真正就绪前拿到 (False, ...) → 34 个文件 av_errors=34。
锁定：start() 全程持 _proc_lock（含等 PONG）；第二个调用者在锁内二次 ping 即返回，不多 Popen。
"""
import os
import sys
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, "fpk/app")
import clamd


class _FakeProc:
    """模拟 clamd：Popen 后 N 次 poll 才 '就绪'（就绪 = ping 返回 True）。"""
    instances = []
    ready_after = 0.0

    def __init__(self):
        self.t0 = time.time()
        self.pid = 10000 + len(_FakeProc.instances)
        _FakeProc.instances.append(self)

    def poll(self):
        return None


class StartConcurrent(unittest.TestCase):
    def setUp(self):
        _FakeProc.instances = []
        _FakeProc.ready_after = 1.5
        self._ping = clamd.ping
        self._pop = clamd.subprocess.Popen

    def tearDown(self):
        clamd.ping = self._ping
        clamd.subprocess.Popen = self._pop
        if getattr(self, "_avail", None) is not None:
            clamd.available = self._avail
        clamd._proc = None

    def _install(self):
        popen_calls = []
        def fake_popen(*a, **k):
            popen_calls.append(time.time())
            return _FakeProc()
        clamd.subprocess.Popen = fake_popen
        def fake_ping(timeout=1.0):
            # 第一个 Popen 后 ready_after 秒才 PONG
            return bool(_FakeProc.instances) and time.time() - _FakeProc.instances[0].t0 >= _FakeProc.ready_after
        clamd.ping = fake_ping
        # CI 没有 ClamAV 二进制：available() 只看文件存在，mock 成 True
        self._avail = clamd.available
        clamd.available = lambda: True
        return popen_calls

    def test_two_threads_one_popen(self):
        popen_calls = self._install()
        results = []
        def run():
            results.append(clamd.start(timeout=30))
        ts = [threading.Thread(target=run) for _ in range(2)]
        for t in ts: t.start()
        for t in ts: t.join(timeout=30)
        self.assertEqual(len(popen_calls), 1, f"两个并发 start() 只能 Popen 一次，实际 {len(popen_calls)} 次")
        self.assertTrue(all(r[0] for r in results), results)

    def test_four_threads_one_popen(self):
        popen_calls = self._install()
        results = []
        def run():
            results.append(clamd.start(timeout=30))
        ts = [threading.Thread(target=run) for _ in range(4)]
        for t in ts: t.start()
        for t in ts: t.join(timeout=30)
        self.assertEqual(len(popen_calls), 1, f"四个并发 start() 只能 Popen 一次，实际 {len(popen_calls)} 次")
        self.assertTrue(all(r[0] for r in results), results)

    def test_second_caller_waits_for_ready(self):
        """第二个调用者必须等到 PONG 才返回 True，不能在 clamd 未就绪时提前返回。"""
        self._install()
        done = {}
        def run(i):
            done[i] = None
            done[i] = clamd.start(timeout=30)
        t1 = threading.Thread(target=run, args=(1,)); t1.start()
        time.sleep(0.2)
        t0 = time.time()
        t2 = threading.Thread(target=run, args=(2,)); t2.start()
        t2.join(timeout=30)
        waited = time.time() - t0
        t1.join(timeout=30)
        self.assertTrue(done[2][0], done[2])
        self.assertGreaterEqual(waited, 1.0, f"第二个调用者应等到就绪（≥1.0s），实际 {waited:.2f}s 就返回了")

    def test_returned_true_means_ping_works(self):
        """start() 返回 True 的那一刻 ping() 必须为 True（调用方 ensure_av 之后立刻扫描）。"""
        self._install()
        ok, msg = clamd.start(timeout=30)
        self.assertTrue(ok, msg)
        self.assertTrue(clamd.ping(), "start() 返回 True 后 ping 必须为 True")


if __name__ == "__main__":
    unittest.main()
