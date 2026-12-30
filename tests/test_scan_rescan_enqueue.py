#!/usr/bin/env python3
"""批量扫描终态 → av_pending 投递补查队列（4.2.48）。

契约：
- server._on_progress 在「跨到终态」那一次把 snap['av_pending'] 交给 _av_rescan_enqueue
- 非终态进度回调不投递（否则每 0.5s 一次的回调会反复入队）
- 重复终态回调（done→done）不重复投递（prev 已是终态）
- enqueue 抛异常不影响 history 落盘，且记一条 av_rescan_failed
- history 的 scan_done 带 rescan_queued 计数

回归锚：此前批量路径的 ctl.av_pending 没有任何消费方（server 的三处 enqueue 全在 realtime 分支），
超时文件只计数就丢，UI「建议补查」承诺的能力对批量扫描从未生效。
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "fpk", "app"))


class _Store:
    """最小 ScanStore 替身：只记 finish/update 调用。"""

    def __init__(self):
        self.finished = []
        self.updated = 0

    def finish(self, tid, state, **kw):
        self.finished.append((tid, state))

    def update(self, tid, **kw):
        self.updated += 1

    def active(self):
        return None


class OnProgressEnqueuesRescan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.envdir = tempfile.TemporaryDirectory(dir=ROOT)
        cls.addClassCleanup(cls.envdir.cleanup)
        env = mock.patch.dict(os.environ, TRIM_APPDEST=cls.envdir.name, TRIM_PKGVAR=cls.envdir.name,
                              DEFEND_SOCKET=cls.envdir.name + "/test.sock")
        env.start()
        cls.addClassCleanup(env.stop)
        import server
        cls.server = server

    def _snap(self, state, task_state, pending):
        return {"state": state, "task_state": task_state, "scan_id": "s1", "files": 1, "skipped": 0, "findings": 0,
                "progress": 100.0, "av_pending": list(pending), "engine_stats": {}, "elapsed": 1.0}

    def _run(self, snaps):
        srv = self.server
        hist, enq = [], []
        with mock.patch.object(srv, "_tasks", _Store()), mock.patch.object(srv, "_last", None), \
             mock.patch.object(srv, "_append_history", side_effect=hist.append), \
             mock.patch.object(srv, "_av_rescan_enqueue", side_effect=lambda ps: enq.append(list(ps))), \
             mock.patch.object(srv, "_findings", []):
            for s in snaps:
                srv._on_progress(s)
        return hist, enq

    def test_running_snapshots_do_not_enqueue(self):
        hist, enq = self._run([self._snap("running", "running", ["/a"]), self._snap("running", "running", ["/a"])])
        self.assertEqual(enq, [], "非终态进度回调不得投递")

    def test_done_enqueues_once_with_all_paths(self):
        hist, enq = self._run([self._snap("running", "running", ["/a", "/b"]), self._snap("done", "completed", ["/a", "/b"])])
        self.assertEqual(enq, [["/a", "/b"]], "终态那一次把全部 av_pending 交给 enqueue")
        done = [h for h in hist if h.get("kind") == "scan_done"]
        self.assertEqual(len(done), 1)
        self.assertEqual(done[0]["rescan_queued"], 2)

    def test_repeated_done_does_not_reenqueue(self):
        hist, enq = self._run([self._snap("done", "completed", ["/a"]), self._snap("done", "completed", ["/a"])])
        self.assertEqual(enq, [["/a"]], "prev 已是终态 → 不再投递")

    def test_cancelled_also_enqueues(self):
        hist, enq = self._run([self._snap("cancelled", "stopped", ["/a"])])
        self.assertEqual(enq, [["/a"]], "用户停止：已扫过的超时文件仍值得补查")

    def test_empty_pending_no_enqueue_call(self):
        hist, enq = self._run([self._snap("done", "completed", [])])
        self.assertEqual(enq, [], "空队列不调 enqueue")

    def test_enqueue_failure_still_writes_history(self):
        srv = self.server
        hist = []
        with mock.patch.object(srv, "_tasks", _Store()), mock.patch.object(srv, "_last", None), \
             mock.patch.object(srv, "_append_history", side_effect=hist.append), \
             mock.patch.object(srv, "_av_rescan_enqueue", side_effect=RuntimeError("boom")), \
             mock.patch.object(srv, "_findings", []):
            srv._on_progress(self._snap("done", "completed", ["/a"]))
        kinds = [h.get("kind") for h in hist]
        self.assertIn("av_rescan_failed", kinds)
        self.assertIn("scan_done", kinds, "投递失败不能吞掉 scan_done")


if __name__ == "__main__":
    unittest.main()
