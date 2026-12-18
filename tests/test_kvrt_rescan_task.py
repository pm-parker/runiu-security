#!/usr/bin/env python3
"""m08788 ①：Kaspersky 落地补扫明细 → 扫描中心任务列表（mode=kvrt-rescan，终态一次性插入不占扫描槽）。"""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, "fpk/app")
sys.path.insert(0, ".")

import server  # noqa: E402
import tasks as tasks_mod  # noqa: E402
from test_kvrt_watch import _Base  # noqa: E402  复用 tmp 授权目录 + hist/recorded 采集


class KvrtRescanTaskTests(_Base):
    def _finding(self, p, name):
        return server._engine._finding(p, os.lstat(p), "ab" * 32, "kvrt", "卡巴斯基检出：" + name, "high")

    def test_round_records_completed_task_in_scan_center(self):
        """一轮补扫 → _tasks 里多一条 completed 的 kvrt-rescan 任务，统计/检出可查。
        （kvrt_findings_for 被短路时无 scan_id，这里模拟真实路径：真实 kvrt_findings_for 会从 ctl.scan_id 挂上）"""
        server._kvrt_watch_enqueue([(str(self.eicar), os.lstat(self.eicar))], set())
        hit = self._finding(str(self.eicar), "EICAR-Test-File")
        holder = {}

        def fake_findings(ctl, hits, by_path):
            holder["tid"] = ctl.scan_id
            hit["scan_id"] = ctl.scan_id
            return [hit]

        with self._settings(), mock.patch.object(server, "_kvrt_usable", return_value=True), \
             mock.patch.object(server.engine_kvrt, "scan_paths", return_value=({str(self.eicar): {"name": "EICAR-Test-File", "sev": "high"}}, "")), \
             mock.patch.object(server._engine, "kvrt_findings_for", side_effect=fake_findings):
            server._kvrt_watch_round()
        t = server._tasks.get(holder.get("tid"))
        self.assertIsNotNone(t, "补扫轮次必须在扫描中心登记一条任务")
        self.assertEqual(t["mode"], "kvrt-rescan")
        self.assertEqual(t["state"], "completed")
        self.assertEqual(t["source"], "realtime")
        self.assertEqual(t["scanned_files"], 1)
        self.assertEqual(t["detected_files"], 1)
        self.assertEqual(t["engine_stats"]["kvrt_checked"], 1)
        self.assertTrue(t["detection_ids"], "命中必须挂到 detection_ids（威胁页按 scanId 过滤）")
        self.assertEqual(hit["scan_id"], t["id"], "finding.scan_id 必须指向补扫任务")

    def test_task_never_occupies_scan_slot(self):
        """补扫全程（含插入瞬间）不得占扫描槽：终态一次性插入，无 queued/running 窗口。"""
        server._kvrt_watch_enqueue([(str(self.clean), os.lstat(self.clean))], set())
        with self._settings(), mock.patch.object(server, "_kvrt_usable", return_value=True), \
             mock.patch.object(server.engine_kvrt, "scan_paths", return_value=({}, "")):
            self.assertFalse(server._tasks.active(), "补扫进行中扫描槽必须空闲")
            server._kvrt_watch_round()
        self.assertFalse(server._tasks.active(), "补扫结束后扫描槽必须仍然空闲")

    def test_failed_round_marked_failed_with_error(self):
        """KVRT 报错且 0 checked → 任务 failed，error 带信息（扫描中心可见失败原因）。"""
        server._kvrt_watch_enqueue([(str(self.clean), os.lstat(self.clean))], set())
        with self._settings(), mock.patch.object(server, "_kvrt_usable", return_value=True), \
             mock.patch.object(server.engine_kvrt, "scan_paths", return_value=({}, "KVRT exit 3: license expired")):
            server._kvrt_watch_round()
        t = next(t for t in reversed([server._tasks.tasks[i] for i in server._tasks.order]) if t["mode"] == "kvrt-rescan")
        self.assertEqual(t["state"], "failed")

    def test_exception_still_records_task(self):
        """引擎抛异常也要有任务记录（failed），不能只有 kvrt_watch_error history。"""
        server._kvrt_watch_enqueue([(str(self.clean), os.lstat(self.clean))], set())
        with self._settings(), mock.patch.object(server, "_kvrt_usable", return_value=True), \
             mock.patch.object(server.engine_kvrt, "scan_paths", side_effect=RuntimeError("boom")):
            server._kvrt_watch_round()
        t = server._tasks.get(server._tasks.order[-1])
        self.assertEqual(t["state"], "failed")
        self.assertIn("boom", t["error"]["message"])

    def test_trim_keeps_rescan_tasks_under_cap(self):
        """_trim 对手工插入的终态任务一视同仁，MAX_TASKS 上限内裁最旧的。"""
        self.assertEqual(tasks_mod.MAX_TASKS, 200)
        n0 = len(server._tasks.order)
        for _ in range(tasks_mod.MAX_TASKS + 5):
            server._kvrt_task_record(server._kvrt_task_new_id(), "/x", 0.0, 1, 0, None, 0, [])
        self.assertLessEqual(len(server._tasks.order), tasks_mod.MAX_TASKS + n0)
        for t in server._tasks.tasks.values():
            if t["mode"] == "kvrt-rescan":
                self.assertIn(t["state"], tasks_mod.TERMINAL, "kvrt-rescan 任务必须终态")


if __name__ == "__main__":
    unittest.main()
