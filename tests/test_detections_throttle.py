#!/usr/bin/env python3
"""P4：detections.json 每条检出全量重写 2.5MB + fsync，在扫描线程同步执行。

真机 fnos-testbox：detections.json 1882 条 2.5MB（indent=1 比紧凑格式大约 30%）。100 条命中
= 250MB 写盘 + 100 次 fsync，全在扫描线程里同步做。

修复边界（不能越）：
- record()（扫描/监控线程）→ 节流，窗口内只置 _dirty
- set_quarantine / set_status / begin_action / finish_action → 必须同步落盘
  （test_pending_save_failure / test_persisted_after_reconcile 会重新从磁盘 load 验证）
- 不能用后台线程：test_reconcile_no_change_no_save 断言无变化时 save 不被调用
"""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(os.path.dirname(HERE), "fpk", "app")
sys.path.insert(0, APP)
_CACHE = os.environ.get("DEFEND_TEST_CACHE") or tempfile.mkdtemp(prefix="runiu-p4-")

import detections as detmod  # noqa: E402


def _finding(i):
    return {"path": "/vol1/1000/u/f%d.exe" % i, "sha256": "%064x" % i, "signature": "Sig%d" % i,
            "engine": "clamav", "severity": "high", "size": 12, "mtime": 1}


class ThrottledRecord(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="p4-", dir=_CACHE)
        self.store = detmod.DetectionStore(self.dir)

    def test_burst_writes_once(self):
        """100 条连续检出只写 1 次盘（第一条 last_save=0 立即落盘，其余进节流窗口）。"""
        with mock.patch.object(detmod, "DETECTIONS_FLUSH_INTERVAL", 1000.0), \
             mock.patch.object(self.store, "save", wraps=self.store.save) as save:
            for i in range(100):
                self.store.record(_finding(i), source="scan")
            self.assertEqual(save.call_count, 1, "节流窗口内不该重复写盘，实际 %d 次" % save.call_count)
        self.assertEqual(len(self.store.items), 100, "内存里必须 100 条都在")
        self.assertTrue(self.store._dirty)

    def test_fresh_boot_monotonic_below_interval_still_saves_first(self):
        """CI runner 新开机 monotonic() 可能 < 1.0：之前 _last_save=0.0 导致首条也不落盘（真踩过）。"""
        with mock.patch.object(detmod, "DETECTIONS_FLUSH_INTERVAL", 1000.0), \
             mock.patch.object(detmod.time, "monotonic", return_value=0.3), \
             mock.patch.object(self.store, "save") as save:
            self.store.record(_finding(1), source="scan")
            self.store.record(_finding(2), source="scan")
        self.assertEqual(save.call_count, 1, "monotonic=0.3 时首条仍应立即落盘")

    def test_flush_writes_pending(self):
        with mock.patch.object(detmod, "DETECTIONS_FLUSH_INTERVAL", 1000.0):
            for i in range(50):
                self.store.record(_finding(i), source="scan")
        self.assertTrue(self.store.flush())
        self.assertFalse(self.store._dirty)
        fresh = detmod.DetectionStore(self.dir)
        self.assertEqual(len(fresh.items), 50, "flush 后必须能从磁盘读回全部")

    def test_flush_noop_when_clean(self):
        """未脏时 flush 不能写盘（否则 watch-drain 每 2s 都会 fsync）。"""
        self.store.record(_finding(0), source="scan")  # 首次立即落盘，_dirty=False
        self.assertFalse(self.store._dirty)
        with mock.patch.object(self.store, "save") as save:
            self.assertTrue(self.store.flush())
        save.assert_not_called()

    def test_window_expiry_writes_again(self):
        with mock.patch.object(detmod, "DETECTIONS_FLUSH_INTERVAL", 1000.0):
            self.store.record(_finding(0), source="scan")
            self.store.record(_finding(1), source="scan")
        # 窗口过去后下一条必须落盘
        with mock.patch.object(detmod, "DETECTIONS_FLUSH_INTERVAL", 0.0), \
             mock.patch.object(self.store, "save", wraps=self.store.save) as save:
            self.store.record(_finding(2), source="scan")
        self.assertEqual(save.call_count, 1)

    def test_merge_path_also_throttled(self):
        """同文件版本重复检出走 _merge_hits 分支，同样不能每次写盘。"""
        f = _finding(7)
        self.store.record(f, source="scan")
        with mock.patch.object(detmod, "DETECTIONS_FLUSH_INTERVAL", 1000.0), \
             mock.patch.object(self.store, "save", wraps=self.store.save) as save:
            for _ in range(20):
                self.store.record(dict(f, engine="yara", signature="Yara.Sig"), source="monitor")
        self.assertEqual(save.call_count, 0, "合并分支在窗口内不该写盘")
        self.assertEqual(len(self.store.items), 1)

    def test_throttled_save_failure_does_not_lose_memory_state(self):
        """节流窗口内不写盘 → 不存在写盘失败；脏数据留给 flush 重试。"""
        with mock.patch.object(detmod, "DETECTIONS_FLUSH_INTERVAL", 1000.0):
            self.store.record(_finding(0), source="scan")
            for i in range(1, 10):
                self.store.record(_finding(i), source="scan")
        with mock.patch.object(self.store, "save", return_value=False):
            self.assertFalse(self.store.flush(), "写盘失败要如实返回 False")
        self.assertTrue(self.store._dirty, "失败后必须保持脏，下次重试")
        self.assertEqual(len(self.store.items), 10, "内存态不能丢")
        self.assertTrue(self.store.flush())
        self.assertEqual(len(detmod.DetectionStore(self.dir).items), 10)


class DispositionStaysSynchronous(unittest.TestCase):
    """处置动作必须同步落盘——崩溃后不能重复操作文件。"""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="p4-sync-", dir=_CACHE)
        self.store = detmod.DetectionStore(self.dir)

    def test_set_quarantine_persists_immediately(self):
        d = self.store.record(_finding(1), source="scan")
        with mock.patch.object(detmod, "DETECTIONS_FLUSH_INTERVAL", 1000.0):
            self.store.record(_finding(2), source="scan")  # 制造脏数据
        self.assertTrue(self.store._dirty)
        self.store.set_quarantine(d["id"], "q_abc")
        fresh = detmod.DetectionStore(self.dir)
        self.assertEqual(fresh.get(d["id"])["status"], detmod.STATUS_QUARANTINED)
        self.assertEqual(len(fresh.items), 2, "同步落盘要连带把脏数据一起写出去")

    def test_begin_action_persists_pending(self):
        d = self.store.record(_finding(1), source="scan")
        self.store.set_quarantine(d["id"], "q_abc")
        with mock.patch.object(detmod, "DETECTIONS_FLUSH_INTERVAL", 1000.0):
            self.store.record(_finding(2), source="scan")
        did = self.store.begin_action("q_abc", "deleted", "current")
        fresh = detmod.DetectionStore(self.dir)
        self.assertEqual(fresh.get(did)["_pending"], "deleted", "_pending 必须落盘")

    def test_finish_action_persists(self):
        d = self.store.record(_finding(1), source="scan")
        self.store.set_quarantine(d["id"], "q_abc")
        did = self.store.begin_action("q_abc", "deleted", "current")
        self.store.finish_action(did, detmod.STATUS_DELETED)
        fresh = detmod.DetectionStore(self.dir)
        self.assertEqual(fresh.get(did)["status"], detmod.STATUS_DELETED)
        self.assertNotIn("_pending", fresh.get(did))

    def test_sync_persist_failure_still_raises(self):
        """同步路径写盘失败必须抛 TaskError（调用方要回滚）——节流不能削弱这个契约。"""
        d = self.store.record(_finding(1), source="scan")
        self.store.set_quarantine(d["id"], "q_abc")
        with mock.patch.object(self.store, "save", return_value=False), \
             self.assertRaises(detmod.TaskError):
            self.store.begin_action("q_abc", "deleted", "current")

    def test_reconcile_no_change_still_no_save(self):
        """无变化对账不能写盘（既有契约，节流不能破坏）。"""
        d = self.store.record(_finding(1), source="scan")
        qid = detmod.quarantine_id("/vol/.q/a.exe.runiu")
        self.store.items[d["id"]]["status"] = detmod.STATUS_QUARANTINED
        self.store.items[d["id"]]["quarantine_id"] = qid
        with mock.patch.object(self.store, "save") as save:
            rec = self.store.reconcile_quarantine([{"qpath": "/vol/.q/a.exe.runiu", "orig": "/vol/a.exe", "sha256": "ab" * 32}])
        self.assertEqual(rec, {"linked": [], "reopened": []})
        save.assert_not_called()


class CompactSerialization(unittest.TestCase):
    def test_file_is_compact_and_loadable(self):
        d = tempfile.mkdtemp(prefix="p4-fmt-", dir=_CACHE)
        store = detmod.DetectionStore(d)
        for i in range(200):
            store.record(_finding(i), source="scan")
        store.flush()
        raw = open(store.path, encoding="utf-8").read()
        self.assertNotIn("\n", raw, "紧凑序列化不应有换行缩进")
        parsed = json.loads(raw)
        self.assertEqual(parsed["version"], 1)
        self.assertEqual(len(parsed["detections"]), 200)
        self.assertEqual(len(detmod.DetectionStore(d).items), 200)

    def test_compact_smaller_than_indented(self):
        """同样 200 条，紧凑格式必须明显小于 indent=1（实测 148KB vs 192KB，小 23%）。"""
        d = tempfile.mkdtemp(prefix="p4-size-", dir=_CACHE)
        store = detmod.DetectionStore(d)
        for i in range(200):
            store.record(_finding(i), source="scan")
        store.flush()
        compact = os.path.getsize(store.path)
        items = [store.items[i] for i in store.order if i in store.items]
        indented = len(json.dumps({"version": 1, "detections": items}, ensure_ascii=False, indent=1).encode("utf-8"))
        self.assertLess(compact, indented * 0.85, "紧凑 %d 字节 vs indent %d 字节" % (compact, indented))


if __name__ == "__main__":
    unittest.main()
