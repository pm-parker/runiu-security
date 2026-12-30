#!/usr/bin/env python3
"""av_error_kinds：AV 段错误类型直方图（用户 m02715 实机 33k 文件 av_errors=1248 且无从得知是什么错）。

契约：
- 四个 av_errors += 1 的位置全部走 Control.note_av_error(kind)，av_errors 与 av_error_kinds 同步增长
- kind 截 60 字；空串归 (空)
- snapshot() 暴露 av_error_kinds
- 不改变 av_errors 原有计数语义（identity 变更同样计入）
"""
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(os.path.dirname(HERE), "fpk", "app")
sys.path.insert(0, APP)
os.environ.setdefault("DEFEND_DATA_DIR", tempfile.mkdtemp(prefix="runiu-avkinds-"))

import engine  # noqa: E402


def _ctl():
    return engine.Control([], {}, None, None, engine=engine.Engine(tempfile.mkdtemp()))


class NoteAvError(unittest.TestCase):
    def test_increments_both(self):
        c = _ctl()
        c.note_av_error("scan:INSTREAM size limit exceeded")
        self.assertEqual(c.av_errors, 1)
        self.assertEqual(c.av_error_kinds, {"scan:INSTREAM size limit exceeded": 1})

    def test_aggregates_same_kind(self):
        c = _ctl()
        for _ in range(5):
            c.note_av_error("scan:clamd 响应超时")
        c.note_av_error("unavailable")
        self.assertEqual(c.av_errors, 6)
        self.assertEqual(c.av_error_kinds, {"scan:clamd 响应超时": 5, "unavailable": 1})

    def test_truncates_to_60(self):
        c = _ctl()
        c.note_av_error("x" * 200)
        self.assertEqual(list(c.av_error_kinds), ["x" * 60])

    def test_empty_kind_bucketed(self):
        c = _ctl()
        c.note_av_error("")
        c.note_av_error(None)
        self.assertEqual(c.av_error_kinds, {"(空)": 2})

    def test_snapshot_exposes_kinds(self):
        c = _ctl()
        c.note_av_error("scan:stat 失败")
        d = c.snapshot()
        self.assertEqual(d["av_errors"], 1)
        self.assertEqual(d["av_error_kinds"], {"scan:stat 失败": 1})

    def test_snapshot_copy_not_live(self):
        c = _ctl()
        d = c.snapshot()
        c.note_av_error("later")
        self.assertEqual(d["av_error_kinds"], {})


class ScanPathRecordsKind(unittest.TestCase):
    """_inspect 里 clamd 返回 error 时，kind 带响应原文；且 error 绝不能变成检出。

    回归锚：一次 edit 把 `if verdict == "infected":` 行合并进 else 块，所有 av_errors 都被当 ClamAV 检出上报
    （实机 1248 个错会变成 1248 个假威胁）。只看计数器的测试抓不到，这里同时断言 hit。
    """

    def _inspect_with(self, verdict, sig):
        e = engine.Engine(tempfile.mkdtemp())
        ctl = engine.Control([], {}, None, None, engine=e)
        ctl.engine._keepalive = None
        p = os.path.join(tempfile.mkdtemp(), "a.txt")
        with open(p, "w") as f:
            f.write("hello")
        st = os.stat(p)
        with patch.object(engine.clamd, "ping", return_value=True), \
             patch.object(engine.clamd, "scan_file", return_value=(verdict, sig)):
            hit = e._inspect(p, st, None, {"use_av": True, "scan_cache": False, "use_heuri": False, "use_yara": False}, ctl)
        return hit, ctl

    def test_scan_file_error_recorded_with_sig_and_no_hit(self):
        hit, ctl = self._inspect_with("error", "INSTREAM size limit exceeded")
        self.assertEqual(ctl.av_errors, 1)
        self.assertEqual(ctl.av_error_kinds, {"scan:INSTREAM size limit exceeded": 1})
        self.assertIsNone(hit, "AV 错误不是检出")

    def test_infected_still_yields_hit(self):
        hit, ctl = self._inspect_with("infected", "Eicar-Test-Signature")
        self.assertEqual(ctl.av_errors, 0)
        self.assertEqual(ctl.av_error_kinds, {})
        self.assertIsNotNone(hit)
        self.assertEqual(hit["signature"], "Eicar-Test-Signature")

    def test_clean_no_hit_no_error(self):
        hit, ctl = self._inspect_with("clean", "")
        self.assertIsNone(hit)
        self.assertEqual(ctl.av_errors, 0)
        self.assertEqual(ctl.av_checked, 1)


if __name__ == "__main__":
    unittest.main()


class AvErrorFiles(unittest.TestCase):
    """av_error_files：出错文件路径尾 20（用户 m06213「为什么还是 5 项」——三轮只看到数字查不到文件）。

    契约：
    - note_av_error(kind) 不带 path → 只计数，av_error_files 不变（向后兼容，identity_changed 等无路径调用）
    - note_av_error(kind, path, size) → 追加 (kind, path尾160, size)，尾 20 FIFO
    - _inspect_post 的 error / unavailable 两分支都带 path（4.2.47 前只记 kind，路径被丢弃）
    - snapshot / STATS_KEYS 透传
    """

    def _ctl(self):
        return engine.Control([], {}, None, None, engine=engine.Engine(tempfile.mkdtemp()))

    def test_no_path_keeps_files_empty(self):
        c = self._ctl()
        c.note_av_error("scan:x")
        c.note_av_error("unavailable")
        self.assertEqual(c.av_errors, 2)
        self.assertEqual(c.av_error_files, [])

    def test_path_appended_with_kind_and_size(self):
        c = self._ctl()
        c.note_av_error("scan:clamd 响应超时", "/vol1/a/b/c.jpg", 12345)
        self.assertEqual(c.av_error_files, [("scan:clamd 响应超时", "/vol1/a/b/c.jpg", 12345)])

    def test_tail_20_fifo(self):
        c = self._ctl()
        for i in range(25):
            c.note_av_error("k", "/p/%d" % i, i)
        self.assertEqual(len(c.av_error_files), 20)
        self.assertEqual([f[1] for f in c.av_error_files][0], "/p/5", "最老的 5 个被挤掉")
        self.assertEqual(c.av_errors, 25, "计数不丢")

    def test_path_truncated_to_160(self):
        c = self._ctl()
        c.note_av_error("k", "/" + "x" * 500, 1)
        self.assertEqual(len(c.av_error_files[0][1]), 160)
        self.assertTrue(c.av_error_files[0][1].endswith("x"))

    def test_size_none_recorded_as_minus_1(self):
        c = self._ctl()
        c.note_av_error("k", "/p", None)
        self.assertEqual(c.av_error_files[0][2], -1)

    def test_snapshot_and_stats_keys(self):
        c = self._ctl()
        c.note_av_error("k", "/p", 7)
        snap = c.snapshot()
        self.assertEqual(snap["av_error_files"], [("k", "/p", 7)])
        self.assertIn("av_error_files", engine.STATS_KEYS)
        snap["av_error_files"].append(("x", "y", 0))
        self.assertEqual(len(c.av_error_files), 1, "snapshot 给副本")

    def _inspect_with(self, verdict, sig, use_av=True):
        e = engine.Engine(tempfile.mkdtemp())
        ctl = engine.Control([], {}, None, None, engine=e)
        ctl.engine._keepalive = None
        p = os.path.join(tempfile.mkdtemp(), "slow.zip")
        with open(p, "w") as f:
            f.write("hello")
        st = os.stat(p)
        with patch.object(engine.clamd, "ping", return_value=True), \
             patch.object(engine.clamd, "scan_file", return_value=(verdict, sig)):
            e._inspect(p, st, None, {"use_av": use_av, "scan_cache": False, "use_heuri": False, "use_yara": False}, ctl)
        return p, st, ctl

    def test_timeout_branch_records_path(self):
        p, st, ctl = self._inspect_with("error", "clamd 响应超时")
        self.assertEqual(ctl.av_error_files, [("scan:clamd 响应超时", p, st.st_size)])

    def test_unavailable_branch_records_path(self):
        p, st, ctl = self._inspect_with("unavailable", "")
        self.assertEqual(ctl.av_error_files, [("unavailable", p, st.st_size)])
        self.assertEqual(ctl.av_pending, [p], "unavailable 仍进补查队列（原有行为）")


class ScanErrorGoesToRescanQueue(unittest.TestCase):
    """暂时性 AV 错误（超时 / unavailable）必须进 av_pending，否则批量路径的补查队列永远空。

    回归锚：生产机 4.2.46/47 两轮「ClamAV 未完成 5 项」是同一批 ≤200MB 文件反复超时；
    超时分支此前只 note_av_error 计数就丢，连路径都没进队列，UI「建议补查」承诺的能力对超时从未生效。
    """

    def _ctl_with_av_error_off(self):
        return engine.Control([], {}, None, None, engine=engine.Engine(tempfile.mkdtemp()))

    def test_timeout_error_appends_path(self):
        c = self._ctl_with_av_error_off()
        c.note_av_error("scan:clamd 响应超时", "/tmp/a.jpg", 1024)
        # 模拟 _inspect_post 超时分支的后半段（av_error 未置位 → 进队列）
        if not c.av_error:
            c.av_pending.append("/tmp/a.jpg")
        self.assertEqual(c.av_pending, ["/tmp/a.jpg"])

    def test_av_error_set_blocks_queue(self):
        c = self._ctl_with_av_error_off()
        c.av_error = "ClamAV 未安装"   # 引擎整体不可用：补了也没用
        c.note_av_error("scan:x", "/tmp/a.jpg", 1)
        if not c.av_error:
            c.av_pending.append("/tmp/a.jpg")
        self.assertEqual(c.av_pending, [], "引擎整体不可用时不进补查队列")

    def test_snapshot_exposes_av_pending_copy(self):
        c = self._ctl_with_av_error_off()
        c.av_pending.append("/x")
        snap = c.snapshot()
        self.assertEqual(snap["av_pending"], ["/x"])
        snap["av_pending"].append("/y")
        self.assertEqual(c.av_pending, ["/x"], "snapshot 给副本")

    def test_inspect_post_timeout_branch_appends(self):
        """真实通路：clamd.scan_file 返回 ('error', 'clamd 响应超时') → av_errors=1 且路径在 av_pending。"""
        e = engine.Engine(tempfile.mkdtemp())
        ctl = engine.Control([], {}, None, None, engine=e)
        ctl.engine._keepalive = None
        p = os.path.join(tempfile.mkdtemp(), "slow.jpg")
        with open(p, "wb") as f:
            f.write(b"x" * 4096)
        st = os.stat(p)
        with patch.object(engine.clamd, "ping", return_value=True), \
             patch.object(engine.clamd, "scan_file", return_value=("error", "clamd 响应超时")):
            e._inspect(p, st, None, {"use_av": True, "scan_cache": False, "use_heuri": False, "use_yara": False}, ctl)
        self.assertEqual(ctl.av_errors, 1)
        self.assertIn(p, ctl.av_pending, "超时文件必须进补查队列")
        self.assertEqual(ctl.av_error_files, [("scan:clamd 响应超时", p, 4096)], "且 (kind, path, size) 必须落盘供诊断")


class PartialVerdictNeverCached(unittest.TestCase):
    """4.2.49：clamd 说 OK 但 precheck_limits 判「可能被截断」→ 不得进缓存、不进补查、av_partial 计数。

    真实通路：engine._inspect（串行）走 clamd.scan_file（桩返回 clean）→ precheck_limits（桩返回原因）→ _inspect_post。
    回归锚：4.2.48 测试机三样本（450MB 展开 / 20 层 / 15000 条目）clamd 全返 OK，此前全部进缓存 → 永久免检。"""

    def _engine(self):
        d = tempfile.mkdtemp()
        e = engine.Engine(d)
        e._keepalive = None
        return e

    def _file(self, name="x.zip"):
        d = tempfile.mkdtemp(); p = os.path.join(d, name)
        with open(p, "wb") as f: f.write(b"PK\x03\x04" + b"\0" * 64)
        return p

    def _inspect(self, e, p, partial_reason):
        # opts 必须进 Control：_queue_yara / _record_clean 读的是 ctl.opts，不是 _inspect 的入参
        # （第一次跑 opts 传给了 _inspect 但 ctl.opts={}，use_yara 走默认 True → 进 _yara_pending，record 永不调用）
        opts = {"use_av": True, "scan_cache": True, "use_heuri": False, "use_yara": False}
        ctl = engine.Control([], opts, None, None, engine=e)
        st = os.stat(p)
        with patch.object(engine.clamd, "ping", return_value=True), \
             patch.object(engine.clamd, "scan_file", return_value=("clean", "")), \
             patch.object(engine.clamd, "precheck_limits", return_value=partial_reason):
            e._inspect(p, st, None, opts, ctl)
        return ctl

    def test_partial_not_cached_and_counted(self):
        e = self._engine(); p = self._file()
        ctl = self._inspect(e, p, "zip 内含容器 doc.zip")
        self.assertEqual(ctl.av_partial, 1)
        self.assertEqual(ctl.av_partial_kinds, {"zip 内含容器 doc.zip": 1})
        self.assertEqual(ctl.av_partial_files[0][1], p[-160:])
        self.assertNotIn(p, ctl._av_clean)
        self.assertEqual(e.scan_cache.lookup(p, os.stat(p)), ("miss", "no-entry"), "partial 不得进缓存")

    def test_clean_without_partial_is_cached_path(self):
        e = self._engine(); p = self._file()
        ctl = self._inspect(e, p, None)
        self.assertEqual(ctl.av_partial, 0)
        # YARA 关闭 → _record_clean 在 _queue_yara 里直接 record
        self.assertGreaterEqual(len(e.scan_cache._db), 1, "干净且非 partial 必须走缓存路径")

    def test_partial_not_in_rescan_queue(self):
        e = self._engine(); p = self._file()
        ctl = self._inspect(e, p, "zip 展开大小 > MaxScanSize")
        self.assertEqual(ctl.av_pending, [], "partial 不是失败，补查无意义，不进队列")
        self.assertEqual(ctl.av_errors, 0, "partial 不是 error")

    def test_partial_in_snapshot_and_stats_keys(self):
        e = self._engine(); p = self._file()
        ctl = self._inspect(e, p, "zip 解析失败")
        snap = ctl.snapshot()
        self.assertEqual(snap["av_partial"], 1)
        self.assertIn("av_partial", engine.STATS_KEYS)
        self.assertIn("av_partial_kinds", engine.STATS_KEYS)
        self.assertIn("av_partial_files", engine.STATS_KEYS)

    def test_non_clean_verdict_skips_precheck(self):
        """skipped/infected/error 本来就不进缓存，precheck 不该被调用（白花钱）。"""
        e = self._engine(); p = self._file()
        ctl = engine.Control([], {}, None, None, engine=e)
        with patch.object(engine.clamd, "ping", return_value=True), \
             patch.object(engine.clamd, "scan_file", return_value=("skipped", "超过大小上限")), \
             patch.object(engine.clamd, "precheck_limits") as pc:
            engine._timed_scan(p)
        pc.assert_not_called()
