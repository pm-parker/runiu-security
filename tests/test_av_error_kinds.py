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
