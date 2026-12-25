#!/usr/bin/env python3
"""扫描 ↔ 病毒库/规则更新 互斥（用户 m02715：「扫描的时候居然可以触发引擎的更新，这个不合理吧」）。

根因：update_all / av_update / yara_update 只看自己的 running 标志，完全不看引擎有没有扫描在跑；
定时自动更新同样不看。后果：clamd.reload() 在扫描中途重载库（ConcurrentDatabaseReload no，期间拒服务）
→ 剩余文件全部 av_errors 静默退化到启发式；KVRT deploy 换二进制打断在跑批次。
反方向也没有：更新中能开新扫描，一开扫就撞 reload 窗口。

设计：Engine.busy 是唯一真相；更新方单向尊重引擎状态；引擎不感知更新（无环）。
- update_all / av_update / yara_update 入口：busy → 拒绝
- update_all_status()：暴露 blockedBy='scan' 供 UI 置灰
- 调度器：busy → 不消耗 last_day（扫描结束后同一分钟内仍会重试，不拖到明天）
- start_scan：更新中 → 拒绝
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(os.path.dirname(HERE), "fpk", "app")
sys.path.insert(0, APP)
_CACHE = os.environ.get("DEFEND_TEST_CACHE") or tempfile.mkdtemp(prefix="runiu-mutex-")
os.environ.setdefault("DEFEND_DATA_DIR", _CACHE)

import engine  # noqa: E402
import server  # noqa: E402


def _ctl_done(done):
    c = engine.Control([], {}, None, None)
    c.done = done
    return c


class BusyProperty(unittest.TestCase):
    """Engine.busy：纯状态判定，不依赖 server。"""

    def test_no_active_is_not_busy(self):
        e = engine.Engine(tempfile.mkdtemp())
        e.active = None
        self.assertFalse(e.busy)

    def test_active_not_done_is_busy(self):
        e = engine.Engine(tempfile.mkdtemp())
        e.active = _ctl_done(False)
        self.assertTrue(e.busy, "有扫描在跑（含 loading/paused/kvrt 阶段）必须算 busy")

    def test_active_done_is_not_busy(self):
        e = engine.Engine(tempfile.mkdtemp())
        e.active = _ctl_done(True)
        self.assertFalse(e.busy, "已终态的 Control 不算 busy（Engine.active 由 _run finally 清，但时序上可能先查后清）")


class UpdateRefusedWhileScanning(unittest.TestCase):
    def setUp(self):
        server._upd_state.update(running=False, engines={})
        server._av_update_state.update(running=False, log=[], last_ok=None, last_result={})
        self._engine_p = mock.patch.object(server, "_engine", engine.Engine(tempfile.mkdtemp()))
        self.eng = self._engine_p.start()
        self.addCleanup(self._engine_p.stop)

    def test_update_all_refused_with_blocked_by_scan(self):
        self.eng.active = _ctl_done(False)
        ok, st = server.update_all(source="test")
        self.assertFalse(ok)
        self.assertEqual(st.get("blockedBy"), "scan", "UI 据 blockedBy 置灰按钮，不能只靠用户点了才发现被拒")
        self.assertFalse(server._upd_state["running"], "被拒时不得把 running 置 True")

    def test_update_all_allowed_when_not_busy(self):
        self.eng.active = None
        with mock.patch.object(server, "settings", return_value={"engine_av": False, "engine_yara": False, "engine_kvrt": False}), \
             mock.patch.object(server, "_upd_set"), mock.patch.object(server, "_upd_engine"):
            ok, _ = server.update_all(source="test")
        self.assertTrue(ok)
        server._upd_state.update(running=False)

    def test_av_update_refused(self):
        self.eng.active = _ctl_done(False)
        ok, msg = server.av_update(source="test")
        self.assertFalse(ok)
        self.assertIn("扫描进行中", msg)
        self.assertFalse(server._av_update_state["running"])

    def test_yara_update_refused(self):
        self.eng.active = _ctl_done(False)
        ok, info = server.yara_update(source="test")
        self.assertFalse(ok)
        self.assertEqual(info.get("code"), "SCAN_IN_PROGRESS")

    def test_status_exposes_blocked_by(self):
        self.eng.active = _ctl_done(False)
        self.assertEqual(server.update_all_status().get("blockedBy"), "scan")
        self.eng.active = None
        self.assertIsNone(server.update_all_status().get("blockedBy"))


class SchedulerDoesNotConsumeDay(unittest.TestCase):
    """调度器 busy 时不写 last_day：否则 03:30 撞上扫描 → 当天不再重试。"""

    def setUp(self):
        self._engine_p = mock.patch.object(server, "_engine", engine.Engine(tempfile.mkdtemp()))
        self.eng = self._engine_p.start()
        self.addCleanup(self._engine_p.stop)

    def _tick_body(self, last_day, busy):
        """复刻 _av_housekeeping 一拍的判定（不跑 while True）。"""
        s = {"av_auto_update": True, "engine_av": True, "av_update_time": "03:30"}
        now = mock.Mock(tm_yday=100)
        import time as _t
        with mock.patch.object(_t, "strftime", return_value="03:30"), mock.patch.object(server, "settings", return_value=s), \
             mock.patch.object(server, "av_update") as upd:
            self.eng.active = _ctl_done(not busy)
            if s.get("av_auto_update") and s.get("engine_av") and _t.strftime("%H:%M", now) == "03:30" and last_day != now.tm_yday:
                if not server._engine.busy:
                    last_day = now.tm_yday
                    upd(source="schedule")
        return last_day, upd

    def test_busy_keeps_last_day_and_skips(self):
        last_day, upd = self._tick_body(last_day=99, busy=True)
        self.assertEqual(last_day, 99, "扫描中不能消耗 last_day")
        upd.assert_not_called()

    def test_not_busy_consumes_and_fires(self):
        last_day, upd = self._tick_body(last_day=99, busy=False)
        self.assertEqual(last_day, 100)
        upd.assert_called_once_with(source="schedule")


class ScanRefusedWhileUpdating(unittest.TestCase):
    def setUp(self):
        server._upd_state.update(running=False, engines={})
        server._av_update_state.update(running=False, log=[], last_ok=None, last_result={})
        self._ctl_p = mock.patch.object(server, "_ctl", None)
        self._ctl_p.start()
        self.addCleanup(self._ctl_p.stop)

    def test_start_scan_refused_when_update_all_running(self):
        server._upd_state["running"] = True
        ok, msg, _ = server.start_scan("full")
        self.assertFalse(ok)
        self.assertIn("更新中", msg)

    def test_start_scan_refused_when_av_update_running(self):
        server._av_update_state["running"] = True
        ok, msg, _ = server.start_scan("full")
        self.assertFalse(ok)
        self.assertIn("更新中", msg)

    def test_start_scan_not_blocked_by_update_when_idle(self):
        server._upd_state["running"] = False
        server._av_update_state["running"] = False
        # 不真正启动扫描：只验证「更新中」这道闸没拦。full 模式无根目录会被后面的检查拒绝，说明已越过本闸
        ok, msg, _ = server.start_scan("full")
        self.assertFalse(ok)
        self.assertNotIn("更新中", msg)


if __name__ == "__main__":
    unittest.main()
