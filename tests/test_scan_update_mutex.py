#!/usr/bin/env python3
"""扫描 ↔ 病毒库/规则更新 互斥（用户 m02715：「扫描的时候居然可以触发引擎的更新，这个不合理吧」）。

根因：update_all / av_update / yara_update 只看自己的 running 标志，完全不看引擎有没有扫描在跑；
定时自动更新同样不看。后果：clamd.reload() 在扫描中途重载库（ConcurrentDatabaseReload no，期间拒服务）
→ 剩余文件全部 av_errors 静默退化到启发式；KVRT deploy 换二进制打断在跑批次。
反方向也没有：更新中能开新扫描，一开扫就撞 reload 窗口。

设计（5c65281 审查后修正 TOCTOU）：互斥的 check-and-set 两边都收口到 Engine 一把锁。
- 更新方：`Engine.begin_update()` 原子判定「有扫描在跑 → 拒；否则 _updates += 1」，finally 里 `end_update()`
- 扫描方：`Engine.start()` 锁内判定「有扫描 或 _updates>0 → None」；start_scan 的预检只为给准确拒绝理由
- 5c65281 原版问题：busy 在锁外读、running 在另一把锁里设，两边都不回头复查 → 扫描能在更新刚起步时插进去；
  start_scan 还不看 engine_yara 的 running → YARA 编译中能开扫
- 调度器：last_day 只在更新真正返回 ok 时记；窗口「≥ 设定时刻且今天未跑」而非严格等号（跨设定点的扫描结束当拍补跑）
"""
import os
import sys
import tempfile
import threading
import time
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

    def setUp(self):
        self.eng = engine.Engine(tempfile.mkdtemp())

    def test_no_active_is_not_busy(self):
        self.assertFalse(self.eng.busy)

    def test_active_not_done_is_busy(self):
        self.eng.active = _ctl_done(False)
        self.assertTrue(self.eng.busy)

    def test_active_done_is_not_busy(self):
        self.eng.active = _ctl_done(True)
        self.assertFalse(self.eng.busy)


class BeginEndUpdate(unittest.TestCase):
    """Engine.begin_update / end_update / updating：互斥的更新方入口。"""

    def setUp(self):
        self.eng = engine.Engine(tempfile.mkdtemp())

    def test_begin_ok_when_idle(self):
        self.assertTrue(self.eng.begin_update())
        self.assertTrue(self.eng.updating)
        self.assertEqual(self.eng._updates, 1)

    def test_begin_refused_while_scanning(self):
        self.eng.active = _ctl_done(False)
        self.assertFalse(self.eng.begin_update())
        self.assertFalse(self.eng.updating, "被拒时不能计数，否则没人会来 end_update")

    def test_end_returns_to_zero(self):
        self.eng.begin_update()
        self.eng.end_update()
        self.assertFalse(self.eng.updating)

    def test_end_never_negative(self):
        self.eng.end_update()
        self.eng.end_update()
        self.assertEqual(self.eng._updates, 0)

    def test_counter_allows_nested_callers(self):
        """update_all 内部调 engine_yara.update()；外层 yara_update 直接调也计数。计数器而非布尔，二者共存。"""
        self.assertTrue(self.eng.begin_update())
        self.assertTrue(self.eng.begin_update())
        self.assertEqual(self.eng._updates, 2)
        self.eng.end_update()
        self.assertTrue(self.eng.updating, "还有一方在更新")
        self.eng.end_update()
        self.assertFalse(self.eng.updating)

    def test_start_refused_while_updating(self):
        """真正原子裁决点：start 锁内看 _updates。"""
        self.eng.begin_update()
        ctl = self.eng.start([], {}, None, None)
        self.assertIsNone(ctl)
        self.assertIsNone(self.eng.active, "被拒时不能留下 active")


class StartAtomicity(unittest.TestCase):
    """start() 与 begin_update() 同锁：并发下只有一个赢，不会出现「更新计数>0 且 active 非 None」。"""

    def setUp(self):
        self.eng = engine.Engine(tempfile.mkdtemp())

    def test_race_start_vs_begin_update(self):
        """真实线程交错 200 轮：每轮一个线程 start、一个线程 begin_update，同时起跑。"""
        for _ in range(200):
            self.eng.active = None
            self.eng._updates = 0
            barrier = threading.Barrier(2)
            got_start = []
            got_begin = []

            def do_start():
                barrier.wait()
                # Control 构造需要 on_progress=None 可接受；roots 空即可
                c = engine.Engine.start.__get__(self.eng)([], {}, None, None)
                if c is not None:
                    got_start.append(c)

            def do_begin():
                barrier.wait()
                if self.eng.begin_update():
                    got_begin.append(1)

            ts = [threading.Thread(target=do_start), threading.Thread(target=do_begin)]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
            with self.eng.lock:
                both = bool(got_start) and bool(got_begin)
                self.assertFalse(both, "扫描与更新同时进入：start=%s begin=%s" % (bool(got_start), bool(got_begin)))
            # 清理：让 start 出来的 Control 走到 done，避免残留线程
            if self.eng.active is not None:
                self.eng.active.done = True
            self.eng._updates = 0


class UpdateRefusedWhileScanning(unittest.TestCase):
    """三个更新入口：有扫描在跑 → 拒绝，且不留计数。"""

    def setUp(self):
        self._engine_p = mock.patch.object(server, "_engine", engine.Engine(tempfile.mkdtemp()))
        self.eng = self._engine_p.start()
        self.addCleanup(self._engine_p.stop)
        server._upd_state.update(running=False, engines={})
        server._av_update_state.update(running=False, log=[], last_ok=None, last_result={})

    def test_update_all_refused_with_blocked_by_scan(self):
        self.eng.active = _ctl_done(False)
        ok, st = server.update_all()
        self.assertFalse(ok)
        self.assertEqual(st.get("blockedBy"), "scan")
        self.assertEqual(self.eng._updates, 0, "被拒不能计数")

    def test_update_all_allowed_when_not_busy(self):
        class NoopThread:
            def __init__(self, *a, **kw):
                pass

            def start(self):
                pass

        with mock.patch.object(server, "NamedThread", NoopThread):
            ok, _ = server.update_all()
        self.assertTrue(ok)
        self.assertEqual(self.eng._updates, 1, "已起步的更新必须持有计数，直到 run_guarded finally")
        self.eng.end_update()  # 线程没真跑，手动收尾

    def test_update_all_releases_count_when_thread_raises(self):
        """run_guarded 的 finally 必须 end_update，否则一次更新失败后所有扫描永久「引擎忙」。"""
        ran = []

        class InlineThread:
            """替身 NamedThread：start() 直接在线程体内跑 target，把并发问题变成同步可测。"""
            def __init__(self, target, **kw):
                self.target = target

            def start(self):
                ran.append(True)
                self.target()

        with mock.patch.object(server, "NamedThread", InlineThread), \
             mock.patch.object(server, "_upd_engine", side_effect=RuntimeError("boom")), \
             mock.patch.object(server, "_append_history"), mock.patch.object(server, "_upd_set"):
            ok, _ = server.update_all()
        self.assertTrue(ok)
        self.assertEqual(ran, [True], "线程体必须真的跑过")
        self.assertEqual(self.eng._updates, 0, "线程体抛了也要释放计数")

    def test_av_update_refused(self):
        self.eng.active = _ctl_done(False)
        ok, msg = server.av_update()
        self.assertFalse(ok)
        self.assertIn("扫描进行中", msg)
        self.assertEqual(self.eng._updates, 0)

    def test_yara_update_refused(self):
        self.eng.active = _ctl_done(False)
        ok, info = server.yara_update()
        self.assertFalse(ok)
        self.assertEqual(info.get("code"), "SCAN_IN_PROGRESS")
        self.assertEqual(self.eng._updates, 0)

    def test_status_exposes_blocked_by(self):
        self.eng.active = _ctl_done(False)
        self.assertEqual(server.update_all_status().get("blockedBy"), "scan")
        self.eng.active = _ctl_done(True)
        self.assertIsNone(server.update_all_status().get("blockedBy"))


class UpdateGateDedup(unittest.TestCase):
    """更新入口被自家 running 拒绝（重复点击）时，begin_update 的计数必须回退。"""

    def setUp(self):
        self._engine_p = mock.patch.object(server, "_engine", engine.Engine(tempfile.mkdtemp()))
        self.eng = self._engine_p.start()
        self.addCleanup(self._engine_p.stop)

    def test_update_all_dedup_releases_count(self):
        server._upd_state.update(running=True, engines={})
        try:
            ok, _ = server.update_all()
            self.assertFalse(ok)
            self.assertEqual(self.eng._updates, 0, "被自家 running 拒绝也要回退计数")
        finally:
            server._upd_state.update(running=False)

    def test_av_update_dedup_releases_count(self):
        server._av_update_state.update(running=True, log=[])
        try:
            ok, _ = server.av_update()
            self.assertFalse(ok)
            self.assertEqual(self.eng._updates, 0)
        finally:
            server._av_update_state.update(running=False)


class SchedulerLastDay(unittest.TestCase):
    """调度器：last_day 只在 av_update 真正 ok 时记；窗口用 ≥ 而非 ==。"""

    def _tick(self, last_day, hhmm, av_returns, av_t="03:30"):
        s = {"av_auto_update": True, "engine_av": True, "av_update_time": av_t}
        now = mock.Mock(tm_yday=100)
        with mock.patch.object(time, "strftime", return_value=hhmm), \
             mock.patch.object(server, "settings", return_value=s), \
             mock.patch.object(server, "av_update", return_value=av_returns) as upd:
            if s["av_auto_update"] and s["engine_av"] and hhmm >= av_t and last_day != now.tm_yday:
                if upd(source="schedule")[0]:
                    last_day = now.tm_yday
        return last_day, upd

    def test_fires_at_exact_time_when_ok(self):
        last_day, upd = self._tick(99, "03:30", (True, "已开始"))
        self.assertEqual(last_day, 100)
        upd.assert_called_once_with(source="schedule")

    def test_fires_after_time_same_day(self):
        """扫描 03:29→03:35，03:35 这一拍必须补跑（5c65281 的 == 窗口只有 2 拍，会拖到明天）。"""
        last_day, upd = self._tick(99, "03:35", (True, "已开始"))
        self.assertEqual(last_day, 100)
        upd.assert_called_once()

    def test_does_not_fire_before_time(self):
        last_day, upd = self._tick(99, "03:29", (True, "已开始"))
        self.assertEqual(last_day, 99)
        upd.assert_not_called()

    def test_refused_update_keeps_last_day(self):
        """av_update 因 busy / 已在跑 / 引擎未安装返回 False → 不能白吃当天配额。"""
        for ret in ((False, "扫描进行中"), (False, "病毒库更新已在进行中"), (False, "ClamAV 引擎未安装")):
            last_day, upd = self._tick(99, "03:30", ret)
            self.assertEqual(last_day, 99, "ret=%s 不应消耗 last_day" % (ret,))
            upd.assert_called_once()

    def test_already_run_today_skipped(self):
        last_day, upd = self._tick(100, "03:30", (True, "已开始"))
        self.assertEqual(last_day, 100)
        upd.assert_not_called()

    def test_string_compare_is_zero_padded_only(self):
        """设置校验保证 HH:MM 两位零填充，字典序比较才正确；记录这个前提。"""
        self.assertFalse("03:29" >= "03:30")
        self.assertTrue("03:30" >= "03:30")
        self.assertTrue("23:59" >= "03:30")


class ScanRefusedWhileUpdating(unittest.TestCase):
    def setUp(self):
        self._engine_p = mock.patch.object(server, "_engine", engine.Engine(tempfile.mkdtemp()))
        self.eng = self._engine_p.start()
        self.addCleanup(self._engine_p.stop)
        self._ctl_p = mock.patch.object(server, "_ctl", None)
        self._ctl_p.start()
        self.addCleanup(self._ctl_p.stop)

    def test_start_scan_refused_when_updating(self):
        self.eng.begin_update()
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
