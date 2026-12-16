"""C2 回归：周计划七天均能保存并在所选日运行；总览计数反映实际受保护目录。

4.0.7 实际故障：cron dow（0/7=周日, 1=周一…6=周六）与 Python tm_wday（0=周一…6=周日）
直接比较 → 周日计划因 '7' 越界存不上（422），周一~周六计划各延后一天触发。
scheduler 之前零测试覆盖，这里一并锁定 parse_cron / matches / next_run / Scheduler.load 自愈。
"""
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fpk" / "app"))

import scheduler  # noqa: E402

DAYS = {  # 2026-12-20 是周日；键用契约 weekday（0=周日…6=周六）
    0: time.mktime((2026, 12, 20, 3, 30, 0, 0, 0, -1)),
    1: time.mktime((2026, 12, 21, 3, 30, 0, 0, 0, -1)),
    2: time.mktime((2026, 12, 22, 3, 30, 0, 0, 0, -1)),
    3: time.mktime((2026, 12, 23, 3, 30, 0, 0, 0, -1)),
    4: time.mktime((2026, 12, 24, 3, 30, 0, 0, 0, -1)),
    5: time.mktime((2026, 12, 25, 3, 30, 0, 0, 0, -1)),
    6: time.mktime((2026, 12, 26, 3, 30, 0, 0, 0, -1)),
}


def ui_weekday_to_cron(ui_wd):
    """复刻 api_v1._spec_to_cron 的 weekly 分支：weekday 0 → cron 7。"""
    return "30 3 * * %d" % (7 if ui_wd == 0 else ui_wd)


class WeekdaySemanticsTests(unittest.TestCase):
    def test_all_seven_weekdays_parse(self):
        for ui_wd in range(7):
            with self.subTest(weekday=ui_wd):
                scheduler.parse_cron(ui_weekday_to_cron(ui_wd))  # 周日不再 ValueError

    def test_each_weekday_fires_only_on_its_day(self):
        for ui_wd in range(7):
            with self.subTest(weekday=ui_wd):
                spec = scheduler.parse_cron(ui_weekday_to_cron(ui_wd))
                hits = [d for d, t in DAYS.items() if scheduler.matches(spec, t)]
                self.assertEqual(hits, [ui_wd])

    def test_wrong_hour_or_minute_does_not_fire(self):
        spec = scheduler.parse_cron("30 3 * * 1")
        self.assertFalse(scheduler.matches(spec, DAYS[1] + 60))   # 03:31
        self.assertFalse(scheduler.matches(spec, DAYS[1] - 1800))  # 03:00

    def test_cron_0_and_7_both_mean_sunday(self):
        for expr in ("30 3 * * 0", "30 3 * * 7"):
            spec = scheduler.parse_cron(expr)
            self.assertEqual(spec["dow"], {0}, expr)
            self.assertTrue(scheduler.matches(spec, DAYS[0]), expr)

    def test_dow_ranges_and_steps_normalised(self):
        self.assertEqual(sorted(scheduler.parse_cron("0 3 * * 0-6")["dow"]), [0, 1, 2, 3, 4, 5, 6])
        self.assertEqual(sorted(scheduler.parse_cron("0 3 * * */2")["dow"]), [0, 2, 4, 6])
        self.assertEqual(sorted(scheduler.parse_cron("0 3 * * 6-7")["dow"]), [0, 6])
        with self.assertRaises(ValueError):
            scheduler.parse_cron("0 3 * * 8")
        with self.assertRaises(ValueError):
            scheduler.parse_cron("0 3 * * 7-1")

    def test_daily_unaffected(self):
        spec = scheduler.parse_cron("0 3 * * *")
        for t in DAYS.values():
            self.assertTrue(scheduler.matches(spec, t - 1800))  # 03:00
            self.assertFalse(scheduler.matches(spec, t + 60))


class NextRunTests(unittest.TestCase):
    def test_next_run_weekly(self):
        mon_after = DAYS[1] + 1800  # 周一 04:00，已过当天 03:30
        self.assertEqual(scheduler.next_run(scheduler.parse_cron("30 3 * * 1"), mon_after), "2026-12-28 03:30")
        self.assertEqual(scheduler.next_run(scheduler.parse_cron("30 3 * * 7"), mon_after), "2026-12-27 03:30")

    def test_next_run_daily(self):
        self.assertEqual(scheduler.next_run(scheduler.parse_cron("0 3 * * *"), DAYS[1] + 60), "2026-12-22 03:00")


class SchedulerLoadTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="c2-", dir=os.path.expanduser("~/.cache"))

    def test_load_recomputes_stale_next(self):
        # 升级前持久化的 next 用错误语义算出来（周一计划显示成周二）。load() 必须重算。
        path = os.path.join(self.dir, "schedule.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"job_x": {"id": "job_x", "cron": "30 3 * * 1", "mode": "quick", "roots": [], "enabled": True,
                                 "next": "2026-12-22 03:30"}}, f)
        with patch.object(scheduler.time, "time", return_value=DAYS[1] + 1800):
            s = scheduler.Scheduler(self.dir, lambda j: None)
        self.assertEqual(s.jobs["job_x"]["next"], "2026-12-28 03:30")

    def test_load_tolerates_bad_cron(self):
        with open(os.path.join(self.dir, "schedule.json"), "w", encoding="utf-8") as f:
            json.dump({"job_bad": {"id": "job_bad", "cron": "not a cron", "enabled": True}}, f)
        s = scheduler.Scheduler(self.dir, lambda j: None)
        self.assertEqual(s.jobs, {})

    def test_tick_fires_on_correct_day(self):
        fired = []
        s = scheduler.Scheduler(self.dir, fired.append)
        rec = s.put({"cron": "30 3 * * 7", "mode": "quick"})  # 周日
        self.assertEqual(s.tick(DAYS[1]), [])            # 周一 03:30 不触发
        self.assertEqual(fired, [])
        got = s.tick(DAYS[0])                              # 周日 03:30 触发
        self.assertEqual([j["id"] for j in got], [rec["id"]])
        self.assertEqual(len(fired), 1)
        self.assertEqual(s.tick(DAYS[0]), [])             # 同一分钟不重复触发
        self.assertEqual(len(fired), 1)


# ---------------------------------------------------------------- api_v1 层
_CACHE = os.path.expanduser("~/.cache")
os.makedirs(_CACHE, exist_ok=True)
os.environ.setdefault("TRIM_APPDEST", tempfile.mkdtemp(prefix="c2-app-", dir=_CACHE))
os.environ.setdefault("TRIM_PKGVAR", tempfile.mkdtemp(prefix="c2-var-", dir=_CACHE))
os.environ.setdefault("DEFEND_SOCKET", os.path.join(os.environ["TRIM_PKGVAR"], "app.sock"))
import api_v1  # noqa: E402
import server  # noqa: E402


class PutScheduleWeekdayTests(unittest.TestCase):
    """UI 选「周日」必须能保存；cron 落盘为 7 且能被 scheduler 解析。"""

    def _srv(self):
        s = Mock()
        s._sched.jobs = {}
        s._sched.put.side_effect = lambda job: dict(job)
        s._append_history = Mock()
        return s

    def test_sunday_schedule_can_be_saved(self):
        srv = self._srv()
        out = api_v1.put_schedule(srv, None, {"name": "周日全盘", "mode": "full", "frequency": "weekly", "weekday": 0, "time": "03:30"})
        self.assertEqual(out["weekday"], 0)
        self.assertEqual(out["frequency"], "weekly")
        job = srv._sched.put.call_args.args[0]
        scheduler.parse_cron(job["cron"])  # 不抛
        self.assertEqual(job["cron"], "30 3 * * 7")

    def test_every_weekday_round_trips(self):
        for ui_wd in range(7):
            with self.subTest(weekday=ui_wd):
                srv = self._srv()
                out = api_v1.put_schedule(srv, None, {"name": "w%d" % ui_wd, "frequency": "weekly", "weekday": ui_wd, "time": "03:30"})
                self.assertEqual(out["weekday"], ui_wd)

    def test_invalid_weekday_rejected(self):
        for bad in (7, -1, "x", None):
            with self.subTest(weekday=bad), self.assertRaises(api_v1.V1Error):
                api_v1.put_schedule(self._srv(), None, {"name": "n", "frequency": "weekly", "weekday": bad})


class OverviewDirectoryCountTests(unittest.TestCase):
    """总览 effectiveDirectoryCount 必须是 per-dir 实际受保护数，不是授权数。"""

    def _srv(self, roots, effective_flags, running=True):
        s = Mock()
        s.status.return_value = {"watch": {"running": running}, "av": {"available": True, "db_ready": True},
                                 "yara": {"available": True, "db_ready": True}, "settings": {"engine_av": True, "engine_yara": True}}
        s.settings.return_value = {"engine_av": True, "engine_yara": True, "realtime_protect": True, "watch_enabled": True}
        s.authorized_roots.return_value = roots
        s._tasks.active.return_value = None
        s._tasks.latest_finished.return_value = None
        s._dets.query.return_value = ([], None, None, 0)
        s._quarantine_roots.return_value = []
        s.path_allowed_for.return_value = lambda p: True
        s.scheduler_parse_cron.side_effect = scheduler.parse_cron
        s._sched.list.return_value = []
        items = [{"id": "d%d" % i, "displayPath": r, "effective": ef} for i, (r, ef) in enumerate(zip(roots, effective_flags))]
        return s, items

    def test_count_is_effective_not_configured(self):
        roots = ["/vol1/a", "/vol1/b", "/vol1/c"]
        srv, items = self._srv(roots, [True, False, True])  # b 被用户关掉或目录不存在
        with patch.object(api_v1, "watches", return_value={"items": items}), \
             patch.object(api_v1.quarantine, "list_items", return_value=[]), \
             patch.object(api_v1, "definitions", return_value={"installedAt": None}), \
             patch.object(api_v1, "_defs_version", return_value=None):
            o = api_v1.overview(srv, None)
        self.assertEqual(o["configuredDirectoryCount"], 3)
        self.assertEqual(o["effectiveDirectoryCount"], 2)

    def test_watcher_down_means_zero_effective(self):
        roots = ["/vol1/a", "/vol1/b"]
        srv, items = self._srv(roots, [False, False], running=False)
        with patch.object(api_v1, "watches", return_value={"items": items}), \
             patch.object(api_v1.quarantine, "list_items", return_value=[]), \
             patch.object(api_v1, "definitions", return_value={"installedAt": None}), \
             patch.object(api_v1, "_defs_version", return_value=None):
            o = api_v1.overview(srv, None)
        self.assertEqual(o["configuredDirectoryCount"], 2)
        self.assertEqual(o["effectiveDirectoryCount"], 0)
        self.assertEqual(o["health"], "warn")

    def test_watches_failure_falls_back_not_crash(self):
        srv, _ = self._srv(["/vol1/a"], [True])
        with patch.object(api_v1, "watches", side_effect=RuntimeError("boom")), \
             patch.object(api_v1.quarantine, "list_items", return_value=[]), \
             patch.object(api_v1, "definitions", return_value={"installedAt": None}), \
             patch.object(api_v1, "_defs_version", return_value=None):
            o = api_v1.overview(srv, None)
        self.assertEqual(o["effectiveDirectoryCount"], 1)  # 退回旧算法：running 且 protect_on → len(roots)


class ScheduleSkipReasonTests(unittest.TestCase):
    """#3 C2 后半句：冲突 / 无引擎 / 无目录须留下跳过原因。"""

    def test_on_schedule_skip_writes_history_with_reason(self):
        for reason in ("已有扫描在进行中", "两个引擎都已关闭，请在「设置」里至少开启一个", "没有可扫描的目录（未授权或存储卷未挂载）"):
            with self.subTest(reason=reason), \
                 patch.object(server, "start_scan", return_value=(False, reason, None)) as ss, \
                 patch.object(server, "_append_history") as hist:
                server._on_schedule({"id": "job_a", "name": "每日", "mode": "quick", "roots": []})
            ss.assert_called_once()
            self.assertEqual(ss.call_args.kwargs["schedule_id"], "job_a")
            hist.assert_called_once()
            e = hist.call_args.args[0]
            self.assertEqual(e["kind"], "schedule_skipped")
            self.assertEqual(e["id"], "job_a")
            self.assertEqual(e["reason"], reason)

    def test_on_schedule_success_writes_nothing_extra(self):
        with patch.object(server, "start_scan", return_value=(True, "ok", {"id": "s1"})), \
             patch.object(server, "_append_history") as hist:
            server._on_schedule({"id": "job_a", "mode": "quick"})
        hist.assert_not_called()  # scan_start 由 start_scan 自己记

    def test_last_run_prefers_latest_and_tells_outcome(self):
        hist = [
            {"kind": "scan_start", "schedule_id": "job_a", "source": "schedule", "ts": 100},
            {"kind": "schedule_skipped", "schedule_id": "job_a", "source": "schedule", "ts": 200, "reason": "已有扫描在进行中"},
            {"kind": "schedule_skipped", "schedule_id": "job_b", "source": "schedule", "ts": 300, "reason": "x"},
            {"kind": "scan_start", "source": "manual", "schedule_id": None, "ts": 400},
        ]
        self.assertEqual(api_v1._schedule_last_run(hist, "job_a"), {"at": 200, "outcome": "skipped", "reason": "已有扫描在进行中"})
        self.assertEqual(api_v1._schedule_last_run(hist, "job_b")["outcome"], "skipped")
        self.assertIsNone(api_v1._schedule_last_run(hist, "job_c"))

    def test_last_run_started_when_only_scan_start(self):
        hist = [{"kind": "scan_start", "schedule_id": "job_a", "source": "schedule", "ts": 100}]
        self.assertEqual(api_v1._schedule_last_run(hist, "job_a"), {"at": 100, "outcome": "started", "reason": None})

    def test_legacy_scan_start_without_schedule_id_is_ignored(self):
        # 4.0.8 之前的 scan_start 不带 schedule_id；不能把它当某个计划的「上次运行」
        hist = [{"kind": "scan_start", "source": "schedule", "ts": 100}]
        self.assertIsNone(api_v1._schedule_last_run(hist, "job_a"))

    def test_schedules_output_carries_last_run(self):
        srv = Mock()
        srv._sched.list.return_value = [{"id": "job_a", "cron": "0 3 * * *", "mode": "quick", "enabled": True, "roots": [], "next": None}]
        srv._history.return_value = [{"kind": "schedule_skipped", "schedule_id": "job_a", "source": "schedule", "ts": 5, "reason": "r"}]
        out = api_v1.schedules(srv, None)
        self.assertEqual(out["items"][0]["lastRun"]["outcome"], "skipped")
        srv._history.assert_called_once()  # 整个列表只读一次 history


if __name__ == "__main__":
    unittest.main()
