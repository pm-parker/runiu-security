"""每日更新守卫 + 缓存失效只在真变了时：两个让「重扫不命中」长存的真因（4.2.41 history.jsonl 实测）。

① _av_housekeeping 的 last_day 是进程局部变量，每次重启归零；叠加 `hhmm >= 设定时刻` 窗口语义
   → 每次重启第一拍都重跑一轮 av_update + yara_update（history 里 10 次全在重启时刻）。
② yara_update 只要 ok 就 cache_invalidate()，不看 changed → 上述每次白跑都把 33k 条缓存全清
   （27 次 yara_update 里 25 次 changed=False）。
"""
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fpk" / "app"))


def _server():
    """直接 import server（不 reload，不设 TRIM_PKGVAR）：默认 DATA_DIR 在 fpk/app/var，不碰 /tmp 触发 guard。
    各测试自己把 HISTORY_FILE patch 到临时文件——被测函数只读这个。"""
    import server
    return server


class _HistCase(unittest.TestCase):
    """公共：独立 history.jsonl + 历史文件 patch。"""

    def setUp(self):
        import shutil
        self.tmp = tempfile.mkdtemp(prefix="runiu-hist-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.srv = _server()
        self.hist = os.path.join(self.tmp, "history.jsonl")
        p = mock.patch.object(self.srv, "HISTORY_FILE", self.hist)
        p.start()
        self.addCleanup(p.stop)

    def _write(self, *entries):
        with open(self.hist, "w", encoding="utf-8") as f:
            for e in entries:
                f.write(json.dumps(e) + "\n")


class LastScheduledDay(_HistCase):

    def test_no_history_returns_zero(self):
        self.assertEqual(self.srv._last_scheduled_day("av_update"), 0)

    def test_picks_last_matching_scheduled_entry_not_first(self):
        d1 = time.localtime(time.time() - 2 * 86400)
        d2 = time.localtime(time.time() - 86400)
        self._write(
            {"kind": "av_update", "source": "schedule", "ts": int(time.mktime(d1)), "changed": 2},
            {"kind": "av_update", "source": "schedule", "ts": int(time.mktime(d2)), "changed": 3},
        )
        self.assertEqual(self.srv._last_scheduled_day("av_update"), d2.tm_yday)

    def test_ignores_manual_and_bootstrap(self):
        now = int(time.time())
        self._write(
            {"kind": "av_update", "source": "manual", "ts": now, "changed": 1},
            {"kind": "yara_update", "source": "bootstrap", "ts": now, "changed": True},
        )
        self.assertEqual(self.srv._last_scheduled_day("av_update"), 0)
        self.assertEqual(self.srv._last_scheduled_day("yara_update"), 0)

    def test_corrupt_history_returns_zero(self):
        with open(self.hist, "w") as f:
            f.write("{not json\n" * 5)
        self.assertEqual(self.srv._last_scheduled_day("av_update"), 0)

    def test_today_scheduled_run_suppresses_refire_after_restart(self):
        """核心场景：今天已跑过 → 重启后 _av_housekeeping 不该再触发。"""
        now = int(time.time())
        self._write(
            {"kind": "av_update", "source": "schedule", "ts": now, "changed": 0},
            {"kind": "yara_update", "source": "schedule", "ts": now, "changed": False},
        )
        self.assertEqual(self.srv._last_scheduled_day("av_update"), time.localtime(now).tm_yday)
        self.assertEqual(self.srv._last_scheduled_day("yara_update"), time.localtime(now).tm_yday)


class HousekeepingRestoresLastDay(_HistCase):

    def test_housekeeping_seeds_last_day_from_history(self):
        today = int(time.time())
        self._write(
            {"kind": "av_update", "source": "schedule", "ts": today, "changed": 0},
            {"kind": "yara_update", "source": "schedule", "ts": today, "changed": False},
        )
        # 让循环只跑一拍就退出：sleep 抛 StopIteration
        fired = {}
        with mock.patch.object(self.srv.time, "sleep", side_effect=[None, StopIteration]), \
             mock.patch.object(self.srv, "settings", return_value={"av_auto_update": True, "engine_av": True, "engine_yara": True,
                                                                   "yara_auto_update": True, "av_idle_stop_min": 0,
                                                                   "av_update_time": "00:00", "yara_update_time": "00:00"}), \
             mock.patch.object(self.srv, "av_update", side_effect=lambda source="manual": (fired.setdefault("av", source), (True, ""))[1]) as av, \
             mock.patch.object(self.srv, "yara_update", side_effect=lambda source="manual": (fired.setdefault("yara", source), (True, {"changed": False}))[1]) as ya, \
             mock.patch.object(self.srv.clamd, "ping", return_value=False), \
             mock.patch.object(self.srv.engine_yara, "available", return_value=True):
            self.srv._yara_bootstrapped[0] = True  # 跳过 bootstrap 分支
            with self.assertRaises(StopIteration):
                self.srv._av_housekeeping()
        av.assert_not_called()
        ya.assert_not_called()


class YaraUpdateRespectsChanged(_HistCase):
    def _run(self, info):
        eng = mock.MagicMock()
        eng.begin_update.return_value = True
        with mock.patch.object(self.srv, "_engine", eng), \
             mock.patch.object(self.srv.engine_yara, "available", return_value=True), \
             mock.patch.object(self.srv.engine_yara, "update", return_value=(True, info)):
            ok, out = self.srv.yara_update(source="schedule")
        return ok, out, eng

    def test_unchanged_rules_do_not_invalidate_cache(self):
        ok, _, eng = self._run({"changed": False, "version": "20261227"})
        self.assertTrue(ok)
        eng.cache_invalidate.assert_not_called()

    def test_changed_rules_invalidate_cache(self):
        ok, _, eng = self._run({"changed": True, "version": "20261228"})
        self.assertTrue(ok)
        eng.cache_invalidate.assert_called_once()

    def test_missing_changed_key_is_treated_as_unchanged(self):
        # 保守：info 没有 changed 字段（旧版 engine_yara）→ 不清；宁可缓存多活一轮也不要白清 33k
        ok, _, eng = self._run({"version": "20261227"})
        self.assertTrue(ok)
        eng.cache_invalidate.assert_not_called()


if __name__ == "__main__":
    unittest.main()
