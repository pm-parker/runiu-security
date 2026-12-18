#!/usr/bin/env python3
"""m08788 ②③：更新页「当前版本」引擎块含 Kaspersky；每次「检查并更新」在 history 只记一条整合事件。

之前的问题：①更新页引擎块只有 ClamAV/YARA，用户看到的 Kaspersky 只在病毒库块（而设置页另有独立卡片，
用户视角混乱）；②更新一次写 av_update + yara_update + kvrt_update（+各自 *_failed）多条，更新日志被
同一时刻的 3 条刷屏，看不出「这次更新整体怎么样」。"""

import sys
import unittest
from unittest import mock

sys.path.insert(0, "fpk/app")
sys.path.insert(0, ".")

import api_v1  # noqa: E402
import server  # noqa: E402
from test_update_threads import _wait_thread  # noqa: E402


class EngineBlockHasKaspersky(unittest.TestCase):
    """② 引擎块含 Kaspersky：/api/v1/definitions 的 engines 同时有 kaspersky_engine（引擎）和 kaspersky（库）。"""

    def test_engines_block_contains_kaspersky_engine(self):
        srv = mock.MagicMock()
        srv.clamd.db_version.return_value = {"daily": "28215", "main": "62"}
        srv.clamd.engine_version.return_value = "1.4.2"
        srv.engine_yara.db_version.return_value = {"version": "0.12.0"}
        srv.settings.return_value = {"engine_av": True, "engine_yara": True, "engine_kvrt": True}
        srv.engine_kvrt.available.return_value = True
        srv.engine_kvrt.version.return_value = "15.0.19.0"
        srv.update_all_status.return_value = {"running": False}
        srv._history.return_value = []
        with mock.patch.object(api_v1, "_defs_lock"), mock.patch.object(api_v1, "_install_jobs", {}), \
             mock.patch.object(api_v1, "_defs_last_check", {}):
            d = api_v1.definitions(srv)
        eng = d["engines"]
        self.assertEqual(eng["kaspersky_engine"]["current"], "15.0.19.0", "引擎块必须有 Kaspersky 引擎版本")
        self.assertTrue(eng["kaspersky_engine"]["enabled"])
        self.assertEqual(eng["kaspersky"]["current"], "15.0.19.0", "病毒库块的 Kaspersky 库版本保留")
        self.assertEqual(eng["clamav"]["current"], "1.4.2", "ClamAV 引擎版本走 engine_version()（不是 daily 库版本）")

    def test_kaspersky_disabled_hides_from_engine_block(self):
        srv = mock.MagicMock()
        srv.clamd.db_version.return_value = {"daily": "28215"}
        srv.clamd.engine_version.return_value = "1.4.2"
        srv.engine_yara.db_version.return_value = {"version": "0.12.0"}
        srv.settings.return_value = {"engine_av": True, "engine_yara": True, "engine_kvrt": False}
        srv.engine_kvrt.available.return_value = False
        srv.update_all_status.return_value = {"running": False}
        srv._history.return_value = []
        with mock.patch.object(api_v1, "_defs_lock"), mock.patch.object(api_v1, "_install_jobs", {}), \
             mock.patch.object(api_v1, "_defs_last_check", {}):
            d = api_v1.definitions(srv)
        self.assertFalse(d["engines"]["kaspersky_engine"]["enabled"])
        self.assertEqual(d["engines"]["kaspersky_engine"]["current"], "")


class SingleMergedUpdateEvent(unittest.TestCase):
    """③ 一次更新 = 一条 update_all：含每个引擎/库结果；不再逐引擎写 av_update/yara_update/kvrt_update。"""

    def _run(self, kvrt_on, kvrt_needs, kvrt_ok):
        s = {"engine_av": True, "engine_yara": True, "engine_kvrt": kvrt_on}
        hist = []
        self.enterContext(mock.patch.object(server, "settings", return_value=s))
        self.enterContext(mock.patch.object(server, "_append_history", side_effect=lambda h: hist.append(h)))
        self.enterContext(mock.patch.object(server.clamd, "available", return_value=True))
        self.enterContext(mock.patch.object(server.clamd, "ping", return_value=False))
        self.enterContext(mock.patch.object(server.clamd, "update", return_value=(True, {"changed": 0, "latest": True})))
        self.enterContext(mock.patch.object(server, "_describe_av", return_value="已是最新"))
        self.enterContext(mock.patch.object(server.clamd, "db_version", return_value={"daily": "28215"}))
        self.enterContext(mock.patch.object(server.engine_yara, "available", return_value=True))
        self.enterContext(mock.patch.object(server.engine_yara, "update", return_value=(True, {"latest": True, "version": "0.12.0"})))
        self.enterContext(mock.patch.object(server.engine_yara, "status", return_value={"version": "0.12.0"}))
        self.enterContext(mock.patch.object(server.engine_kvrt, "available", return_value=kvrt_on))
        self.enterContext(mock.patch.object(server.engine_kvrt, "version", return_value="15.0.19.0"))
        self.enterContext(mock.patch.object(server.engine_kvrt, "needs_update", return_value={"has_update": kvrt_needs}))
        self.enterContext(mock.patch.object(server.engine_kvrt, "update",
                                            return_value=(kvrt_ok, {"version": "15.0.20.0"} if kvrt_ok else {"error": "HTTP 503"})))
        server._upd_state.update(running=False, engines={})
        ok, _ = server.update_all(source="manual")
        self.assertTrue(ok)
        self.assertTrue(_wait_thread("update-all"))
        return server.update_all_status(), hist

    def test_one_event_with_per_engine_results(self):
        st, hist = self._run(kvrt_on=True, kvrt_needs=True, kvrt_ok=True)
        kinds = [h["kind"] for h in hist]
        self.assertEqual(kinds.count("update_all"), 1, "一次更新只记一条整合事件，实际 %s" % kinds)
        for legacy in ("av_update", "yara_update", "kvrt_update", "av_update_failed", "yara_update_failed", "kvrt_update_failed"):
            self.assertNotIn(legacy, kinds, "不再逐引擎写 %s" % legacy)
        ev = next(h for h in hist if h["kind"] == "update_all")
        self.assertEqual(ev["results"], {"clamav": "latest", "yara": "latest", "kaspersky": "updated"})
        self.assertEqual(ev["changed"], ["kaspersky"])
        self.assertEqual(ev["latest"], ["clamav", "yara"])
        self.assertEqual(ev["failed"], [])
        self.assertIn("Kaspersky", ev["summary"])
        self.assertIn("已更新", ev["summary"])
        self.assertGreaterEqual(ev["secs"], 0)

    def test_failed_recorded_in_same_event(self):
        st, hist = self._run(kvrt_on=True, kvrt_needs=True, kvrt_ok=False)
        ev = next(h for h in hist if h["kind"] == "update_all")
        self.assertEqual(ev["failed"], ["kaspersky"])
        self.assertEqual(ev["results"]["kaspersky"], "failed")
        self.assertIn("Kaspersky 更新失败", ev["summary"])

    def test_kaspersky_off_recorded_as_skipped(self):
        st, hist = self._run(kvrt_on=False, kvrt_needs=False, kvrt_ok=True)
        ev = next(h for h in hist if h["kind"] == "update_all")
        self.assertEqual(ev["results"]["kaspersky"], "skipped")


class UpdateLogsRenderMergedEvent(unittest.TestCase):
    """③ 更新日志把整合事件按引擎展开成 notes，一条对一次更新。"""

    def test_merged_event_notes(self):
        srv = mock.MagicMock()
        srv._history.return_value = [{"kind": "update_all", "ts": 1700000000,
                                      "results": {"clamav": "latest", "yara": "updated", "kaspersky": "failed"},
                                      "summary": "已更新 YARA-X；Kaspersky 更新失败"}]
        out = api_v1.update_logs(srv, {})
        self.assertEqual(len(out["items"]), 1)
        it = out["items"][0]
        self.assertEqual(it["version"], "已更新 YARA-X；Kaspersky 更新失败")
        self.assertEqual(it["notes"], ["ClamAV：已是最新", "YARA-X：已更新", "Kaspersky：更新失败"])

    def test_legacy_events_still_render(self):
        srv = mock.MagicMock()
        srv._history.return_value = [{"kind": "kvrt_update", "ts": 1700000000, "version": "15.0.19.0"}]
        out = api_v1.update_logs(srv, {})
        self.assertEqual(out["items"][0]["notes"], ["Kaspersky：已更新到 15.0.19.0"])

if __name__ == "__main__":
    unittest.main()
