#!/usr/bin/env python3
"""PR-C：Kaspersky 并入统一病毒库更新 + 用户可见文案改英文。

用户 m08192：「把卡巴斯基反病毒引擎写成英文，不要中文描述」。
契约：engine key 固定为 kaspersky / kvrt（api.js ENGINE_LABEL、scan_snapshot、history 都靠它匹配），只改显示名。
"""
import glob
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
APP = os.path.join(ROOT, "fpk", "app")
sys.path.insert(0, APP)
os.environ.setdefault("DEFEND_DATA_DIR", os.environ.get("DEFEND_TEST_CACHE") or tempfile.mkdtemp(prefix="runiu-prc-"))

import api_v1  # noqa: E402
import server  # noqa: E402


def _srv(kvrt_on=False):
    s = mock.Mock()
    s.settings.return_value = {"engine_av": True, "engine_yara": True, "engine_kvrt": kvrt_on}
    s.clamd.db_version.return_value = {"daily": "28211"}
    s.clamd.latest_daily.return_value = "28215"
    s.engine_yara.db_version.return_value = {"version": "1.2.0"}
    s.engine_yara.check_latest.return_value = {"latest": "1.2.0"}
    s.engine_kvrt.version.return_value = "15.0.19.0"
    s.engine_kvrt.available.return_value = kvrt_on
    s.engine_kvrt.needs_update.return_value = {"has_update": False}
    return s


class CheckDefinitionsKaspersky(unittest.TestCase):
    def test_kvrt_on_latest(self):
        out = api_v1.check_definitions(_srv(kvrt_on=True))
        k = out["engines"]["kaspersky"]
        self.assertEqual(k["current"], "15.0.19.0")
        self.assertFalse(k["updateAvailable"])
        self.assertNotIn("disabled", k)
        self.assertEqual(out["status"], "available", "ClamAV 有新版 → available")

    def test_kvrt_on_has_update_sets_available(self):
        s = _srv(kvrt_on=True)
        s.clamd.latest_daily.return_value = "28211"   # ClamAV 已最新
        s.engine_kvrt.needs_update.return_value = {"has_update": True}
        out = api_v1.check_definitions(s)
        self.assertTrue(out["engines"]["kaspersky"]["updateAvailable"])
        self.assertEqual(out["status"], "available")

    def test_kvrt_off_not_probed_and_disabled_flag(self):
        """未开启：不打上游（下载 165MB 前必须用户明确开启），标 disabled。"""
        s = _srv(kvrt_on=False)
        out = api_v1.check_definitions(s)
        s.engine_kvrt.needs_update.assert_not_called()
        self.assertTrue(out["engines"]["kaspersky"]["disabled"])

    def test_kvrt_probe_error_bubbles_as_check_error(self):
        s = _srv(kvrt_on=True)
        s.engine_kvrt.needs_update.side_effect = RuntimeError("timeout")
        out = api_v1.check_definitions(s)
        self.assertEqual(out["status"], "error")
        self.assertIn("Kaspersky", out["error"]["message"])

    def test_has_update_false_is_not_an_error(self):
        """needs_update 返回 bool；False 是合法的「已最新」，不是「上游未返回」。"""
        out = api_v1.check_definitions(_srv(kvrt_on=True))
        self.assertNotEqual(out["status"], "error")


class UpdateAllKaspersky(unittest.TestCase):
    def _run_update_all(self, kvrt_on, needs=True, update_ok=True):
        s = {"engine_av": False, "engine_yara": False, "engine_kvrt": kvrt_on}
        self.enterContext(mock.patch.object(server, "settings", return_value=s))
        hist = []
        self.enterContext(mock.patch.object(server, "_append_history", side_effect=lambda h: hist.append(h)))
        self.enterContext(mock.patch.object(server.clamd, "available", return_value=False))
        self.enterContext(mock.patch.object(server.engine_yara, "available", return_value=False))
        self.enterContext(mock.patch.object(server.engine_kvrt, "available", return_value=kvrt_on))
        self.enterContext(mock.patch.object(server.engine_kvrt, "version", return_value="15.0.19.0"))
        self.enterContext(mock.patch.object(server.engine_kvrt, "needs_update", return_value={"has_update": needs}))
        self.enterContext(mock.patch.object(server.engine_kvrt, "update",
                                            return_value=(True, {"version": "15.0.20.0"}) if update_ok else (False, {"error": "HTTP 503"})))
        server._upd_state.update(running=False, engines={})
        ok, _ = server.update_all(source="manual")
        self.assertTrue(ok)
        for _ in range(100):
            st = server.update_all_status()
            if not st["running"]:
                return st, hist
            time.sleep(0.02)
        self.fail("update_all 没结束")

    def test_kvrt_on_latest(self):
        st, _ = self._run_update_all(kvrt_on=True, needs=False)
        k = st["engines"]["kaspersky"]
        self.assertEqual((k["status"], k["version"]), ("latest", "15.0.19.0"))
        self.assertNotIn("失败", st["summary"])
        self.assertTrue(st["summary"], "全最新也要有 summary")

    def test_kvrt_on_updated(self):
        st, hist = self._run_update_all(kvrt_on=True, needs=True, update_ok=True)
        self.assertEqual(st["engines"]["kaspersky"]["status"], "updated")
        self.assertTrue(any(h["kind"] == "update_all" and h.get("results", {}).get("kaspersky") == "updated" for h in hist))

    def test_kvrt_on_failed(self):
        st, hist = self._run_update_all(kvrt_on=True, needs=True, update_ok=False)
        self.assertEqual(st["engines"]["kaspersky"]["status"], "failed")
        self.assertIn("503", st["engines"]["kaspersky"]["message"])
        self.assertTrue(any(h["kind"] == "update_all" and h.get("results", {}).get("kaspersky") == "failed" for h in hist))
        self.assertIn("Kaspersky 更新失败", st["summary"])

    def test_kvrt_off_skipped(self):
        st, hist = self._run_update_all(kvrt_on=False)
        self.assertEqual(st["engines"]["kaspersky"]["status"], "skipped")
        server.engine_kvrt.needs_update.assert_not_called()
        self.assertTrue(any(h["kind"] == "update_all" and h.get("results", {}).get("kaspersky") == "skipped" for h in hist))

    def test_not_deployed_fails_clearly(self):
        self.enterContext(mock.patch.object(server, "_upd_engine"))
        self.enterContext(mock.patch.object(server, "_upd_set"))
        self.enterContext(mock.patch.object(server, "_append_history"))
        self.enterContext(mock.patch.object(server.engine_kvrt, "available", return_value=False))
        self.assertEqual(server._update_kaspersky("manual"), "failed")
        server._upd_engine.assert_called_with("kaspersky", status="failed", message=mock.ANY)
        self.assertIn("尚未部署", server._upd_engine.call_args.kwargs["message"])


class EnglishLabels(unittest.TestCase):
    def test_engine_label(self):
        self.assertEqual(api_v1.ENGINE_LABEL["kaspersky"], "Kaspersky")
        self.assertEqual(api_v1.ENGINE_LABEL["kvrt"], "Kaspersky")

    def test_no_chinese_kaspersky_in_python_strings(self):
        """fpk/app 里「卡巴斯基」只能出现在注释/docstring，不能在用户可见的字符串字面量。
        用 ast 精确判断：只看 ast.Constant(str) 节点（docstring 是模块/函数首个常量，单独排除）。"""
        import ast
        bad = []
        for fn in ("server.py", "api_v1.py", "engine_kvrt.py"):
            tree = ast.parse(open(os.path.join(APP, fn), encoding="utf-8").read())
            doc_nodes = set()
            for node in ast.walk(tree):
                if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    if node.body and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant):
                        doc_nodes.add(id(node.body[0].value))
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in doc_nodes and "卡巴斯基" in node.value:
                    bad.append("%s:%d" % (fn, node.lineno))
        self.assertEqual(bad, [], "用户可见文案必须用 Kaspersky")

    def test_no_chinese_kaspersky_in_frontend(self):
        bad = []
        for p in glob.glob(os.path.join(ROOT, "ui-src", "src", "**", "*.vue"), recursive=True) + glob.glob(os.path.join(ROOT, "ui-src", "src", "**", "*.js"), recursive=True):
            with open(p, encoding="utf-8") as f:
                for i, line in enumerate(f, 1):
                    if "卡巴斯基" in line and not line.lstrip().startswith(("//", "*", "/*", "<!--")):
                        bad.append("%s:%d" % (os.path.relpath(p, ROOT), i))
        self.assertEqual(bad, [], "模板/脚本里不能有「卡巴斯基」")

    def test_about_lists_english_name(self):
        with open(os.path.join(APP, "api_v1.py"), encoding="utf-8") as f:
            self.assertIn('"name": "Kaspersky Anti-Virus"', f.read())


if __name__ == "__main__":
    unittest.main()
