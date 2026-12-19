"""KVRT 三协议同意闸（EULA / 隐私政策 / KSN 声明）。

背景：engine_kvrt 用 -accepteula 跑 silent 模式，官方文档明确该参数 = 同时接受三份协议，
且 KSN 参与者会把检测到的对象信息发给卡巴斯基。所以未经用户明确同意不得 fork kvrt。
闸放在 engine_kvrt.scan_paths 入口（单点覆盖手动扫描 / 落地监控补扫 / 任何未来入口）。
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fpk", "app"))

import api_v1  # noqa: E402
import engine_kvrt  # noqa: E402
import server  # noqa: E402


class ConsentGateTest(unittest.TestCase):
    def setUp(self):
        self._prev = engine_kvrt._consent_fn

    def tearDown(self):
        engine_kvrt._consent_fn = self._prev

    def test_no_consent_fn_means_denied(self):
        engine_kvrt._consent_fn = None
        self.assertFalse(engine_kvrt.consent_granted())

    def test_scan_paths_refuses_to_fork_without_consent(self):
        """核心契约：未同意 → 不 fork，返回 CONSENT_REQUIRED，stats 记 requested/attempted=0。"""
        engine_kvrt.set_consent_fn(lambda: False)
        stats = {}
        with mock.patch.object(engine_kvrt, "available", return_value=True), \
             mock.patch.object(engine_kvrt, "_scan_locked") as fork, \
             mock.patch.object(engine_kvrt.subprocess if hasattr(engine_kvrt, "subprocess") else engine_kvrt, "Popen", create=True) as popen:
            hits, err = engine_kvrt.scan_paths(["/vol1/1000/a.exe", "/vol1/1000/b.exe"], stats=stats)
        self.assertEqual(hits, {})
        self.assertEqual(err, engine_kvrt.CONSENT_REQUIRED)
        fork.assert_not_called()
        popen.assert_not_called()
        self.assertEqual((stats["requested"], stats["attempted"]), (2, 0), "未同意不能算 attempted")

    def test_scan_paths_proceeds_with_consent(self):
        engine_kvrt.set_consent_fn(lambda: True)
        with mock.patch.object(engine_kvrt, "available", return_value=True), \
             mock.patch.object(engine_kvrt, "_scan_locked", return_value=({"/x": {"name": "EICAR"}}, "")) as fork:
            hits, err = engine_kvrt.scan_paths(["/x"], stats={})
        self.assertEqual(hits, {"/x": {"name": "EICAR"}})
        self.assertEqual(err, "")
        fork.assert_called_once()

    def test_empty_paths_short_circuits_before_gate(self):
        engine_kvrt.set_consent_fn(lambda: False)
        self.assertEqual(engine_kvrt.scan_paths([], stats={}), ({}, ""))

    def test_server_injects_consent_fn(self):
        """server 模块必须把 _kvrt_consent_ok 注入 engine_kvrt，否则闸形同虚设（不 reload，避免破坏其他测试的模块引用）。"""
        self.assertIs(engine_kvrt._consent_fn, server._kvrt_consent_ok)

    def test_server_consent_reads_settings(self):
        with mock.patch.object(server, "settings", return_value={"kvrt_consent": True}):
            self.assertTrue(server._kvrt_consent_ok())
        with mock.patch.object(server, "settings", return_value={}):
            self.assertFalse(server._kvrt_consent_ok(), "缺省必须是否（不能默认代签）")


class KvrtUsableTest(unittest.TestCase):
    """_kvrt_usable / _engine_gate 要把 consent 纳入：开关开 + 已部署但未同意 = 不可用。"""

    def test_usable_requires_consent(self):
        with mock.patch.object(server.engine_kvrt, "available", return_value=True), \
             mock.patch.object(server.engine_kvrt, "consent_granted", return_value=False):
            self.assertFalse(server._kvrt_usable({"engine_kvrt": True}))
        with mock.patch.object(server.engine_kvrt, "available", return_value=True), \
             mock.patch.object(server.engine_kvrt, "consent_granted", return_value=True):
            self.assertTrue(server._kvrt_usable({"engine_kvrt": True}))

    def test_gate_only_blocks_when_kaspersky_is_sole_engine(self):
        base = {"engine_kvrt": True, "engine_av": False, "engine_yara": False, "engine_heuri": True}
        with mock.patch.object(server.engine_kvrt, "available", return_value=True), \
             mock.patch.object(server.engine_kvrt, "consent_granted", return_value=False):
            msg = server._engine_gate(base)
            self.assertIn("KSN", msg)
            self.assertIsNone(server._engine_gate(dict(base, engine_av=True)), "有其他引擎时放行，回退到它们")


class SettingsApiTest(unittest.TestCase):
    def _srv(self):
        s = {"engine_kvrt": False, "kvrt_consent": False}
        srv = mock.MagicMock()
        srv.settings.side_effect = lambda: dict(s)
        srv.save_settings.side_effect = lambda patch: s.update(patch)
        srv.engine_kvrt.available.return_value = False
        srv.engine_kvrt.status.return_value = {}
        srv.engine_kvrt.version.return_value = ""
        srv.sync_watcher = lambda force=False: None
        srv._append_history = lambda *a, **k: None
        return srv, s

    def test_consent_field_roundtrip(self):
        srv, s = self._srv()
        out = api_v1.put_settings(srv, None, {"kvrtConsent": True})
        self.assertTrue(out["kvrtConsent"])
        self.assertTrue(s["kvrt_consent"])

    def test_consent_needed_flag(self):
        srv, s = self._srv()
        s.update(engine_kvrt=True, kvrt_consent=False)
        self.assertTrue(api_v1.get_settings(srv, None)["kvrtConsentNeeded"])
        s["kvrt_consent"] = True
        self.assertFalse(api_v1.get_settings(srv, None)["kvrtConsentNeeded"])

    def test_consent_must_be_bool(self):
        srv, _ = self._srv()
        with self.assertRaises(api_v1.V1Error) as cm:
            api_v1.put_settings(srv, None, {"kvrtConsent": "yes"})
        self.assertEqual(cm.exception.code, "VALIDATION")

    def test_enable_and_consent_in_same_request(self):
        """前端弹窗「同意并开启」一次提交：开关 + 同意同时落盘。"""
        srv, s = self._srv()
        with mock.patch.object(api_v1, "NamedThread") as nt:
            nt.return_value.start = lambda: None
            out = api_v1.put_settings(srv, None, {"kaspersky": True, "kvrtConsent": True})
        self.assertTrue(out["kaspersky"])
        self.assertTrue(out["kvrtConsent"])

    def test_revoke_consent_keeps_switch(self):
        """撤回同意不自动关开关（用户可能只是重读协议）；底层闸保证不扫。"""
        srv, s = self._srv()
        s.update(engine_kvrt=True, kvrt_consent=True)
        out = api_v1.put_settings(srv, None, {"kvrtConsent": False})
        self.assertTrue(out["kaspersky"])
        self.assertFalse(out["kvrtConsent"])
        self.assertTrue(out["kvrtConsentNeeded"])

    def test_save_settings_persists_consent(self):
        """真实临时文件：同意必须落盘，重启后仍在（不能只在内存）。"""
        import tempfile
        with tempfile.TemporaryDirectory() as td, \
             mock.patch.object(server, "SETTINGS_FILE", os.path.join(td, "settings.json")), \
             mock.patch.object(server, "_load_json_cached", side_effect=lambda p, d: server._load_json(p, d) if os.path.exists(p) else d):
            server.save_settings({"kvrt_consent": True, "engine_kvrt": True})
            self.assertTrue(server.settings()["kvrt_consent"])
            server.save_settings({"kvrt_consent": False})
            self.assertFalse(server.settings()["kvrt_consent"])
            self.assertTrue(server.settings()["engine_kvrt"], "撤回同意不动开关")


if __name__ == "__main__":
    unittest.main()
