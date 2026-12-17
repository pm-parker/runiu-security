"""4.1.0：GET /settings 必须带第三方签名库目录 + 已安装状态（设置页渲染数据源，UI 不读 /api/status）。
4.1.5：UI 改为「增强防护」统一开关（用户反馈逐库暴露太工程化）——GET 带 enhanced 布尔（= thirdPartySigs 非空），
PUT 接受 enhanced：true → 恢复 THIRD_PARTY_DEFAULT，false → []；thirdPartySigs 数组接口保留向后兼容，
两者同传时 enhanced 优先。"""
import sys
import unittest
from unittest.mock import MagicMock

sys.path.insert(0, "fpk/app")
import api_v1
import clamd


class SettingsThirdParty(unittest.TestCase):
    def _srv(self, selected=("jurlbla", "badmacro")):
        srv = MagicMock()
        srv.settings.return_value = {"engine_av": True, "engine_yara": True, "max_file_size": 100 * 1024 * 1024, "av_idle_stop_min": 30, "av_pua": True}
        srv.clamd.thirdparty_selected.return_value = list(selected)
        srv.clamd.thirdparty_catalog.return_value = [{"id": "jurlbla", "label": "Jurlbla", "sigs": 12000, "size_kb": 900, "mem_mb": 20}]
        srv.clamd.thirdparty_status.return_value = [{"id": "jurlbla", "installed": True, "sigs": 11800}]
        srv.clamd.THIRD_PARTY_DEFAULT = clamd.THIRD_PARTY_DEFAULT
        return srv

    def test_get_settings_carries_catalog_and_installed(self):
        r = api_v1.get_settings(self._srv(), None)
        self.assertEqual(r["thirdPartySigs"], ["jurlbla", "badmacro"])
        self.assertTrue(r["detectPUA"])
        self.assertEqual(r["thirdPartyCatalog"][0]["id"], "jurlbla")
        self.assertEqual(r["thirdPartyInstalled"][0]["installed"], True)

    def test_get_settings_enhanced_matches_selection(self):
        self.assertTrue(api_v1.get_settings(self._srv(("jurlbla",)), None)["enhanced"])
        self.assertFalse(api_v1.get_settings(self._srv(()), None)["enhanced"])

    def test_catalog_missing_when_engine_unavailable(self):
        srv = self._srv()
        srv.clamd.thirdparty_catalog.return_value = []
        r = api_v1.get_settings(srv, None)
        self.assertEqual(r["thirdPartyCatalog"], [])

    def test_put_enhanced_true_restores_default_set(self):
        srv = self._srv()
        api_v1.put_settings(srv, None, {"enhanced": True})
        patch = srv.save_settings.call_args[0][0]
        self.assertEqual(patch["av_thirdparty"], list(clamd.THIRD_PARTY_DEFAULT))

    def test_put_enhanced_false_clears_selection(self):
        srv = self._srv()
        api_v1.put_settings(srv, None, {"enhanced": False})
        patch = srv.save_settings.call_args[0][0]
        self.assertEqual(patch["av_thirdparty"], [])

    def test_put_enhanced_wins_over_thirdPartySigs(self):
        srv = self._srv()
        api_v1.put_settings(srv, None, {"enhanced": False, "thirdPartySigs": ["jurlbla"]})
        patch = srv.save_settings.call_args[0][0]
        self.assertEqual(patch["av_thirdparty"], [])

    def test_put_enhanced_must_be_bool(self):
        with self.assertRaises(api_v1.V1Error) as cm:
            api_v1.put_settings(self._srv(), None, {"enhanced": "yes"})
        self.assertEqual(cm.exception.code, "VALIDATION")

    def test_put_thirdPartySigs_array_still_works(self):
        """向后兼容：高级调用方仍可逐库勾选。"""
        srv = self._srv()
        api_v1.put_settings(srv, None, {"thirdPartySigs": ["jurlbla", "jurlbla"]})
        patch = srv.save_settings.call_args[0][0]
        self.assertEqual(patch["av_thirdparty"], ["jurlbla"])

    def test_put_unknown_sig_id_rejected(self):
        with self.assertRaises(api_v1.V1Error) as cm:
            api_v1.put_settings(self._srv(), None, {"thirdPartySigs": ["nope"]})
        self.assertEqual(cm.exception.code, "VALIDATION")


if __name__ == "__main__":
    unittest.main()
