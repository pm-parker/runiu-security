"""4.1.0：GET /settings 必须带第三方签名库目录 + 已安装状态（设置页渲染数据源，UI 不读 /api/status）。"""
import sys, unittest
from unittest.mock import MagicMock
sys.path.insert(0, "fpk/app")
import api_v1


class SettingsThirdParty(unittest.TestCase):
    def _srv(self):
        srv = MagicMock()
        srv.settings.return_value = {"engine_av": True, "engine_yara": True, "max_file_size": 100 * 1024 * 1024, "av_idle_stop_min": 30, "av_pua": True}
        srv.clamd.thirdparty_selected.return_value = ["jurlbla", "badmacro"]
        srv.clamd.thirdparty_catalog.return_value = [{"id": "jurlbla", "label": "Jurlbla", "sigs": 12000, "size_kb": 900, "mem_mb": 20}]
        srv.clamd.thirdparty_status.return_value = [{"id": "jurlbla", "installed": True, "sigs": 11800}]
        return srv

    def test_get_settings_carries_catalog_and_installed(self):
        r = api_v1.get_settings(self._srv(), None)
        self.assertEqual(r["thirdPartySigs"], ["jurlbla", "badmacro"])
        self.assertTrue(r["detectPUA"])
        self.assertEqual(r["thirdPartyCatalog"][0]["id"], "jurlbla")
        self.assertEqual(r["thirdPartyInstalled"][0]["installed"], True)

    def test_catalog_missing_when_engine_unavailable(self):
        srv = self._srv()
        srv.clamd.thirdparty_catalog.return_value = []
        r = api_v1.get_settings(srv, None)
        self.assertEqual(r["thirdPartyCatalog"], [])


if __name__ == "__main__":
    unittest.main()
