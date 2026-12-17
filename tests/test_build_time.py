"""关于页「产品更新时间」：api_v1.overview.productUpdatedAt 不能再硬编码 None（用户 m03798：显示 ——）。

数据链：deploy.sh 写 app/BUILD_TIME（RFC3339 UTC）→ server.status().buildTime → overview.productUpdatedAt → About.vue fmt()。
旧包没有 BUILD_TIME 文件 → None → UI 显示「不可用（旧包无构建时间）」而不是占位符。
"""
import os
import sys
import tempfile
import unittest
from unittest.mock import MagicMock

sys.path.insert(0, "fpk/app")
import api_v1
import server


class BuildTime(unittest.TestCase):
    def test_pkg_build_time_reads_file(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "BUILD_TIME"), "w", encoding="utf-8") as fh:
                fh.write("2026-12-17T04:16:00Z\n")
            old = server.APP_DEST
            server.APP_DEST = d
            try:
                self.assertEqual(server._pkg_build_time(), "2026-12-17T04:16:00Z")
            finally:
                server.APP_DEST = old

    def test_pkg_build_time_missing_is_none(self):
        with tempfile.TemporaryDirectory() as d:
            old = server.APP_DEST
            server.APP_DEST = d
            try:
                self.assertIsNone(server._pkg_build_time())
            finally:
                server.APP_DEST = old

    def _overview_srv(self, build_time):
        srv = MagicMock()
        srv.status.return_value = {"version": "4.1.10", "buildTime": build_time, "watch": {}, "av": {}, "yara": {}, "settings": {}}
        srv.authorized_roots.return_value = []
        srv._tasks.active.return_value = None
        srv._tasks.latest_finished.return_value = None
        srv._dets.query.return_value = (0, 0, 0, 0)
        srv._quarantine_roots.return_value = []
        srv.path_allowed_for.return_value = None
        srv.scheduler_parse_cron.return_value = {}
        srv._sched.list.return_value = []
        return srv

    def test_overview_productUpdatedAt_from_buildTime(self):
        r = api_v1.overview(self._overview_srv("2026-12-17T04:16:00Z"), None)
        self.assertEqual(r["productUpdatedAt"], "2026-12-17T04:16:00Z")

    def test_overview_productUpdatedAt_none_when_missing(self):
        r = api_v1.overview(self._overview_srv(None), None)
        self.assertIsNone(r["productUpdatedAt"])


if __name__ == "__main__":
    unittest.main()
