"""关于页「产品版本 · 构建于 YYYY-MM-DD」数据链（替代 PR #32 的过期实现，用户 m03798 曾反馈显示 ——）。

链路：scripts/pack-fpk.py 打包时注入 app/BUILD_TIME（RFC3339 UTC，不写源码目录）
      → server.status().buildTime（_pkg_build_time）
      → api_v1.overview.productUpdatedAt
      → About.vue buildDate() 本地时区日期。
旧包没有 BUILD_TIME → None → UI 不显示「构建于」段（不是占位符 ——）。
"""
import os
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import MagicMock

sys.path.insert(0, "fpk/app")
import api_v1


class BuildTime(unittest.TestCase):
    def test_overview_productUpdatedAt_from_buildTime(self):
        srv = MagicMock()
        srv.status.return_value = {"version": "4.1.13", "buildTime": "2026-12-17T06:30:00Z",
                                   "watch": {}, "av": {}, "yara": {}, "settings": {}}
        srv.authorized_roots.return_value = []
        srv._tasks.active.return_value = None
        srv._tasks.latest_finished.return_value = None
        srv._dets.query.return_value = (0, 0, 0, 0)
        srv._quarantine_roots.return_value = []
        srv._sched.list.return_value = []
        srv.path_allowed_for.return_value = None
        r = api_v1.overview(srv, 1)
        self.assertEqual(r["productVersion"], "4.1.13")
        self.assertEqual(r["productUpdatedAt"], "2026-12-17T06:30:00Z")

    def test_overview_productUpdatedAt_none_for_old_package(self):
        srv = MagicMock()
        srv.status.return_value = {"version": "4.0.7", "watch": {}, "av": {}, "yara": {}, "settings": {}}
        srv.authorized_roots.return_value = []
        srv._tasks.active.return_value = None
        srv._tasks.latest_finished.return_value = None
        srv._dets.query.return_value = (0, 0, 0, 0)
        srv._quarantine_roots.return_value = []
        srv._sched.list.return_value = []
        srv.path_allowed_for.return_value = None
        self.assertIsNone(api_v1.overview(srv, 1)["productUpdatedAt"])

    def test_pkg_build_time_reads_file_and_tolerates_missing(self):
        import server
        old = server.APP_DEST
        try:
            with tempfile.TemporaryDirectory() as d:
                server.APP_DEST = d
                self.assertIsNone(server._pkg_build_time(), "无 BUILD_TIME 文件必须是 None")
                with open(os.path.join(d, "BUILD_TIME"), "w", encoding="utf-8") as fh:
                    fh.write("2026-12-17T06:30:00Z\n")
                self.assertEqual(server._pkg_build_time(), "2026-12-17T06:30:00Z")
        finally:
            server.APP_DEST = old

    def test_pack_fpk_injects_BUILD_TIME_into_app_tgz(self):
        """打包脚本必须把 BUILD_TIME 写进 app.tgz 根（server 从 APP_DEST 读）。"""
        import subprocess
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as out:
            env = dict(os.environ, RUNIU_PACK_OUT=out)
            subprocess.run([sys.executable, "scripts/pack-fpk.py", "0.0.0-test"], cwd=root, env=env,
                           check=True, capture_output=True, timeout=120)
            fpk = os.path.join(out, "runiu-security-0.0.0-test.fpk")
            if not os.path.exists(fpk):
                fpk = os.path.join(root, "dist", "runiu-security-0.0.0-test.fpk")
            with tarfile.open(fpk, "r:gz") as t:
                f = t.extractfile("app.tgz")
                assert f is not None, "fpk 缺 app.tgz"
                inner = f.read()
            with tarfile.open(fileobj=__import__("io").BytesIO(inner), mode="r:gz") as t:
                names = t.getnames()
                f = t.extractfile("BUILD_TIME")
                assert f is not None, "app.tgz 缺 BUILD_TIME（pack-fpk.py 未注入）"
                bt = f.read().decode().strip()
        self.assertIn("VERSION", names)
        self.assertRegex(bt, r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


if __name__ == "__main__":
    unittest.main()
