"""file_allowed（右键扫描单文件校验）契约测试。

飞牛右键入口会自动完成对单文件的**文件级**授权（trim.file.userAccess），
目录级 getUserAccessibleFolders 查不到它 → 必须走 checkUserACL.readable 判定；
开放 API 不可用 / RPC 失败时回退授权目录前缀匹配（老行为）。
返回 (ok, why)：why ∈ ok | missing | invalid | forbidden。
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "fpk", "app"))
import server  # noqa: E402


class FileAllowedTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fa-")
        self.file = os.path.join(self.tmp, "sample.bin")
        with open(self.file, "wb") as f:
            f.write(b"x")
        server._auth_cache.clear()

    def tearDown(self):
        server._auth_cache.clear()

    def test_acl_readable_true_even_outside_authorized_roots(self):
        """飞牛 ACL 说可读 → 放行（即使不在任何授权目录下）——右键自动授权是文件级的。"""
        with mock.patch.object(server.fnos_api, "available", return_value=True), \
             mock.patch.object(server.fnos_api, "check_acl",
                               return_value=[{"path": self.file, "readable": True,
                                              "writable": False, "deletable": False}]):
            ok, why = server.file_allowed(self.file, 1000, [])
        self.assertTrue(ok)
        self.assertEqual(why, "ok")

    def test_acl_false_on_existing_file_forbidden(self):
        with mock.patch.object(server.fnos_api, "available", return_value=True), \
             mock.patch.object(server.fnos_api, "check_acl",
                               return_value=[{"path": self.file, "readable": False}]):
            ok, why = server.file_allowed(self.file, 1000, [])
        self.assertFalse(ok)
        self.assertEqual(why, "forbidden")

    def test_missing_file_reports_missing_not_forbidden(self):
        """文件不存在（如飞牛传来的是本机路径）→ missing，提示语要与越界区分。"""
        with mock.patch.object(server.fnos_api, "available", return_value=True):
            ok, why = server.file_allowed("/tmp/no-such-file-xyz.bin", 1000, [])
        self.assertFalse(ok)
        self.assertEqual(why, "missing")

    def test_symlink_rejected(self):
        link = os.path.join(self.tmp, "link.bin")
        os.symlink(self.file, link)
        ok, why = server.file_allowed(link, 1000, [])
        self.assertFalse(ok)
        self.assertEqual(why, "missing")

    def test_rpc_failure_falls_back_to_root_prefix(self):
        """checkUserACL 抛 FnOsError → 回退目录前缀匹配（老行为）。"""
        with mock.patch.object(server.fnos_api, "available", return_value=True), \
             mock.patch.object(server.fnos_api, "check_acl", side_effect=server.fnos_api.FnOsError("rpc down")):
            ok, why = server.file_allowed(self.file, 1000, [self.tmp])
        self.assertTrue(ok)
        self.assertEqual(why, "ok")
        # 回退后不在授权目录下 → forbidden
        ok2, why2 = server.file_allowed(self.file, 1000, ["/elsewhere"])
        self.assertFalse(ok2)
        self.assertEqual(why2, "forbidden")

    def test_api_unavailable_falls_back_to_root_prefix(self):
        with mock.patch.object(server.fnos_api, "available", return_value=False):
            ok, why = server.file_allowed(self.file, 1000, [self.tmp])
        self.assertTrue(ok)
        ok2, why2 = server.file_allowed(self.file, 1000, [])
        self.assertFalse(ok2)
        self.assertEqual(why2, "forbidden")

    def test_invalid_paths(self):
        for bad in ("relative.bin", "", None, "a\x00b"):
            ok, why = server.file_allowed(bad, 1000, [self.tmp])
            self.assertFalse(ok)
            self.assertEqual(why, "invalid")


class FileScanRejectMessageTest(unittest.TestCase):
    """start_scan file 模式拒绝分支：why → 用户文案分流 + history 留痕。"""

    def test_missing_message_distinct_from_forbidden(self):
        from unittest.mock import patch
        with patch.object(server, "authorized_roots", return_value=[]), \
             patch.object(server, "file_allowed", return_value=(False, "missing")):
            ok, msg, _ = server.start_scan("file", paths=["/tmp/x.png"], uid=1000)
        self.assertFalse(ok)
        self.assertIn("不存在", msg)
        self.assertNotIn("授权", msg)

    def test_forbidden_message_mentions_auth(self):
        from unittest.mock import patch
        with patch.object(server, "authorized_roots", return_value=[]), \
             patch.object(server, "file_allowed", return_value=(False, "forbidden")):
            ok, msg, _ = server.start_scan("file", paths=["/vol1/x.bin"], uid=1000)
        self.assertFalse(ok)
        self.assertIn("授权", msg)


if __name__ == "__main__":
    unittest.main()
