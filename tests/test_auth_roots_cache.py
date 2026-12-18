#!/usr/bin/env python3
"""S4：authorized_roots 无缓存 → overview/status/detections 每次请求 3 处调用 × 2 RPC = 6 次飞牛 RPC，
前端 10s 轮询。测试机实测 GET /overview 51-164ms（生产机 17ms），根因就是这 6 次 HTTP-over-unix-socket。

修复：30s TTL 按 uid 缓存；RPC 失败不入缓存；sync_watcher(force=True) 清缓存；
path_allowed_for 的 roots realpath 每个只算一次（之前每条 detection × 每个 root 重算）。
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(os.path.dirname(HERE), "fpk", "app")
sys.path.insert(0, APP)
os.environ.setdefault("DEFEND_DATA_DIR", os.environ.get("DEFEND_TEST_CACHE") or tempfile.mkdtemp(prefix="runiu-s4-"))

import server  # noqa: E402


class AuthorizedRootsCache(unittest.TestCase):
    def setUp(self):
        server.invalidate_auth_cache()
        self.uf = self.enterContext(mock.patch.object(server.fnos_api, "user_folders", return_value=["/vol1/1000/u"]))
        self.sf = self.enterContext(mock.patch.object(server.fnos_api, "shared_folders", return_value=["/vol1/shared"]))
        self.enterContext(mock.patch.object(server.fnos_api, "available", return_value=True))
        self.enterContext(mock.patch.object(server, "_dev_roots", return_value=[]))

    def test_ttl_window_single_rpc(self):
        a = server.authorized_roots(1)
        b = server.authorized_roots(1)
        c = server.authorized_roots(1)
        self.assertEqual(a, b, c)
        self.assertEqual(self.uf.call_count, 1, "30s 内同一 uid 只打 1 次 user_folders")
        self.assertEqual(self.sf.call_count, 1)

    def test_returns_copy_not_shared_list(self):
        a = server.authorized_roots(1)
        a.append("/injected")
        self.assertNotIn("/injected", server.authorized_roots(1), "调用方改返回值不能污染缓存")

    def test_uid_keyed(self):
        server.authorized_roots(1)
        server.authorized_roots(2)
        server.authorized_roots(None)
        self.assertEqual(self.uf.call_count, 2, "uid=1 与 uid=2 各一次；None 不打 user_folders")
        self.assertEqual(self.sf.call_count, 3, "shared_folders 三个 key 各一次")

    def test_ttl_expiry_reruns_rpc(self):
        server.authorized_roots(1)
        with mock.patch.object(server.time, "monotonic", return_value=server.time.monotonic() + server.AUTH_ROOTS_TTL + 1):
            server.authorized_roots(1)
        self.assertEqual(self.uf.call_count, 2)

    def test_rpc_failure_not_cached(self):
        """飞牛重启期间 RPC 挂：不能把 None 缓存 30s，否则恢复后还要等 30s 才能用。"""
        self.sf.side_effect = server.fnos_api.FnOsError("ECONNREFUSED")
        self.assertIsNone(server.authorized_roots(1))
        self.sf.side_effect = None
        self.assertEqual(server.authorized_roots(1), ["/vol1/1000/u", "/vol1/shared"], "失败不入缓存，下一次立即重试")
        self.assertEqual(self.sf.call_count, 2)

    def test_invalidate_forces_refresh(self):
        server.authorized_roots(1)
        server.invalidate_auth_cache()
        server.authorized_roots(1)
        self.assertEqual(self.uf.call_count, 2)

    def test_sync_watcher_force_invalidates(self):
        """用户点「立即启动」：授权目录可能刚改，不能用 30s 旧值判「根列表没变」。"""
        server.authorized_roots(None)
        with mock.patch.object(server, "settings", return_value={"watch_enabled": True, "realtime_protect": True}), \
             mock.patch.object(server, "_watch_roots", return_value=[]):
            server.sync_watcher(force=True)
        self.assertEqual(server._auth_cache, {}, "force 同步后缓存必须清空")

    def test_overview_path_calls_rpc_once(self):
        """模拟 overview 的 3 处调用（status / authorized_roots / path_allowed_for）：只 1 次 RPC。"""
        server.authorized_roots(1)
        vis = server.path_allowed_for(1)
        server.authorized_roots(1)
        self.assertTrue(vis("/vol1/1000/u/a.txt"))
        self.assertTrue(vis("/vol1/shared"))
        self.assertFalse(vis("/vol1/1000/other/a.txt"))
        self.assertFalse(vis("/vol1/1000/u/../other/a.txt"), "realpath 防穿越")
        self.assertEqual(self.sf.call_count, 1)


class VisRealpathOnce(unittest.TestCase):
    def test_root_realpath_computed_once_per_builder(self):
        real = os.path.realpath
        calls = []
        roots = ["/vol1/a", "/vol1/b"]

        def counting(p, *a, **k):
            calls.append(p)
            return real(p, *a, **k)

        with mock.patch.object(server, "authorized_roots", return_value=roots), \
             mock.patch.object(server.os.path, "realpath", side_effect=counting):
            vis = server.path_allowed_for(1)
            for i in range(100):  # 模拟 100 条 detection
                vis("/vol1/a/f%d" % i)
        root_calls = [c for c in calls if c in roots]
        self.assertEqual(len(root_calls), 2, "roots 的 realpath 只在建判定器时各算 1 次，实际 %d" % len(root_calls))
        self.assertEqual(len(calls), 102)


if __name__ == "__main__":
    unittest.main()
