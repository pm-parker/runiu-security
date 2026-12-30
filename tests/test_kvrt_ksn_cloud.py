"""KSN 云引擎连通性探测 + /overview.kasperskyCloud 接线。

背景（用户 m06709）：UI 要展示「KSN 云引擎：已连接 / 未连接」，用户视角不区分「可达」与「连接」。
KVRT 不暴露 KSN 会话状态（stdout「Network is unavailable!」有网/无网逐字相同），唯一诚实证据是
KVRT 实际会连的端点 TCP 可达。本模块的职责是让「已连接」这个词配得上：任一端点可达 → True。
"""
import importlib
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "fpk", "app"))
os.environ.setdefault("DEFEND_DATA_DIR", "/tmp/runiu-test-ksn")
kvrt = importlib.import_module("engine_kvrt")


class KsnReachable(unittest.TestCase):
    def setUp(self):
        # 冷缓存 = 明确过期。不能用 ts=0：CI 容器的 monotonic() 从 0 起，now-0 < TTL 会命中「未过期」
        # 分支直接返回缓存的 ok=False，根本不探（本地 monotonic 几百万秒才碰巧绿）。
        kvrt._ksn_cache.update(ts=kvrt.time.monotonic() - kvrt.KSN_CACHE_TTL - 1, ok=False)

    def test_cold_cache_probes_and_true_when_first_endpoint_ok(self):
        with mock.patch.object(kvrt, "_tcp_reachable", side_effect=[True, False]) as tcp:
            self.assertTrue(kvrt.ksn_reachable())
        self.assertEqual(tcp.call_count, 1, "第一个端点通就停，不再探第二个")
        tcp.assert_called_once_with("click.kaspersky.com", 443, kvrt.KSN_PROBE_TIMEOUT)

    def test_true_when_only_second_endpoint_ok(self):
        with mock.patch.object(kvrt, "_tcp_reachable", side_effect=[False, True]) as tcp:
            self.assertTrue(kvrt.ksn_reachable())
        self.assertEqual(tcp.call_count, 2)

    def test_false_when_both_fail(self):
        with mock.patch.object(kvrt, "_tcp_reachable", return_value=False) as tcp:
            self.assertFalse(kvrt.ksn_reachable())
        self.assertEqual(tcp.call_count, 2)

    def test_warm_cache_skips_probe(self):
        with mock.patch.object(kvrt, "_tcp_reachable", return_value=True):
            self.assertTrue(kvrt.ksn_reachable())
            kvrt._ksn_cache["ts"] = kvrt.time.monotonic()  # 刚探过
            with mock.patch.object(kvrt, "_tcp_reachable") as tcp:
                self.assertTrue(kvrt.ksn_reachable())
                self.assertEqual(tcp.call_count, 0, "TTL 内不得再探")

    def test_expired_cache_reprobes(self):
        with mock.patch.object(kvrt, "_tcp_reachable", side_effect=[True, True]):
            self.assertTrue(kvrt.ksn_reachable())
            kvrt._ksn_cache["ts"] = kvrt.time.monotonic() - kvrt.KSN_CACHE_TTL - 1
            self.assertTrue(kvrt.ksn_reachable(), "过期后重探")
        # 两次探 => 两个 call（每次只探第一个端点）
        self.assertEqual(kvrt._ksn_cache["ok"], True)

    def test_force_bypasses_cache(self):
        kvrt._ksn_cache.update(ts=kvrt.time.monotonic(), ok=True)
        with mock.patch.object(kvrt, "_tcp_reachable", return_value=False) as tcp:
            self.assertFalse(kvrt.ksn_reachable(force=True))
            self.assertEqual(tcp.call_count, 2, "force 必须真探")

    def test_tcp_reachable_real_socket_errors_are_oserror(self):
        # 连一个不可能的地址：必须返回 False 而不是抛
        self.assertFalse(kvrt._tcp_reachable("127.0.0.1", 1, 0.3))


class OverviewKasperskyCloud(unittest.TestCase):
    """overview.kasperskyCloud 接线：引擎未就绪 → None（UI 不渲染）；就绪 → 探测结果布尔。"""

    def _srv(self, engine_on, ready, cloud):
        srv = mock.Mock()
        srv.status.return_value = {"settings": {"engine_kvrt": engine_on}, "watch": {}, "av": {}, "yara": {}}
        srv.authorized_roots.return_value = ["/vol1/x"]
        srv._tasks.active.return_value = None
        srv._tasks.latest_finished.return_value = None
        srv._dets.query.return_value = (0, 0, 0, 0)
        srv._sched.list.return_value = []  # overview 遍历计划任务；Mock 不可迭代
        srv.host_info.return_value = {}
        srv.engine_kvrt.available.return_value = ready
        srv.engine_kvrt.ksn_reachable.return_value = cloud
        return srv

    def _overview(self, srv):
        api = importlib.import_module("api_v1")
        with mock.patch("api_v1.watches", return_value={"items": []}), \
             mock.patch("api_v1.quarantine.list_items", return_value=[]), \
             mock.patch("api_v1.definitions", return_value={"currentVersion": None, "installedAt": None}), \
             mock.patch("api_v1._next_ts", return_value=None):
            return api.overview(srv, 1000)

    def test_not_ready_yields_none_and_never_probes(self):
        srv = self._srv(True, False, True)
        ov = self._overview(srv)
        self.assertIsNone(ov["kasperskyCloud"])
        srv.engine_kvrt.ksn_reachable.assert_not_called()

    def test_engine_off_yields_none(self):
        srv = self._srv(False, True, True)
        ov = self._overview(srv)
        self.assertIsNone(ov["kasperskyCloud"])
        srv.engine_kvrt.ksn_reachable.assert_not_called()

    def test_ready_connected(self):
        srv = self._srv(True, True, True)
        self.assertIs(self._overview(srv)["kasperskyCloud"], True)

    def test_ready_disconnected(self):
        srv = self._srv(True, True, False)
        self.assertIs(self._overview(srv)["kasperskyCloud"], False)


if __name__ == "__main__":
    unittest.main()
