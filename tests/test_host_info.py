"""宿主诊断信息（任务 9+10）：TRIM_SYS_* 环境变量 + 飞牛 trim.system.getPlatformConfig 回退。

链路：cmd/main 用 `VAR=… nohup python` 启动 → 环境变量全部继承到 server 进程
      → server.host_info()（env 优先，缺失时回退 fnos_api.platform_config，1h 缓存）
      → /api/health.host 与 api_v1.overview.host（诊断用；关于页按用户 m03874 要求不展示运行环境块）。
隐私：不采集 TRIM_SYS_MACHINE_ID（设备唯一标识），不出网关。
"""
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, "fpk/app")
import fnos_api
import server

ENV_KEYS = ("TRIM_SYS_VERSION", "TRIM_SYS_ARCH", "TRIM_KERNEL_VERSION", "TRIM_SYS_LANGUAGE", "TRIM_SYS_TIMEZONE")


class PlatformConfig(unittest.TestCase):
    def setUp(self):
        fnos_api._platform_cache.update(ts=0.0, data=None)

    def test_reads_language_and_version_and_caches(self):
        with patch.object(fnos_api, "call", return_value={"systemLanguage": "zh-CN", "systemVersion": "1.2.0401"}) as c:
            self.assertEqual(fnos_api.platform_config(), {"language": "zh-CN", "version": "1.2.0401"})
            fnos_api.platform_config()
            self.assertEqual(c.call_count, 1, "1h TTL 内不重复打 socket")

    def test_call_uses_documented_req_and_empty_data(self):
        with patch.object(fnos_api, "call", return_value={"systemLanguage": "zh-CN", "systemVersion": "1.2.0401"}) as c:
            fnos_api.platform_config()
        c.assert_called_once_with("trim.system.getPlatformConfig", {})

    def test_failure_returns_none_and_does_not_cache(self):
        with patch.object(fnos_api, "call", side_effect=fnos_api.FnOsError("scope 未声明")) as c:
            self.assertIsNone(fnos_api.platform_config())
            self.assertIsNone(fnos_api.platform_config())
            self.assertEqual(c.call_count, 2, "失败不缓存，下次重试")

    def test_empty_payload_is_not_cached(self):
        with patch.object(fnos_api, "call", return_value={}) as c:
            self.assertIsNone(fnos_api.platform_config())
            fnos_api.platform_config()
            self.assertEqual(c.call_count, 2)

    def test_stale_cache_survives_api_failure(self):
        fnos_api._platform_cache.update(ts=0.0, data={"language": "zh-CN", "version": "1.2.0401"})
        with patch.object(fnos_api, "call", side_effect=fnos_api.FnOsError("socket 没了")):
            self.assertEqual(fnos_api.platform_config()["version"], "1.2.0401", "过期缓存也要能兜底")


class HostInfo(unittest.TestCase):
    def setUp(self):
        fnos_api._platform_cache.update(ts=0.0, data=None)
        self._saved = {k: os.environ.pop(k, None) for k in ENV_KEYS}

    def tearDown(self):
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_env_values_win_and_never_call_api(self):
        os.environ.update(TRIM_SYS_VERSION="1.2.1202", TRIM_SYS_ARCH="x86_64", TRIM_KERNEL_VERSION="6.1.0",
                          TRIM_SYS_LANGUAGE="zh-CN", TRIM_SYS_TIMEZONE="Asia/Shanghai")
        with patch.object(fnos_api, "available", return_value=True), patch.object(fnos_api, "call") as c:
            info = server.host_info()
        c.assert_not_called()
        self.assertEqual(info, {"version": "1.2.1202", "arch": "x86_64", "kernel": "6.1.0",
                                "language": "zh-CN", "timezone": "Asia/Shanghai"})

    def test_falls_back_to_api_when_env_missing(self):
        """fnOS < 1.2.1200 没有 TRIM_SYS_VERSION/TRIM_SYS_TIMEZONE，版本/语言靠开放 API 补。"""
        with patch.object(fnos_api, "available", return_value=True), \
                patch.object(fnos_api, "call", return_value={"systemLanguage": "zh-CN", "systemVersion": "1.2.0401"}):
            info = server.host_info()
        self.assertEqual(info["version"], "1.2.0401")
        self.assertEqual(info["language"], "zh-CN")
        self.assertIsNone(info["arch"], "API 不提供架构，保持 None")

    def test_env_fills_only_what_api_lacks(self):
        os.environ["TRIM_SYS_ARCH"] = "aarch64"
        with patch.object(fnos_api, "available", return_value=True), \
                patch.object(fnos_api, "call", return_value={"systemLanguage": "zh-CN", "systemVersion": "1.2.0401"}):
            info = server.host_info()
        self.assertEqual(info["arch"], "aarch64")
        self.assertEqual(info["version"], "1.2.0401")

    def test_no_env_no_api_all_none(self):
        """本地开发/沙箱：全部 None，绝不抛错。"""
        with patch.object(fnos_api, "available", return_value=False):
            self.assertEqual(server.host_info(), {"version": None, "arch": None, "kernel": None,
                                                  "language": None, "timezone": None})

    def test_machine_id_never_collected(self):
        os.environ["TRIM_SYS_MACHINE_ID"] = "deadbeef-dead-beef"
        try:
            with patch.object(fnos_api, "available", return_value=False):
                info = server.host_info()
            self.assertNotIn("machineId", info)
            self.assertNotIn("deadbeef", repr(info), "设备唯一标识不得进任何响应")
        finally:
            os.environ.pop("TRIM_SYS_MACHINE_ID", None)

    def test_overview_exposes_host(self):
        import api_v1
        srv = MagicMock()
        srv.status.return_value = {"version": "4.3.0-1", "buildTime": None, "watch": {}, "av": {}, "yara": {}, "settings": {}}
        srv.authorized_roots.return_value = []
        srv._tasks.active.return_value = None
        srv._tasks.latest_finished.return_value = None
        srv._dets.query.return_value = (0, 0, 0, 0)
        srv._quarantine_roots.return_value = []
        srv._sched.list.return_value = []
        srv.path_allowed_for.return_value = None
        srv.host_info.return_value = {"version": "1.2.1202", "arch": "x86_64", "kernel": None,
                                      "language": "zh-CN", "timezone": None}
        self.assertEqual(api_v1.overview(srv, 1)["host"]["version"], "1.2.1202")


class ScopeDeclaration(unittest.TestCase):
    def test_platform_config_scope_declared(self):
        import json
        with open("fpk/config/resource", encoding="utf-8") as fh:
            res = json.load(fh)
        self.assertIn("trim.system.getPlatformConfig", res["api-scope"], "未声明 scope 会被网关拒绝")

    def test_cmd_main_does_not_scrub_env(self):
        """cmd/main 必须让 TRIM_SYS_* 继承到 server（用 VAR=… 前缀赋值而非 env -i）。"""
        with open("fpk/cmd/main", encoding="utf-8") as fh:
            src = fh.read()
        self.assertNotIn("env -i", src)
        self.assertIn('nohup "$PY" "$SERVER_PY"', src)


if __name__ == "__main__":
    unittest.main()
