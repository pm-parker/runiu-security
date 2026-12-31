#!/usr/bin/env python3
"""m09292：未授权引导横幅。overview.authorization 三态驱动 App.vue 全页横幅：
  - fnosApi=False          → warn「无法读取飞牛授权目录」（应用接口不可用，不是用户没授权）
  - authorized=False       → off 「监控未生效：尚未授权目录」+ 可关闭（dismissible）
  - authorized=True        → 不出横幅（前端 authBanner 返回 null）
授权目录从空变非空时横幅随 overview 轮询自动消失，不需要用户刷新。
"""
import os
import re
import sys
import unittest
from unittest.mock import MagicMock

sys.path.insert(0, "fpk/app")
import api_v1  # noqa: E402

UI = os.path.join(os.path.dirname(__file__), "..", "ui-src", "src", "App.vue")


def _srv(roots, fnos_api=True):
    srv = MagicMock()
    srv.status.return_value = {"version": "4.2.15", "watch": {}, "av": {}, "yara": {}, "settings": {"realtime_protect": True, "watch_enabled": True},
                               "fnos_api": fnos_api}
    srv.authorized_roots.return_value = roots
    srv._tasks.active.return_value = None
    srv._tasks.latest_finished.return_value = None
    srv._dets.query.return_value = (0, 0, 0, 0)
    srv._quarantine_roots.return_value = []
    srv._sched.list.return_value = []
    srv.path_allowed_for.return_value = None
    srv.engine_kvrt.available.return_value = False
    return srv


class AuthorizationBlock(unittest.TestCase):
    def test_unauthorized_when_roots_empty(self):
        a = api_v1.overview(_srv([]), 1)["authorization"]
        self.assertTrue(a["fnosApi"])
        self.assertFalse(a["authorized"])
        self.assertEqual(set(a), {"fnosApi", "authorized"}, "用户 m09556：横幅不放跳转/复制指引，后端不再下发 guide/url")

    def test_authorized_when_roots_present(self):
        self.assertTrue(api_v1.overview(_srv(["/vol1/1000/safe-test"]), 1)["authorization"]["authorized"])

    def test_fnos_api_down_is_not_misreported_as_unauthorized(self):
        """飞牛 RPC 挂了 ≠ 用户没授权：fnosApi=False 让横幅换文案，别误导用户去点授权。"""
        a = api_v1.overview(_srv([], fnos_api=False), 1)["authorization"]
        self.assertFalse(a["fnosApi"])
        self.assertFalse(a["authorized"])

    def test_health_off_reason_matches_banner(self):
        """首页大卡 healthReason 与横幅同源：都是 roots 为空 → 「尚未授权目录」。"""
        r = api_v1.overview(_srv([]), 1)
        self.assertEqual(r["health"], "off")
        self.assertIn("尚未授权", r["healthReason"])
        self.assertFalse(r["authorization"]["authorized"])


class BannerSourceGuard(unittest.TestCase):
    """前端：横幅逻辑/跳转/复制/关闭四件套都在，且 authorized 时不渲染。"""

    @classmethod
    def setUpClass(cls):
        with open(UI, encoding="utf-8") as f:
            cls.src = f.read()

    def test_banner_derives_from_overview_authorization(self):
        self.assertIn("store.overview?.authorization", self.src)
        self.assertRegex(self.src, r"if \(!a \|\| a\.authorized\) return null")
        self.assertIn('id="auth-banner"', self.src)
        self.assertIn("role=\"status\"", self.src)

    def test_fnos_api_down_branch_has_distinct_copy(self):
        self.assertIn("无法读取飞牛授权目录", self.src)
        self.assertIn("监控未生效：尚未授权目录", self.src)

    def test_no_jump_or_copy_actions(self):
        """用户 m09556：去掉「打开应用中心」「复制路径指引」，只留「暂不提醒」。"""
        self.assertNotIn("openAppcenter", self.src)
        self.assertNotIn("copyGuide", self.src)
        self.assertNotIn("window.open(a.appcenterUrl", self.src)
        self.assertNotIn("clipboard.writeText(authBanner", self.src)
        self.assertNotIn("打开应用中心</button>", self.src)
        self.assertNotIn("复制路径", self.src)
        self.assertIn("暂不提醒", self.src)
        # fnosApi=False 分支不可关闭：应用接口不正常不能让用户一键眼不见
        self.assertRegex(self.src, r"dismissible: false \}\n  return \{ tone: 'off'[^\n]*dismissible: true")

    def test_no_v_html_in_banner(self):
        # #97 移除顶部任务条（task-slot）；横幅切片右边界改为紧随其后的 <main class="page">
        seg = self.src[self.src.index('class="auth-banner"'):self.src.index('<main class="page"')]
        self.assertNotIn("v-html", seg)


if __name__ == "__main__":
    unittest.main()
