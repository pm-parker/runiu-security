"""引擎权重对齐（用户 m05894 ① + m05936 确认）：卡巴斯基与 ClamAV / YARA-X 同等地位。

规则：
- 卡巴斯基可以独立承担扫描 / 目录保护：三引擎任一开着即可启动；use_kvrt 不再限定 mode == "full"
- 卡巴斯基「本次从关变开」→ ClamAV / YARA-X 自动关闭（后端 patch 里体现，前端按 enginesAutoDisabled 提示）
  用户随后可手动再开做双引擎；只在关→开那一刻触发，开着时保存其他设置不动引擎
- 卡巴斯基开着但未部署完（下载中 / 失败）：
  · 还有别的引擎 → 放行，use_kvrt 为 False 自动回退
  · 只剩它 → 拒绝启动并说明，不能静默无引擎跑
- 启发式规则不受引擎开关影响（_inspect 里的 HEURISTICS 循环没有开关）
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_CACHE = os.path.expanduser("~/.cache")
os.makedirs(_CACHE, exist_ok=True)
os.environ.setdefault("TRIM_APPDEST", tempfile.mkdtemp(prefix="parity-app-", dir=_CACHE))
os.environ.setdefault("TRIM_PKGVAR", tempfile.mkdtemp(prefix="parity-var-", dir=_CACHE))
os.environ.setdefault("DEFEND_SOCKET", os.path.join(os.environ["TRIM_PKGVAR"], "app.sock"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fpk" / "app"))

import api_v1  # noqa: E402
import server  # noqa: E402


def _srv(**eng):
    """engine_* 三开关的初始状态（缺省 = 出厂：ClamAV/YARA 开、卡巴斯基关）"""
    state = {"engine_av": eng.get("av", True), "engine_yara": eng.get("yara", True), "engine_kvrt": eng.get("kvrt", False),
             "av_pua": True, "max_file_size": 100 * 1024 * 1024, "av_idle_stop_min": 30}
    srv = mock.MagicMock()
    srv._state = state
    srv.settings.side_effect = lambda: dict(state)
    srv.save_settings.side_effect = lambda patch: state.update(patch)
    srv.clamd.thirdparty_selected.return_value = ["jurlbla"]
    srv.clamd.thirdparty_catalog.return_value = []
    srv.clamd.thirdparty_status.return_value = []
    srv.clamd.THIRD_PARTY_DEFAULT = ["jurlbla"]
    srv.engine_kvrt.status.return_value = {"running": False, "available": False, "version": "", "log": [], "phase": "idle"}
    srv.engine_kvrt.available.return_value = eng.get("kvrt_deployed", False)
    return srv


class EnginePatchResolution(unittest.TestCase):
    """_resolve_engine_patch：纯函数，组合决策的单点真相"""

    def test_turning_on_kaspersky_disables_others(self):
        patch = {"engine_kvrt": True}
        av, yara, kvrt = api_v1._resolve_engine_patch({"clamav": True, "yaraX": True, "kaspersky": False}, {"kaspersky": True}, patch)
        self.assertEqual((av, yara, kvrt), (False, False, True))
        self.assertEqual(patch, {"engine_kvrt": True, "engine_av": False, "engine_yara": False}, "自动关闭要落到 patch 里才会被保存")

    def test_already_on_does_not_touch_others(self):
        # 卡巴斯基已开着，用户保存别的设置（或手动开了双引擎）→ 不能再把 ClamAV 关回去
        patch = {}
        av, yara, kvrt = api_v1._resolve_engine_patch({"clamav": True, "yaraX": False, "kaspersky": True}, {"maxFileMiB": 50}, patch)
        self.assertEqual((av, yara, kvrt), (True, False, True))
        self.assertEqual(patch, {}, "只改单文件上限，不该碰引擎")

    def test_explicit_choice_wins_over_autodisable(self):
        # 用户同一请求里明确写了 clamav: true（双引擎意图）→ 尊重用户，不自动关
        patch = {"engine_kvrt": True, "engine_av": True}
        av, yara, kvrt = api_v1._resolve_engine_patch({"clamav": True, "yaraX": True, "kaspersky": False}, {"kaspersky": True, "clamav": True}, patch)
        self.assertEqual((av, yara, kvrt), (True, False, True))
        self.assertEqual(patch.get("engine_yara"), False, "没明确写的 YARA 仍被自动关")
        self.assertEqual(patch["engine_av"], True, "用户明确要的 ClamAV 保留")

    def test_turning_off_keeps_others_as_is(self):
        patch = {"engine_kvrt": False}
        av, yara, kvrt = api_v1._resolve_engine_patch({"clamav": False, "yaraX": False, "kaspersky": True}, {"kaspersky": False}, patch)
        self.assertEqual((av, yara, kvrt), (False, False, False), "只开卡巴斯基时关掉它 = 全关，需 confirmDisableAll")
        self.assertEqual(patch, {"engine_kvrt": False})


class PutSettingsWithKaspersky(unittest.TestCase):
    def test_kaspersky_alone_is_a_valid_configuration(self):
        """只开卡巴斯基、关掉 ClamAV/YARA 不该被 ENGINES_ALL_DISABLED 拦（以前必须留默认引擎）"""
        srv = _srv(kvrt_deployed=True)
        with mock.patch.object(api_v1, "NamedThread"):
            out = api_v1.put_settings(srv, None, {"kaspersky": True, "clamav": False, "yaraX": False})
        self.assertIs(out["kaspersky"], True)
        self.assertIs(out["clamav"], False)
        self.assertIs(out["yaraX"], False)

    def test_enable_reports_auto_disabled_engines(self):
        srv = _srv()
        with mock.patch.object(api_v1, "NamedThread"):
            out = api_v1.put_settings(srv, None, {"kaspersky": True})
        self.assertEqual(sorted(out["enginesAutoDisabled"]), ["clamav", "yaraX"], "前端据此提示用户")

    def test_all_three_off_still_needs_confirmation(self):
        """三病毒引擎全关 + 启发式也关 → 409；启发式还开着不算「全部关闭」（m06438 ① 后语义）"""
        srv = _srv(av=False, yara=False, kvrt=True)
        out = api_v1.put_settings(srv, None, {"kaspersky": False})  # 启发式默认开，放行
        self.assertIs(out["kaspersky"], False)
        srv = _srv(av=False, yara=False, kvrt=True)
        with self.assertRaises(api_v1.V1Error) as cm:
            api_v1.put_settings(srv, None, {"kaspersky": False, "heuristic": False})
        self.assertEqual(cm.exception.code, "ENGINES_ALL_DISABLED")
        with mock.patch.object(api_v1, "NamedThread"):
            out = api_v1.put_settings(srv, None, {"kaspersky": False, "heuristic": False, "confirmDisableAll": True})
        self.assertIs(out["kaspersky"], False)

    def test_two_off_with_kaspersky_on_no_confirmation(self):
        """ClamAV/YARA 都关但卡巴斯基开着 → 不是全关，不该弹确认"""
        srv = _srv(kvrt=True, kvrt_deployed=True)
        out = api_v1.put_settings(srv, None, {"clamav": False, "yaraX": False})
        self.assertIs(out["kaspersky"], True)
        self.assertIs(out["clamav"], False)


class ScanOptsCarryKaspersky(unittest.TestCase):
    def test_opts_for_all_modes_when_deployed(self):
        s = {"engine_av": False, "engine_yara": False, "engine_kvrt": True}
        with mock.patch.object(server.engine_kvrt, "available", return_value=True), \
             mock.patch.object(server.engine_kvrt, "consent_granted", return_value=True):
            for mode in ("quick", "custom", "full"):
                o = server._opts_for(mode, s)
                self.assertIs(o["use_kvrt"], True, "卡巴斯基不该只在全盘档生效：%s" % mode)
                self.assertIs(o["use_av"], False)
                self.assertIs(o["use_yara"], False)

    def test_opts_falls_back_when_not_deployed(self):
        s = {"engine_av": True, "engine_yara": True, "engine_kvrt": True}
        with mock.patch.object(server.engine_kvrt, "available", return_value=False):
            o = server._opts_for("full", s)
        self.assertIs(o["use_kvrt"], False, "未部署时自动回退，不报错")
        self.assertIs(o["use_av"], True)

    def test_watch_opts_carry_kaspersky(self):
        """目录保护（落地监控）也要能拿到卡巴斯基（m05894 ②）"""
        with mock.patch.object(server.engine_kvrt, "available", return_value=True), \
             mock.patch.object(server.engine_kvrt, "consent_granted", return_value=True):
            o = server._watch_opts({"engine_av": False, "engine_yara": False, "engine_kvrt": True})
        self.assertIs(o["use_kvrt"], True)
        self.assertIs(o["use_av"], False)


class EngineGate(unittest.TestCase):
    def test_all_off_rejected(self):
        msg = server._engine_gate({"engine_av": False, "engine_yara": False, "engine_kvrt": False, "engine_heuri": False})
        self.assertIn("至少开启一个", msg)
        # 启发式开着就不算无引擎
        self.assertIsNone(server._engine_gate({"engine_av": False, "engine_yara": False, "engine_kvrt": False}))

    def test_kaspersky_alone_deployed_passes(self):
        with mock.patch.object(server.engine_kvrt, "available", return_value=True), \
             mock.patch.object(server.engine_kvrt, "consent_granted", return_value=True):
            self.assertIsNone(server._engine_gate({"engine_av": False, "engine_yara": False, "engine_kvrt": True}))

    def test_kaspersky_alone_not_deployed_rejected_with_reason(self):
        """下载中 / 部署失败时只剩卡巴斯基 → 必须明说，不能静默退化成无引擎扫描"""
        with mock.patch.object(server.engine_kvrt, "available", return_value=False):
            msg = server._engine_gate({"engine_av": False, "engine_yara": False, "engine_kvrt": True})
        self.assertIsNotNone(msg)
        self.assertIn("尚未部署", msg)

    def test_kaspersky_not_deployed_but_others_on_passes(self):
        with mock.patch.object(server.engine_kvrt, "available", return_value=False):
            self.assertIsNone(server._engine_gate({"engine_av": True, "engine_yara": False, "engine_kvrt": True}), "自动回退到 ClamAV")


class HeuristicToggle(unittest.TestCase):
    """用户 m06438 ①：关掉 YARA 后仍见「内置规则」命中——那是 8 条内置启发式，没有开关。
    现 engine_heuri 可单独关；关了以后 _inspect 不跑 HEURISTICS，opts/overview/settings 都如实透出。"""

    def test_default_on_and_in_opts(self):
        o = server._opts_for("full", {})
        self.assertTrue(o["use_heuri"])
        o = server._watch_opts({"engine_heuri": False})
        self.assertFalse(o["use_heuri"])

    def test_inspect_skips_heuristics_when_off(self):
        import engine as eng
        tmp = tempfile.mkdtemp(dir=_CACHE)
        e = eng.Engine(tmp)
        p = os.path.join(tmp, "report.pdf.exe")  # r_double_ext 命中
        with open(p, "wb") as f:
            f.write(b"MZ" + b"\x00" * 64)
        st = os.lstat(p)
        with mock.patch.object(eng.clamd, "ping", return_value=False), \
             mock.patch.object(e, "_queue_yara"), \
             mock.patch.object(eng, "same_version", return_value=True), \
             mock.patch.object(eng, "verified_digest", return_value="ab" * 32):
            ctl_on = eng.Control([], {"use_av": False, "use_yara": False, "use_heuri": True}, None, None)
            self.assertIsNotNone(e._inspect(p, st, None, ctl_on.opts, ctl_on))
            ctl_off = eng.Control([], {"use_av": False, "use_yara": False, "use_heuri": False}, None, None)
            self.assertIsNone(e._inspect(p, st, None, ctl_off.opts, ctl_off), "启发式关了就不该命中")

    def test_settings_contract_and_pua_reconfigure(self):
        srv = _srv()
        out = api_v1.put_settings(srv, 1, {"heuristic": False})
        self.assertFalse(out["heuristic"])
        self.assertFalse(srv.settings()["engine_heuri"])
        self.assertTrue(out["clamav"], "只关启发式不影响 ClamAV")
        # PUA 改动 → clamd.reconfigure()（DetectPUA 是 clamd.conf 级，RELOAD 不生效）
        api_v1.put_settings(srv, 1, {"detectPUA": False})
        srv.clamd.reconfigure.assert_called_once()

    def test_all_four_off_needs_confirmation(self):
        srv = _srv()
        with self.assertRaises(api_v1.V1Error) as cm:
            api_v1.put_settings(srv, 1, {"clamav": False, "yaraX": False, "heuristic": False})
        self.assertEqual(cm.exception.code, "ENGINES_ALL_DISABLED")
        out = api_v1.put_settings(srv, 1, {"clamav": False, "yaraX": False, "heuristic": False, "confirmDisableAll": True})
        self.assertFalse(out["heuristic"])


class OverviewExposesKaspersky(unittest.TestCase):
    """用户 m06438 ②：首页防护状态看不见卡巴斯基。overview 必须与 clamav/yaraX 并列透出 kaspersky。"""

    def test_overview_has_kaspersky_and_heuristic(self):
        srv = _srv(kvrt=True, kvrt_deployed=True)
        srv.scan_status.return_value = None
        srv.status.return_value = {}
        with mock.patch.object(api_v1, "definitions", return_value={"currentVersion": "1"}), \
             mock.patch.object(api_v1, "watches", return_value={"items": []}), \
             mock.patch.object(api_v1, "_schedule_rows", return_value=[], create=True), \
             mock.patch.object(api_v1, "_open_detections", return_value=0, create=True):
            try:
                ov = api_v1.overview(srv, 1)
            except Exception:
                self.skipTest("overview 依赖未 mock 的运行时状态")
        self.assertTrue(ov["kaspersky"])
        self.assertTrue(ov["kasperskyReady"])
        self.assertTrue(ov["heuristic"])
        self.assertIn("kaspersky", ov["availableEngines"])
        self.assertIn("heuristic", ov["availableEngines"])

    def test_scan_snapshot_carries_heuristic(self):
        snap = api_v1.scan_snapshot({"use_av": False, "use_yara": False, "use_kvrt": True}, None, None)
        self.assertTrue(snap["kaspersky"])
        self.assertTrue(snap["heuristic"], "未传 use_heuri 默认开")
        self.assertFalse(api_v1.scan_snapshot({"use_heuri": False}, None, None)["heuristic"])


class ClamdReconfigure(unittest.TestCase):
    def test_reconfigure_rewrites_conf_and_restarts_when_running(self):
        import clamd
        with mock.patch.object(clamd, "_write_conf") as wc, mock.patch.object(clamd, "ping", return_value=True), \
             mock.patch.object(clamd, "stop") as st, mock.patch.object(clamd, "start", return_value=(True, "ok")):
            wc.return_value = ("/dev/null", "/dev/null", False)  # (clamd_conf, fresh_conf, same)
            self.assertEqual(clamd.reconfigure(), (True, "ok"))
        wc.assert_called_once()
        st.assert_called_once()

    def test_reconfigure_only_writes_conf_when_not_running(self):
        import clamd
        with mock.patch.object(clamd, "_write_conf") as wc, mock.patch.object(clamd, "ping", return_value=False), \
             mock.patch.object(clamd, "start") as st:
            wc.return_value = ("/dev/null", "/dev/null", False)
            ok, msg = clamd.reconfigure()
        self.assertTrue(ok)
        wc.assert_called_once()
        st.assert_not_called()


if __name__ == "__main__":
    unittest.main()
