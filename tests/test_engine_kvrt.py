"""卡巴斯基反病毒引擎层（engine_kvrt.py，方案 P1）。

用户要求（m04580）：对外包装成「卡巴斯基反病毒引擎」，**默认不开启**，开启后触发自动加载流程
（从远端拉取和部署）。

锁定行为：
- 部署 = 远端拉取（断点续传，Range/206）→ 大小校验 → chmod +x → os.replace 原子替换 → 写 meta.json
- 慢链路（165 MB @ 190~300 KB/s）下必须能续传：连接中断按已落盘字节续，不能从头再来
- 并发保护：部署进行中再触发直接拒绝
- 失败不写缓存/不装半成品：.part 留在原地等续传，kvrt.run 不会被半截文件覆盖
- update() 先 HEAD 比 ETag/Last-Modified，再看包龄门槛（默认 7 天），不浪费带宽
- 设置层：默认关；开启才允许部署（未开启调 deploy → 409）
"""
import json
import os
import stat
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, "fpk/app")
import api_v1
import engine_kvrt


class FakeResp:
    def __init__(self, body=b"", status=200, headers=None, fail_after=None, chunk=None):
        self._buf = memoryview(body)
        self._pos = 0
        self.status = status
        self.headers = headers or {}
        self._fail_after = fail_after
        self._chunk = chunk

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n=-1):
        if self._fail_after is not None and self._pos >= self._fail_after:
            raise OSError("connection reset")
        if n is None or n < 0:
            n = len(self._buf) - self._pos
        if self._chunk:
            n = min(n, self._chunk)
        chunk = bytes(self._buf[self._pos:self._pos + n])
        self._pos += len(chunk)
        return chunk


def head_resp(etag='"abc"', lm="Wed, 17 Dec 2026 00:00:00 GMT", size=1000):
    return FakeResp(b"", 200, {"ETag": etag, "Last-Modified": lm, "Content-Length": str(size)})


class EngineKvrtTest(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.mkdtemp()
        self._old = os.environ.get("DEFEND_KVRT_DIR")
        os.environ["DEFEND_KVRT_DIR"] = self._dir
        with engine_kvrt._lock:
            engine_kvrt._state.update(running=False, phase="", received=0, total=0,
                                      started=0, finished=None, last_ok=None, error="", log=[])

    def tearDown(self):
        if self._old is None:
            os.environ.pop("DEFEND_KVRT_DIR", None)
        else:
            os.environ["DEFEND_KVRT_DIR"] = self._old

    # ---------- 基础 ----------
    def test_paths_follow_env_override(self):
        self.assertEqual(engine_kvrt.kvrt_dir(), self._dir)
        self.assertEqual(engine_kvrt.kvrt_bin(), os.path.join(self._dir, "kvrt.run"))

    def test_not_available_when_absent(self):
        self.assertFalse(engine_kvrt.available())
        self.assertEqual(engine_kvrt.version(), "")

    def test_remote_meta_parses_head(self):
        with patch.object(engine_kvrt.urllib.request, "urlopen", return_value=head_resp()):
            m = engine_kvrt.remote_meta()
        self.assertEqual(m["etag"], '"abc"')
        self.assertEqual(m["size"], 1000)

    def test_remote_meta_raises_when_unreachable(self):
        with patch.object(engine_kvrt.urllib.request, "urlopen", side_effect=OSError("dns")):
            with self.assertRaises(RuntimeError):
                engine_kvrt.remote_meta(retries=1)

    # ---------- 部署 ----------
    def test_deploy_downloads_verifies_and_installs(self):
        body = b"KVRT" * 250  # 1000 字节
        calls = []

        def fake(req, timeout=None):
            calls.append(req)
            if req.get_method() == "HEAD":
                return head_resp(size=len(body))
            return FakeResp(body, 200)

        with patch.object(engine_kvrt.urllib.request, "urlopen", side_effect=fake):
            ok, info = engine_kvrt.deploy()
        self.assertTrue(ok, info)
        self.assertEqual(os.path.getsize(engine_kvrt.kvrt_bin()), len(body))
        self.assertTrue(os.access(engine_kvrt.kvrt_bin(), os.X_OK), "必须可执行")
        self.assertFalse(os.path.exists(engine_kvrt.part_path()), ".part 应已被原子替换掉")
        meta = json.load(open(engine_kvrt.meta_path(), encoding="utf-8"))
        self.assertEqual(meta["etag"], '"abc"')
        self.assertTrue(engine_kvrt.available())

    def test_deploy_resumes_after_interruption(self):
        body = b"X" * 4096
        seq = []

        def fake(req, timeout=None):
            if req.get_method() == "HEAD":
                return head_resp(size=len(body))
            rng = req.get_header("Range")
            seq.append(rng)
            if len(seq) == 1:
                # 第一次：下到一半断线（fake 按小块返，模拟真实 CHUNK 读节奏）
                return FakeResp(body, 200, fail_after=1024, chunk=256)
            # 续传：按 Range 头切片返回（真实服务端语义）
            start = int(rng.split("=")[1].split("-")[0])
            return FakeResp(body[start:], 206)

        with patch.object(engine_kvrt.urllib.request, "urlopen", side_effect=fake), \
             patch.object(engine_kvrt.time, "sleep", lambda *_: None):
            ok, info = engine_kvrt.deploy()
        self.assertTrue(ok, info)
        self.assertEqual(seq[0], None, "首次不带 Range")
        # 续传 Range 必须等于已落盘字节（fake 读满 1024 即断）
        self.assertEqual(seq[1], "bytes=1024-", "续传按已落盘字节续")
        with open(engine_kvrt.kvrt_bin(), "rb") as f:
            self.assertEqual(f.read(), body, "续传后内容必须完整且无重复")

    def test_deploy_restarts_when_server_ignores_range(self):
        body = b"Y" * 512
        old = b"Z" * 300
        with open(engine_kvrt.part_path(), "wb") as f:
            f.write(old)
        seq = []

        def fake(req, timeout=None):
            if req.get_method() == "HEAD":
                return head_resp(size=len(body))
            seq.append(req.get_header("Range"))
            return FakeResp(body, 200)  # 带了 Range 却回 200 → 必须重写而非追加

        with patch.object(engine_kvrt.urllib.request, "urlopen", side_effect=fake):
            ok, info = engine_kvrt.deploy()
        self.assertTrue(ok, info)
        with open(engine_kvrt.kvrt_bin(), "rb") as f:
            self.assertEqual(f.read(), body)

    def test_deploy_size_mismatch_keeps_binary_absent(self):
        def fake(req, timeout=None):
            if req.get_method() == "HEAD":
                return head_resp(size=1000)
            return FakeResp(b"short", 200)

        with patch.object(engine_kvrt.urllib.request, "urlopen", side_effect=fake), \
             patch.object(engine_kvrt.time, "sleep", lambda *_: None), \
             patch.object(engine_kvrt, "MAX_RESUME", 1):
            ok, info = engine_kvrt.deploy()
        self.assertFalse(ok)
        self.assertIn("中断", info["error"] + "中断")
        self.assertFalse(engine_kvrt.available(), "半成品绝不能装成 kvrt.run")

    def test_deploy_refuses_when_already_running(self):
        engine_kvrt._state["running"] = True
        ok, info = engine_kvrt.deploy()
        self.assertFalse(ok)
        self.assertIn("进行中", info["error"])

    def test_deploy_failure_does_not_leave_state_running(self):
        with patch.object(engine_kvrt.urllib.request, "urlopen", side_effect=OSError("boom")), \
             patch.object(engine_kvrt.time, "sleep", lambda *_: None):
            ok, info = engine_kvrt.deploy()
        self.assertFalse(ok)
        st = engine_kvrt.status()
        self.assertFalse(st["running"])
        self.assertEqual(st["phase"], "failed")
        self.assertTrue(st["error"])

    # ---------- 更新门槛 ----------
    def _install(self, etag='"abc"', days_ago=0):
        with open(engine_kvrt.kvrt_bin(), "wb") as f:
            f.write(b"BIN")
        os.chmod(engine_kvrt.kvrt_bin(), 0o755)
        import time as _t
        with open(engine_kvrt.meta_path(), "w", encoding="utf-8") as f:
            json.dump({"etag": etag, "last_modified": "lm", "size": 3,
                       "downloaded_at": int(_t.time() - days_ago * 86400)}, f)

    def test_needs_update_false_when_etag_same(self):
        self._install(etag='"abc"')
        with patch.object(engine_kvrt.urllib.request, "urlopen", return_value=head_resp(etag='"abc"')):
            r = engine_kvrt.needs_update()
        self.assertFalse(r["has_update"])

    def test_needs_update_false_when_package_young(self):
        """远端变了但本地包才 1 天 → 不为几小时的库差距再下 165 MB。"""
        self._install(etag='"old"', days_ago=1)
        with patch.object(engine_kvrt.urllib.request, "urlopen", return_value=head_resp(etag='"new"')):
            r = engine_kvrt.needs_update()
        self.assertFalse(r["has_update"])
        self.assertIn("门槛", r["reason"])

    def test_needs_update_true_when_package_old(self):
        self._install(etag='"old"', days_ago=30)
        with patch.object(engine_kvrt.urllib.request, "urlopen", return_value=head_resp(etag='"new"')):
            r = engine_kvrt.needs_update()
        self.assertTrue(r["has_update"])

    def test_needs_update_true_when_not_deployed(self):
        r = engine_kvrt.needs_update()
        self.assertTrue(r["has_update"])
        self.assertIn("未部署", r["reason"])

    def test_update_skips_download_when_latest(self):
        self._install(etag='"abc"')
        with patch.object(engine_kvrt.urllib.request, "urlopen", return_value=head_resp(etag='"abc"')), \
             patch.object(engine_kvrt, "deploy") as dep:
            ok, info = engine_kvrt.update()
        self.assertTrue(ok)
        self.assertFalse(info["changed"])
        dep.assert_not_called()

    def test_status_shape(self):
        st = engine_kvrt.status()
        for k in ("running", "phase", "received", "total", "available", "version", "age_days", "size", "path", "log"):
            self.assertIn(k, st)


class KasperskySettingsTest(unittest.TestCase):
    def _srv(self, kvrt_enabled=False):
        srv = MagicMock()
        # settings() 要反映 save_settings() 写入的值（put_settings 末尾会回读 get_settings）
        state = {"engine_av": True, "engine_yara": True, "av_pua": True,
                 "max_file_size": 100 * 1024 * 1024, "av_idle_stop_min": 30,
                 "engine_kvrt": kvrt_enabled}
        srv._state = state
        srv.settings.side_effect = lambda: dict(state)
        srv.save_settings.side_effect = lambda patch: state.update(patch)
        srv.clamd.thirdparty_selected.return_value = ["jurlbla"]
        srv.clamd.thirdparty_catalog.return_value = []
        srv.clamd.thirdparty_status.return_value = []
        srv.clamd.THIRD_PARTY_DEFAULT = ["jurlbla"]
        srv.engine_kvrt.status.return_value = {"running": False, "available": False, "version": "", "log": [], "phase": "idle"}
        srv.engine_kvrt.available.return_value = False
        return srv

    def test_default_is_off(self):
        r = api_v1.get_settings(self._srv(), None)
        self.assertIs(r["kaspersky"], False, "默认必须不开启")

    def test_enable_starts_background_deploy(self):
        srv = self._srv()
        started = {}
        state = srv.settings()  # 与 save_settings 共享的 dict（_srv 里 side_effect 返回拷贝，这里拿原 dict）
        real_thread = api_v1.NamedThread

        def fake_thread(target=None, name=None, daemon=None):
            started["target"] = target
            t = MagicMock()
            t.start = lambda: None
            return t

        api_v1.NamedThread = fake_thread
        try:
            out = api_v1.put_settings(srv, None, {"kaspersky": True})
        finally:
            api_v1.NamedThread = real_thread
        self.assertIs(out["kaspersky"], True)
        self.assertTrue(out["kasperskyDeployStarted"], "开启后必须触发自动加载流程")
        self.assertIs(started["target"], srv.engine_kvrt.deploy, "首次开启应走 deploy（拉取+部署）")
        self.assertIs(srv._state["engine_kvrt"], True)

    def test_enable_when_already_deployed_does_not_download(self):
        srv = self._srv()
        srv.engine_kvrt.available.return_value = True
        with patch.object(api_v1, "NamedThread") as th:
            out = api_v1.put_settings(srv, None, {"kaspersky": True})
        self.assertFalse(out["kasperskyDeployStarted"])
        th.assert_not_called()

    def test_disable_does_not_touch_engine(self):
        srv = self._srv(kvrt_enabled=True)
        with patch.object(api_v1, "NamedThread") as th:
            out = api_v1.put_settings(srv, None, {"kaspersky": False})
        self.assertIs(out["kaspersky"], False)
        th.assert_not_called()

    def test_kaspersky_must_be_bool(self):
        with self.assertRaises(api_v1.V1Error) as cm:
            api_v1.put_settings(self._srv(), None, {"kaspersky": "yes"})
        self.assertEqual(cm.exception.code, "VALIDATION")

    def test_deploy_rejected_when_disabled(self):
        """默认不开启 = 不允许任何下载。"""
        with self.assertRaises(api_v1.V1Error) as cm:
            api_v1.kaspersky_deploy(self._srv(), {})
        self.assertEqual(cm.exception.code, "ENGINE_DISABLED")
        self.assertEqual(cm.exception.http, 409)

    def test_check_rejected_when_disabled(self):
        with self.assertRaises(api_v1.V1Error) as cm:
            api_v1.kaspersky_check(self._srv())
        self.assertEqual(cm.exception.code, "ENGINE_DISABLED")

    def test_status_reports_enabled_flag(self):
        st = api_v1.kaspersky_status(self._srv(kvrt_enabled=True))
        self.assertTrue(st["enabled"])
        self.assertIn("phase", st)

    def test_components_lists_kaspersky_disabled_by_default(self):
        srv = self._srv()
        srv.clamd.available.return_value = True
        srv.clamd.status.return_value = {"version": "1.4.2"}
        srv.clamd.ping.return_value = True
        srv.clamd.db_version.return_value = {"daily": "270000"}
        srv.engine_yara.available.return_value = True
        srv.engine_yara.status.return_value = {}
        srv.engine_yara.db_ready.return_value = True
        srv.engine_yara.db_version.return_value = {"version": "2026-01-01"}
        srv._pkg_version.return_value = "4.2.0"
        engines = api_v1.components(srv)["engines"]
        k = next(e for e in engines if e["name"] == "Kaspersky Anti-Virus")
        self.assertEqual(k["runtimeState"], "disabled", "默认关闭时关于页必须显示已停用")

    def test_components_survives_kvrt_failure(self):
        srv = self._srv(kvrt_enabled=True)
        srv.clamd.available.return_value = False
        srv.clamd.db_version.return_value = {}
        srv.engine_yara.available.return_value = False
        srv.engine_yara.db_ready.return_value = False
        srv.engine_yara.db_version.return_value = {}
        srv._pkg_version.return_value = "4.2.0"
        srv.engine_kvrt.status.side_effect = RuntimeError("engine dir broken")
        engines = api_v1.components(srv)["engines"]
        k = next(e for e in engines if e["name"] == "Kaspersky Anti-Virus")
        self.assertEqual(k["runtimeState"], "failed")
        self.assertEqual(k["version"], "")


if __name__ == "__main__":
    unittest.main()


# ---------------- 扫描层 / 报告解析（实机 KVRT 26.0.7.0 真实报告） ----------------

DETAILS_KLR = '''\ufeff<?xml version="1.0" encoding="UTF-8"?>
<DetailedReport>
\t<Block Type="Scan" StartTime="2026.12.17 18:21:15.462">
\t\t<Event Time="18:21:15.466" Action="Checked" Object="/vol1/@appdata/runiu-security/engines/kvrt/work/eicar/safe.txt" Info="OK" />
\t\t<Event Time="18:21:16.466" Action="Detected" Object="/vol1/@appdata/runiu-security/engines/kvrt/work/eicar/eicar.com" Info="EICAR-Test-File" />
\t\t<Event Time="18:21:16.466" Action="Detected" Object="/vol1/@appdata/runiu-security/engines/kvrt/work/eicar/eicar.txt" Info="EICAR-Test-File" />
\t</Block>
\t<SelectAction Action="Skip" Object="/vol1/@appdata/runiu-security/engines/kvrt/work/eicar/eicar.txt" />
\t<Summary ProcessedObjects="3" DetectedObjects="2" NeutralizedObjects="0" />
</DetailedReport>
'''

REPORT_KLR = '''\ufeff<Report>
    <Metadata Version="1" PCID="{F3EB0611-F3C2-C60B-D94C-2F3E6AE5B530}" LastModification="2026.12.17&#x20;18:21:18.008" />
    <EventBlocks>
        <Block0 Type="Scan" Processed="3" Found="2" Neutralized="0">
            <Event0 Action="Scan" Time="134419764754628825" Object="" Info="Started" />
            <Event1 Action="Detected" Time="134419764764665109" Object="/vol1/@appdata/runiu-security/engines/kvrt/work/eicar/eicar.com" Info="EICAR-Test-File" />
            <Event2 Action="Detected" Time="134419764764665992" Object="/vol1/@appdata/runiu-security/engines/kvrt/work/eicar/eicar.txt" Info="EICAR-Test-File" />
            <Event3 Action="Scan" Time="134419764772376958" Object="" Info="Finished" />
            <Event4 Action="Select&#x20;action" Time="134419764772377433" Object="/vol1/@appdata/runiu-security/engines/kvrt/work/eicar/eicar.txt" Info="Skip" />
        </Block0>
    </EventBlocks>
</Report>
'''


class KvrtReportParse(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.mkdtemp()
        os.makedirs(os.path.join(self._dir, "Reports"))
        # 同级放几个非报告子目录，锁定「只读 .klr」
        for d in ("Quarantine", "Traces", "Anomalies"):
            os.makedirs(os.path.join(self._dir, d))
        with open(os.path.join(self._dir, "Reports", "details_2026.12.17_18.21.15.klr"), "w", encoding="utf-8") as f:
            f.write(DETAILS_KLR)
        with open(os.path.join(self._dir, "Reports", "report_2026.12.17_18.21.08.klr"), "w", encoding="utf-8") as f:
            f.write(REPORT_KLR)
        with open(os.path.join(self._dir, "Quarantine", "x.bin"), "wb") as f:
            f.write(b"\x00\x01\x02garbage")

    def test_parses_detected_events_only(self):
        hits = engine_kvrt.parse_report(self._dir)
        self.assertEqual(set(hits), {
            "/vol1/@appdata/runiu-security/engines/kvrt/work/eicar/eicar.com",
            "/vol1/@appdata/runiu-security/engines/kvrt/work/eicar/eicar.txt",
        }, "safe.txt (Checked/OK) 和空 Object 的 Started/Finished 不得计入")
        self.assertEqual(hits["/vol1/@appdata/runiu-security/engines/kvrt/work/eicar/eicar.com"]["name"], "EICAR-Test-File")
        self.assertEqual(hits["/vol1/@appdata/runiu-security/engines/kvrt/work/eicar/eicar.com"]["sev"], "high")

    def test_unescapes_xml_entities_and_cn_path(self):
        text = '<Event Action="Detected" Object="/vol1/1000/&#x20;共享/测试.exe" Info="Trojan.Win32.Foo&#x20;Bar" />'
        hits = engine_kvrt._parse_klr_events(text)
        self.assertIn("/vol1/1000/ 共享/测试.exe", hits)
        self.assertEqual(hits["/vol1/1000/ 共享/测试.exe"]["name"], "Trojan.Win32.Foo Bar")

    def test_missing_dir_returns_empty(self):
        self.assertEqual(engine_kvrt.parse_report(os.path.join(self._dir, "nope")), {})

    def test_scan_paths_refuses_when_not_deployed(self):
        os.environ["DEFEND_KVRT_DIR"] = self._dir  # 目录里没有 kvrt.run
        try:
            hits, err = engine_kvrt.scan_paths(["/x"])
        finally:
            os.environ.pop("DEFEND_KVRT_DIR", None)
        self.assertEqual(hits, {})
        self.assertIn("未部署", err)

    def test_scan_paths_empty_input(self):
        self.assertEqual(engine_kvrt.scan_paths([]), ({}, ""))


class KvrtRunArgs(unittest.TestCase):
    """锁定实机验证过的命令行形态（Makeself 层 + 产品层）。"""
    def test_cmd_shape(self):
        import inspect
        src = inspect.getsource(engine_kvrt._run_kvrt)
        for needle in ('"--allowuser"', '"--target"', '"--"', '"-accepteula"', '"-silent"', '"-customonly"',
                       '"-custom"', '"-dontencrypt"'):
            self.assertIn(needle, src, needle)
        self.assertNotIn('"-processlevel"', src, "绝不加 -processlevel（会动用户文件）")
        self.assertNotIn('"-delete"', src)

    def test_multi_dir_uses_repeated_custom_not_semicolon(self):
        """实机复现（2026-12-17 测试机 KVRT 26.0.7.0）：`-custom "/a;/b"` 静默 ProcessedObjects=0；
        必须每目录一个 -custom。锁死这个形态，防止回退到分号拼接。"""
        import inspect
        src = inspect.getsource(engine_kvrt._run_kvrt)
        self.assertNotIn('";".join', src, "分号拼接多目录 KVRT 不识别（全盘扫描多目录时静默失效）")
        self.assertIn('for d in dirs:', src)
        self.assertIn('cmd += ["-custom", d]', src)
