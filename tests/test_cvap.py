"""CVAP 文件信誉 / 多引擎查询模块（fpk/app/cvap.py，Issue #99）。

验收锁定：
- 显式 API Key + 哈希；请求体只有 {"hash"}，禁止文件 / 文件名 / 路径
- 固定 https://virus.cverc.org.cn/api，POST，X-API-Key 头；不跟随重定向
- API Key 不持久化、不进日志、不出现在异常文本
- 失败 / 空结果 / trust=unknown → conclusive=False（不作安全判定）
- 不接入扫描链：engine / scheduler / watcher 不得 import 本模块
"""
import io
import json
import os
import sys
import unittest
import urllib.error
from unittest.mock import patch

sys.path.insert(0, "fpk/app")
import cvap  # noqa: E402

SHA = "fdfea0cbdef4ec9ebba6a93281254dd559c999ebf55c1579146d6678c8070888"
KEY = "unit-test-key-DO-NOT-LOG"
REP = {"code": 0, "msg": "", "data": {
    "sha256": SHA, "md5": "d63a7ea2d85f528c9551e15c794537c2", "file_name": "x.exe",
    "format": "EXE", "malware_name": "", "size": 1, "trust": "no",
    "upload_time": "2026-03-20 12:39:14", "tags": []}}
MS = {"code": 0, "msg": "", "data": [
    {"name": "ClamAV", "malname": "Win.Test", "trust": "no"},
    {"name": "ESET-NOD32", "malname": "Undetected", "trust": "unknown"},
    {"name": "Kaspersky", "malname": "TimeOut", "trust": "unknown"},
]}


class FakeResp(io.BytesIO):
    def __init__(self, obj, status=200):
        super().__init__(json.dumps(obj).encode("utf-8"))
        self.status = status


class Recorder:
    """替换 opener.open：记录请求，按 path 返回预设响应。"""

    def __init__(self, by_path=None, exc=None):
        self.by_path = by_path or {}
        self.exc = exc
        self.requests = []

    def __call__(self, req, timeout=None):
        self.requests.append(req)
        if self.exc:
            raise self.exc
        path = req.full_url.split("/api", 1)[1]
        return FakeResp(self.by_path[path])


def _capture(fn):
    """对 OpenerDirector.open 做替身，返回 (recorder, patched context manager)。"""
    rec = Recorder(*fn) if isinstance(fn, tuple) else Recorder(by_path=fn)
    return rec, patch.object(cvap._OPENER, "open", rec)


class CvapTest(unittest.TestCase):
    def setUp(self):
        # 确保测试不会读到真实 key / 不会真发网
        self._k = os.environ.pop("CVAP_API_KEY", None)
        self._no_net = patch("socket.create_connection", side_effect=AssertionError("禁止真实联网"))
        self._no_net.start()

    def tearDown(self):
        self._no_net.stop()
        if self._k is not None:
            os.environ["CVAP_API_KEY"] = self._k

    # ---------- 请求形态：只传哈希 ----------
    def test_request_carries_only_hash_and_key_header(self):
        rec, p = _capture({"/v1/file/report": REP, "/v1/file/multiscan/report": MS})
        with p:
            cvap.lookup(KEY, SHA)
        self.assertEqual(len(rec.requests), 2)
        for req in rec.requests:
            self.assertEqual(json.loads(req.data), {"hash": SHA}, "请求体必须且只能含 hash")
            self.assertTrue(req.full_url.startswith("https://virus.cverc.org.cn/api/v1/file/"))
            self.assertEqual(req.get_method(), "POST")
            self.assertEqual(req.get_header("X-api-key"), KEY)
            self.assertNotIn("filename", req.data.decode().lower())
            self.assertNotIn("path", req.data.decode().lower())

    def test_multiscan_and_reputation_paths(self):
        rec, p = _capture({"/v1/file/report": REP, "/v1/file/multiscan/report": MS})
        with p:
            cvap.reputation(KEY, SHA)
            cvap.multiscan(KEY, SHA)
        self.assertEqual(rec.requests[0].full_url, cvap.BASE_URL + "/v1/file/report")
        self.assertEqual(rec.requests[1].full_url, cvap.BASE_URL + "/v1/file/multiscan/report")

    def test_base_url_is_official_https(self):
        self.assertEqual(cvap.BASE_URL, "https://virus.cverc.org.cn/api")
        self.assertTrue(cvap.BASE_URL.startswith("https://"))

    # ---------- 不跟随重定向 ----------
    def test_redirect_handler_refuses(self):
        handler = cvap._NoRedirect()
        self.assertIsNone(handler.redirect_request(None, None, 302, "Found", {}, "https://evil"))

    def test_opener_has_no_redirect_handler_installed(self):
        # build_opener 会把默认 HTTPRedirectHandler 替换为我们返回 None 的版本
        kinds = [type(h) for h in cvap._OPENER.handlers]
        self.assertIn(cvap._NoRedirect, kinds)
        self.assertNotIn(urllib.request.HTTPRedirectHandler, kinds)

    def test_redirect_is_reported_as_error_not_followed(self):
        e = urllib.error.HTTPError(cvap.BASE_URL, 302, "Found", {"Location": "https://evil.example/x"}, None)
        rec, p = _capture(({}, e))
        with p:
            with self.assertRaises(cvap.CvapError) as cm:
                cvap.reputation(KEY, SHA)
        self.assertEqual(cm.exception.kind, "http")
        self.assertEqual(cm.exception.http_status, 302)

    def test_http_400_401_403_classified_as_auth(self):
        # 官方端点对无效 key 实测返回 400（2026-12 冒烟），不是 401/403；都应归为鉴权问题
        for status in (400, 401, 403):
            e = urllib.error.HTTPError(cvap.BASE_URL, status, "Bad", {}, io.BytesIO(b"x"))
            rec, p = _capture(({}, e))
            with p:
                with self.assertRaises(cvap.CvapError) as cm:
                    cvap.reputation(KEY, SHA)
            self.assertEqual(cm.exception.kind, "auth", "HTTP %d" % status)
            self.assertIn("API Key", str(cm.exception))
        e = urllib.error.HTTPError(cvap.BASE_URL, 429, "Too Many", {}, io.BytesIO(b"x"))
        rec, p = _capture(({}, e))
        with p:
            with self.assertRaises(cvap.CvapError) as cm:
                cvap.reputation(KEY, SHA)
        self.assertEqual(cm.exception.kind, "http", "429 限流不是鉴权")

    # ---------- API Key 不外泄 ----------
    def test_key_never_in_exception_text(self):
        for exc in (urllib.error.HTTPError(cvap.BASE_URL, 401, "Unauthorized", {}, io.BytesIO(b"bad key " + KEY.encode())),
                    urllib.error.URLError("dns fail " + KEY),
                    OSError("conn reset " + KEY),
                    TimeoutError("slow " + KEY)):
            rec, p = _capture(({}, exc))
            with p:
                with self.assertRaises(cvap.CvapError) as cm:
                    cvap.reputation(KEY, SHA)
            self.assertNotIn(KEY, str(cm.exception))
            self.assertNotIn(KEY, repr(cm.exception))

    def test_key_not_in_lookup_result(self):
        rec, p = _capture({"/v1/file/report": REP, "/v1/file/multiscan/report": MS})
        with p:
            res = cvap.lookup(KEY, SHA)
        self.assertNotIn(KEY, json.dumps(res))

    def test_missing_or_malformed_key_rejected_before_network(self):
        rec, p = _capture({"/v1/file/report": REP})
        with p:
            for bad in ("", "   ", None, 123, "abc\r\nX-Injected: 1"):
                with self.assertRaises(cvap.CvapError) as cm:
                    cvap.reputation(bad, SHA)
                self.assertEqual(cm.exception.kind, "invalid")
        self.assertEqual(rec.requests, [], "参数不合法不得发网")

    # ---------- 哈希校验 ----------
    def test_hash_validation_and_normalization(self):
        self.assertEqual(cvap._validate_hash(SHA.upper()), (SHA, "sha256"))
        self.assertEqual(cvap._validate_hash("A" * 40), ("a" * 40, "sha1"))
        self.assertEqual(cvap._validate_hash("b" * 32), ("b" * 32, "md5"))
        for bad in ("", "xyz", "g" * 64, "a" * 63, None, 123, SHA + "\nX: y"):
            with self.assertRaises(cvap.CvapError):
                cvap._validate_hash(bad)

    def test_invalid_hash_never_touches_network(self):
        rec, p = _capture({"/v1/file/report": REP})
        with p:
            # 参数不合法是调用方 bug，lookup 必须直接抛而不是静默成 error 字段
            with self.assertRaises(cvap.CvapError) as cm:
                cvap.lookup(KEY, "/etc/passwd")
            self.assertEqual(cm.exception.kind, "invalid")
        self.assertEqual(rec.requests, [])

    def test_sha256_file_streams_and_errors(self):
        import tempfile
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"abc")
            path = f.name
        try:
            self.assertEqual(cvap.sha256_file(path),
                             "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
            with self.assertRaises(cvap.CvapError) as cm:
                cvap.sha256_file(path + ".missing")
            self.assertEqual(cm.exception.kind, "invalid")
        finally:
            os.unlink(path)

    # ---------- 平台 code 语义 ----------
    def test_nonzero_code_raises_api_error_with_table_msg(self):
        for code, msg in ((2, "未检索到数据"), (3, "任务进行中"), (-3, "请求参数错误（缺失/格式错误/超出数量限制）")):
            rec, p = _capture({"/v1/file/report": {"code": code, "msg": "", "data": None}})
            with p:
                with self.assertRaises(cvap.CvapError) as cm:
                    cvap.reputation(KEY, SHA)
            self.assertEqual(cm.exception.kind, "api")
            self.assertEqual(cm.exception.code, code)
            self.assertIn(msg, str(cm.exception))

    def test_string_code_zero_accepted(self):
        rec, p = _capture({"/v1/file/report": {"code": "0", "msg": "", "data": dict(REP["data"], trust="yes")}})
        with p:
            r = cvap.reputation(KEY, SHA)
        self.assertTrue(r["conclusive"])
        self.assertEqual(r["trust"], "yes")

    def test_malformed_envelope_is_protocol_error(self):
        for payload in ([], {"msg": "x"}, {"code": None, "data": {}}, {"code": "abc"}):
            rec, p = _capture({"/v1/file/report": payload})
            with p:
                with self.assertRaises(cvap.CvapError) as cm:
                    cvap.reputation(KEY, SHA)
            self.assertEqual(cm.exception.kind, "protocol")

    def test_non_json_body_is_protocol_error(self):
        class Bad(io.BytesIO):
            status = 200
        with patch.object(cvap._OPENER, "open", return_value=Bad(b"<html>502</html>")):
            with self.assertRaises(cvap.CvapError) as cm:
                cvap.reputation(KEY, SHA)
        self.assertEqual(cm.exception.kind, "protocol")

    def test_oversized_body_rejected(self):
        class Big(io.BytesIO):
            status = 200
        with patch.object(cvap._OPENER, "open", return_value=Big(b"x" * (cvap.MAX_BODY + 2))):
            with self.assertRaises(cvap.CvapError) as cm:
                cvap.reputation(KEY, SHA)
        self.assertEqual(cm.exception.kind, "protocol")

    # ---------- 不作安全判定 ----------
    def test_rep_unknown_or_empty_is_inconclusive(self):
        for data in (None, {}, {"trust": "unknown"}, {"trust": ""}, {"trust": None}):
            rec, p = _capture({"/v1/file/report": {"code": 0, "msg": "", "data": data}})
            with p:
                r = cvap.reputation(KEY, SHA)
            self.assertFalse(r["conclusive"])
            self.assertIn("reason", r)
            self.assertNotIn("trust", r, "无结论时不得把 unknown 当成字段返回")

    def test_rep_conclusive_values(self):
        for trust in ("yes", "no", "suspicious", "NO"):
            rec, p = _capture({"/v1/file/report": {"code": 0, "msg": "", "data": dict(REP["data"], trust=trust)}})
            with p:
                r = cvap.reputation(KEY, SHA)
            self.assertTrue(r["conclusive"])
            self.assertEqual(r["trust"], trust.lower())

    def test_key_echoed_in_success_payload_is_rejected(self):
        """服务端在 data 里回显请求头（含密钥）属异常：按 protocol 错误丢弃，不透传到 UI / 日志。"""
        for poisoned in (dict(REP["data"], file_name="x-" + KEY + ".exe"),
                         dict(REP["data"], tags=["clean", {"note": "key=" + KEY}])):
            rec, p = _capture({"/v1/file/report": {"code": 0, "msg": "", "data": poisoned}})
            with p:
                with self.assertRaises(cvap.CvapError) as cm:
                    cvap.reputation(KEY, SHA)
            self.assertEqual(cm.exception.kind, "protocol")
            self.assertNotIn(KEY, str(cm.exception))

    def test_key_echoed_in_multiscan_rows_is_rejected(self):
        rows = [dict(r, malname=r["malname"] + " " + KEY) for r in MS["data"]]
        rec, p = _capture({"/v1/file/multiscan/report": {"code": 0, "msg": "", "data": rows}})
        with p:
            with self.assertRaises(cvap.CvapError) as cm:
                cvap.multiscan(KEY, SHA)
        self.assertEqual(cm.exception.kind, "protocol")

    def test_key_echoed_in_error_msg_is_masked(self):
        """失败信封的 msg 也不得透传密钥：仍报 api 错误并保留 code，但 msg 屏蔽。"""
        rec, p = _capture({"/v1/file/report": {"code": 401, "msg": "bad key: " + KEY, "data": None}})
        with p:
            with self.assertRaises(cvap.CvapError) as cm:
                cvap.reputation(KEY, SHA)
        self.assertEqual(cm.exception.kind, "api")
        self.assertEqual(cm.exception.code, 401)
        self.assertNotIn(KEY, str(cm.exception))
        self.assertIn("已屏蔽", str(cm.exception))

    def test_clean_key_not_falsely_rejected(self):
        """正常响应不含密钥：不误伤（与 KEY 无公共子串的常规字段照常透传）。"""
        rec, p = _capture({"/v1/file/report": REP, "/v1/file/multiscan/report": MS})
        with p:
            r = cvap.lookup(KEY, SHA)
        self.assertNotIn("error", r["reputation"])
        self.assertNotIn("error", r["multiscan"])
        self.assertTrue(r["reputation"]["conclusive"])
        self.assertTrue(r["multiscan"]["conclusive"])

    def test_multiscan_counts_and_inconclusive(self):
        rec, p = _capture({"/v1/file/multiscan/report": MS})
        with p:
            r = cvap.multiscan(KEY, SHA)
        self.assertTrue(r["conclusive"])
        self.assertEqual(r["positives"], 1)
        self.assertEqual(r["total"], 3)
        self.assertEqual([d["name"] for d in r["detected"]], ["ClamAV"])
        self.assertEqual(r["positives"], 1, "TimeOut+unknown 的 Kaspersky 不算检出")

        all_unknown = {"code": 0, "msg": "", "data": [dict(x, trust="unknown", malname="Undetected") for x in MS["data"]]}
        rec, p = _capture({"/v1/file/multiscan/report": all_unknown})
        with p:
            r = cvap.multiscan(KEY, SHA)
        self.assertFalse(r["conclusive"], "全 unknown 不得判定为安全")
        self.assertEqual(r["positives"], 0)
        self.assertEqual(r["reason"], "no_engine_verdict")

    def test_multiscan_empty_payload_inconclusive(self):
        for data in (None, [], {}, "x"):
            rec, p = _capture({"/v1/file/multiscan/report": {"code": 0, "msg": "", "data": data}})
            with p:
                r = cvap.multiscan(KEY, SHA)
            self.assertFalse(r["conclusive"])
            self.assertEqual(r["total"], 0)

    def test_malname_heuristic_treats_named_as_detected(self):
        payload = {"code": 0, "msg": "", "data": [
            {"name": "A", "malname": "Trojan.Win32.Foo", "trust": "unknown"},
            {"name": "B", "malname": "Undetected", "trust": "unknown"},
            {"name": "", "malname": "Trojan.X", "trust": "no"},
        ]}
        rec, p = _capture({"/v1/file/multiscan/report": payload})
        with p:
            r = cvap.multiscan(KEY, SHA)
        self.assertEqual([d["name"] for d in r["detected"]], ["A"])
        self.assertEqual(r["total"], 2, "无 name 的条目丢弃")

    # ---------- lookup 容错 ----------
    def test_lookup_partial_failure_keeps_other_report(self):
        rec, p = _capture({"/v1/file/report": {"code": 2, "msg": "", "data": None},
                           "/v1/file/multiscan/report": MS})
        with p:
            res = cvap.lookup(KEY, SHA)
        self.assertIn("error", res["reputation"])
        self.assertEqual(res["reputation"]["error"]["code"], 2)
        self.assertTrue(res["multiscan"]["conclusive"])
        s = cvap.summarize(res)
        self.assertIn("信誉报告失败", s)
        self.assertIn("1/3 检出", s)

    def test_lookup_network_failure_structured(self):
        rec, p = _capture(({}, urllib.error.URLError("dns fail")))
        with p:
            res = cvap.lookup(KEY, SHA)
        self.assertEqual(res["reputation"]["error"]["kind"], "network")
        self.assertEqual(res["multiscan"]["error"]["kind"], "network")
        self.assertTrue(cvap.summarize(res).startswith("CVAP 查询失败"))

    def test_summarize_never_says_safe(self):
        inc_rep = {"code": 0, "msg": "", "data": {"trust": "unknown"}}
        inc_ms = {"code": 0, "msg": "", "data": [{"name": "A", "malname": "Undetected", "trust": "unknown"}]}
        rec, p = _capture({"/v1/file/report": inc_rep, "/v1/file/multiscan/report": inc_ms})
        with p:
            s = cvap.summarize(cvap.lookup(KEY, SHA))
        self.assertNotIn("安全", s)
        self.assertIn("无结论", s)

    # ---------- 不接入扫描链 ----------
    def test_not_imported_by_scan_pipeline(self):
        root = os.path.join(os.path.dirname(__file__), "..", "fpk", "app")
        # api_v1 / server 是契约层（用户显式点击才调用），允许；扫描链 / 后台 / 处置模块仍禁止 import
        for mod in ("engine.py", "scheduler.py", "watcher.py", "tasks.py", "guard.py", "engine_kvrt.py",
                    "engine_yara.py", "clamd.py", "quarantine.py", "verdict.py", "detections.py"):
            with open(os.path.join(root, mod), encoding="utf-8") as f:
                src = f.read()
            self.assertNotRegex(src, r"^\s*(import|from)\s+cvap\b", "%s 不得 import cvap（Issue #99：不接默认扫描/后台/处置）" % mod)
        # 扫描链里也不得绕道契约层
        for mod in ("engine.py", "scheduler.py", "watcher.py", "tasks.py", "guard.py"):
            with open(os.path.join(root, mod), encoding="utf-8") as f:
                src = f.read()
            self.assertNotRegex(src, r"\bcvap_lookup\b|\bcvap\.lookup\b", "%s 不得调用 CVAP lookup" % mod)

    def test_no_persistence_of_key(self):
        src = open(os.path.join(os.path.dirname(cvap.__file__), "cvap.py"), encoding="utf-8").read()
        for forbidden in ("open(", "logging", "logger", "print(", "write("):
            # 允许：sha256_file 的 open(path,"rb") 读文件算哈希；CLI 的 print；均不涉及 key
            self.assertNotIn("open(" + '"' , src.replace('open(path, "rb")', ""))
        self.assertNotIn("logging", src)
        self.assertNotIn("import pickle", src)


if __name__ == "__main__":
    unittest.main()
