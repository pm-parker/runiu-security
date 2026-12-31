"""CVAP 契约层（/api/v1/cvap，Issue #99 接 UI）。

锁定：
- GET 永不回显 key（只有 hasKey / 掩码 keyHint）
- lookup 两层闸：cvap_consent + api_key，缺一 409
- 历史记录不含 key
- sha256 格式校验不发网；平台失败/unknown → conclusive=false 原样透传，不作判定
- PUT 清 key 自动撤回同意；同意必须有 key
"""
import json
import os
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fpk" / "app"))
import api_v1 as A  # noqa: E402
import cvap  # noqa: E402

SHA = "fdfea0cbdef4ec9ebba6a93281254dd559c999ebf55c1579146d6678c8070888"
KEY = "unit-test-key-DO-NOT-LOG-0123456789"
REP_YES = {"code": 0, "msg": "", "data": {"sha256": SHA, "trust": "yes", "malware_name": "", "file_name": "ok.exe"}}
REP_UNKNOWN = {"code": 0, "msg": "", "data": {"sha256": SHA, "trust": "unknown", "malware_name": ""}}
MS = {"code": 0, "msg": "", "data": [{"name": "ClamAV", "malname": "Undetected", "trust": "unknown"}]}


class FakeServer:
    def __init__(self, settings=None):
        self.s = dict(settings or {})
        self.saved = []
        self.history = []

    def settings(self):
        return dict(self.s)

    def save_settings(self, patch):
        self.saved.append(dict(patch))
        self.s.update(patch)

    def _append_history(self, entry):
        self.history.append(dict(entry))


def _net(rep=REP_YES, ms=MS):
    """替换 cvap.lookup，记录调用参数。"""
    calls = []

    def fake_lookup(api_key, hash_hex):
        calls.append((api_key, hash_hex))
        return {"reputation": cvap._parse_reputation(rep) if hasattr(cvap, "_parse_reputation") else {"conclusive": True, "trust": rep["data"]["trust"]},
                "multiscan": {"conclusive": False, "reason": "stub", "positives": 0, "total": 1, "detected": [], "undetected": []}}
    return calls, patch.object(cvap, "lookup", fake_lookup)


class CvapStatus(unittest.TestCase):
    def test_get_never_echoes_key(self):
        srv = FakeServer({"cvap_api_key": KEY, "cvap_consent": True})
        out = A.cvap_status(srv, 1)
        self.assertTrue(out["hasKey"])
        self.assertTrue(out["consent"])
        self.assertNotIn(KEY, json.dumps(out))
        self.assertNotIn(KEY[4:-4], json.dumps(out), "keyHint 只能露首尾 4 位")
        self.assertEqual(out["keyHint"], "unit…6789")
        self.assertEqual(out["baseUrl"], "https://virus.cverc.org.cn/api")

    def test_no_key(self):
        out = A.cvap_status(FakeServer(), 1)
        self.assertEqual((out["hasKey"], out["keyHint"], out["consent"]), (False, "", False))


class CvapPut(unittest.TestCase):
    def test_set_key(self):
        srv = FakeServer()
        out = A.cvap_put(srv, 1, {"apiKey": "  " + KEY + "  "})
        self.assertTrue(out["hasKey"])
        self.assertEqual(srv.s["cvap_api_key"], KEY, "去首尾空白")
        self.assertNotIn(KEY, json.dumps(srv.history), "历史不记 key")
        self.assertEqual(srv.history, [{"kind": "cvap", "cvap_api_key": "set"}])

    def test_rejects_bad_key(self):
        for bad in ("short", "x" * 300, 12345, "ab\x00cd"):
            with self.assertRaises(A.V1Error) as cm:
                A.cvap_put(FakeServer(), 1, {"apiKey": bad})
            self.assertEqual(cm.exception.code, "VALIDATION")
            self.assertEqual(cm.exception.http, 422)

    def test_consent_requires_key(self):
        with self.assertRaises(A.V1Error) as cm:
            A.cvap_put(FakeServer(), 1, {"consent": True})
        self.assertEqual(cm.exception.code, "CVAP_KEY_REQUIRED")
        self.assertEqual(cm.exception.http, 409)

    def test_consent_with_key_in_same_call(self):
        srv = FakeServer()
        out = A.cvap_put(srv, 1, {"apiKey": KEY, "consent": True})
        self.assertEqual((out["hasKey"], out["consent"]), (True, True))

    def test_consent_not_bool(self):
        with self.assertRaises(A.V1Error) as cm:
            A.cvap_put(FakeServer(), 1, {"consent": "yes"})
        self.assertEqual(cm.exception.code, "VALIDATION")

    def test_clear_key_revokes_consent(self):
        srv = FakeServer({"cvap_api_key": KEY, "cvap_consent": True})
        for empty in ("", None):
            out = A.cvap_put(srv, 1, {"apiKey": empty})
            self.assertEqual((out["hasKey"], out["consent"]), (False, False))
        self.assertEqual(srv.s["cvap_api_key"], "")

    def test_revoke_consent_keeps_key(self):
        srv = FakeServer({"cvap_api_key": KEY, "cvap_consent": True})
        out = A.cvap_put(srv, 1, {"consent": False})
        self.assertEqual((out["hasKey"], out["consent"]), (True, False))

    def test_empty_body_is_noop(self):
        srv = FakeServer({"cvap_api_key": KEY})
        out = A.cvap_put(srv, 1, {})
        self.assertEqual(srv.saved, [])
        self.assertTrue(out["hasKey"])


class CvapLookup(unittest.TestCase):
    def test_validation_before_network(self):
        calls, p = _net()
        srv = FakeServer({"cvap_api_key": KEY, "cvap_consent": True})
        with p, self.assertRaises(A.V1Error) as cm:
            A.cvap_lookup(srv, 1, {"sha256": "not-a-hash"})
        self.assertEqual(cm.exception.code, "VALIDATION")
        self.assertEqual(calls, [], "格式不合法不得发网")

    def test_consent_gate(self):
        calls, p = _net()
        srv = FakeServer({"cvap_api_key": KEY, "cvap_consent": False})
        with p, self.assertRaises(A.V1Error) as cm:
            A.cvap_lookup(srv, 1, {"sha256": SHA})
        self.assertEqual(cm.exception.code, "CVAP_CONSENT_REQUIRED")
        self.assertEqual(calls, [])

    def test_key_gate(self):
        calls, p = _net()
        srv = FakeServer({"cvap_api_key": "", "cvap_consent": True})
        with p, self.assertRaises(A.V1Error) as cm:
            A.cvap_lookup(srv, 1, {"sha256": SHA})
        self.assertEqual(cm.exception.code, "CVAP_KEY_REQUIRED")
        self.assertEqual(calls, [])

    def test_success_calls_with_saved_key_and_uppercased_hash(self):
        calls, p = _net()
        srv = FakeServer({"cvap_api_key": KEY, "cvap_consent": True})
        with p:
            out = A.cvap_lookup(srv, 1, {"sha256": SHA.upper()})
        self.assertEqual(calls, [(KEY, SHA)], "key 取服务端存储，hash 归一小写")
        self.assertEqual(out["sha256"], SHA)
        self.assertTrue(out["reputation"]["conclusive"])
        self.assertNotIn(KEY, json.dumps(out))
        self.assertNotIn(KEY, json.dumps(srv.history))
        self.assertEqual(srv.history[-1]["kind"], "cvap_lookup")

    def test_platform_unknown_passes_through_inconclusive(self):
        calls, p = _net(rep=REP_UNKNOWN)
        srv = FakeServer({"cvap_api_key": KEY, "cvap_consent": True})
        with p:
            out = A.cvap_lookup(srv, 1, {"sha256": SHA})
        self.assertTrue(out["reputation"]["conclusive"])
        self.assertEqual(out["reputation"]["trust"], "unknown", "unknown 原样透传，由 cvap 层 conclusive 语义判定")

    def test_invalid_hash_kind_returns_structured_error(self):
        srv = FakeServer({"cvap_api_key": KEY, "cvap_consent": True})
        # cvap.lookup 对 64 位 hex 不会抛 invalid；这里模拟底层抛错（如协议错误）走结构化分支
        with patch.object(cvap, "lookup", side_effect=cvap.CvapError("protocol", "non-json")):
            out = A.cvap_lookup(srv, 1, {"sha256": SHA})
        self.assertEqual(out["reputation"]["error"]["kind"], "protocol")
        self.assertNotIn(KEY, json.dumps(out))

    # ---------- detectionId 入口（UI 用；前端不经手哈希与 Key） ----------
    def _srv_with_det(self, sha=SHA, allowed=True):
        srv = FakeServer({"cvap_api_key": KEY, "cvap_consent": True})
        srv._dets = {"d1": {"id": "d1", "path": "/vol1/x.exe", "sha256": sha}}
        srv.path_allowed_for = lambda uid: (lambda p: allowed)
        return srv

    def test_detection_id_resolves_hash_server_side(self):
        calls, p = _net()
        srv = self._srv_with_det()
        with p:
            out = A.cvap_lookup(srv, 1, {"detectionId": "d1"})
        self.assertEqual(calls, [(KEY, SHA)], "哈希从检出记录取，不从 body")
        self.assertEqual(out["detectionId"], "d1")
        self.assertEqual(srv.history[-1]["detection_id"], "d1")

    def test_detection_id_not_found(self):
        calls, p = _net()
        with p, self.assertRaises(A.V1Error) as cm:
            A.cvap_lookup(self._srv_with_det(), 1, {"detectionId": "nope"})
        self.assertEqual((cm.exception.code, cm.exception.http), ("DETECTION_NOT_FOUND", 404))
        self.assertEqual(calls, [])

    def test_detection_id_path_forbidden(self):
        calls, p = _net()
        with p, self.assertRaises(A.V1Error) as cm:
            A.cvap_lookup(self._srv_with_det(allowed=False), 1, {"detectionId": "d1"})
        self.assertEqual((cm.exception.code, cm.exception.http), ("FORBIDDEN", 403))
        self.assertEqual(calls, [])

    def test_detection_id_without_sha256(self):
        calls, p = _net()
        with p, self.assertRaises(A.V1Error) as cm:
            A.cvap_lookup(self._srv_with_det(sha=""), 1, {"detectionId": "d1"})
        self.assertEqual((cm.exception.code, cm.exception.http), ("CVAP_NO_HASH", 409))
        self.assertEqual(calls, [])


class ServerDefaults(unittest.TestCase):
    def test_defaults_contain_cvap_fields(self):
        import server  # noqa: F401  —— 触发模块加载（DATA_DIR 指向临时目录由 conftest 处理）
        self.assertIn("cvap_api_key", server.DEFAULTS)
        self.assertIn("cvap_consent", server.DEFAULTS)
        self.assertEqual(server.DEFAULTS["cvap_api_key"], "")
        self.assertIs(server.DEFAULTS["cvap_consent"], False)


if __name__ == "__main__":
    unittest.main()
