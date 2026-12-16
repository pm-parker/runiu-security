"""PR-A（P0）：「处理全部筛选结果」服务端契约。

GET /detections/ids 与 GET /detections 使用完全相同的筛选（q/source/scanId）+ 身份裁剪，
但只返回 open 状态的 id，不分页；超过 5000 抛 TOO_MANY(413) 并带 filtered 数量。
UX-01 不变：本端点不执行任何处置，actions 仍只接受客户端显式提交的 ids。
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

_CACHE = os.path.expanduser("~/.cache")
os.makedirs(_CACHE, exist_ok=True)
os.environ.setdefault("TRIM_APPDEST", tempfile.mkdtemp(prefix="pra-app-", dir=_CACHE))
os.environ.setdefault("TRIM_PKGVAR", tempfile.mkdtemp(prefix="pra-var-", dir=_CACHE))
os.environ.setdefault("DEFEND_SOCKET", os.path.join(os.environ["TRIM_PKGVAR"], "app.sock"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fpk" / "app"))

import api_v1  # noqa: E402
import detections as detmod  # noqa: E402
from tasks import TaskError  # noqa: E402


def _store(n_open=3, n_done=2):
    store = detmod.DetectionStore(tempfile.mkdtemp(prefix="pra-store-", dir=_CACHE))
    with patch.object(store, "_persist"):
        for i in range(n_open):
            store.record({"path": f"/vol/rt01/e{i}.exe", "sha256": f"a{i}", "signature": "Eicar", "engine": "clamav"}, scan_id="scan_A")
        for i in range(n_done):
            d = store.record({"path": f"/vol/rt01/d{i}.exe", "sha256": f"b{i}", "signature": "Eicar", "engine": "clamav"}, scan_id="scan_A")
            store.set_status(d["id"], detmod.STATUS_IGNORED)
    return store


class IdsFilterTests(unittest.TestCase):
    def test_only_open_statuses_returned_in_same_filters(self):
        store = _store(3, 2)
        ids = store.ids(scan_id="scan_A", visible=lambda p: True)
        self.assertEqual(len(ids), 3)
        for i in ids:
            self.assertEqual(store.get(i)["status"], detmod.STATUS_NOT_QUARANTINED)

    def test_visibility_trims_like_query(self):
        store = _store(3, 0)
        ids = store.ids(visible=lambda p: p.endswith("0.exe"))
        self.assertEqual(len(ids), 1)
        self.assertIn("e0.exe", store.get(ids[0])["path"])

    def test_text_filter_matches_query_semantics(self):
        store = _store(3, 0)
        self.assertEqual(store.ids(q="eicar", visible=lambda p: True), store.ids(visible=lambda p: True))
        self.assertEqual(store.ids(q="nomatch", visible=lambda p: True), [])

    def test_too_many_raises_413_with_filtered_hint(self):
        store = _store(3, 0)
        with self.assertRaises(TaskError) as cm:
            store.ids(limit=2, visible=lambda p: True)
        self.assertEqual(cm.exception.code, "TOO_MANY")
        self.assertEqual(cm.exception.http, 413)
        self.assertIn("3", cm.exception.message)


class IdsEndpointTests(unittest.TestCase):
    def _srv(self, store):
        srv = Mock()
        srv._dets = store
        srv.path_allowed_for.return_value = lambda p: True
        return srv

    def test_endpoint_returns_ids_and_count(self):
        srv = self._srv(_store(4, 1))
        r = api_v1.detections_ids(srv, None, {"status": "open"})
        self.assertEqual(r["count"], 4)
        self.assertEqual(len(r["ids"]), 4)

    def test_endpoint_too_many_is_422_style_V1Error_with_filtered(self):
        srv = self._srv(_store(3, 0))
        with patch.object(detmod.DetectionStore, "ids", side_effect=TaskError("TOO_MANY", "超过上限", http=413)):
            with self.assertRaises(api_v1.V1Error) as cm:
                api_v1.detections_ids(srv, None, {})
        self.assertEqual(cm.exception.code, "TOO_MANY")
        self.assertEqual(cm.exception.http, 413)
        self.assertEqual(cm.exception.fields["filtered"], 3)

    def test_route_ids_not_captured_as_detection_id(self):
        # /detections/ids 必须先于 /detections/{id} 匹配，否则 "ids" 会被当作 detection id
        import server
        h = server.Handler.__new__(server.Handler)
        h.headers = {}
        with patch.object(api_v1, "detections_ids", return_value={"ids": [], "count": 0}) as ids_ep, \
             patch.object(api_v1, "detection", return_value={"id": "ids"}) as det_ep:
            h._v1_dispatch("GET", ["detections", "ids"], {}, 1, None)
        ids_ep.assert_called_once()
        det_ep.assert_not_called()


if __name__ == "__main__":
    unittest.main()
