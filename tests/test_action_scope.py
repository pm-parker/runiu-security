"""UX-01 锁定对象与范围的服务端契约回归。

场景 1：确认停止任务 A 时即使 B 已接班也不能停止 B → scan_control(task_id=A) 必须被拒。
场景 2：按筛选条件只剩 1 行时不应提交 30 项 → POST /detections/actions 省略 ids 必须被拒（422），
        调用方必须传用户确认过的具体 id 列表。
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

_CACHE = os.path.expanduser("~/.cache")
os.makedirs(_CACHE, exist_ok=True)
os.environ.setdefault("TRIM_APPDEST", tempfile.mkdtemp(prefix="ux01-app-", dir=_CACHE))
os.environ.setdefault("TRIM_PKGVAR", tempfile.mkdtemp(prefix="ux01-var-", dir=_CACHE))
os.environ.setdefault("DEFEND_SOCKET", os.path.join(os.environ["TRIM_PKGVAR"], "app.sock"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fpk" / "app"))

import server  # noqa: E402
import api_v1  # noqa: E402
import detections as detmod  # noqa: E402


class ScanControlScopeTests(unittest.TestCase):
    """确认停止 A → 只能停 A。引擎当前 ctl 是 B 时，task_id=A 必须被拒。"""

    def setUp(self):
        self.ctl = Mock(done=False, scan_id="scan_B")
        self.ctl.cancel.return_value = (True, "ok")
        self.ctl.pause.return_value = (True, "ok")
        self._p = patch.object(server, "_ctl", self.ctl)
        self._p.start()
        self.addCleanup(self._p.stop)

    def test_stop_A_while_B_is_active_is_rejected(self):
        ok, msg = server.scan_control("cancel", task_id="scan_A")
        self.assertFalse(ok)
        self.assertEqual(msg, "扫描任务不在活动队列")
        self.ctl.cancel.assert_not_called()  # B 没有被碰

    def test_stop_B_while_B_is_active_succeeds(self):
        ok, _ = server.scan_control("cancel", task_id="scan_B")
        self.assertTrue(ok)
        self.ctl.cancel.assert_called_once()

    def test_pause_and_resume_are_scoped_too(self):
        for op in ("pause", "resume"):
            ok, _ = server.scan_control(op, task_id="scan_A")
            self.assertFalse(ok, op)
        self.ctl.pause.assert_not_called()
        self.ctl.resume.assert_not_called()

    def test_no_task_id_falls_back_to_active(self):
        # 旧版 /api/scan/control 不传 task_id：仍作用于当前活动任务（兼容），但 v1 层永远传 sid
        ok, _ = server.scan_control("cancel")
        self.assertTrue(ok)
        self.ctl.cancel.assert_called_once()


class ScanActionApiTests(unittest.TestCase):
    """v1 层：对已结束的 A 发 stop → SCAN_TERMINATED；不会穿透到 B。"""

    def test_terminated_task_rejected_before_reaching_engine(self):
        srv = Mock()
        srv._tasks.get.return_value = {"id": "scan_A", "state": "completed"}
        srv._tasks.TERMINAL = ("completed", "failed", "canceled")
        with self.assertRaises(api_v1.V1Error) as cm:
            api_v1.scan_action(srv, "scan_A", "stop")
        self.assertEqual(cm.exception.code, "SCAN_TERMINATED")
        srv.scan_control.assert_not_called()


class BulkActionScopeTests(unittest.TestCase):
    def _srv(self):
        srv = Mock()
        srv.path_allowed_for.return_value = lambda p: True
        return srv

    def test_omitted_ids_is_rejected(self):
        # 修复前：省略 ids = 服务端自己枚举全部待处置 → 筛选后看 1 行却处置 30 项
        srv = self._srv()
        with self.assertRaises(api_v1.V1Error) as cm:
            api_v1.detections_actions(srv, None, {"action": "quarantine"})
        self.assertEqual(cm.exception.code, "VALIDATION")
        self.assertIn("不能省略", cm.exception.message)
        srv._dets.query.assert_not_called()

    def test_empty_or_non_string_ids_rejected(self):
        srv = self._srv()
        for bad in ([], ["ok", 3], "not-a-list", {"id": 1}):
            with self.assertRaises(api_v1.V1Error) as cm:
                api_v1.detections_actions(srv, None, {"action": "ignore", "ids": bad})
            self.assertEqual(cm.exception.code, "VALIDATION", bad)

    def test_explicit_ids_only_touches_those_ids(self):
        srv = self._srv()
        store = {d: {"id": d, "status": detmod.STATUS_NOT_QUARANTINED, "path": "/vol/" + d} for d in ("det_1", "det_2", "det_3")}
        srv._dets.get.side_effect = store.get
        with patch.object(api_v1, "_quarantine_srv", return_value={"qpath": "/q/x"}) as q:
            r = api_v1.detections_actions(srv, None, {"action": "quarantine", "ids": ["det_2"]})
        self.assertEqual(r["succeeded"], ["det_2"])
        q.assert_called_once()
        self.assertEqual(q.call_args.args[2], "det_2")
        srv._dets.query.assert_not_called()  # 服务端从不自行扩大范围

    def test_already_disposed_in_explicit_list_is_skipped_not_reexecuted(self):
        srv = self._srv()
        srv._dets.get.return_value = {"id": "det_9", "status": detmod.STATUS_QUARANTINED, "path": "/vol/x"}
        with patch.object(api_v1, "_quarantine_srv") as q:
            r = api_v1.detections_actions(srv, None, {"action": "quarantine", "ids": ["det_9"]})
        self.assertEqual(r["skipped"], [{"detectionId": "det_9", "status": "quarantined"}])
        q.assert_not_called()


if __name__ == "__main__":
    unittest.main()
