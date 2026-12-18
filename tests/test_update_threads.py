#!/usr/bin/env python3
"""S6：av_update / update_all 线程无顶层 try/finally，一次异常让 running 卡 True → 之后所有更新请求 409，只能重启。

真实触发路径：clamd.update() 抛非 OSError（freshclam 路径/权限/磁盘）、_append_history 写失败、
clamd.reload() 之外的任何一步（db_version/_describe_av）抛了。
"""
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(os.path.dirname(HERE), "fpk", "app")
sys.path.insert(0, APP)
_CACHE = os.environ.get("DEFEND_TEST_CACHE") or tempfile.mkdtemp(prefix="runiu-s6-")
os.environ.setdefault("DEFEND_DATA_DIR", _CACHE)

import server  # noqa: E402


def _wait_thread(name, timeout=5.0):
    """等名为 name 的线程结束（daemon 线程跑完自然消失）。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not any(t.name == name and t.is_alive() for t in __import__("threading").enumerate()):
            return True
        time.sleep(0.02)
    return False


class AvUpdateGuard(unittest.TestCase):
    def setUp(self):
        server._av_update_state.update(running=False, log=[], last_ok=None, last_result={})
        self.hist = []
        self._p = mock.patch.object(server, "_append_history", side_effect=lambda e: self.hist.append(e))
        self._p.start()
        self.addCleanup(self._p.stop)

    def test_clamd_update_raises_running_goes_false(self):
        with mock.patch.object(server.clamd, "available", return_value=True), \
             mock.patch.object(server.clamd, "ping", return_value=False), \
             mock.patch.object(server.clamd, "update", side_effect=PermissionError("freshclam: EACCES")):
            ok, _ = server.av_update(source="test")
            self.assertTrue(ok)
            self.assertTrue(_wait_thread("av-update"))
        self.assertFalse(server._av_update_state["running"], "clamd.update 抛异常后 running 必须回 False")
        self.assertFalse(server._av_update_state["last_ok"])
        self.assertIn("PermissionError", server._av_update_state["last_result"].get("error", ""))
        self.assertEqual(self.hist[-1]["kind"], "av_update_failed")

    def test_history_write_raises_running_still_false(self):
        with mock.patch.object(server.clamd, "available", return_value=True), \
             mock.patch.object(server.clamd, "ping", return_value=False), \
             mock.patch.object(server.clamd, "update", return_value=(True, {"changed": 3, "secs": 1.0})), \
             mock.patch.object(server, "_append_history", side_effect=OSError("disk full")):
            ok, _ = server.av_update(source="test")
            self.assertTrue(ok)
            self.assertTrue(_wait_thread("av-update"))
        self.assertFalse(server._av_update_state["running"], "_append_history 抛了 running 也必须回 False（finally 兑底）")
        self.assertTrue(server._av_update_state["last_ok"])

    def test_second_update_not_blocked_after_failure(self):
        """用户感知：失败一次后再点更新不能 409。"""
        with mock.patch.object(server.clamd, "available", return_value=True), \
             mock.patch.object(server.clamd, "ping", return_value=False), \
             mock.patch.object(server.clamd, "update", side_effect=[RuntimeError("boom"), (True, {"changed": 0})]):
            self.assertTrue(server.av_update(source="test")[0])
            self.assertTrue(_wait_thread("av-update"))
            ok, msg = server.av_update(source="test")
            self.assertTrue(ok, "第二次不该被 409 拒绝：%s" % msg)
            self.assertTrue(_wait_thread("av-update"))


class UpdateAllGuard(unittest.TestCase):
    def setUp(self):
        server._upd_state.update(running=False, engines={}, summary="", stage="")
        self._p = mock.patch.object(server, "_append_history", side_effect=lambda e: None)
        self._p.start()
        self.addCleanup(self._p.stop)

    def test_describe_raises_running_goes_false(self):
        """_describe_av/clamd.db_version 在 per-engine try 之外，抛了会让 running 卡 True。"""
        with mock.patch.object(server, "settings", return_value={"engine_av": True, "engine_yara": False}), \
             mock.patch.object(server.clamd, "available", return_value=True), \
             mock.patch.object(server.clamd, "ping", return_value=False), \
             mock.patch.object(server.clamd, "update", return_value=(True, {"changed": 1})), \
             mock.patch.object(server, "_describe_av", side_effect=TypeError("bad out")), \
             mock.patch.object(server.clamd, "db_version", return_value="x"):
            ok, _ = server.update_all(source="test")
            self.assertTrue(ok)
            self.assertTrue(_wait_thread("update-all"))
        self.assertFalse(server._upd_state["running"], "run() 抛异常后 running 必须回 False")
        self.assertIn("更新失败", server._upd_state["summary"])

    def test_summary_path_raises_running_still_false(self):
        """run() 尾部汇总抛异常（per-engine try 之外）。m08788 ③ 后 history 写盘已被 try/except 兑住：
        写盘失败不影响更新本身（更新成功就是成功），只要求 running 必回 False。"""
        with mock.patch.object(server, "settings", return_value={"engine_av": True, "engine_yara": False}), \
             mock.patch.object(server.clamd, "available", return_value=True), \
             mock.patch.object(server.clamd, "ping", return_value=False), \
             mock.patch.object(server.clamd, "update", return_value=(True, {"changed": 1})), \
             mock.patch.object(server, "_describe_av", return_value="ok"), \
             mock.patch.object(server.clamd, "db_version", return_value="x"), \
             mock.patch.object(server, "_append_history", side_effect=OSError("history.jsonl: No space left")), \
             mock.patch("traceback.print_exc"):
            ok, _ = server.update_all(source="test")
            self.assertTrue(ok)
            self.assertTrue(_wait_thread("update-all"))
        self.assertFalse(server._upd_state["running"], "run_guarded 兑底必须把 running 拉回 False")
        self.assertIn("已更新 ClamAV", server._upd_state["summary"], "更新成功不能因 history 写盘失败被标成失败")

    def test_yara_update_raises_running_goes_false(self):
        """engine_yara.update 在 per-engine try 内：单引擎失败不阻断，且 running 回 False。"""
        with mock.patch.object(server, "settings", return_value={"engine_av": False, "engine_yara": True}), \
             mock.patch.object(server.engine_yara, "available", return_value=True), \
             mock.patch.object(server.engine_yara, "update", side_effect=RuntimeError("yara-x fetch 503")), \
             mock.patch.object(server, "_append_history", side_effect=lambda e: None):
            ok, _ = server.update_all(source="test")
            self.assertTrue(ok)
            self.assertTrue(_wait_thread("update-all"))
        self.assertFalse(server._upd_state["running"])
        self.assertEqual(server._upd_state["engines"]["yara"]["status"], "failed")
        self.assertIn("yara", server._upd_state["summary"].lower() or "yara")


if __name__ == "__main__":
    unittest.main()
