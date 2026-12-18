"""#3 C3：查库/安装状态如实上报。

- check_definitions：任一上游查询失败 → status=error（不能静默 upToDate）；全成功才 available/upToDate
- install_definitions._poll：部分引擎失败 = failed（error.failedEngines/okEngines）；全成功才 completed；
  无引擎结果 = failed + NO_ENGINE_RESULT
- update_all 返回 ok=False（更新器忙）：不留下孤儿 job，409 带正在跑的 jobId
"""
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

_CACHE = os.path.expanduser("~/.cache")
os.makedirs(_CACHE, exist_ok=True)
os.environ.setdefault("TRIM_APPDEST", tempfile.mkdtemp(prefix="c3-app-", dir=_CACHE))
os.environ.setdefault("TRIM_PKGVAR", tempfile.mkdtemp(prefix="c3-var-", dir=_CACHE))
os.environ.setdefault("DEFEND_SOCKET", os.path.join(os.environ["TRIM_PKGVAR"], "app.sock"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fpk" / "app"))

import api_v1  # noqa: E402


def _srv(cur_daily="27000", cur_yara="v1.2.0"):
    s = Mock()
    s.settings.return_value = {"engine_kvrt": False}   # Kaspersky 默认关：不参与检查（PR-C）
    s.clamd.db_version.return_value = {"daily": cur_daily}
    s.engine_yara.db_version.return_value = {"version": cur_yara}
    s.clamd.latest_daily.return_value = "27100"
    s.engine_yara.check_latest.return_value = {"latest": "v1.3.0"}
    s._history.return_value = []
    return s


class CheckDefinitionsStatusTests(unittest.TestCase):
    def test_both_ok_and_newer_is_available(self):
        r = api_v1.check_definitions(_srv())
        self.assertEqual(r["status"], "available")
        self.assertIsNone(r["error"])
        self.assertTrue(r["engines"]["clamav"]["updateAvailable"])
        self.assertTrue(r["engines"]["yara"]["updateAvailable"])

    def test_both_ok_same_version_is_up_to_date(self):
        s = _srv()
        s.clamd.latest_daily.return_value = "27000"
        s.engine_yara.check_latest.return_value = {"latest": "v1.2.0"}
        self.assertEqual(api_v1.check_definitions(s)["status"], "upToDate")

    def test_upstream_exception_is_error_not_up_to_date(self):
        # 修复前：异常被吞 → avail=None → av_new=False → 若 YARA 也无新版则报「已是最新」
        s = _srv(cur_daily="27000", cur_yara="v1.3.0")
        s.clamd.latest_daily.side_effect = OSError("DNS 解析失败")
        s.engine_yara.check_latest.return_value = {"latest": "v1.3.0"}
        r = api_v1.check_definitions(s)
        self.assertEqual(r["status"], "error")
        self.assertEqual(r["error"]["code"], "CHECK_FAILED")
        self.assertIn("ClamAV", r["error"]["message"])
        self.assertIn("DNS 解析失败", r["error"]["message"])
        self.assertIn("clamav", r["error"]["engines"])

    def test_empty_upstream_response_is_error(self):
        s = _srv()
        s.clamd.latest_daily.return_value = None  # 不抛但没值，同样不是「已最新」
        s.engine_yara.check_latest.return_value = {"latest": "v1.2.0"}
        r = api_v1.check_definitions(s)
        self.assertEqual(r["status"], "error")
        self.assertIn("未返回版本号", r["error"]["message"])

    def test_yara_check_latest_returning_none_is_error(self):
        s = _srv(cur_daily="27000", cur_yara="v1.2.0")
        s.clamd.latest_daily.return_value = "27000"
        s.engine_yara.check_latest.return_value = None
        r = api_v1.check_definitions(s)
        self.assertEqual(r["status"], "error")
        self.assertIn("yara", r["error"]["engines"])

    def test_error_takes_precedence_over_available(self):
        # ClamAV 有新版但 YARA 查询挂了：整体 status=error（不能诱导用户以为一切正常）
        s = _srv(cur_yara="v1.2.0")
        s.engine_yara.check_latest.side_effect = TimeoutError()
        r = api_v1.check_definitions(s)
        self.assertEqual(r["status"], "error")
        self.assertTrue(r["engines"]["clamav"]["updateAvailable"])  # 局部事实保留


class InstallJobOutcomeTests(unittest.TestCase):
    def _run_poll(self, statuses):
        """跑 _poll 一次到终态。statuses: 引擎 → status 字符串"""
        s = _srv()
        s.update_all.return_value = (True, None)
        s.update_all_status.return_value = {"running": False, "finished": True,
                                            "engines": {k: {"status": v, "message": "m-" + k} for k, v in statuses.items()}}
        s._append_history = Mock()
        with patch.object(api_v1, "NamedThread") as thr, patch.object(api_v1, "_install_jobs", {}):
            # 同步跑 poll 线程体（只跑一次就到终态，不会死循环）
            thr.side_effect = lambda target, **kw: Mock(start=target)
            job, code = api_v1.install_definitions(s, {"version": "latest"})
            self.assertEqual(code, 202)
            return dict(api_v1._install_jobs[job["id"]])

    def test_all_ok_is_completed(self):
        j = self._run_poll({"clamav": "updated", "yara": "latest"})
        self.assertEqual(j["state"], "completed")
        self.assertIsNone(j["error"])

    def test_partial_failure_is_failed_with_engine_lists(self):
        # 修复前：len(failed)==len(engines) 才 failed → ClamAV 失败 + YARA 成功 = completed
        j = self._run_poll({"clamav": "failed", "yara": "updated"})
        self.assertEqual(j["state"], "failed")
        self.assertEqual(j["error"]["code"], "ENGINE_UPDATE_FAILED")
        self.assertEqual(j["error"]["failedEngines"], ["clamav"])
        self.assertEqual(j["error"]["okEngines"], ["yara"])
        self.assertIn("ClamAV", j["error"]["message"])
        self.assertEqual(j["progressPercent"], 100)

    def test_all_failed_is_failed(self):
        j = self._run_poll({"clamav": "failed", "yara": "failed"})
        self.assertEqual(j["state"], "failed")
        self.assertEqual(j["error"]["failedEngines"], ["clamav", "yara"])
        self.assertEqual(j["error"]["okEngines"], [])

    def test_no_engine_result_is_failed(self):
        j = self._run_poll({})
        self.assertEqual(j["state"], "failed")
        self.assertEqual(j["error"]["code"], "NO_ENGINE_RESULT")

    def test_skipped_counts_as_ok(self):
        j = self._run_poll({"clamav": "skipped", "yara": "latest"})
        self.assertEqual(j["state"], "completed")


class UpdateBusyTests(unittest.TestCase):
    def test_busy_leaves_no_orphan_job_and_reports_active_one(self):
        # 修复前：新建 job → update_all 夋 False → job 标 failed 留在表里 → 再 409。
        # 孤儿 job 让 /definitions 的 activeInstallJobId 和 UI 续查都拿错对象。
        s = _srv()
        s.update_all.return_value = (False, "busy")
        s._append_history = Mock()
        with patch.object(api_v1, "_install_jobs", {"install_x": {"id": "install_x", "state": "running", "version": "latest"}}), \
             patch.object(api_v1, "_defs_lock", threading.Lock()):
            # 先清空让循环不拦（模拟没有在跑的；直接测 update_all 失败路径）
            api_v1._install_jobs.clear()
            with self.assertRaises(api_v1.V1Error) as cm:
                api_v1.install_definitions(s, {"version": "latest"})
            self.assertEqual(cm.exception.code, "UPDATE_BUSY")
            self.assertEqual(api_v1._install_jobs, {}, "更新器忙时不应留下 failed 孤儿 job")

    def test_busy_409_carries_job_id_field_when_nothing_visible(self):
        # 没有内存 job 在跑（如 freshclam 定时占用了更新器）：409 带 jobId=None，不留下孤儿 job
        s = _srv()
        s.update_all.return_value = (False, "busy")
        api_v1._install_jobs.clear()
        try:
            with self.assertRaises(api_v1.V1Error) as cm:
                api_v1.install_definitions(s, {"version": "latest"})
        finally:
            api_v1._install_jobs.clear()
        self.assertEqual(cm.exception.code, "UPDATE_BUSY")
        self.assertIn("jobId", cm.exception.fields)
        self.assertIsNone(cm.exception.fields["jobId"])

    def test_install_in_progress_409_carries_running_job_id(self):
        # 已有 job 在跑：UI 拿 jobId 去续查（这条路径 4.0.7 已正确，锁定行为）
        s = _srv()
        api_v1._install_jobs.clear()
        api_v1._install_jobs["install_run"] = {"id": "install_run", "state": "running", "version": "v9"}
        try:
            with self.assertRaises(api_v1.V1Error) as cm:
                api_v1.install_definitions(s, {"version": "latest"})
        finally:
            api_v1._install_jobs.clear()
        self.assertEqual(cm.exception.code, "INSTALL_IN_PROGRESS")
        self.assertEqual(cm.exception.fields.get("jobId"), "install_run")
        s.update_all.assert_not_called()


if __name__ == "__main__":
    unittest.main()
