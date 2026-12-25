"""`/scans` 契约 engineStats 必须透传卡巴斯基引擎计数（4.2.1 真机回归）。

现象：磁盘 scans.json 里 engine_stats.kvrt_checked=32（KVRT 真跑了），但 API 返回的 engineStats 没有 kvrt 字段
→ UI 不显示、验收脚本判定「KVRT 没跑」，白排查一轮。
根因：api_v1.serialize_scan 的 engineStats 白名单只列了 clamav/yara 字段；PR #40 补了 server 层提取，漏了这层过滤。
锁定：serialize_scan 透传 kvrt_checked / kvrt_errors；老任务无该字段时不伪造 0。
"""
import sys
import unittest
from unittest.mock import MagicMock

sys.path.insert(0, "fpk/app")
import api_v1


class EngineStatsContract(unittest.TestCase):
    def _task(self, stats, state="completed"):
        return {"id": "scan_x", "state": state, "mode": "full", "engine_stats": stats, "snapshot": {"clamav": True, "yaraX": True, "kaspersky": True}}

    def test_kvrt_counts_pass_through(self):
        srv = MagicMock()
        srv.scan_status.return_value = None
        out = api_v1.serialize_scan(srv, self._task({"av_checked": 32, "av_errors": 0, "kvrt_checked": 32, "kvrt_errors": 0}))
        es = out["engineStats"]
        self.assertEqual(es.get("kvrt_checked"), 32, "KVRT 检查数必须透传，否则 UI 看不到卡巴斯基引擎工作量")
        self.assertEqual(es.get("kvrt_errors"), 0)
        self.assertEqual(es.get("av_checked"), 32, "原有 clamav 字段不得丢")

    def test_old_task_without_kvrt_fields_does_not_fabricate_zero(self):
        srv = MagicMock()
        srv.scan_status.return_value = None
        out = api_v1.serialize_scan(srv, self._task({"av_checked": 10, "yara_checked": 10}))
        self.assertNotIn("kvrt_checked", out["engineStats"], "老任务没有 kvrt 字段时不得伪造 0（会误导为「跑了 0 个」）")

    def test_live_snapshot_merges_kvrt_counts(self):
        srv = MagicMock()
        srv.scan_status.return_value = {"task_state": "running", "files": 5, "kvrt_checked": 3, "kvrt_errors": 1, "av_checked": 5}
        out = api_v1.serialize_scan(srv, self._task({"av_checked": 0}, state="running"))
        self.assertEqual(out["engineStats"].get("kvrt_checked"), 3)
        self.assertEqual(out["engineStats"].get("kvrt_errors"), 1)

    def test_error_string_fields_still_excluded(self):
        """kvrt_error / yara_error 是长文本（给人看的），不进 engineStats 数值面板。"""
        srv = MagicMock()
        srv.scan_status.return_value = None
        out = api_v1.serialize_scan(srv, self._task({"kvrt_checked": 1, "kvrt_error": "引擎未部署", "yara_error": "x"}))
        self.assertNotIn("kvrt_error", out["engineStats"])
        self.assertNotIn("yara_error", out["engineStats"])

    def test_timings_pass_through_for_old_and_new_tasks(self):
        """阶段计时（定位性能瓶颈用）要透传；老任务无该字段时不伪造。"""
        srv = MagicMock()
        srv.scan_status.return_value = None
        timings = {"enumerate": 12.5, "av": 340.2, "yara": 88.1, "kvrt": 45.0, "total": 490.3}
        out = api_v1.serialize_scan(srv, self._task({"av_checked": 32, "timings": timings}))
        self.assertEqual(out["engineStats"].get("timings"), timings, "timings 必须透传，否则无法定位性能瓶颈")
        out_old = api_v1.serialize_scan(srv, self._task({"av_checked": 32}))
        self.assertNotIn("timings", out_old["engineStats"], "老任务没有 timings 时不伪造 0（会误导为「各阶段 0 秒」）")


if __name__ == "__main__":
    unittest.main()
