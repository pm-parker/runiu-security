"""_scan_watch_batch 的毒丸回归：ClamAV 检出 + YARA pending 含三元组时，批次必须正常 ack。

背景（RT-01 实测）：engine._inspect 在 ClamAV 检出后会把 (p, st, hit) 三元组放进
_yara_pending 供 _flush_yara 合并引擎标签；server._scan_watch_batch 用 `for q, _ in`
解包直接 ValueError。在旧 watcher（unlink 即 ack）下只是丢事件；在 PR #4 的 ack-on-return
语义下 .pending 永不回收，每 2s 重放一次并重复写 finding + detection，实时流卡死。
本测试锁定：① 不再抛异常；② 带三元组的 pending 不会被重复上报；③ YARA 失败不影响 ack。"""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_CACHE = os.path.expanduser("~/.cache")
os.makedirs(_CACHE, exist_ok=True)  # CI runner 可能没有 ~/.cache；/tmp 被 server guard 拒绝（12-12 事故防线）
os.environ.setdefault("TRIM_APPDEST", tempfile.mkdtemp(prefix="rt01-app-", dir=_CACHE))
os.environ.setdefault("TRIM_PKGVAR", tempfile.mkdtemp(prefix="rt01-var-", dir=_CACHE))
# server.py 的 guard 拒绝 /tmp 前缀（12-12 事故防线），测试尊重它：用 ~/.cache 下的临时目录
os.environ.setdefault("DEFEND_SOCKET", os.path.join(os.environ["TRIM_PKGVAR"], "app.sock"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fpk" / "app"))

import server  # noqa: E402


class ScanWatchBatchPoisonTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rt01-batch-"))
        self.eicar = self.tmp / "eicar.com"
        self.eicar.write_bytes(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
        self.clean = self.tmp / "clean.txt"
        self.clean.write_text("clean")
        server._engine._yara_pending = []
        server._findings.clear()
        self.hist = []
        self._hist = mock.patch.object(server, "_append_history", side_effect=self.hist.append)
        self._dets = mock.patch.object(server._dets, "record", return_value={"id": "d1"})
        self._hist.start()
        self._dets.start()

    def tearDown(self):
        self._hist.stop()
        self._dets.stop()
        server._engine._yara_pending = []
        for p in self.tmp.iterdir():
            p.unlink()
        self.tmp.rmdir()

    def _events(self):
        return [{"path": str(self.eicar), "event": "create", "ts": 1},
                {"path": str(self.clean), "event": "create", "ts": 1}]

    def test_clamav_hit_with_triple_pending_does_not_raise_and_acks(self):
        """ClamAV 检出 → _inspect 放三元组 → YARA flush 必须正常走完，批次返回 n=2 被 ack。"""
        hit = server._engine._finding(str(self.eicar), os.lstat(self.eicar), "ab" * 32, "clamav", "ClamAV 检出：Eicar-Test-Signature", "high")

        def fake_inspect(p, st, bucket, opts, ctl):
            if p == str(self.eicar):
                ctl._yara_pending.append((p, st, hit))
                return hit
            ctl._yara_pending.append((p, st))
            return None

        with mock.patch.object(server._engine, "_inspect", side_effect=fake_inspect), \
             mock.patch.object(server._engine, "ensure_yara"), \
             mock.patch.object(server.engine_yara, "launch_batch", return_value=((mock.Mock(), None), "")) as yara, \
             mock.patch.object(server.engine_yara, "collect_batch", return_value=({}, "")):
            n = server._scan_watch_batch(self._events())
        self.assertEqual(n, 2)
        # 只把 clean.txt（二元组）交给 YARA；eicar 的三元组是合并标签用，不该再扫再报
        self.assertEqual([c.args[0] for c in yara.call_args_list], [[str(self.clean)]])
        findings = [h for h in self.hist if h.get("kind") == "finding"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["path"], str(self.eicar))

    def test_yara_failure_does_not_block_ack_or_duplicate(self):
        """YARA 抛异常/返回错误：已落盘的 ClamAV 检出不能重放，批次仍正常返回。"""
        hit = server._engine._finding(str(self.eicar), os.lstat(self.eicar), "ab" * 32, "clamav", "ClamAV 检出：Eicar-Test-Signature", "high")

        def fake_inspect(p, st, bucket, opts, ctl):
            if p == str(self.eicar):
                ctl._yara_pending.append((p, st, hit))
                return hit
            ctl._yara_pending.append((p, st))
            return None

        journal = self.tmp / "history.jsonl"
        history_patch = mock.patch.object(server, "HISTORY_FILE", str(journal))
        history_patch.start()
        self.addCleanup(history_patch.stop)
        for outcome in (RuntimeError("yr exploded"), ({}, "yr 退出码 1：x")):
            server._engine._yara_pending = []
            self.hist.clear()
            with mock.patch.object(server._engine, "_inspect", side_effect=fake_inspect), \
                 mock.patch.object(server._engine, "ensure_yara"), \
                 mock.patch.object(server.engine_yara, "scan_batch") as yara:
                if isinstance(outcome, Exception):
                    yara.side_effect = outcome
                else:
                    yara.return_value = outcome
                n = server._scan_watch_batch(self._events())
            self.assertEqual(n, 2)
            findings = [h for h in self.hist if h.get("kind") == "finding"]
            self.assertEqual(len(findings), 1, outcome)
            receipt = json.loads(journal.read_text().splitlines()[-1])
            self.assertEqual(receipt["error"], "YARA_INCOMPLETE")
            self.assertEqual([x["path"] for x in receipt["failures"]], [str(self.clean)])


if __name__ == "__main__":
    unittest.main()
