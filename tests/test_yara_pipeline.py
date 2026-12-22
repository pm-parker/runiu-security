#!/usr/bin/env python3
"""P5：YARA 每批 fork 固定开销 0.29s，512/批 → 3000 文件 6 次 fork，82% 时间在等规则加载。

修法（两层）：
1. BATCH 512→2048：批数减 4 倍，纯等待 1.74s→0.58s
2. 单 worker 流水线：_scan 在 yr 跑规则加载时继续做 ClamAV/启发式；最多 1 个 yr 在飞（yr RSS≈150MB，不能并发）

本文件锁：流水线契约（launch→不等→settle）、结算与同步版一致、取消/异常时在飞 yr 被 kill、scan_batch 兼容入口。
"""
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(os.path.dirname(HERE), "fpk", "app")
sys.path.insert(0, APP)
_CACHE = os.environ.get("DEFEND_TEST_CACHE") or tempfile.mkdtemp(prefix="runiu-p5-")
os.environ.setdefault("DEFEND_DATA_DIR", tempfile.mkdtemp(prefix="runiu-p5-data-", dir=_CACHE))

import engine as eng  # noqa: E402
import engine_yara  # noqa: E402


def _mkfiles(tmp, n):
    out = []
    for i in range(n):
        p = os.path.join(tmp, "f%04d.txt" % i)
        with open(p, "wb") as f:
            f.write(b"ordinary %d" % i)
        out.append((p, os.lstat(p)))
    return out


class PipelineOrder(unittest.TestCase):
    """流水线时序：批满 → 先 settle 上一批 → 再 launch 这批；结束时 settle 最后一批。"""

    def _run(self, nfiles, batch_size, hits=None, **ctl_opts):
        tmp = tempfile.mkdtemp(prefix="p5-", dir=_CACHE)
        e = eng.Engine(tmp)
        files = _mkfiles(tmp, nfiles)
        log = []
        hits = hits or {}

        def launch(paths, on_spawn=None, *, on_process=None):
            log.append(("launch", len(paths)))
            m = mock.Mock()
            m.poll.return_value = None
            return (m, None), ""

        def collect(job, paths):
            log.append(("collect", len(paths)))
            return {p: hits[p] for p in paths if p in hits}, ""

        ctl = eng.Control([tmp], {"use_av": False, "use_yara": True, **ctl_opts}, None, None)
        with mock.patch.object(e, "_enumerate", return_value=files), \
             mock.patch.object(e, "ensure_yara", return_value=(True, "")), \
             mock.patch.object(engine_yara, "launch_batch", side_effect=launch), \
             mock.patch.object(engine_yara, "collect_batch", side_effect=collect), \
             mock.patch.object(engine_yara, "BATCH", batch_size):
            e._run(ctl)
        return ctl, log

    def test_launch_then_collect_alternate_never_two_inflight(self):
        ctl, log = self._run(10, 3)
        kinds = [k for k, _ in log]
        # 第一批 launch 后立即继续扫；第二批满时先 collect 第一批再 launch 第二批
        self.assertEqual(kinds[0], "launch")
        for i, k in enumerate(kinds[1:], 1):
            if k == "launch":
                self.assertEqual(kinds[i - 1], "collect", "launch 前必须先 settle 上一批（最多 1 个 yr 在飞）")
        self.assertEqual(log[-1][0], "collect", "最后一批必须被结算")
        self.assertEqual([n for k, n in log if k == "launch"], [3, 3, 3, 1])
        self.assertEqual([n for k, n in log if k == "collect"], [3, 3, 3, 1])

    def test_counts_match_sync_semantics(self):
        ctl, _ = self._run(10, 3)
        s = ctl.snapshot()
        self.assertEqual((s["files"], s["progress"]), (10, 100))
        self.assertEqual(ctl.yara_checked, 10)
        self.assertEqual(ctl.yara_batches, 4)
        self.assertEqual(ctl.yara_errors, 0)

    def test_hit_in_second_batch_settled(self):
        tmp = tempfile.mkdtemp(prefix="p5h-", dir=_CACHE)
        e = eng.Engine(tmp)
        files = _mkfiles(tmp, 7)
        target = files[5][0]
        hit = [{"rule": "evil", "desc": "x", "sev": "high"}]

        def launch(paths, on_spawn=None, *, on_process=None):
            return (mock.Mock(), None), ""

        def collect(job, paths):
            return ({target: hit} if target in paths else {}), ""

        ctl = eng.Control([tmp], {"use_av": False, "use_yara": True}, None, None)
        with mock.patch.object(e, "_enumerate", return_value=files), \
             mock.patch.object(e, "ensure_yara", return_value=(True, "")), \
             mock.patch.object(engine_yara, "launch_batch", side_effect=launch), \
             mock.patch.object(engine_yara, "collect_batch", side_effect=collect), \
             mock.patch.object(engine_yara, "BATCH", 3), \
             mock.patch.object(e, "_trust_of", return_value=(None, None)):
            e._run(ctl)
        self.assertEqual(len(ctl.findings), 1)
        self.assertEqual(ctl.findings[0]["path"], target)
        self.assertEqual(ctl.findings[0]["rule"], "yara:evil", "rule 字段带引擎前缀；name 是文件名（_finding 既有契约）")
        self.assertEqual(ctl.findings[0]["name"], os.path.basename(target))
        self.assertEqual(ctl.yara_checked, 7)

    def test_stop_on_first_stops_after_settle(self):
        tmp = tempfile.mkdtemp(prefix="p5s-", dir=_CACHE)
        e = eng.Engine(tmp)
        files = _mkfiles(tmp, 9)
        target = files[1][0]
        hit = [{"rule": "evil", "desc": "", "sev": "high"}]
        launched = []

        def launch(paths, on_spawn=None, *, on_process=None):
            launched.append(len(paths))
            return (mock.Mock(), None), ""

        def collect(job, paths):
            return ({target: hit} if target in paths else {}), ""

        ctl = eng.Control([tmp], {"use_av": False, "use_yara": True, "stop_on_first": True}, None, None)
        with mock.patch.object(e, "_enumerate", return_value=files), \
             mock.patch.object(e, "ensure_yara", return_value=(True, "")), \
             mock.patch.object(engine_yara, "launch_batch", side_effect=launch), \
             mock.patch.object(engine_yara, "collect_batch", side_effect=collect), \
             mock.patch.object(engine_yara, "BATCH", 3), \
             mock.patch.object(e, "_trust_of", return_value=(None, None)):
            e._run(ctl)
        self.assertEqual(len(ctl.findings), 1)
        self.assertEqual(launched, [3], "首批命中后不再 launch 第二批")

    def test_launch_failure_recorded_not_raised(self):
        tmp = tempfile.mkdtemp(prefix="p5f-", dir=_CACHE)
        e = eng.Engine(tmp)
        files = _mkfiles(tmp, 4)

        def launch(paths, on_spawn=None, *, on_process=None):
            return None, "无法启动 yr：ENOENT"

        ctl = eng.Control([tmp], {"use_av": False, "use_yara": True}, None, None)
        with mock.patch.object(e, "_enumerate", return_value=files), \
             mock.patch.object(e, "ensure_yara", return_value=(True, "")), \
             mock.patch.object(engine_yara, "launch_batch", side_effect=launch), \
             mock.patch.object(engine_yara, "BATCH", 2):
            e._run(ctl)
        self.assertEqual(ctl.yara_errors, 4, "launch 失败：批内每个文件都记 failed")
        self.assertIn("ENOENT", ctl.yara_error)
        self.assertEqual(ctl.snapshot()["files"], 4)


class InflightCleanup(unittest.TestCase):
    def _stub_yr(self, hold=30):
        """真实的、会卡住的假 yr：sleep hold 秒。用来验证取消时真的被 kill。"""
        d = tempfile.mkdtemp(prefix="p5yr-", dir=_CACHE)
        script = os.path.join(d, "yr")
        with open(script, "w") as f:
            f.write("#!/bin/sh\nexec sleep %d\n" % hold)
        os.chmod(script, 0o755)
        return script

    def test_cancel_kills_inflight_yr(self):
        tmp = tempfile.mkdtemp(prefix="p5c-", dir=_CACHE)
        e = eng.Engine(tmp)
        files = _mkfiles(tmp, 3)
        procs = []

        def launch(paths, on_spawn=None, *, on_process=None):
            p = subprocess.Popen([self._stub_yr()], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            procs.append(p)
            if on_process:
                on_process(p)
            return (p, None), ""

        def collect(job, paths):
            job[0].wait()
            return {}, ""

        ctl = eng.Control([tmp], {"use_av": False, "use_yara": True}, None, None)
        with mock.patch.object(e, "_enumerate", return_value=files), \
             mock.patch.object(e, "ensure_yara", return_value=(True, "")), \
             mock.patch.object(engine_yara, "launch_batch", side_effect=launch), \
             mock.patch.object(engine_yara, "collect_batch", side_effect=collect), \
             mock.patch.object(engine_yara, "BATCH", 2):
            # 在第二批 launch 后立刻取消（此时第一批已 settle，第二批在飞）
            orig_settle = e._yara_settle
            calls = []

            def settle(c, b, job):
                calls.append(1)
                if len(calls) == 1:
                    c.cancel()
                return orig_settle(c, b, job)
            with mock.patch.object(e, "_yara_settle", side_effect=settle):
                e._run(ctl)
        self.assertEqual(ctl.state(), "stopped")
        self.assertTrue(all(p.poll() is not None for p in procs), "在飞 yr 必须被 kill：%s" % [p.poll() for p in procs])

    def test_exception_kills_inflight_yr(self):
        tmp = tempfile.mkdtemp(prefix="p5e-", dir=_CACHE)
        e = eng.Engine(tmp)
        files = _mkfiles(tmp, 3)
        procs = []

        def launch(paths, on_spawn=None, *, on_process=None):
            p = subprocess.Popen([self._stub_yr()], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            procs.append(p)
            if on_process:
                on_process(p)
            return (p, None), ""

        ctl = eng.Control([tmp], {"use_av": False, "use_yara": True}, None, None)
        with mock.patch.object(e, "_enumerate", return_value=files), \
             mock.patch.object(e, "ensure_yara", return_value=(True, "")), \
             mock.patch.object(engine_yara, "launch_batch", side_effect=launch), \
             mock.patch.object(engine_yara, "BATCH", 2), \
             mock.patch.object(e, "_inspect", side_effect=RuntimeError("boom")):
            e._run(ctl)
        self.assertIn("boom", ctl.error)
        self.assertTrue(all(p.poll() is not None for p in procs), "异常退出时在飞 yr 也要 kill")


class LaunchCollect(unittest.TestCase):
    """engine_yara.launch_batch / collect_batch 与 scan_batch 等价。"""

    def test_scan_batch_is_launch_plus_collect(self):
        with mock.patch.object(engine_yara, "launch_batch", return_value=(("J", None), "")) as lb, \
             mock.patch.object(engine_yara, "collect_batch", return_value=({"/a": []}, "", set())) as cb:
            res = engine_yara.scan_batch(["/a"])
        self.assertEqual(res, ({"/a": []}, "", set()))   # S4 起 3 元组：多一个单文件失败集合
        lb.assert_called_once()
        cb.assert_called_once_with(("J", None), ["/a"])   # job 原样透传（Popen, feeder）

    def test_launch_failure_short_circuits(self):
        with mock.patch.object(engine_yara, "launch_batch", return_value=(None, "nope")), \
             mock.patch.object(engine_yara, "collect_batch") as cb:
            self.assertEqual(engine_yara.scan_batch(["/a"]), ({}, "nope", set()))
        cb.assert_not_called()

    def test_launch_rejects_newline_paths(self):
        self.assertEqual(engine_yara.launch_batch(["/a\nb"]), (None, "路径无法用 scan-list 表示"))

    def test_launch_real_fork_feeds_stdin_and_collect_parses(self):
        """用 sh 当假 yr：忽略所有 argv 只读 stdin 原样输出——验证 stdin 喂入线程完整写入（不依赖真 yr）。
        5000 路径 ≈ 40KB 超过 pipe 缓冲的一半：若在主线程同步写，yr 还没开始读就会死锁。"""
        fake = os.path.join(tempfile.mkdtemp(prefix="p5fake-", dir=_CACHE), "yr")
        with open(fake, "w") as f:
            f.write("#!/bin/sh\nexec cat\n")   # cat 无参数 = 读 stdin
        os.chmod(fake, 0o755)
        with mock.patch.object(engine_yara, "YR_BIN", fake), \
             mock.patch.object(engine_yara, "available", return_value=True), \
             mock.patch.object(engine_yara, "db_ready", return_value=True), \
             mock.patch.object(engine_yara, "rules_path", return_value="x"), \
             mock.patch.object(engine_yara, "data_dir", return_value=tempfile.gettempdir()), \
             mock.patch.object(engine_yara, "MAX_FILE", 1), \
             mock.patch.object(engine_yara, "BATCH_TIMEOUT", 1):
            paths = ["/p/%d" % i for i in range(5000)]
            job, err = engine_yara.launch_batch(paths)
        self.assertEqual(err, "")
        self.assertIsNotNone(job)
        assert job is not None
        p, feeder = job
        feeder.join(timeout=10)
        self.assertFalse(feeder.is_alive(), "feeder 必须在合理时间内写完")
        p.wait(timeout=10)
        out = p.stdout.read().decode("utf-8")
        p.stdout.close()
        self.assertEqual([l for l in out.split("\n") if l.startswith("/p/")], paths, "stdin 必须完整喂入（后台线程），否则大列表死锁")
        self.assertEqual(p.returncode, 0)


class BatchSizeRationale(unittest.TestCase):
    def test_batch_is_2048(self):
        self.assertEqual(engine_yara.BATCH, 2048)

    def test_watch_queue_batch_not_smaller(self):
        """落地监控 drain 上限 2000 条 < engine BATCH 2048：一批最多 2000 个事件，永远凑不满 2048 → 末尾 flush 兜底，不会卡。"""
        import watch_queue
        self.assertLessEqual(watch_queue.BATCH_SIZE, engine_yara.BATCH)


if __name__ == "__main__":
    unittest.main()
