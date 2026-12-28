#!/usr/bin/env python3
"""#46 真机验收暴露的三个落地监控 bug（todo #70）。

真机 fnos-testbox 12:54 第一批：b1-eicar.txt（标准 EICAR）+ 2 个干净文件放入 /vol1/1000/safe-test/rt01：
① EICAR .txt 根本没入队：watcher._interesting 把 .txt 当「写入噪声」排除 → 落地监控对 EICAR/勒索信（都是 .txt）漏报
② 只有 .pdf 进了批次，但 clamd 刚被 idle stop（冷启动 180s）→ av_errors → 只留一条「请补查」，文件永远不会再扫
③ force 拉起 watcher 成功后 faulted 仍为 True（UI 显「已熔断」，实际运行中）
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(os.path.dirname(HERE), "fpk", "app")
sys.path.insert(0, APP)
_CACHE = os.environ.get("DEFEND_TEST_CACHE") or tempfile.mkdtemp(prefix="runiu-rt-")
os.environ.setdefault("DEFEND_DATA_DIR", tempfile.mkdtemp(prefix="runiu-rt-data-", dir=_CACHE))

import watcher  # noqa: E402
import server  # noqa: E402
import engine as eng  # noqa: E402


class InterestingTxt(unittest.TestCase):
    def test_eicar_and_ransom_note_txt_queued(self):
        self.assertTrue(watcher._interesting("eicar.txt"), "EICAR 标准样本是 .txt，必须入队")
        self.assertTrue(watcher._interesting("README_READ_ME_OR_YOUR_FILES_WILL_BE_DELETED.txt"), "勒索信")
        self.assertTrue(watcher._interesting("说明.md"))
        self.assertTrue(watcher._interesting("index.html"))

    def test_write_noise_still_skipped(self):
        for n in ("app.log", "download.part", "x.tmp", "video.crdownload", "~swap.swp", "old.bak"):
            self.assertFalse(watcher._interesting(n), n)

    def test_executables_unchanged(self):
        for n in ("a.exe", "b.docx", "c.pdf", "d.zip", "noext", ".bashrc"):
            self.assertTrue(watcher._interesting(n), n)

    def test_dotfile_is_not_an_extension(self):
        """修前 .bashrc 的 rfind('.')==0 → ext='.bashrc' → 跳过；dotfile 应按「无扩展名」处理（入队）。"""
        self.assertTrue(watcher._interesting(".bashrc"))
        self.assertFalse(watcher._interesting(".bashrc.log"))

    def test_case_insensitive(self):
        self.assertTrue(watcher._interesting("EICAR.TXT"))
        self.assertFalse(watcher._interesting("APP.LOG"))


class AvPendingOnColdStart(unittest.TestCase):
    """实时路径：clamd 真没在跑时文件要进补查队列。4.2.36 起「没在跑」由 connect 拒连判定，不再 ping。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="rt-", dir=_CACHE)
        self.e = eng.Engine(self.tmp)
        self.p = os.path.join(self.tmp, "eicar.txt")
        with open(self.p, "wb") as f:
            f.write(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
        self.st = os.lstat(self.p)
        # 用「拒连」模拟 clamd 没在跑：ping 在 _inspect 路径已不该被调
        real_socket = eng.clamd.socket.socket

        class RefusedSock:
            def __init__(self, *a, **k):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def settimeout(self, t):
                pass

            def connect(self, addr):
                raise ConnectionRefusedError(111, "Connection refused")

            def sendall(self, b):
                raise AssertionError("拒连后不应再写")

            def recv(self, n):
                raise AssertionError("拒连后不应再读")

        p = mock.patch.object(eng.clamd.socket, "socket", RefusedSock)
        p.start()
        self.addCleanup(p.stop)
        np = mock.patch.object(eng.clamd, "ping", side_effect=AssertionError("_inspect 路径不应再 ping"))
        self.ping = np.start()
        self.addCleanup(np.stop)
        self._real_socket = real_socket

    def test_connect_refused_appends_pending(self):
        ctl = eng.Control([], {"use_av": True, "use_yara": False}, None, None)
        self.e._inspect(self.p, self.st, None, ctl.opts, ctl)
        self.assertEqual(ctl.av_pending, [self.p], "clamd 没在跑 → 路径进补查队列")
        self.assertEqual(ctl.av_errors, 1)
        self.assertEqual(ctl.av_error_kinds.get("unavailable"), 1)

    def test_engine_unavailable_does_not_append(self):
        """没装 clamd / 标不可用：补了也没用，不进队列。"""
        ctl = eng.Control([], {"use_av": True, "use_yara": False}, None, None)
        ctl.av_error = "clamd 未安装"
        self.e._inspect(self.p, self.st, None, ctl.opts, ctl)
        self.assertEqual(ctl.av_pending, [])

    def test_av_off_does_not_append(self):
        ctl = eng.Control([], {"use_av": False, "use_yara": False}, None, None)
        self.e._inspect(self.p, self.st, None, ctl.opts, ctl)
        self.assertEqual(ctl.av_pending, [])
        self.assertEqual(ctl.av_errors, 0)

    def test_clean_no_pending(self):
        ctl = eng.Control([], {"use_av": True, "use_yara": False}, None, None)
        with mock.patch.object(eng.clamd, "scan_file", return_value=("clean", "")), \
             mock.patch.object(eng, "same_version", return_value=True):
            self.e._inspect(self.p, self.st, None, ctl.opts, ctl)
        self.assertEqual(ctl.av_pending, [])
        self.assertEqual(ctl.av_errors, 0)


class AvRescanDrain(unittest.TestCase):
    def setUp(self):
        server._av_rescan_pending[:] = []
        self.hist = []
        self.enterContext(mock.patch.object(server, "_append_history", side_effect=lambda h: self.hist.append(h)))
        self.findings = []
        self.enterContext(mock.patch.object(server, "_findings", self.findings))
        self.enterContext(mock.patch.object(server, "_record_monitor_detection"))

    def test_enqueue_dedup_and_cap(self):
        server._av_rescan_enqueue(["/a", "/b", "/a"])
        server._av_rescan_enqueue(["/c"])
        self.assertEqual(server._av_rescan_pending, ["/a", "/b", "/c"])
        with mock.patch.object(server, "_AV_RESCAN_MAX", 2):
            server._av_rescan_enqueue(["/d"])
        self.assertEqual(server._av_rescan_pending, ["/c", "/d"], "超出丢最旧")

    def test_take_empties(self):
        server._av_rescan_enqueue(["/a"])
        self.assertEqual(server._av_rescan_take(), ["/a"])
        self.assertEqual(server._av_rescan_take(), [])

    def test_drain_noop_when_av_still_down(self):
        server._av_rescan_enqueue(["/a"])
        with mock.patch.object(server.clamd, "ping", return_value=False):
            self.assertEqual(server._av_rescan_drain(), 0)
        self.assertEqual(server._av_rescan_pending, ["/a"], "AV 没就绪不能丢队列")

    def test_drain_rescans_and_reports_finding(self):
        """冷启动窗口落地的 EICAR：AV 就绪后补查必须检出并登记。"""
        tmp = tempfile.mkdtemp(prefix="rt2-", dir=_CACHE)
        e = eng.Engine(tmp)
        p = os.path.join(tmp, "eicar.txt")
        with open(p, "wb") as f:
            f.write(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
        server._av_rescan_enqueue([p, os.path.join(tmp, "gone.txt")])
        hit = {"path": p, "name": "Eicar-Test-Signature", "engine": "clamav", "sha256": "ab" * 32}
        with mock.patch.object(server, "settings", return_value={"engine_av": True, "engine_yara": False}), \
             mock.patch.object(server, "_engine", e), \
             mock.patch.object(server.clamd, "ping", return_value=True), \
             mock.patch.object(e, "_inspect", return_value=hit) as insp, \
             mock.patch.object(e, "_flush_yara"):
            n = server._av_rescan_drain()
        self.assertEqual(n, 1, "已删除的文件跳过")
        self.assertEqual(insp.call_count, 1)
        self.assertEqual(self.findings[0]["source"], "realtime")
        kinds = [h["kind"] for h in self.hist]
        self.assertIn("finding", kinds)
        self.assertEqual(kinds[-1], "av_rescan_done")
        self.assertTrue(self.hist[0].get("rescan"), "history 标记 rescan=True 便于区分")
        self.assertEqual(server._av_rescan_pending, [])

    def test_drain_requeues_if_av_dies_midway(self):
        tmp = tempfile.mkdtemp(prefix="rt3-", dir=_CACHE)
        e = eng.Engine(tmp)
        p = os.path.join(tmp, "x.exe")
        with open(p, "wb") as f:
            f.write(b"MZ")
        server._av_rescan_enqueue([p])

        def inspect(pp, st, bucket, opts, ctl):
            if server.clamd.ping.side_effect == [True, False, False]:
                pass
            ctl.av_pending.append(pp)
            return None
        with mock.patch.object(server, "settings", return_value={"engine_av": True, "engine_yara": False}), \
             mock.patch.object(server, "_engine", e), \
             mock.patch.object(server.clamd, "ping", side_effect=[True, False, False]), \
             mock.patch.object(e, "_inspect", side_effect=inspect), \
             mock.patch.object(e, "_flush_yara"):
            server._av_rescan_drain()
        self.assertEqual(server._av_rescan_pending, [p], "补查途中 AV 又挂 → 放回队列")

    def test_batch_enqueues_pending(self):
        events = [("/vol1/x/a.exe", os.lstat(__file__))]
        ctl = server._NullCtl({"use_av": True, "use_yara": False})
        ctl.av_pending = ["/vol1/x/a.exe"]
        ctl.av_errors = 1
        with mock.patch.object(server, "settings", return_value={"engine_av": True, "engine_yara": False}), \
             mock.patch.object(server, "_dedupe_watch_events", return_value=events), \
             mock.patch.object(server, "_engine") as e, \
             mock.patch.object(server.clamd, "ping", return_value=True), \
             mock.patch.object(server.clamd, "available", return_value=True):
            e._inspect.return_value = None
            e._flush_yara.return_value = None
            e.av_unavailable = ""
            e.yara_unavailable = ""
            e.ensure_yara.return_value = None
            with mock.patch.object(server, "_NullCtl", return_value=ctl):
                server._scan_watch_batch([{"path": "/vol1/x/a.exe"}])
        self.assertEqual(server._av_rescan_pending, ["/vol1/x/a.exe"])


class FaultedClearedOnStart(unittest.TestCase):
    def test_successful_start_clears_faulted(self):
        """真机：9 次失败 → faulted=True；用户点「立即启动」成功 → running 但 faulted 仍 True。"""
        import subprocess
        server._watch_state.update(faulted=True, consecutive_fails=9, manual_stop=False)
        server._watch_proc = None
        fake = mock.Mock()
        fake.poll.return_value = None
        fake.pid = 424242
        with mock.patch.object(server, "_read_pid", return_value=0), \
             mock.patch.object(server, "_pid_alive", return_value=False), \
             mock.patch.object(server, "settings", return_value={"watch_enabled": True, "realtime_protect": True}), \
             mock.patch.object(server, "_watch_roots", return_value=["/vol1/x"]), \
             mock.patch.object(server, "_load_json_cached", return_value={}), \
             mock.patch.object(server, "_save_watch_state"), \
             mock.patch.object(server, "_save_json"), \
             mock.patch.object(server.subprocess, "Popen", return_value=fake), \
             mock.patch.object(server.time, "sleep"), \
             mock.patch("builtins.open", mock.mock_open()):
            result, detail = server.sync_watcher(force=True)
        self.assertEqual(result, "started")
        self.assertFalse(server._watch_state["faulted"])
        self.assertEqual(server._watch_state["consecutive_fails"], 0)
        server._watch_state.update(faulted=False, consecutive_fails=0)


if __name__ == "__main__":
    unittest.main()
