#!/usr/bin/env python3
"""P7：inotify 队列溢出 → 内核丢事件 → 文件永远不被扫。

修前：watcher 收到 IN_Q_OVERFLOW 只把 coverage 标 partial + stderr 一行；server/UI 只看到「部分覆盖」，不知道哪些文件丢了。
修后：watcher 往队列写 {"event":"overflow"}；server _scan_watch_batch 识别后对授权目录做近期 mtime 增量补扫
      （_recent_files 只收 mtime 在窗口内且 _interesting 的常规文件，走 _inspect 单文件路径，登记为 realtime/rescan=overflow）。
"""
import json
import os
import struct
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(os.path.dirname(HERE), "fpk", "app")
sys.path.insert(0, APP)
_CACHE = os.environ.get("DEFEND_TEST_CACHE") or tempfile.mkdtemp(prefix="runiu-p7-")
os.environ.setdefault("DEFEND_DATA_DIR", tempfile.mkdtemp(prefix="runiu-p7-data-", dir=_CACHE))

import watcher  # noqa: E402
import server  # noqa: E402
import engine as eng  # noqa: E402


class WatcherWritesOverflow(unittest.TestCase):
    """用真 inotify fd + 假事件流驱动 watcher.main 的循环体：overflow 必须写进队列。"""

    def test_overflow_event_appends_to_queue(self):
        d = tempfile.mkdtemp(prefix="p7w-", dir=_CACHE)
        root = os.path.join(d, "root")
        os.makedirs(root)
        q = os.path.join(d, "queue.jsonl")
        pid = os.path.join(d, "pid")
        state = os.path.join(d, "state.json")
        roots = os.path.join(d, "roots.json")
        with open(roots, "w") as f:
            json.dump([root], f)

        # 假 inotify：add 返回 1 个 watch；fd 是 pipe，我们往里塞一个 IN_Q_OVERFLOW 事件
        r, w = os.pipe()

        class FakeIno:
            def __init__(self):
                self.fd = r
                self.wd_paths = {}
                self.failures = 0

            def add(self, path, mask=0):
                self.wd_paths[1] = path
                return 1

            def close(self):
                pass

        # inotify_event: wd=0(overflow 时 wd=-1), mask=IN_Q_OVERFLOW, cookie=0, len=0
        os.write(w, struct.pack("iIII", -1, watcher.IN_Q_OVERFLOW, 0, 0))

        def fake_iter(fd, timeout_ms=1000):
            # 第一次 yield overflow，之后让 main 以为父进程没了 → 退出
            yield -1, watcher.IN_Q_OVERFLOW, ""
            raise KeyboardInterrupt

        with mock.patch.object(watcher, "_open_inotify", return_value=FakeIno(), create=True), \
             mock.patch.object(watcher, "_event_iter", side_effect=fake_iter), \
             mock.patch.object(watcher.sys, "argv", ["watcher.py", roots, q, pid, state]), \
             mock.patch.object(watcher.time, "sleep", create=True):
            try:
                watcher.main()
            except KeyboardInterrupt:
                pass
        os.close(w)
        os.close(r)
        lines = [json.loads(l) for l in open(q, encoding="utf-8") if l.strip()] if os.path.exists(q) else []
        self.assertEqual(lines, [{"event": "overflow", "ts": mock.ANY}], "overflow 必须写进队列供 server 补扫")
        self.assertIsInstance(lines[0]["ts"], int)


class RecentFiles(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="p7r-", dir=_CACHE)
        self.now = time.time()
        self._write("new.exe", mtime=self.now - 60)        # 窗口内
        self._write("old.exe", mtime=self.now - 3600)       # 窗口外
        self._write("new.log", mtime=self.now - 60)         # 写入噪声：不 interesting
        os.makedirs(os.path.join(self.d, "@snapshots"))
        self._write("@snapshots/s.exe", mtime=self.now - 60)  # 系统目录
        os.makedirs(os.path.join(self.d, "儒牛安全中心-隔离区"))
        self._write("儒牛安全中心-隔离区/x.exe.runiu", mtime=self.now - 60)  # 隔离区
        self._write("y.exe.runiu", mtime=self.now - 60)     # .runiu 后缀
        os.makedirs(os.path.join(self.d, "sub"))
        self._write("sub/z.pdf", mtime=self.now - 10)

    def _write(self, rel, mtime, data=b"MZ"):
        p = os.path.join(self.d, rel)
        with open(p, "wb") as f:
            f.write(data)
        os.utime(p, (mtime, mtime))
        return p

    def test_filters_by_mtime_and_interesting(self):
        files, skipped = server._recent_files([self.d], self.now - 900)
        paths = [p for p, _ in files]
        self.assertIn(os.path.join(self.d, "new.exe"), paths)
        self.assertIn(os.path.join(self.d, "sub/z.pdf"), paths)
        self.assertNotIn(os.path.join(self.d, "old.exe"), paths, "窗口外不补")
        self.assertNotIn(os.path.join(self.d, "new.log"), paths, "噪声不补")
        self.assertFalse(any("@snapshots" in p for p in paths), "系统目录不进")
        self.assertFalse(any("隔离区" in p or p.endswith(".runiu") for p in paths), "隔离区不进（防自激）")
        self.assertEqual(skipped, 0)

    def test_newest_first(self):
        files, _ = server._recent_files([self.d], self.now - 900)
        mt = [st.st_mtime for _, st in files]
        self.assertEqual(mt, sorted(mt, reverse=True), "最新改动的先扫")

    def test_limit_and_skipped(self):
        for i in range(50):
            self._write("n%02d.exe" % i, self.now - 100 + i)
        files, skipped = server._recent_files([self.d], self.now - 900, limit=10)
        self.assertEqual(len(files), 10)
        self.assertGreaterEqual(skipped, 40, "超上限的计入 skipped，不能静默丢")

    def test_unreadable_root_is_safe(self):
        files, skipped = server._recent_files([os.path.join(self.d, "nope")], self.now - 900)
        self.assertEqual((files, skipped), ([], 0))


class OverflowRescan(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="p7o-", dir=_CACHE)
        self.e = eng.Engine(self.d)
        self.hist = []
        self.findings = []
        self.enterContext(mock.patch.object(server, "_append_history", side_effect=lambda h: self.hist.append(h)))
        self.enterContext(mock.patch.object(server, "_findings", self.findings))
        self.enterContext(mock.patch.object(server, "_record_monitor_detection"))
        server._av_rescan_pending[:] = []
        self.enterContext(mock.patch.object(server, "_watch_roots", return_value=[self.d]))
        self.enterContext(mock.patch.object(server, "_engine", self.e))
        self.e.av_unavailable = ""
        self.e.yara_unavailable = ""

    def test_rescan_finds_eicar_and_records(self):
        p = os.path.join(self.d, "eicar.txt")
        with open(p, "wb") as f:
            f.write(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
        hit = {"path": p, "name": "Eicar-Test-Signature", "engine": "clamav", "sha256": "ab" * 32}
        with mock.patch.object(server, "settings", return_value={"engine_av": True, "engine_yara": False}), \
             mock.patch.object(server.clamd, "ping", return_value=True), \
             mock.patch.object(self.e, "_inspect", return_value=hit) as insp, \
             mock.patch.object(self.e, "_flush_yara"):
            n = server._overflow_rescan({"engine_av": True, "engine_yara": False}, since_sec=900)
        self.assertEqual(n, 1)
        self.assertEqual(insp.call_count, 1)
        self.assertEqual(self.findings[0]["source"], "realtime")
        self.assertEqual(self.hist[0]["rescan"], "overflow", "history 标记来源，和普通实时检出区分")
        self.assertEqual(self.hist[-1]["kind"], "overflow_rescan_done")
        self.assertEqual(self.hist[-1]["files"], 1)

    def test_no_roots_is_noop(self):
        with mock.patch.object(server, "_watch_roots", return_value=[]):
            self.assertEqual(server._overflow_rescan({"engine_av": True}), 0)
        self.assertEqual(self.hist, [])

    def test_av_cold_enqueues_pending(self):
        p = os.path.join(self.d, "a.exe")
        with open(p, "wb") as f:
            f.write(b"MZ" + b"\x00" * 64)
        with mock.patch.object(server, "settings", return_value={"engine_av": True, "engine_yara": False}), \
             mock.patch.object(server.clamd, "ping", return_value=False):
            server._overflow_rescan({"engine_av": True, "engine_yara": False}, since_sec=900)
        self.assertEqual(server._av_rescan_pending, [p], "补扫期间 AV 冷启动 → 进 av_rescan 队列，AV 就绪后再补")

    def test_inspect_oserror_skipped_not_fatal(self):
        p = os.path.join(self.d, "a.exe")
        with open(p, "wb") as f:
            f.write(b"MZ")
        with mock.patch.object(server, "settings", return_value={"engine_av": True, "engine_yara": False}), \
             mock.patch.object(server.clamd, "ping", return_value=True), \
             mock.patch.object(self.e, "_inspect", side_effect=OSError("EACCES")), \
             mock.patch.object(self.e, "_flush_yara"):
            n = server._overflow_rescan({"engine_av": True, "engine_yara": False}, since_sec=900)
        self.assertEqual(n, 0, "单文件 OSError 跳过，补扫整体不挂")
        self.assertEqual(self.hist[-1]["kind"], "overflow_rescan_done")


class BatchHandlesOverflow(unittest.TestCase):
    def test_overflow_event_triggers_rescan_and_is_excluded_from_dedupe(self):
        calls = []
        ctl = server._NullCtl({"use_av": False, "use_yara": False})
        with mock.patch.object(server, "settings", return_value={"engine_av": False, "engine_yara": False}), \
             mock.patch.object(server, "_overflow_rescan", side_effect=lambda s, since_sec: calls.append(since_sec) or 3) as rs, \
             mock.patch.object(server, "_dedupe_watch_events", return_value=[("/x/a.exe", None)]) as dd, \
             mock.patch.object(server, "_engine") as e, \
             mock.patch.object(server, "_NullCtl", return_value=ctl):
            e._inspect.return_value = None
            e._flush_yara.return_value = None
            e.av_unavailable = ""
            e.yara_unavailable = ""
            server._scan_watch_batch([{"path": "/x/a.exe", "event": "create"}, {"event": "overflow"}])
        rs.assert_called_once()
        self.assertEqual(calls, [server.OVERFLOW_RESCAN_WINDOW])
        dd.assert_called_once_with([{"path": "/x/a.exe", "event": "create"}])   # overflow 事件不进 dedupe

    def test_rescan_failure_does_not_kill_batch(self):
        ctl = server._NullCtl({"use_av": False, "use_yara": False})
        hist = []
        with mock.patch.object(server, "settings", return_value={"engine_av": False, "engine_yara": False}), \
             mock.patch.object(server, "_overflow_rescan", side_effect=RuntimeError("boom")), \
             mock.patch.object(server, "_dedupe_watch_events", return_value=[]), \
             mock.patch.object(server, "_engine") as e, \
             mock.patch.object(server, "_append_history", side_effect=lambda h: hist.append(h)), \
             mock.patch.object(server, "_NullCtl", return_value=ctl):
            e._inspect.return_value = None
            e._flush_yara.return_value = None
            e.av_unavailable = ""
            e.yara_unavailable = ""
            n = server._scan_watch_batch([{"event": "overflow"}])
        self.assertEqual(n, 0, "补扫炸了，同批正常事件照常处理完")
        self.assertEqual(hist[0]["kind"], "overflow_rescan_failed")

    def test_no_overflow_no_rescan(self):
        ctl = server._NullCtl({"use_av": False, "use_yara": False})
        with mock.patch.object(server, "settings", return_value={"engine_av": False, "engine_yara": False}), \
             mock.patch.object(server, "_overflow_rescan") as rs, \
             mock.patch.object(server, "_dedupe_watch_events", return_value=[]), \
             mock.patch.object(server, "_engine") as e, \
             mock.patch.object(server, "_NullCtl", return_value=ctl):
            e._inspect.return_value = None
            e._flush_yara.return_value = None
            e.av_unavailable = ""
            e.yara_unavailable = ""
            server._scan_watch_batch([{"path": "/x/a.exe", "event": "create"}])
        rs.assert_not_called()


if __name__ == "__main__":
    unittest.main()
