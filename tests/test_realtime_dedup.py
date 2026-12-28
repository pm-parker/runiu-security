"""#3 C1 正确性第一条：实时批内去重 + clamd 缺失不静默。

真机锚点（4.0.8）：同一 EICAR 文件一次落盘产生 inotify create + modify×2 三个事件，
每个事件独立走 _inspect → history.jsonl 记 3 条相同 realtime finding、3 条 detection。
另：clamd 未运行时 _inspect 因 clamd.ping() 为 False 直接跳过 AV 段，不记 av_errors，
实时检出静默退化到启发式+YARA。
"""
import os
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

_CACHE = os.path.expanduser("~/.cache")
os.makedirs(_CACHE, exist_ok=True)
os.environ.setdefault("TRIM_APPDEST", tempfile.mkdtemp(prefix="c1-app-", dir=_CACHE))
os.environ.setdefault("TRIM_PKGVAR", tempfile.mkdtemp(prefix="c1-var-", dir=_CACHE))
os.environ.setdefault("DEFEND_SOCKET", os.path.join(os.environ["TRIM_PKGVAR"], "app.sock"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fpk" / "app"))

import server  # noqa: E402

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


@contextmanager
def _clamd():
    """server.py 和 engine.py 各自 `import clamd`，是同一模块对象但 patch 的是名字绑定。
    _scan_watch_batch 读 server.clamd，_inspect 读 engine.clamd —— 两处都要 patch 才是同一个 mock。"""
    m = mock.MagicMock()
    m.available.return_value = True
    m.ping.return_value = True
    m.scan_file.return_value = ("clean", "")
    with mock.patch.object(server, "clamd", m), mock.patch.object(server.engine, "clamd", m):
        yield m


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="c1-", dir=_CACHE))
        server._engine._yara_pending = []
        server._av_waking[0] = False
        server._findings.clear()
        self.hist = []
        self.dets = []
        p1 = mock.patch.object(server, "_append_history", side_effect=self.hist.append)
        p2 = mock.patch.object(server, "_record_monitor_detection", side_effect=self.dets.append)
        p3 = mock.patch.object(server, "settings", return_value={"engine_av": True, "engine_yara": False})
        p4 = mock.patch.object(server._engine, "ensure_yara")
        p5 = mock.patch.object(server, "engine_yara")
        # 拦住 Thread：ensure_av → clamd.start() 会真的去拉 clamd，测试里绝不能起真线程。
        # AvWakeTests 直接断言 Thread 调用参数；其他类断言 wake 次数。
        self.threads = []
        p6 = mock.patch.object(server, "NamedThread")
        self.thr = p6.start()
        self.addCleanup(p6.stop)
        self.thr.side_effect = lambda **kw: (self.threads.append(kw) or mock.Mock())
        for p in (p1, p2, p3, p4, p5):
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        for p in self.tmp.iterdir():
            p.unlink()
        self.tmp.rmdir()


class DedupTests(_Base):
    def test_create_modify_modify_scans_once(self):
        """EICAR 落盘 → create + modify×2 → _inspect 只跑 1 次，finding/detection 各 1 条。"""
        f = self.tmp / "eicar.com"
        f.write_bytes(EICAR)
        st = os.lstat(f)
        events = [{"path": str(f), "event": "create"}, {"path": str(f), "event": "modify"}, {"path": str(f), "event": "modify"}]
        hit = server._engine._finding(str(f), st, "ab" * 32, "clamav", "ClamAV 检出：Eicar", "high")
        with mock.patch.object(server._engine, "_inspect", return_value=hit) as insp:
            n = server._scan_watch_batch(events)
        self.assertEqual(n, 1)
        self.assertEqual(insp.call_count, 1)
        self.assertEqual([h for h in self.hist if h.get("kind") == "finding"], [{"kind": "finding", "mode": "realtime", **hit}])
        self.assertEqual(self.dets, [hit])

    def test_different_files_all_scanned_in_order(self):
        a, b, c = (self.tmp / n for n in ("a.txt", "b.txt", "c.txt"))
        for x in (a, b, c):
            x.write_text("x")
        events = [{"path": str(a)}, {"path": str(b)}, {"path": str(a)}, {"path": str(c)}]
        with mock.patch.object(server._engine, "_inspect", return_value=None) as insp:
            n = server._scan_watch_batch(events)
        self.assertEqual(n, 3)
        self.assertEqual([c.args[0] for c in insp.call_args_list], [str(a), str(b), str(c)])

    def test_same_path_rewritten_between_events_is_scanned_twice(self):
        """身份 = path+size+mtime_ns+ino+dev。两次事件 lstat 到不同内容 → 身份变了 → 必须再扫。
        同批内所有事件都是在 drain 时统一 lstat 的，所以这里用两次不同 stat 结果模拟
        「第一事件后文件被改写，第二事件才到」；真实场景是跨 2s 周期的两个批次。"""
        f = self.tmp / "a.txt"
        f.write_bytes(b"first")
        st0 = os.lstat(f)
        f.write_bytes(b"second-version-longer")
        st1 = os.lstat(f)
        self.assertNotEqual((st0.st_size, st0.st_mtime_ns), (st1.st_size, st1.st_mtime_ns))
        real_lstat = os.lstat
        seq = iter([st0, st1])

        def fake_lstat(p, **kw):
            return next(seq) if p == str(f) else real_lstat(p, **kw)

        with mock.patch.object(server.os, "lstat", side_effect=fake_lstat), \
             mock.patch.object(server._engine, "_inspect", return_value=None) as insp:
            n = server._scan_watch_batch([{"path": str(f)}, {"path": str(f)}])
        self.assertEqual(n, 2)
        self.assertEqual(insp.call_count, 2)

    def test_dedupe_key_is_full_identity_not_path(self):
        f = self.tmp / "a.txt"
        f.write_text("same")
        st = os.lstat(f)
        self.assertEqual(server._dedupe_watch_events([{"path": str(f)}] * 5), [(str(f), st)] * 1)
        self.assertEqual(len(server._dedupe_watch_events([{"path": str(f)}] * 5)), 1)
        # 不存在 / 非 file / 空 path 的事件被丢弃，不抛
        self.assertEqual(server._dedupe_watch_events([{"path": ""}, {"path": str(self.tmp / "nope")}, {"path": str(self.tmp)}, {}]), [])

    def test_counter_is_per_batch_not_class_level(self):
        """_NullCtl 之前是类属性计数器，跨批累积；现在每批新建实例。"""
        a = server._NullCtl({"use_av": True})
        a.av_errors += 3
        b = server._NullCtl({"use_av": True})
        self.assertEqual(b.av_errors, 0)
        self.assertEqual(a.opts, {"use_av": True})


class AvUnavailableTests(_Base):
    def test_clamd_down_counts_av_errors_and_emits_one_event_per_batch(self):
        """clamd 不在 → 每个文件 av_errors+1（engine 层），每批 history 恰好 1 条 av_unavailable。
        4.2.36 起「clamd 不在」由 scan_file 返回 unavailable 模拟（connect 拒），不再是 ping 失败。"""
        f1, f2 = self.tmp / "a.txt", self.tmp / "b.txt"
        f1.write_text("x")
        f2.write_text("y")
        # 走真实 _inspect：验证 engine 层在 connect 拒时计数（不再静默）
        with _clamd() as clamd:
            clamd.available.return_value = True
            clamd.ping.return_value = False   # server:1089 的唤醒判定仍用 ping（每批一次，不是每文件）
            clamd.scan_file.return_value = ("unavailable", "clamd 未运行")
            n = server._scan_watch_batch([{"path": str(f1)}, {"path": str(f2)}])
        self.assertEqual(n, 2)
        av = [h for h in self.hist if h.get("kind") == "av_unavailable"]
        self.assertEqual(len(av), 1)
        self.assertEqual(av[0]["files"], 2)
        self.assertEqual(av[0]["av_errors"], 2)
        self.assertEqual(len(self.threads), 1, "clamd 掉线时应触发一次后台拉起")

    def test_clamd_up_emits_no_av_unavailable(self):
        f = self.tmp / "clean.txt"
        f.write_text("clean")
        with _clamd() as clamd:
            clamd.ping.return_value = True
            clamd.scan_file.return_value = ("clean", "")
            server._scan_watch_batch([{"path": str(f)}])
        self.assertEqual([h for h in self.hist if h.get("kind") == "av_unavailable"], [])

    def test_engine_disabled_is_not_an_error(self):
        """管理员关掉 AV 引擎是明确意图，不算 unavailable。"""
        f = self.tmp / "a.txt"
        f.write_text("x")
        with mock.patch.object(server, "settings", return_value={"engine_av": False, "engine_yara": False}), \
             _clamd() as clamd:
            clamd.ping.return_value = False
            server._scan_watch_batch([{"path": str(f)}])
        self.assertEqual([h for h in self.hist if h.get("kind") == "av_unavailable"], [])
        clamd.ping.assert_not_called()

    def test_engine_av_unavailable_flag_suppresses_event(self):
        """引擎层已把 AV 标成不可用（启动时探测失败）→ 不重复刷 av_unavailable。"""
        f = self.tmp / "a.txt"
        f.write_text("x")
        with mock.patch.object(server._engine, "av_unavailable", True), \
             _clamd() as clamd:
            clamd.ping.return_value = False
            clamd.scan_file.return_value = ("unavailable", "clamd 未运行")
            server._scan_watch_batch([{"path": str(f)}])
        self.assertEqual([h for h in self.hist if h.get("kind") == "av_unavailable"], [])


class AvWakeTests(_Base):
    """真机发现（4.0.9）：ensure_av 只在手动扫描前调；升级/重启后或 idle 停掉后，
    实时监控永久退化到 YARA-only，直到有人手动点一次扫描。现在 _scan_watch_batch 按需后台拉起。"""

    def setUp(self):
        super().setUp()
        server._av_waking[0] = False

    def _wait(self):
        for kw in self.threads:
            kw["target"]()

    def test_clamd_down_triggers_background_wake(self):
        f = self.tmp / "a.txt"
        f.write_text("x")
        with _clamd() as clamd:
            clamd.available.return_value = True
            clamd.ping.return_value = False                          # 每批一次的唤醒判定
            clamd.scan_file.return_value = ("unavailable", "clamd 未运行")   # 每文件：connect 拒
            server._scan_watch_batch([{"path": str(f)}])
        self.assertEqual(len(self.threads), 1)
        self.assertEqual(self.threads[0]["name"], "av-wake")
        self.assertTrue(self.threads[0]["daemon"])
        # 本批不阻塞：connect 拒仍然记 av_unavailable，下一批才用得上 clamd
        self.assertEqual(len([h for h in self.hist if h.get("kind") == "av_unavailable"]), 1)

    def test_wake_success_touches_av_and_no_error_event(self):
        server._av_waking[0] = True
        with mock.patch.object(server, "touch_av") as t, \
             mock.patch.object(server._engine, "ensure_av", return_value=(True, "")):
            server._ensure_av_async()  # 已在拉起中 → 不重复开线程
            self.assertEqual(len(self.threads), 0)
            server._av_waking[0] = False
            server._ensure_av_async()
            self._wait()
        t.assert_called_once()
        self.assertEqual([h for h in self.hist if h.get("kind") == "av_start_failed"], [])
        self.assertFalse(server._av_waking[0])

    def test_wake_failure_emits_event_and_releases_flag(self):
        with mock.patch.object(server._engine, "ensure_av", return_value=(False, "ClamAV 启动失败：xxx")):
            server._ensure_av_async()
            self._wait()
        self.assertEqual(self.hist, [{"kind": "av_start_failed", "mode": "realtime", "error": "ClamAV 启动失败：xxx"}])
        self.assertFalse(server._av_waking[0])

    def test_wake_exception_is_contained(self):
        with mock.patch.object(server._engine, "ensure_av", side_effect=OSError("nope")):
            server._ensure_av_async()
            self._wait()
        self.assertEqual(self.hist[0]["kind"], "av_start_failed")
        self.assertIn("OSError", self.hist[0]["error"])
        self.assertFalse(server._av_waking[0])

    def test_no_wake_when_clamd_up_or_av_disabled_or_flagged_or_missing(self):
        f = self.tmp / "a.txt"
        f.write_text("x")
        # (ping, use_av, av_unavailable 已标, available)
        for ping, use_av, flagged, avail in ((True, True, "", True), (False, False, "", True), (False, True, "X", True), (False, True, "", False)):
            self.threads.clear()
            with mock.patch.object(server, "settings", return_value={"engine_av": use_av, "engine_yara": False}), \
                 mock.patch.object(server._engine, "av_unavailable", flagged), \
                 _clamd() as clamd:
                clamd.available.return_value = avail
                clamd.ping.return_value = ping
                server._scan_watch_batch([{"path": str(f)}])
            self.assertEqual(self.threads, [], (ping, use_av, flagged, avail))


if __name__ == "__main__":
    unittest.main()
