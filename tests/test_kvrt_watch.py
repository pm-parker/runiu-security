"""落地监控 · 卡巴斯基异步补扫（PR-B，用户 m05936 确认「落地监控，这个可以接受」）。

背景：KVRT 每次启动 ~15s 固定开销（解包 + 加载病毒库），实测 501 个 4KB 文件扫描 1s、总耗时 17s，
不能在 2s 周期的 drain 线程里同步跑。设计：
- drain 批次里 ClamAV/YARA 未命中的文件进 _kvrt_watch_pending 队列；命中的不进（已告警，不重复）
- 独立线程 _kvrt_watch_round：按父目录分组 → 同目录 > KVRT_WATCH_MAX_DIR 的大目录不扫、记 kvrt_watch_skipped
  → engine_kvrt.scan_paths → Engine.kvrt_findings_for（与全盘扫描同一裁决路径）→ _publish_watch_findings
- 开关关着 / 引擎未部署 → 不入队（_scan_watch_batch 只在 use_kvrt 时调 enqueue）；中途关掉 → 丢队列不记 skipped
- 补扫命中走 _record_monitor_detection（与同步检出同表，可隔离 / 恢复）
- watcher_status() 暴露 kvrt 补扫状态（queued / running / last_hits / last_skipped / max_dir）
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_CACHE = os.path.expanduser("~/.cache")
os.makedirs(_CACHE, exist_ok=True)
os.environ.setdefault("TRIM_APPDEST", tempfile.mkdtemp(prefix="kwatch-app-", dir=_CACHE))
os.environ.setdefault("TRIM_PKGVAR", tempfile.mkdtemp(prefix="kwatch-var-", dir=_CACHE))
os.environ.setdefault("DEFEND_SOCKET", os.path.join(os.environ["TRIM_PKGVAR"], "app.sock"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fpk" / "app"))

import server  # noqa: E402

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="kwatch-", dir=_CACHE))
        self.eicar = self.tmp / "eicar.com"
        self.eicar.write_bytes(EICAR)
        self.clean = self.tmp / "clean.txt"
        self.clean.write_text("clean")
        server._kvrt_watch_pending.clear()
        server._kvrt_watch_state.update({"running": False, "last_hits": 0, "last_error": "", "last_dirs": 0,
                                         "last_skipped": 0, "queued": 0})
        server._findings.clear()
        self.hist = []
        self.recorded = []
        self._hist = mock.patch.object(server, "_append_history", side_effect=self.hist.append)
        self._dets = mock.patch.object(server._dets, "record", side_effect=lambda hit, **kw: self.recorded.append(hit) or {"id": "d%d" % len(self.recorded)})
        self._hist.start()
        self._dets.start()

    def tearDown(self):
        self._hist.stop()
        self._dets.stop()
        server._kvrt_watch_pending.clear()
        for p in self.tmp.iterdir():
            p.unlink()
        self.tmp.rmdir()

    def _settings(self, **kw):
        base = {"engine_kvrt": True, "engine_av": True, "engine_yara": True, "watch_enabled": True, "realtime_protect": True}
        base.update(kw)
        return mock.patch.object(server, "settings", return_value=base)


class EnqueueTests(_Base):
    def test_enqueue_skips_already_hit_paths(self):
        files = [(str(self.eicar), os.lstat(self.eicar)), (str(self.clean), os.lstat(self.clean))]
        n = server._kvrt_watch_enqueue(files, {str(self.eicar)})
        self.assertEqual(n, 1)
        self.assertEqual(list(server._kvrt_watch_pending), [str(self.clean)])
        self.assertTrue(server._kvrt_watch_wake.is_set())
        self.assertEqual(server._kvrt_watch_state["queued"], 1)

    def test_enqueue_empty_when_all_hit(self):
        server._kvrt_watch_wake.clear()
        files = [(str(self.eicar), os.lstat(self.eicar))]
        self.assertEqual(server._kvrt_watch_enqueue(files, {str(self.eicar)}), 0)
        self.assertFalse(server._kvrt_watch_pending)
        self.assertFalse(server._kvrt_watch_wake.is_set())

    def test_take_groups_by_parent_dir(self):
        sub = self.tmp / "sub"
        sub.mkdir()
        f2 = sub / "x.bin"
        f2.write_bytes(b"x")
        files = [(str(self.eicar), os.lstat(self.eicar)), (str(f2), os.lstat(f2))]
        server._kvrt_watch_enqueue(files, set())
        by_dir = server._kvrt_watch_take()
        self.assertEqual(set(by_dir), {str(self.tmp), str(sub)})
        self.assertEqual(list(by_dir[str(self.tmp)]), [str(self.eicar)])
        self.assertEqual(server._kvrt_watch_state["queued"], 0)
        f2.unlink()
        sub.rmdir()


class RoundTests(_Base):
    def _finding(self, p, name):
        return server._engine._finding(p, os.lstat(p), "ab" * 32, "kvrt", "卡巴斯基检出：" + name, "high")

    def test_round_publishes_kvrt_hits_through_same_path(self):
        """KVRT 补扫命中 → _findings / history(finding, realtime) / _record_monitor_detection 三处都登记。"""
        server._kvrt_watch_enqueue([(str(self.eicar), os.lstat(self.eicar))], set())
        hit = self._finding(str(self.eicar), "EICAR-Test-File")
        with self._settings(), mock.patch.object(server, "_kvrt_usable", return_value=True), \
             mock.patch.object(server.engine_kvrt, "scan_paths", return_value=({str(self.eicar): {"name": "EICAR-Test-File", "sev": "high"}}, "")) as sp, \
             mock.patch.object(server._engine, "kvrt_findings_for", return_value=[hit]) as kff:
            server._kvrt_watch_round()
        sp.assert_called_once()
        self.assertEqual(sp.call_args.args[0], [str(self.eicar)])
        kff.assert_called_once()
        self.assertEqual(kff.call_args.args[2], {str(self.eicar): os.lstat(str(self.eicar))})
        self.assertEqual(server._findings[0]["path"], str(self.eicar))
        self.assertEqual(server._findings[0]["source"], "realtime")
        findings = [h for h in self.hist if h.get("kind") == "finding"]
        self.assertEqual([f["path"] for f in findings], [str(self.eicar)])
        self.assertEqual(findings[0]["mode"], "realtime")
        self.assertEqual(self.recorded, [hit])
        self.assertEqual(server._kvrt_watch_state["last_hits"], 1)
        self.assertFalse(server._kvrt_watch_state["running"])
        self.assertEqual(server._kvrt_watch_state["last_error"], "")

    def test_round_skips_big_dir_and_records_event(self):
        """同目录 > KVRT_WATCH_MAX_DIR → 该目录不进 scan_paths，记 kvrt_watch_skipped（含路径样本）。"""
        big = self.tmp / "big"
        big.mkdir()
        files = []
        for i in range(3):
            f = big / ("f%d" % i)
            f.write_bytes(b"a")
            files.append((str(f), os.lstat(f)))
        small = self.tmp / "small"
        small.mkdir()
        sf = small / "ok.txt"
        sf.write_bytes(b"ok")
        files.append((str(sf), os.lstat(sf)))
        server._kvrt_watch_enqueue(files, set())
        with self._settings(), mock.patch.object(server, "_kvrt_usable", return_value=True), mock.patch.object(server, "KVRT_WATCH_MAX_DIR", 2), \
             mock.patch.object(server.engine_kvrt, "scan_paths", return_value=({}, "")) as sp:
            server._kvrt_watch_round()
        self.assertEqual(sp.call_args.args[0], [str(sf)])
        self.assertEqual(server._kvrt_watch_state["last_skipped"], 1)
        self.assertEqual(server._kvrt_watch_state["last_skipped_files"], 3)
        self.assertEqual(server._kvrt_watch_state["last_dirs"], 1)
        ev = [h for h in self.hist if h.get("kind") == "kvrt_watch_skipped"]
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0]["paths"], [str(big)])
        self.assertEqual(ev[0]["files"], 3)
        self.assertEqual(ev[0]["limit"], 2)
        for f in big.iterdir():
            f.unlink()
        big.rmdir()
        sf.unlink()
        small.rmdir()

    def test_round_drops_queue_when_kvrt_turned_off_midway(self):
        """入队后用户关掉卡巴斯基：队列清空、不调 scan_paths、不记 skipped。"""
        server._kvrt_watch_enqueue([(str(self.clean), os.lstat(self.clean))], set())
        with self._settings(engine_kvrt=False), mock.patch.object(server, "_kvrt_usable", return_value=False), mock.patch.object(server.engine_kvrt, "scan_paths") as sp:
            server._kvrt_watch_round()
        sp.assert_not_called()
        self.assertFalse(server._kvrt_watch_pending)
        self.assertEqual([h for h in self.hist if h.get("kind") == "kvrt_watch_skipped"], [])

    def test_round_engine_error_is_contained(self):
        """scan_paths 抛异常：收敛进 last_error + history，不抛出，running 复位。"""
        server._kvrt_watch_enqueue([(str(self.clean), os.lstat(self.clean))], set())
        with self._settings(), mock.patch.object(server, "_kvrt_usable", return_value=True), \
             mock.patch.object(server.engine_kvrt, "scan_paths", side_effect=RuntimeError("boom")):
            server._kvrt_watch_round()
        self.assertIn("boom", server._kvrt_watch_state["last_error"])
        self.assertFalse(server._kvrt_watch_state["running"])
        self.assertEqual(len([h for h in self.hist if h.get("kind") == "kvrt_watch_error"]), 1)

    def test_round_records_engine_level_err_string(self):
        """scan_paths 返回 (hits={}, err=...)：err 记进 last_error，不写 kvrt_watch_error（那是异常用的）。"""
        server._kvrt_watch_enqueue([(str(self.clean), os.lstat(self.clean))], set())
        with self._settings(), mock.patch.object(server, "_kvrt_usable", return_value=True), \
             mock.patch.object(server.engine_kvrt, "scan_paths", return_value=({}, "卡巴斯基引擎在扫描中被移除")), \
             mock.patch.object(server._engine, "kvrt_findings_for", return_value=[]):
            server._kvrt_watch_round()
        self.assertEqual(server._kvrt_watch_state["last_error"], "卡巴斯基引擎在扫描中被移除")
        self.assertEqual([h for h in self.hist if h.get("kind") == "kvrt_watch_error"], [])


class ScanWatchBatchIntegrationTests(_Base):
    def test_batch_enqueues_unhit_files_only_when_use_kvrt(self):
        """_scan_watch_batch：use_kvrt=True 才入队，且只入未命中的。"""
        hit = server._engine._finding(str(self.eicar), os.lstat(self.eicar), "ab" * 32, "clamav", "ClamAV 检出：Eicar-Test-Signature", "high")

        def fake_inspect(p, st, bucket, opts, ctl):
            if p == str(self.eicar):
                ctl._yara_pending.append((p, st, hit))
                return hit
            ctl._yara_pending.append((p, st))
            return None

        events = [{"path": str(self.eicar), "event": "create", "ts": 1},
                  {"path": str(self.clean), "event": "create", "ts": 1}]
        with mock.patch.object(server._engine, "_inspect", side_effect=fake_inspect), \
             mock.patch.object(server._engine, "ensure_yara"), \
             mock.patch.object(server.engine_yara, "scan_batch", return_value=({}, "")), \
             mock.patch.object(server, "_kvrt_usable", return_value=True):
            server._scan_watch_batch(events)
        self.assertEqual(list(server._kvrt_watch_pending), [str(self.clean)])

        server._kvrt_watch_pending.clear()
        with mock.patch.object(server._engine, "_inspect", side_effect=fake_inspect), \
             mock.patch.object(server._engine, "ensure_yara"), \
             mock.patch.object(server.engine_yara, "scan_batch", return_value=({}, "")), \
             mock.patch.object(server, "_kvrt_usable", return_value=False):
            server._scan_watch_batch(events)
        self.assertFalse(server._kvrt_watch_pending)


class StatusTests(_Base):
    def test_watcher_status_exposes_kvrt_state(self):
        with self._settings(), \
             mock.patch.object(server, "_load_json", return_value=[]), \
             mock.patch.object(server, "_read_pid", return_value=0), \
             mock.patch.object(server, "_pid_alive", return_value=False):
            st = server.watcher_status()
        self.assertIn("kvrt", st)
        self.assertEqual(st["kvrt"]["max_dir"], server.KVRT_WATCH_MAX_DIR)
        for k in ("queued", "running", "last_hits", "last_error", "last_skipped", "rounds"):
            self.assertIn(k, st["kvrt"])


if __name__ == "__main__":
    unittest.main()
