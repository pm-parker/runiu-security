"""StreamConcurrency 自适应：按 CPU/内存算 INSTREAM 并发线程数，写进 clamd.conf。"""
import contextlib
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fpk" / "app"))
import clamd  # noqa: E402


class StreamConcurrencyCalc(unittest.TestCase):
    def _with(self, cpu, mem_available_kb=None, affinity=True):
        patches = []
        if affinity:
            patches.append(mock.patch.object(os, "sched_getaffinity", return_value=set(range(cpu))))
        else:
            patches.append(mock.patch.object(os, "sched_getaffinity", side_effect=AttributeError))
        patches.append(mock.patch.object(os, "cpu_count", return_value=cpu))
        meminfo = "MemTotal:       %d kB\nMemAvailable:  %d kB\n" % ((mem_available_kb or 0) + 1, mem_available_kb or 0)
        patches.append(mock.patch("builtins.open", mock.mock_open(read_data=meminfo)))
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def test_cpu_capped_at_4(self):
        self._with(cpu=16, mem_available_kb=64 * 1024 * 1024)
        self.assertEqual(clamd._stream_concurrency(), 4)

    def test_2_core_box_gets_2(self):
        self._with(cpu=2, mem_available_kb=3 * 1024 * 1024)
        self.assertEqual(clamd._stream_concurrency(), 2)

    def test_memory_floor_limits_below_cpu(self):
        # 8 核但只剩 500M 可用 → 2 个线程
        self._with(cpu=8, mem_available_kb=500 * 1024)
        self.assertEqual(clamd._stream_concurrency(), 2)

    def test_tiny_memory_stays_at_1(self):
        self._with(cpu=8, mem_available_kb=100 * 1024)
        self.assertEqual(clamd._stream_concurrency(), 1)

    def test_no_affinity_falls_back_to_cpu_count(self):
        self._with(cpu=3, mem_available_kb=8 * 1024 * 1024, affinity=False)
        self.assertEqual(clamd._stream_concurrency(), 3)

    def test_unreadable_meminfo_keeps_cpu_answer(self):
        patches = [
            mock.patch.object(os, "sched_getaffinity", return_value=set(range(3))),
            mock.patch("builtins.open", side_effect=OSError("no /proc/meminfo")),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.assertEqual(clamd._stream_concurrency(), 3)

    def test_single_cpu_clamps_to_1(self):
        self._with(cpu=1, mem_available_kb=8 * 1024 * 1024)
        self.assertEqual(clamd._stream_concurrency(), 1)


class StreamConcurrencyInConf(unittest.TestCase):
    def test_line_present_with_computed_value(self):
        with mock.patch.object(clamd, "_stream_concurrency", return_value=3), \
             mock.patch.object(clamd, "_settings_loader", None), \
             mock.patch.object(clamd, "_current_user", return_value="u"), \
             mock.patch.object(clamd, "thirdparty_selected", return_value=[]):
            conf, _, _ = clamd._write_conf()
        with open(conf, encoding="utf-8") as f:
            text = f.read()
        self.assertIn("StreamConcurrency 3\n", text)
        # 相邻键顺序稳定，方便日后 diff
        self.assertIn("StreamMaxLength 400M\nStreamConcurrency 3\nConcurrentDatabaseReload no\n", text)


@contextlib.contextmanager
def _conf_env(run_dir):
    """_write_conf() 的环境补丁。reconfigure() 内部也会调 _write_conf()，比对双方必须是同一环境。
    run_dir 由调用方（TestCase.setUp）创建并负责清理：_write() 返回后测试体还要读/改配置文件，不能在这里 rmtree。"""
    with mock.patch.object(clamd, "_settings_loader", None), \
         mock.patch.object(clamd, "_current_user", return_value="u"), \
         mock.patch.object(clamd, "thirdparty_selected", return_value=[]), \
         mock.patch.object(clamd, "RUN_DIR", run_dir), \
         mock.patch.object(clamd, "DB_DIR", run_dir), \
         mock.patch.object(clamd, "TMP_DIR", run_dir):
        yield


class ConfFreshness(unittest.TestCase):
    """升级后 server 重启但 clamd 是独立进程不会跟着死 → 新配置必须能被存活 clamd 吃到。"""

    def setUp(self):
        self.run_dir = tempfile.mkdtemp(prefix="runiu-conf-test-")
        self.addCleanup(shutil.rmtree, self.run_dir, ignore_errors=True)

    def _env(self):
        return _conf_env(self.run_dir)

    def _write(self):
        with self._env():
            return clamd._write_conf()

    def test_unchanged_conf_reports_same_and_skips_write(self):
        conf, fresh, same = self._write()
        self.assertFalse(same)  # 首次：文件不存在 → 写了 → 不是 same
        mtime = os.stat(conf).st_mtime_ns
        _, _, same2 = self._write()
        self.assertTrue(same2)
        self.assertEqual(os.stat(conf).st_mtime_ns, mtime, "内容未变不应重写")

    def test_changed_conf_reports_not_same(self):
        conf, _, _ = self._write()
        with open(conf, "a", encoding="utf-8") as f:
            f.write("# drifted\n")
        _, _, same = self._write()
        self.assertFalse(same)

    def test_reconfigure_only_if_changed_skips_restart_when_same(self):
        self._write()
        with self._env(), mock.patch.object(clamd, "ping", return_value=True), \
             mock.patch.object(clamd, "stop") as stop, \
             mock.patch.object(clamd, "start", return_value=(True, "ok")) as start:
            ok, msg = clamd.reconfigure(only_if_changed=True)
        self.assertTrue(ok)
        self.assertEqual(msg, "配置未变")
        stop.assert_not_called()
        start.assert_not_called()

    def test_reconfigure_restarts_when_drifted(self):
        conf, _, _ = self._write()
        with open(conf, "a", encoding="utf-8") as f:
            f.write("# drifted\n")
        with self._env(), mock.patch.object(clamd, "ping", return_value=True), \
             mock.patch.object(clamd, "stop") as stop, \
             mock.patch.object(clamd, "start", return_value=(True, "ok")) as start:
            ok, _ = clamd.reconfigure(only_if_changed=True)
        self.assertTrue(ok)
        stop.assert_called_once()
        start.assert_called_once()

    def test_reconfigure_unconditional_always_restarts(self):
        self._write()
        with self._env(), mock.patch.object(clamd, "ping", return_value=True), \
             mock.patch.object(clamd, "stop") as stop, \
             mock.patch.object(clamd, "start", return_value=(True, "ok")):
            clamd.reconfigure()
        stop.assert_called_once()


class EnsureAvUsesReconfigure(unittest.TestCase):
    """engine.ensure_av 对存活 clamd 必须走 reconfigure(only_if_changed)，不能 ping→True 直接返回。"""

    def test_live_clamd_gets_reconfigure(self):
        import engine
        e = engine.Engine.__new__(engine.Engine)
        with mock.patch.object(engine.clamd, "available", return_value=True), \
             mock.patch.object(engine.clamd, "ensure_db_seed"), \
             mock.patch.object(engine.clamd, "db_ready", return_value=True), \
             mock.patch.object(engine.clamd, "ping", return_value=True), \
             mock.patch.object(engine.clamd, "reconfigure", return_value=(True, "配置未变")) as rec, \
             mock.patch.object(engine.clamd, "start") as start:
            ok, why = e.ensure_av()
        self.assertTrue(ok)
        self.assertEqual(e.av_unavailable, "")
        rec.assert_called_once_with(only_if_changed=True)
        start.assert_not_called()


if __name__ == "__main__":
    unittest.main()
