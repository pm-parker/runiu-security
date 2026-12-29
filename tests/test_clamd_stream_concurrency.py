"""StreamConcurrency 自适应：按 CPU/内存算 INSTREAM 并发线程数，写进 clamd.conf。"""
import os
import sys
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
            conf, _ = clamd._write_conf()
        with open(conf, encoding="utf-8") as f:
            text = f.read()
        self.assertIn("StreamConcurrency 3\n", text)
        # 相邻键顺序稳定，方便日后 diff
        self.assertIn("StreamMaxLength 400M\nStreamConcurrency 3\nConcurrentDatabaseReload no\n", text)


if __name__ == "__main__":
    unittest.main()
