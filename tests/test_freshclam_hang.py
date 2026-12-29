#!/usr/bin/env python3
"""P6：freshclam 病毒库更新挂起时 timeout 形同虚设。

盘点核实：fnos_api/yr/kvrt 的 subprocess 都有超时；唯一漏洞在 clamd.update()——
超时检查写在 `for line in p.stdout` 循环体内，freshclam 网络挂起时一个字都不吐，
循环卡在 readline 上永远走不到检查（timeout=900 名存实亡，真机一次更新卡 40 分钟）。

修复：reader 线程逐行读 + 主线程 p.wait(timeout)，到点 kill。用真实子进程验证。
"""
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(os.path.dirname(HERE), "fpk", "app")
sys.path.insert(0, APP)
_CACHE = os.environ.get("DEFEND_TEST_CACHE") or tempfile.mkdtemp(prefix="runiu-p6-")
os.environ.setdefault("DEFEND_DATA_DIR", tempfile.mkdtemp(prefix="runiu-p6-data-", dir=_CACHE))

import clamd  # noqa: E402


def _fake_freshclam(body):
    """造一个假 freshclam（sh 脚本），body 是脚本正文。返回路径。"""
    d = tempfile.mkdtemp(prefix="fc-", dir=_CACHE)
    p = os.path.join(d, "freshclam")
    with open(p, "w") as f:
        f.write("#!/bin/sh\n" + body)
    os.chmod(p, 0o755)
    return p


def _run(fake, timeout, on_log=None):
    with mock.patch.object(clamd, "available", return_value=True), \
         mock.patch.object(clamd, "_write_conf", return_value=(None, "/dev/null", False)), \
         mock.patch.object(clamd, "CAV_DIR", os.path.dirname(fake)), \
         mock.patch.object(clamd, "DB_DIR", tempfile.gettempdir()), \
         mock.patch.object(clamd, "RUN_DIR", tempfile.gettempdir()), \
         mock.patch.object(clamd, "ENV", dict(os.environ)):
        return clamd.update(on_log=on_log, timeout=timeout)


class HangTimeout(unittest.TestCase):
    def test_silent_hang_is_killed_at_timeout(self):
        """修前：不输出任何行 → readline 阻塞 → 永不超时。修后：wait(timeout) 到点 kill。"""
        fake = _fake_freshclam("exec sleep 60\n")
        t0 = time.time()
        ok, out = _run(fake, timeout=1)
        self.assertFalse(ok)
        self.assertLess(time.time() - t0, 10, "1s 超时必须按时返回，不能等 sleep 60")
        self.assertIn("超时", out["error"])

    def test_partial_output_then_hang_also_times_out(self):
        """吐几行后挂住（下载到一半断网的典型形态）：已输出的日志要保留，仍要按时超时。"""
        fake = _fake_freshclam("echo 'daily.cld updated (version: 28211 -> 28215, sigs: 1 -> 2, f-level: 90 -> 90)'\necho 'bytecode.cvd is up to date (version: 1)'\nexec sleep 60\n")
        ok, out = _run(fake, timeout=1)
        self.assertFalse(ok)
        self.assertIn("超时", out["error"])
        self.assertTrue(any("daily.cld updated" in l for l in out["log"]), "超时前的日志不能丢")

    def test_normal_run_parses_log(self):
        fake = _fake_freshclam(
            "echo 'ClamAV update process started at Thu Dec 18 10:00:00 2026'\n"
            "echo 'daily.cld updated (version: 28211 -> 28215, sigs: 355834 -> 356001, f-level: 90 -> 90)'\n"
            "echo 'main.cvd is up to date (version: 63, sigs: 3390, f-level: 90)'\n"
            "echo 'foxhole_all.ndb updated (version: custom database, sigs: 101)'\n"
            "echo 'Database updated (34567 signatures) from db.cn.clamav.net'\n"
            "exit 0\n")
        seen = []
        ok, out = _run(fake, timeout=10, on_log=seen.append)
        self.assertTrue(ok)
        self.assertEqual(out["changed"], 2)
        self.assertEqual(out["dbs"]["daily"], {"from": 28211, "to": 28215, "changed": True})
        self.assertEqual(out["dbs"]["main"], {"from": 63, "to": 63, "changed": False})
        self.assertEqual(out["dbs"]["thirdparty"]["foxhole_all"], {"changed": True, "sigs": 101})
        self.assertFalse(out["latest"])
        self.assertEqual(len(seen), 5, "on_log 回调每行都要收到（UI 实时日志）")

    def test_all_uptodate_is_latest(self):
        fake = _fake_freshclam("echo 'daily.cld is up to date (version: 28215)'\nexit 0\n")
        ok, out = _run(fake, timeout=10)
        self.assertTrue(ok)
        self.assertTrue(out["latest"])
        self.assertEqual(out["changed"], 0)

    def test_nonzero_rc_is_failure(self):
        fake = _fake_freshclam("echo 'ERROR: download daily.cvd failed (403)'\nexit 1\n")
        ok, out = _run(fake, timeout=10)
        self.assertFalse(ok)
        self.assertEqual(out["rc"], 1)

    def test_on_log_exception_does_not_break_reader(self):
        fake = _fake_freshclam("echo a\necho b\necho c\nexit 0\n")
        ok, out = _run(fake, timeout=10, on_log=mock.Mock(side_effect=[None, RuntimeError("ui gone"), None]))
        self.assertTrue(ok)
        self.assertEqual(out["log"], ["a", "b", "c"], "回调抛异常不能中断读线程")

    def test_child_holding_pipe_does_not_block(self):
        """freshclam 退出但孙进程仍持有 stdout（管道不关）：不能卡在 reader.join。"""
        fake = _fake_freshclam("( sleep 30 & )\nexit 0\n")
        t0 = time.time()
        ok, out = _run(fake, timeout=10)
        self.assertTrue(ok)
        self.assertLess(time.time() - t0, 45, "孙进程持管道也不能无限等（join 30s 上限）")


class ParseOnly(unittest.TestCase):
    def test_parse_empty(self):
        out = clamd._parse_update_log([], 0)
        self.assertEqual((out["changed"], out["dbs"], out["latest"]), (0, {}, True))

    def test_parse_keeps_last_30(self):
        lines = ["line %d" % i for i in range(100)]
        self.assertEqual(clamd._parse_update_log(lines, 0)["log"], lines[-30:])


if __name__ == "__main__":
    unittest.main()
