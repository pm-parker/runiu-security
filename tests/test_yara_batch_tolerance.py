#!/usr/bin/env python3
"""S4（2026-12-18 盘点）：YARA 批处理 all-or-nothing —— 一个不可读文件废掉整批 2048 个。

yr 1.25.0 实测：单个文件 Permission denied / 不存在时 **rc 仍为 0**，stdout JSON 完整有效（其余文件全部已扫），
只在 stderr 多一行 `error: scanning "<p>": can not open ...` 或 `error: can't open ...`。
旧 collect_batch 看到 stderr 非字节就整批返回 "YARA-X 未确认完整扫描" → Engine 把整批 stable 全记 yara_failed。

本文件锁：
  1. _split_stderr_errors 只把「路径在送检集合内」的单文件错误识别为 failed，其余行（规则/IO/内部错误）归 other → 整批失败
  2. collect_batch 返回 3 元组 (hits, err, failed)；err 空时 failed 才有意义；failed 文件从 hits 剔除
  3. 真 yr + 包内 seed.yarc：1 个正常文件 + 1 个 chmod 000 → 正常文件 yara_checked=1、只有失败文件 yara_errors=1
  4. 非 stderr 类失败（launch 失败）语义不变：整批记失败
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(os.path.dirname(HERE), "fpk", "app")
sys.path.insert(0, APP)
_CACHE = os.environ.get("DEFEND_TEST_CACHE") or tempfile.mkdtemp(prefix="runiu-s4-")
os.environ.setdefault("DEFEND_DATA_DIR", tempfile.mkdtemp(prefix="runiu-s4-data-", dir=_CACHE))

import engine as eng  # noqa: E402
import engine_yara  # noqa: E402


REAL_YR = os.path.isfile(engine_yara.YR_BIN) and os.access(engine_yara.YR_BIN, os.X_OK)
REAL_RULES = os.path.isfile(engine_yara.SEED_YARC)


def _chmod000_supported():
    """root 下 chmod 000 不阻读（CAP_DAC_OVERRIDE），真 yr 用例无法复现 Permission denied。"""
    return os.geteuid() != 0


class SplitStderr(unittest.TestCase):
    def test_permission_denied_line_is_single_file_failure(self):
        paths = ["/a/ok.txt", "/a/priv/s.txt"]
        err = ('error: scanning "/a/priv/s.txt": can not open `/a/priv/s.txt`: Permission denied (os error 13)\n')
        failed, other = engine_yara._split_stderr_errors(err, paths)
        self.assertEqual(failed, {"/a/priv/s.txt"})
        self.assertEqual(other, [])

    def test_cant_open_line_is_single_file_failure(self):
        paths = ["/a/ok.txt", "/a/nope.txt"]
        err = "error: can't open `/a/nope.txt`: No such file or directory (os error 2)\n"
        failed, other = engine_yara._split_stderr_errors(err, paths)
        self.assertEqual(failed, {"/a/nope.txt"})
        self.assertEqual(other, [])

    def test_multiple_lines_mixed(self):
        paths = ["/a/ok.txt", "/a/p1", "/a/p2"]
        err = ('error: scanning "/a/p1": can not open `/a/p1`: Permission denied (os error 13)\n'
               "error: can't open `/a/p2`: No such file or directory (os error 2)\n")
        failed, other = engine_yara._split_stderr_errors(err, paths)
        self.assertEqual(failed, {"/a/p1", "/a/p2"})
        self.assertEqual(other, [])

    def test_path_not_in_sent_set_is_other_error(self):
        """stderr 报的路径不在本批送检集合 → 不能当单文件失败放过（可能是规则/内部错误引用了别的路径）。"""
        paths = ["/a/ok.txt"]
        err = "error: can't open `/etc/other`: No such file or directory (os error 2)\n"
        failed, other = engine_yara._split_stderr_errors(err, paths)
        self.assertEqual(failed, set())
        self.assertEqual(len(other), 1)

    def test_non_path_error_lines_are_other(self):
        paths = ["/a/ok.txt"]
        err = ("error: while loading rules: unexpected token\n"
               "thread 'main' panicked at lib.rs:1:1\n")
        failed, other = engine_yara._split_stderr_errors(err, paths)
        self.assertEqual(failed, set())
        self.assertEqual(len(other), 2)

    def test_empty_or_blank_stderr(self):
        for err in ("", "\n", "   \n"):
            self.assertEqual(engine_yara._split_stderr_errors(err, ["/a"]), (set(), []))

    def test_path_with_spaces_and_unicode(self):
        p = "/vol1/我的 目录/文件 1.txt"
        err = 'error: scanning "%s": can not open `%s`: Permission denied (os error 13)\n' % (p, p)
        failed, other = engine_yara._split_stderr_errors(err, [p])
        self.assertEqual(failed, {p})
        self.assertEqual(other, [])


class CollectBatchContract(unittest.TestCase):
    def test_scan_batch_returns_triple_on_launch_failure(self):
        with mock.patch.object(engine_yara, "launch_batch", return_value=(None, "nope")), \
             mock.patch.object(engine_yara, "collect_batch") as cb:
            self.assertEqual(engine_yara.scan_batch(["/a"]), ({}, "nope", set()))
        cb.assert_not_called()

    def test_scan_batch_triple_passthrough(self):
        with mock.patch.object(engine_yara, "launch_batch", return_value=(("J", None), "")), \
             mock.patch.object(engine_yara, "collect_batch", return_value=({"/a": []}, "", {"/b"})):
            self.assertEqual(engine_yara.scan_batch(["/a", "/b"]), ({"/a": []}, "", {"/b"}))


@unittest.skipUnless(REAL_YR and REAL_RULES and _chmod000_supported(),
                     "需要包内 yr 二进制 + seed.yarc，且非 root（root 绕过 chmod 000）")
class RealYrSingleFileFailure(unittest.TestCase):
    """真 yr：一批里混一个不可读文件，其余文件必须正常结算，只有那一个记 failed。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="s4-", dir=_CACHE)
        self.ok = os.path.join(self.tmp, "ok.txt")
        with open(self.ok, "wb") as f:
            f.write(b"ordinary text, no rule should match")
        self.priv_dir = os.path.join(self.tmp, "priv")
        os.mkdir(self.priv_dir)
        self.bad = os.path.join(self.priv_dir, "s.txt")
        with open(self.bad, "wb") as f:
            f.write(b"secret")
        os.chmod(self.bad, 0)
        # 让 rules_path()/db_ready() 指向包内 seed.yarc；launch_batch 以 data_dir() 为 cwd，必须存在
        self._p = [
            mock.patch.object(engine_yara, "rules_path", return_value=engine_yara.SEED_YARC),
            mock.patch.object(engine_yara, "db_ready", return_value=True),
            mock.patch.object(engine_yara, "data_dir", return_value=self.tmp),
        ]
        for p in self._p:
            p.start()

    def tearDown(self):
        for p in self._p:
            p.stop()
        try:
            os.chmod(self.bad, 0o644)
        except OSError:
            pass
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_collect_batch_keeps_clean_files_and_isolates_failure(self):
        paths = [self.ok, self.bad]
        job, err = engine_yara.launch_batch(paths)
        self.assertEqual(err, "", "launch 应成功：%s" % err)
        self.assertIsNotNone(job)
        hits, err, failed = engine_yara.collect_batch(job, paths)
        self.assertEqual(err, "", "单文件不可读不能升级为整批失败")
        self.assertEqual(failed, {self.bad})
        self.assertEqual(hits, {}, "ok.txt 不命中任何 seed 规则")

    def test_engine_settle_records_only_the_unreadable_file(self):
        e = eng.Engine(self.tmp)
        files = [(p, os.lstat(p)) for p in (self.ok, self.bad)]
        with mock.patch.object(e, "_enumerate", return_value=files), \
             mock.patch.object(e, "ensure_yara", return_value=(True, "")), \
             mock.patch.object(eng, "same_version", return_value=True), \
             mock.patch.object(eng, "verified_digest", return_value="0" * 64):
            ctl = eng.Control([self.tmp], {"use_av": False, "use_yara": True, "scan_cache": False}, None, None)
            e._run(ctl)
        snap = ctl.snapshot()
        self.assertIsNone(snap["error"], snap)
        self.assertEqual(snap["yara_checked"], 1, "ok.txt 必须正常结算")
        self.assertEqual(snap["yara_errors"], 1, "只有不可读文件记失败")
        self.assertEqual(snap["files"], 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
