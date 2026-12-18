#!/usr/bin/env python3
"""全盘扫描排除隔离区（用户 m07804 ①：隔离区要排除）。

真机 4.2.9 全盘 3035 文件：12 条 finding 全是隔离区里的 EICAR 残留（.runiu）被 KVRT / ClamAV 二次检出并登记为新检出。

根因：engine._enumerate 只按目录名跳过隔离区，且硬编码漏了 LEGACY 名「飞牛安全中心-隔离区」；.runiu 文件本身没有文件级过滤——
      旧名隔离区 / 用户手动挪出的 .runiu 都会被扫出。
修复：_SKIP_DIRNAMES 单一来源（含 quarantine.QUARANTINE_DIRNAMES）+ .runiu 文件级过滤（计 skipped，不算检出）。
"""
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(os.path.dirname(HERE), "fpk", "app")
sys.path.insert(0, APP)
_CACHE = os.environ.get("DEFEND_TEST_CACHE") or tempfile.mkdtemp(prefix="runiu-q-")
os.environ.setdefault("DEFEND_DATA_DIR", tempfile.mkdtemp(prefix="runiu-q-data-", dir=_CACHE))

import engine as eng  # noqa: E402
import quarantine  # noqa: E402
import server  # noqa: E402


def _mk(p, data=b"MZ"):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(data)


class EnumerateSkipsQuarantine(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="q-", dir=_CACHE)
        self.e = eng.Engine(self.root)
        self.keep = [
            os.path.join(self.root, "docs", "a.docx"),
            os.path.join(self.root, "bin", "b.exe"),
        ]
        for p in self.keep:
            _mk(p)
        # 隔离区：当前名 + 旧名 + 历史残留名
        self.quarantined = [
            os.path.join(self.root, "儒牛安全中心-隔离区", "sub", "x.exe.runiu"),
            os.path.join(self.root, "飞牛安全中心-隔离区", "y.docx.runiu"),
            os.path.join(self.root, ".runiu-quarantine", "z.runiu"),
        ]
        for p in self.quarantined:
            _mk(p)
        # 不在隔离区目录里的 .runiu（手动挪出 / 旧版路径）
        self.stray = os.path.join(self.root, "docs", "stray.exe.runiu")
        _mk(self.stray)
        # 快照 / 回收站
        self.system = [os.path.join(self.root, "#recycle", "r.exe"), os.path.join(self.root, ".snapshot", "s", "t.dll")]
        for p in self.system:
            _mk(p)

    def _enum(self):
        ctl = eng.Control([self.root], {}, None, None)
        out = self.e._enumerate(ctl, ctl.opts)
        return sorted(p for p, _ in out), ctl

    def test_quarantine_dirs_excluded_including_legacy_name(self):
        paths, _ = self._enum()
        for p in self.quarantined + self.system:
            self.assertNotIn(p, paths, p)
        self.assertEqual(paths, sorted(self.keep), "只留正常文件")

    def test_stray_runiu_file_excluded_and_counted(self):
        """手动挪出隔离区的 .runiu：目录过滤拦不住，必须文件级拦，且计入 skipped（进度总数对得上）。"""
        paths, ctl = self._enum()
        self.assertNotIn(self.stray, paths)
        # skipped = 3 个隔离区外的目录项不计（目录整体跳过不计数）+ 1 个 stray .runiu
        self.assertEqual(ctl.skipped, 1, "stray .runiu 计 1 次 skipped")

    def test_skip_dirnames_single_source(self):
        for d in quarantine.QUARANTINE_DIRNAMES:
            self.assertIn(d, eng._SKIP_DIRNAMES, "隔离区名单必须和 quarantine.py 一致：%s" % d)
        self.assertIn("飞牛安全中心-隔离区", eng._SKIP_DIRNAMES, "LEGACY 名之前被硬编码漏掉")
        self.assertNotIn("docs", eng._SKIP_DIRNAMES)

    def test_normal_runiu_suffix_without_quarantine_is_still_skipped(self):
        """任何 .runiu 都视为隔离文件（SUFFIX 是隔离契约），不依赖目录。"""
        p = os.path.join(self.root, "other.exe.runiu")
        _mk(p)
        paths, _ = self._enum()
        self.assertNotIn(p, paths)


class RecentFilesSkipsQuarantine(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="q2-", dir=_CACHE)
        now = server.time.time()
        self.targets = []
        for rel in ("a.exe", "儒牛安全中心-隔离区/x.exe.runiu", "飞牛安全中心-隔离区/y.runiu", "stray/b.exe.runiu", "z.exe"):
            p = os.path.join(self.root, rel)
            _mk(p)
            os.utime(p, (now - 10, now - 10))
            self.targets.append(p)

    def test_overflow_rescan_ignores_quarantine(self):
        files, _ = server._recent_files([self.root], 0)
        paths = sorted(p for p, _ in files)
        self.assertEqual(paths, sorted([self.targets[0], self.targets[4]]), "补扫只收正常文件，隔离区 + .runiu 全排除")


class RealQuarantineFlow(unittest.TestCase):
    """用真实 quarantine.put 隔离一个文件，再全盘扫：不能被当成新检出。"""

    def test_quarantined_file_not_enumerated(self):
        root = tempfile.mkdtemp(prefix="q3-", dir=_CACHE)
        data_dir = tempfile.mkdtemp(prefix="q3-data-", dir=_CACHE)
        victim = os.path.join(root, "mal", "bad.exe")
        _mk(victim, b"MZ" + b"\x00" * 32)
        import hashlib
        sha = hashlib.sha256(b"MZ" + b"\x00" * 32).hexdigest()
        # VA-01 契约：隔离必须带检出时的 sha256 做身份核对（防误伤同路径新文件）
        out = quarantine.quarantine(data_dir, victim, [root], expect={"sha256": sha})
        moved_to = out["qpath"]
        self.assertTrue(moved_to.endswith(quarantine.SUFFIX), moved_to)
        self.assertFalse(os.path.exists(victim))
        e = eng.Engine(root)
        ctl = eng.Control([root], {}, None, None)
        paths = [p for p, _ in e._enumerate(ctl, ctl.opts)]
        self.assertNotIn(moved_to, paths)
        self.assertNotIn(victim, paths)
        self.assertEqual(paths, [])
        # 同一文件在隔离区里也不能再被隔离一次（既有契约）
        with self.assertRaises(quarantine.QuarantineError) as cm:
            quarantine.quarantine(data_dir, moved_to, [root])
        self.assertEqual(cm.exception.code, "exists")


if __name__ == "__main__":
    unittest.main()
