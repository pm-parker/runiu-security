#!/usr/bin/env python3
"""隔离区目录属主权限位被飞牛 trimacl 清零 → 隔离静默失败 → 自愈。

真机 fnos-testbox 4.2.10 实测（用户重授权后）：
- `/vol1/1000/儒牛安全中心-隔离区/` 权限变成 `d------r-x`（属主 0 位、other r-x）
- server 以 runiu-security（目录属主）运行 → probe 写不进 → pick_root 抛 not_authorized
- 之前没有任何告警：用户点「隔离」直接失败，自动流程也不会重试
修复：pick_root 在 probe 失败后对属主为自己的目录 chmod u+rwx 一次再探测（只动属主位，保留 g/o）。
"""
import hashlib
import os
import stat
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(os.path.dirname(HERE), "fpk", "app")
sys.path.insert(0, APP)

import quarantine  # noqa: E402


def _mk(p, data=b"MZ"):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(data)


class SelfHealDir(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="qh-")
        self.root = os.path.join(self.d, "vol1")
        os.makedirs(self.root)
        self.qdir = os.path.join(self.root, quarantine.QUARANTINE_DIRNAME)
        os.makedirs(self.qdir)
        self.victim = os.path.join(self.root, "mal", "bad.exe")
        _mk(self.victim, b"MZ" + b"\x00" * 32)
        self.data = os.path.join(self.d, "data")
        os.makedirs(self.data)

    def tearDown(self):
        # 别把 0 权限目录留给别的测试 / tmp 清理
        for dp, dns, _ in os.walk(self.d):
            try:
                os.chmod(dp, 0o755)
            except OSError:
                pass

    def _strip_owner_bits(self):
        os.chmod(self.qdir, 0o005)   # d-----r-x：属主无任何位
        self.assertEqual(stat.S_IMODE(os.stat(self.qdir).st_mode), 0o005)

    def test_reproduces_real_failure_without_heal(self):
        """修前行为（直接 probe）：属主位被清 → writable False → not_authorized。"""
        self._strip_owner_bits()
        self.assertFalse(quarantine.writable(self.qdir))

    def test_pick_root_selfheals_owner_bits(self):
        self._strip_owner_bits()
        r = quarantine.pick_root(self.victim, [self.qdir])
        self.assertEqual(r, self.qdir, "属主自己的目录要自愈后可用")
        mode = stat.S_IMODE(os.stat(self.qdir).st_mode)
        self.assertEqual(mode, 0o705, "只补属主位 u+rwx，g/o 位保留（0o005 → 0o705），实际 %o" % mode)

    def test_quarantine_end_to_end_after_heal(self):
        self._strip_owner_bits()
        sha = hashlib.sha256(b"MZ" + b"\x00" * 32).hexdigest()
        out = quarantine.quarantine(self.data, self.victim, [self.root], expect={"sha256": sha})
        self.assertTrue(os.path.exists(out["qpath"]), out["qpath"])
        self.assertFalse(os.path.exists(self.victim), "源文件必须已被移走")
        self.assertTrue(out["qpath"].endswith(quarantine.SUFFIX))
        self.assertIn(quarantine.QUARANTINE_DIRNAME, out["qpath"], "落在自愈后的隔离区根目录下")

    def test_already_writable_not_touched(self):
        os.chmod(self.qdir, 0o750)
        with mock.patch.object(quarantine.os, "chmod", wraps=os.chmod) as cm:
            quarantine.pick_root(self.victim, [self.qdir])
        cm.assert_not_called()   # 可写就不要动权限

    def test_other_uid_dir_not_touched(self):
        """目录属主不是自己（别人的目录）：不能 chmod，老实报 not_authorized。"""
        self._strip_owner_bits()
        with mock.patch.object(quarantine.os, "geteuid", return_value=os.geteuid() + 1), \
             mock.patch.object(quarantine.os, "chmod", wraps=os.chmod) as cm:
            with self.assertRaises(quarantine.QuarantineError) as e:
                quarantine.pick_root(self.victim, [self.qdir])
        self.assertEqual(e.exception.code, "not_authorized")
        cm.assert_not_called()

    def test_chmod_failure_returns_false_and_picks_next(self):
        self._strip_owner_bits()
        other = os.path.join(self.d, "vol2")
        os.makedirs(other)
        with mock.patch.object(quarantine.os, "chmod", side_effect=OSError("EPERM")):
            r = quarantine.pick_root(self.victim, [self.qdir, other])
        self.assertEqual(r, other, "自愈失败退回原路径，继续试下一个 root")

    def test_nonexistent_dir_is_safe(self):
        self.assertFalse(quarantine._selfheal_dir(os.path.join(self.d, "nope")))
        self.assertFalse(quarantine.writable(os.path.join(self.d, "nope")))

    def test_prefers_same_root_without_probe(self):
        """威胁文件在 root 下 → 直接选它（rename 同盘），不做任何 probe/chmod。"""
        os.chmod(self.qdir, 0o005)
        with mock.patch.object(quarantine, "writable") as w, \
             mock.patch.object(quarantine, "_selfheal_dir") as sh:
            r = quarantine.pick_root(self.victim, [self.root])
        self.assertEqual(r, self.root)
        w.assert_not_called()
        sh.assert_not_called()


if __name__ == "__main__":
    unittest.main()
