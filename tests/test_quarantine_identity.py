"""quarantine 模块的身份核对回归（VA-01：旧告警不能隔离同路径的新文件）。

场景：扫描检出 a.exe（sha256=X）→ 用户把 a.exe 换成正常文件（sha256=Y）→ 在告警面板点「隔离」。
修复前：按 path 直接 move，把干净的新文件移进隔离区，恶意文件早已不在，UI 还显示「已处置」。
修复后：隔离前核对检出时身份（sha256 强校验；无 sha256 时 size+mtime 弱校验），不一致抛 file_changed。
"""
import hashlib
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / 'fpk/app'
sys.path.insert(0, str(APP))
import quarantine  # noqa: E402


def _sha(b):
    return hashlib.sha256(b).hexdigest()


class IdentityCheckTests(unittest.TestCase):
    def setUp(self):
        tmp = ROOT / 'tmp'
        tmp.mkdir(exist_ok=True)
        folder = tempfile.TemporaryDirectory(dir=tmp)
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.data = self.root / 'data'
        self.data.mkdir()
        self.src_dir = self.root / 'vol'
        self.src_dir.mkdir()
        self.target = self.src_dir / 'a.exe'

    def _write(self, content, mtime=None):
        self.target.write_bytes(content)
        if mtime is not None:
            os.utime(self.target, (mtime, mtime))
        st = os.lstat(self.target)
        return {'sha256': _sha(content), 'size': st.st_size, 'mtime': int(st.st_mtime)}

    def _q(self, expect, finding=None):
        return quarantine.quarantine(str(self.data), str(self.target), [str(self.root)], finding or {}, expect=expect)

    # ---------- 修复前行为的回归锚点：不带 expect 时保持原行为 ----------
    def test_refuses_absent_identity(self):
        self._write(b'stable', mtime=1_700_000_000)
        with self.assertRaises(quarantine.QuarantineError):
            self._q(None)
        self.assertEqual(self.target.read_bytes(), b'stable')

    # ---------- 核心场景 ----------
    def test_replaced_same_path_file_is_not_quarantined_by_stale_alert(self):
        ident = self._write(b'evil payload')
        self.target.write_bytes(b'totally clean replacement')  # 用户换掉了文件
        with self.assertRaises(quarantine.QuarantineError) as cm:
            self._q(ident)
        self.assertEqual(cm.exception.code, 'file_changed')
        self.assertIn('重新扫描', cm.exception.message)
        # 干净的新文件必须原地不动，隔离区也不能出现任何东西
        self.assertEqual(self.target.read_bytes(), b'totally clean replacement')
        self.assertEqual(list((self.root / quarantine.QUARANTINE_DIRNAME).glob('**/*.runiu')), [])

    def test_unchanged_file_passes_identity_and_is_moved(self):
        ident = self._write(b'evil payload')
        r = self._q(ident)
        self.assertFalse(self.target.exists())
        self.assertTrue(os.path.exists(r['qpath']))
        meta = quarantine._read_meta(r['qpath'])
        self.assertEqual(meta['sha256'], ident['sha256'])

    def test_same_size_different_content_is_caught_by_sha256(self):
        # size+mtime 弱校验会放过「同大小、同 mtime、不同内容」；有 sha256 时必须走强校验
        ident = self._write(b'AAAA', mtime=1_700_000_000)
        self.target.write_bytes(b'BBBB')
        os.utime(self.target, (1_700_000_000, 1_700_000_000))
        with self.assertRaises(quarantine.QuarantineError) as cm:
            self._q(ident)
        self.assertEqual(cm.exception.code, 'file_changed')
        self.assertEqual(self.target.read_bytes(), b'BBBB')

    # ---------- YARA 路径：finding 没有 sha256，退化为 size+mtime ----------
    def test_weak_check_without_sha256_rejects_size_change(self):
        self._write(b'x' * 100)
        self.target.write_bytes(b'x' * 101)
        with self.assertRaises(quarantine.QuarantineError) as cm:
            self._q({'sha256': '', 'size': 100, 'mtime': int(os.lstat(self.target).st_mtime)})
        self.assertEqual(cm.exception.code, 'file_changed')

    def test_weak_check_without_sha256_rejects_mtime_change(self):
        self._write(b'same size', mtime=1_700_000_000)
        os.utime(self.target, (1_700_000_500, 1_700_000_500))  # 只改 mtime（用户 touch / 重新保存）
        with self.assertRaises(quarantine.QuarantineError) as cm:
            self._q({'sha256': '', 'size': 9, 'mtime': 1_700_000_000})
        self.assertEqual(cm.exception.code, 'file_changed')

    def test_refuses_second_resolution_identity(self):
        self._write(b'stable', mtime=1_700_000_000)
        with self.assertRaises(quarantine.QuarantineError):
            self._q({'size': 6, 'mtime': 1_700_000_000})
        self.assertEqual(self.target.read_bytes(), b'stable')

    # ---------- 边界 ----------
    def test_refuses_empty_identity(self):
        self._write(b'stable', mtime=1_700_000_000)
        with self.assertRaises(quarantine.QuarantineError):
            self._q({})
        self.assertEqual(self.target.read_bytes(), b'stable')

    def test_partial_identity_only_sha256(self):
        ident = self._write(b'payload')
        time.sleep(0.01)
        os.utime(self.target, None)  # mtime 变了但内容没变：有 sha256 就该放行
        r = self._q({'sha256': ident['sha256']})
        self.assertTrue(os.path.exists(r['qpath']))

    def test_unreadable_file_reports_file_changed_not_crash(self):
        ident = self._write(b'secret')
        with patch.object(quarantine, '_sha256_of', side_effect=OSError(13, 'denied')):
            with self.assertRaises(quarantine.QuarantineError) as cm:
                self._q(ident)
        self.assertEqual(cm.exception.code, 'file_changed')
        self.assertIn('无法读取', cm.exception.message)
        self.assertTrue(self.target.exists())


if __name__ == '__main__':
    unittest.main()
