"""VA-02 可恢复处置：隔离写盘失败后文件仍能找回 + 重启对账。

三个子问题：
① move 成功但 meta 写失败 → 修复前：文件在隔离区却无 meta，restore 永远拒绝（用户文件丢失）。
   修复后：先回滚 move 让整体失败；回滚也失败时 qpath 带出 + 审计日志记录 orig，并可通过 orig_override 找回。
② 无 meta 孤儿有正式找回入口：restore(orig_override=...)，服务端不静默落到反推位置。
③ 重启对账：崩溃在 move 与 set_quarantine 之间 → 补关联；检出声称已隔离但隔离区无此文件 → 退回待处置。
"""
import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / 'fpk/app'
sys.path.insert(0, str(APP))
import quarantine  # noqa: E402
import detections as detmod  # noqa: E402


class QuarantineRecoverTests(unittest.TestCase):
    def setUp(self):
        tmp = ROOT / 'tmp'
        tmp.mkdir(exist_ok=True)
        folder = tempfile.TemporaryDirectory(dir=tmp)
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.data = self.root / 'data'
        self.data.mkdir()
        self.vol = self.root / 'vol'
        self.vol.mkdir()
        self.target = self.vol / 'a.exe'
        self.target.write_bytes(b'evil payload')

    def _q(self):
        return quarantine.quarantine(str(self.data), str(self.target), [str(self.root)],
                                     {'sha256': hashlib.sha256(self.target.read_bytes()).hexdigest(), 'signature': 'Sig'}, expect=None)

    def _qdir(self):
        return self.root / quarantine.QUARANTINE_DIRNAME

    # ---------- ① meta 写失败 ----------
    def test_meta_write_failure_rolls_back_move(self):
        with patch.object(quarantine, '_write_meta', side_effect=quarantine.QuarantineError('io_error', 'disk full')):
            with self.assertRaises(quarantine.QuarantineError) as cm:
                self._q()
        self.assertEqual(cm.exception.code, 'io_error')
        # 文件必须回到原位，内容不变；隔离区不能留下 .runiu 文件
        self.assertEqual(self.target.read_bytes(), b'evil payload')
        self.assertFalse(list(self._qdir().glob('**/*.runiu')) if self._qdir().exists() else [])
        # 审计日志记录了这次失败和回滚
        log = quarantine.log_tail(str(self.data))
        self.assertEqual(log[-1]['action'], 'quarantine_failed')
        self.assertTrue(log[-1]['rolled_back'])

    def test_meta_write_and_rollback_both_fail_keeps_file_recoverable(self):
        # 极端：meta 写不了 + 原目录突然不可写。文件留在隔离区，但错误里带 qpath，审计日志带 orig+sha256
        move = quarantine.move
        def fail_rollback(src, dst):
            if Path(dst) == self.target:
                raise OSError(13, 'denied')
            return move(src, dst)
        with patch.object(quarantine, '_write_meta', side_effect=quarantine.QuarantineError('io_error', 'disk full')), \
             patch.object(quarantine, 'move', side_effect=fail_rollback):
            with self.assertRaises(quarantine.QuarantineError) as cm:
                self._q()
        self.assertEqual(cm.exception.code, 'io_error')
        self.assertIn('找回', cm.exception.message)
        log = quarantine.log_tail(str(self.data))
        self.assertEqual(log[-1]['rolled_back'], False)
        self.assertEqual(log[-1]['path'], str(self.target))
        self.assertEqual(log[-1]['sha256'], hashlib.sha256(b'evil payload').hexdigest())
        # 审计日志里的 orig 是找回线索：无 meta 的孤儿能从列表看到并走 override 恢复
        self.assertEqual(Path(log[-1]['qpath']).read_bytes(), b'evil payload')

    # ---------- ② 孤儿的正式找回入口 ----------
    def _make_orphan(self):
        # 隔离区镜像原目录结构：vol/a.exe → 隔离区/vol/a.exe.runiu
        qpath = self._qdir() / 'vol' / 'a.exe.runiu'
        qpath.parent.mkdir(parents=True, exist_ok=True)
        os.replace(self.target, qpath)  # 模拟 move 成功、meta 从未写入
        return qpath

    def test_orphan_is_listed_with_meta_missing_flag(self):
        self._make_orphan()
        items = quarantine.list_items([str(self.root)])
        self.assertEqual(len(items), 1)
        self.assertTrue(items[0]['meta_missing'])
        self.assertEqual(items[0]['orig'], str(self.target))  # 反推位置 = 隔离区镜像结构

    def test_orphan_restore_refused_without_override(self):
        qpath = self._make_orphan()
        with self.assertRaises(quarantine.QuarantineError) as cm:
            quarantine.restore(str(self.data), str(qpath), [str(self.root)])
        self.assertEqual(cm.exception.code, 'not_found')
        self.assertIn('元数据缺失', cm.exception.message)
        self.assertTrue(qpath.exists())  # 没动

    def test_orphan_restore_with_override_brings_file_back(self):
        qpath = self._make_orphan()
        r = quarantine.restore(str(self.data), str(qpath), [str(self.root)], orig_override=str(self.target))
        self.assertEqual(r['orig'], str(self.target))
        self.assertEqual(self.target.read_bytes(), b'evil payload')
        self.assertFalse(qpath.exists())

    def test_override_to_fresh_path_succeeds_even_if_derived_is_occupied(self):
        qpath = self._make_orphan()
        self.target.write_bytes(b'occupied')
        r = quarantine.restore(str(self.data), str(qpath), [str(self.root)], orig_override=str(self.vol / 'restored.exe'))
        self.assertEqual(r['orig'], str(self.vol / 'restored.exe'))
        self.assertEqual((self.vol / 'restored.exe').read_bytes(), b'evil payload')
        self.assertEqual(self.target.read_bytes(), b'occupied')  # 原位的用户文件没被覆盖

    def test_override_ignored_when_meta_present(self):
        # 有 meta 时以 meta 为准，忽略 override，防止把文件恢复到别处
        r0 = self._q()
        qpath = Path(r0['qpath'])
        r = quarantine.restore(str(self.data), str(qpath), [str(self.root)], orig_override=str(self.vol / 'elsewhere.exe'))
        self.assertEqual(r['orig'], str(self.target))
        self.assertFalse((self.vol / 'elsewhere.exe').exists())


class ReconcileTests(unittest.TestCase):
    def setUp(self):
        tmp = ROOT / 'tmp'
        tmp.mkdir(exist_ok=True)
        folder = tempfile.TemporaryDirectory(dir=tmp)
        self.addCleanup(folder.cleanup)
        self.store = detmod.DetectionStore(folder.name)

    def _det(self, path, sha='ab' * 32, status=detmod.STATUS_NOT_QUARANTINED, qid=None):
        d = self.store.record({'path': path, 'sha256': sha, 'signature': 'Sig', 'engine': 'clamav',
                               'severity': 'high', 'size': 12, 'mtime': 1}, source='scan')
        if status != detmod.STATUS_NOT_QUARANTINED or qid:
            self.store.items[d['id']]['status'] = status
            self.store.items[d['id']]['quarantine_id'] = qid
        return self.store.get(d['id'])

    def test_crash_between_move_and_set_quarantine_is_linked(self):
        d = self._det('/vol/a.exe')
        qpath = '/vol/.q/a.exe.runiu'
        items = [{'qpath': qpath, 'orig': '/vol/a.exe', 'sha256': 'ab' * 32}]
        rec = self.store.reconcile_quarantine(items)
        self.assertEqual(rec, {'linked': [d['id']], 'reopened': []})
        d2 = self.store.get(d['id'])
        self.assertEqual(d2['status'], detmod.STATUS_QUARANTINED)
        self.assertEqual(d2['quarantine_id'], detmod.quarantine_id(qpath))

    def test_quarantined_but_item_vanished_is_reopened(self):
        qid = detmod.quarantine_id('/vol/.q/a.exe.runiu')
        d = self._det('/vol/a.exe', status=detmod.STATUS_QUARANTINED, qid=qid)
        rec = self.store.reconcile_quarantine([])  # 隔离区空
        self.assertEqual(rec['reopened'], [d['id']])
        d2 = self.store.get(d['id'])
        self.assertEqual(d2['status'], detmod.STATUS_NOT_QUARANTINED)
        self.assertEqual(d2['quarantine_error']['code'], 'quarantine_item_missing')
        self.assertIsNone(d2.get('quarantine_id'))

    def test_same_path_different_content_not_linked(self):
        d = self._det('/vol/a.exe', sha='ab' * 32)
        items = [{'qpath': '/vol/.q/a.exe.1700000000.runiu', 'orig': '/vol/a.exe', 'sha256': 'cd' * 32}]
        rec = self.store.reconcile_quarantine(items)
        self.assertEqual(rec, {'linked': [], 'reopened': []})
        self.assertEqual(self.store.get(d['id'])['status'], detmod.STATUS_NOT_QUARANTINED)

    def test_consistent_state_is_untouched(self):
        qid = detmod.quarantine_id('/vol/.q/a.exe.runiu')
        self._det('/vol/a.exe', status=detmod.STATUS_QUARANTINED, qid=qid)
        items = [{'qpath': '/vol/.q/a.exe.runiu', 'orig': '/vol/a.exe', 'sha256': 'ab' * 32}]
        with patch.object(self.store, 'save') as save:
            rec = self.store.reconcile_quarantine(items)
        self.assertEqual(rec, {'linked': [], 'reopened': []})
        save.assert_not_called()  # 无变化不写盘

    def test_persisted_after_reconcile(self):
        d = self._det('/vol/a.exe')
        self.store.reconcile_quarantine([{'qpath': '/vol/.q/a.exe.runiu', 'orig': '/vol/a.exe', 'sha256': 'ab' * 32}])
        fresh = detmod.DetectionStore(os.path.dirname(self.store.path))
        self.assertEqual(fresh.get(d['id'])['status'], detmod.STATUS_QUARANTINED)


if __name__ == '__main__':
    unittest.main()
