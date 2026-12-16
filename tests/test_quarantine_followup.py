"""Local regular-file regression tests. No services, samples or mounted volumes."""
import ast
import errno
import os
from types import SimpleNamespace
import hashlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'fpk/app'))
import quarantine as q
import detections as det


class Followup(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.src = self.root / 'note.txt'
        self.src.write_bytes(b'note')
        self.sha = hashlib.sha256(b'note').hexdigest()
        self.roots = [str(self.root)]

    def isolate(self):
        return q.quarantine(self.root, str(self.src), self.roots, expect={'sha256': self.sha})['qpath']

    def test_precise_version_without_hash(self):
        st = self.src.stat()
        identity = {k: getattr(st, 'st_' + k) for k in ('size', 'dev', 'ino', 'ctime_ns', 'mtime_ns')}
        q.quarantine(self.root, str(self.src), self.roots, expect=identity)
        self.src.write_bytes(b'note')
        with self.assertRaises(q.QuarantineError):
            q.quarantine(self.root, str(self.src), self.roots, expect=identity)
        self.assertTrue(self.src.exists())

    def test_repeated_name(self):
        paths = []
        for _ in range(3):
            self.src.write_bytes(b'note')
            paths.append(self.isolate())
        self.assertEqual(len(set(paths)), 3)
        self.assertEqual([Path(p).read_bytes() for p in paths], [b'note'] * 3)

    def test_rollback_conflict(self):
        def fail(*args):
            self.src.write_bytes(b'new')
            raise q.QuarantineError('io_error', 'metadata unavailable')
        with patch.object(q, '_write_meta', side_effect=fail), self.assertRaises(q.QuarantineError):
            self.isolate()
        self.assertEqual(self.src.read_bytes(), b'new')
        item, = q.list_items(self.roots)
        self.assertTrue(item['meta_missing'])
        self.assertEqual(Path(item['qpath']).read_bytes(), b'note')

    def test_restore_race(self):
        qp = self.isolate()
        move = q.move
        def raced(src, dst):
            Path(dst).write_bytes(b'new')
            move(src, dst)
        with patch.object(q, 'move', side_effect=raced), self.assertRaises(q.QuarantineError):
            q.restore(self.root, qp, self.roots)
        self.assertEqual(self.src.read_bytes(), b'new')
        self.assertEqual(Path(qp).read_bytes(), b'note')

    def test_cross_device_refusal(self):
        with patch.object(q, 'move', side_effect=OSError(errno.EXDEV, 'cross device')), self.assertRaises(q.QuarantineError):
            self.isolate()
        self.assertEqual(self.src.read_bytes(), b'note')
        self.assertFalse(q.list_items(self.roots))

    def test_pending_save_failure(self):
        store = det.DetectionStore(self.root)
        d = store.record({'path': str(self.src), 'sha256': self.sha})
        store.set_quarantine(d['id'], 'qid')
        did = store.begin_action('qid', 'deleted', 'current')
        with patch.object(store, 'save', return_value=False), self.assertRaises(det.TaskError):
            store.finish_action(did, 'deleted')
        store = det.DetectionStore(self.root)
        with self.assertRaises(det.TaskError):
            store.begin_action('qid', 'deleted')
        store.reconcile_quarantine([], {('qid', 'previous'): 'deleted'})
        self.assertEqual(store.get(did)['_pending'], 'deleted')
        store.reconcile_quarantine([], {('qid', 'current'): 'deleted'})
        self.assertEqual(store.get(did)['status'], 'deleted')

    def _service(self):
        # Load only the handler helper, never server initializers or service threads.
        import api_v1
        source = ROOT / 'fpk/app/server.py'
        tree = ast.parse(source.read_text())
        tree.body = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == '_dispose_quarantine']
        store = det.DetectionStore(self.root)
        ns = dict(os=os, quarantine=q, detmod=det, _dets=store, DATA_DIR=self.root)
        exec(compile(tree, str(source), 'exec'), ns)
        srv = SimpleNamespace(_dispose_quarantine=ns['_dispose_quarantine'], _dets=store,
                              _quarantine_roots=lambda uid: self.roots, path_allowed_for=lambda uid: lambda p: True,
                              _append_history=lambda e: None, _history=lambda **kw: [])
        did = store.record({'path': str(self.src), 'sha256': self.sha})['id']
        qp = q.quarantine(self.root, str(self.src), self.roots, finding={'detection_id': did},
                          expect={'sha256': self.sha})['qpath']
        qid = det.quarantine_id(qp)
        store.set_quarantine(did, qid, qp, str(self.src))
        return api_v1, srv, qp, qid, did

    def test_restart_before_delete_requires_fresh_confirmation(self):
        api, srv, qp, qid, did = self._service()
        srv._dets.begin_action(qid, 'deleted', 'crashed')
        store = det.DetectionStore(self.root)
        self.assertEqual(store.get(did)['_pending'], 'deleted')
        store.reconcile_quarantine(q.list_items(self.roots), {})
        # Reopen again to prove cancellation itself was persisted.
        store = det.DetectionStore(self.root)
        srv._dets = srv._dispose_quarantine.__globals__['_dets'] = store
        self.assertNotIn('_pending', store.get(did))
        self.assertEqual(store.get(did)['quarantine_id'], qid)
        self.assertEqual(store.get(did)['status'], 'quarantined')
        self.assertEqual(Path(qp).read_bytes(), b'note')
        self.assertFalse(self.src.exists())
        self.assertEqual([e['action'] for e in q.log_tail(self.root)], ['quarantine'])
        with self.assertRaises(api.V1Error):
            api.quarantine_action(srv, None, qid, 'delete', {})
        api.quarantine_action(srv, None, qid, 'delete', {'confirmName': self.src.name})
        self.assertFalse(Path(qp).exists())
        self.assertEqual(det.DetectionStore(self.root).get(did)['status'], 'deleted')

    def test_pending_receipt_precedes_present_object(self):
        _, srv, qp, qid, did = self._service()
        srv._dets.begin_action(qid, 'restored', 'current')
        store = det.DetectionStore(self.root)
        store.reconcile_quarantine(q.list_items(self.roots), {(qid, 'current'): 'restored'})
        self.assertEqual(det.DetectionStore(self.root).get(did)['status'], 'restored')
        self.assertEqual(Path(qp).read_bytes(), b'note')

    def test_pending_replacement_not_unlocked(self):
        _, srv, qp, qid, did = self._service()
        srv._dets.begin_action(qid, 'restored', 'current')
        # Same bytes and unchanged metadata, but a different filesystem object.
        self.src.write_bytes(b'note')
        self.src.replace(qp)
        store = det.DetectionStore(self.root)
        store.reconcile_quarantine(q.list_items(self.roots), {(qid, 'older'): 'restored'})
        self.assertEqual(store.get(did)['_pending'], 'restored')
        with self.assertRaises(det.TaskError):
            store.begin_action(qid, 'restored', 'retry')

    def test_v1_confirmation_and_delete(self):
        api, srv, qp, qid, did = self._service()
        with self.assertRaises(api.V1Error):
            api.quarantine_action(srv, None, qid, 'delete', {'confirmName': 'other'})
        self.assertTrue(Path(qp).exists())
        api.quarantine_action(srv, None, qid, 'delete', {'confirmName': self.src.name})
        self.assertFalse(Path(qp).exists())
        self.assertEqual(det.DetectionStore(self.root).get(did)['status'], 'deleted')

    def test_legacy_restore_finish_failure_no_replay(self):
        _, srv, qp, qid, did = self._service()
        save = srv._dets.save
        with patch.object(srv._dets, 'save', side_effect=lambda: save() if srv._dets.get(did).get('_pending') else False):
            with self.assertRaises(det.TaskError):
                srv._dispose_quarantine(qp, self.roots, 'restored')
        self.assertEqual(self.src.read_bytes(), b'note')
        with patch.object(q, 'restore') as operation, self.assertRaises(det.TaskError):
            srv._dispose_quarantine(qp, self.roots, 'restored')
        operation.assert_not_called()
        receipt = q.log_tail(self.root)[-1]
        store = det.DetectionStore(self.root)
        store.reconcile_quarantine([], {(qid, receipt['transaction']): 'restored'})
        self.assertEqual(store.get(did)['status'], 'restored')

    def test_ambiguous_legacy_not_linked(self):
        store = det.DetectionStore(self.root)
        store.record({'path': str(self.src), 'sha256': self.sha})
        items = [dict(qpath=str(self.root / k), orig=str(self.src), sha256=self.sha) for k in ('a', 'b')]
        self.assertFalse(store.reconcile_quarantine(items)['linked'])
