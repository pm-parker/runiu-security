"""Task/engine ordering tests; no scan threads or daemon connections."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

cache = Path.home() / '.cache'
cache.mkdir(exist_ok=True)
_env = tempfile.TemporaryDirectory(dir=cache)
os.environ.setdefault('TRIM_APPDEST', _env.name)
os.environ.setdefault('TRIM_PKGVAR', _env.name)
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'fpk/app'))
import server
import api_v1 as api
import tasks


class TaskControlTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = tasks.ScanStore(tmp.name)
        self.replace(server, '_tasks', self.store)
        self.replace(server, '_ctl', None)
        self.replace(server, '_last', None)
        self.replace(server, '_findings', [])
        self.replace(server.clamd, 'ping', lambda: self.fail('daemon probe on task path'))

    def replace(self, obj, key, value):
        p = patch.object(obj, key, value)
        self.addCleanup(p.stop)
        p.start()

    def test_fast_completion(self):
        def start(roots, opts, scan_id, **callbacks):
            t = self.store.get(scan_id)
            self.assertEqual(t['state'], 'running')
            self.assertIsNotNone(t['started_ts'])
            self.assertEqual(opts, t['opts'])
            self.store.finish(scan_id, 'completed')
            ctl = server.engine.Control(roots, opts, None, None, scan_id=scan_id)
            ctl.done = True
            return ctl

        self.replace(server._engine, 'start', start)
        self.replace(server, '_quick_roots', lambda uid: ['/mock'])
        self.replace(server, 'settings', lambda: {'engine_av': False, 'max_file_size': 7 << 20})
        self.replace(server.clamd, 'db_version', lambda: {'daily': 123})
        self.replace(server.engine_yara, 'db_version', lambda: {})
        self.replace(server, '_append_history', lambda h: None)
        manual, code = api.start_scan(server, 'uid', {'mode': 'quick'})
        self.assertEqual(code, 202)
        server._on_schedule({'id': 'j'})
        scheduled = self.store.latest_finished()
        self.assertEqual(scheduled['schedule_id'], 'j')
        self.assertEqual(scheduled['snapshot'], manual['snapshot'])
        self.assertEqual(manual['snapshot'], dict(clamav=False, yaraX=True, kaspersky=False, heuristic=True, maxFileMiB=7, definitionsVersion='123'))
        self.assertEqual(manual['state'], 'completed')
        before = self.store.get(manual['id'])
        self.assertEqual(self.store.update(manual['id'], state='running', scanned_files=99), before)
        self.assertIsNone(self.store.active())

    def test_receipts_and_finish_before_persistence(self):
        sid = self.store.create('quick')['id']
        ctl = server.engine.Control([], {}, None, None, scan_id=sid)
        self.replace(server, '_ctl', ctl)
        ctl.on_pause = server._on_pause_state
        def action(name):
            out, code = api.scan_action(server, sid, name)
            self.assertEqual((code, out['id']), (202, sid))
            return out['state'], out['pendingAction']
        self.assertEqual(action('pause'), ('running', 'pause'))
        ctl.pause_ev.set()
        ctl.on_pause(ctl, True)
        self.assertEqual(self.store.get(sid)['state'], 'paused')
        self.assertEqual(action('resume'), ('running', None))
        self.assertEqual(action('stop'), ('stopping', None))
        ctl.done = True
        with self.assertRaises(api.V1Error) as ex:
            action('pause')
        self.assertEqual((ex.exception.code, ex.exception.fields), ('SCAN_TERMINATED', {'scanId': sid, 'state': 'stopped'}))

    def test_delayed_control_cannot_target_next_task(self):
        sid = self.store.create('quick')['id']
        def finish_and_replace(action, task_id):
            self.assertEqual(task_id, sid)
            self.store.finish(sid, 'completed', counts={'engine_stats': {'av_checked': 3}})
            new = self.store.create('quick')
            server._ctl = server.engine.Control([], {}, None, None, scan_id=new['id'])
            return False, '扫描任务不在活动队列'
        self.replace(server, 'scan_control', finish_and_replace)
        with self.assertRaises(api.V1Error) as ex:
            api.scan_action(server, sid, 'stop')
        self.assertEqual(ex.exception.fields, {'scanId': sid, 'state': 'completed'})
        self.assertFalse(server._ctl.cancel_ev.is_set())
        self.assertEqual(self.store.get(sid)['engine_stats'], {'av_checked': 3})

    def test_status_probe_outside_lock(self):
        def ping():
            self.assertFalse(server._lock._is_owned())
            return False
        self.replace(server.clamd, 'ping', ping)
        self.assertFalse(server.scan_status()['av']['running'])

    def test_old_history(self):
        old = api.serialize_scan(None, {'id': 'old', 'state': 'completed'})
        self.assertIsNone(old['snapshot']['maxFileMiB'])
        self.assertIsNone(old['snapshot']['clamav'])
        for key in ('id', 'schedule_id'):
            self.assertEqual(api._schedule_last_run([{'kind': 'schedule_skipped', key: 'j'}], 'j')['outcome'], 'skipped')
