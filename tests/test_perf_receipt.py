"""KVRT receipts with local fixtures and mocked scanner only."""
import os
import threading
import unittest
from unittest.mock import Mock, patch

from test_kvrt_watch import _Base, server
import api_v1
import engine
import engine_kvrt as k


class Receipt(_Base):
    def test_plan_reduces_launches_without_losing_hits(self):
        paths = ['/stub/d/%d' % i for i in range(4001)]
        expected = {paths[i]: {'name': 'Mock'} for i in (0, 2000, 4000)}
        report = dict(expected, **{'/stub/d/extra': {'name': 'Other'}})
        proc = Mock(returncode=0)
        proc.communicate.return_value = (b'', None)
        for flag, launches in [('0', 3), ('1', 1)]:
            with patch.dict(os.environ, RUNIU_KVRT_DIR_PLAN=flag), patch.object(k, 'available', return_value=True), patch.object(k, 'consent_granted', return_value=True), \
                 patch('subprocess.Popen', return_value=proc) as start, patch.object(k, 'parse_report', return_value=report):
                self.assertEqual(k.scan_paths(paths, workroot=str(self.tmp)), (expected, ''))
                self.assertEqual(start.call_count, launches)

    def test_process_terminated_during_wait(self):
        ev = threading.Event()
        proc = Mock(returncode=-15)
        proc.communicate.side_effect = lambda **kw: (ev.set(), None)
        report = {'/a/x': {'name': 'Mock'}}
        with patch.object(k, 'available', return_value=True), patch.object(k, 'consent_granted', return_value=True), patch('subprocess.Popen', return_value=proc), \
             patch.object(k, 'parse_report', return_value=report):
            hits, err = k.scan_paths(['/a/x'], workroot=str(self.tmp), cancel_event=ev)
        self.assertEqual(hits, report)
        self.assertIn('取消', err)

    def test_live_and_saved_checked_is_candidates(self):
        snapshots = []
        ctl = engine.Control([], {}, snapshots.append, None, scan_id='mock')

        def scan(paths, stats, on_process, **kw):
            stats.update(attempted=1)
            on_process(Mock())
            return {}, ''

        with patch.object(k, 'scan_paths', scan):
            server._engine._scan_kvrt(ctl, [(str(self.clean), os.lstat(self.clean))])
        self.assertEqual(snapshots[1]['kvrt_attempted'], 1)
        snap = ctl.snapshot()
        with patch.object(server, '_tasks') as store, patch.object(server, '_last', None):
            server._on_progress(snap)
            saved = store.update.call_args.kwargs['engine_stats']
        srv = Mock()
        srv.scan_status.return_value = snap
        for state in ('running', 'completed'):
            task = dict(id='mock', state=state, engine_stats=saved, snapshot={'engines': []})
            es = api_v1.serialize_scan(srv, task)['engineStats']
            # checked 维持 main 语义 = 候选数（不是命中数）；unknown = requested - checked = 0。
            self.assertEqual([es['kvrt_' + key] for key in
                              ('requested', 'attempted', 'checked', 'errors', 'unknown', 'coverage')],
                             [1, 1, 1, 0, 0, 'verified'])

    def test_cancel_keeps_only_validated_hits(self):
        ctl = engine.Control([], {}, None, None)
        other = self.tmp / 'changed'
        other.write_text('a')
        files = [(str(p), os.lstat(p)) for p in (self.clean, other)]

        def scan(paths, stats, cancel_event, **kw):
            other.write_text('different')
            stats.update(attempted=2, cancelled=True)   # 真 engine_kvrt 取消时必置 cancelled
            cancel_event.set()
            return {p: {'name': 'Mock'} for p in paths + ['/elsewhere/x']}, k.CANCELLED

        with patch.object(k, 'scan_paths', scan), self.assertRaises(engine.ScanAbort):
            server._engine._scan_kvrt(ctl, files)
        self.assertEqual([f['path'] for f in ctl.findings], [str(self.clean)])
        # checked = 候选数 2（不是命中数 1）；取消不算错误，只有 other 被改写记 1 个错误。
        self.assertEqual((ctl.kvrt_checked, ctl.kvrt_unknown, ctl.kvrt_errors), (2, 0, 1))

    def test_late_error_or_cancel(self):
        for cancel in (True, False):
            ev = threading.Event()

            def run(batch, *args, **kw):
                if batch == ['/b/y']:
                    raise OSError('late')
                if cancel:
                    ev.set()
                return {'/a/x': {}, '/b/y': {}, '/a/z': {}}, ''

            with patch.object(k, 'available', return_value=True), patch.object(k, 'consent_granted', return_value=True), patch.object(k, '_run_kvrt', run), \
                 patch.dict(os.environ, RUNIU_KVRT_DIR_PLAN='1'), patch.object(k, 'DIR_BATCH', 1):
                hits, err = k.scan_paths(['/a/x', '/b/y'], workroot=str(self.tmp), cancel_event=ev)
            self.assertEqual(hits, {'/a/x': {}})
            self.assertIn('取消' if cancel else 'late', err)

    def watch(self, limit, scan):
        second = self.tmp / 'second'
        second.write_text('second')
        server._kvrt_watch_enqueue([(str(p), os.lstat(p)) for p in (self.clean, second)], set())
        with self._settings(), patch.object(server, '_kvrt_usable', return_value=True), \
             patch.object(server, 'KVRT_WATCH_MAX_DIR', limit), patch.object(k, 'scan_paths', scan):
            server._kvrt_watch_round()
        return server._tasks.get(server._tasks.order[-1])

    def test_watch_no_verdict(self):
        def scan(paths, stats, **kw):
            stats.update(attempted=2)
            return {}, ''
        task = self.watch(2, scan)
        self.assertEqual(task['scanned_files'], 2)   # main 语义：候选数，不是命中数
        es = task['engine_stats']
        self.assertEqual((es['kvrt_attempted'], es['kvrt_checked'], es['kvrt_unknown'], es['kvrt_errors']),
                         (2, 2, 0, 0))

    def test_watch_partial_error(self):
        def scan(paths, stats, **kw):
            stats.update(attempted=1)
            return {str(self.clean): {'name': 'Mock'}, '/other': {'name': 'Mock'}}, 'late'
        task = self.watch(2, scan)
        self.assertEqual(task['state'], 'failed')
        es = task['engine_stats']
        self.assertEqual((es['kvrt_checked'], es['kvrt_unknown'], es['kvrt_errors']), (2, 0, 1))
        self.assertEqual([h['path'] for h in self.recorded], [str(self.clean)])

    def test_every_directory_skipped(self):
        scan = Mock()
        task = self.watch(1, scan)
        scan.assert_not_called()
        self.assertEqual((task['state'], task['skipped_files'], task['scanned_files']), ('failed', 2, 0))
        self.assertEqual(task['engine_stats']['kvrt_skipped'], 2)
        self.assertEqual(self.hist[-1]['files'], 2)
