"""Version evidence tests: ordinary documents and deterministic scanner callbacks."""
import hashlib
import os
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'fpk/app'))
import engine


class VersionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # server refuses system temp paths; isolate all server state locally.
        cls.envdir = tempfile.TemporaryDirectory(dir=ROOT)
        cls.addClassCleanup(cls.envdir.cleanup)
        env = patch.dict(os.environ, TRIM_APPDEST=cls.envdir.name, TRIM_PKGVAR=cls.envdir.name,
                         DEFEND_SOCKET=cls.envdir.name + '/test.sock')
        env.start()
        cls.addClassCleanup(env.stop)
        import server
        cls.server = server

    def exercise(self, watch, branch, stage):
        with tempfile.TemporaryDirectory() as d, ExitStack() as stack:
            path = Path(d) / 'document.txt'
            path.write_bytes(b'alpha')
            expected = hashlib.sha256(b'alpha').hexdigest()
            eng = engine.Engine(d)
            av = branch == 'av'
            if branch == 'hash':
                eng.rules.hashes[expected] = 'fixture'

            def replace():
                other = path.with_suffix('.new')
                other.write_bytes(b'bravo')
                other.replace(path)

            def scan(p):
                if stage == 'detect':
                    replace()
                return 'infected', 'fixture'

            def rule(p):
                if stage == 'detect':
                    replace()
                return True, 'fixture'

            real_hash = engine.sha256_file

            def digest(p, bucket):
                if stage == 'digest':
                    # take() runs after read(), while the hashed file is still open.
                    bucket = Mock()
                    bucket.take.side_effect = lambda n: replace()
                return real_hash(p, bucket)

            def mock(obj, key, **kw):
                return stack.enter_context(patch.object(obj, key, **kw))

            mock(engine.clamd, 'available', return_value=False)
            mock(engine.clamd, 'ping', return_value=True)
            mock(engine.clamd, 'scan_file', side_effect=scan)
            stack.enter_context(patch.object(engine, 'HEURISTICS', [rule] if branch == 'rule' else []))
            mock(engine, 'sha256_file', side_effect=digest)
            stable = stage == 'stable'
            if watch:
                srv = self.server
                stack.enter_context(patch.object(srv, '_engine', eng))
                stack.enter_context(patch.object(srv, '_findings', []))
                mock(srv, 'settings', return_value={'engine_av': av, 'engine_yara': False})
                hist = mock(srv, '_append_history')
                publish = mock(srv, '_record_monitor_detection')
                self.assertEqual(srv._scan_watch_batch([{'path': str(path)}]), 1)
                errors = [c.args[0] for c in hist.call_args_list if c.args[0].get('error')]
                self.assertEqual([x['path'] for x in errors], [] if stable else [str(path)])
            else:
                publish = Mock()
                ctl = engine.Control([d], {'use_av': av, 'use_yara': False}, None, publish)
                eng._scan(ctl)
                self.assertEqual((ctl.files_scanned, ctl.identity_errors, ctl.yara_skipped), (1, int(not stable), 1))
                self.assertEqual((ctl.av_checked, ctl.av_errors, ctl.av_skipped),
                                 (int(av and stable), int(av and not stable), int(not av)))
            self.assertEqual(publish.call_count, int(stable))
            if stable:
                self.assertEqual(publish.call_args.args[0]['sha256'], expected)

    def test_manual_and_watch(self):
        for watch in (False, True):
            for branch in ('av', 'rule', 'hash'):
                for stage in (('stable', 'digest') if branch == 'hash' else ('stable', 'digest', 'detect')):
                    with self.subTest(watch=watch, branch=branch, stage=stage):
                        self.exercise(watch, branch, stage)

    def test_stats_round_trip(self):
        srv = self.server
        with tempfile.TemporaryDirectory() as d:
            store = srv.tasks.ScanStore(d)
            tid = store.create('custom')['id']
            ctl = engine.Control([], {}, None, None, scan_id=tid)
            with patch.object(srv, '_tasks', store), patch.object(srv, '_last', None), patch.object(srv, '_append_history') as hist, patch.object(srv, '_ctl', ctl):
                ctl.av_checked = 1
                srv._on_progress(ctl.snapshot())
                self.assertEqual(srv.tasks.ScanStore(d).get(tid)['engine_stats']['av_checked'], 1)
                ctl.av_checked = 2
                ctl.identity_failed('fixture', av=True)
                live = srv.api_v1.serialize_scan(srv, store.get(tid))['engineStats']
                ctl.done = True
                srv._on_progress(ctl.snapshot())
                saved = srv.tasks.ScanStore(d).get(tid)
                self.assertEqual(saved['engine_stats'], hist.call_args.args[0]['engine_stats'])
                self.assertEqual(srv.api_v1.serialize_scan(srv, saved)['engineStats'], live)
                self.assertEqual((live['av_checked'], live['av_errors'], live['identity_errors']), (2, 1, 1))
