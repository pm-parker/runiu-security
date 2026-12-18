"""Coverage is evidence from a live watcher, not just a configured directory."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
TMP = ROOT / 'tmp'
TMP.mkdir(exist_ok=True)
sys.path.insert(0, str(ROOT / 'fpk/app'))
import api_v1 as api
import watcher


class Health(unittest.TestCase):
    def test_engine_matrix(self):
        good = dict(available=True, db_ready=True)
        for av in (True, False):
            for ya in (True, False):
                for av_ready in (True, False):
                    for ya_ready in (True, False):
                        st = dict(settings=dict(engine_av=av, engine_yara=ya), watch=dict(running=True),
                                  av=dict(good, db_ready=av_ready), yara=dict(good, available=ya_ready))
                        self.assertEqual(api._watch_reason(st, True, True, 'registered'),
                                         'active' if av and av_ready or ya and ya_ready else 'no_available_engine')

    def test_registration_and_overflow(self):
        with tempfile.TemporaryDirectory(dir=TMP) as d:
            root = Path(d)
            (root / 'child').mkdir()
            roots = root / 'roots'
            roots.write_text(json.dumps([d, str(root / 'missing')]))
            ino = object.__new__(watcher.Inotify)
            ino.fd, ino.failures, ino.wd_paths, ino.libc = -1, 0, {}, Mock()
            state = root / 'state'
            def coverage():
                return json.loads(Path(str(state) + '.coverage').read_text())['roots']
            for child_wd, expected in ((-1, 'partial'), (2, 'registered')):
                ino.libc.inotify_add_watch.side_effect = [1, child_wd]
                def events(_fd):
                    self.assertEqual(coverage(), {d: expected, str(root / 'missing'): 'failed'})
                    yield -1, watcher.IN_Q_OVERFLOW, ''
                    self.assertEqual(coverage()[d], 'partial')
                    raise KeyboardInterrupt
                with patch.object(watcher, 'Inotify', return_value=ino), patch.object(watcher, '_event_iter', events), patch.object(sys, 'argv', ['w', str(roots), str(root/'queue'), str(root/'pid'), str(state)]):
                    self.assertEqual(watcher.main(), 0)

    def test_status_freshness_and_legacy_settings(self):
        with tempfile.TemporaryDirectory(dir=TMP) as d, patch.dict(os.environ, {'TRIM_APPDEST': d, 'TRIM_PKGVAR': d}):
            import server
            now = server.time.monotonic()
            good = dict(schema=1, pid=123, mono=now, roots={d: 'registered'})
            for report, valid in [(good, True), ({}, False), (dict(good, mono=now-21), False),
                                  (dict(good, pid=124), False), (dict(good, schema=0), False)]:
                # P3-2 后热路径走 _load_json_cached（mtime/ino 指纹缓存）；这里 mock 它而不是 _load_json，否则缓存命中后不再读文件
                with patch.object(server, '_read_pid', return_value=123), patch.object(server, '_pid_alive', return_value=True), patch.object(server, '_load_json_cached', side_effect=[[d], {}, report]):
                    st = server.watcher_status()
                self.assertTrue(st['running'])
                self.assertEqual(st['coverage'].get(api.dir_id(d)), 'registered' if valid else None)
            with patch.object(server, 'settings', return_value={}), patch.object(server, '_save_json', return_value=False), patch.object(server, 'sync_watcher') as sync:
                with self.assertRaises(OSError):
                    server.save_settings(dict(watch_enabled=False))
                sync.assert_not_called()
            handler = Mock(path='/api/settings')
            handler._norm_path.return_value = handler.path
            handler._read_json.return_value = dict(engine_av=False)
            with patch.object(server, 'save_settings', return_value=dict(engine_av=False)), patch.object(server, 'engines_status', return_value={}), patch.object(server.clamd, 'stop') as stop:
                server.Handler.do_POST(handler)
                stop.assert_not_called()
                self.assertTrue(handler._json.call_args.args[0]['ok'])

    def test_definitions(self):
        s = Mock()
        s.clamd.db_version.return_value = dict(daily=100)
        s.clamd.latest_daily.return_value = '100'
        s.engine_yara.db_version.return_value = {}
        s.engine_yara.check_latest.return_value = dict(latest='v2')
        result = api.check_definitions(s)
        self.assertEqual((result['status'], result['availableVersion']), ('available', 'v2'))
        s.update_all.return_value = (True, None)
        for state, version, expected in [('skipped', None, 'failed'), ('updated', 'v3', 'completed')]:
            s.update_all_status.return_value = dict(finished=True, engines={'yara': dict(status=state, version=version)})
            with patch.object(api, '_install_jobs', {}), patch.object(api.threading, 'Thread', side_effect=lambda target, **kw: Mock(start=target)):
                job, _ = api.install_definitions(s, dict(version='requested'))
            self.assertEqual(job['state'], expected)
            if version:
                self.assertEqual(job['version'], 'YARA-X v3')

    def test_settings_validation(self):
        s = Mock()
        s.settings.return_value = {}
        s.clamd.thirdparty_selected.return_value = []
        s.clamd.thirdparty_catalog.return_value = []
        s.clamd.apply_thirdparty_selection.return_value = []
        for key, values in [('maxFileMiB', (0, 4097, True, 1.5, '100')), ('clamavIdleMinutes', (-1, 1441, False))]:
            for value in values:
                with self.assertRaises(api.V1Error):
                    api.put_settings(s, None, {key: value})
        for value in ('false', 1, None):
            with self.assertRaises(api.V1Error):
                api.put_settings(s, None, dict(clamav=False, yaraX=False, heuristic=False, confirmDisableAll=value))
        s.save_settings.assert_not_called()
        for value in (1, 4096):
            api.put_settings(s, None, dict(maxFileMiB=value, clamav=False))
            self.assertEqual(s.save_settings.call_args.args[0]['max_file_size'], value * 1024**2)
        s.clamd.stop.assert_not_called()
