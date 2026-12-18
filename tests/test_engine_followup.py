"""Local accounting and evidence regressions; no scanner binaries or samples."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'fpk/app'))
import engine
import engine_yara


class FollowupTests(unittest.TestCase):
    def test_report_validation(self):
        for blob in ('', '{}', 'null', '{', '{"matches":null}', '{"matches":[{}]}'):
            with self.subTest(blob=blob), self.assertRaises(ValueError):
                engine_yara._parse_json(blob, ['p'])
        self.assertEqual(engine_yara._parse_json('{"matches":[]}', ['p']), ({}, 0))

    def test_av_outcomes(self):
        for verdict, expected in [('unavailable', (0, 1, 0)), ('error', (0, 1, 0)),
                                  ('skipped', (0, 0, 1)), ('clean', (1, 0, 0))]:
            with self.subTest(verdict=verdict), tempfile.TemporaryDirectory(dir=ROOT) as d:
                p = Path(d) / 'plain.txt'
                p.write_text('plain text')
                e = engine.Engine(d)
                ctl = engine.Control([d], {'use_yara': False}, None, None)
                with patch.object(engine.clamd, 'ping', return_value=True), patch.object(engine.clamd, 'scan_file', return_value=(verdict, '')):
                    e._scan(ctl)
                self.assertEqual((ctl.av_checked, ctl.av_errors, ctl.av_skipped), expected)
                self.assertEqual(ctl.files_scanned, 1)

    def test_process_ownership(self):
        a, b = [engine.Control([], {}, None, None) for _ in range(2)]
        pa, pb = Mock(), Mock()
        b.set_yara_process(pb)
        a.cancel()
        a.set_yara_process(pa)
        pa.terminate.assert_called_once()
        pb.terminate.assert_not_called()
        self.assertIsNot(a._yara_pending, b._yara_pending)

    def test_yara_only_and_changed_version(self):
        for change in (False, True):
            with self.subTest(change=change), tempfile.TemporaryDirectory(dir=ROOT) as d:
                p = Path(d) / 'document.txt'
                p.write_text('ordinary document')
                e = engine.Engine(d)
                ctl = engine.Control([d], {'use_av': False}, None, None)

                def launch(paths, on_spawn=None, *, on_process=None):
                    if change:
                        p.write_text('different document')
                    return (object(), None), ''

                def collect(job, paths):
                    return {str(p): [{'rule': 'fixture', 'desc': '', 'sev': 'low'}]}, ''

                with patch.object(e, 'ensure_yara', return_value=(True, '')), \
                     patch.object(engine_yara, 'launch_batch', side_effect=launch), \
                     patch.object(engine_yara, 'collect_batch', side_effect=collect):
                    e._run(ctl)
                snap = ctl.snapshot()
                self.assertIsNone(snap['error'])
                self.assertEqual((snap['files'], snap['progress']), (1, 100))
                self.assertEqual(snap['findings'], int(not change))
                self.assertEqual(snap['yara_errors'], int(change))
                if not change:
                    self.assertEqual(len(ctl.findings[0]['sha256']), 64)
