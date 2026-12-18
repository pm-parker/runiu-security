import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path

from shadow_index import DEMO, Index, synthetic

HERE = Path(__file__).resolve().parent
F = synthetic(7)


class ShadowTests(unittest.TestCase):
    def setUp(self):
        self.idx = Index()
        self.addCleanup(self.idx.close)
        self.epoch = self.idx.activate(DEMO)

    def begin(self, f=F, engine='alpha', authorized=True, force=False, ctx=DEMO):
        return self.idx.begin(self.epoch, ctx, f, engine, authorized=authorized, force=force)

    def finish(self, p, outcome='complete_no_hit', after=F, complete=True, effective=True):
        return self.idx.finish(p, after, outcome, complete=complete, effective=effective)

    def seed(self, engine='alpha'):
        self.finish(self.begin(engine=engine))

    def test_per_engine_force_and_error(self):
        self.seed()
        self.assertFalse(self.begin(engine='beta').candidate)
        forced = self.begin(force=True)
        self.assertFalse(forced.candidate)
        self.finish(forced)
        p = self.begin()
        self.assertTrue(p.candidate)
        self.assertEqual(self.finish(p, 'hit'), 'false_reuse')
        self.assertFalse(self.begin().candidate)

    def test_bad_observations_consume_prior(self):
        cases = [dict(outcome=x) for x in ('unchecked', 'failed', 'hit', 'skipped', 'unknown', None)]
        for opts in cases + [dict(complete=False), dict(effective=False), dict(complete=1)]:
            with self.subTest(opts=opts):
                self.seed()
                p = self.begin()
                self.assertTrue(p.candidate)
                self.finish(p, **opts)
                self.assertEqual(self.finish(p), 'unverified')
                self.assertFalse(self.begin().candidate)

    def test_revision_digest_and_missing_identity(self):
        for change in (dict(revision='v2'), dict(sha256='a'*64), dict(sha256='0'*32),
                       dict(sha256='x'*64), dict(stable=False), dict(revision='')):
            with self.subTest(change=change):
                self.seed()
                self.seed('beta')
                self.assertFalse(self.begin(replace(F, **change)).candidate)
                self.assertFalse(self.begin().candidate)
                self.assertFalse(self.begin(engine='beta').candidate)

    def test_changed_during_scan(self):
        self.seed('beta')
        self.assertEqual(self.finish(self.begin(), after=synthetic(7, True)), 'unverified')
        self.assertFalse(self.begin(engine='beta').candidate)

    def test_context_mismatch_and_rollback(self):
        changes = [dict(volume='B'), dict(mount_generation='M2'), dict(scope='D2'),
                   dict(policy_generation='P2'), dict(grant_generation='G2'),
                   dict(engines=(('alpha', '1.0', 'r3'), DEMO.engines[1])),
                   dict(engines=(('alpha', '1.1', 'r1'), DEMO.engines[1]))]
        for change in changes:
            with self.subTest(change=change):
                self.seed()
                self.assertFalse(self.begin(ctx=replace(DEMO, **change)).candidate)
                self.assertIsNone(self.idx.current(DEMO))
                self.idx.activate(replace(DEMO, **change))
                self.epoch = self.idx.activate(DEMO)
                self.assertFalse(self.begin().candidate)

    def test_denied_or_incomplete(self):
        for kwargs in (dict(authorized=False), dict(authorized=1), dict(engine='other')):
            self.seed()
            self.assertFalse(self.begin(**kwargs).candidate)
            self.assertIsNone(self.idx.current(DEMO))
            self.epoch = self.idx.activate(DEMO)
        with self.assertRaises(ValueError):
            self.idx.activate(replace(DEMO, engines=(('alpha', 'unknown', 'r'),)))
        self.assertIsNone(self.idx.current(DEMO))

    def test_gap_unmount_and_late_writer(self):
        old = self.begin()
        self.seed('beta')
        self.idx.invalidate()
        self.assertIsNone(self.idx.current(DEMO))
        new = self.idx.activate(DEMO)
        self.assertFalse(self.begin().nonce)
        self.assertEqual(self.finish(old), 'unverified')
        self.epoch = new
        self.assertFalse(self.begin().candidate)
        self.assertFalse(self.begin(engine='beta').candidate)

    def test_overlap_and_abort(self):
        self.seed()
        stale = self.begin()
        latest = self.begin()
        self.assertFalse(latest.candidate)
        self.finish(latest, 'failed')
        self.assertEqual(self.finish(stale), 'unverified')
        self.assertFalse(self.begin().candidate)

    def test_sql_failure_rolls_back(self):
        p = self.begin()
        self.idx.db.execute("CREATE TEMP TRIGGER fail BEFORE UPDATE ON observations "
                            "BEGIN SELECT RAISE(ABORT,'fault'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            self.finish(p)
        self.assertFalse(self.begin().candidate)

    def test_process_restart_and_unfinished_scan(self):
        with tempfile.TemporaryDirectory(dir=str(HERE)) as folder:
            path = str(Path(folder) / 'shadow.sqlite')
            with closing(Index(path)) as db:
                epoch = db.activate(DEMO)
                p = db.begin(epoch, DEMO, F, 'alpha', authorized=True, force=False)
                db.finish(p, F, 'complete_no_hit', complete=True, effective=True)
            child = '''
from shadow_index import Index, DEMO, synthetic
import sys
db = Index(sys.argv[1])
p = db.begin(db.current(DEMO), DEMO, synthetic(7), 'alpha', authorized=True, force=False)
print(p.candidate)
db.close()
'''
            for expected in ('True', 'False'):
                out = subprocess.check_output([sys.executable, '-B', '-c', child, path],
                                              cwd=HERE, text=True)
                self.assertEqual(out.strip(), expected)
            with closing(Index(path)) as db:
                db.invalidate()
            with closing(Index(path)) as db:
                self.assertIsNone(db.current(DEMO))

    def test_cli(self):
        cmd = [sys.executable, '-B', 'shadow_index.py']
        for args in ([], ['synthetic', 'private-input'], ['scan']):
            r = subprocess.run(cmd + args, cwd=HERE, capture_output=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertFalse(r.stdout)
            self.assertNotIn(b'private-input', r.stderr)
        out = subprocess.check_output(cmd + ['synthetic'], cwd=HERE, text=True)
        self.assertNotRegex(out, r'[0-9a-f]{64}|/')
        cold, delta = map(json.loads, out.splitlines())
        for name in ('alpha', 'beta'):
            self.assertEqual(cold['engines'][name]['candidates'], 0)
            c = delta['engines'][name]
            self.assertEqual((c['scanned'], c['candidates']), (10000, 9990))
            self.assertEqual(c['false_reuse'], int(name == 'beta'))
            self.assertEqual(c['agreement'] + c['false_reuse'], 9990)


if __name__ == '__main__':
    unittest.main()
