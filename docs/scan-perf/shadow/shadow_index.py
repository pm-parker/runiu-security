"""影子计数器。候选不是裁决；每次仍须取得独立的完整扫描结果。"""
import hashlib
import json
import re
import secrets
import sqlite3
import sys
from contextlib import closing
from dataclasses import astuple, dataclass
from typing import Tuple


@dataclass(frozen=True)
class Context:
    volume: str
    mount_generation: str
    scope: str
    grant_generation: str
    policy_generation: str
    engines: Tuple[Tuple[str, str, str], ...]  # 名称、实际版本、规则代


@dataclass(frozen=True)
class File:
    object_id: str
    revision: str
    sha256: str
    stable: bool


@dataclass(frozen=True)
class Probe:
    epoch: str
    file: File
    engine: str
    nonce: str = ''
    candidate: bool = False


def known(value):
    return (type(value) is str and bool(value) and value == value.strip()
            and value.lower() not in {'unknown', 'none', 'null', 'n/a', '?', '-', 'latest', 'auto'})


def config_key(ctx):
    if not isinstance(ctx, Context) or not all(map(known, astuple(ctx)[:-1])):
        return None
    engines = ctx.engines
    if not isinstance(engines, tuple) or not engines or not all(
            isinstance(e, tuple) and len(e) == 3 and all(map(known, e)) for e in engines):
        return None
    if len({e[0] for e in engines}) != len(engines):
        return None
    return json.dumps(astuple(ctx))


def valid(f):
    return (isinstance(f, File) and known(f.object_id) and known(f.revision)
            and f.stable is True and type(f.sha256) is str
            and re.fullmatch('[0-9a-f]{64}', f.sha256) is not None)


class Index:
    """一个库一个活动上下文。写事务只覆盖索引操作，不跨扫描。"""
    def __init__(self, path=':memory:'):
        self.db = sqlite3.connect(path)
        try:
            self.db.executescript('''
                PRAGMA foreign_keys=ON;
                CREATE TABLE IF NOT EXISTS active(
                    id INTEGER PRIMARY KEY CHECK(id=1), epoch TEXT NOT NULL, config TEXT);
                CREATE TABLE IF NOT EXISTS objects(
                    oid TEXT PRIMARY KEY, revision TEXT NOT NULL, digest TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS observations(
                    oid TEXT REFERENCES objects ON DELETE CASCADE, engine TEXT NOT NULL,
                    pending TEXT NOT NULL, PRIMARY KEY(oid,engine));
            ''')
            with self.db:
                self.db.execute('INSERT OR IGNORE INTO active VALUES(1,?,NULL)',
                                (secrets.token_hex(16),))
        except Exception:
            self.close()
            raise

    def close(self):
        self.db.close()

    def _state(self):
        return self.db.execute('SELECT epoch,config FROM active WHERE id=1').fetchone()

    def current(self, ctx):
        epoch, key = self._state()
        return epoch if key and key == config_key(ctx) else None

    def _reset(self, key):
        epoch = secrets.token_hex(16)
        self.db.execute('DELETE FROM objects')
        self.db.execute('UPDATE active SET epoch=?, config=?', (epoch, key))
        return epoch

    def invalidate(self):
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            self._reset(None)

    def activate(self, ctx):
        # 仅控制面调用。即使配置回滚也不能恢复历史记录。
        key = config_key(ctx)
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            epoch = self._reset(key)
        if not key:
            raise ValueError('incomplete context')
        return epoch

    def begin(self, epoch, ctx, f, engine, *, authorized, force):
        miss = Probe(epoch, f, engine)
        with self.db:
            sql = self.db.execute
            sql('BEGIN IMMEDIATE')
            active, key = self._state()
            if not key or epoch != active:
                return miss
            if (authorized is not True or key != config_key(ctx)
                    or engine not in [e[0] for e in ctx.engines]
                    or not isinstance(f, File) or not known(f.object_id)):
                self._reset(None)
                return miss
            oid = f.object_id
            previous = sql('SELECT revision,digest FROM objects WHERE oid=?', (oid,)).fetchone()
            if not valid(f) or previous != (f.revision, f.sha256):
                sql('DELETE FROM objects WHERE oid=?', (oid,))
                if not valid(f):
                    return miss
                sql('INSERT INTO objects VALUES(?,?,?)', (oid, f.revision, f.sha256))
            pair = (oid, engine)
            row = sql('SELECT pending FROM observations WHERE oid=? AND engine=?', pair).fetchone()
            # 先消费旧记录：崩溃、未回填和并发覆盖均不得沿用它。
            nonce = secrets.token_hex(16)
            sql('INSERT OR REPLACE INTO observations VALUES(?,?,?)', (*pair, nonce))
            return Probe(epoch, f, engine, nonce, force is False and row == ('',))

    def finish(self, p, after, outcome, *, complete, effective):
        """只返回对照标签。effective 要求授权、上下文、结果均仍有效。"""
        with self.db:
            sql = self.db.execute
            sql('BEGIN IMMEDIATE')
            if not p.nonce or p.epoch != self._state()[0]:
                return 'unverified'
            oid = p.file.object_id
            args = (oid, p.engine, p.nonce)
            where = ' WHERE oid=? AND engine=? AND pending=?'
            if not sql('SELECT 1 FROM observations' + where, args).fetchone():
                return 'unverified'
            if not valid(after) or after != p.file:
                sql('DELETE FROM objects WHERE oid=?', (oid,))
                return 'unverified'
            if complete is not True or effective is not True:
                sql('DELETE FROM observations' + where, args)
                return 'unverified'
            if outcome == 'complete_no_hit':
                sql("UPDATE observations SET pending=''" + where, args)
                return 'agreement' if p.candidate else 'baseline'
            sql('DELETE FROM observations' + where, args)
            if outcome == 'hit':
                return 'false_reuse' if p.candidate else 'baseline'
            return 'unverified'


def synthetic(i, changed=False):
    rev = 'v2' if changed else 'v1'
    digest = hashlib.sha256(f'fixture:{i}:{rev}'.encode()).hexdigest()
    return File(str(i), rev, digest, True)


DEMO = Context('volume-A', 'mount-1', 'scope-A', 'grant-1', 'policy-1',
               (('alpha', '1.0', 'r1'), ('beta', '2.0', 'r2')))


def demo():
    with closing(Index()) as index:
        epoch = index.activate(DEMO)
        for phase in ('cold', 'delta'):
            counts = {name: dict(scanned=0, candidates=0, agreement=0, false_reuse=0,
                                 unverified_candidates=0) for name, _, _ in DEMO.engines}
            for i in range(10000):
                f = synthetic(i, phase == 'delta' and i < 10)
                for name, c in counts.items():
                    p = index.begin(epoch, DEMO, f, name, authorized=True, force=False)
                    # 独立假结果；专门给 beta 注入一次与历史不一致的命中。
                    actual = 'hit' if (phase, name, i) == ('delta', 'beta', 42) else 'complete_no_hit'
                    c['scanned'] += 1
                    label = index.finish(p, f, actual, complete=True, effective=True)
                    if p.candidate:
                        c['candidates'] += 1
                        c['unverified_candidates' if label == 'unverified' else label] += 1
            print(json.dumps(dict(phase=phase, changed=10 if phase == 'delta' else 0,
                                  engines=counts)))


if __name__ == '__main__':
    if sys.argv[1:] != ['synthetic']:
        sys.exit('usage: python3 -B shadow_index.py synthetic')
    demo()
