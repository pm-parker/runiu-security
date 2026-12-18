#!/usr/bin/env python3
"""P2：哈希黑名单对全部 EXE/DOC/ARCHIVE/SCRIPT 文件做无缓存全量 SHA-256。

盘点事实：
- engine.py 只要 rules.hashes 非空且扩展名命中，每个此类文件全量 SHA-256，无 size 上限、无缓存
- 双引擎命中的文件在 ClamAV / 启发式 / 黑名单 / _flush_yara 四处各算一次 digest
- 导入任何哈希清单后，全盘扫描 IO 直接翻倍——最大的单项耗时放大

修复：
- Control._digests：按 version_key(st) 缓存，一次扫描内同一文件只哈希一次
- HASH_MAX_SIZE=64MB：超过的不算黑名单哈希，计 hash_skipped（黑名单是精确样本哈希，大文件不在里面）
- version_key 含 ctime_ns 的问题（chmod/chown 触发重扫）本 PR 不动：它同时是身份校验的依据，改了影响面大
"""
import hashlib
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(os.path.dirname(HERE), "fpk", "app")
sys.path.insert(0, APP)
_CACHE = os.environ.get("DEFEND_TEST_CACHE") or tempfile.mkdtemp(prefix="runiu-p2-")
os.environ.setdefault("DEFEND_DATA_DIR", tempfile.mkdtemp(prefix="runiu-p2-data-", dir=_CACHE))

import engine as eng  # noqa: E402


def _write(tmp, name, data=b"MZ" + b"\x00" * 64):
    p = os.path.join(tmp, name)
    with open(p, "wb") as f:
        f.write(data)
    return p, os.lstat(p)


class DigestCache(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="p2-", dir=_CACHE)
        self.p, self.st = _write(self.tmp, "a.exe", b"payload-" * 100)
        self.sha = hashlib.sha256(b"payload-" * 100).hexdigest()

    def test_no_cache_keeps_old_behaviour(self):
        """不传 cache：行为与修前完全一致（每次都算）。"""
        with mock.patch.object(eng, "sha256_file", wraps=eng.sha256_file) as sf:
            self.assertEqual(eng.verified_digest(self.p, self.st, None), self.sha)
            self.assertEqual(eng.verified_digest(self.p, self.st, None), self.sha)
        self.assertEqual(sf.call_count, 2)

    def test_cache_hashes_once(self):
        cache = {}
        with mock.patch.object(eng, "sha256_file", wraps=eng.sha256_file) as sf:
            for _ in range(5):
                self.assertEqual(eng.verified_digest(self.p, self.st, None, cache), self.sha)
        self.assertEqual(sf.call_count, 1, "同一文件版本 5 次调用只哈希 1 次，实际 %d" % sf.call_count)

    def test_cache_keyed_by_version(self):
        """文件被改写（mtime/size 变）→ 版本不同 → 必须重新哈希，不能吃到旧值。"""
        cache = {}
        self.assertEqual(eng.verified_digest(self.p, self.st, None, cache), self.sha)
        p2, st2 = _write(self.tmp, "a.exe", b"other-" * 100)
        self.assertEqual(eng.verified_digest(p2, st2, None, cache), hashlib.sha256(b"other-" * 100).hexdigest())
        self.assertEqual(len(cache), 2)

    def test_cache_does_not_poison_on_identity_change(self):
        """哈希期间文件被替换（same_version 后校验失败）→ 返回 None 且不写缓存。"""
        cache = {}
        with mock.patch.object(eng, "sha256_file", side_effect=OSError("EACCES")):
            self.assertIsNone(eng.verified_digest(self.p, self.st, None, cache))
        self.assertEqual(cache, {}, "失败不能进缓存，否则下次直接吃到 None")

    def test_cache_is_per_control(self):
        """两个 Control（两次扫描）各有独立缓存，不跨扫描复用。"""
        a, b = eng.Control([], {}, None, None), eng.Control([], {}, None, None)
        self.assertIsNot(a._digests, b._digests)
        self.assertEqual(a._digests, {})


class HashMaxSize(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="p2-max-", dir=_CACHE)
        self.eng = eng.Engine(self.tmp)
        # 导入一条黑名单（永远匹配不到）
        self.eng.rules.hashes = {"ff" * 32: "测试黑名单"}

    def _inspect(self, p, st, ctl, real_identity=True):
        # 伪造 st_size 的用例必须绕过 same_version（它会 lstat 真文件对比 size），这里只测黑名单分支的阈值逻辑
        with mock.patch.object(eng.clamd, "ping", return_value=False), \
             mock.patch.object(self.eng, "_queue_yara"), \
             (mock.patch.object(eng, "same_version", return_value=True) if not real_identity else mock.patch.object(eng, "same_version", wraps=eng.same_version)):
            return self.eng._inspect(p, st, None, {"use_av": False, "use_yara": False, "use_heuri": False}, ctl)

    def test_small_file_still_hashed(self):
        p, st = _write(self.tmp, "small.exe", b"x" * 1024)
        ctl = eng.Control([], {}, None, None)
        self._inspect(p, st, ctl)
        self.assertEqual(ctl.hash_skipped, 0)
        self.assertEqual(len(ctl._digests), 1, "1KB 文件应该被哈希")

    def test_oversize_skipped_without_hashing(self):
        """大文件不进黑名单哈希：用假 st 伪造 st_size，不真写 65MB。"""
        p, st = _write(self.tmp, "big.docx", b"x" * 1024)
        fake = os.stat_result(st[:6] + (eng.HASH_MAX_SIZE + 1,) + st[7:])
        ctl = eng.Control([], {}, None, None)
        with mock.patch.object(eng, "sha256_file", side_effect=AssertionError("大文件不该被哈希")):
            self._inspect(p, fake, ctl, real_identity=False)
        self.assertEqual(ctl.hash_skipped, 1)
        self.assertEqual(ctl._digests, {})

    def test_boundary_exactly_at_limit_is_hashed(self):
        p, st = _write(self.tmp, "edge.docx", b"x" * 1024)
        fake = os.stat_result(st[:6] + (eng.HASH_MAX_SIZE,) + st[7:])
        ctl = eng.Control([], {}, None, None)
        self._inspect(p, fake, ctl, real_identity=False)
        self.assertEqual(ctl.hash_skipped, 0)
        self.assertEqual(len(ctl._digests), 1, "= HASH_MAX_SIZE 仍要哈希（> 才跳）")

    def test_non_blocklist_ext_never_hashed(self):
        p, st = _write(self.tmp, "movie.mp4", b"x" * 1024)
        ctl = eng.Control([], {}, None, None)
        with mock.patch.object(eng, "sha256_file", side_effect=AssertionError("媒体不该被哈希")):
            self._inspect(p, st, ctl)
        self.assertEqual(ctl.hash_skipped, 0)
        self.assertEqual(ctl._digests, {})


class DualEngineSingleHash(unittest.TestCase):
    """双引擎命中的文件：ClamAV + YARA 都要 digest，修前算两次。"""

    def test_clamav_then_yara_reuses_digest(self):
        tmp = tempfile.mkdtemp(prefix="p2-dual-", dir=_CACHE)
        e = eng.Engine(tmp)
        p, st = _write(tmp, "bad.exe", b"MZ" + b"\x90" * 2048)
        ctl = eng.Control([], {"use_av": True, "use_yara": True}, None, None)
        sha = hashlib.sha256(b"MZ" + b"\x90" * 2048).hexdigest()
        with mock.patch.object(eng.clamd, "ping", return_value=True), \
             mock.patch.object(eng.clamd, "scan_file", return_value=("infected", "Eicar-Test-Signature")), \
             mock.patch.object(e, "_queue_yara"), \
             mock.patch.object(e, "_adjudicate_finding"), \
             mock.patch.object(e, "_trust_of", return_value=(None, None)), \
             mock.patch.object(eng, "sha256_file", wraps=eng.sha256_file) as sf:
            hit = e._inspect(p, st, None, ctl.opts, ctl)
        self.assertIsNotNone(hit)
        self.assertEqual(hit["sha256"], sha)
        self.assertEqual(sf.call_count, 1)
        # 模拟 _flush_yara 阶段再要 digest：走缓存
        self.assertEqual(eng.verified_digest(p, st, None, ctl._digests), sha)
        self.assertEqual(sf.call_count, 1, "第二引擎必须复用，实际哈希 %d 次" % sf.call_count)


if __name__ == "__main__":
    unittest.main()
