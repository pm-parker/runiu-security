#!/usr/bin/env python3
"""P3-2：热路径重复读盘。

盘点事实（真机）：
- settings() 每次 open+json.load；被 22 处调用，_watch_loop 2s 一次 + 前端 10s 轮询 5 个接口
- clamd.db_version() 每次调 thirdparty_status() → 把每个第三方库文件（几 MB）逐行读完数签名；
  status() 被首页轮询 → 每 10s 读几 MB 磁盘
- engine_yara.db_version() 每次 open meta.json

修复：
- server._load_json_cached：按 (ino, mtime_ns, size) 指纹缓存；_save_json 写后主动失效
- perf.mtime_cached：按依赖指纹缓存只读函数（clamd.db_version 按 DB_DIR 快照 + 勾选列表；engine_yara 按 meta.json）
"""
import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(os.path.dirname(HERE), "fpk", "app")
sys.path.insert(0, APP)
_CACHE = os.environ.get("DEFEND_TEST_CACHE") or tempfile.mkdtemp(prefix="runiu-p32-")
os.environ.setdefault("DEFEND_DATA_DIR", tempfile.mkdtemp(prefix="runiu-p32-data-", dir=_CACHE))

import server  # noqa: E402
import perf  # noqa: E402


def _bump_mtime(path, delta_ns=1_000_000_000):
    st = os.stat(path)
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + delta_ns))


class LoadJsonCached(unittest.TestCase):
    def setUp(self):
        server._json_cache.clear()
        self.d = tempfile.mkdtemp(prefix="jc-", dir=_CACHE)
        self.p = os.path.join(self.d, "s.json")

    def _w(self, obj):
        with open(self.p, "w", encoding="utf-8") as f:
            json.dump(obj, f)

    def test_second_read_hits_cache(self):
        self._w({"a": 1})
        with mock.patch.object(server, "_load_json", wraps=server._load_json) as lj:
            self.assertEqual(server._load_json_cached(self.p, {}), {"a": 1})
            self.assertEqual(server._load_json_cached(self.p, {}), {"a": 1})
            self.assertEqual(server._load_json_cached(self.p, {}), {"a": 1})
        self.assertEqual(lj.call_count, 1, "指纹不变只读盘 1 次")

    def test_external_write_invalidates(self):
        """另一个进程（如 freshclam / watcher）改了文件：下一次读必须看到新内容。"""
        self._w({"a": 1})
        self.assertEqual(server._load_json_cached(self.p, {})["a"], 1)
        self._w({"a": 2})
        _bump_mtime(self.p)  # 保证 mtime 变（同秒内写且 size 相同的极端情况）
        self.assertEqual(server._load_json_cached(self.p, {})["a"], 2)

    def test_save_json_invalidates_immediately(self):
        """save_settings 走 _save_json（os.replace 换 inode）→ 下一次 settings() 立即生效，不等 TTL。"""
        self._w({"a": 1})
        server._load_json_cached(self.p, {})
        server._save_json(self.p, {"a": 99})
        self.assertEqual(server._load_json_cached(self.p, {})["a"], 99)

    def test_same_size_same_ns_write_distinguished_by_ino(self):
        """os.replace 换 inode：即使 mtime_ns 与 size 都一样（极快连续写），ino 不同也重读。"""
        self._w({"a": 1})
        self.assertEqual(server._load_json_cached(self.p, {})["a"], 1)
        st = os.stat(self.p)
        tmp = self.p + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"a": 2}, f)
        os.utime(tmp, ns=(st.st_atime_ns, st.st_mtime_ns))
        os.replace(tmp, self.p)
        self.assertEqual(os.stat(self.p).st_size, st.st_size, "前提：size 相同")
        self.assertEqual(server._load_json_cached(self.p, {})["a"], 2)

    def test_missing_file_returns_default_and_clears(self):
        self._w({"a": 1})
        server._load_json_cached(self.p, {})
        os.unlink(self.p)
        self.assertEqual(server._load_json_cached(self.p, {"d": 1}), {"d": 1})
        self.assertNotIn(self.p, server._json_cache)

    def test_corrupt_file_not_cached(self):
        """半写入/损坏 → 返回 default 但不入缓存，修好后下一次读立即正常。"""
        with open(self.p, "w", encoding="utf-8") as f:
            f.write("{not json")
        self.assertEqual(server._load_json_cached(self.p, {}), {})
        self.assertNotIn(self.p, server._json_cache, "解析失败不能入缓存")
        self._w({"ok": True})
        self.assertEqual(server._load_json_cached(self.p, {}), {"ok": True})

    def test_empty_file_is_cached(self):
        open(self.p, "w").close()
        self.assertEqual(server._load_json_cached(self.p, {}), {})
        self.assertIn(self.p, server._json_cache, "空文件 = 合法 {}，要缓存")

    def test_settings_reads_cached(self):
        with mock.patch.object(server, "SETTINGS_FILE", self.p):
            self._w({"engine_av": False})
            with mock.patch.object(server, "_load_json", wraps=server._load_json) as lj:
                for _ in range(10):
                    self.assertFalse(server.settings()["engine_av"])
            self.assertEqual(lj.call_count, 1)


class MtimeCached(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="mc-", dir=_CACHE)
        self.a = os.path.join(self.d, "a.txt")
        self.b = os.path.join(self.d, "b.txt")
        for p in (self.a, self.b):
            with open(p, "w") as f:
                f.write("x")
        self.calls = 0

    def _fn(self):
        @perf.mtime_cached(lambda: [self.a, self.b, lambda: self.extra()])
        def f():
            self.calls += 1
            return self.calls
        return f

    def extra(self):
        return getattr(self, "_extra", 0)

    def test_hit_until_dep_changes(self):
        f = self._fn()
        self.assertEqual([f(), f(), f()], [1, 1, 1])
        with open(self.a, "w") as f2:
            f2.write("yy")
        self.assertEqual(f(), 2, "a.txt 变了要重算")
        self.assertEqual(f(), 2)
        os.unlink(self.b)
        self.assertEqual(f(), 3, "依赖消失也是状态变化")
        self.assertEqual(f(), 3)

    def test_callable_dep(self):
        f = self._fn()
        f()
        self._extra = 7   # 不碰任何文件，只改 callable 依赖的返回值
        self.assertEqual(f(), 2)

    def test_exception_not_cached(self):
        @perf.mtime_cached(lambda: [self.a])
        def g():
            self.calls += 1
            raise RuntimeError("boom")
        for _ in range(2):
            with self.assertRaises(RuntimeError):
                g()
        self.assertEqual(self.calls, 2, "抛异常不缓存，每次都重试")

    def test_cache_clear(self):
        f = self._fn()
        f()
        f.cache_clear()
        self.assertEqual(f(), 2)

    def test_dir_fingerprint_tracks_add_remove(self):
        fp0 = perf.dir_fingerprint(self.d)
        c = os.path.join(self.d, "c.txt")
        with open(c, "w") as fh:
            fh.write("z")
        fp1 = perf.dir_fingerprint(self.d)
        self.assertNotEqual(fp0, fp1)
        os.unlink(c)
        self.assertEqual(perf.dir_fingerprint(self.d), fp0)
        self.assertEqual(perf.dir_fingerprint(os.path.join(self.d, "nope")), (), "目录不存在 = 空指纹（稳定可缓存）")


class ClamdDbVersionCached(unittest.TestCase):
    """真实 clamd.db_version：库文件没变就不该再逐行数签名。"""

    def test_thirdparty_file_read_once(self):
        import clamd
        d = tempfile.mkdtemp(prefix="cav-", dir=_CACHE)
        # 造一个最小 CVD 头（ClamAV-VDB: date: version: sigs: ...）
        with open(os.path.join(d, "daily.cvd"), "wb") as f:
            f.write(b"ClamAV-VDB: 18 Dec 2026 02-00 +0000: 28211: 1500: x\n" + b"\x00" * 100)
        cat = clamd.THIRD_PARTY_CATALOG[0]
        tp = os.path.join(d, cat[1])
        with open(tp, "w", encoding="utf-8") as f:
            f.write("# comment\n" + "Hooter.:0:0:abcdef\n" * 5000)   # 5000 行签名
        with mock.patch.object(clamd, "DB_DIR", d), \
             mock.patch.object(clamd, "thirdparty_selected", return_value=[cat[0]]), \
             mock.patch("builtins.open", wraps=open) as op:
            v1 = clamd.db_version()
            n_open = op.call_count
            v2 = clamd.db_version()
            v3 = clamd.db_version()
        self.assertEqual(v1, v2, v3)
        self.assertEqual(v1["thirdparty"][0]["sigs"], 5000)
        self.assertLessEqual(op.call_count, n_open, "缓存命中后不再 open 任何文件（之前每次读完 5000 行）")

    def test_db_file_replace_recomputes(self):
        import clamd
        d = tempfile.mkdtemp(prefix="cav2-", dir=_CACHE)
        p = os.path.join(d, "daily.cvd")
        with open(p, "wb") as f:
            f.write(b"ClamAV-VDB: 18 Dec 2026 02-00 +0000: 28211: 1500: x\n")
        with mock.patch.object(clamd, "DB_DIR", d), mock.patch.object(clamd, "thirdparty_selected", return_value=[]):
            self.assertEqual(clamd.db_version()["daily"], 28211)
            time.sleep(0.01)
            with open(p, "wb") as f:
                f.write(b"ClamAV-VDB: 18 Dec 2026 10-00 +0000: 28212: 1501: x\n")
            self.assertEqual(clamd.db_version()["daily"], 28212, "freshclam 换库后下一次调用立即看到新版本")

    def test_selection_change_recomputes(self):
        """用户取消勾选某个第三方库：文件没变但结果要变。"""
        import clamd
        d = tempfile.mkdtemp(prefix="cav3-", dir=_CACHE)
        with open(os.path.join(d, "daily.cvd"), "wb") as f:
            f.write(b"ClamAV-VDB: 18 Dec 2026 02-00 +0000: 28211: 1500: x\n")
        cat = clamd.THIRD_PARTY_CATALOG[0]
        with open(os.path.join(d, cat[1]), "w", encoding="utf-8") as f:
            f.write("Hooter.:0:0:abcdef\n" * 10)
        with mock.patch.object(clamd, "DB_DIR", d):
            with mock.patch.object(clamd, "thirdparty_selected", return_value=[cat[0]]):
                self.assertIn("thirdparty", clamd.db_version())
            with mock.patch.object(clamd, "thirdparty_selected", return_value=[]):
                self.assertNotIn("thirdparty", clamd.db_version())


if __name__ == "__main__":
    unittest.main()
