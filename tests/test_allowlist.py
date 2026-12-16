"""白名单单测：dpkg 路径/md5 索引、篡改检测、用户层、fpk sha256 索引、查询优先级。"""
import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fpk" / "app"))
import allowlist as A  # noqa: E402


def _md5(b):
    return getattr(hashlib, "md5")(b).hexdigest()


class DpkgIndex(unittest.TestCase):
    def test_parse_md5sums_file(self):
        """build_dpkg_index：只收 32 位 md5 + 路径，路径前补 /，去 ./ 前缀。"""
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "bash.md5sums"), "w") as f:
                f.write("2a76f5df90ba1375b6e6d825c4a28b2d  bin/bash\n")
                f.write("12c7981c8fed81743552e47dd4b1483e  usr/bin/bashbug\n")
                f.write("garbage line\n")
                f.write("zz  relative/path\n")   # 坏 md5 长度 → 跳过
            idx = A.build_dpkg_index(base=d)
            self.assertEqual(idx, {"/bin/bash": ("bash", "2a76f5df90ba1375b6e6d825c4a28b2d"),
                                   "/usr/bin/bashbug": ("bash", "12c7981c8fed81743552e47dd4b1483e")})

    def test_missing_dir_returns_empty(self):
        self.assertEqual(A.build_dpkg_index(base="/nonexistent/xyz"), {})


class Lookup(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        A.init(self.tmp)
        self._reset()

    def tearDown(self):
        self._reset()

    def _reset(self):
        A._dpkg_index = None
        A._fpk_index = None
        A._user = None
        p = os.path.join(self.tmp, "allowlist-user.json")
        if os.path.exists(p):
            os.remove(p)

    def test_dpkg_match_by_path_and_md5(self):
        f = os.path.join(self.tmp, "bash")
        with open(f, "wb") as fh:
            fh.write(b"hello")
        A._dpkg_index = {os.path.realpath(f): ("bash", _md5(b"hello"))}
        hit = A.lookup(f, sha256=None, md5=_md5(b"hello"))
        self.assertIsNotNone(hit)
        self.assertEqual((hit.source, hit.kind, hit.trusted_allow), ("dpkg:bash", "match", False))

    def test_dpkg_tampered_when_md5_differs(self):
        f = os.path.join(self.tmp, "bash")
        with open(f, "wb") as fh:
            fh.write(b"evil")
        A._dpkg_index = {os.path.realpath(f): ("bash", _md5(b"hello"))}
        hit = A.lookup(f, md5=_md5(b"evil"))
        self.assertEqual(hit.kind, "tampered")
        self.assertIn("篡改", hit.label)

    def test_dpkg_without_md5_is_weak_match(self):
        f = os.path.join(self.tmp, "bash")
        open(f, "wb").close()
        A._dpkg_index = {os.path.realpath(f): ("bash", "x" * 32)}
        hit = A.lookup(f)
        self.assertEqual(hit.kind, "match")
        self.assertIn("未校验", hit.label)

    def test_user_trust_beats_dpkg(self):
        f = os.path.join(self.tmp, "bash")
        with open(f, "wb") as fh:
            fh.write(b"hello")
        sha = hashlib.sha256(b"hello").hexdigest()
        A._dpkg_index = {os.path.realpath(f): ("bash", _md5(b"hello"))}
        A.trust_user(sha, f, note="test")
        hit = A.lookup(f, sha256=sha, md5=_md5(b"hello"))
        self.assertEqual(hit.source, "user")
        self.assertTrue(hit.trusted_allow)
        self.assertTrue(A.untrust_user(sha))
        self.assertEqual(A.lookup(f, sha256=sha, md5=_md5(b"hello")).source, "dpkg:bash")

    def test_user_trust_persists_and_lists(self):
        sha = hashlib.sha256(b"x").hexdigest()
        A.trust_user(sha, "/tmp/x", "n")
        A._user = None  # 重新从磁盘加载
        items = A.list_user()
        self.assertEqual(items, [{"sha256": sha, "path": "/tmp/x", "note": "n", "ts": items[0]["ts"]}])

    def test_fpk_match_by_sha256(self):
        sha = hashlib.sha256(b"app").hexdigest()
        A._fpk_index = {sha: ("fpk:runiu-cleaner:1.1.3", "runiu-cleaner")}
        hit = A.lookup("/vol1/@appcenter/runiu-cleaner/main", sha256=sha)
        self.assertEqual((hit.source, hit.trusted_allow), ("fpk:runiu-cleaner:1.1.3", True))

    def test_no_match_returns_none(self):
        A._dpkg_index, A._fpk_index = {}, {}
        self.assertIsNone(A.lookup("/vol1/1000/photo.jpg", sha256="ab" * 32))


class FpkIndex(unittest.TestCase):
    def test_build_skips_self_and_nonexec(self):
        with tempfile.TemporaryDirectory() as d:
            for app, files in {"runiu-security": ["a.sh"], "foo": ["main", "x.png", "ui/index.html"], "bar": ["VERSION", "run.sh"]}.items():
                root = os.path.join(d, app)
                os.makedirs(os.path.join(root, "ui"))
                for fn in files:
                    p = os.path.join(root, fn)
                    os.makedirs(os.path.dirname(p), exist_ok=True)
                    with open(p, "wb") as fh:
                        fh.write(app.encode() + fn.encode())
            with mock.patch.object(A, "APP_DIR", d):
                idx = A.build_fpk_index()
            labels = {v[0] for v in idx.values()}
            self.assertIn("fpk:foo:?", labels)
            self.assertIn("fpk:bar:barVERSION", labels)   # VERSION 文件内容整段作为版本
            self.assertNotIn("runiu-security", {v[1] for v in idx.values()})
            names = set()
            for app, files in {"foo": ["main", "run.sh"], "bar": ["VERSION", "run.sh"]}.items():
                for fn in files:
                    names.add(app + fn)
            # 只收可执行/脚本；x.png 不收
            self.assertFalse(any(k == hashlib.sha256(b"foox.png").hexdigest() for k in idx))


if __name__ == "__main__":
    unittest.main()
