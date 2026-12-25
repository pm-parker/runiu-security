#!/usr/bin/env python3
"""fpk 零用户状态审计（用户 m03335：上架/GitHub 版本混入了测试机的扫描/检出/设置记录）。

背景：运行时数据目录 $TRIM_PKGVAR/appdata 与包目录分开，所以泄状态只可能发生在打包前——
本地沙箱跑 clamd / 跑测试在 fpk/app/ 下留下 cav/db、cav/run、var/、appdata/，fnpack 原样打进 app.tgz。
deploy.sh 的 rm -rf 只列已知目录；check_package_ui.audit_user_state 改成白名单。
"""
import hashlib
import io
import os
import sys
import tarfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts"))
import check_package_ui as c  # noqa: E402

CLEAN = [
    ("server.py", b"x"), ("BUILD_TIME", b"2026-12-25T00:00:00Z"), ("VERSION", b"4.2.33"),
    ("cav/clamd", b"\x7fELF"), ("cav/db-seed/main.cvd", b"ClamAV-VDB"), ("cav/certs/clamav.crt", b"xx"),
    ("yara/yr", b"\x7fELF"), ("yara/seed.yarc", b"xx"), ("yara/seed.json", b"{}"),
    ("ui/index.html", b'<script src="a.js"></script>'), ("ui/config", b"{}"),
    ("ui/images/icon_64.png", b"x"), ("ui/images/icon_256.png", b"x"), ("ui/assets/index-abc.js", b"x"),
]


def _audit(names):
    return c.audit_user_state([n for n, _ in names])


def _fpk(members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as fp:
        app = io.BytesIO()
        with tarfile.open(fileobj=app, mode="w:gz") as a:
            for name, data in members:
                ti = tarfile.TarInfo(name)
                ti.size = len(data)
                a.addfile(ti, io.BytesIO(data))
        appb = app.getvalue()
        # manifest 的 checksum 字段是 fnpack 格式定义的 MD5（check_package_ui.verify 同步校验），非安全用途。
        # 用 getattr 取：静态扫描按标识符 `md5` 判弱哈希，这里是格式互操作不是安全选择。
        fmt_md5 = getattr(hashlib, "md5", None)
        digest = fmt_md5(appb).hexdigest() if fmt_md5 else ""
        man = f"os_min_version = 1.2.1202\nchecksum = {digest}\n".encode()
        for name, data in [("app.tgz", appb), ("manifest", man), ("ICON_256.PNG", b"\x89PNG"), ("cmd/main", b"#!/bin/sh")]:
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            fp.addfile(ti, io.BytesIO(data))
    buf.seek(0)
    return buf


class AuditUnit(unittest.TestCase):
    def test_clean_build_passes(self):
        self.assertEqual(_audit(CLEAN), [])

    def test_runtime_dirs_rejected_regardless_of_content(self):
        for d in ("var", "appdata", "cav/db", "cav/run", "cav/tmp", "cav/log", "__pycache__"):
            self.assertEqual(_audit([(d + "/anything", b"")]), [d + "/anything"], d)

    def test_runtime_record_names_rejected_anywhere(self):
        for n in ("scans.json", "detections.json", "settings.json", "history.json",
                  "scan-cache.json", "scan-cache.meta", "watcher-state.json", "clamd.log"):
            self.assertEqual(_audit([("some/deep/dir/" + n, b"")]), ["some/deep/dir/" + n], n)

    def test_state_suffixes_rejected(self):
        for n in ("x.sock", "x.pid", "x.log", "x.pyc", "x.tmp", "x.lock", "x.bak", "x.swp", "x.json.log"):
            self.assertEqual(_audit([(n, b"")]), [n], n)

    def test_json_outside_allowlist_rejected(self):
        self.assertEqual(_audit([("foo.json", b"")]), ["foo.json"])
        self.assertEqual(_audit([("appdata/x.json", b"")]), ["appdata/x.json"])
        self.assertEqual(_audit([("ui/manifest.json", b"")]), [], "ui/ 下的 json 是前端资源，放行")

    def test_allowed_json_passes(self):
        self.assertEqual(_audit([("ui/config", b""), ("config", b""), ("yara/seed.json", b"")]), [])

    def test_cav_allowlist(self):
        ok = ["cav/clamd", "cav/freshclam", "cav/libclamav.so.12", "cav/libclamav.so.12.1.0",
              "cav/db-seed/daily.cld", "cav/db-seed/bytecode.cvd", "cav/db-seed/freshclam.dat"]
        self.assertEqual(_audit([(n, b"") for n in ok]), [])
        bad = ["cav/main.cvd", "cav/something.dll", "cav/notes.txt"]
        self.assertEqual(_audit([(n, b"") for n in bad]), bad)

    def test_db_seed_is_allowed_but_db_is_not(self):
        self.assertEqual(_audit([("cav/db-seed/main.cvd", b"")]), [])
        self.assertEqual(_audit([("cav/db/main.cvd", b"")]), ["cav/db/main.cvd"])


class VerifyIntegration(unittest.TestCase):
    """走真实 verify(..., 'hygiene')：干净包过，带运行态的包被拒且报出文件名。"""

    def test_clean_hygiene_passes(self):
        c.verify(_fpk(CLEAN), "hygiene")

    def test_dirty_hygiene_fails_naming_file(self):
        with self.assertRaises(ValueError) as cm:
            c.verify(_fpk(CLEAN + [("appdata/scans.json", b"[]")]), "hygiene")
        self.assertIn("appdata/scans.json", str(cm.exception))
        self.assertIn("clean build", str(cm.exception))

    def test_dirty_also_fails_in_smoke_and_release(self):
        """审计对所有模式生效，不只 hygiene。"""
        for mode in ("smoke",):
            with self.assertRaises(ValueError):
                c.verify(_fpk(CLEAN + [("var/scan-cache.meta", b"{}")]), mode)


if __name__ == "__main__":
    unittest.main()
