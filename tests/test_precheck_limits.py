#!/usr/bin/env python3
"""precheck_limits：INSTREAM 前预判「clamd 的 OK 敢不敢当干净缓存」。

背景（4.2.48 测试机三样本实测）：zip 展开 450MB / 嵌套 20 层 / 15000 条目，clamd 全部返回 `stream: OK`，
日志零提示。截断 OK 与真干净在响应层不可区分 → 此前一律进扫描缓存 → zip 第 401MB 后的 payload 永久免检。

契约：
- 返回 None  = 不是容器，或容器在限制内 → clamd 说 OK 就可以缓存
- 返回 str   = 可能被截断的原因 → 调用方标 partial，不缓存、不补查、进 coverage 告警
- 只读头部：zip 走中央目录不解压；rar/7z 只认签名；任何解析异常 → partial（证明不了安全就按不安全）
- 嵌套容器看魔数不看扩展名（.bin 伪装的 zip 也要抓）
- 代价：4759 条目 deflate zip 实测 53ms（11µs/条目），远低于 clamd 本身
"""
import io
import os
import sys
import tempfile
import unittest
import unittest.mock
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "fpk", "app"))

import clamd  # noqa: E402


def _zip(entries, compression=zipfile.ZIP_STORED):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as z:
        for name, data in entries:
            z.writestr(name, data)
    return buf.getvalue()


class PrecheckLimits(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.d, ignore_errors=True))

    def _put(self, name, data):
        p = os.path.join(self.d, name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    # ---- 非容器：None ----
    def test_plain_file_is_none(self):
        self.assertIsNone(clamd.precheck_limits(self._put("a.jpg", b"\xff\xd8\xff\xe0" + b"\0" * 200)))

    def test_tiny_file_is_none(self):
        self.assertIsNone(clamd.precheck_limits(self._put("t", b"ab")))

    def test_missing_file_is_partial(self):
        self.assertIsNotNone(clamd.precheck_limits(os.path.join(self.d, "nope")))

    # ---- zip 在限制内：None ----
    def test_small_zip_is_none(self):
        p = self._put("ok.zip", _zip([("a.txt", b"hello" * 100), ("b/c.txt", b"world" * 50)]))
        self.assertIsNone(clamd.precheck_limits(p))

    def test_office_docx_is_none(self):
        # docx 本身是 zip，条目是 xml，不含嵌套容器 → 展开大小在限内 → 可缓存
        p = self._put("r.docx", _zip([("[Content_Types].xml", b"<Types/>" * 20), ("word/doc.xml", b"<w:body/>" * 50)]))
        self.assertIsNone(clamd.precheck_limits(p))

    # ---- 三种炸弹 ----
    def test_overscan_zip(self):
        # 不真写 450MB：patch 常量让阈值变小，用真 zip 结构验证「展开大小」分支
        entries = [("big%d.bin" % i, b"A" * 200_000) for i in range(5)]  # 1MB 展开
        p = self._put("over.zip", _zip(entries, zipfile.ZIP_DEFLATED))
        with unittest.mock.patch.object(clamd, "CLAM_MAX_SCAN_SIZE", 1_000_000):
            r = clamd.precheck_limits(p)
        self.assertIsNotNone(r)
        self.assertIn("MaxScanSize", r)

    def test_flood_zip(self):
        with unittest.mock.patch.object(clamd, "CLAM_MAX_FILES", 10):
            p = self._put("flood.zip", _zip([("f%02d.txt" % i, b"x" * 64) for i in range(20)]))
            r = clamd.precheck_limits(p)
        self.assertIsNotNone(r)
        self.assertIn("MaxFiles", r)

    def test_nested_zip_by_extension(self):
        inner = _zip([("x.txt", b"payload")])
        p = self._put("outer.zip", _zip([("a.txt", b"hi"), ("doc.zip", inner)]))
        r = clamd.precheck_limits(p)
        self.assertIsNotNone(r)
        self.assertIn("容器", r)

    def test_nested_zip_disguised_by_magic(self):
        """扩展名改成 .bin 也要抓：看魔数不看扩展名。"""
        inner = _zip([("x.txt", b"payload" * 10)])
        p = self._put("outer.zip", _zip([("data.bin", inner)]))
        r = clamd.precheck_limits(p)
        self.assertIsNotNone(r)
        self.assertIn("魔数", r)

    def test_nested_7z_gz_pe_by_magic(self):
        for name, head in (("p.7z", b"7z\xbc\xaf\x27\x1c"), ("p.gz", b"\x1f\x8b\x08\x00"), ("p.exe", b"MZ\x90\x00")):
            with self.subTest(name):
                p = self._put("o.zip", _zip([(name, head + b"\0" * 32)]))
                self.assertIsNotNone(clamd.precheck_limits(p))

    # ---- rar / 7z 外层 ----
    def test_rar_7z_outer_is_partial(self):
        self.assertIn("rar/7z", clamd.precheck_limits(self._put("a.rar", b"Rar!\x1a\x07\x00" + b"\0" * 64)))
        self.assertIn("rar/7z", clamd.precheck_limits(self._put("a.7z", b"7z\xbc\xaf\x27\x1c" + b"\0" * 64)))

    # ---- 损坏 / 加密 ----
    def test_broken_zip_is_partial(self):
        p = self._put("bad.zip", b"PK\x03\x04" + b"\xff" * 100)
        r = clamd.precheck_limits(p)
        self.assertIsNotNone(r)
        self.assertIn("解析失败", r)

    def test_encrypted_entry_is_partial(self):
        # 加密条目 z.open 会抛 RuntimeError（需要密码）→ 证明不了不是容器 → partial
        # stdlib zipfile 不能写加密条目，直接 patch ZipFile.open 模拟。patch 必须在建完 zip **之后**开，
        # 否则连 _put 里的 writer 都被拦（第一次跑就是这样 error 的）。
        p = self._put("enc.zip", _zip([("a.txt", b"hello" * 10)]))
        with unittest.mock.patch("zipfile.ZipFile.open", side_effect=RuntimeError("password required")):
            r = clamd.precheck_limits(p)
        self.assertIsNotNone(r)
        self.assertIn("不可读", r)

    # ---- 常量与 conf 一致 ----
    def test_conf_constants_match_written_conf(self):
        """_write_conf 写进 clamd.conf 的值必须来自同一份常量，否则预判阈值与 clamd 真实限制漂移。"""
        with unittest.mock.patch.object(clamd, "_settings_loader", None):
            conf, _, _ = clamd._write_conf()
        with open(conf, encoding="utf-8") as f:
            text = f.read()
        self.assertIn("MaxScanSize %dM" % (clamd.CLAM_MAX_SCAN_SIZE // 1048576), text)
        self.assertIn("MaxFiles %d" % clamd.CLAM_MAX_FILES, text)
        self.assertIn("MaxRecursion %d" % clamd.CLAM_MAX_RECURSION, text)
        self.assertIn("MaxFileSize %dM" % (clamd.MAX_STREAM // 1048576), text)


if __name__ == "__main__":
    unittest.main()
