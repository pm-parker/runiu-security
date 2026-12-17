"""关于页/组件接口的 YARA-X 版本（真机 4.1.13 复现：版本永远空白）。

根因：api_v1._yara_x_version 用了 `srv.engine_yara.YR`，而 engine_yara 模块里只有 `YR_BIN`
→ AttributeError 被 except 吞掉 → components 里 YARA-X version 恒为 ""。
锁定：① 用真实模块属性名能解析出版本号；② 二进制缺失/不可执行时返回 ""；③ 成功后缓存、失败不缓存。
"""
import os
import stat
import sys
import tempfile
import unittest

sys.path.insert(0, "fpk/app")
import api_v1
import engine_yara


class YaraXVersion(unittest.TestCase):
    def setUp(self):
        self._old_bin = engine_yara.YR_BIN
        self._old_cache = api_v1._yr_ver["v"]
        api_v1._yr_ver["v"] = ""

    def tearDown(self):
        engine_yara.YR_BIN = self._old_bin
        api_v1._yr_ver["v"] = self._old_cache

    class _Srv:
        engine_yara = engine_yara

    def _fake_yr(self, body):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "yr")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(body)
        os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR)
        return p

    def test_module_exposes_YR_BIN_not_YR(self):
        """回归锁：模块属性名是 YR_BIN；api_v1 不得再引用不存在的 YR。"""
        self.assertTrue(hasattr(engine_yara, "YR_BIN"))
        src = open(os.path.join(os.path.dirname(api_v1.__file__), "api_v1.py"), encoding="utf-8").read()
        self.assertNotIn("engine_yara.YR,", src, "不得使用不存在的 engine_yara.YR")
        self.assertNotIn("engine_yara.YR)", src)

    def test_parses_version_from_yr_output(self):
        engine_yara.YR_BIN = self._fake_yr("#!/bin/sh\necho 'yara-x-cli 1.25.0'\n")
        self.assertEqual(api_v1._yara_x_version(self._Srv()), "1.25.0")

    def test_caches_successful_result(self):
        engine_yara.YR_BIN = self._fake_yr("#!/bin/sh\necho 'yara-x-cli 1.25.0'\n")
        api_v1._yara_x_version(self._Srv())
        engine_yara.YR_BIN = "/nonexistent/yr"  # 缓存命中后不再执行
        self.assertEqual(api_v1._yara_x_version(self._Srv()), "1.25.0")

    def test_missing_binary_returns_empty_and_does_not_cache(self):
        engine_yara.YR_BIN = "/nonexistent/yr"
        self.assertEqual(api_v1._yara_x_version(self._Srv()), "")
        self.assertEqual(api_v1._yr_ver["v"], "", "失败不得写缓存（保持可重试）")
        engine_yara.YR_BIN = self._fake_yr("#!/bin/sh\necho 'yara-x-cli 9.9.9'\n")
        self.assertEqual(api_v1._yara_x_version(self._Srv()), "9.9.9", "失败后仍可恢复")

    def test_empty_output_returns_empty(self):
        engine_yara.YR_BIN = self._fake_yr("#!/bin/sh\nexit 0\n")
        self.assertEqual(api_v1._yara_x_version(self._Srv()), "")


if __name__ == "__main__":
    unittest.main()
