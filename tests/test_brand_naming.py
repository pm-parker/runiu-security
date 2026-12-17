"""品牌命名一致性（用户 m04134「都改掉」）：主名称 Runiu Antivirus，副标题 儒牛安全。

锁定对外可见层全部用主名称：
  - fpk/manifest display_name（飞牛应用中心/桌面显示名）
  - fpk/app/ui/config .url.*.title（飞牛窗口标题）
  - ui-src/index.html <title>
  - 关于页产品区 <h2>
  - 引导用户去飞牛应用中心的路径文案必须说「应用中心 → Runiu Antivirus →」
副标题「儒牛安全」允许出现在 wordmark/签名/关于页副标题/desc 中。
隔离区目录名「儒牛安全中心-隔离区」是历史数据路径，故意不改（见 quarantine.py）。
"""
import json
import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
MAIN = "Runiu Antivirus"


def read(p):
    return (REPO / p).read_text(encoding="utf-8")


class BrandNaming(unittest.TestCase):
    def test_manifest_display_name(self):
        m = re.search(r"^display_name\s*=\s*(.+)$", read("fpk/manifest"), re.M)
        if m is None:
            self.fail("manifest 缺 display_name")
        self.assertEqual(m.group(1).strip(), MAIN)

    def test_manifest_desc_starts_with_brand(self):
        m = re.search(r"^desc\s*=\s*(.+)$", read("fpk/manifest"), re.M)
        if m is None:
            self.fail("manifest 缺 desc")
        d = m.group(1)
        self.assertIn(MAIN, d)
        self.assertIn("儒牛安全", d)
        self.assertNotIn("儒牛安全中心", d)

    def test_fnos_window_title(self):
        cfg = json.loads(read("fpk/app/ui/config"))
        for key, entry in cfg[".url"].items():
            self.assertEqual(entry["title"], MAIN, f"ui/config .url.{key}.title")

    def test_index_html_title(self):
        self.assertIn(f"<title>{MAIN}</title>", read("ui-src/index.html"))

    def test_about_page_product_block(self):
        about = read("ui-src/src/pages/About.vue")
        self.assertIn(f"<h2>{MAIN}</h2>", about)
        self.assertIn("儒牛安全 · NAS 版", about, "副标题应为 儒牛安全")

    def test_appcenter_guidance_uses_main_name(self):
        """引导文案里的应用名必须和飞牛应用中心显示名一致，否则用户找不到入口。"""
        offenders = []
        for p in (REPO / "ui-src/src").rglob("*.vue"):
            s = p.read_text(encoding="utf-8")
            if "应用中心 → 儒牛安全中心" in s:
                offenders.append(p.name)
        for p in list((REPO / "fpk/app").glob("*.py")):
            s = p.read_text(encoding="utf-8")
            if "应用中心 → 儒牛安全中心" in s:
                offenders.append(p.name)
        self.assertEqual(offenders, [], f"这些文件的引导文案仍用旧名：{offenders}")

    def test_quarantine_dirname_deliberately_kept(self):
        """隔离区目录名是已落盘数据的路径，改名会让旧隔离文件找不到——锁定不改。"""
        q = read("fpk/app/quarantine.py")
        self.assertIn('QUARANTINE_DIRNAME = "儒牛安全中心-隔离区"', q)
        self.assertIn("飞牛安全中心-隔离区", read("fpk/app/watcher.py"), "兼容集必须保留")


if __name__ == "__main__":
    unittest.main()
