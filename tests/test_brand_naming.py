"""品牌命名一致性（用户 m04134「都改掉」）：主名称 Runiu Antivirus，副标题 儒牛安全。

锁定对外可见层全部用主名称：
  - fpk/manifest display_name（飞牛应用中心/桌面显示名）
  - fpk/app/ui/config .url.*.title（飞牛窗口标题）
  - ui-src/index.html <title>
  - 关于页产品区 <h2>
  - 引导用户去飞牛应用中心的路径文案必须说「应用中心 → Runiu Antivirus →」
副标题「儒牛安全」只允许出现在 manifest desc（应用商店描述）；UI 顶栏/页脚/关于页一律不再显示（用户 m05202：图标已是 R，后面直接跟 uniu Antivirus）。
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
            if entry.get("noDisplay"):
                # 文件操作入口（右键菜单）不是窗口，title 是菜单项文案：必须含主名称，且以动词开头让用户知道这是「扫描」
                self.assertIn(MAIN, entry["title"], f"ui/config .url.{key}.title")
                continue
            self.assertEqual(entry["title"], MAIN, f"ui/config .url.{key}.title")

    def test_file_entry_is_scoped_to_gateway_and_hidden(self):
        """右键扫描入口必须与主入口同网关（同域才能读登录态）、不在桌面显示、且只声明具体文件类型。"""
        entry = json.loads(read("fpk/app/ui/config"))[".url"]["runiu-security.scan"]
        self.assertTrue(entry["noDisplay"])
        self.assertEqual(entry["gatewayPrefix"], "/app/runiu-security")
        self.assertEqual(entry["gatewaySocket"], "app.sock")
        self.assertEqual(entry["type"], "iframe")
        self.assertNotIn("*", entry["fileTypes"], "fileTypes 显式白名单，不用 *（避免文件夹/无意义类型上也出现菜单）")
        self.assertEqual(len(entry["fileTypes"]), len(set(entry["fileTypes"])), "fileTypes 不得重复")

    def test_index_html_title(self):
        self.assertIn(f"<title>{MAIN}</title>", read("ui-src/index.html"))

    def test_about_page_product_block(self):
        about = read("ui-src/src/pages/About.vue")
        # #97 重设计：产品区改为 header.mg-brand（柑橙 R 标 + 主名 strong + 版本行），不再是 h2
        self.assertIn('<strong>Runiu Antivirus</strong>', about)
        self.assertIn('alt="Runiu Antivirus"', about, "产品区必须带 R 图标（图标承担 R）；品牌名不参与 i18n，不走 tr()")
        self.assertNotIn("儒牛安全", about, "关于页不再显示中文副标题")
        self.assertNotIn("NAS 版", about, "关于页不再显示版本说明")

    def test_wordmark_and_footer_no_chinese_no_edition(self):
        """顶栏/页脚：图标 R + 分段式 wordmark（RUNIU / ANTIVIRUS），无「儒牛安全」副标题、无「NAS 版」微标。"""
        app = read("ui-src/src/App.vue")
        self.assertNotIn("儒牛安全", app.split("<script")[0], "App.vue 模板区不得出现中文副标题")
        self.assertNotIn("NAS 版", app)
        self.assertNotIn('class="edition"', app)
        # #97：wordmark 拆成两行小型大写，R 由 svg.brand-mark 承担；按钮 aria-label 给读屏完整名
        # 品牌名不参与 i18n（中英读屏用户都应听到同一个产品名），断言静态属性而非 tr() 表达式
        self.assertIn('<b>RUNIU</b><small>ANTIVIRUS</small>', app, "顶栏文字应为分段式 RUNIU / ANTIVIRUS（R 由图标承担）")
        self.assertIn('class="brand-mark"', app, "R 图标 svg 必须存在")
        self.assertIn('aria-label="Runiu Antivirus"', app, "读屏完整名：Runiu Antivirus")
        self.assertNotIn('class="sr-only">R</span>', app, "旧版 sr-only R 已由 aria-label 取代")
        css = read("ui-src/src/glass.css")
        self.assertNotIn(".edition", css, "NAS 版微标样式应删除")
        self.assertNotIn(".wordmark small", css, "副标题样式应删除")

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
