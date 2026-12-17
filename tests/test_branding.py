"""品牌图标一致性（用户 m03324：桌面图标还是旧的）。

飞牛桌面入口图标来自 fpk/app/ui/config 的 images/icon_{0}.png（desktop_uidir 下的 images/），
历史上 4.0.2 只换了包根的 ICON*.PNG（安装器图标），ui/images/ 仍是 V1.0 绿盾 → 用户看到旧图标。
锁定三件事：
1. ui/images/icon_{64,256}.png 必须与包根官方品牌图 fpk/ICON*.PNG 逐字节一致（单一来源）；
2. ui-src/index.html 必须声明 favicon（构建产物 favicon 由源模板生成）；
3. 两张 PNG 是合法 PNG 且为 64/256 尺寸、RGBA（飞牛桌面按 {0} 取两档）。
"""
import struct
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def png_dims(data: bytes):
    assert data[:8] == b"\x89PNG\r\n\x1a\n", "不是合法 PNG"
    w, h = struct.unpack(">II", data[16:24])
    bit_depth, color_type = data[24], data[25]
    return w, h, bit_depth, color_type


class Branding(unittest.TestCase):
    def test_desktop_icons_match_official_brand_png(self):
        for src, dst in (("fpk/ICON.PNG", "fpk/app/ui/images/icon_64.png"),
                         ("fpk/ICON_256.PNG", "fpk/app/ui/images/icon_256.png")):
            a = (REPO / src).read_bytes()
            b = (REPO / dst).read_bytes()
            self.assertEqual(a, b, f"{dst} 与官方品牌图 {src} 不一致（桌面图标会显示旧图）")

    def test_icon_dimensions(self):
        w, h, depth, ctype = png_dims((REPO / "fpk/ICON.PNG").read_bytes())
        self.assertEqual((w, h), (64, 64))
        self.assertEqual(ctype, 6, "需要 RGBA（四角透明圆角）")
        w, h, _, ctype = png_dims((REPO / "fpk/ICON_256.PNG").read_bytes())
        self.assertEqual((w, h), (256, 256))
        self.assertEqual(ctype, 6)

    def test_index_html_declares_favicon(self):
        html = (REPO / "ui-src/index.html").read_text(encoding="utf-8")
        self.assertIn('rel="icon"', html)
        self.assertIn("./images/icon_64.png", html, "必须用相对路径（网关 /app/<name>/ 前缀）")


if __name__ == "__main__":
    unittest.main()
