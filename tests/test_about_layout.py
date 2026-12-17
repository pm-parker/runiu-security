"""关于页等 `.adm-detail` 标签列宽守卫（用户 m03798：「产品更新时间」折成两行）。

标签列宽是 CSS 里的单一数值（workbench.css `.adm-detail>div` grid-template-columns 第一列）。
这里扫描 ui-src 全部 `<dt>` 标签，按「汉字 1em、ASCII 0.5em」估算最宽标签，要求列宽 ≥ 最宽标签，
否则标签会折行。加新标签时若超宽，本测试会提醒同步加宽列。
"""
import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
CSS = REPO / "ui-src/src/workbench.css"
VUE_DIR = REPO / "ui-src/src"


def em_width(label: str) -> float:
    w = 0.0
    for ch in label:
        w += 1.0 if ord(ch) > 0x2E80 else 0.5
    return w


class AdmDetailLabelColumn(unittest.TestCase):
    def setUp(self):
        css = CSS.read_text(encoding="utf-8")
        m = re.search(r"\.adm-detail>div\s*\{[^}]*grid-template-columns:\s*([\d.]+)em", css)
        if m is None:
            self.fail("workbench.css 里找不到 .adm-detail>div 的 grid-template-columns（单位应为 em）")
        self.col_em = float(m.group(1))

    def test_longest_label_fits_in_one_line(self):
        labels = []
        for p in VUE_DIR.rglob("*.vue"):
            for m in re.finditer(r"<dt>([^<]+)</dt>", p.read_text(encoding="utf-8")):
                t = m.group(1).strip()
                if t and "{{" not in t:
                    labels.append((em_width(t), t, p.name))
        self.assertTrue(labels, "没扫到任何 <dt> 标签")
        widest = max(labels)
        self.assertGreaterEqual(
            self.col_em, widest[0],
            f"标签列 {self.col_em}em 放不下最宽标签「{widest[1]}」（{widest[0]}em，{widest[2]}），会折行——请加宽 workbench.css 的 .adm-detail>div 第一列",
        )

    def test_product_updated_label_present(self):
        """「产品更新时间」是当前最宽标签，改名/改文案时别把它缩回折行宽度以下。"""
        self.assertGreaterEqual(self.col_em, em_width("产品更新时间"))


if __name__ == "__main__":
    unittest.main()
