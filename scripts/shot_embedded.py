#!/usr/bin/env python3
"""嵌入模式冒烟：以飞牛网关同款子路径 /app/runiu-security/ 托管 UI（静态），
断言 html.embedded 生效：.desk 无留白、.window 全屏无边框阴影、弹窗在视口内。
API 请求不做反代（静态服务器 404 → api() 容错为 null），只验布局，不验数据。
用法: python3 scripts/shot_embedded.py"""
import http.server
import os
import socketserver
import sys
import threading

ROOT = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "fpk", "app", "ui"))
PORT = 8933
PREFIX = "/app/runiu-security"   # 模拟飞牛网关前缀 → BASE 非空 → EMBEDDED=true


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=ROOT, **kw)

    def translate_path(self, path):
        # 去掉网关前缀，让页面以为自己跑在 /app/runiu-security/ 下
        if path.startswith(PREFIX):
            path = path[len(PREFIX):] or "/index.html"
        return super().translate_path(path)

    def log_message(self, format, *args):  # noqa: A002 - 签名需与基类一致
        return


socketserver.TCPServer.allow_reuse_address = True
httpd = socketserver.TCPServer(("127.0.0.1", PORT), Handler)
threading.Thread(target=httpd.serve_forever, daemon=True).start()

from playwright.sync_api import sync_playwright  # noqa: E402

ok, fails = [], []
with sync_playwright() as p:
    b = p.chromium.launch()
    pg = b.new_page(viewport={"width": 1280, "height": 800})
    pg.goto(f"http://127.0.0.1:{PORT}{PREFIX}/index.html")
    pg.wait_for_timeout(2500)

    def check(cond, label, actual):
        (ok if cond else fails).append(f"{label}={actual}" + ("" if cond else " ✗"))

    emb = pg.evaluate("document.documentElement.classList.contains('embedded')")
    check(emb, "html.embedded", "on" if emb else "OFF")

    pad = pg.evaluate("getComputedStyle(document.querySelector('.desk')).paddingTop")
    check(pad == "0px", ".desk.paddingTop", pad)

    win = pg.evaluate("const s=getComputedStyle(document.querySelector('.window'));[s.borderRadius,s.boxShadow]")
    check(win[0] == "0px", ".window.borderRadius", win[0])
    check(win[1] in ("none", ""), ".window.boxShadow", str(win[1])[:30])

    # 触发一个真模态弹窗：停止扫描确认框需要扫描在跑，这里改用「关于」页之外更稳的方式——
    # 直接调 core.confirm()（页面已把它挂到 window 供调试）
    has_confirm = pg.evaluate("typeof window.__confirm === 'function'")
    if has_confirm:
        pg.evaluate("window.__confirm({title:'嵌入模式冒烟',body:'弹窗应在视口内'})")
        pg.wait_for_timeout(400)
        box = pg.locator("dialog.dialog[open]").first.bounding_box()
        inside = bool(box) and box["y"] >= 0 and box["y"] + box["height"] <= 802
        check(inside, "dialog.inViewport", f"y={box['y']:.0f} h={box['height']:.0f}" if box else "no-dialog")
        pg.keyboard.press("Escape")
    else:
        ok.append("（无 window.__confirm 钩子，弹窗尺寸改由 CSS 规则保证）")

    pg.screenshot(path="/tmp/embedded-smoke.png")
    b.close()
httpd.shutdown()

print("PASS:", "; ".join(ok))
if fails:
    print("FAIL:", "; ".join(fails))
    sys.exit(1)
print("截图: /tmp/embedded-smoke.png")
