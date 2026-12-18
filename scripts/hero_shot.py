#!/usr/bin/env python3
"""m09368 hero 布局验收截图：三档宽度打总览页。
用法: python3 scripts/hero_shot.py /tmp/hero.sock /tmp/hero-shots
前置: DEFEND_DEV=1 沙箱 server 已在 sock 监听（无需 #statusbar，等 .status-glass 出现即可）。"""
import http.server
import os
import pathlib
import socket
import sys
import threading

PLAY = os.path.expanduser("~/.local/lib/chrome-libs/usr/lib/x86_64-linux-gnu")
os.environ["LD_LIBRARY_PATH"] = PLAY + ":" + os.environ.get("LD_LIBRARY_PATH", "")
from playwright.sync_api import sync_playwright  # noqa: E402

sock, out = sys.argv[1], sys.argv[2]
pathlib.Path(out).mkdir(parents=True, exist_ok=True)
UI = pathlib.Path(__file__).resolve().parents[1] / "fpk/app/ui"


class H(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=str(UI), **kw)

    # 飞牛网关把应用挂在 /app/ 前缀下；本地模拟同一前缀，映射到 UI 目录根
    def translate_path(self, p):
        if p.startswith("/app/"):
            p = p[len("/app") :]
        elif p == "/app":
            p = "/"
        return super().translate_path(p)

    def do_GET(self):
        if "/api/" in self.path:  # /api/ 和飞牛网关的 /app/api/ 前缀都代理到 unix socket
            try:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(8)
                s.connect(sock)
                fwd = self.path[len("/app"):] if self.path.startswith("/app") else self.path  # 剥网关前缀，/api/v1/... 原样转发（不能拼 /api/v1/ + v1/... 双前缀，真踩过）
                s.sendall(("GET %s HTTP/1.0\r\nHost: x\r\n\r\n" % fwd).encode())
                buf = b""
                while True:
                    c = s.recv(65536)
                    if not c:
                        break
                    buf += c
                s.close()
                body = buf.partition(b"\r\n\r\n")[2]
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
            except Exception as e:  # noqa: BLE001
                self.send_error(502, str(e))
        else:
            super().do_GET()

    def log_message(self, *a):  # noqa: N802
        pass


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
base = "http://127.0.0.1:%d/app/" % srv.server_address[1]

SHOTS = [("phone", 380, 740), ("narrow", 560, 800), ("tablet", 760, 1000), ("desktop", 1280, 860)]
with sync_playwright() as p:
    b = p.chromium.launch(args=["--no-sandbox"])
    for name, w, h in SHOTS:
        pg = b.new_context(viewport={"width": w, "height": h}).new_page()
        errs = []
        pg.on("pageerror", lambda e: errs.append(str(e)))
        pg.goto(base, wait_until="networkidle")
        pg.wait_for_selector(".status-glass", timeout=10000)
        # 等概述轮询把 authorization 带回（横幅依赖它）；有横幅或已授权都算到位，超时按现状截
        try:
            pg.wait_for_function("document.querySelector('#auth-banner') || document.querySelector('.status-glass')?.textContent.includes('防护正常')", timeout=5000)
        except Exception:  # noqa: BLE001
            pass
        pg.wait_for_timeout(400)
        pg.screenshot(path="%s/overview-%s.png" % (out, name), full_page=True)
        banner = pg.evaluate("(() => { const b = document.querySelector('#auth-banner'); return b ? { cls: b.className, text: b.textContent.replace(/\\s+/g, ' ').trim().slice(0, 80), btns: b.querySelectorAll('button').length } : null })()")
        print(name, "banner:", banner, "ok" if not errs else "JS ERRORS: %s" % errs[:2])
        pg.close()
    b.close()
srv.shutdown()
print("done →", out)
