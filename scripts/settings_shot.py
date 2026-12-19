#!/usr/bin/env python3
"""m11551 设置页层级验收截图：四档宽度打 #settings 页。
用法: python3 scripts/settings_shot.py /tmp/dev.sock /tmp/settings-shots
前置: DEFEND_DEV=1 沙箱 server 已在 sock 监听。"""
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

    def translate_path(self, p):
        if p.startswith("/app/"):
            p = p[len("/app"):]
        elif p == "/app":
            p = "/"
        return super().translate_path(p)

    def do_GET(self):
        if "/api/" in self.path:
            try:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(8)
                s.connect(sock)
                fwd = self.path[len("/app"):] if self.path.startswith("/app") else self.path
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
base = "http://127.0.0.1:%d/app/#settings" % srv.server_address[1]

SHOTS = [("phone", 380, 740), ("narrow", 560, 800), ("tablet", 760, 1000), ("desktop", 1280, 860)]
with sync_playwright() as p:
    b = p.chromium.launch(args=["--no-sandbox"])
    for name, w, h in SHOTS:
        pg = b.new_context(viewport={"width": w, "height": h}).new_page()
        errs = []
        pg.on("pageerror", lambda e: errs.append(str(e)))
        pg.goto(base, wait_until="networkidle")
        pg.wait_for_selector("#adm-settings", timeout=10000)
        pg.wait_for_timeout(500)
        pg.screenshot(path="%s/settings-%s.png" % (out, name), full_page=True)
        # 层级断言：4 张分组卡片、组头比项题大、增强防护组无同名开关
        m = pg.evaluate("""(() => {
          const cards = document.querySelectorAll('#adm-settings > section.panel.adm-panel')
          const h2 = cards[0] ? getComputedStyle(cards[0].querySelector('.panel-head h2')).fontSize : '?'
          const strong = document.querySelector('.adm-line strong')
          const fs = strong ? getComputedStyle(strong).fontSize : '?'
          const texts = [...document.querySelectorAll('.adm-line strong')].map(e => e.textContent.trim())
          return { cards: cards.length, groupH2: h2, itemStrong: fs, items: texts }
        })()""")
        print(name, m, "ok" if not errs else "JS ERRORS: %s" % errs[:2])
        pg.close()
    b.close()
srv.shutdown()
print("done →", out)
