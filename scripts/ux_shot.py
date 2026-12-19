#!/usr/bin/env python3
"""UX 三项修复验收截图：threats/settings/vault 三页 × 手机/桌面档。"""
import http.server
import os
import pathlib
import socket
import sys
import threading

PLAY = os.path.expanduser("~/.local/lib/chrome-libs/usr/lib/x86_64-linux-gnu")
os.environ["LD_LIBRARY_PATH"] = PLAY + ":" + os.environ.get("LD_LIBRARY_PATH", "")
from playwright.sync_api import sync_playwright  # noqa: E402

sock = sys.argv[1] if len(sys.argv) > 1 else "/tmp/ux-data/app.sock"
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
base = "http://127.0.0.1:%d/app/" % srv.server_address[1]

SHOTS = [
    ("threats-380", base + "#/threats", 380, 820),
    ("vault-380", base + "#/vault", 380, 820),
    ("settings-380", base + "#/settings", 380, 900),
    ("settings-1280", base + "#/settings", 1280, 900),
]
with sync_playwright() as p:
    b = p.chromium.launch(args=["--no-sandbox"])
    for name, url, w, h in SHOTS:
        pg = b.new_context(viewport={"width": w, "height": h}).new_page()
        errs = []
        pg.on("pageerror", lambda e: errs.append(str(e)))
        pg.goto(url, wait_until="networkidle")
        pg.wait_for_timeout(1200)
        sw = pg.evaluate("document.documentElement.scrollWidth > document.documentElement.clientWidth")
        pg.screenshot(path="/tmp/ux-%s.png" % name, full_page=True)
        print(name, "横滑:", sw, "js错误:", errs[:1])
        pg.close()
    b.close()
print("done ->", base)
