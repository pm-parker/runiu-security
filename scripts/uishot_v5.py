#!/usr/bin/env python3
"""Vue UI v5 截图冒烟：直接走应用 unix socket 的 HTTP 反代（无独立 HTTP server）。
用 playwright 的 CDP 拦截太重——这里用 python http.server 反代静态 + API 到 unix socket。
用法: python3 scripts/uishot_v5.py <sock> <outDir>"""
import http.server, json, os, pathlib, socket, sys, threading

PLAY = os.path.expanduser("~/.local/lib/chrome-libs/usr/lib/x86_64-linux-gnu")
os.environ["LD_LIBRARY_PATH"] = PLAY + ":" + os.environ.get("LD_LIBRARY_PATH", "")
from playwright.sync_api import sync_playwright

sock, out = sys.argv[1], sys.argv[2]
pathlib.Path(out).mkdir(parents=True, exist_ok=True)
UI = pathlib.Path(__file__).resolve().parents[1] / "fpk/app/ui"


def _unix(method, path, body=None):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(180)
    s.connect(sock)
    payload = json.dumps(body).encode() if body is not None else b""
    hdr = "%s %s HTTP/1.0\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % (method, path, len(payload))
    s.sendall(hdr.encode() + payload)
    buf = b""
    while True:
        c = s.recv(262144)
        if not c:
            break
        buf += c
    s.close()
    head, _, data = buf.partition(b"\r\n\r\n")
    return int(head.split()[1]), data


class H(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=str(UI), **kw)

    def log_message(self, format, *args):  # noqa: A002
        return

    def _api(self, method):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b"{}"
        try:
            body = json.loads(raw or b"{}")
        except ValueError:
            body = {}
        try:
            code, data = _unix(method, self.path, body)
        except Exception as e:  # noqa
            code, data = 502, json.dumps({"error": repr(e)}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.startswith("/api/"):
            return self._api("GET")
        return super().do_GET()

    def do_POST(self):
        if self.path.startswith("/api/"):
            return self._api("POST")
        self.send_error(405)

    def do_DELETE(self):
        if self.path.startswith("/api/"):
            return self._api("DELETE")
        self.send_error(405)


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()

errors, console = [], []
with sync_playwright() as p:
    b = p.chromium.launch(args=["--no-sandbox"])
    pg = b.new_page(viewport={"width": 1280, "height": 860})
    pg.on("pageerror", lambda e: errors.append("pageerror: " + str(e)))
    pg.on("console", lambda m: console.append(m.type + ": " + m.text[:200]))
    pg.on("requestfailed", lambda r: errors.append("reqfail: " + r.url))
    pg.on("response", lambda r: errors.append("http%d: %s" % (r.status, r.url)) if r.status >= 400 else None)

    pg.goto("http://127.0.0.1:%d/" % port, wait_until="networkidle", timeout=30000)
    pg.wait_for_timeout(2200)

    def shot(name):
        pg.screenshot(path=os.path.join(out, name + ".png"))

    def go(pid):
        pg.click('.el-menu-item:nth-of-type(%d)' % ([n for n, x in enumerate(['home', 'protect', 'virus', 'db', 'schedule', 'logs', 'settings'], 1) if x == pid][0]))
        pg.wait_for_timeout(1100)

    vals = {}
    shot("v5-01-home")
    vals["hero"] = pg.inner_text(".hero-title") if pg.query_selector(".hero-title") else None
    # 指定目录 → el-dialog + el-tree-v2 懒加载
    pg.click(".scan-tile:nth-child(2)")
    pg.wait_for_timeout(2200)
    shot("v5-02-tree-dialog")
    vals["dialog"] = pg.query_selector(".el-dialog") is not None
    # 展开第一棵树节点
    exp = pg.query_selector(".el-tree-v2 .el-tree-node__expand-icon")
    if exp:
        exp.click()
        pg.wait_for_timeout(1800)
        shot("v5-03-tree-expanded")
    cb = pg.query_selector(".el-tree-v2 .el-checkbox .el-checkbox__inner")
    if cb:
        cb.click(force=True)
        pg.wait_for_timeout(800)
        shot("v5-04a-checkbox-state")
    ok = pg.query_selector(".el-dialog__footer .el-button--primary")
    vals["tree_ok_disabled"] = ok.is_disabled() if ok else None
    shot("v5-04-tree-checked")
    if ok and not ok.is_disabled():
        ok.click(force=True)
        pg.wait_for_timeout(2500)
        vals["dialog_closed"] = not pg.query_selector(".el-overlay-dialog")
        shot("v5-05-scanning")
        vals["hero_scanning"] = pg.inner_text(".hero-title")
        # 等扫描完成
        for _ in range(60):
            pg.wait_for_timeout(1000)
            try:
                if "正在扫描" not in pg.inner_text(".hero-title"):
                    break
            except Exception:  # noqa
                pass
        pg.wait_for_timeout(1500)
        shot("v5-06-home-after-scan")
        vals["hero_after"] = pg.inner_text(".hero-title")
    # 若弹窗仍在（勾选失败），Esc 关掉再继续
    if pg.query_selector(".el-overlay-dialog"):
        pg.keyboard.press("Escape")
        pg.wait_for_timeout(800)
    for pid in ["protect", "virus", "db", "schedule", "logs", "settings"]:
        go(pid)
        shot("v5-" + pid)
    # 深色
    pg.click(".app-topbar .el-button")
    pg.wait_for_timeout(800)
    shot("v5-dark-home")
    pg.click(".app-topbar .el-button")
    # 窄屏
    pg.set_viewport_size({"width": 420, "height": 800})
    pg.wait_for_timeout(700)
    shot("v5-mobile-home")
    print(json.dumps(vals, ensure_ascii=False, indent=1))
    print("== pageerror/reqfail ==")
    for e in errors:
        print(" ", e[:300])
    print("== console (err only) ==")
    for c in console:
        if c.startswith("error"):
            print(" ", c[:300])
    print("console total:", len(console))
    b.close()
srv.shutdown()
