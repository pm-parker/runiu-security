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
    """原样转发到 server.py 的 unix socket，返回 (status, headers[(k,v)], body)。
    body 传 bytes 时原样发送（静态代理），传 dict 时 JSON 编码，None 时空。"""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(180)
    s.connect(sock)
    payload = body if isinstance(body, (bytes, bytearray)) else (json.dumps(body).encode() if body is not None else b"")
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
    lines = head.split(b"\r\n")
    code = int(lines[0].split()[1])
    headers = []
    for ln in lines[1:]:
        k, _, v = ln.partition(b":")
        if k:
            headers.append((k.strip(), v.strip()))
    return code, headers, data


class H(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=str(UI), **kw)

    def log_message(self, format, *args):  # noqa: A002
        return

    def _proxy(self, method):
        """静态 + API 全部原样转发给 server.py：让它自己的 MIME/头逻辑生效，沙箱才能复现实机问题。"""
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        try:
            code, headers, data = _unix(method, self.path, raw)
        except Exception as e:  # noqa
            code, headers, data = 502, [(b"Content-Type", b"application/json")], json.dumps({"error": repr(e)}).encode()
        self.send_response(code)
        for k, v in headers:
            if k.lower() in (b"content-type", b"cache-control"):
                self.send_header(k.decode(), v.decode())
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        return self._proxy("GET")

    def do_POST(self):
        return self._proxy("POST")

    def do_DELETE(self):
        return self._proxy("DELETE")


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
    # CSS/JS 的 MIME 必须正确：浏览器严格检查，octet-stream 的样式表会被静默丢弃（3.5.1 实机根因）
    pg.on("response", lambda r: errors.append("BAD-MIME %s: %s" % (r.url[-48:], r.headers.get("content-type")))
        if r.url.split("?")[0].endswith((".css", ".js", ".mjs")) and "octet-stream" in (r.headers.get("content-type") or "") else None)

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
    for pid in ["protect", "virus"]:
        go(pid)
        shot("v5-" + pid)
    # 病毒库页：统一「检查更新」对话框（运行中 + 完成态）
    go("db")
    shot("v5-db")
    btn = pg.query_selector(".el-card .el-button--primary:has-text('检查更新')")
    vals["upd_btn"] = btn is not None
    if btn:
        btn.click(); pg.wait_for_timeout(900)
        shot("v5-db-updating")
        vals["upd_rows"] = pg.inner_text(".upd-dialog") if pg.query_selector(".upd-dialog") else None
        for _ in range(90):
            pg.wait_for_timeout(1000)
            done = pg.query_selector(".upd-dialog .el-button--primary:not([disabled])")
            if done:
                break
        pg.wait_for_timeout(600)
        shot("v5-db-updated")
        vals["upd_summary"] = pg.inner_text(".upd-dialog .el-alert__title") if pg.query_selector(".upd-dialog .el-alert__title") else None
        done = pg.query_selector(".upd-dialog .el-button--primary:not([disabled])")
        if done:
            done.click(); pg.wait_for_timeout(500)
    for pid in ["schedule", "logs", "settings"]:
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
