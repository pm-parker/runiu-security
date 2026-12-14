#!/usr/bin/env python3
"""UI 截图冒烟：起一个临时 HTTP 服务托管 ui/，/api/* 反代到应用 unix socket；playwright 截图。
用法: python3 scripts/uishot.py <sock> <outDir>
前置: DEFEND_DEV=1 的沙箱 server 已在 <sock> 监听（见 docs 或 git log 里的启动命令）。"""
import http.server, json, os, pathlib, socket, sys, threading

PLAY = os.path.expanduser("~/.local/lib/chrome-libs/usr/lib/x86_64-linux-gnu")  # libnspr4/libnss3 等
os.environ["LD_LIBRARY_PATH"] = PLAY + ":" + os.environ.get("LD_LIBRARY_PATH", "")
from playwright.sync_api import sync_playwright

sock, out = sys.argv[1], sys.argv[2]
pathlib.Path(out).mkdir(parents=True, exist_ok=True)
UI = pathlib.Path(__file__).resolve().parents[1] / "fpk/app/ui"


def _unix(method, path, body=None):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(120)
    s.connect(sock)
    payload = json.dumps(body).encode() if body is not None else b""
    hdr = "%s %s HTTP/1.0\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % (method, path, len(payload))
    s.sendall(hdr.encode() + payload)
    buf = b""
    while True:
        c = s.recv(65536)
        if not c:
            break
        buf += c
    s.close()
    head, _, data = buf.partition(b"\r\n\r\n")
    return int(head.split()[1]), data


class H(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=str(UI), **kw)

    def log_message(self, format, *args):  # noqa: A002 - 签名需与基类一致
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

errors = []
with sync_playwright() as p:
    b = p.chromium.launch(executable_path=None, args=["--no-sandbox"])
    pg = b.new_page(viewport={"width": 1280, "height": 860})
    pg.on("pageerror", lambda e: errors.append("pageerror: " + str(e)))
    pg.on("console", lambda m: errors.append("console.error: " + m.text) if m.type == "error" else None)
    pg.goto("http://127.0.0.1:%d/" % port)
    pg.wait_for_timeout(2500)

    def go(page_id):
        pg.click('.navitem[data-page="%s"]' % page_id)
        pg.wait_for_timeout(700)

    def shot(name):
        pg.screenshot(path=os.path.join(out, name + ".png"), full_page=False)

    vals = {}
    shot("01-home")
    vals["status"] = pg.inner_text("#statusbar")
    vals["ring"] = pg.inner_text("#ringPct")
    # 指定目录 → 弹窗（真实展开一个节点）
    pg.click('.scan-btn[data-mode=custom]'); pg.wait_for_timeout(1200)
    shot("02-tree-dialog")
    first_tw = pg.query_selector(".mask.tree .tree-node .tw")
    if first_tw:
        first_tw.click(); pg.wait_for_timeout(1200)
    first_cb = pg.query_selector(".mask.tree .tree-node input[type=checkbox]")
    if first_cb:
        first_cb.check(); pg.wait_for_timeout(300)
    vals["treeCount"] = pg.inner_text("#treeCount") if pg.query_selector("#treeCount") else None
    shot("03-tree-dialog-expanded")
    ok = pg.query_selector("#treeOk")
    if ok and not ok.is_disabled():
        ok.click(); pg.wait_for_timeout(1500)
        shot("04-scanning")
        pg.wait_for_timeout(3000)
        shot("05-scanning-later")
        vals["scanning_status"] = pg.inner_text("#statusbar")
    else:
        pg.keyboard.press("Escape"); pg.click(".mask.tree .iconbtn")
    # 等扫描结束
    for _ in range(40):
        pg.wait_for_timeout(1000)
        if "扫描中" not in pg.inner_text("#statusbar"):
            break
    shot("06-home-after-scan")
    vals["after_status"] = pg.inner_text("#statusbar")
    vals["lastScan"] = pg.inner_text("#lastScanHint") if pg.query_selector("#lastScanSection") and pg.is_visible("#lastScanSection") else None
    go("protect"); shot("07-protect")
    vals["protect"] = pg.inner_text("#engineList")[:200]
    # 关 ClamAV 再开
    tg = pg.query_selector_all("#engineList .toggle")[0]
    tg.click(); pg.wait_for_timeout(1500)
    shot("08-protect-av-off")
    tg = pg.query_selector_all("#engineList .toggle")[0]
    tg.click(); pg.wait_for_timeout(1500)
    go("virus"); shot("09-virus")
    vals["virus_rows"] = pg.query_selector_all("#virusBody tr").__len__()
    go("db"); shot("10-db")
    go("schedule"); shot("11-schedule")
    # 新建定时：每天 04:30 全盘
    pg.click("#schedAddBtn"); pg.wait_for_timeout(400)
    pg.fill(".dialog input[type=time]", "04:30")
    pg.select_option(".dialog select >> nth=2", "full")
    shot("12-schedule-dialog")
    pg.click(".dialog footer .btn.primary"); pg.wait_for_timeout(1200)
    shot("13-schedule-added")
    vals["sched_rows"] = pg.query_selector_all("#schedBody tr").__len__()
    go("logs"); shot("14-logs")
    vals["log_rows"] = pg.query_selector_all("#logBody tr").__len__()
    go("settings"); shot("15-settings")
    pg.click("#themeBtn"); pg.wait_for_timeout(500)
    shot("16-settings-dark")
    go("home"); shot("17-home-dark")
    pg.click("#themeBtn"); pg.wait_for_timeout(300)
    # 窄屏
    pg.set_viewport_size({"width": 420, "height": 800}); pg.wait_for_timeout(600)
    shot("18-mobile-home")
    pg.set_viewport_size({"width": 1280, "height": 860}); pg.wait_for_timeout(300)
    print(json.dumps(vals, ensure_ascii=False, indent=1))
    print("errors:", errors or "none")
    b.close()
srv.shutdown()
