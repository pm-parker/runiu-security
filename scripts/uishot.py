#!/usr/bin/env python3
"""UI 截图冒烟：起一个临时 HTTP 服务托管 ui/，/api/* 反代到应用 unix socket；playwright 截图。
用法: python3 scripts/uishot.py <sock> <outDir>"""
import http.server, json, os, pathlib, socket, sys, threading

PLAY = os.path.expanduser("~/.local/lib/chrome-libs/usr/lib/x86_64-linux-gnu")  # libnspr4/libnss3 等
os.environ["LD_LIBRARY_PATH"] = PLAY + ":" + os.environ.get("LD_LIBRARY_PATH", "")
from playwright.sync_api import sync_playwright

sock, out = sys.argv[1], sys.argv[2]
pathlib.Path(out).mkdir(parents=True, exist_ok=True)
UI = pathlib.Path(__file__).resolve().parents[1] / "fpk/app/ui"


def _unix(method, path, body=None):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(60)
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
    pg.wait_for_timeout(2000)

    def go(page_id):
        # 优先点真实侧栏导航（同步高亮 + 页标题），窄屏 tab 兼底
        nav = pg.query_selector('.nav-item[data-page="%s"]' % page_id)
        if nav and nav.is_visible():
            nav.click()
        else:
            pg.evaluate("(id)=>{document.querySelectorAll('.tab').forEach(t=>t.classList.toggle('active',t.dataset.page===id));document.querySelectorAll('.page').forEach(p=>p.classList.toggle('active',p.id===id));}", page_id)
        pg.wait_for_timeout(500)

    def shot(name):
        pg.screenshot(path=os.path.join(out, name + ".png"), full_page=True)

    go("page-home"); shot("01-home")
    # 扫描环菜单展开态
    pg.click("#scanMoreBtn"); pg.wait_for_timeout(400)
    shot("02-home-scan-menu")
    pg.click("body"); pg.wait_for_timeout(300)
    # 深色模式首页
    pg.click("#themeBtn"); pg.wait_for_timeout(600)
    shot("03-home-dark")
    pg.click("#themeBtn"); pg.wait_for_timeout(400)
    go("page-protect"); shot("04-protect-engines")
    pg.evaluate("()=>{document.getElementById('engAvToggle').click();}"); pg.wait_for_timeout(1800)
    shot("05-protect-av-off")
    go("page-virus"); shot("06-virus-yara")
    go("page-schedule"); shot("07-schedule")
    go("page-protect")
    go("page-virus"); shot("04-virus-yara")
    go("page-protect")
    pg.evaluate("()=>{document.getElementById('engAvToggle').click();}"); pg.wait_for_timeout(1500)
    vals = pg.evaluate("()=>({summary:document.getElementById('enginesSummary').textContent, avPill:document.getElementById('engAvPill').textContent, avDb:document.getElementById('engAvDb').textContent, yaraPill:document.getElementById('engYaraPill').textContent, yaraDb:document.getElementById('engYaraDb').textContent, verdictSub:document.getElementById('verdictSub').textContent})")
    go("page-virus")
    vals.update(pg.evaluate("()=>({yaraState:document.getElementById('yaraEngineState').textContent, yaraVer:document.getElementById('yaraDbVer').textContent, yaraSub:document.getElementById('yaraDbSub').textContent, yaraRules:document.getElementById('yaraRules').textContent, avState:document.getElementById('avEngineState').textContent})"))
    print(json.dumps(vals, ensure_ascii=False, indent=1))
    print("errors:", errors or "none")
    b.close()
srv.shutdown()
