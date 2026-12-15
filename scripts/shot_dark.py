#!/usr/bin/env python3
"""最小截图冒烟：侧栏底部 + 设置页外观卡片（深浅色开关位置回归）。
用法: python3 scripts/shot_dark.py <sock> <outDir>"""
import http.server, json, os, pathlib, socket, sys, threading

PLAY = os.path.expanduser("~/.local/lib/chrome-libs/usr/lib/x86_64-linux-gnu")
os.environ["LD_LIBRARY_PATH"] = PLAY + ":" + os.environ.get("LD_LIBRARY_PATH", "")
from playwright.sync_api import sync_playwright

sock, out = sys.argv[1], sys.argv[2]
pathlib.Path(out).mkdir(parents=True, exist_ok=True)
UI = pathlib.Path(__file__).resolve().parents[1] / "fpk/app/ui"


def _unix(method, path, body=None):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(60)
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

errors, vals = [], {}
with sync_playwright() as p:
    b = p.chromium.launch(args=["--no-sandbox"])
    pg = b.new_page(viewport={"width": 1280, "height": 860})
    pg.on("pageerror", lambda e: errors.append("pageerror: " + str(e)))
    pg.goto("http://127.0.0.1:%d/" % port, wait_until="networkidle", timeout=30000)
    pg.wait_for_timeout(1800)

    # 侧栏底部：只应有版本，无开关
    vals["side_foot_text"] = (pg.inner_text(".side-foot") or "").strip()
    vals["side_switch_count"] = len(pg.query_selector_all(".side-foot .el-switch"))
    vals["side_dark_el"] = pg.query_selector(".side-dark") is not None
    pg.screenshot(path=os.path.join(out, "dark-01-sidebar.png"), clip={"x": 0, "y": 0, "width": 260, "height": 860})

    # 设置页 → 外观卡片（按 el-menu-item 的精确文本匹配，避免「防护设置」误中）
    items = pg.query_selector_all(".el-menu-item")
    for it in items:
        if (it.inner_text() or "").strip() == "设置":
            it.click()
            break
    pg.wait_for_timeout(1200)
    vals["settings_switches"] = len(pg.query_selector_all(".app-main .el-switch"))
    cards = pg.query_selector_all(".app-main .el-card")
    vals["card_headers"] = [c.inner_text().split("\n")[0] for c in cards]
    # 定位外观卡片并截图
    for c in cards:
        if "外观" in (c.inner_text() or ""):
            vals["appearance_text"] = " | ".join(x.strip() for x in c.inner_text().split("\n") if x.strip())
            c.scroll_into_view_if_needed()
            pg.wait_for_timeout(400)
            box = c.bounding_box()
            if box:
                pg.screenshot(path=os.path.join(out, "dark-02-appearance.png"),
                              clip={"x": max(box["x"] - 8, 0), "y": max(box["y"] - 8, 0),
                                    "width": min(box["width"] + 16, 1280), "height": min(box["height"] + 16, 860)})
            break
    # 打开深色模式，确认即时生效
    sw = None
    for c in cards:
        if "外观" in (c.inner_text() or ""):
            sw = c.query_selector(".el-switch")
            break
    if sw:
        sw.click()
        pg.wait_for_timeout(900)
        vals["html_dark_after_toggle"] = pg.evaluate("document.documentElement.classList.contains('dark')")
        pg.screenshot(path=os.path.join(out, "dark-03-dark-on.png"))

print(json.dumps({"vals": vals, "errors": errors}, ensure_ascii=False, indent=2))
