"""方案 B 处置流冒烟（真实点击）+ 威胁页/隔离区 1920×1080 截图。

流程：确保有待处置检出 → 威胁页（待处置视图）→ 勾选 1 项 → 「忽略所选」确认 → 截图
     → 「全部隔离」确认（二次）→ 截图 → 隔离区 → 恢复 → 回威胁页验证状态。
复用 shot_glass.py 的反代框架。

用法：python3 scripts/shot_dispose.py <app.sock> <out_dir>
"""
import http.server, json, os, pathlib, socket, sys, threading

PLAY = os.path.expanduser("~/.local/lib/chrome-libs/usr/lib/x86_64-linux-gnu")
os.environ["LD_LIBRARY_PATH"] = PLAY + ":" + os.environ.get("LD_LIBRARY_PATH", "")
from playwright.sync_api import sync_playwright  # noqa: E402

sock, out = sys.argv[1], sys.argv[2]
pathlib.Path(out).mkdir(parents=True, exist_ok=True)
UI = pathlib.Path(__file__).resolve().parents[1] / "fpk/app/ui"


def _unix(method: str, path: str, body=None) -> tuple:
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
    headers = [(k.strip(), v.strip()) for k, _, v in (ln.partition(b":") for ln in lines[1:]) if k]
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

    def do_PUT(self):
        return self._proxy("PUT")

    def do_PATCH(self):
        return self._proxy("PATCH")

    def do_DELETE(self):
        return self._proxy("DELETE")


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()

errors, fails = [], []


def check(cond, msg):
    (print("  ✓", msg) if cond else fails.append(msg))
    if not cond:
        print("  ✗ FAIL:", msg)


def api(method: str, path: str, body=None) -> tuple:
    code, _, data = _unix(method, path, body)
    try:
        return code, json.loads(data or b"{}")
    except ValueError:
        return code, {"_raw": data[:200].decode("utf-8", "ignore")}


# ---- 准备：确保至少 2 条待处置（不足则跑一次快速扫描） ----
_, d = api("GET", "/api/v1/detections?limit=500")
open_ids = [i["id"] for i in d.get("items", []) if i.get("status") in ("not_quarantined", "quarantine_failed")]
if len(open_ids) < 2:
    print("  待处置不足 2 条，触发快速扫描…")
    api("POST", "/api/v1/scans", {"mode": "quick"})
    import time
    for _ in range(40):
        time.sleep(1)
        _, s = api("GET", "/api/v1/scans")
        items = s.get("items") or []
        if not items or items[0].get("state") in ("completed", "stopped", "failed"):
            break
    _, d = api("GET", "/api/v1/detections?limit=500")
    open_ids = [i["id"] for i in d.get("items", []) if i.get("status") in ("not_quarantined", "quarantine_failed")]
print("  待处置:", len(open_ids))

with sync_playwright() as p:
    b = p.chromium.launch(args=["--no-sandbox"])
    pg = b.new_page(viewport={"width": 1920, "height": 1080}, device_scale_factor=1)
    pg.on("pageerror", lambda e: errors.append("pageerror: " + str(e)))
    pg.on("console", lambda m: errors.append("console.error: " + m.text) if m.type == "error" else None)

    def shot(name, wait=500):
        pg.wait_for_timeout(wait)
        pg.screenshot(path=str(pathlib.Path(out) / (name + ".png")))
        print("  📷", name)

    def dlg_confirm(label="确认"):
        """通用对话框确认按钮（confirm() 弹出的主按钮）"""
        btn = pg.locator(".dlg-open .btn.danger, .dlg-open .btn.primary, dialog[open] .btn.danger, dialog[open] .btn.primary").filter(has_text=label)
        if btn.count() == 0:
            btn = pg.locator(".dlg-open .btn, dialog[open] .btn").filter(has_text=label)
        btn.first.click()

    print("== 1 威胁页 · 待处置视图 ==")
    pg.goto(f"http://127.0.0.1:{port}/#/threats")
    pg.wait_for_timeout(1500)
    check("威胁记录" in pg.locator("h1").first.inner_text(), "威胁页 h1")
    bulk = pg.locator(".adm-bulk").count()
    check(bulk > 0, "有待处置时显示「全部隔离/全部忽略」工具条")
    rows_open = pg.locator("tr.is-open").count()
    check(rows_open >= 2, f"待处置行数 ≥2（实际 {rows_open}）")
    shot("10-threats-open")

    print("== 2 勾选 1 项 → 忽略所选 ==")
    pg.locator("tr.is-open input[type=checkbox]").first.check()
    pg.wait_for_timeout(300)
    check(pg.locator(".adm-selbar").count() > 0, "勾选后出现「已选 N 项」操作条")
    shot("11-threats-selected")
    pg.get_by_role("button", name="忽略所选").click()
    pg.wait_for_timeout(500)
    dlg_confirm("全部忽略")
    pg.wait_for_timeout(1200)
    _, d = api("GET", "/api/v1/detections?limit=500")
    n_ignored = sum(1 for i in d.get("items", []) if i.get("status") == "ignored")
    check(n_ignored >= 1, f"忽略后 ignored ≥1（实际 {n_ignored}）")
    remaining = [i["id"] for i in d.get("items", []) if i.get("status") in ("not_quarantined", "quarantine_failed")]
    print("  剩余待处置:", len(remaining))

    print("== 3 全部隔离（二次确认） ==")
    if remaining:
        pg.wait_for_timeout(800)
        pg.get_by_role("button", name="全部隔离").first.click()
        pg.wait_for_timeout(500)
        shot("12-threats-bulk-confirm")
        dlg_confirm("全部隔离")
        pg.wait_for_timeout(2500)
        _, d = api("GET", "/api/v1/detections?limit=500")
        n_q = sum(1 for i in d.get("items", []) if i.get("status") == "quarantined")
        check(n_q >= 1, f"批量隔离后 quarantined ≥1（实际 {n_q}）")
        _, ov = api("GET", "/api/v1/overview")
        check(ov.get("openDetectionCount") == 0, f"角标归零 openDetectionCount=0（实际 {ov.get('openDetectionCount')}）")
    pg.wait_for_timeout(800)
    check(pg.locator(".adm-bulk").count() == 0, "处置完无待处置 → 工具条消失")
    shot("13-threats-done")

    print("== 4 隔离区 → 恢复 ==")
    pg.evaluate("location.hash='#/vault'")
    pg.wait_for_timeout(1200)
    check("隔离区" in pg.locator("h1").first.inner_text(), "隔离区页 h1")
    shot("14-vault")
    restore_btn = pg.get_by_role("button", name="恢复")
    if restore_btn.count():
        restore_btn.first.click()
        pg.wait_for_timeout(500)
        dlg_confirm("恢复")
        pg.wait_for_timeout(1500)
        _, d = api("GET", "/api/v1/detections?limit=500")
        n_r = sum(1 for i in d.get("items", []) if i.get("status") == "restored")
        check(n_r >= 1, f"恢复后 restored ≥1（实际 {n_r}）")
    else:
        print("  （隔离区为空，跳过恢复）")

    print("== 5 历史视图（含已忽略/已恢复） ==")
    pg.evaluate("location.hash='#/threats'")
    pg.wait_for_timeout(600)
    # 方案 B 的状态下拉没有「全部」空选项（默认 open），逐个验证已处置视图
    for st in ("ignored", "restored", "quarantined"):
        pg.select_option("select[aria-label=按处置筛选]", st)
        pg.wait_for_timeout(500)
        check(pg.locator("tr.is-dim").count() >= 1 or pg.locator("table.adm-table tbody tr").count() == 0, f"状态筛选 {st} 可切换")
    pg.select_option("select[aria-label=按处置筛选]", "ignored")
    pg.wait_for_timeout(500)
    check(pg.locator("tr.is-dim").count() >= 1, "已忽略视图里行变暗显示")
    shot("15-threats-history")

    b.close()

print()
print("console/page errors:", len(errors))
for e in errors[:10]:
    print("  ", e)
print("FAILS:", fails if fails else "none")
sys.exit(1 if fails or errors else 0)
