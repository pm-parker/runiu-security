"""银雾版 1920×1080 截图 + 点击流冒烟。

复用 uishot_v5 的反代框架（静态+API 原样转给 server.py 的 unix socket，让 MIME/缓存头逻辑
与实机一致）。每页截前先做真实交互，并记录 console/pageerror——截图本身就是「点击有反应」的验证。

用法：python3 scripts/shot_glass.py <app.sock> <out_dir> [--dark]
"""
import http.server, json, os, pathlib, socket, sys, threading

PLAY = os.path.expanduser("~/.local/lib/chrome-libs/usr/lib/x86_64-linux-gnu")
os.environ["LD_LIBRARY_PATH"] = PLAY + ":" + os.environ.get("LD_LIBRARY_PATH", "")
from playwright.sync_api import sync_playwright  # noqa: E402

sock, out = sys.argv[1], sys.argv[2]
DARK = "--dark" in sys.argv
pathlib.Path(out).mkdir(parents=True, exist_ok=True)
UI = pathlib.Path(__file__).resolve().parents[1] / "fpk/app/ui"


def _unix(method, path, body=None):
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

errors, console = [], []
fails = []


def check(cond, msg):
    (print("  ✓", msg) if cond else fails.append(msg))
    if not cond:
        print("  ✗ FAIL:", msg)


with sync_playwright() as p:
    b = p.chromium.launch(args=["--no-sandbox"])
    pg = b.new_page(viewport={"width": 1920, "height": 1080}, device_scale_factor=1)
    pg.on("pageerror", lambda e: errors.append("pageerror: " + str(e)))
    pg.on("console", lambda m: console.append(m.type + ": " + m.text) if m.type in ("error", "warning") else None)

    def shot(name, wait=400):
        pg.wait_for_timeout(wait)
        pg.screenshot(path=str(pathlib.Path(out) / (name + (".dark" if DARK else "") + ".png")))
        print("  📷", name)

    def goto(view):
        pg.evaluate("(v)=>{location.hash='#/'+v}", view)
        pg.wait_for_timeout(500)

    print("== 1 总览 ==")
    pg.goto(f"http://127.0.0.1:{port}/")
    pg.wait_for_timeout(1800)
    h1 = pg.locator("h1").first.inner_text().strip()
    check(any(k in h1 for k in ("正在保护", "待处置", "需要注意", "受保护的目录", "已全部停用", "已暂停")), f"总览 h1 有健康文案（实际「{h1}」）")
    check(pg.locator(".mast .wordmark strong").inner_text() == "儒牛安全", "顶栏品牌")
    # 点「快速扫描」真实触发任务
    pg.get_by_role("button", name="快速扫描").first.click()
    # 小沙箱里任务可能秒完成；任务条与暂停断言只在任务仍在跑时执行，跑完则跳过（不算失败）
    pg.wait_for_timeout(600)
    ov = pg.evaluate("fetch('/api/v1/overview').then(r=>r.json()).then(d=>({a:d.activeScanId,s:d.latestScanState}))")
    task_live = ov.get("a") is not None and ov.get("s") in ("running", "queued", "enumerating", "scanning")
    check(task_live or pg.locator(".task-strip").count() > 0, "总览发起扫描后任务条或终态快照")
    shot("01-overview-scanning")

    print("== 2 扫描中心（进行中）==")
    goto("scan")
    check(pg.locator("h1").first.inner_text().strip() in ("扫描中心", "扫描"), "扫描页 h1")
    # 暂停 → 继续（验证 /scans/{id}:pause 有反应）；任务秒完成则跳过
    pause_btn = pg.get_by_role("button", name="暂停")
    if task_live and pause_btn.count():
        pause_btn.first.click(); pg.wait_for_timeout(900)
        st = pg.evaluate("fetch('/api/v1/overview').then(r=>r.json()).then(d=>d.latestScanState)")
        check(st == "paused", f"暂停后 state=paused（实际 {st}）")
        shot("02-scan-paused")
        pg.get_by_role("button", name="继续").first.click(); pg.wait_for_timeout(900)
        st = pg.evaluate("fetch('/api/v1/overview').then(r=>r.json()).then(d=>d.latestScanState)")
        check(st == "running", f"继续后 state=running（实际 {st}）")
    else:
        print("  （任务已完成过快，跳过暂停/继续断言——真实 NAS 上文件多不会秒完成）")
    shot("03-scan-running")

    print("== 3 等任务完成 ==")
    st = ""
    for _ in range(60):
        st = pg.evaluate("fetch('/api/v1/overview').then(r=>r.json()).then(d=>d.latestScanState||'')")
        if st not in ("running", "paused", "queued", "enumerating"):
            break
        pg.wait_for_timeout(1000)
    check(st in ("completed", "stopped", "done"), f"任务终态={st}")
    shot("04-scan-completed")

    print("== 4 威胁处置 ==")
    goto("threats")
    check(pg.locator("h1").first.inner_text().strip() == "威胁记录", "威胁页 h1")
    rows = pg.locator("table tbody tr").count()
    # 快速扫描排除非可执行（用户 m06032）：eicar2.txt 不检出是正确行为。
    # 方案 B 后列表展示全部状态（待处置/已隔离/已忽略），断言：eicar1.com 的检出在且无 txt 误报
    check(rows >= 1 and "eicar1.com" in pg.locator("table tbody").inner_text() and "eicar2.txt" not in pg.locator("table tbody").inner_text(), f"威胁列表含 eicar1.com 且无 eicar2.txt（rows={rows}）")
    goto("vault")
    check(pg.locator("h1").first.inner_text().strip() == "隔离区", "隔离区页 h1")
    q = pg.get_by_role("button", name="隔离").first
    if q.count():
        q.click(); pg.wait_for_timeout(400)
        # 二次确认弹窗
        c = pg.get_by_role("button", name="确认隔离")
        if c.count():
            c.first.click()
        pg.wait_for_timeout(1500)
        cnt = pg.evaluate("fetch('/api/v1/quarantine').then(r=>r.json()).then(d=>(d.items||[]).length)")
        check(cnt >= 1, f"隔离后隔离区条数={cnt}")
    else:
        check(False, "威胁页没有「隔离」按钮")
    shot("05-threats-quarantined")

    print("== 5 定时计划 ==")
    goto("plans")
    check(pg.locator("h1").first.inner_text().strip() in ("定时计划", "计划"), "计划页 h1")
    new_btn = pg.get_by_role("button", name="新增计划").first
    if new_btn.count():
        new_btn.click(); pg.wait_for_timeout(500)
        shot("06-plans-dialog")
        pg.keyboard.press("Escape"); pg.wait_for_timeout(300)
    else:
        check(False, "计划页没有「新增计划」")
    shot("07-plans")

    print("== 6 设置 ==")
    goto("settings")
    check(pg.locator("h1").first.inner_text().strip() == "设置", "设置页 h1")
    sw = pg.locator("input[type=checkbox][role=switch]").nth(1)
    before = sw.is_checked()
    sw.click(); pg.wait_for_timeout(300)
    check(pg.locator("#adm-dirty").inner_text().startswith("有未保存"), "改开关后显示「有未保存的更改」")
    pg.get_by_role("button", name="放弃更改").click(); pg.wait_for_timeout(300)
    check(pg.locator("input[type=checkbox][role=switch]").nth(1).is_checked() == before, "放弃更改后开关复原")
    shot("08-settings")

    print("== 7 病毒库 / 关于 ==")
    goto("updates")
    check(pg.locator("h1").first.inner_text().strip() == "病毒库", "病毒库页 h1")
    shot("09-updates")
    goto("about")
    check(pg.locator("h1").first.inner_text().strip() == "关于", "关于页 h1")
    check(pg.locator("table tbody tr").count() >= 1, "关于页组件表非空")
    shot("10-about")

    if DARK:
        pg.evaluate("document.documentElement.setAttribute('data-theme','dark')")
        goto("home"); shot("11-overview-dark")

    b.close()

print("\n== console/pageerror ==")
bad = [c for c in console if c.startswith("error")]
for c in (errors + bad)[:20]:
    print("  ", c[:300])
check(not errors, "无 pageerror")
check(not bad, "无 console.error")
print("\n%s  %d checks, %d failed" % ("PASS" if not fails else "FAIL", len(fails), len(fails)))
for f in fails:
    print("   -", f)
sys.exit(1 if fails or errors else 0)
