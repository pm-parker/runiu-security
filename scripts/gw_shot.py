#!/usr/bin/env python3
"""在飞牛网关真实环境（/app/elastic-defend/ 前缀 + 登录 cookie）下用 playwright 打开 UI，
抓 console/pageerror，并真实点击：导航、扫描、防护开关。定位「点什么都没反应」的根因。
用法: python3 scripts/gw_shot.py <fnos_host> <outDir>   (密码读 FNOS_PASSWORD 环境变量)
"""
import json, os, pathlib, sys

PLAY = os.path.expanduser("~/.local/lib/chrome-libs/usr/lib/x86_64-linux-gnu")
os.environ["LD_LIBRARY_PATH"] = PLAY + ":" + os.environ.get("LD_LIBRARY_PATH", "")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fnos_rpc import Client  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

host, out = sys.argv[1], sys.argv[2]
prefix = sys.argv[3] if len(sys.argv) > 3 else "/app/elastic-defend"
pathlib.Path(out).mkdir(parents=True, exist_ok=True)

import fnos_rpc  # noqa: E402
fnos_rpc.HOST = host
# 登录取 websocket（5667，TLS）；网关 HTTP 取 5666（http）。两个端口分开。
fnos_rpc.PORT = int(os.environ.get("FNOS_WS_PORT", "5667"))
c = fnos_rpc.Client()
c.login()
print("login ok uid=", c.uid)
GW = "http://%s:%d" % (host, int(os.environ.get("FNOS_PORT", "5666")))

errors, logs = [], []
with sync_playwright() as p:
    b = p.chromium.launch(args=["--ignore-certificate-errors", "--no-sandbox"])
    ctx = b.new_context(viewport={"width": 1280, "height": 860}, ignore_https_errors=True)
    ctx.add_cookies([{"name": "fnos-token", "value": c.token, "domain": host, "path": "/"}])
    # 网关对 API 走 Authorization: trim <token>；页面内 fetch 不会自带这个头，依赖 cookie。两种都试。
    pg = ctx.new_page()
    pg.on("pageerror", lambda e: errors.append("pageerror: " + str(e)))
    pg.on("console", lambda m: logs.append(m.type + ": " + m.text))
    pg.on("requestfailed", lambda r: errors.append("reqfail: " + r.url + " " + str(r.failure)))
    pg.on("response", lambda r: errors.append("http%d: %s" % (r.status, r.url)) if r.status >= 400 else None)

    url = GW + prefix + "/"
    print("open", url)
    pg.goto(url, wait_until="networkidle", timeout=30000)
    pg.wait_for_timeout(2500)
    pg.screenshot(path=os.path.join(out, "gw-01-landing.png"))
    print("title:", pg.title())
    print("url after load:", pg.url)
    print("ver text:", pg.inner_text("#ver") if pg.query_selector("#ver") else "(no #ver)")
    print("status text:", pg.inner_text("#statusbar") if pg.query_selector("#statusbar") else "(no #statusbar)")
    vals = {"ver": pg.inner_text("#ver") if pg.query_selector("#ver") else None,
            "status": pg.inner_text("#statusbar") if pg.query_selector("#statusbar") else None,
            "nav_count": len(pg.query_selector_all(".navitem")),
            "api_probe": None}
    # 页面内直接 fetch 一个 API，看 BASE 拼接是否正确
    vals["api_probe"] = pg.evaluate("""async () => {
      const p = location.pathname.replace(/[^/]*$/, '');
      const base = p.replace(/\\/$/, '') || '';
      const r1 = await fetch(base + '/api/scan/status', {cache:'no-store'});
      const t1 = await r1.text();
      return {base: base, status: r1.status, body: t1.slice(0, 300)};
    }""")
    print("api_probe:", json.dumps(vals["api_probe"], ensure_ascii=False))
    # 真实点击导航
    for page_id in ["protect", "virus", "db", "schedule", "logs", "settings", "home"]:
        nav = pg.query_selector('.navitem[data-page="%s"]' % page_id)
        if not nav:
            errors.append("nav missing: " + page_id); continue
        nav.click(); pg.wait_for_timeout(900)
        active = pg.evaluate("() => (document.querySelector('.page.active')||{}).id")
        print("click", page_id, "-> active:", active)
        pg.screenshot(path=os.path.join(out, "gw-" + page_id + ".png"))
    # 点「指定目录」看弹窗
    pg.click('.scan-btn[data-mode=custom]'); pg.wait_for_timeout(2000)
    print("tree dialog present:", bool(pg.query_selector(".mask.tree")))
    pg.screenshot(path=os.path.join(out, "gw-tree.png"))
    vals["tree_dialog"] = bool(pg.query_selector(".mask.tree"))
    print("\n== console ==")
    for l in logs[-30:]:
        print(" ", l[:300])
    print("\n== errors ==")
    for e in errors:
        print(" ", e[:400])
    b.close()
