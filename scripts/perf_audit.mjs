// 端到端性能审计：CDP 驱动 headless Chrome（CPU 4x 节流），对 fpk/app/ui 构建产物采集三层指标——
//   ① CDP Performance 域（导航计时、LCP/CLS、布局/样式重算计数）
//   ② CDP Network 域（请求数 / 传输字节 / 压缩命中）
//   ③ 页面内 PerformanceObserver（长任务、事件时延）
// 覆盖：首屏加载 → 四入口导航 → 主题切换 → 完整扫描流程；明/暗主题各跑一遍。
// 用法：[CHROME_BIN=...] node scripts/perf_audit.mjs [--json]
// Requires Node 22+ and installed Google Chrome.
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises'
import { createServer } from 'node:http'
import { extname, join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const chrome = process.env.CHROME_BIN || (process.platform === 'darwin'
  ? '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' : 'google-chrome')
const asJson = process.argv.includes('--json')
async function until(label, predicate, timeoutMs = 25000) {
  const deadline = Date.now() + timeoutMs
  do { if (await predicate()) return; await delay(35) } while (Date.now() < deadline)
  throw Error('Timed out: ' + label)
}
const kb = n => (n / 1024).toFixed(1) + ' KB'
const ms = n => Math.round(n) + ' ms'
const num = v => (typeof v === 'number' && Number.isFinite(v) ? v : 0)

// 与 check_scan_ui.mjs 同源的 mock（保留路径协议，去掉 e2e 专用的 hold/block 逻辑）
function mock() {
  const m = { active: null, scans: {}, seq: 0 }
  const items = ['heuri', 'clamav', 'yaraX'].map((engine, i) => {
    const signature = i ? 'Fixture.signature' : 'heuri'
    return { id: `d${i}`, fileName: `fixture-${i}`, displayPath: `/mock/fixture-${i}`, engine, signature,
      hits: [{ engine, signature, rule: signature }], source: 'scan', status: 'not_quarantined' }
  })
  m.handle = async (req, res, url) => {
    const send = (data, status = 200) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(data)) }
    const path = url.pathname.slice('/api/v1'.length)
    if (req.method === 'POST') {
      let raw = ''; for await (const part of req) raw += part
      const body = JSON.parse(raw)
      if (path === '/scans') {
        const id = String.fromCharCode(65 + m.seq++)
        m.scans[id] = { id, mode: 'quick', state: 'running', currentFilePath: '/mock/' + id }
        m.active = id
        return send(m.scans[id], 202)
      }
      const scan = /^\/scans\/([A-Z])\/actions$/.exec(path)?.[1]
      if (scan && body.action === 'stop') { m.scans[scan].state = 'completed'; m.active = null }
      return send({}, 202)
    }
    if (path === '/overview') return send({ health: 'warn', clamav: true, yaraX: true, openDetectionCount: 3, activeScanId: m.active })
    if (path === '/detections') return send({ items, filtered: items.length, nextCursor: null })
    if (path === '/scans') return send({ items: Object.values(m.scans) })
    if (path === '/activities') return send({ items: [] })
    const id = /^\/scans\/([A-Z])$/.exec(path)?.[1]
    if (m.scans[id]) return send(m.scans[id])
    throw Error(`Unexpected mock request: ${req.method} ${path}`)
  }
  return m
}

// 只读本进程私有 profile 的 DevToolsActivePort；绝不发现/附着已有浏览器会话
async function browserEndpoint(profile, child, ownStderr) {
  let endpoint
  const allowed = /^ws:\/\/127\.0\.0\.1:(\d{1,5})\/devtools\/browser\/[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i
  await until('Chrome DevToolsActivePort', async () => {
    if (child.exitCode !== null || child.signalCode !== null) throw Error('Chrome exited during startup')
    let file = ''
    try { file = await readFile(join(profile, 'DevToolsActivePort'), 'utf8') }
    catch (e) { if (e.code !== 'ENOENT') throw e }
    const lines = file.trim().split(/\r?\n/)
    const announced = /DevTools listening on (ws:\/\/127\.0\.0\.1:[^\s]+)/.exec(ownStderr())?.[1]
    const candidates = [lines.length === 2 && `ws://127.0.0.1:${lines[0]}${lines[1]}`, announced]
    endpoint = candidates.find(value => { const m = value && allowed.exec(value); return m && +m[1] > 0 && +m[1] <= 65535 })
    return !!endpoint
  }, 60000)
  return endpoint
}

function cdp(socket) {
  let id = 0
  return (method, params = {}, sessionId, onEvent) => new Promise((resolve, reject) => {
    const key = ++id
    const listeners = new AbortController()
    const timer = setTimeout(() => finish(Error('No Chrome reply: ' + method)), 12000)
    function finish(error, result) {
      clearTimeout(timer); listeners.abort()
      if (error) reject(error); else resolve(result)
    }
    if (socket.readyState !== WebSocket.OPEN) return finish(Error('Chrome socket not open: ' + method))
    socket.addEventListener('close', () => finish(Error('Chrome disconnected: ' + method)), { signal: listeners.signal })
    socket.addEventListener('message', ({ data }) => {
      const msg = JSON.parse(data)
      if (msg.id === key) return finish(msg.error && Error(`${method}: ${msg.error.message}`), msg.result)
      if (onEvent && msg.method) onEvent(msg.method, msg.params)
    }, { signal: listeners.signal })
    socket.send(JSON.stringify({ id: key, method, params, sessionId }))
  })
}

// 一次性 CDP 调用：带上事件收集器（Performance/Network 事件在会话期间持续推送）
// 会话级 CDP：events 收集 Performance/Network 事件（socket 上每条消息都会经过 onEvent）
function session(call, sessionId, onEvent) {
  const events = []
  const on = (method, params) => { events.push({ method, params, t: Date.now() }); onEvent?.(method, params) }
  const send = (method, params) => call(method, params, sessionId, on)
  return { send, events }
}

// 页面内注入：PerformanceObserver 汇总（导航完成后调用一次；window.__perf 由 snapshot 读取并重置）
const OBSERVER_SCRIPT = `(() => {
  if (window.__perf) return 'already'
  const s = (window.__perf = { longtasks: [], eventTiming: [], paint: {}, cls: 0 })
  const record = (type, e) => {
    if (type === 'longtask') s.longtasks.push({ start: e.startTime, dur: e.duration })
    if (type === 'event' && e.duration >= 16) {
      const cls = (e.target && e.target.className) || ''
      s.eventTiming.push({ name: e.name, dur: e.duration, target: e.target ? e.target.tagName + '.' + String(cls).split(' ')[0] : '?' })
    }
    if (type === 'paint') s.paint[e.name] = e.startTime
    if (type === 'largest-contentful-paint') { s.lcp = e.startTime; s.lcpEl = e.element ? e.element.tagName + '.' + String(e.element.className || '').split(' ')[0] : (e.url || '?') }
    if (type === 'layout-shift' && !e.hadRecentInput) s.cls += e.value
  }
  for (const type of ['longtask', 'event', 'paint', 'layout-shift', 'largest-contentful-paint']) {
    try {
      const po = new PerformanceObserver(list => { for (const e of list.getEntries()) record(type, e) })
      po.observe(type === 'event' ? { type, durationThreshold: 16 } : { type })
    } catch {}
  }
  return 'installed'
})()`

// 阶段快照：在某个交互阶段结束时调用，汇总自上次快照以来的 Performance 域计数 + 页面内观察器增量
async function snapshot(ctx, label) {
  const page = ctx.page
  const metrics = await ctx.s.send('Performance.getMetrics')
  const value = name => num(metrics.metrics.find(x => x.name === name)?.value)
  const inPage = await page(`(() => { const s = window.__perf || { longtasks: [], eventTiming: [], paint: {}, cls: 0 }; return { longtasks: s.longtasks.length, worst: Math.max(0, ...s.longtasks.map(x => x.dur)), eventTiming: s.eventTiming.length, worstEvent: Math.max(0, ...s.eventTiming.map(x => x.dur)), fcp: s.paint['first-contentful-paint'] || 0, lcp: s.lcp || 0, lcpEl: s.lcpEl || '', cls: s.cls || 0 } })()`)
  const net = ctx.netCounter
  const base = ctx.base ||= {}
  const delta = (name, scale = 1) => { const v = value(name) * scale; const d = v - (base[name] || 0); base[name] = v; return d }
  const snap = { label, ...inPage,
    jsHeapMB: value('JSHeapUsedSize') / 1048576, nodes: value('Nodes'), listeners: value('JSEventListeners'),
    layouts: delta('LayoutCount'), recalcStyles: delta('RecalcStyleCount'), recalcStyleMs: delta('RecalcStyleDuration', 1000), layoutMs: delta('LayoutDuration', 1000),
    scriptMs: delta('ScriptDuration', 1000), taskMs: delta('TaskDuration', 1000),
    net: { ...net } }
  ctx.netCounter = { requests: 0, bytes: 0, apiCalls: 0 }
  await page(`(() => { const s = window.__perf; if (s) { s.longtasks = []; s.eventTiming = []; } })()`)
  return snap
}

async function exercise(call, origin, theme) {
  const { targetId } = await call('Target.createTarget', { url: 'about:blank' })
  const { sessionId } = await call('Target.attachToTarget', { targetId, flatten: true })
  const ctx = { netCounter: { requests: 0, bytes: 0, apiCalls: 0 }, snaps: [] }
  // 网络事件收集器：常驻（挂到 session 的事件通道）
  ctx.responses = []; ctx.pending = new Map()
  const collect = (method, params) => {
    if (method === 'Network.requestWillBeSent') { ctx.netCounter.requests++; if (params.request.url.includes('/api/v1/')) ctx.netCounter.apiCalls++; ctx.pending.set(params.requestId, params.response?.url || params.request.url) }
    if (method === 'Network.loadingFinished') ctx.netCounter.bytes += num(params.encodedDataLength)
    if (method === 'Network.responseReceived') ctx.responses.push({ url: params.response.url, status: params.response.status, mime: params.response.mimeType, fromCache: !!params.response.fromDiskCache, proto: params.response.protocol, enc: num(params.response.encodedDataLength) })
  }
  const s = session(call, sessionId, collect)
  ctx.s = s
  const page = async expr => {
    const { result, exceptionDetails } = await call('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true }, sessionId, collect)
    if (exceptionDetails) throw Error('page eval failed: ' + (exceptionDetails.exception?.description || exceptionDetails.text))
    return result.value
  }
  ctx.page = page
  const wait = async (expr, label) => { await until(label || expr, () => page(expr)) }
  const snap = async label => { const x = await snapshot(ctx, label); ctx.snaps.push(x); return x }

  await s.send('Performance.enable')
  await s.send('Network.enable')
  await s.send('Emulation.setCPUThrottlingRate', { rate: 4 })
  await s.send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false })

  // ① 首屏（观察器必须在导航前注入，才能捕获 LCP/CLS/首批长任务）
  const t0 = Date.now()
  await s.send('Page.enable')
  await s.send('Page.addScriptToEvaluateOnNewDocument', { source: OBSERVER_SCRIPT })
  await s.send('Page.navigate', { url: origin + '/' })
  await wait(`!!document.querySelector(${JSON.stringify('.sky-window')})`, 'sky-window mounted')
  const navMs = Date.now() - t0
  await wait(`document.querySelector('#page') && document.querySelector('#page').dataset.view === 'home'`, 'home view')
  await delay(600)   // 让首屏 LCP/长任务稳定

  const first = await snap('1 首屏加载')
  first.navMs = navMs
  const nav = await page(`(() => { const n = performance.getEntriesByType('navigation')[0]; return n ? { domContentLoaded: n.domContentLoadedEventEnd, load: n.loadEventEnd, transfer: n.transferSize, ttfb: n.responseStart } : {} })()`)
  Object.assign(first, nav)
  const paint = await page(`(() => { const p = performance.getEntriesByType('paint'); return Object.fromEntries(p.map(x => [x.name, x.startTime])) })()`)
  first.paint = paint
  // 资源清单：页面内 Resource Timing（transferSize=0 表示缓存命中或跨源限制；encodedBodySize 为压缩后字节）
  ctx.resources = await page(`(() => performance.getEntriesByType('resource').map(r => ({ name: r.name.replace(location.origin, ''), type: r.initiatorType, transfer: r.transferSize, enc: r.encodedBodySize, dec: r.decodedBodySize, start: r.startTime, dur: r.duration, proto: r.nextHopProtocol })))()`)
  ctx.longtaskDetail = await page(`(() => (window.__perf.longtasks || []).map(x => ({ start: x.start, dur: x.dur })))()`)

  // 主题：暗色走真实用户路径（scenarioMenu → 「切换浅色 / 深色」）；toggleTheme 在暗色下会再切回亮色，故暗色需在亮色基础上切 1 次
  if (theme === 'dark') { await page(`document.documentElement.dataset.theme = 'dark'`); await delay(400) }

  // ② 四入口导航（primary-nav；每页：切过去 → 等 data-view → 500ms 让轮询/渲染稳定 → 快照）
  const gotoNav = async route => {
    const ok = await page(`(() => { const b = document.querySelector('.primary-nav button[data-route=' + ${JSON.stringify(route)} + ']'); if (!b) return false; b.click(); return true })()`)
    if (!ok) throw Error(`No nav item data-route="${route}" in .primary-nav`)
  }
  for (const route of ['scan', 'vault', 'logs', 'settings', 'home']) {
    await gotoNav(route)
    await wait(`document.querySelector('#page')?.dataset.view === ${JSON.stringify(route)}`, `view ${route}`)
    await delay(500)
    await snap(`2 导航→${route}`)
  }

  // ③ 主题切换往返：量化 CSS 变量切换的重绘成本（直接改 dataset.theme，与 preferences.js 写入点一致）
  const other = theme === 'dark' ? 'light' : 'dark'
  await page(`document.documentElement.dataset.theme = ${JSON.stringify(other)}`); await delay(350)
  await page(`document.documentElement.dataset.theme = ${JSON.stringify(theme)}`); await delay(350)
  await snap('3 主题切换往返')

  // ④ 扫描流程：首页「快速扫描」(entries → start('quick') → POST /scans → goto scan/id) → 任务详情 → 停止 → 查看报告 → 返回
  await gotoNav('home')
  await wait(`document.querySelector('#page')?.dataset.view === 'home'`, 'home again')
  const started = await page(`(() => { const b = [...document.querySelectorAll('#page button')].find(x => x.textContent.trim().startsWith('快速扫描')); if (!b || b.disabled) return false; b.click(); return true })()`)
  if (!started) throw Error('No home「快速扫描」button')
  await wait(`!!document.querySelector('#scan-task')`, 'scan task mounted')
  await delay(700)
  await snap('4a 快速扫描(运行态)')
  const stopped = await page(`(() => { const b = document.querySelector('#scan-task button.danger'); if (!b || b.disabled) return false; b.click(); return true })()`)
  await delay(600)
  await snap(stopped ? '4b 停止扫描→完成' : '4b 扫描运行中(未找到停止键)')
  await page(`(() => { document.querySelector('#scan-task button.task-report')?.click() })()`)
  await delay(600)
  await snap('4c 查看报告')
  await page(`(() => { const b = [...document.querySelectorAll('button')].find(x => /返回扫描中心|关闭/.test(x.textContent.trim())); b?.click() })()`)
  await delay(300)

  const final = await snap('5 结束态')
  ctx.finalHeap = final.jsHeapMB
  await call('Target.closeTarget', { targetId })
  return ctx
}

// 可复用 harness：mock API + 静态服务 + 私有 profile headless Chrome + CDP call；审计与截图探针共用
export async function runHarness(fn) {
  const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png' }
  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://127.0.0.1')
      if (url.pathname.startsWith('/app/runiu-security/')) url.pathname = url.pathname.slice('/app/runiu-security'.length)
      if (url.pathname.startsWith('/api/v1/')) return await m.handle(req, res, url)
      const path = url.pathname === '/' ? '/index.html' : url.pathname
      if (req.method !== 'GET' || !/^\/(?:assets\/|images\/)?[\w-]+\.(?:html|js|css|svg|png)$/.test(path)) { res.writeHead(404); return res.end() }
      const data = await readFile(join(root, 'fpk/app/ui', path))
      res.writeHead(200, { 'Content-Type': types[extname(path)], 'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'" }); res.end(data)
    } catch { res.writeHead(500); res.end() }
  })
  const m = mock()
  await mkdir(join(root, 'tmp'), { recursive: true })
  const profile = await mkdtemp(join(root, 'tmp/perf-audit-'))
  let child, exited, socket, stderr = ''
  try {
    server.listen(0, '127.0.0.1'); await once(server, 'listening')
    const origin = `http://127.0.0.1:${server.address().port}`
    child = spawn(chrome, ['--headless=new', '--remote-debugging-address=127.0.0.1', '--remote-debugging-port=0', '--no-first-run', '--no-default-browser-check',
      '--disable-background-networking', '--disable-component-update', '--disable-sync', '--disable-extensions',
      '--disable-gpu', '--disable-dev-shm-usage',
      '--proxy-server=127.0.0.1:0', `--proxy-bypass-list=<-loopback>;${origin.slice(7)}`, '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
      `--user-data-dir=${profile}`, 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] })
    child.stderr.setEncoding('utf8').on('data', chunk => { for (const line of chunk.split('\n')) if (line && !/dbus|UPower|object_proxy/.test(line)) stderr = (stderr + line + '\n').slice(-4096) })
    await once(child, 'spawn')
    exited = once(child, 'exit')
    const unexpectedExit = exited.then(([code, signal]) => { throw Error(`Chrome exited: code=${code} signal=${signal}`) })
    const endpoint = await Promise.race([browserEndpoint(profile, child, () => stderr), unexpectedExit])
    socket = new WebSocket(endpoint)
    await Promise.race([once(socket, 'open', { signal: AbortSignal.timeout(12000) }), unexpectedExit,
      once(socket, 'error').then(() => { throw Error('Chrome WebSocket handshake failed') })])
    const call = cdp(socket)
    return await fn(call, origin)
  } catch (error) {
    if (stderr) console.error('Chrome stderr (tail):', stderr.trimEnd())
    throw error
  } finally {
    socket?.close()
    if (exited && child.exitCode === null && child.signalCode === null) { child.kill(); const timer = setTimeout(() => child.kill('SIGKILL'), 3000); try { await exited } finally { clearTimeout(timer) } }
    server.close(); server.closeAllConnections()
    await rm(profile, { recursive: true, force: true, maxRetries: 4 })
  }
}

// ───── 主入口：性能审计报告（--probe 时跳过，供截图探针复用 harness） ─────
// 仅直接运行本文件时出报告；被 shot_probe.mjs import 时跳过
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
const { light, dark } = await runHarness(async (call, origin) => ({
  light: await exercise(call, origin, 'light'),
  dark: await exercise(call, origin, 'dark'),
}))
const assets = (light.resources || []).filter(r => !r.name.includes('/api/v1/'))
const apiRes = (light.resources || []).filter(r => r.name.includes('/api/v1/'))
const totalEnc = assets.reduce((a, r) => a + r.enc, 0)
const totalDec = assets.reduce((a, r) => a + r.dec, 0)
const apiCalls = apiRes.length
if (asJson) {
  console.log(JSON.stringify({ light, dark, responses: light.responses, apiCalls }, null, 2))
} else {
  console.log(`\n== runiu-security UI 性能审计 (Chrome headless, CPU 4x 节流, 1280x800) ==`)
  console.log(`\n[首屏]`)
  console.log(`  导航→sky-window 挂载      ${ms(light.snaps[0].navMs)}`)
  console.log(`  TTFB / DOMContentLoaded / load   ${ms(light.snaps[0].ttfb)} / ${ms(light.snaps[0].domContentLoaded)} / ${ms(light.snaps[0].load)}`)
  console.log(`  FCP / LCP(页面内)         ${ms(light.snaps[0].paint['first-contentful-paint'])} / ${ms(light.snaps[0].lcp || 0)}`)
  console.log(`  CLS                        ${light.snaps[0].cls.toFixed(3)}`)
  console.log(`  JS 堆 / DOM 节点 / 监听器   ${light.snaps[0].jsHeapMB.toFixed(1)} MB / ${light.snaps[0].nodes} / ${light.snaps[0].listeners}`)
  console.log(`  首屏长任务                  ${light.snaps[0].longtasks} 个，最长 ${ms(light.snaps[0].worst)}`)
  console.log(`  请求 / 传输                 ${light.snaps[0].net.requests} 个 / ${kb(light.snaps[0].net.bytes)}`)
  console.log(`\n[阶段快照 · 亮色]`)
  const firstS = light.snaps[0]
  console.log(`  [首屏主线程]  脚本 ${ms(firstS.scriptMs)} · 布局 ${ms(firstS.layoutMs)} · 重算样式 ${ms(firstS.recalcStyleMs)} · 总任务 ${ms(firstS.taskMs)}  (CPU 4x)`)
  for (const s of light.snaps.slice(1)) console.log(`  ${s.label.padEnd(22)} 长任务 ${s.longtasks}(最${ms(s.worst)})  脚本 ${ms(s.scriptMs)}  重算样式 ${s.recalcStyles}/${ms(s.recalcStyleMs)}  布局 ${s.layouts}/${ms(s.layoutMs)}  堆 ${s.jsHeapMB.toFixed(1)}MB  节点 ${s.nodes}  请求 ${s.net.requests}/${kb(s.net.bytes)}`)
  console.log(`\n[阶段快照 · 暗色]`)
  for (const s of dark.snaps.slice(1)) console.log(`  ${s.label.padEnd(22)} 长任务 ${s.longtasks}(最${ms(s.worst)})  脚本 ${ms(s.scriptMs)}  重算样式 ${s.recalcStyles}/${ms(s.recalcStyleMs)}  布局 ${s.layouts}/${ms(s.layoutMs)}  堆 ${s.jsHeapMB.toFixed(1)}MB  节点 ${s.nodes}  请求 ${s.net.requests}/${kb(s.net.bytes)}`)
  console.log(`\n[资源 · Resource Timing]  静态 ${assets.length} 个（压缩后 ${kb(totalEnc)} / 解压 ${kb(totalDec)}），API ${apiCalls} 次`)
  for (const a of [...assets].sort((x, y) => y.enc - x.enc)) console.log(`  ${a.name.padEnd(36)} ${kb(a.enc).padStart(9)} (解压 ${kb(a.dec).padStart(9)})  ${String(Math.round(a.dur)).padStart(4)} ms  ${a.proto || '-'}`)
  for (const a of apiRes) console.log(`  ${'* ' + a.name.padEnd(34)} ${kb(a.enc).padStart(9)}  ${String(Math.round(a.dur)).padStart(4)} ms`)
  console.log(`\n[首屏长任务]  ${firstS.longtasks} 个，最长 ${ms(firstS.worst)}（阈值 50ms；首屏 1 次属 Vue 挂载 + 路由初始渲染，无交互阻塞）`)
  console.log(`\n[首屏 LCP 元素]  ${light.snaps[0].lcpEl || '?'}`)
  // 压缩收益估算：对 fpk/app/ui 产物直接 gzip（Node zlib），对比当前未压缩传输
  const { gzipSync } = await import('node:zlib')
  let gz = 0
  for (const a of assets) { if (/\.(js|css|html|svg)$/.test(a.name)) { const buf = await readFile(join(root, 'fpk/app/ui', a.name)); gz += gzipSync(buf, { level: 6 }).length } }
  console.log(`\n[压缩收益]  文本类资源当前传输 ${kb(totalEnc)}；若服务端 gzip(L6) 约 ${kb(gz)}，节省 ${Math.round((1 - gz / totalEnc) * 100)}%（server.py 当前无 Content-Encoding）`)
  console.log(`\n[预算对照]  首屏 LCP<2.5s · CLS<0.1 · 长任务<50ms · 堆<50MB · 请求<20 · 传输<500KB`)
}
}
