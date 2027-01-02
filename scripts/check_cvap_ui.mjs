// CVAP 云端复核 UI e2e（Issue #99 接 UI）：headless Chrome + mock /api/v1，真实点击。
// Requires Node 22+. Chrome 自动发现（CHROME_BIN 优先；否则依次找 google-chrome / chrome-for-testing / macOS）。
// 覆盖：设置页 Key 不回显 → 同意闸 → 威胁详情露出「CVAP 复核」→ 二次确认 → 结果弹窗（无结论不说安全）
//      → 平台判定恶意文案 → 撤回同意后入口消失。mock 层断言：前端从未收到/发出明文 key 或 sha256。
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { access, mkdir, mkdtemp, readFile, rm } from 'node:fs/promises'
import { createServer } from 'node:http'
import { extname, join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const candidates = [process.env.CHROME_BIN, 'google-chrome', 'google-chrome-stable', 'chromium', process.platform === 'darwin' && '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/tmp/cft/chrome-linux64/chrome'].filter(Boolean)
const chrome = await (async () => {
  for (const candidate of candidates) {
    if (candidate.includes('/')) { try { await access(candidate); return candidate } catch {} }
    else { const found = (await import('node:child_process')).spawnSync(candidate, ['--version'], { stdio: 'ignore' }); if (found.status === 0) return candidate }
  }
  throw Error(`Chrome not found; set CHROME_BIN (tried: ${candidates.join(', ')})`)
})()
const ok = message => console.log('PASS', message)
async function until(label, predicate, timeoutMs = 25000) {
  const deadline = Date.now() + timeoutMs
  do { if (await predicate()) return; await delay(35) } while (Date.now() < deadline)
  throw Error(`Timed out: ${label}`)
}
const KEY = 'e2e-cvap-key-DO-NOT-LEAK-0123456789'

function mock() {
  const m = { cvap: { hasKey: false, keyHint: '', consent: false }, puts: [], lookups: [], lookupReply: null, statusFilters: [] }
  const items = [{ id: 'd1', fileName: 'fixture-cvap', displayPath: '/mock/fixture-cvap', engine: 'clamav', signature: 'Fixture.signature',
    hits: [{ engine: 'clamav', signature: 'Fixture.signature', rule: 'Fixture.signature' }], source: 'scan', status: 'not_quarantined' }]
  m.handle = async (req, res, url) => {
    const send = (data, status = 200) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(data)) }
    const path = url.pathname.slice('/api/v1'.length)
    if (req.method === 'POST') {
      let raw = ''; for await (const part of req) raw += part
      const body = JSON.parse(raw)
      if (path === '/cvap/lookup') {
        m.lookups.push(body)
        if (m.lookupReply) return send(m.lookupReply.body, m.lookupReply.status)
        return send({ sha256: 'f'.repeat(64), detectionId: body.detectionId, reputation: { conclusive: false, reason: 'no_record' }, multiscan: { conclusive: false, reason: 'no_record', positives: 0, total: 0, detected: [], undetected: [] } })
      }
    } else if (req.method === 'PUT') {
      let raw = ''; for await (const part of req) raw += part
      const body = JSON.parse(raw)
      if (path === '/cvap') {
        m.puts.push(body)
        if ('apiKey' in body) { m.cvap.hasKey = !!body.apiKey; m.cvap.keyHint = body.apiKey ? `${body.apiKey.slice(0, 4)}…${body.apiKey.slice(-4)}` : ''; if (!body.apiKey) m.cvap.consent = false }
        if ('consent' in body) m.cvap.consent = body.consent
        return send(m.cvap)
      }
    } else if (req.method === 'GET') {
      if (path === '/cvap') return send(m.cvap)
      if (path === '/overview') return send({ health: 'warn', clamav: true, yaraX: true, openDetectionCount: 1, activeScanId: null })
      if (path === '/detections') { m.statusFilters.push(url.searchParams.get('status')); return send({ items, filtered: 1, nextCursor: null }) }
      if (path === '/settings') return send({ clamav: true, yaraX: true, maxFileMiB: 100, clamavIdleMinutes: 30, enhanced: true, detectPUA: true, kaspersky: false, heuristic: true, kvrtConsent: false, kvrtConsentNeeded: false, thirdPartyInstalled: [], thirdPartyCatalog: [] })
      if (path === '/cache') return send({ cache: { entries: 0 } })
      if (path === '/scans') return send({ items: [] })
      if (path === '/activities') return send({ items: [] })
      if (path === '/allowlist') return send({ dpkg: {}, fpk: {}, user: [], catalog: [] })
    }
    throw Error(`Unexpected mock request: ${req.method} ${path}`)
  }
  return m
}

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
  return (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    const key = ++id
    const listeners = new AbortController()
    const timer = setTimeout(() => finish(Error(`No Chrome reply: ${method}`)), 12000)
    function finish(error, result) {
      clearTimeout(timer); listeners.abort()
      if (error) reject(error); else resolve(result)
    }
    if (socket.readyState !== WebSocket.OPEN) return finish(Error(`Chrome socket not open: ${method}`))
    socket.addEventListener('close', () => finish(Error(`Chrome disconnected: ${method}`)), { signal: listeners.signal })
    socket.addEventListener('message', ({ data }) => {
      const msg = JSON.parse(data)
      if (msg.id === key) finish(msg.error && Error(`${method}: ${msg.error.message}`), msg.result)
    }, { signal: listeners.signal })
    socket.send(JSON.stringify({ id: key, method, params, sessionId }))
  })
}

async function exercise(call, origin, m) {
  const { targetId } = await call('Target.createTarget', { url: 'about:blank' })
  const { sessionId } = await call('Target.attachToTarget', { targetId, flatten: true })
  const page = (method, params) => call(method, params, sessionId)
  await page('Page.bringToFront')
  await page('Emulation.setDeviceMetricsOverride', { width: 1024, height: 680, deviceScaleFactor: 1, mobile: false })
  // i18n 的 auto 模式按 navigator.language 判定（非 zh* → 英文）；CI runner 是 en-US，下方中文锚点会全部失配。
  // 固定 zh-CN，两条判定路径都锁死（CFT 159 实测：setLocaleOverride / --lang 都不改 navigator.language）：
  //   setUserAgentOverride.acceptLanguage → navigator.language；Page.enable+addScriptToEvaluateOnNewDocument → localStorage → readPreference()
  await page('Page.enable')
  const userAgent = (await page('Runtime.evaluate', { expression: 'navigator.userAgent', returnByValue: true })).result.value
  await page('Emulation.setUserAgentOverride', { userAgent, acceptLanguage: 'zh-CN' })
  await page('Page.addScriptToEvaluateOnNewDocument', { source: "try { localStorage.setItem('runiu-language', 'zh-CN') } catch {}" })
  const nav = await page('Page.navigate', { url: `${origin}/app/runiu-security/` })
  assert.ok(!nav.errorText, nav.errorText)
  const evaluate = async expr => {
    const { result, exceptionDetails } = await page('Runtime.evaluate', { expression: `(() => {
      const q = s => document.querySelector(s), all = s => [...document.querySelectorAll(s)];
      const btn = (scope, text) => all(scope + ' button').find(b => b.innerText.trim() === text || b.getAttribute('aria-label') === text);
      return (${expr}) })()`, returnByValue: true, awaitPromise: true })
    if (exceptionDetails) throw Error(result.description || exceptionDetails.text)
    return result.value
  }
  const wait = async expr => {
    try { await until(expr, () => evaluate(`Boolean(${expr})`)) }
    catch (error) {
      console.error(await evaluate(`document.body?.innerText.slice(0, 1800)`)); console.error('DLG:', await evaluate(`document.querySelector('dialog[open]')?.outerHTML.slice(0, 700) || '(closed)'`)); console.error('ERRS:', await evaluate('window.__errs?.join(" | ") || "(none)"'))
      throw error
    }
  }
  await evaluate(`(window.__errs = [], addEventListener('error', e => window.__errs.push('error: ' + (e.message || e))), addEventListener('unhandledrejection', e => window.__errs.push('rejection: ' + (e.reason?.message || e.reason))), true)`)
  const click = async (scope, text) => {
    const el = `btn(${JSON.stringify(scope)},${JSON.stringify(text)})`
    await wait(`${el}?.getClientRects().length && !${el}?.disabled`)
    const point = await evaluate(`(async () => {const e=${el}; e.scrollIntoView({block:'center',inline:'nearest'}); await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r))); const r=e.getBoundingClientRect(),x=r.left+r.width/2,y=r.top+r.height/2;return {x,y,hits:e.contains(document.elementFromPoint(x,y))}})()`)
    assert.ok(point.hits, `button is covered: ${text}`)
    for (const type of ['mousePressed', 'mouseReleased']) await page('Input.dispatchMouseEvent', { type, x: point.x, y: point.y, button: 'left', clickCount: 1 })
  }
  // 二级导航按钮文本含角标 <small>（innerText 带数字），按「以…开头」匹配
  const clickSub = async (label) => {
    const el = `all('#subnav .sub-tab').find(b => (b.textContent || '').trim().startsWith(${JSON.stringify(label)}))`
    await wait(`${el}?.getClientRects().length && !${el}?.disabled`)
    const point = await evaluate(`(async () => {const e=${el}; e.scrollIntoView({block:'center'}); await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r))); const r=e.getBoundingClientRect();return {x:r.left+r.width/2,y:r.top+r.height/2}})()`)
    for (const type of ['mousePressed', 'mouseReleased']) await page('Input.dispatchMouseEvent', { type, x: point.x, y: point.y, button: 'left', clickCount: 1 })
  }
  const modal = 'dialog[open]', closed = `!q('${modal}')`
  const P = '#cvap-panel', keyInput = '#cvap-panel input'   // Settings.vue 面板 id（e2e/无障碍锚点）
  const pText = `q('${P}')?.innerText || ''`, pSummary = `q('${P} summary')?.innerText || ''`

  // ── 1. 未配置：威胁详情不得出现「CVAP 复核」 ─────────────────────────────
  await click('main', '前往处置')
  await wait(`location.hash.startsWith('#threats') && all('tbody tr').length === 1`)
  await click('main', '详情')
  await wait(`q('${modal} .adm-detail')`)
  assert.equal(await evaluate(`btn('${modal}', 'CVAP 复核')`), undefined, '未同意时不得露出复核入口')
  await evaluate(`q('${modal} [aria-label="关闭弹窗"]').click()`); await wait(closed)
  ok('未配置：威胁详情无「CVAP 复核」入口')

  // ── 2. 设置页：填 Key（PUT 只带 apiKey；GET 回掩码；输入框清空、不回显） ──
  await click('.primary-nav', '设置'); await wait(`location.hash === '#settings' && q('${P}')`)
  assert.match(await evaluate(pSummary), /未配置/)
  assert.equal(await evaluate(`q('${keyInput}')?.value`), '')
  await evaluate(`q('${keyInput}').focus()`)
  await page('Input.insertText', { text: KEY })
  await wait(`q('${keyInput}')?.value?.length > 0`)
  // 眼睛切换显示明文（仅本机回显用户自己刚输入的）
  await click(P, '显示'); await wait(`q('#cvap-panel input[type="text"]')?.value === ${JSON.stringify(KEY)}`)
  await click(P, '隐藏'); await wait(`q('${keyInput}')?.value === ${JSON.stringify(KEY)}`)
  await click(P, '保存 Key')
  await wait(`/待同意/.test(${pSummary})`)
  assert.deepEqual(m.puts, [{ apiKey: KEY }], '保存 Key 只发 apiKey，不带 consent')
  assert.equal(await evaluate(`q('${keyInput}')?.value`), '', '保存后输入框必须清空（GET 不回显）')
  assert.match(await evaluate(pText), /已保存 e2e-…6789/, '只显示首尾 4 位掩码')
  assert.ok(!(await evaluate(pText)).includes(KEY), '面板文本不得含完整 key')
  ok('保存 Key：PUT {apiKey}；输入框清空；仅显示掩码')

  // ── 3. 同意闸：弹窗说清只发哈希；同意后 PUT {consent:true} 露出测试/撤回 ──
  await click(P, '查看并同意')
  await wait(`q('${modal}') && /把文件哈希发往 CVAP/.test(q('${modal} h2')?.innerText || '')`)
  const consentText = await evaluate(`q('${modal}').innerText`)
  for (const must of ['SHA-256', '不会上传文件', '不等于文件安全', 'virus.cverc.org.cn']) assert.ok(consentText.includes(must), `同意弹窗缺：${must}`)
  await click(modal, '同意并开启')
  await wait(`${closed} && /已同意发送哈希到 CVAP/.test(${pText})`)
  assert.deepEqual(m.puts[1], { consent: true })
  assert.ok(await evaluate(`btn(${JSON.stringify(P)}, '测试连通') && btn(${JSON.stringify(P)}, '撤回同意')`), '同意后露出测试连通/撤回')
  ok('同意闸：弹窗含「只发哈希/不上传文件/无收录≠安全」；同意后露出测试与撤回')

  // ── 4. 威胁详情：入口露出 → 二次确认 → lookup 只发 detectionId → 结果弹窗无结论不说安全 ──
  await click('.primary-nav', '扫描与清理'); await wait(`location.hash === '#scan'`)
  await clickSub('威胁记录'); await wait(`location.hash.startsWith('#threats') && all('tbody tr').length === 1`)
  await click('main', '详情'); await wait(`q('${modal} .adm-detail')`)
  await click(modal, 'CVAP 复核')
  await wait(`/发送到 CVAP 复核/.test(q('${modal} h2')?.innerText || '')`)
  const confirmText = await evaluate(`q('${modal}').innerText`)
  for (const must of ['fixture-cvap', 'SHA-256', '不会上传文件、文件名或路径']) assert.ok(confirmText.includes(must), `二次确认缺：${must}`)
  await click(modal, '发送哈希并查询')
  await wait(`/CVAP 复核结果/.test(q('${modal} h2')?.innerText || '')`)
  assert.deepEqual(m.lookups, [{ detectionId: 'd1' }], '前端只发 detectionId，不经手 sha256')
  const resultText = await evaluate(`q('${modal}').innerText`)
  assert.ok(resultText.includes('平台未判定') && resultText.includes('无结论不等于安全'), resultText)
  assert.doesNotMatch(resultText, /文件安全|安全文件|未发现威胁/, '无结论不得说安全')
  await evaluate(`q('${modal} [aria-label="关闭弹窗"]').click()`); await wait(closed)
  ok('复核流程：入口 → 二次确认 → POST {detectionId} → 结果「平台未判定 · 无结论不等于安全」')

  // ── 5. 平台判定恶意：结果文案对应，不说「可信」 ───────────────────────────
  m.lookupReply = { body: { sha256: 'e'.repeat(64), detectionId: 'd1', reputation: { conclusive: true, trust: 'no', malware_name: 'Win.EICAR.Test' },
    multiscan: { conclusive: true, positives: 3, total: 10, detected: [{ name: 'ClamAV', malname: 'Win.Test' }, { name: 'Kaspersky', malname: 'Win.Test' }, { name: 'ESET', malname: 'Win.Test' }], undetected: [] } } }
  await click('main', '详情'); await wait(`q('${modal} .adm-detail')`)
  await click(modal, 'CVAP 复核'); await click(modal, '发送哈希并查询')
  await wait(`/CVAP 复核结果/.test(q('${modal} h2')?.innerText || '')`)
  const bad = await evaluate(`q('${modal}').innerText`)
  for (const must of ['平台信誉：恶意', 'Win.EICAR.Test', '3 / 10', '检出引擎', 'Kaspersky', '建议隔离或删除']) assert.ok(bad.includes(must), `恶意结果缺：${must}`)
  assert.doesNotMatch(bad, /可信|误报/, '恶意判定不得提可信')
  await evaluate(`q('${modal} [aria-label="关闭弹窗"]').click()`); await wait(closed)
  ok('平台判定恶意：信誉恶意 + 病毒名 + 3/10 引擎 + 检出引擎列表 + 建议隔离')

  // ── 6. 鉴权失败：结构化错误文案，不说安全 ──────────────────────────────
  m.lookupReply = { body: { sha256: 'a'.repeat(64), detectionId: 'd1', reputation: { error: { kind: 'auth', message: 'HTTP 400' } }, multiscan: { error: { kind: 'auth', message: 'HTTP 400' } } } }
  await click('main', '详情'); await wait(`q('${modal} .adm-detail')`)
  await click(modal, 'CVAP 复核'); await click(modal, '发送哈希并查询')
  await wait(`/CVAP 复核结果/.test(q('${modal} h2')?.innerText || '') && /鉴权失败/.test(q('${modal}').innerText)`)
  await evaluate(`q('${modal} [aria-label="关闭弹窗"]').click()`); await wait(closed)
  m.lookupReply = null
  ok('鉴权失败：结果弹窗显示「CVAP 鉴权失败」，不作判定')

  // ── 7. 撤回同意 → 入口消失；清除 Key → 回到未配置 ───────────────────────
  await click('.primary-nav', '设置'); await wait(`location.hash === '#settings' && q('${P}')`)
  await click(P, '撤回同意'); await click(modal, '撤回同意')
  await wait(`${closed} && /待同意/.test(${pSummary})`)
  assert.deepEqual(m.puts[2], { consent: false })
  await click('.primary-nav', '扫描与清理'); await wait(`location.hash === '#scan'`)
  await clickSub('威胁记录'); await wait(`location.hash.startsWith('#threats') && all('tbody tr').length === 1`)
  await click('main', '详情'); await wait(`q('${modal} .adm-detail')`)
  assert.equal(await evaluate(`btn('${modal}', 'CVAP 复核')`), undefined, '撤回后不得再露出口')
  await evaluate(`q('${modal} [aria-label="关闭弹窗"]').click()`); await wait(closed)
  await click('.primary-nav', '设置'); await wait(`location.hash === '#settings' && q('${P}')`)
  await click(P, '清除'); await click(modal, '清除')
  await wait(`${closed} && /未配置/.test(${pSummary})`)
  assert.deepEqual(m.puts[3], { apiKey: '' })
  ok('撤回同意 → 入口消失；清除 Key → 面板回「未配置」')
  assert.deepEqual(await evaluate('window.__errs'), [], '浏览器无未捕获错误')
}

const m = mock(), errors = []
const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://127.0.0.1')
    if (url.pathname.startsWith('/app/runiu-security/')) url.pathname = url.pathname.slice('/app/runiu-security'.length)
    if (url.pathname.startsWith('/api/v1/')) return await m.handle(req, res, url)
    const path = url.pathname === '/' ? '/index.html' : url.pathname
    if (path.includes('..')) { res.writeHead(403); return res.end() }
    if (!/^\/[\w./-]+\.(?:html|js|css|svg|png|ico|woff2?)$/.test(path)) { res.writeHead(404); return res.end() }
    const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.woff2': 'font/woff2' }
    const data = await readFile(join(root, 'fpk/app/ui', path))
    res.writeHead(200, { 'Content-Type': types[extname(path)], 'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'" }); res.end(data)
  } catch (e) { errors.push(e); res.writeHead(500); res.end(); console.error(e.message) }
})
await mkdir(join(root, 'tmp'), { recursive: true })
const profile = await mkdtemp(join(root, 'tmp/check-cvap-ui-'))
let child, exited, socket, stderr = ''
try {
  server.listen(0, '127.0.0.1'); await once(server, 'listening')
  const origin = `http://127.0.0.1:${server.address().port}`
  child = spawn(chrome, ['--headless=new', '--remote-debugging-address=127.0.0.1', '--remote-debugging-port=0', '--no-first-run', '--no-default-browser-check',
    '--disable-background-networking', '--disable-component-update', '--disable-sync', '--disable-extensions',
    '--disable-gpu', '--disable-dev-shm-usage',
    '--proxy-server=127.0.0.1:0', `--proxy-bypass-list=<-loopback>;${origin.slice(7)}`, '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
    `--user-data-dir=${profile}`, 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] })
  child.stderr.setEncoding('utf8').on('data', chunk => { stderr = (stderr + chunk).slice(-4096) })
  await once(child, 'spawn')
  exited = once(child, 'exit')
  const unexpectedExit = exited.then(([code, signal]) => { throw Error(`Chrome exited: code=${code} signal=${signal}`) })
  const endpoint = await Promise.race([browserEndpoint(profile, child, () => stderr), unexpectedExit])
  socket = new WebSocket(endpoint)
  await Promise.race([once(socket, 'open', { signal: AbortSignal.timeout(12000) }), unexpectedExit,
    once(socket, 'error').then(() => { throw Error('Chrome WebSocket handshake failed') })])
  await Promise.race([exercise(cdp(socket), origin, m), unexpectedExit]); assert.deepEqual(errors, [])
} catch (error) {
  if (stderr) console.error('Chrome stderr (tail):', stderr.trimEnd())
  throw error
} finally {
  socket?.close()
  if (exited && child.exitCode === null && child.signalCode === null) { child.kill(); const timer = setTimeout(() => child.kill('SIGKILL'), 3000); try { await exited } finally { clearTimeout(timer) } }
  server.close(); server.closeAllConnections()
  await rm(profile, { recursive: true, force: true, maxRetries: 4 })
}
