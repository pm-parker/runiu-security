// Requires Node 22+ and installed Google Chrome: [CHROME_BIN=...] node scripts/check_scan_ui.mjs
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { access, mkdir, mkdtemp, readFile, rm } from 'node:fs/promises'
import { createServer } from 'node:http'
import { extname, join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
// Chrome 自动发现（CHROME_BIN 优先；否则依次找 google-chrome / chrome-for-testing / macOS），与 check_cvap_ui.mjs 共用同一清单
const chromeCandidates = [process.env.CHROME_BIN, 'google-chrome', 'google-chrome-stable', 'chromium', process.platform === 'darwin' && '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/tmp/cft/chrome-linux64/chrome'].filter(Boolean)
const chrome = await (async () => {
  for (const candidate of chromeCandidates) {
    if (candidate.includes('/')) { try { await access(candidate); return candidate } catch {} }
    else { const found = spawnSync(candidate, ['--version'], { stdio: 'ignore' }); if (found.status === 0) return candidate }
  }
  throw Error(`Chrome not found; set CHROME_BIN (tried: ${chromeCandidates.join(', ')})`)
})()
const ok = message => console.log('PASS', message)
async function until(label, predicate, timeoutMs = 25000) {
  const deadline = Date.now() + timeoutMs
  do { if (await predicate()) return; await delay(35) } while (Date.now() < deadline)
  throw Error('Timed out: ' + label)
}

// Only literal fixture IDs/paths exist. Gates hold HTTP responses, not Vue state.
function mock() {
  const m = { active: null, scans: {}, starts: [], actions: [], filters: [], held: [], reads: [], blockReads: false }
  const items = ['heuri', 'clamav', 'yaraX'].map((engine, i) => {
    const signature = i ? 'Fixture.signature' : 'heuri'
    return { id: `d${i}`, fileName: `fixture-${i}`, displayPath: `/mock/fixture-${i}`, engine, signature,
      hits: [{ engine, signature, rule: signature }], source: 'scan', status: 'not_quarantined' }
  })
  m.start = id => m.scans[id] = { id: m.active = id, mode: 'quick', state: 'running', currentFilePath: '/mock/' + id }
  // 每次发起一个唯一 id（真实后端单调递增）。复用 id 会被前端 tasks.seen 去重，误伤「跨页 sticky toast」场景。
  let seq = 0
  const nextId = () => String.fromCharCode(65 + seq++)
  m.nextId = nextId
  m.handle = async (req, res, url) => {
    const send = (data, status = 200) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(data)) }
    const path = url.pathname.slice('/api/v1'.length)
    if (req.method === 'POST') {
      let raw = ''; for await (const part of req) raw += part
      const body = JSON.parse(raw)
      if (path === '/scans') { m.starts.push(body); return send(m.start(nextId()), 202) }
      const id = /^\/scans\/([A-Z])\/actions$/.exec(path)?.[1]
      if (id) {
        m.actions.push(`${id}:${body.action}`)
        if (id === 'C') {
          m.scans.C.state = 'completed'; m.active = null
          return send({ error: { code: 'SCAN_TERMINATED', message: 'already completed' } }, 409)
        }
        // The test releases pause explicitly; every post-stop detail read waits.
        if (body.action === 'pause') { m.held.push(() => send({}, 202)); return }
        m.blockReads = true; return send({}, 202)
      }
    } else if (req.method === 'GET') {
      if (path === '/overview') return send({ health: 'warn', clamav: true, yaraX: true, openDetectionCount: 3, activeScanId: m.active })
      if (path === '/detections') { m.filters.push(url.searchParams.get('status')); return send({ items, filtered: items.length, nextCursor: null }) }
      if (path === '/scans') return send({ items: Object.values(m.scans) })
      if (path === '/activities') return send({ items: [] })   // #97 总览「最近活动」拉取（本 e2e 不覆盖活动流内容）
      // Threats.vue onMounted 拉 CVAP 状态（露出「CVAP 复核」入口的前提）；本 e2e 不覆盖 CVAP，固定回「未配置」
      if (path === '/cvap') return send({ hasKey: false, keyHint: '', consent: false, baseUrl: 'https://demo.virus.cverc.org.cn' })
      const id = /^\/scans\/([A-Z])$/.exec(path)?.[1]
      if (m.scans[id]) {
        if (m.blockReads) { m.reads.push(() => send(m.scans[id])); return }
        return send(m.scans[id])
      }
    }
    throw Error(`Unexpected mock request: ${req.method} ${path}`)
  }
  return m
}

// Read only our fresh private profile; never discover endpoints on an existing browser.
async function browserEndpoint(profile, child, ownStderr) {
  let endpoint
  // Some builds announce readiness on stderr first. Accept only this child's fresh
  // loopback endpoint with a browser UUID; never discover or attach to a user session.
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
    const timer = setTimeout(() => finish(Error('No Chrome reply: ' + method)), 12000)
    function finish(error, result) {
      clearTimeout(timer); listeners.abort()
      if (error) reject(error); else resolve(result)
    }
    if (socket.readyState !== WebSocket.OPEN) return finish(Error('Chrome socket not open: ' + method))
    socket.addEventListener('close', () => finish(Error('Chrome disconnected: ' + method)), { signal: listeners.signal })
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
  await page('Emulation.setDeviceMetricsOverride', { width:1024, height:620, deviceScaleFactor:1, mobile:false })
  // i18n 的 auto 模式按 navigator.language 判定（非 zh* → 英文）；CI runner 是 en-US，下方中文锚点会全部失配。
  // 固定 zh-CN，两条判定路径都锁死（CFT 159 实测：setLocaleOverride / --lang 都不改 navigator.language）：
  //   setUserAgentOverride.acceptLanguage → navigator.language；Page.enable+addScriptToEvaluateOnNewDocument → localStorage → readPreference()
  await page('Page.enable')
  const userAgent = (await page('Runtime.evaluate', { expression: 'navigator.userAgent', returnByValue: true })).result.value
  await page('Emulation.setUserAgentOverride', { userAgent, acceptLanguage: 'zh-CN' })
  await page('Page.addScriptToEvaluateOnNewDocument', { source: "try { localStorage.setItem('runiu-language', 'zh-CN') } catch {}" })
  const nav = await page('Page.navigate', { url: origin + '/app/runiu-security/' })
  assert.ok(!nav.errorText, nav.errorText)
  const evaluate = async expr => {
    const { result, exceptionDetails } = await page('Runtime.evaluate', { expression: `(() => {
      const q = s => document.querySelector(s), all = s => [...document.querySelectorAll(s)];
      // 优先按可见文本；#97 的扫描方式卡片可见文本为「快速扫描 + 说明」，以 aria-label（开始扫描）作为稳定锚点
      const btn = (scope, text) => all(scope + ' button').find(b => b.innerText.trim() === text || b.getAttribute('aria-label') === text);
      return (${expr}) })()`, returnByValue: true, awaitPromise: true })
    if (exceptionDetails) throw Error(result.description || exceptionDetails.text)
    return result.value
  }
  const wait = async expr => {
    try { await until(expr, () => evaluate(`Boolean(${expr})`)) }
    catch (error) {
      console.error(await evaluate(`document.body?.innerText.slice(0, 1800)`)); console.error('MAIN:', await evaluate(`document.querySelector('main')?.innerHTML.slice(0, 600)`)); console.error('HASH:', await evaluate('location.hash'))
      console.error('DLG:', await evaluate(`document.querySelector('dialog[open]')?.outerHTML.slice(0, 700) || '(closed)'`)); console.error('HASHLOG:', JSON.stringify(await evaluate('window.__hashLog'))); console.error('ERRS:', await evaluate('window.__errs?.join(" | ") || "(none)"')); console.error('HISTORY-LEN:', await evaluate('history.length'))
      throw error
    }
  }
  // 记录 hash 变化（失败时打印，定位「点了没导航」还是「导航后被改回」）
  await evaluate(`(window.__hashLog = [location.hash], window.__errs = [], addEventListener('hashchange', () => window.__hashLog.push(location.hash)), addEventListener('error', e => window.__errs.push('error: ' + (e.message || e))), addEventListener('unhandledrejection', e => window.__errs.push('rejection: ' + (e.reason?.message || e.reason))), (() => { const ce = console.error; console.error = (...a) => { window.__errs.push('console: ' + a.map(x => x?.message || String(x)).join(' ')); ce.apply(console, a) } })(), true)`)
  const click = async (scope, text) => {
    const el = `btn(${JSON.stringify(scope)},${JSON.stringify(text)})`
    await wait(`${el}?.getClientRects().length && !${el}?.disabled`)
    // Test the element under the pointer, not just a bound Vue callback.
    const point = await evaluate(`(async () => {const e=${el}; e.scrollIntoView({block:'center',inline:'nearest'}); await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r))); const r=e.getBoundingClientRect(),x=r.left+r.width/2,y=r.top+r.height/2;return {x,y,hits:e.contains(document.elementFromPoint(x,y))}})()`)
    assert.ok(point.hits, `button is covered: ${text}`)
    for (const type of ['mousePressed','mouseReleased']) await page('Input.dispatchMouseEvent',{type,x:point.x,y:point.y,button:'left',clickCount:1})
  }
  // #97 重设计：顶部任务条（#mini-task）已移除，任务状态与控制统一由扫描详情页承担；页头为 .task-heading，控制键在 .task-actions
  const modal = 'dialog[open]', head = '#scan-task .task-actions', heading = '#scan-task .task-heading'
  const closed = `!q('${modal}')`, focused = `document.activeElement.id === 'scan-task'`
  // 结果弹窗不再自动弹出：终态后页内呈现结果，用户点「查看报告」才弹（减少打断）
  const openResult = async (title) => { await wait(`btn('#scan-task', '查看报告')`); await click('#scan-task', '查看报告'); await wait(`q('${modal} h2')?.textContent === '${title}'`) }
  const closeResult = async () => { await wait(`q('${modal} .dialog-footer')`); await click(modal, '返回扫描中心'); await wait(`${closed} && location.hash === '#scan'`) }
  await click('main', '前往处置')
  await wait(`location.hash.startsWith('#threats') && q('select[aria-label="按处置筛选"]')?.value === 'open' && all('tbody tr').length === 3`)
  assert.deepEqual([...new Set(m.filters)], ['open']); ok('前往处置 → threats，DOM 与列表请求均筛选待处置')
  for (const [i, label] of ['内置规则', 'ClamAV', 'YARA-X'].entries()) {
    const row = `tbody tr:nth-child(${i + 1})`
    for (const scope of [row, modal]) {
      if (scope === modal) { await click(row, '详情'); await wait(`q('${modal} .adm-detail')`) }
      const text = await evaluate(`q('${scope}').innerText`)
      assert.ok(text.includes(`fixture-${i}`) && text.includes(label), text)
      assert.doesNotMatch(text, /\bheuri\b/i)
    }
    await evaluate(`q('${modal} [aria-label="关闭弹窗"]').click()`); await wait(closed)
  }
  ok('三种检出来源逐条核对列表和详情；无裸 heuri')
  await click('.subnav', '新建扫描')
  const quick = '.sl-mode:has(button[aria-label="开始扫描"])'
  await click(quick, '开始扫描'); await wait(`location.hash === '#scan/A' && q('#scan-task')`); ok('快扫启动后直达任务详情页 #scan/A')
  assert.deepEqual(m.starts, [{ mode: 'quick' }])
  await click('.primary-nav', '总览'); await wait(`!q('#scan-task') && location.hash === '#home'`)
  // 跨页入口：总览「扫描与清理」tile 在有活动任务时（.is-scanning）本身就是详情入口
  const tile = '.action-tile.scan-and-clean.is-scanning'
  await click(tile, '扫描与清理'); await wait(`location.hash === '#scan/A' && ${focused}`)
  ok('总览「扫描与清理」tile 跨页进入活动任务并实际聚焦 #scan-task')

  await click(head, '暂停'); await until('pause POST in flight', () => m.held.length)
  const controls = [`btn('${head}','暂停')`, `btn('${head}','停止')`]
  await wait(controls.map(b => `${b}?.disabled`).join(' && '))
  for (const b of controls) await evaluate(`${b}.click()`)
  m.scans.A.state = 'paused'; m.held.splice(0).forEach(release => release())
  await wait(`btn('${head}','继续') && !btn('${head}','继续').disabled`)
  assert.deepEqual(m.actions, ['A:pause']); ok('慢 POST 时暂停/停止两键禁用，重复点击只发一次；paused 后可继续')

  await click(head, '停止'); await click(modal, '停止扫描')
  await until('post-202 GET held', () => m.reads.length)
  await wait(closed)
  // 终态：本页不再自动弹窗，页内呈现结果（data-outcome=stopped、摘要「已停止」、页头「重新扫描」、动作区「关闭/查看报告」）
  m.active = null  // 后端在终态后 overview 不再报 activeScanId
  m.scans.A.state = 'stopped'; m.blockReads = false; m.reads.splice(0).forEach(release => release())
  await wait(`q('#scan-task[data-outcome="stopped"]') && /已停止/.test(q('#scan-task .task-summary')?.innerText || '') && btn('${heading}','重新扫描') && btn('#scan-task','查看报告') && !btn('${head}','暂停')`)
  ok('停止后终态：任务页内呈现「已停止」（不自动弹窗）；页头「重新扫描」，动作区「查看报告」')
  await openResult('扫描已停止'); await closeResult()
  await wait(`q('#scan-commands') && !q('#current-task') && !q('.ops-note[role=status]')`)
  ok('结果弹窗「返回扫描中心」回到发起页：只剩发起区 + 历史，没有当前任务区块 / 进行中横幅')

  // 场景：B 的停止确认框还开着时，活动任务被换成 C；确认框里的停止只能发给 B，不能发给 C
  await click(quick, '开始扫描'); await wait(`location.hash === '#scan/B' && btn('${head}','停止')`)
  await click(head, '停止'); await wait(`q('${modal}')`)
  m.scans.B.state = 'completed'; m.start(m.nextId())
  // overview 轮询到 activeScanId=C；selectActive(C) 补读 B 拿到终态 → B 本页转为终态（确认框被取代，不自动弹结果）
  await wait(`q('#scan-task[data-outcome="clean"]') && ${closed}`)
  // B 的停止确认框已随 B 终态被取代；没有任何途径再向 C 误发 B 的停止
  assert.deepEqual(m.actions, ['A:pause', 'A:stop']); ok('旧任务确认框随 B 终态被取代，未向新任务发送停止')
  await click('#scan-task', '关闭'); await wait(`location.hash === '#scan'`)
  // 回到发起页再进 C 的任务页：通过总览「详情」；C 已完成 → 后端 409 → 确认框消失，本页转终态 clean
  await click('.primary-nav', '总览'); await wait(`location.hash === '#home'`)
  await click(tile, '扫描与清理'); await wait(`location.hash === '#scan/C' && btn('${head}','停止')`)
  await click(head, '停止'); await click(modal, '停止扫描')
  await wait(`q('#scan-task[data-outcome="clean"]') && ${closed}`); assert.deepEqual(m.actions, ['A:pause', 'A:stop', 'C:stop'])
  ok('当前任务停止收到终态 409 后确认框消失，本页转终态（clean）')
  await openResult('已检查部分未发现威胁'); await closeResult(); ok('C 完成后本页可查看报告「已检查部分未发现威胁」，「返回扫描中心」回到发起页')
  // 跨页终态通知（sticky toast）：在发起页发起 → 立刻切到总览 → 任务完成 → 总览右下出现不自动消失的 toast，点「查看」跳回任务页
  await click(quick, '开始扫描'); await wait(`location.hash === '#scan/D'`)
  await click('.primary-nav', '总览'); await wait(`location.hash === '#home'`)
  m.scans.D.state = 'completed'; m.scans.D.detectedFiles = 2; m.active = null
  await wait(`q('#toasts .toast.sticky')?.innerText.includes('发现 2 个威胁')`)
  ok('跨页终态：总览出现 sticky toast「发现 2 个威胁」')
  await delay(4200); assert.ok(await evaluate(`!!q('#toasts .toast.sticky')`), 'sticky toast 不应自动消失（用户选 A）')
  await click('#toasts .toast.sticky', '查看'); await wait(`location.hash === '#scan/D' && !q('#toasts .toast.sticky')`)
  assert.ok(!(await evaluate(`q('${modal}')`)), '从 toast 进入已完成任务页只读，不自动弹结果弹窗')
  ok('toast「查看」跳回任务页并清掉 toast；已完成任务页只读不弹窗')
}

const m = mock(), errors = []
const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://127.0.0.1')
    if (url.pathname.startsWith('/app/runiu-security/')) url.pathname = url.pathname.slice('/app/runiu-security'.length)
    if (url.pathname.startsWith('/api/v1/')) return await m.handle(req, res, url)
    const path = url.pathname === '/' ? '/index.html' : url.pathname
    const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png' }
    if (req.method !== 'GET' || !/^\/(?:assets\/|images\/)?[\w-]+\.(?:html|js|css|svg|png)$/.test(path)) {
      res.writeHead(404); return res.end()
    }
    const data = await readFile(join(root, 'fpk/app/ui', path))
    res.writeHead(200, { 'Content-Type': types[extname(path)], 'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'" }); res.end(data)
  } catch (e) { errors.push(e); res.writeHead(500); res.end(); console.error(e.message) }
})
await mkdir(join(root, 'tmp'), { recursive: true })
const profile = await mkdtemp(join(root, 'tmp/check-scan-ui-'))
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
