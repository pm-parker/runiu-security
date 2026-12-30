// 仅供离线预览。时钟由现有页面请求推进，不额外启动轮询器。
export * from './format.js'
export const V1 = '/api/v1'
export const EMBEDDED = false
const key = 'runiu-sky-state-v1'
const requested = new URLSearchParams(globalThis.location?.search).get('scenario')
const scenario = ['alert', 'empty', 'offline'].includes(requested) ? requested : 'normal'
const iso = (ms = Date.now()) => new Date(ms).toISOString()
const copy = x => JSON.parse(JSON.stringify(x))
const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'Asia/Shanghai'
const modes = { quick: ['快速扫描', 16000, 3286], full: ['全盘扫描', 30000, 48612], custom: ['指定目录扫描', 20000, 8672], file: ['单文件扫描', 4000, 1] }
const folders = ['家庭相册', '共享文档', '下载中心', '影音资料', '设备备份'].map((name, i) => ({ id: `dir-${i}`, name, displayPath: `/共享/${name}`, available: true }))
const paths = folders.map(d => d.displayPath)
const watches = () => folders.slice(0, 3).map(d => ({ ...d, id: 'watch-' + d.id, directoryId: d.id, enabled: true }))
const isOpen = d => ['not_quarantined', 'quarantine_failed'].includes(d.status)
const event = (at, kind, summary, outcome = 'success') => ({ at, kind, outcome, summary })
function nextTime(plan, tomorrow = false) {
  const d = new Date(Date.now()), [h, m] = plan.time.split(':').map(Number)
  d.setHours(h, m, 0, 0)
  if (tomorrow || +d <= Date.now()) d.setDate(d.getDate() + 1)
  if (plan.frequency === 'weekly') d.setDate(d.getDate() + (Number(plan.weekday) - d.getDay() + 7) % 7)
  return iso(d)
}
function detection(id, scanId, displayPath, detectedAt, engine = 'clamav', status = 'not_quarantined') {
  const signature = ({ clamav: 'Win.Trojan.Generic-4821', yaraX: 'Suspicious_Office_Macro', heuri: 'heuristic:r_double_ext', kaspersky: 'HEUR:Trojan.Win32.Generic' })[engine]
  return { id, scanId, displayPath, detectedAt, engine, status, signature, hits: [{ engine, signature }],
    source: scanId ? 'scan' : 'monitor', severity: engine === 'yaraX' ? 'medium' : 'high',
    fileName: displayPath.split('/').pop(), sizeBytes: engine === 'yaraX' ? 92314 : 367104,
    sha256: Number(id.replace(/\D/g, '')).toString(16).padStart(8, '0') + 'a93ed620'.repeat(7),
    quarantinedAt: status === 'quarantined' ? iso(Date.parse(detectedAt) + 60000) : null }
}
function seed() {
  const ago = minutes => iso(Date.now() - minutes * 60000)
  const empty = scenario === 'empty'
  const settings = { clamav: true, yaraX: true, heuristic: true, kaspersky: false, kvrtConsent: false, maxFileMiB: 50, clamavIdleMinutes: 15, enhanced: false, detectPUA: true }
  const plan = { id: 'night', name: '夜间全盘扫描', mode: 'full', frequency: 'daily', weekday: 1, time: '02:00', timezone, enabled: true }
  plan.nextRunAt = nextTime(plan, true)
  const history = (id, mode, min, scannedFiles, detectedFiles) => ({ id, mode, startedAt: ago(min + (mode === 'full' ? 18 : 2)), finishedAt: ago(min), state: 'completed', progressPercent: 100, scannedFiles, skippedFiles: 0, detectedFiles, snapshot: copy(settings), resolvedDisplayPaths: paths, engineStats: {} })
  const detections = empty ? [] : [
    detection('det-2', null, paths[2] + '/临时安装包.exe', ago(345), 'clamav', 'quarantined'),
    detection('det-1', 'previous', paths[1] + '/归档/报价单.docm', ago(1524), 'yaraX', 'quarantined'),
  ]
  const activities = [event(ago(12), 'definitions', '病毒库更新完成，已加载最新特征')]
  if (!empty) activities.push(event(ago(45), 'scan', '快速扫描完成，检查 3,286 个文件，未发现威胁'),
    event(ago(98), 'protection', '已开启目录防护，正在保护 3 个共享目录'),
    event(ago(344), 'quarantine', '已隔离下载中心的可疑安装包'), event(ago(532), 'schedule', '已设置每天凌晨 2 点全盘扫描'),
    event(ago(1520), 'scan', '全盘扫描完成，发现 1 个可疑文档'), event(ago(1523), 'quarantine', '已隔离含可疑宏的报价单'))
  if (scenario === 'alert') {
    detections.unshift(detection('det-3', null, paths[2] + '/订单.pdf.exe', ago(3)))
    activities.unshift(event(ago(3), 'detection', '下载中心发现可疑文件，等待处置'))
  }
  return { scenario, seq: 10, authorized: !empty, protection: true, watches: empty ? [] : watches(), plans: empty ? [] : [plan],
    settings, cache: empty ? 0 : 18426, activities, detections, trusted: [], offline: scenario === 'offline',
    scans: empty ? [] : [history('recent', 'quick', 45, 3286, 0), history('previous', 'full', 1520, 47238, 1)],
    daily: 28164, logs: [28164, 28163, 28162].map((v, i) => ({ version: `1.0.${v}`, installedAt: ago(12 + i * 1440), notes: ['更新 ClamAV 每日特征库', '优化可疑压缩包识别规则'] })), productUpdatedAt: ago(7200) }
}
function load() {
  try {
    const saved = JSON.parse(localStorage.getItem(key))
    if (saved?.scenario === scenario && saved.settings && saved.scans) return saved
  } catch { /* file: 或隐私窗口可能禁用存储 */ }
  return seed()
}
const db = load()
function save() {
  try { localStorage.setItem(key, JSON.stringify(db)) } catch { /* 退化到页内状态 */ }
}
save()
const uid = prefix => `${prefix}-${++db.seq}`
function log(kind, text, at = iso(), outcome) {
  db.activities.unshift(event(at, kind, text, outcome))
  db.activities.sort((a, b) => b.at.localeCompare(a.at))
  db.activities.splice(200)
}
function fail(message, code = 'INVALID_REQUEST', status = 400, fields = {}) {
  throw { status, error: { message, code, fields, hint: '', needDir: '' } }
}
function find(list, id, code = 'NOT_FOUND') {
  return list.find(item => item.id === id) || fail('记录不存在', code, 404)
}
const dirs = () => db.authorized ? folders : []
const active = () => db.scans.find(s => !s.finishedAt)
const vault = () => db.detections.filter(d => d.status === 'quarantined')
const ready = () => !!db.installed && db.settings.kvrtConsent
const engines = () => [db.settings.clamav && 'ClamAV', db.settings.yaraX && 'YARA-X', db.settings.kaspersky && ready() && 'Kaspersky'].filter(Boolean)
function watchRows() {
  return db.watches.map(w => {
    const effectiveReason = !db.protection ? '全局防护已关闭' : !w.enabled ? '目录防护已停用' : !engines().length ? '未启用检测引擎' : ''
    return { ...w, effective: !effectiveReason, effectiveReason }
  })
}
function overview() {
  const latest = db.scans.find(s => s.finishedAt)
  const next = db.plans.filter(p => p.enabled).sort((a,b) => a.nextRunAt.localeCompare(b.nextRunAt))[0]
  const n = watchRows().filter(w => w.effective).length, open = db.detections.filter(isOpen).length
  const reason = open ? `${open} 项威胁待处置` : !db.authorized ? '尚未授权共享目录' : !engines().length ? '未启用检测引擎' : !db.protection ? '目录防护已关闭' : !n ? '没有生效的防护目录' : ''
  return { ...db.settings, kaspersky: db.settings.kaspersky && ready(), kasperskyReady: ready(), kasperskyCloud: db.settings.kaspersky && ready() ? true : null, availableEngines: engines(),
    health: !reason ? 'ok' : !open && !engines().length ? 'off' : 'warn', healthReason: reason,
    authorization: { authorized: db.authorized, fnosApi: true, count: dirs().length }, authorizedDirectoryCount: dirs().length,
    effectiveDirectoryCount: n, configuredDirectoryCount: db.watches.length, protectionEnabled: db.protection,
    openDetectionCount: open, detectionCount: db.detections.length, quarantineCount: vault().length,
    activeScanId: active()?.id || null, latestScanId: latest?.id || null, latestScanMode: latest?.mode, latestScanState: latest?.state,
    latestScanFinishedAt: latest?.finishedAt, latestScanScannedFiles: latest?.scannedFiles, latestScanDetectedFiles: latest?.detectedFiles,
    nextScheduleId: next?.id || null, nextScheduleMode: next?.mode, nextScheduleFrequency: next?.frequency, nextScheduleWeekday: next?.weekday, nextRunAt: next?.nextRunAt || null,
    timezone, productVersion: '4.2.51', productUpdatedAt: db.productUpdatedAt, definitionsVersion: db.logs[0].version, definitionsUpdatedAt: db.logs[0].installedAt }
}
export function authorizeDemo() {
  if (!db.authorized) {
    db.authorized = true
    db.watches = watches()
    log('protection', '已授权 5 个共享目录，其中 3 个已开启防护')
    save()
  }
  return overview()
}
export function retryDemo() { db.offline = false; save() }

function start({ mode, targetDirectoryId, targetPath }, plan) {
  if (!Object.hasOwn(modes, mode)) fail('请选择扫描类型')
  if (!db.authorized) fail('请先授权共享目录')
  if (active()) fail('已有扫描任务进行中', 'SCAN_CONFLICT', 409, { scanId: active().id })
  if (db.job?.state === 'running') fail('病毒库正在更新', 'UPDATE_BUSY', 409)
  if (!engines().length && !db.settings.heuristic) fail('请先启用检测引擎', 'ENGINE_DISABLED')
  const scope = mode === 'custom' ? [find(dirs(), targetDirectoryId).displayPath] : mode === 'file' ? [targetPath || '/共享/演示文件.pdf'] : paths
  const s = { id: uid('scan'), mode, targetDirectoryId, targetPath, resolvedDisplayPaths: scope, snapshot: { ...db.settings, kaspersky: db.settings.kaspersky && ready() },
    state: 'running', startedAt: iso(), finishedAt: null, elapsed: 0, since: Date.now(), progressPercent: 0, scannedFiles: 0, skippedFiles: 0, detectedFiles: 0, engineStats: {}, currentFilePath: scope[0] }
  db.scans.unshift(s)
  db.scans.splice(100)
  if (plan) plan.lastRun = { at: s.startedAt, outcome: 'success', scanId: s.id }
  log(plan ? 'schedule' : 'scan', `${plan ? plan.name + '：' : ''}已启动${modes[mode][0]}`)
  return s
}
function finish(s, state, at) {
  s.state = state; s.finishedAt = at; s.currentFilePath = ''
  db.cache += s.scannedFiles - s.detectedFiles
  if (s.snapshot.kaspersky) s.engineStats = { kvrt_requested: true, kvrt_attempted: true, kvrt_checked: s.scannedFiles }
  log('scan', `${modes[s.mode][0]}${state === 'stopped' ? '已停止' : '完成'}，检查 ${s.scannedFiles.toLocaleString('zh-CN')} 个文件，${s.detectedFiles ? '发现 1 项威胁' : '未发现威胁'}`, at)
}
function progress(s, now) {
  const [, duration, count] = modes[s.mode]
  const ratio = Math.max(0, Math.min(1, (s.elapsed + now - s.since) / duration))
  s.progressPercent = Math.floor(ratio * 100)
  s.scannedFiles = Math.floor(ratio * count)
  const scope = s.resolvedDisplayPaths
  const file = ['旅行/海边.jpg', '资料/项目说明.pdf', '归档/照片.zip', '备份/清单.xlsx']
  s.currentFilePath = s.targetPath || `${scope[Math.floor(ratio * scope.length) % scope.length]}/${file[Math.floor(ratio * 16) % file.length]}`
  if (ratio >= 0.55 && !s.detectedFiles && ['full','custom'].includes(s.mode)) {
    const cfg = s.snapshot, engine = cfg.kaspersky ? 'kaspersky' : cfg.clamav ? 'clamav' : cfg.yaraX ? 'yaraX' : 'heuri'
    const name = engine === 'yaraX' ? '通知.docm' : '通知.pdf.exe'
    const at = iso(Math.max(Date.parse(s.startedAt), s.since + duration * 0.55 - s.elapsed))
    const d = detection(uid('det'), s.id, `${scope[0]}/收件箱/${name}`, at, engine)
    db.detections.unshift(d); s.detectedFiles = 1
    log('detection', `发现可疑文件 ${name}，等待处置`, at)
  }
  if (ratio === 1) finish(s, 'completed', iso(s.since + duration - s.elapsed))
}
function control(s, action) {
  if (s.finishedAt) fail('扫描已结束', 'SCAN_TERMINATED', 409, { scanId: s.id, state: s.state })
  if (action === 'stop') finish(s, 'stopped', iso())
  else if (action === 'pause' && s.state === 'running') { s.elapsed += Date.now() - s.since; s.state = 'paused' }
  else if (action === 'resume' && s.state === 'paused') { s.since = Date.now(); s.state = 'running' }
  else fail('当前状态不支持该操作', 'SCAN_ACTION_REJECTED', 409)
  return s
}
function advance() {
  const now = Date.now(), s = active()
  if (s?.state === 'running') progress(s, now)
  if (db.deployAt && now >= db.deployAt) {
    db.installed = true; db.deployAt = null
    log('setting', 'Kaspersky 已就绪', iso(now))
  }
  if (db.job?.state === 'running' && now >= db.job.end) {
    const version = `1.0.${++db.daily}`, installedAt = iso(db.job.end)
    Object.assign(db.job, { state: 'completed', version })
    db.logs.unshift({ version, installedAt, notes: ['更新每日病毒特征库', '补充可疑脚本检测规则'] })
    log('definitions', `病毒库已更新至 ${version}`, installedAt)
  }
  for (const p of db.plans) if (p.enabled && Date.parse(p.nextRunAt) <= now) {
    p.nextRunAt = nextTime(p)
    try { start(p, p) } catch (e) {
      if (!e.error) throw e
      p.lastRun = { at: iso(), outcome: 'skipped', reason: e.error.message }
      log('schedule', `${p.name}：${e.error.message}`, iso(), 'skipped')
    }
  }
}

function dispose(d, action, confirmName) {
  const labels = { quarantine: ['quarantined','已隔离'], ignore: ['ignored','已忽略'], trust: ['trusted','已信任'], restore: ['restored','已恢复'], delete: ['deleted','已删除'] }
  const fromVault = ['restore','delete'].includes(action)
  if (!Object.hasOwn(labels, action) || !(fromVault ? d.status === 'quarantined' : isOpen(d) || (d.status === 'ignored' && action === 'trust'))) fail('记录状态已改变，请刷新', 'INVALID_STATE', 409)
  if (action === 'delete' && d.fileName !== confirmName) fail('文件名不匹配')
  if (action === 'trust') db.trusted.unshift({ sha256: d.sha256, path: d.displayPath, ts: iso(), note: '从威胁记录添加' })
  if (action === 'quarantine') d.quarantinedAt = iso()
  d.status = labels[action][0]
  log(fromVault || action === 'quarantine' ? 'quarantine' : 'detection', labels[action][1] + ' ' + d.fileName)
  return d
}
function list(items, query) {
  const offset = Number(query.get('cursor') || 0), limit = Number(query.get('limit')) || 200
  if (!Number.isInteger(offset) || offset < 0 || offset > items.length) fail('分页位置失效', 'INVALID_CURSOR')
  return { items: items.slice(offset, offset + limit), filtered: items.length, total: items.length, nextCursor: offset + limit < items.length ? String(offset + limit) : null }
}
function settingsData() {
  return { ...db.settings, thirdPartyInstalled: [{ id: 'extra', installed: db.settings.enhanced, sigs: db.settings.enhanced ? 42618 : 0, updated: db.logs[0].installedAt }] }
}
function configure(body) {
  const prev = db.settings, next = { ...prev }
  for (const k of Object.keys(prev)) if (k in body) next[k] = body[k]
  if (body.kvrtConsent === false && !body.kaspersky) next.kaspersky = false
  if (next.kaspersky && !next.kvrtConsent) fail('请先同意三份协议')
  const turningOn = next.kaspersky && !prev.kaspersky
  if (!next.kaspersky) db.deployAt = null
  if (turningOn && !db.installed) db.deployAt = Date.now() + 3200
  db.settings = next
  log('setting', next.kvrtConsent !== prev.kvrtConsent ? (next.kvrtConsent ? '已同意 Kaspersky 三份协议' : '已撤回 Kaspersky 三份协议同意') : '已保存扫描引擎设置')
  return { ...settingsData(), enginesAutoDisabled: [], kasperskyDeployStarted: !!db.deployAt }
}
function definitions() {
  return { currentVersion: db.logs[0].version, installedAt: db.logs[0].installedAt, dbVersion: { main: 62, daily: db.daily },
    activeInstallJobId: db.job?.state === 'running' ? db.job.id : null, blockedBy: active() ? 'scan' : null,
    engines: { clamav: { current: '1.4.3' }, yara: { current: '1.5.0' }, kaspersky_engine: { enabled: ready(), current: '20.0.12' }, kaspersky: { disabled: !ready(), current: ready() ? db.logs[0].installedAt.slice(0,10) : '未启用' } } }
}
function route(method, path, body, q) {
  const [, resource, raw, op] = path.split('/'), id = decodeURIComponent(raw || '')
  const items = rows => list(rows, q)
  if (method === 'GET') {
    switch (path) {
      case '/overview': return overview()
      case '/activities': return items(db.activities)
      case '/directories': return items(dirs())
      case '/protection': return { enabled: db.protection }
      case '/watches': return items(watchRows())
      case '/schedules': return items(db.plans)
      case '/scans': return items(db.scans)
      case '/detections': case '/detections/ids': {
        const text = (q.get('q') || '').toLowerCase(), status = q.get('status')
        const rows = db.detections.filter(d => (!q.get('scanId') || d.scanId === q.get('scanId')) && (!q.get('source') || d.source === q.get('source')) &&
          (!status || (status === 'open' ? isOpen(d) : d.status === status)) && `${d.displayPath} ${d.signature} ${d.engine} ${d.sha256}`.toLowerCase().includes(text))
        return id ? { ids: rows.map(d => d.id), filtered: rows.length } : items(rows)
      }
      case '/quarantine': return items(vault())
      case '/allowlist': return { user: db.trusted, dpkg: { files: 12480, packages: 316 }, fpk: { files: 624, apps: 6 } }
      case '/settings': return settingsData()
      case '/cache': return { cache: { entries: db.cache }, meta: { enabled: true } }
      case '/status': return { settings: { engine_kvrt: db.settings.kaspersky && ready() }, watch: { kvrt: { running: false, queued: 0, rounds: 0, max_dir: 1000 } } }
      case '/engines/kaspersky': return { running: !!db.deployAt, available: !!db.installed, phase: db.deployAt ? 'installing' : db.installed ? 'ready' : 'idle' }
      case '/definitions': return definitions()
      case '/definitions/logs': return items(db.logs)
      case '/components': return { engines: [
        { name: 'ClamAV', version: '1.4.3', runtimeState: db.settings.clamav ? '已启用' : '已停用', licenseName: 'GPL-2.0', licenseSummary: '开源病毒检测引擎', licenseSource: 'ClamAV 项目' },
        { name: 'YARA-X', version: '1.5.0', runtimeState: db.settings.yaraX ? '已启用' : '已停用', licenseName: 'BSD-3-Clause', licenseSummary: '基于规则的文件检测引擎', licenseSource: 'YARA-X 项目' },
        { name: 'Kaspersky Anti-Virus', version: db.installed ? '20.0.12' : '—', runtimeState: ready() && db.settings.kaspersky ? '已启用' : '未启用', licenseName: 'Kaspersky EULA', licenseSummary: '使用前须同意三份协议', licenseSource: 'Kaspersky' },
      ] }
    }
    if (resource === 'scans' && id && !op) return find(db.scans, id, 'SCAN_NOT_FOUND')
    if (resource === 'definitions' && id === 'jobs' && db.job && op === db.job.id) return db.job
  }
  if (method === 'POST') {
    switch (path) {
      case '/scans': return start(body)
      case '/detections/actions': {
        const succeeded = [], failed = []
        for (const i of body.ids) {
          try { dispose(find(db.detections, i), body.action); succeeded.push(i) }
          catch (e) { failed.push({ id: i, error: e.error }) }
        }
        return { succeeded, failed }
      }
      case '/cache/clear': db.cache = 0; log('setting', '已清空扫描缓存'); return {}
      case '/definitions/check': {
        const updateAvailable = db.daily === 28164 || Date.now() - Date.parse(db.logs[0].installedAt) > 3600000
        log('definitions', updateAvailable ? '发现可用的病毒库更新' : '检查完成，病毒库已是最新')
        return { status: 'ok', checkedAt: iso(), engines: { clamav: { updateAvailable }, yara: { updateAvailable: false }, kaspersky: { updateAvailable: false } } }
      }
      case '/definitions/install':
        if (active()) fail('请等待扫描结束', 'UPDATE_BUSY', 409)
        if (db.job?.state === 'running') fail('正在更新', 'INSTALL_IN_PROGRESS', 409, { jobId: db.job.id })
        db.job = { id: uid('job'), state: 'running', end: Date.now() + 3800 }
        return db.job
      case '/watches': {
        const d = find(dirs(), body.directoryId)
        if (db.watches.some(w => w.directoryId === d.id)) fail('目录已添加')
        const w = { ...d, id: uid('watch'), directoryId: d.id, enabled: body.enabled !== false }
        db.watches.push(w); log('protection', `已添加防护目录：${d.name}`); return w
      }
    }
    if (resource === 'scans' && op === 'actions') return control(find(db.scans, id, 'SCAN_NOT_FOUND'), body.action)
    if (resource === 'schedules' && op === 'run') { const p = find(db.plans, id); return start(p, p) }
    if (resource === 'detections' && ['trust','quarantine','ignore'].includes(op)) return dispose(find(db.detections, id), op)
    if (resource === 'quarantine' && op === 'actions') return dispose(find(vault(), id), body.action, body.confirmName)
  }
  if (method === 'PUT' && path === '/settings') return configure(body)
  if (method === 'PATCH' && path === '/protection') {
    db.protection = !!body.enabled; log('protection', db.protection ? '已开启目录防护' : '已关闭目录防护'); return { enabled: db.protection }
  }
  if (resource === 'watches' && ['PATCH', 'DELETE'].includes(method)) {
    const w = find(db.watches, id)
    if (method === 'DELETE') db.watches.splice(db.watches.indexOf(w), 1)
    else w.enabled = !!body.enabled
    log('protection', `${method === 'DELETE' ? '已移除' : w.enabled ? '已启用' : '已暂停'}目录防护：${w.name}`); return w
  }
  if (resource === 'schedules' && ((method === 'POST' && !id) || ['PATCH','DELETE'].includes(method))) {
    const old = id ? find(db.plans, id) : null
    if (method === 'DELETE') { db.plans.splice(db.plans.indexOf(old), 1); log('schedule', `已删除计划：${old.name}`); return {} }
    const p = { enabled: true, ...old, ...body, id: id || uid('plan') }
    if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(p.time) || !Object.hasOwn(modes, p.mode)) fail('请检查计划时间和扫描模式')
    if (p.mode !== 'custom') delete p.targetDirectoryId
    p.displayPath = p.targetDirectoryId ? find(dirs(), p.targetDirectoryId).displayPath : ''
    p.nextRunAt = p.enabled ? nextTime(p) : null
    if (old) Object.assign(old, p); else db.plans.push(p)
    log('schedule', `已${old ? '更新' : '创建'}计划：${p.name}`); return p
  }
  if (method === 'DELETE' && resource === 'allowlist') {
    const item = db.trusted.find(t => t.sha256 === id) || fail('信任记录不存在')
    db.trusted.splice(db.trusted.indexOf(item), 1); log('setting', `已移除信任：${item.path.split('/').pop()}`); return {}
  }
  fail('离线预览没有此接口', 'NOT_FOUND', 404)
}

// core.bootstrap 同时请求 overview + scans；静默重试仅请求 overview。
// 在第二次 bootstrap 才恢复，避免错误画面被下一轮后台 tick 自动清掉。
let bootSeen = false
export async function req(url, opts = {}) {
  const [path, query] = url.split('?'), method = (opts.method || 'GET').toUpperCase()
  if (db.offline && url === '/scans?limit=50') {
    if (bootSeen) retryDemo()
    bootSeen = true
  }
  await new Promise(resolve => setTimeout(resolve, path === '/definitions/check' ? 520 : method === 'GET' ? 85 : 155))
  try {
    if (db.offline && path === '/overview') fail('服务暂时未响应，请重试。', 'NETWORK', 0)
    advance()
    const body = typeof opts.body === 'string' ? JSON.parse(opts.body) : opts.body || {}
    const data = copy(route(method, path, body, new URLSearchParams(query)))
    // 4.2.49 设置页从回包顶层读 cache/meta，保留标准 data 同时兼容该读取方式。
    return { ok: true, data, ...(path === '/cache' ? data : {}) }
  } catch (e) {
    return { ok: false, ...(e.error ? e : { status: 400, error: { code: 'INVALID_REQUEST', message: '请检查请求参数', fields: {}, hint: '' } }) }
  } finally { save() }
}
export const get = p => req(p)
const send = method => (p, body) => req(p, { method, body: JSON.stringify(body || {}) })
export const post = send('POST'), put = send('PUT'), patch = send('PATCH'), del = send('DELETE')
async function unwrap(promise) {
  const r = await promise
  if (!r.ok) throw r.error
  return r.data
}
export const need = p => unwrap(get(p))
export const needPost = (p, body) => unwrap(post(p, body))
