<script setup>
import { ref, computed, onMounted, onBeforeUnmount, watch } from 'vue'
import { ElMessage, ElMessageBox as MB } from 'element-plus'
import {
  Odometer, Lock, Coin, Clock, Document, Setting,
  Search, FolderOpened, Files, Timer, VideoPlay, VideoPause, RefreshRight, Delete, Download, Loading, SuccessFilled, CircleCloseFilled, RemoveFilled, MoreFilled,
  Box, RefreshLeft, CircleCheck,
} from '@element-plus/icons-vue'
import {
  get, post, del, fail, api, fmtTs, fmtAgo, fmtDur, fmtSize, MODE_LABEL, DOW, ENGINE_META, cronLabel, dedupeFindings,
} from './api.js'

/* ================= 全局状态 ================= */
const page = ref('home')
const status = ref(null)        // /api/status
const scan = ref(null)          // /api/scan/status
const engines = ref(null)       // /api/engines
const scheduleJobs = ref([])
const lastScan = ref(null)      // 上次扫描 history 项
const findings = ref([])        // 威胁列表(去重后)
let pollTimer = null, bgTimer = null

const dark = ref(localStorage.getItem('theme') === 'dark')
watch(dark, (v) => { document.documentElement.classList.toggle('dark', v); localStorage.setItem('theme', v ? 'dark' : 'light') }, { immediate: true })

const navs = [
  { id: 'home', label: '安全概览', icon: Odometer },
  { id: 'protect', label: '防护设置', icon: Lock },
  { id: 'virus', label: '威胁', icon: Warning },
  { id: 'quarantine', label: '隔离区', icon: Box },
  { id: 'db', label: '病毒库', icon: Coin },
  { id: 'schedule', label: '定时扫描', icon: Clock },
  { id: 'logs', label: '日志', icon: Document },
  { id: 'settings', label: '设置', icon: Setting },
]
// 扫描进行中 / 刚完成时自动进入的独立全屏页（不在侧栏）
const SCAN_PAGE = 'scanning'
let scanPageEntered = false   // 本次扫描是否已自动跳转过（用户手动切走后不再强制拉回）

/* ================= 派生状态 ================= */
const running = computed(() => !!scan.value && (scan.value.state === 'running' || scan.value.state === 'paused'))
// 真实进度：后端枚举阶段已知总量时给 progress(0-100)；否则按已扫描数与总量的估算
const scanProgress = computed(() => {
  const s = scan.value
  if (!s) return 0
  if (s.progress != null) return Math.min(100, Math.max(0, Math.round(s.progress)))
  if (s.files_total > 0 && s.files != null) return Math.min(100, Math.round((s.files / s.files_total) * 100))
  return running.value ? 0 : 100
})
// 扫描结果（用于独立扫描页的结果区）
const scanDone = computed(() => !!scan.value && scan.value.state === 'done')
const scanFindings = computed(() => (scan.value && scan.value.findings_detail) || [])
const settings = computed(() => (status.value && status.value.settings) || {})
const avOn = computed(() => settings.value.engine_av !== false)
const yaraOn = computed(() => settings.value.engine_yara !== false)
const enginesOn = computed(() => (avOn.value ? 1 : 0) + (yaraOn.value ? 1 : 0))
// 首页「发现威胁」卡片与侧栏角标只数未隔离且仍存在的威胁（已处置的不继续打扰）
const untreatedCount = computed(() => findings.value.filter((f) => !f.quarantined && f.exists !== false).length)
const watchOn = computed(() => !!(status.value && status.value.watch && status.value.watch.running))

const hero = computed(() => {
  if (running.value) {
    return {
      cls: 'scanning', icon: Search,
      title: scan.value.state === 'paused' ? '扫描已暂停' : '正在扫描',
      desc: `${MODE_LABEL[scan.value.mode] || '扫描'} · 已扫描 ${(scan.value.files || 0).toLocaleString()} 个文件，发现 ${scan.value.findings || 0} 个威胁`,
    }
  }
  if (enginesOn.value === 0) return { cls: 'bad', icon: WarningFilled, title: '未受保护', desc: 'ClamAV 与 YARA-X 引擎均已关闭，请到「防护设置」开启' }
  if (untreatedCount.value > 0) return { cls: 'bad', icon: WarningFilled, title: '发现威胁', desc: `有 ${untreatedCount.value} 个威胁待处理，请到「威胁」页查看` }
  return {
    cls: 'good', icon: CircleCheckFilled, title: '你的 NAS 受到保护',
    desc: watchOn.value ? '实时防护运行中，落地文件自动扫描' : '实时防护未运行 · 可手动发起扫描',
  }
})

/* ================= 数据加载 ================= */
async function loadStatus() {
  const [s, st] = await Promise.all([get('/api/scan/status'), get('/api/status')])
  if (!s) return
  const wasRunning = running.value
  scan.value = s
  if (st) status.value = st
  if (running.value && !pollTimer) pollTimer = setInterval(loadStatus, 1500)
  if (!running.value && pollTimer) { clearInterval(pollTimer); pollTimer = null; loadLastScan() }
  // 用户发起扫描后自动进入独立扫描页；扫描结束后留在该页展示结果，用户自己点「返回」
  if (running.value && !scanPageEntered) { scanPageEntered = true; page.value = SCAN_PAGE }
  if (wasRunning && !running.value && page.value === SCAN_PAGE) loadFindings()
}
async function loadLastScan() {
  const r = await get('/api/history?limit=60')
  if (!r) return
  const items = r.items || []
  lastScan.value = null
  for (let i = items.length - 1; i >= 0; i--) {
    const k = items[i].kind || ''
    if (k === 'scan_done' || k === 'scan_finish' || k === 'scan_end') { lastScan.value = items[i]; break }
  }
}
async function loadEngines() { engines.value = await get('/api/engines') }
async function loadFindings() {
  // 后端 /api/findings 已合并内存+history 并标记 quarantined/exists；失败时回退到 history 解析
  const [f, s] = await Promise.all([get('/api/findings'), get('/api/scan/status')])
  if (s) scan.value = s
  if (f && Array.isArray(f.items)) {
    findings.value = dedupeFindings(f.items)
    return
  }
  const hist = await get('/api/history?limit=300')
  if (!hist) return
  const raw = (hist.items || []).filter((x) => x.kind === 'finding' || x.kind === 'threat')
    .map((x) => Object.assign({ ts: x.ts }, x.finding || x))
  findings.value = dedupeFindings(raw)
}

// ---------- 隔离区 ----------
const quarantine = ref({ items: [], count: 0, total_size: 0, roots: [], any_writable: false, log: [], dirname: '飞牛安全中心-隔离区' })
const qBusy = ref('')
async function loadQuarantine() {
  const r = await get('/api/quarantine')
  if (r && r.ok) quarantine.value = Object.assign(quarantine.value, r)
}
function permHint(code, hint, needDir) {
  // m04103：强制授权目录 + 引导用户去飞牛「应用设置」给读写权限。
  // needDir（3.6.5）：飞牛授权是精确路径语义——隔离/恢复要求「威胁所在目录本身」授权读写，直接展示该路径。
  const dir = needDir ? `\n\n需要授权读写的目录：${needDir}\n（在「应用访问权限」里添加上面这个路径，权限选读写）` : ''
  const step = code === 'no_authorized_root'
    ? '飞牛应用中心 → 飞牛安全中心 → 「设置」→ 「应用访问权限」→ 添加目录 → 权限选「读写」'
    : '飞牛应用中心 → 飞牛安全中心 → 「设置」→ 「应用访问权限」→ 添加上面的目录并选「读写」'
  MB.alert((hint || '隔离需要移动文件，涉及目录必须已授权读写。\n\n操作路径：' + step + dir), '需要目录读写权限', { confirmButtonText: '我知道了', type: 'warning' })
}
async function quarantineOne(row) {
  // can_quarantine=false：源目录未授权读写（飞牛精确路径语义），提前引导而不是报错
  if (row.can_quarantine === false) {
    permHint('need_write_permission', undefined, (row.path || '').replace(/\/[^/]+$/, ''))
    return
  }
  await MB.confirm('隔离此文件', `将把文件改名加 .runiu 后缀后移入授权目录下的隔离区，可随时恢复。\n${row.path}`, { type: 'warning', confirmButtonText: '隔离', cancelButtonText: '取消' })
  qBusy.value = row.path
  const r = await post('/api/quarantine', { path: row.path, sha256: row.sha256 })
  qBusy.value = ''
  if (r && r.ok) {
    ElMessage.success('已隔离：' + row.name)
    loadFindings(); loadQuarantine(); loadStatus()
  } else if (r && (r.code === 'need_write_permission' || r.code === 'no_authorized_root')) permHint(r.code, r.hint, r.need_dir)
  else ElMessage.error('隔离失败：' + fail(r))
}
async function restoreOne(it) {
  await MB.confirm('恢复此文件', `将去掉 .runiu 后缀并移回原位置：\n${it.orig}`, { type: 'info', confirmButtonText: '恢复', cancelButtonText: '取消' })
  const r = await post('/api/quarantine/restore', { path: it.qpath })
  if (r && r.ok) { ElMessage.success('已恢复到原位置'); loadQuarantine(); loadFindings() }
  else if (r && r.code === 'need_write_permission') permHint(r.code, r.hint, r.need_dir)
  else ElMessage.error('恢复失败：' + fail(r))
}
async function deleteOne(it) {
  // m04103：彻底删除需二次确认，要求手敲文件名确认
  let inp = ''
  try {
    ;({ value: inp } = await MB.prompt(`彻底删除后不可恢复。请输入文件名「${it.name}」以确认：`, '二次确认 · 彻底删除', {
      type: 'warning', confirmButtonText: '彻底删除', cancelButtonText: '取消',
      inputValidator: (v) => v === it.name || '文件名不匹配',
    }))
  } catch { return }
  if (inp !== it.name) return
  const r = await del('/api/quarantine?path=' + encodeURIComponent(it.qpath) + '&confirm=1')
  if (r && r.ok) { ElMessage.success('已彻底删除'); loadQuarantine(); loadFindings() }
  else ElMessage.error('删除失败：' + fail(r))
}
async function loadSchedule() {
  const r = await get('/api/schedule')
  if (r) scheduleJobs.value = r.jobs || []
}
async function loadPage(p) {
  if (p === SCAN_PAGE) return
  page.value = p
  if (p === 'home') { loadStatus(); loadLastScan() }
  else if (p === 'protect') { loadStatus(); loadEngines() }
  else if (p === 'virus') loadFindings()
  else if (p === 'quarantine') loadQuarantine()
  else if (p === 'db') loadDbPage()
  else if (p === 'schedule') loadSchedule()
  else if (p === 'logs') loadLogs()
  else if (p === 'settings') loadSettings()
}

/* ================= 扫描 ================= */
async function startScan(mode, paths) {
  const body = { mode }
  if (paths) body.paths = paths
  const r = await post('/api/scan/start', body)
  if (!r || r.ok === false || r.error) { ElMessage.error('无法启动扫描：' + fail(r)); return }
  scanPageEntered = true            // 本次扫描由用户发起，立即进入扫描页
  page.value = SCAN_PAGE
  loadStatus()
}
function leaveScanPage() {
  page.value = 'home'
  loadPage('home')
}
// 「再扫一次」：沿用上次的模式与目录
function rescanSame() {
  const s = scan.value
  if (!s || !s.mode) { leaveScanPage(); return }
  const paths = s.mode === 'custom' && Array.isArray(s.paths) ? s.paths : undefined
  scanPageEntered = true
  startScan(s.mode, paths)
}
async function cancelScan() {
  const r = await post('/api/scan/control', { action: 'cancel' })
  if (r && r.ok) ElMessage.success('已请求停止'); else ElMessage.error('停止失败：' + fail(r))
  loadStatus()
}
function clickTile(mode) {
  if (running.value || enginesOn.value === 0) return
  if (mode === 'schedule') { loadPage('schedule'); return }
  if (mode === 'custom') { treeVisible.value = true; return }
  startScan(mode)
}

/* ================= 目录树弹窗 ================= */
const treeVisible = ref(false)
const treeProps = { label: 'name', children: 'children', isLeaf: 'leaf' }
const treeRoots = ref([])
const treeChecked = ref([])
const treeLoading = ref(false)
async function openTree() {
  treeVisible.value = true
  treeChecked.value = []
  treeRoots.value = []
  treeLoading.value = true
  const r = await get('/api/folders')
  treeLoading.value = false
  const paths = (r && r.available !== false && r.paths) || []
  treeRoots.value = paths.map((p) => ({ path: p, name: p, leaf: false }))
}
async function loadTreeNode(node, resolve) {
  const r = await get('/api/folders/list?path=' + encodeURIComponent(node.path))
  const dirs = (r && r.dirs) || []
  resolve(dirs.map((d) => {
    const p = typeof d === 'string' ? d : d.path
    return { path: p, name: p.split('/').pop() || p, leaf: false }
  }))
}
function treeConfirm() {
  const paths = treeChecked.value.map((n) => n.path || n)
  treeVisible.value = false
  if (!paths.length) return
  startScan('custom', paths)
}

/* ================= 引擎开关 / 更新 ================= */
async function setSetting(key, value, okMsg) {
  const r = await post('/api/settings', { [key]: value })
  if (r && !r.error) { if (okMsg) ElMessage.success(okMsg); loadStatus(); return true }
  ElMessage.error('设置失败：' + fail(r))
  return false
}
async function toggleEngine(id) {
  const m = ENGINE_META[id]
  const cur = id === 'clamav' ? avOn.value : yaraOn.value
  await setSetting(m.key, !cur, `${m.title} 已${cur ? '关闭' : '启用'}`)
  loadEngines()
}
async function toggleWatch() {
  const target = !(settings.value.watch_enabled !== false)
  await setSetting('watch_enabled', target, target ? '落地监控已开启' : '落地监控已关闭')
  loadEngines()
}
// 统一入口 checkUpdates()：两套库一起检查更新，进度在对话框里逐引擎展示（原 updateEngine(id) 已合并）
const upd = ref({ open: false, running: false, stage: '', engines: {}, summary: '', finished: null })
let updTimer = null
async function pollUpdate() {
  const st = await api('/api/update/status')
  if (!st) return
  upd.value.engines = st.engines || {}
  upd.value.stage = st.stage
  upd.value.running = !!st.running
  if (!st.running && st.finished) {
    upd.value.summary = st.summary || ''
    clearInterval(updTimer); updTimer = null
    loadEngines(); loadDbPage()
    // 不再弹 toast：对话框里的 el-alert 已经把结果说清楚，双重提示冗余
  }
}
async function checkUpdates() {
  if (upd.value.running) return
  upd.value = { open: true, running: true, stage: 'prepare', engines: {}, summary: '', finished: null }
  const r = await post('/api/update/all')
  if (!r || !r.ok) {
    upd.value.open = false
    ElMessage.error((r && r.message) || '无法开始检查更新')
    if (r && r.update && r.update.running) { upd.value = { ...upd.value, open: true, running: true } }
    return
  }
  await pollUpdate()
  clearInterval(updTimer)
  updTimer = setInterval(pollUpdate, 1500)
}
const UPD_ICON = { running: Loading, updated: CircleCheckFilled, latest: SuccessFilled, failed: CircleCloseFilled, skipped: RemoveFilled }
// 图标对象（不是字符串）：模板里 <component :is> 直接用组件引用，避免动态字符串解析不到

const UPD_COLOR = { running: 'var(--el-color-primary)', updated: 'var(--el-color-success)', latest: 'var(--el-color-info)', failed: 'var(--el-color-danger)', skipped: 'var(--el-text-color-placeholder)' }
function engineMeta(id) {
  const m = ENGINE_META[id]
  const e = (engines.value && engines.value[id]) || {}
  const on = (id === 'clamav' ? avOn.value : yaraOn.value) && e.available !== false
  const rows = []
  if (id === 'clamav') {
    rows.push(['病毒库', e.db_ready ? fmtAgo(e.db && e.db.updated) : '未就绪'])
    rows.push(['签名', e.db && e.db.sigs ? e.db.sigs.toLocaleString() + ' 条' : '—'])
    rows.push(['内存', e.running ? `${e.memory_mb || 0} MB` : '空闲'])
  } else {
    rows.push(['规则', e.db && e.db.rules ? e.db.rules.toLocaleString() + ' 条' : '—'])
    rows.push(['编译', e.db_ready ? fmtAgo(e.db && e.db.created) : '未就绪'])
    rows.push(['来源', sourceLabel(e.db && e.db.source)])
  }
  return { m, e, on, rows }
}
function sourceLabel(s) {
  if (!s) return '—'
  // "YARAHQ/yara-forge/20261213 (builtin seed)" → "yara-forge 20261213 · 内置种子"
  const seed = s.includes('builtin seed')
  const m = s.match(/^([^/]+)\/([^/]+)\/(.+?)(?:\s+\(builtin seed\))?$/)
  if (m) return `${m[2]} ${m[3]}${seed ? ' · 内置种子' : ''}`
  return seed ? s.replace(/ \(builtin seed\)/, ' · 内置种子') : s
}

/* ================= 威胁页 ================= */
async function clearFindings() {
  await MB.confirm('清空威胁记录', '只删除本应用的记录，不删除文件。此操作不可撤销。', { type: 'warning', confirmButtonText: '清空', cancelButtonText: '取消' })
  const r = await del('/api/findings')
  if (r && r.ok) ElMessage.success('已清空'); else ElMessage.error('操作失败：' + fail(r))
  loadFindings(); loadStatus()
}

/* ================= 病毒库页 ================= */
const dbHist = ref([])
async function loadDbPage() {
  const [av, yr, hist] = await Promise.all([get('/api/av/status'), get('/api/yara/status'), get('/api/history?limit=300')])
  avDb.value = av && !av.error ? av : null
  yaraDb.value = yr && !yr.error ? yr : null
  dbHist.value = (((hist && hist.items) || []).filter((x) => /update/.test(x.kind || ''))).reverse().slice(0, 20)
}
const avDb = ref(null), yaraDb = ref(null)

/* ================= 定时页 ================= */
const schedDialog = ref(false)
const schedForm = ref({ freq: 'daily', dow: '1', time: '03:00', mode: 'full', roots: [] })
async function addSchedule() {
  const f = schedForm.value
  const [hh, mi] = (f.time || '03:00').split(':')
  const cron = `${mi || '00'} ${hh || '03'} * * ${f.freq === 'weekly' ? f.dow : '*'}`
  if (f.mode === 'custom' && !f.roots.length) { ElMessage.warning('请选择要扫描的目录'); return }
  const r = await post('/api/schedule', { job: { cron, mode: f.mode, roots: f.mode === 'custom' ? f.roots : [] } })
  if (r && r.ok) { ElMessage.success('定时任务已创建'); schedDialog.value = false; loadSchedule() }
  else ElMessage.error('创建失败：' + fail(r))
}
async function toggleJob(job) {
  const r = await post('/api/schedule', { job: Object.assign({}, job, { enabled: !job.enabled }) })
  if (r && r.ok) { ElMessage.success(job.enabled ? '已暂停' : '已启用'); loadSchedule() }
  else ElMessage.error('操作失败：' + fail(r))
}
async function removeJob(job) {
  await MB.confirm('删除定时任务', `删除「${cronLabel(job.cron)} · ${MODE_LABEL[job.mode] || job.mode}」？`, { type: 'warning', confirmButtonText: '删除', cancelButtonText: '取消' })
  const r = await del('/api/schedule?id=' + encodeURIComponent(job.id))
  if (r && r.ok) { ElMessage.success('已删除'); loadSchedule() }
  else ElMessage.error('操作失败：' + fail(r))
}
function pickSchedRoots() {
  schedTreeVisible.value = true
  schedTreeChecked.value = []
  if (!treeRoots.value.length) openTreeRoots()
}
const schedTreeVisible = ref(false)
const schedTreeChecked = ref([])
async function openTreeRoots() {
  const r = await get('/api/folders')
  const paths = (r && r.available !== false && r.paths) || []
  treeRoots.value = paths.map((p) => ({ path: p, name: p, leaf: false }))
}
function schedTreeOk() {
  schedForm.value.roots = schedTreeChecked.value.map((n) => n.path || n)
  schedTreeVisible.value = false
}

/* ================= 日志页 ================= */
const logs = ref([])
const KIND_TAG = { scan_start: 'info', scan_done: 'success', scan_finish: 'success', finding: 'danger', threat: 'danger', update: 'info', av_update: 'info', yara_update: 'info', error: 'danger' }
function describeEvent(x) {
  switch (x.kind) {
    case 'scan_start': return `${MODE_LABEL[x.mode] || x.mode} 开始${x.source === 'schedule' ? '（定时）' : ''}${x.roots && x.roots.length ? ` · ${x.roots.length} 个目录` : ''}`
    case 'scan_done': case 'scan_finish': case 'scan_end': {
      const n = Array.isArray(x.findings) ? x.findings.length : (x.findings || 0)
      return `${MODE_LABEL[x.mode] || x.mode || '扫描'}完成 · ${(x.files || 0).toLocaleString()} 个文件 · ${n ? `发现 ${n} 个威胁` : '未发现威胁'}${x.duration != null ? ` · 用时 ${fmtDur(x.duration)}` : ''}`
    }
    case 'finding': case 'threat': { const f = x.finding || x; return `${f.path || f.file || ''} → ${f.name || f.signature || f.rule || ''}（${f.engine || ''}）` }
    default: return x.message || x.msg || (x.error ? String(x.error) : JSON.stringify(x).slice(0, 200))
  }
}
async function loadLogs() {
  const r = await get('/api/history?limit=300')
  if (r) logs.value = (r.items || []).slice().reverse()
}

/* ================= 设置页 ================= */
const setForm = ref({ avAuto: true, avTime: '03:30', yaraAuto: true, yaraTime: '03:45', maxSize: null, idle: null })
async function loadSettings() {
  const st = await get('/api/status')
  if (!st) return
  status.value = st
  const s = st.settings || {}
  setForm.value = {
    avAuto: s.av_auto_update !== false,
    avTime: s.av_update_time || '03:30',
    yaraAuto: s.yara_auto_update !== false,
    yaraTime: s.yara_update_time || '03:45',
    maxSize: s.max_file_size ? Math.round(s.max_file_size / 1048576) : null,
    idle: s.av_idle_stop_min != null ? s.av_idle_stop_min : null,
  }
}
// 设置页所有控件改动即生效（用户 m05333 ④：不要「保存」按钮）；只提交改动的那一项，失败时提示并回滚表单
async function applySettings(label) {
  const f = setForm.value
  const body = {
    av_auto_update: f.avAuto, av_update_time: f.avTime,
    yara_auto_update: f.yaraAuto, yara_update_time: f.yaraTime,
    max_file_size: f.maxSize > 0 ? f.maxSize * 1048576 : 0,
  }
  if (f.idle != null && f.idle !== '') body.av_idle_stop_min = Number(f.idle)
  const r = await post('/api/settings', body)
  if (r && !r.error) {
    ElMessage.success({ message: `${label} 已生效`, duration: 1500, grouping: true })
    loadStatus()
  } else {
    ElMessage.error(`${label} 保存失败：` + fail(r))
    loadSettings()   // 回滚到服务端实际值
  }
}

/* ================= 生命周期 ================= */
onMounted(() => {
  document.documentElement.classList.toggle('dark', dark.value)
  loadPage('home')
  bgTimer = setInterval(() => { if (!document.hidden && !running.value) loadStatus() }, 20000)
})
onBeforeUnmount(() => { if (pollTimer) clearInterval(pollTimer); if (bgTimer) clearInterval(bgTimer) })

import { WarningFilled, CircleCheckFilled, Warning } from '@element-plus/icons-vue'
void Clock; void Search; void Files; void Timer; void VideoPlay; void RefreshRight; void Delete; void Document; void Setting; void Odometer; void Coin; void FolderOpened; void VideoPause; void Warning
void Download; void Loading; void SuccessFilled; void CircleCloseFilled; void RemoveFilled; void MoreFilled
void Box; void RefreshLeft; void CircleCheck
</script>

<template>
  <div class="app-shell">
    <div class="app-body">
      <!-- 侧栏：飞牛窗口已自带标题栏，这里不再重复做头部；底部只展示版本 -->
      <aside class="app-side">
        <el-menu :default-active="page" @select="loadPage" class="side-menu">
          <el-menu-item v-for="n in navs" :key="n.id" :index="n.id">
            <el-icon><component :is="n.icon" /></el-icon>
            <template #title>
              <span class="nav-title">
                <span>{{ n.label }}</span>
                <el-badge v-if="n.id === 'virus' && untreatedCount" class="nav-badge" :value="untreatedCount" :max="99" />
              </span>
            </template>
          </el-menu-item>
        </el-menu>
        <div class="spacer"></div>
        <div class="side-foot">
          <div class="side-ver">飞牛安全中心 <b>v{{ status ? status.version : '—' }}</b></div>
          <div class="side-dark">
            <span>{{ dark ? '深色模式' : '浅色模式' }}</span>
            <el-switch :model-value="dark" size="small" @change="dark = !dark" />
          </div>
        </div>
      </aside>

      <!-- 内容 -->
      <main class="app-main">
        <div class="page-wrap">
          <!-- ======= 独立扫描页（进行中 + 结果） ======= -->
          <template v-if="page === 'scanning'">
            <div class="scan-stage" :class="{ done: scanDone, bad: scanDone && scanFindings.length > 0 }">
              <!-- 放大镜扫描动效：运行时晃动，结束后静止 -->
              <div class="lens-wrap">
                <svg class="lens" :class="{ sweep: running }" viewBox="0 0 120 120" width="120" height="120" aria-hidden="true">
                  <circle class="lens-pulse" cx="52" cy="50" r="30" />
                  <circle class="lens-ring" cx="52" cy="50" r="30" />
                  <line class="lens-handle" x1="74" y1="72" x2="100" y2="98" />
                  <path class="lens-glint" d="M34 44 a22 22 0 0 1 20 -14" />
                </svg>
              </div>

              <div class="scan-title">
                <template v-if="scanDone">
                  <el-icon class="res-ic" :class="scanFindings.length ? 'bad' : 'good'"><component :is="scanFindings.length ? WarningFilled : CircleCheckFilled" /></el-icon>
                  {{ scanFindings.length ? `发现 ${scanFindings.length} 个威胁` : '未发现威胁' }}
                </template>
                <template v-else>{{ scan && scan.state === 'paused' ? '扫描已暂停' : '正在扫描' }}</template>
              </div>
              <div class="scan-sub">
                <template v-if="scanDone">
                  {{ MODE_LABEL[scan && scan.mode] || '扫描' }} 完成 · 共 {{ ((scan && scan.files) || 0).toLocaleString() }} 个文件 · 用时 {{ fmtDur((scan && scan.elapsed) || 0) }}
                  <template v-if="scan && scan.error"> · <span style="color:var(--sec-red)">{{ scan.error }}</span></template>
                </template>
                <template v-else>{{ MODE_LABEL[scan && scan.mode] || '扫描' }} · 已扫描 {{ ((scan && scan.files) || 0).toLocaleString() }} 个文件 · 发现 {{ (scan && scan.findings) || 0 }} 个威胁 · 用时 {{ fmtDur((scan && scan.elapsed) || 0) }}</template>
              </div>

              <!-- 进度条：运行中实进度 + 当前文件；完成后满格 -->
              <div class="scan-bar-wrap">
                <el-progress :percentage="scanProgress" :stroke-width="10" :status="scanDone ? (scanFindings.length ? 'warning' : 'success') : undefined"
                  :striped="running" :striped-flow="running" :duration="6" :text-inside="false" />
                <div class="scan-cur" v-if="running">{{ scan && scan.current ? scan.current : '正在准备…' }}</div>
              </div>

              <!-- 运行中：最近发现实时滚动 -->
              <el-card v-if="running && scanFindings.length" shadow="never" class="scan-live">
                <template #header><div style="display:flex;align-items:center;gap:10px"><b>已发现</b><el-tag type="danger" size="small" effect="dark">{{ scanFindings.length }}</el-tag></div></template>
                <el-table :data="scanFindings.slice(-6).reverse()" size="small">
                  <el-table-column label="文件" min-width="320"><template #default="{ row }"><span class="path-cell">{{ row.path }}</span></template></el-table-column>
                  <el-table-column prop="engine" label="引擎" width="110" />
                  <el-table-column label="威胁名" width="190"><template #default="{ row }"><el-tag type="danger" size="small">{{ row.signature || row.name }}</el-tag></template></el-table-column>
                </el-table>
              </el-card>

              <!-- 结果：完整列表 + 处置入口 -->
              <el-card v-if="scanDone" shadow="never" class="scan-result">
                <template #header>
                  <div style="display:flex;align-items:center;gap:10px">
                    <b>扫描结果</b>
                    <span style="color:var(--el-text-color-secondary);font-size:12px">{{ scanFindings.length ? '可直接隔离，或到「威胁」页统一处置' : '所有文件均安全' }}</span>
                    <div style="flex:1"></div>
                    <el-button v-if="scanFindings.length" size="small" type="primary" plain @click="loadPage('virus')">前往威胁页</el-button>
                  </div>
                </template>
                <el-empty v-if="!scanFindings.length" :description="`已检查 ${((scan && scan.files) || 0).toLocaleString()} 个文件，未发现威胁`" :image-size="90" />
                <el-table v-else :data="scanFindings" size="small" max-height="380">
                  <el-table-column label="文件" min-width="320"><template #default="{ row }"><span class="path-cell">{{ row.path }}</span></template></el-table-column>
                  <el-table-column prop="engine" label="引擎" width="110" />
                  <el-table-column label="威胁名" width="190"><template #default="{ row }"><el-tag type="danger" size="small">{{ row.signature || row.name }}</el-tag></template></el-table-column>
                  <el-table-column label="操作" width="100" fixed="right">
                    <template #default="{ row }"><el-button size="small" type="warning" plain :loading="qBusy === row.path" @click="quarantineOne(row)">隔离</el-button></template>
                  </el-table-column>
                </el-table>
              </el-card>

              <div class="scan-actions">
                <el-button v-if="running" type="danger" plain :icon="VideoPause" @click="cancelScan">停止扫描</el-button>
                <el-button v-else type="primary" :icon="RefreshRight" :disabled="enginesOn === 0" @click="rescanSame">再扫一次</el-button>
                <el-button @click="leaveScanPage">{{ running ? '转到后台' : '返回概览' }}</el-button>
              </div>
            </div>
          </template>

          <!-- ======= 安全概览 ======= -->
          <template v-if="page === 'home'">
            <div class="sec-hero" :class="hero.cls">
              <el-icon class="hero-icon"><component :is="hero.icon" /></el-icon>
              <div class="hero-main">
                <div class="hero-title">{{ hero.title }}</div>
                <div class="hero-desc">{{ hero.desc }}</div>
              </div>
              <div class="hero-right">
                <template v-if="scan && scan.started && !running">上次扫描 {{ fmtAgo(scan.started) }}</template>
              </div>
            </div>

            <el-card shadow="never" style="margin-bottom:20px">
              <template #header>
                <div style="display:flex;align-items:center;gap:10px">
                  <b>扫描</b>
                  <el-button v-if="running" size="small" type="danger" plain :icon="VideoPause" @click="cancelScan">停止扫描</el-button>
                  <span v-if="running" style="color:var(--el-text-color-secondary);font-size:12px">
                    {{ MODE_LABEL[scan.mode] || '' }} · {{ (scan.files || 0).toLocaleString() }} 文件 · 用时 {{ fmtDur(scan.elapsed) }}
                  </span>
                </div>
              </template>
              <div class="scan-grid">
                <div class="scan-tile" :class="{ disabled: running || enginesOn === 0 }" @click="clickTile('quick')">
                  <div class="tile-icon"><el-icon><Search /></el-icon></div>
                  <div><div class="t">快速扫描</div><div class="d">系统目录与常用路径</div></div>
                </div>
                <div class="scan-tile" :class="{ disabled: running || enginesOn === 0 }" @click="clickTile('custom')">
                  <div class="tile-icon"><el-icon><FolderOpened /></el-icon></div>
                  <div><div class="t">指定目录扫描</div><div class="d">选择飞牛授权的共享文件夹</div></div>
                </div>
                <div class="scan-tile" :class="{ disabled: running || enginesOn === 0 }" @click="clickTile('full')">
                  <div class="tile-icon"><el-icon><Files /></el-icon></div>
                  <div><div class="t">全盘扫描</div><div class="d">所有授权目录</div></div>
                </div>
                <div class="scan-tile" @click="clickTile('schedule')">
                  <div class="tile-icon"><el-icon><Timer /></el-icon></div>
                  <div><div class="t">定时扫描</div><div class="d">每天 / 每周自动运行</div></div>
                </div>
              </div>
              <!-- 扫描进行中：显示进度并提供入口进入独立扫描页 -->
              <div v-if="running" class="scan-inline" @click="page = 'scanning'">
                <el-progress :percentage="scanProgress" :stroke-width="8" :show-text="false" striped striped-flow :duration="6" />
                <div class="scan-inline-txt">
                  <el-icon class="spin"><Loading /></el-icon>
                  {{ MODE_LABEL[scan.mode] || '扫描' }}进行中 · {{ (scan.files || 0).toLocaleString() }} 个文件 · 发现 {{ scan.findings || 0 }} 个
                  <span style="margin-left:auto;color:var(--el-color-primary)">查看进度 →</span>
                </div>
              </div>
              <div v-if="lastScan" style="margin-top:16px;border-top:1px solid var(--el-border-color-lighter);padding-top:14px">
                <div style="display:flex;align-items:center;gap:10px;margin-bottom:8px">
                  <b style="font-size:13px">上次扫描</b>
                  <span style="color:var(--el-text-color-secondary);font-size:12px">
                    {{ MODE_LABEL[lastScan.mode] || lastScan.mode || '' }} · {{ fmtTs(lastScan.ts) }}
                    <template v-if="lastScan.duration != null"> · 用时 {{ fmtDur(lastScan.duration) }}</template>
                  </span>
                  <el-button size="small" text type="primary" @click="loadPage('virus')">查看全部</el-button>
                </div>
                <el-alert v-if="!(lastScan.findings_detail || []).length" type="success" :closable="false"
                  :title="`${(lastScan.files || 0).toLocaleString()} 个文件，未发现威胁`" />
                <el-table v-else :data="(lastScan.findings_detail || []).slice(0, 5)" size="small">
                  <el-table-column prop="path" label="文件" min-width="280">
                    <template #default="{ row }"><span class="path-cell">{{ row.path || row.file }}</span></template>
                  </el-table-column>
                  <el-table-column prop="engine" label="引擎" width="120" />
                  <el-table-column prop="name" label="威胁名" width="160">
                    <template #default="{ row }"><el-tag type="danger" size="small">{{ row.name || row.signature || row.rule }}</el-tag></template>
                  </el-table-column>
                </el-table>
              </div>
            </el-card>
          </template>

          <!-- ======= 防护设置 ======= -->
          <template v-if="page === 'protect'">
            <el-card shadow="never" style="margin-bottom:20px">
              <template #header><b>实时防护</b></template>
              <div class="engine-row">
                <div class="eng-main">
                  <div class="eng-name">落地监控 <el-tag v-if="watchOn" type="success" size="small">运行中</el-tag><el-tag v-else type="info" size="small">未运行</el-tag></div>
                  <div class="eng-meta">
                    <span>监控飞牛授权目录中新写入的文件，发现威胁立即记录（本应用只记录不删除，避免误伤）</span>
                  </div>
                </div>
                <el-switch :model-value="settings.watch_enabled !== false" @change="toggleWatch" />
              </div>
            </el-card>

            <el-card shadow="never">
              <template #header>
                <div style="display:flex;align-items:center;gap:10px">
                  <b>扫描引擎</b>
                  <span style="color:var(--el-text-color-secondary);font-size:12px">两个引擎独立开关，可同时启用；全部关闭时无法发起扫描</span>
                </div>
              </template>
              <div v-for="id in ['clamav', 'yara']" :key="id" class="engine-row">
                <div class="eng-main">
                  <div class="eng-name">
                    {{ engineMeta(id).m.title }}
                    <el-tag v-if="!engineMeta(id).e.available" type="warning" size="small">不可用</el-tag>
                  </div>
                  <div class="eng-meta">
                    <span v-for="pair in engineMeta(id).rows" :key="pair[0]">{{ pair[0] }} <b>{{ pair[1] }}</b></span>
                  </div>
                </div>
                <el-tag size="small" effect="plain" :type="engineMeta(id).on ? 'success' : 'info'">{{ engineMeta(id).on ? '已启用' : '已关闭' }}</el-tag>
                <el-switch :model-value="engineMeta(id).on" @change="toggleEngine(id)" />
              </div>
            </el-card>
          </template>

          <!-- ======= 威胁 ======= -->
          <template v-if="page === 'virus'">
            <el-card shadow="never">
              <template #header>
                <div style="display:flex;align-items:center;gap:12px">
                  <b>威胁记录</b>
                  <span style="color:var(--el-text-color-secondary);font-size:12px">{{ findings.length ? `共 ${findings.length} 条` : '' }}</span>
                  <div style="flex:1"></div>
                  <el-button size="small" :icon="RefreshRight" @click="loadFindings">刷新</el-button>
                  <el-button size="small" type="primary" plain :disabled="running" @click="startScan('full')">全盘重新扫描</el-button>
                  <el-button size="small" type="danger" plain :icon="Delete" :disabled="!findings.length" @click="clearFindings">清空记录</el-button>
                </div>
              </template>
              <el-empty v-if="!findings.length" description="没有发现威胁" :image-size="90" />
              <el-table v-else :data="findings" size="default">
                <el-table-column label="状态" width="92">
                  <template #default="{ row }">
                    <el-tag v-if="row.quarantined" type="info" size="small" effect="plain">已隔离</el-tag>
                    <el-tag v-else-if="row.exists === false" type="info" size="small" effect="plain">已不存在</el-tag>
                    <el-tag v-else type="danger" size="small" effect="dark">未处理</el-tag>
                  </template>
                </el-table-column>
                <el-table-column label="文件" min-width="300">
                  <template #default="{ row }"><span class="path-cell">{{ row.path }}</span></template>
                </el-table-column>
                <el-table-column prop="engine" label="引擎" width="130" />
                <el-table-column label="威胁名" width="200">
                  <template #default="{ row }"><el-tag type="danger" size="small">{{ row.signature || row.name }}</el-tag></template>
                </el-table-column>
                <el-table-column label="时间" width="140">
                  <template #default="{ row }"><span style="font-variant-numeric:tabular-nums">{{ fmtTs(row.ts) }}</span></template>
                </el-table-column>
                <el-table-column label="操作" width="100" fixed="right">
                  <template #default="{ row }">
                    <el-button v-if="!row.quarantined && row.exists !== false" size="small" type="warning" plain :loading="qBusy === row.path" :title="row.can_quarantine === false ? '威胁所在目录未授权读写，点击查看授权引导' : ''" @click="quarantineOne(row)">{{ row.can_quarantine === false ? '需授权' : '隔离' }}</el-button>
                    <span v-else style="color:var(--el-text-color-placeholder);font-size:12px">—</span>
                  </template>
                </el-table-column>
              </el-table>
            </el-card>
          </template>

          <!-- ======= 隔离区 ======= -->
          <template v-if="page === 'quarantine'">
            <el-alert v-if="quarantine.roots && quarantine.roots.length && !quarantine.any_writable" type="warning" :closable="false" show-icon style="margin-bottom:16px">
              <template #title>授权目录当前不可写，无法隔离文件</template>
              请到 飞牛应用中心 → 飞牛安全中心 → 设置 → 应用访问权限，把目录权限改为「读写」。
            </el-alert>
            <el-alert v-else-if="quarantine.roots && !quarantine.roots.length" type="info" :closable="false" show-icon style="margin-bottom:16px">
              <template #title>还没有飞牛授权目录</template>
              隔离区只放在授权目录下（{{ quarantine.dirname }}/），不会占用系统盘。请到 飞牛应用中心 → 飞牛安全中心 → 设置 → 应用访问权限 添加目录并设为「读写」。
            </el-alert>
            <el-card shadow="never" style="margin-bottom:20px">
              <template #header>
                <div style="display:flex;align-items:center;gap:12px">
                  <b>隔离文件</b>
                  <span style="color:var(--el-text-color-secondary);font-size:12px">{{ quarantine.count ? `${quarantine.count} 个 · ${fmtSize(quarantine.total_size)}` : '' }}</span>
                  <div style="flex:1"></div>
                  <el-button size="small" :icon="RefreshRight" @click="loadQuarantine">刷新</el-button>
                </div>
              </template>
              <el-empty v-if="!quarantine.items.length" description="隔离区为空" :image-size="90" />
              <el-table v-else :data="quarantine.items" size="default">
                <el-table-column label="文件" min-width="260">
                  <template #default="{ row }"><b>{{ row.name }}</b><div class="path-cell" style="font-size:12px">{{ row.orig }}</div></template>
                </el-table-column>
                <el-table-column label="威胁名" width="180">
                  <template #default="{ row }"><el-tag type="danger" size="small" effect="plain">{{ row.signature || '—' }}</el-tag></template>
                </el-table-column>
                <el-table-column prop="engine" label="引擎" width="120" />
                <el-table-column label="大小" width="90"><template #default="{ row }">{{ fmtSize(row.size) }}</template></el-table-column>
                <el-table-column label="隔离时间" width="150"><template #default="{ row }">{{ fmtTs(row.quarantined_at) }}</template></el-table-column>
                <el-table-column label="操作" width="200" fixed="right">
                  <template #default="{ row }">
                    <el-tooltip :disabled="row.can_restore" content="原位置已有同名文件，请先处理后重试" placement="top">
                      <span><el-button size="small" type="primary" plain :icon="RefreshLeft" :disabled="!row.can_restore" @click="restoreOne(row)">恢复</el-button></span>
                    </el-tooltip>
                    <el-button size="small" type="danger" plain :icon="Delete" style="margin-left:8px" @click="deleteOne(row)">彻底删除</el-button>
                  </template>
                </el-table-column>
              </el-table>
            </el-card>
            <el-card shadow="never">
              <template #header><div style="display:flex;align-items:center"><b>处理日志</b><span style="color:var(--el-text-color-secondary);font-size:12px;margin-left:8px">隔离 / 恢复 / 彻底删除 全量记录</span></div></template>
              <el-empty v-if="!quarantine.log.length" description="暂无记录" :image-size="70" />
              <el-table v-else :data="quarantine.log" size="small" max-height="360">
                <el-table-column label="时间" width="150"><template #default="{ row }">{{ fmtTs(row.ts) }}</template></el-table-column>
                <el-table-column label="动作" width="100">
                  <template #default="{ row }">
                    <el-tag :type="row.action === 'quarantine' ? 'warning' : row.action === 'restore' ? 'success' : 'danger'" size="small" effect="plain">{{ { quarantine: '隔离', restore: '恢复', delete: '彻底删除' }[row.action] || row.action }}</el-tag>
                  </template>
                </el-table-column>
                <el-table-column label="文件" min-width="260">
                  <template #default="{ row }"><span class="path-cell">{{ row.path || row.qpath }}</span></template>
                </el-table-column>
                <el-table-column label="威胁名" width="160"><template #default="{ row }">{{ row.signature || '—' }}</template></el-table-column>
              </el-table>
            </el-card>
          </template>

          <!-- ======= 病毒库 ======= -->
          <template v-if="page === 'db'">
            <el-card shadow="never" style="margin-bottom:20px">
              <template #header>
                <div style="display:flex;align-items:center"><b>病毒库与规则</b><div style="flex:1"></div>
                  <el-button size="small" :icon="RefreshRight" @click="loadDbPage">刷新状态</el-button>
                  <el-button type="primary" size="small" :icon="Download" :loading="upd.running" :disabled="!avOn && !yaraOn" @click="checkUpdates" style="margin-left:10px">检查更新</el-button></div>
              </template>
              <div v-if="avDb" class="engine-row">
                <div class="eng-main">
                  <div class="eng-name">ClamAV 病毒库 <span style="font-weight:400;color:var(--el-text-color-secondary)">{{ avDb.db && avDb.db.version }}</span></div>
                  <div class="eng-meta">
                    <span>更新 <b>{{ avDb.db_ready ? fmtTs(avDb.db && avDb.db.updated) : '未就绪' }}</b></span>
                    <span>签名 <b>{{ avDb.db && avDb.db.sigs ? avDb.db.sigs.toLocaleString() : '—' }}</b></span>
                    <span>大小 <b>{{ (avDb.db && avDb.db.size_mb) || 0 }} MB</b></span>
                    <span>状态 <b>{{ avDb.running ? '引擎运行中' : '空闲' }}</b></span>
                  </div>
                </div>
              </div>
              <div v-if="yaraDb" class="engine-row">
                <div class="eng-main">
                  <div class="eng-name">YARA-X 规则集 <span style="font-weight:400;color:var(--el-text-color-secondary)">{{ yaraDb.db && yaraDb.db.version }}</span></div>
                  <div class="eng-meta">
                    <span>编译 <b>{{ yaraDb.db_ready ? fmtTs(yaraDb.db && yaraDb.db.created) : '未就绪' }}</b></span>
                    <span>规则 <b>{{ yaraDb.db && yaraDb.db.rules ? yaraDb.db.rules.toLocaleString() : '—' }}</b></span>
                    <span>大小 <b>{{ (yaraDb.db && yaraDb.db.size_mb) || 0 }} MB</b></span>
                    <span>来源 <b>{{ sourceLabel(yaraDb.db && yaraDb.db.source) }}</b></span>
                  </div>
                </div>
              </div>
            </el-card>

            <!-- 统一检查更新进度对话框 -->
            <el-dialog v-model="upd.open" :show-close="!upd.running" :close-on-click-modal="false" :close-on-press-escape="!upd.running" width="460px" align-center class="upd-dialog">
              <template #header><b>检查更新</b></template>
              <div v-for="(e, id) in upd.engines" :key="id" class="upd-row">
                <el-icon :size="22" class="upd-ic" :style="{ color: UPD_COLOR[e.status] || 'var(--el-text-color-placeholder)'}" :class="{ spin: e.status === 'running' }">
                  <component :is="UPD_ICON[e.status] || MoreFilled" />
                </el-icon>
                <div class="upd-main">
                  <div class="upd-name">{{ id === 'clamav' ? 'ClamAV 病毒库' : 'YARA-X 规则集' }}
                    <el-tag v-if="e.status && e.status !== 'running'" size="small" :type="e.status === 'updated' ? 'success' : e.status === 'failed' ? 'danger' : e.status === 'skipped' ? 'info' : 'info'" effect="plain" style="margin-left:8px">
                      {{ { updated: '已更新', latest: '已是最新', failed: '失败', skipped: '已跳过' }[e.status] || e.status }}
                    </el-tag>
                  </div>
                  <div class="upd-msg">{{ e.message || (id === upd.stage ? '正在检查…' : '等待中') }}</div>
                </div>
              </div>
              <div v-if="!Object.keys(upd.engines).length" style="color:var(--el-text-color-secondary);padding:8px 0">正在连接更新服务器…</div>
              <el-alert v-if="upd.summary && !upd.running" :title="upd.summary" :type="Object.values(upd.engines).some(e => e.status === 'failed') ? 'warning' : 'success'" :closable="false" show-icon style="margin-top:14px" />
              <template #footer>
                <el-button type="primary" :disabled="upd.running" @click="upd.open = false">{{ upd.running ? '更新中…' : '完成' }}</el-button>
              </template>
            </el-dialog>
            <el-card shadow="never">
              <template #header><b>更新历史</b></template>
              <el-table :data="dbHist" size="small">
                <el-table-column label="时间" width="150">
                  <template #default="{ row }">{{ fmtTs(row.ts) }}</template>
                </el-table-column>
                <el-table-column label="引擎" width="110">
                  <template #default="{ row }">{{ row.engine || (/yara/.test(row.kind) ? 'YARA-X' : 'ClamAV') }}</template>
                </el-table-column>
                <el-table-column label="结果" width="100">
                  <template #default="{ row }">
                    <el-tag :type="row.ok !== false && !row.error ? 'success' : 'danger'" size="small">{{ row.ok !== false && !row.error ? '成功' : '失败' }}</el-tag>
                  </template>
                </el-table-column>
                <el-table-column label="详情" min-width="220">
                  <template #default="{ row }">
                    <span style="color:var(--el-text-color-secondary);font-size:12px">{{ row.error || row.message || (row.count != null ? row.count + ' 条' : '') }}</span>
                  </template>
                </el-table-column>
              </el-table>
            </el-card>
          </template>

          <!-- ======= 定时扫描 ======= -->
          <template v-if="page === 'schedule'">
            <el-card shadow="never">
              <template #header>
                <div style="display:flex;align-items:center"><b>定时任务</b>
                  <span style="color:var(--el-text-color-secondary);font-size:12px;margin-left:10px">到点自动运行，结果记入日志</span>
                  <div style="flex:1"></div>
                  <el-button size="small" type="primary" :icon="Timer" @click="schedDialog = true; schedForm = { freq: 'daily', dow: '1', time: '03:00', mode: 'full', roots: [] }">新建任务</el-button>
                </div>
              </template>
              <el-empty v-if="!scheduleJobs.length" description="没有定时任务，点右上角「新建任务」创建" :image-size="90" />
              <el-table v-else :data="scheduleJobs">
                <el-table-column label="启用" width="80">
                  <template #default="{ row }"><el-switch size="small" :model-value="row.enabled !== false" @change="toggleJob(row)" /></template>
                </el-table-column>
                <el-table-column label="时间" width="140">
                  <template #default="{ row }">{{ cronLabel(row.cron) }}</template>
                </el-table-column>
                <el-table-column label="范围" width="140">
                  <template #default="{ row }">{{ MODE_LABEL[row.mode] || row.mode }}</template>
                </el-table-column>
                <el-table-column label="目录" min-width="180">
                  <template #default="{ row }">
                    <span v-if="row.mode === 'full'" style="color:var(--el-text-color-secondary)">所有授权目录</span>
                    <el-tooltip v-else-if="row.roots && row.roots.length" placement="top">
                      <template #content><div style="max-height:200px;overflow:auto">{{ row.roots.join('<br/>') }}</div></template>
                      <span>{{ row.roots.length }} 个目录</span>
                    </el-tooltip>
                    <span v-else style="color:var(--el-text-color-secondary)">—</span>
                  </template>
                </el-table-column>
                <el-table-column label="下次运行" width="150">
                  <template #default="{ row }">{{ row.enabled !== false && row.next ? fmtTs(row.next) : '—' }}</template>
                </el-table-column>
                <el-table-column label="" width="80" align="right">
                  <template #default="{ row }">
                    <el-button size="small" type="danger" text :icon="Delete" @click="removeJob(row)" />
                  </template>
                </el-table-column>
              </el-table>
            </el-card>

            <el-dialog v-model="schedDialog" title="新建定时扫描" width="460px">
              <el-form label-width="90px">
                <el-form-item label="频率">
                  <el-select v-model="schedForm.freq" style="width:120px">
                    <el-option label="每天" value="daily" /><el-option label="每周" value="weekly" />
                  </el-select>
                  <el-select v-if="schedForm.freq === 'weekly'" v-model="schedForm.dow" style="width:110px;margin-left:8px">
                    <el-option v-for="(d, i) in DOW" :key="i" :label="d" :value="String(i)" />
                  </el-select>
                  <el-time-select v-model="schedForm.time" start="00:00" step="00:15" end="23:45" style="margin-left:8px" />
                </el-form-item>
                <el-form-item label="范围">
                  <el-radio-group v-model="schedForm.mode">
                    <el-radio value="full">全盘（所有授权目录）</el-radio>
                    <el-radio value="custom">指定目录</el-radio>
                  </el-radio-group>
                </el-form-item>
                <el-form-item v-if="schedForm.mode === 'custom'" label="目录">
                  <el-button :icon="FolderOpened" @click="pickSchedRoots">选择目录</el-button>
                  <span style="margin-left:10px;color:var(--el-text-color-secondary)">{{ schedForm.roots.length ? `已选 ${schedForm.roots.length} 个` : '未选择' }}</span>
                </el-form-item>
              </el-form>
              <template #footer>
                <el-button @click="schedDialog = false">取消</el-button>
                <el-button type="primary" @click="addSchedule">创建</el-button>
              </template>
            </el-dialog>

            <el-dialog v-model="schedTreeVisible" title="选择要扫描的目录" width="540px">
              <el-alert v-if="!treeLoading && !treeRoots.length" type="warning" :closable="false"
                title="没有可扫描的目录" description="请在飞牛「设置 → 应用访问权限」中给「飞牛安全中心」授权共享文件夹" />
              <el-tree-v2 v-else v-loading="treeLoading" :data="treeRoots" :props="treeProps" lazy :load="loadTreeNode"
                show-checkbox node-key="path" :height="320" @check="(_d, c) => schedTreeChecked = c.checkedNodes" style="width:100%" />
              <template #footer>
                <span style="float:left;color:var(--el-text-color-secondary);font-size:12px;line-height:32px">已选 {{ schedForm.roots.length || schedTreeChecked.length }} 个目录</span>
                <el-button @click="schedTreeVisible = false">取消</el-button>
                <el-button type="primary" :disabled="!schedTreeChecked.length" @click="schedTreeOk">确定</el-button>
              </template>
            </el-dialog>
          </template>

          <!-- ======= 日志 ======= -->
          <template v-if="page === 'logs'">
            <el-card shadow="never">
              <template #header>
                <div style="display:flex;align-items:center"><b>日志</b>
                  <span style="color:var(--el-text-color-secondary);font-size:12px;margin-left:10px">最近 {{ logs.length }} 条</span>
                  <div style="flex:1"></div>
                  <el-button size="small" :icon="RefreshRight" @click="loadLogs">刷新</el-button></div>
              </template>
              <el-empty v-if="!logs.length" description="暂无日志" :image-size="90" />
              <el-table v-else :data="logs" size="small" max-height="620">
                <el-table-column label="时间" width="150">
                  <template #default="{ row }"><span style="font-variant-numeric:tabular-nums">{{ fmtTs(row.ts) }}</span></template>
                </el-table-column>
                <el-table-column label="类型" width="110">
                  <template #default="{ row }">
                    <el-tag :type="KIND_TAG[row.kind] || 'info'" size="small" effect="plain">{{ (row.kind || 'info').replace(/_/g, ' ') }}</el-tag>
                  </template>
                </el-table-column>
                <el-table-column label="内容" min-width="380">
                  <template #default="{ row }"><span style="font-size:12.5px;white-space:pre-wrap">{{ describeEvent(row) }}</span></template>
                </el-table-column>
              </el-table>
            </el-card>
          </template>

          <!-- ======= 设置 ======= -->
          <template v-if="page === 'settings'">
            <!-- 所有开关/选项即时生效（改动即 POST /api/settings），不设保存按钮 -->
            <el-card shadow="never" style="margin-bottom:20px">
              <template #header><b>病毒库自动更新</b></template>
              <el-form label-width="150px" style="max-width:520px">
                <el-form-item label="ClamAV 自动更新">
                  <el-switch v-model="setForm.avAuto" style="margin-right:14px" @change="applySettings('ClamAV 自动更新')" />
                  <el-time-select v-model="setForm.avTime" start="00:00" step="00:15" end="23:45" :disabled="!setForm.avAuto" style="width:120px" @change="applySettings('ClamAV 更新时间')" />
                </el-form-item>
                <el-form-item label="YARA-X 自动更新">
                  <el-switch v-model="setForm.yaraAuto" style="margin-right:14px" @change="applySettings('YARA-X 自动更新')" />
                  <el-time-select v-model="setForm.yaraTime" start="00:00" step="00:15" end="23:45" :disabled="!setForm.yaraAuto" style="width:120px" @change="applySettings('YARA-X 更新时间')" />
                </el-form-item>
              </el-form>
            </el-card>
            <el-card shadow="never" style="margin-bottom:20px">
              <template #header><b>扫描</b></template>
              <el-form label-width="150px" style="max-width:560px">
                <el-form-item label="单文件上限 (MB)">
                  <el-input-number v-model="setForm.maxSize" :min="0" :max="4096" :step="64" controls-position="right" style="width:160px" @change="applySettings('单文件上限')" />
                  <span style="margin-left:10px;color:var(--el-text-color-secondary);font-size:12px">超过该大小的文件跳过，0 为不限制</span>
                </el-form-item>
                <el-form-item label="ClamAV 空闲回收(分)">
                  <el-input-number v-model="setForm.idle" :min="1" :max="240" controls-position="right" style="width:160px" @change="applySettings('空闲回收')" />
                  <span style="margin-left:10px;color:var(--el-text-color-secondary);font-size:12px">空闲超过该时间后停止 clamd 释放内存，扫描时自动拉起</span>
                </el-form-item>
              </el-form>
            </el-card>
            <el-card shadow="never" style="margin-bottom:20px">
              <template #header><b>外观</b></template>
              <div class="engine-row">
                <div class="eng-main"><div class="eng-name">深色模式</div><div class="eng-meta"><span>本地保存，跟随系统无关</span></div></div>
                <el-switch v-model="dark" />
              </div>
            </el-card>
            <el-card shadow="never">
              <template #header><b>关于</b></template>
              <el-descriptions :column="1" border size="small" style="max-width:640px">
                <el-descriptions-item label="版本">{{ status ? 'v' + status.version : '—' }}</el-descriptions-item>
                <el-descriptions-item label="运行身份">{{ status ? (status.euid === 0 ? 'UID 0（root，异常）' : 'UID ' + status.euid + '（非 root）') : '—' }}</el-descriptions-item>
                <el-descriptions-item label="数据目录">{{ (status && status.data_dir) || '—' }}</el-descriptions-item>
                <el-descriptions-item label="网络">仅病毒库 / 规则更新时联网；不监听 TCP 端口（仅本机 unix socket）</el-descriptions-item>
              </el-descriptions>
            </el-card>
          </template>
        </div>
      </main>
    </div>

    <!-- 指定目录扫描弹窗（首页） -->
    <el-dialog v-model="treeVisible" title="选择要扫描的目录" width="540px" @open="openTree">
      <el-alert v-if="!treeLoading && !treeRoots.length" type="warning" :closable="false"
        title="没有可扫描的目录" description="请在飞牛「设置 → 应用访问权限」中给「飞牛安全中心」授权共享文件夹" />
      <el-tree-v2 v-else v-loading="treeLoading" :data="treeRoots" :props="treeProps" lazy :load="loadTreeNode"
        show-checkbox node-key="path" :height="320" @check="(_d, c) => treeChecked = c.checkedNodes" style="width:100%" />
      <template #footer>
        <span style="float:left;color:var(--el-text-color-secondary);font-size:12px;line-height:32px">已选 {{ treeChecked.length }} 个目录</span>
        <el-button @click="treeVisible = false">取消</el-button>
        <el-button type="primary" :disabled="!treeChecked.length" @click="treeConfirm"><el-icon style="margin-right:4px"><VideoPlay /></el-icon>开始扫描</el-button>
      </template>
    </el-dialog>
  </div>
</template>
