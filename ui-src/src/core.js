import { tr } from './i18n/index.js'
/* 儒牛安全 · 共享层：图标、弹窗、提示、轮询存储（Vue 3 组合式）。无外部请求。 */
import { reactive, ref, computed, getCurrentInstance, onBeforeUnmount, watch } from 'vue'

export const SH = {
 grid:'<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
 scan:'<path d="M3 9V5a2 2 0 0 1 2-2h4m6 0h4a2 2 0 0 1 2 2v4m0 6v4a2 2 0 0 1-2 2h-4m-6 0H5a2 2 0 0 1-2-2v-4M3 12h18"/>',
 zap:'<path d="m14 2-10 12h7l-1 8 10-13h-7l1-7Z"/>',folder:'<path d="M3 7V5a1.5 1.5 0 0 1 1.5-1.5h5l2.2 2.5h7.8A1.5 1.5 0 0 1 21 7.5v11a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 18.5V7Zm0 2h18"/>',
 'hard-drive':'<path d="m4 7-2 8v3a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-3l-2-8a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2ZM3 14h18m-4 3h.01M7 17h4"/>',
 calendar:'<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M7 3v4m10-4v4M3 10h18m-14 5h2m3 0h2"/>',shield:'<path d="M12 2.5c3.2 2.2 6.5 3 9 3.5v6c0 5-4.3 8.3-9 10-4.7-1.7-9-5-9-10V6c2.5-.5 5.8-1.3 9-3.5Z"/><path d="m8.5 12 2.4 2.4 4.8-5"/>',
 clock:'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/>',play:'<path d="m7 4 13 8-13 8z"/>',pause:'<path d="M8 5v14m8-14v14" stroke-width="3"/>',square:'<rect x="5" y="5" width="14" height="14" rx="1.5"/>',plus:'<path d="M12 5v14M5 12h14"/>',trash:'<path d="M3 6h18M9 6V3h6v3M6 6l1 14h10l1-14M10 10v6m4-6v6"/>',check:'<path d="m4 12 5 5L20 6"/>',
 'chevron-right':'<path d="m9 5 7 7-7 7"/>','chevron-down':'<path d="m5 9 7 7 7-7"/>','arrow-right':'<path d="M4 12h15m-6-6 6 6-6 6"/>','arrow-up-right':'<path d="M6 18 18 6M7 6h11v11"/>',refresh:'<path d="M20.5 8a9 9 0 0 0-15-3l-2.5 3m0-5v5h5m-4.5 8a9 9 0 0 0 15 3l2.5-3m0 5v-5h-5"/>',
 settings:'<path d="m9.5 3-.5 2.5-2.2 1.3L4.4 6l-2.1 3.6 1.9 1.6v2l-1.9 1.6 2.1 3.6 2.4-.8 2.2 1.3.5 2.1h5l.5-2.1 2.2-1.3 2.4.8 2.1-3.6-1.9-1.6v-2l1.9-1.6L19.6 6l-2.4.8L15 5.5 14.5 3Z"/><circle cx="12" cy="12" r="3"/>',
 activity:'<path d="M2 13h5l3-8 4 14 3-7h5"/>',eye:'<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="2.5"/>',eyeOff:'<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="2.5"/><path d="M4 4l16 16"/>',more:'<circle cx="5" cy="12" r="1"/><circle cx="12" cy="12" r="1"/><circle cx="19" cy="12" r="1"/>',edit:'<path d="m4 16 12-12a2 2 0 0 1 4 4L8 20l-5 1zM14 6l4 4"/>',alert:'<path d="m10.3 4-8 14a2 2 0 0 0 1.7 3h16a2 2 0 0 0 1.7-3l-8-14a2 2 0 0 0-3.4 0Z"/><path d="M12 9v5m0 3v.1"/>',archive:'<rect x="3" y="3" width="18" height="5" rx="1"/><path d="M5 8v12h14V8m-10 4h6"/>',file:'<path d="M5 3h9l5 5v13H5zM14 3v6h5M8 14h8m-8 3h5"/>',search:'<circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 5 5"/>',upload:'<path d="M12 16V3m-5 5 5-5 5 5M4 16v5h16v-5"/>',history:'<path d="M3 11a9 9 0 1 1 2 7M3 5v6h6m3-4v5l4 2"/>',x:'<path d="m6 6 12 12m0-12L6 18"/>',info:'<circle cx="12" cy="12" r="9"/><path d="M12 11v6m0-10v.1"/>',server:'<rect x="3" y="3" width="18" height="7" rx="2"/><rect x="3" y="14" width="18" height="7" rx="2"/><path d="M7 6.5h.1m-.1 11h.1m6-11h4m-4 11h4"/>',sliders:'<path d="M4 7h4m5 0h7M4 17h9m5 0h2"/><circle cx="10.5" cy="7" r="2.5"/><circle cx="15.5" cy="17" r="2.5"/>',lock:'<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 1 1 8 0v3m-4 4v3"/>',download:'<path d="M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5"/>',restore:'<path d="m7 4-5 5 5 5M2 9h11a7 7 0 1 1 0 14" transform="translate(1 -2)"/>',database:'<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 4 16 4 16 0V5M4 12c0 4 16 4 16 0"/>',bug:'<rect x="7" y="7" width="10" height="13" rx="5"/><path d="m9 7-2-3m8 3 2-3M3 10l4 1m10 0 4-1M3 15h4m10 0h4M4 20l4-3m9 0 3 3m-8-10v5"/>',filter:'<path d="M3 5h18l-7 8v6l-4 2v-8z"/>',layers:'<path d="m12 3 10 5-10 5L2 8zM3 12l9 5 9-5M3 16l9 5 9-5"/>',menu:'<path d="M3 6h18M3 12h18M3 18h18"/>',cpu:'<rect x="5" y="5" width="14" height="14" rx="2"/><rect x="9" y="9" width="6" height="6" rx="1"/><path d="M9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3"/>',pulse:'<path d="m2 13 4-1 2 3 4-10 3 12 3-6 4 1"/>',book:'<path d="M3 3h6c1.5 0 3 .8 3 2 .3-1 1.5-2 3-2h6v16h-6c-1.7 0-2.3.4-3 1.8-.7-1.4-1.4-1.8-3-1.8H3zM12 5v16"/>',bell:'<path d="M4 17h16l-2-3V9A6 6 0 0 0 6 9v5zM10 20a2.3 2.3 0 0 0 4 0"/>',terminal:'<rect x="2.5" y="4.5" width="19" height="15" rx="2"/><path d="m6 9 3 3-3 3m6 0h5"/>',box:'<path d="m12 2 9 5v10l-9 5-9-5V7zM3 7l9 5 9-5m-9 5v10M7 4.8l9.5 5"/>',circle:'<circle cx="12" cy="12" r="8"/>',monitor:'<rect x="3" y="4" width="18" height="13" rx="2"/><path d="M12 17v4m-4 0h8"/>',expand:'<path d="M3 9V3h6m6 0h6v6M3 15v6h6m6 0h6v-6"/>',list:'<path d="M8 6h13M8 12h13M8 18h13M3 6h.2M3 12h.2M3 18h.2"/>'}

export const ICON_KEY = (k) => {
  // 必须返回「key」而不是 value：之前写成 SH[k] || … 会把整段 SVG 字符串当 key 回传，
  // 导致 icon() 里 SH[key] 全部 undefined（页面上所有图标渲染成字面 "undefined"）。
  if (typeof k === 'string' && Object.prototype.hasOwnProperty.call(SH, k)) return k
  const alias = {'layout-dashboard':'grid',dashboard:'grid',scanner:'scan','scan-line':'scan','shield-check':'shield','shield-alert':'alert','folder-open':'folder','folder-plus':'folder','file-text':'file','circle-check':'shield','check-circle':'shield','chevrons-right':'chevron-right',chip:'cpu','hardDrive':'hard-drive',timer:'clock','rotate-ccw':'restore','trash-2':'trash',stop:'square',chevron:'chevron-right',chevronDown:'chevron-down','calendar-clock':'calendar','external-link':'arrow-up-right','circle-alert':'alert','file-search':'search','database-zap':'database','list-filter':'filter',drive:'hard-drive','more-horizontal':'more',flask:'box'}
  return alias[k] || 'circle'
}

/** 渲染 SVG 图标（stroke 风格，与原型一致） */
export function icon(k, n = 16) {
  const key = ICON_KEY(k)
  return `<svg class="icon" width="${n}" height="${n}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">${SH[key]}</svg>`
}

export const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]))
export const num = (n) => Number(n || 0).toLocaleString(tr('zh-CN', 'en-US'))
export const p2 = (n) => String(n).padStart(2, '0')
export function fmt(t) {
  const d = new Date(t)
  return Number.isNaN(+d) ? '—' : `${p2(d.getMonth() + 1)}-${p2(d.getDate())} ${p2(d.getHours())}:${p2(d.getMinutes())}`
}
export const modeLabel = (m) => ({ quick: tr('快速扫描', 'Quick scan'), custom: tr('指定目录扫描', 'Custom scan'), full: tr('全盘扫描', 'Full scan'), file: tr('单文件扫描', 'File scan') }[m] || tr('扫描', 'Scan'))

/* ---------- Toast（polite 状态区） ---------- */
const toasts = ref([])
let seq = 0
/** toast(text, tone, opts?)。opts.sticky：不自动消失（扫描终态跨页通知），需带 opts.action 或让用户手动关；
 *  opts.key：同 key 只保留最新一条（新任务终态替换旧通知）；opts.icon / opts.action={label,onClick}。 */
export function toast(text, tone = 'info', opts = {}) {
  const id = ++seq
  if (opts.key) toasts.value = toasts.value.filter((t) => t.key !== opts.key)
  toasts.value.push({ id, text: String(text), tone, icon: opts.icon, action: opts.action, key: opts.key, sticky: !!opts.sticky })
  while (toasts.value.length > 3) toasts.value.shift()
  if (!opts.sticky) setTimeout(() => { toasts.value = toasts.value.filter((t) => t.id !== id) }, 3800)
}
/** 按 key 清掉 sticky toast（进入对应任务页时调用） */
export function dismissToastKey(key) { toasts.value = toasts.value.filter((t) => t.key !== key) }
export const useToasts = () => toasts

/* ---------- 对话框（原生 <dialog>）：状态机在 dialog.js，这里只接 DOM 焦点钩子并重导出 ---------- */
import { dlg as _dlg, focusHooks, closeModal as _closeModal, confirm as _confirm, modal as _modal, _dlgConfirm as _dlgConfirmRaw } from './dialog.js'
focusHooks.get = () => document.activeElement
focusHooks.restore = (el) => { if (el && el.isConnected) el.focus({ preventScroll: true }) }
export const dlg = _dlg
export const closeModal = _closeModal, confirm = _confirm, modal = _modal, _dlgConfirm = _dlgConfirmRaw

/* ---------- 共享轮询存储（FRONTEND.md：有非终态任务才 2s 轮询，任务条与详情订阅同一结果） ---------- */
/* tasks.current = 活动任务（非终态，顶栏任务条用）；tasks.last = 最近一次终态快照（任务页弹窗 / 跨页 toast 用）；
   tasks.seen = 本次会话已提示过终态的任务 id（防重复弹，不用 sessionStorage：多窗口会串）。
   store.active 是 tasks.current 的只读别名（11 处引用 + 4 个测试零改动）。 */
export const store = reactive({
  ready: false,          // 首载是否已返回（之前显示「加载中」，不渲染零计数）
  failed: null,          // 首载失败文案；有值显示错误、不显示绿勾
  stale: false,          // 刷新失败时保留最后可信值并标过时
  staleAt: null,
  overview: null,
  tasks: { current: null, last: null, seen: [] },
  quarantineCount: 0,
  productVersion: '',
  settingsDirty: false,  // 引擎设置页有未保存开关（Settings.vue 登记；App.vue 据此调 setExitPageTips）
  pollError: '',
})
Object.defineProperty(store, 'active', { enumerable: true, get() { return store.tasks.current } })
import { createScanControls } from './scanControls.js'
import { get, post } from './api.js'
import { outcomeToast, TOAST_KEY } from './scanOutcome.js'

const commandText = reactive(new Map())
const commands = createScanControls({
  current: () => store.active,
  post: (id, action) => post('/scans/' + encodeURIComponent(id) + '/actions', { action }),
  read: readScan,
  publish: (id, text) => text ? commandText.set(id, text) : commandText.delete(id),
})
export function scanCommandText(scan) {
  return commandText.get(scan?.id) || (scan?.state === 'stopping' ? tr('正在停止', 'Stopping') : scan?.pendingAction === 'pause' ? tr('正在暂停', 'Pausing') : '')
}
/* PR-E：顶栏任务条与任务详情页（ScanTask）的暂停/继续/停止按钮共用同一组悬浮提示。
   <580px 时顶栏按钮文字隐藏只剩图标，aria-label 只服务读屏，title 是唯一可见提示。 */
export function scanControlHint(scan, op) {
  if (!scan) return ''
  const scope = tr(`${MODE_LABEL[scan.mode] || tr('扫描', 'Scan')}（已扫 ${num(scan.scannedFiles)}、检出 ${num(scan.detectedFiles)}）`, `${MODE_LABEL[scan.mode] || tr('扫描', 'Scan')} (${num(scan.scannedFiles)} scanned, ${num(scan.detectedFiles)} detected)`)
  if (op === 'pause') return tr(`暂停${scope}；已处理的结果保留，可随时继续`, `Pause ${scope}. Results are kept and you can resume at any time.`)
  if (op === 'resume') return tr(`从暂停处继续${scope}`, `Resume ${scope} from where it paused`)
  if (op === 'stop') return tr(`停止${scope}；已处理的结果和检出记录保留，未检查部分不再执行`, `Stop ${scope}. Results and detections are kept. Remaining files will not be scanned.`)
  if (op === 'details') return tr(`查看${scope}的进度和详情`, `View progress and details for ${scope}`)
  return ''
}
export function scanControl(scan, op) {
  if (!scan || scanCommandText(scan)) return
  const id = scan.id
  if (op !== 'stop') return commands.send(id, op).catch(e => toast(e.message, 'danger'))
  confirm({ title: tr('停止本次扫描？', 'Stop this scan?'), danger: true, confirmLabel: tr('停止扫描', 'Stop scan'),
    body: tr(`<p>已处理的文件计数（已扫 ${num(scan.scannedFiles)}、跳过 ${num(scan.skippedFiles)}、检出 ${num(scan.detectedFiles)}）和检出记录会保留，未检查部分不再执行。</p>`, `<p>File counts (${num(scan.scannedFiles)} scanned, ${num(scan.skippedFiles)} skipped, ${num(scan.detectedFiles)} detected) and detections will be kept. Remaining files will not be scanned.</p>`),
    onConfirm: () => commands.send(id, op),
  })
}

let pollGeneration = 0
let pollTimer = null, pollInFlight = false, lastOverviewOk = null
const subscribers = new Set()
/** 订阅每轮刷新（用于局部刷新列表）。U3：在组件 setup() 内调用时自动绑到组件生命周期，卸载即退订；
 *  在组件外调用（或测试）则返回手动退订函数。泄漏的后果：换页后旧页的 load() 仍每 2s 发请求，低配 NAS 无谓负载。 */
export function onPoll(fn) {
  subscribers.add(fn)
  const off = () => subscribers.delete(fn)
  const inst = getCurrentInstance()
  if (inst) onBeforeUnmount(off)
  return off
}
/** 当前订阅数（诊断/测试用） */
export function subscriberCount() { return subscribers.size }

let bootFailures = 0  // 首载连续失败计数：前 5 次静默重试（应用刚启动 socket 未就绪场景）

export function markStale(msg) {
  if (lastOverviewOk) { store.stale = true; store.staleAt = new Date().toISOString(); store.pollError = msg || '' }
}
export function markFresh() { store.stale = false; store.staleAt = null; store.pollError = '' }

async function tick() {
  if (pollInFlight || document.hidden) return
  pollInFlight = true
  try {
    const revision = activeRevision, generation = pollGeneration
    const r = await get('/overview')
    if (generation !== pollGeneration) return
    if (r.ok) {
      lastOverviewOk = r.data
      store.overview = r.data
      if (revision === activeRevision) selectActive(r.data.activeScanId)
      bootFailures = 0
      ensurePoll(!!activeId)
      if (!store.ready) { store.ready = true; store.failed = null }
      markFresh()
      subscribers.forEach((fn) => { try { fn(r.data) } catch (e) { console.warn('[poll]', e) } })
    } else if (store.ready) {
      markStale(r.error.message)
    } else {
      // 首载失败：应用刚启动时 socket 可能尚未就绪，前 5 次（约 10s）静默重试，不打扰用户
      bootFailures += 1
      if (bootFailures <= 5) { store.failed = null; return }
      store.failed = r.error.message || tr('加载失败', 'Failed to load')
    }
  } finally { pollInFlight = false }
}

const TERMINAL = new Set(['completed', 'stopped', 'failed'])
export function scanTerminal(s) { return !s || TERMINAL.has(s.state) }

/** 顶栏任务条容器是否渲染：首载未返回前占位（避免任务条出现时推走下方内容），之后只在真有活动任务时渲染，空闲不留空白行。 */
export function showTaskSlot(ready = store.ready, scan = store.active) { return !ready || !scanTerminal(scan) }

/** 启动共享轮询：有活动任务 2s，否则 10s（总览轻量刷新）。后台标签降频由 tick 的 document.hidden 保证。 */
let pollPeriod = 0
export function ensurePoll(activeFast) {
  const period = activeFast ? 2000 : 10000
  // 浏览器里 setInterval 返回 number，不能住属性（曾导致首页轮询管炸 TypeError）
  if (pollTimer && pollPeriod === period) return
  if (pollTimer) clearInterval(pollTimer)
  pollTimer = setInterval(tick, period)
  pollPeriod = period
}
export function stopPoll() { pollGeneration++; activeRevision++; if (pollTimer) clearInterval(pollTimer); pollTimer = null; pollPeriod = 0 }

export const enginesEnabled = computed(() => {
  const o = store.overview
  if (!o) return []
  const e = []
  // 卡巴斯基与 ClamAV / YARA-X 并列（用户 m06438 ②）；启发式不是病毒引擎，不进此列表
  if (o.kaspersky) e.push('Kaspersky')
  if (o.clamav) e.push('ClamAV')
  if (o.yaraX) e.push('YARA-X')
  return e
})
export const hasEngine = computed(() => enginesEnabled.value.length > 0 || !!(store.overview && store.overview.heuristic))

/* 首载：等待 /overview 返回后再渲染（不显示零计数）。
 * 同时并行预取扫描历史：两者是独立资源，没理由串行。预取结果进 scansPrefetch，ScanLaunch 的 useList(initial=) 直接吃掉，
 * 消除「overview 就绪 → 页面挂载 → 再等一拍轮询才发 /scans」的第二段空白（用户反馈首次打开历史列表慢）。
 * 预取失败不阻塞：bootstrap 的返回值仍只看 overview。 */
export async function bootstrap() {
  ensurePoll(true)
  const [, sp] = await Promise.all([tick(), get('/scans?limit=50')])
  if (sp.ok) scansPrefetch.data = sp.data
  return store.ready
}

/* 扫描历史预取结果（一次性）：被第一个 useList(initial=scansPrefetch) 消费后即清，避免重复页面拿到的还是旧快照。 */
export const scansPrefetch = { data: null, take() { const d = this.data; this.data = null; return d } }

let activeId = null, activeRevision = 0, readSeq = 0, appliedSeq = 0
function selectActive(id) {
  id = id || null
  if (activeId === id) return
  const previous = activeId
  activeRevision++
  activeId = id
  store.tasks.current = null
  if (previous) {
    commands.detach(previous)
    // 后端在任务终态后 overview 直接不再报 activeScanId。若终态恰好落在两轮轮询之间，readScan 还没读到它，
    // 前端就会彻底丢掉这次结果（不弹窗、不 toast）——用户反馈的「扫描完成后突然就没了」正是这条路径。
    // 丢弃 previous 时补一次单发读取，把终态快照写进 tasks.last。
    void captureTerminal(previous)
  }
}
/** 单发读取一个已从 overview 消失的任务；仅当它确实已终态时更新 tasks.last（不覆盖活动任务）。 */
async function captureTerminal(id) {
  const r = await get('/scans/' + encodeURIComponent(id))
  if (!r.ok || String(r.data?.id) !== String(id) || !scanTerminal(r.data)) return
  if (!store.tasks.last || String(store.tasks.last.id) !== String(id)) store.tasks.last = r.data
}
export function startedScan(scan) {
  selectActive(scan.id)
  store.tasks.current = scan
  ensurePoll(true)
}
/** 扫描终态跨页通知（App.vue 常驻调用一次）：任务页（ScanTask）只负责「本页 → 弹窗」，它卸载后就没有观察者了，
 *  所以「别页 → sticky toast」必须挂在应用层。两边共用 store.tasks.seen 去重：谁先处理谁标记。
 *  isTaskPage(key)：「当前是否停在 key 这个任务页」；navigate：跳转函数（core 不 import router——router 顶层依赖 window，
 *  node 单测下直接 import core.js 会炸）。两者由 App.vue 注入。 */
export function watchScanOutcome({ isTaskPage = () => false, navigate = () => {} } = {}) {
  return watch(() => store.tasks.last, (l) => {
    if (!l) return
    const key = String(l.id)
    if (isTaskPage(key)) return  // 本页任务：ScanTask 自己弹窗
    if (store.tasks.seen.includes(key)) return
    store.tasks.seen.push(key)
    if (store.tasks.seen.length > 50) store.tasks.seen.shift()
    const t = outcomeToast(l, MODE_LABEL[l.mode])
    if (!t) return
    toast(t.text, t.tone, { sticky: true, key: TOAST_KEY, icon: t.icon, action: { label: tr('查看', 'View'), onClick: () => { dismissToastKey(TOAST_KEY); navigate('scan', key, {}) } } })
  }, { immediate: true })
}
async function readScan(id) {
  const revision = activeRevision, generation = pollGeneration, seq = ++readSeq
  const r = await get('/scans/' + encodeURIComponent(id))
  if (!r.ok || r.data?.id !== id) return null
  if (generation === pollGeneration && pollTimer && revision === activeRevision && activeId === id && seq > appliedSeq) {
    appliedSeq = seq
    commands.observe(r.data)
    if (scanTerminal(r.data)) {
      // 终态：先留快照再清活动（订阅 tasks.last 的任务页 / 跨页 toast 据此弹结果；selectActive 会把 current 置空）
      store.tasks.last = r.data
      selectActive(null)
      ensurePoll(false)
    } else store.tasks.current = r.data
  }
  return r.data
}
export async function refreshActive() {
  if (activeId) return readScan(activeId)
  await tick()
  return store.active
}
onPoll(() => { if (activeId) void readScan(activeId) })

export { useList } from './useList.js'

/* ---------- 文案常量（与后端枚举一一对应） ---------- */
export const MODE_LABEL = { quick: tr('快速扫描', 'Quick scan'), custom: tr('指定目录扫描', 'Custom scan'), full: tr('全盘扫描', 'Full scan'), 'kvrt-rescan': tr('Kaspersky 补扫', 'Kaspersky rescan'), file: tr('单文件扫描', 'File scan') }
export const DOW = [tr('周日', 'Sun'), tr('周一', 'Mon'), tr('周二', 'Tue'), tr('周三', 'Wed'), tr('周四', 'Thu'), tr('周五', 'Fri'), tr('周六', 'Sat')]
export const ENGINE_LABEL = { clamav: 'ClamAV', yaraX: 'YARA-X' }
export const SOURCE_LABEL = { scan: tr('扫描任务', 'Scan task'), monitor: tr('实时监控', 'Real-time monitoring') }
export const DISPOSITION_LABEL = { quarantined: tr('已隔离', 'Quarantined'), restored: tr('已恢复', 'Restored'), deleted: tr('已删除', 'Deleted'), ignored: tr('已忽略', 'Ignored'), trusted: tr('已信任', 'Trusted'), quarantine_failed: tr('隔离失败', 'Quarantine failed'), not_quarantined: tr('未处置', 'Pending') }
export const SCAN_STATE_LABEL = { queued: tr('排队中', 'Queued'), running: tr('进行中', 'Running'), paused: tr('已暂停', 'Paused'), stopping: tr('正在停止', 'Stopping'), completed: tr('已完成', 'Completed'), stopped: tr('已停止', 'Stopped'), failed: tr('失败', 'Failed') }
export { fmtSize, fmtDur, fmtNext } from './api.js'
