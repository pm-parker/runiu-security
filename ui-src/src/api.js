import { tr } from './i18n/index.js'
/* API 层：基址按页面目录推导（兼容飞牛网关 /app/<name>/ 前缀），与 server._norm_path 对齐 */
const BASE = (() => {
  const p = (globalThis.location?.pathname || '/').replace(/[^/]*$/, '')
  return p.replace(/\/$/, '') || ''
})()

export const V1 = BASE + '/api/v1'

/** 嵌入模式：跑在飞牛应用窗口（网关前缀）内，而非独立浏览器页。
 *  独立打开（本地文件预览原型）时为 false，保留假桌面舞台供预览。 */
export const EMBEDDED = BASE !== ''

/** 统一错误对象：{code, message, fields, hint}；网络层失败 → code=NETWORK */
function normErr(r, status) {
  const e = (r && r.error) || {}
  if (typeof e === 'string') return { code: 'HTTP_' + status, message: e, fields: {}, hint: '' }
  return {
    code: e.code || (status ? 'HTTP_' + status : 'NETWORK'),
    message: e.message || tr('服务未响应', 'Service not responding'),
    fields: e.fields || {},
    hint: e.hint || '',
    needDir: e.needDir || '',
  }
}

export async function req(path, opts) {
  try {
    const headers = new Headers(opts?.headers)
    headers.set('Accept-Language', tr('zh-CN', 'en-US'))
    const r = await fetch(V1 + path, { cache: 'no-store', ...opts, headers })
    let j = null
    try { j = await r.json() } catch { j = null }
    if (r.status === 204) return { ok: true }
    if (!r.ok) return { ok: false, status: r.status, error: normErr(j, r.status) }
    return { ok: true, data: j }
  } catch {
    return { ok: false, error: normErr(null, 0) }
  }
}

const J = { 'Content-Type': 'application/json' }
export const get = (p) => req(p)
export const post = (p, body) => req(p, { method: 'POST', headers: J, body: JSON.stringify(body || {}) })
export const put = (p, body) => req(p, { method: 'PUT', headers: J, body: JSON.stringify(body || {}) })
export const patch = (p, body) => req(p, { method: 'PATCH', headers: J, body: JSON.stringify(body || {}) })
export const del = (p) => req(p, { method: 'DELETE' })

/** 取 data，失败抛 error（页面级 catch 统一处理） */
export async function need(p) {
  const r = await get(p)
  if (!r.ok) throw r.error
  return r.data
}
export async function needPost(p, body) {
  const r = await post(p, body)
  if (!r.ok) throw r.error
  return r.data
}

/* ---------- 格式化 ---------- */
export const p2 = (n) => String(n).padStart(2, '0')

export function fmtTs(iso, withSec) {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '—'
  const s = `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())} ${p2(d.getHours())}:${p2(d.getMinutes())}`
  return withSec ? `${s}:${p2(d.getSeconds())}` : s
}

export function fmtAgo(iso) {
  if (!iso) return '—'
  const t = new Date(iso).getTime()
  if (Number.isNaN(t)) return '—'
  const s = Math.max(0, Math.round((Date.now() - t) / 1000))
  if (s < 60) return tr('刚刚', 'Just now')
  if (s < 3600) return tr(`${Math.floor(s / 60)} 分钟前`, `${Math.floor(s / 60)} min ago`)
  if (s < 86400) return tr(`${Math.floor(s / 3600)} 小时前`, `${Math.floor(s / 3600)} h ago`)
  return tr(`${Math.floor(s / 86400)} 天前`, `${Math.floor(s / 86400)} d ago`)
}

export function fmtDur(ms) {
  const s = Math.max(0, Math.round((ms || 0) / 1000))
  if (s < 60) return tr(`${s} 秒`, `${s} s`)
  const m = Math.floor(s / 60)
  if (m < 60) return tr(`${m} 分 ${s % 60} 秒`, `${m} min ${s % 60} s`)
  return tr(`${Math.floor(m / 60)} 小时 ${m % 60} 分`, `${Math.floor(m / 60)} h ${m % 60} min`)
}

export function fmtSize(n) {
  const b = Number(n) || 0
  if (b < 1024) return `${b} B`
  if (b < 1048576) return `${(b / 1024).toFixed(1)} KB`
  if (b < 1073741824) return `${(b / 1048576).toFixed(1)} MB`
  return `${(b / 1073741824).toFixed(2)} GB`
}

export const MODE_LABEL = { quick: tr('快速扫描', 'Quick scan'), custom: tr('指定目录', 'Selected folders'), full: tr('全盘扫描', 'Full scan'), file: tr('单文件', 'Single file') }
export const DOW = [tr('周日', 'Sun'), tr('周一', 'Mon'), tr('周二', 'Tue'), tr('周三', 'Wed'), tr('周四', 'Thu'), tr('周五', 'Fri'), tr('周六', 'Sat')]
export const ENGINE_LABEL = { clamav: 'ClamAV', yaraX: 'YARA-X', yara: 'YARA-X', kaspersky: 'Kaspersky', kvrt: 'Kaspersky', heuri: tr('启发式规则', 'Heuristics'), heuristic: tr('启发式规则', 'Heuristics') }
export const SOURCE_LABEL = { scan: tr('扫描任务', 'Scan task'), monitor: tr('实时监控', 'Real-time monitoring') }
export const DISPOSITION_LABEL = {
  quarantined: tr('已隔离', 'Quarantined'),
  restored: tr('已恢复', 'Restored'),
  deleted: tr('已删除', 'Deleted'),
  ignored: tr('已忽略', 'Ignored'),
  trusted: tr('已信任', 'Trusted'),
  quarantine_failed: tr('隔离失败', 'Quarantine failed'),
  not_quarantined: tr('未处置', 'Pending'),
}
export const SCAN_STATE_LABEL = {
  queued: tr('排队中', 'Queued'), running: tr('进行中', 'Running'), paused: tr('已暂停', 'Paused'), stopping: tr('正在停止', 'Stopping'),
  completed: tr('已完成', 'Completed'), stopped: tr('已停止', 'Stopped'), failed: tr('失败', 'Failed'),
}
export const HEALTH_TITLE = { ok: tr('正在保护', 'Protected'), warn: tr('需要注意', 'Needs attention'), off: tr('已停用', 'Disabled'), unknown: tr('状态未知', 'Unknown') }

export function fmtFreq(s) {
  if (!s) return '—'
  if (s.frequency === 'weekly') return tr(`每周${DOW[s.weekday] ?? ''} ${s.time}`, `Every ${DOW[s.weekday] ?? ''} at ${s.time}`)
  return tr(`每天 ${s.time}`, `Daily at ${s.time}`)
}

export function fmtNext(iso) {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '—'
  return tr(`${d.getMonth() + 1}月${d.getDate()}日 ${p2(d.getHours())}:${p2(d.getMinutes())}`, `${d.getMonth() + 1}/${d.getDate()} ${p2(d.getHours())}:${p2(d.getMinutes())}`)
}

/** 契约 error → 给用户看的一句话 */
export function errText(e, fallback) {
  if (!e) return fallback || tr('操作失败', 'Operation failed')
  if (e.code === 'NETWORK') return tr('服务未响应，请检查应用是否在运行', 'No response. Check that the app is running.')
  if (e.code === 'NEED_WRITE_PERMISSION' || e.code === 'need_write_permission') {
    return e.message + (e.hint ? `（${e.hint}）` : '')
  }
  if (e.code === 'ENGINE_DISABLED' || e.code === 'SCAN_CONFLICT' || e.code === 'ALREADY_QUARANTINED') return e.message
  return e.message || fallback || tr('操作失败', 'Operation failed')
}
