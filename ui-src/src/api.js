/* API 层：基址按页面目录推导（兼容飞牛网关 /app/<name>/ 前缀），与 server._norm_path 对齐 */
const BASE = (() => {
  const p = location.pathname.replace(/[^/]*$/, '')
  return p.replace(/\/$/, '') || ''
})()

export async function api(path, opts) {
  try {
    const r = await fetch(BASE + path, Object.assign({ cache: 'no-store' }, opts || {}))
    let j = null
    try { j = await r.json() } catch { j = null }
    if (!r.ok) return Object.assign({ error: (j && (j.error || j.message)) || `HTTP ${r.status}` }, j || {})
    return j
  } catch (e) {
    console.error('[api]', path, e)
    return null
  }
}
export const get = (path) => api(path)
export const post = (path, body) =>
  api(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) })
export const del = (path) => api(path, { method: 'DELETE' })

export function fail(r, fallback) {
  if (!r) return fallback || '服务未响应'
  return r.message || r.error || fallback || '操作失败'
}

/* ---------- 格式化 ---------- */
export const p2 = (n) => String(n).padStart(2, '0')
function toDate(v) {
  if (!v) return null
  if (typeof v === 'number') return new Date(v < 1e12 ? v * 1000 : v)
  const d = new Date(v)
  return Number.isNaN(d.getTime()) ? null : d
}
export function fmtTs(v) {
  const d = toDate(v)
  if (!d) return v ? String(v) : '—'
  return `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())} ${p2(d.getHours())}:${p2(d.getMinutes())}`
}
/* 文件大小：<1KB 显示字节，其余 KB/MB/GB 保留 1 位；避免 68 字节显示成 0 KB */
export function fmtSize(n) {
  const b = Number(n) || 0
  if (b < 1024) return `${b} B`
  if (b < 1048576) return `${(b / 1024).toFixed(1)} KB`
  if (b < 1073741824) return `${(b / 1048576).toFixed(1)} MB`
  return `${(b / 1073741824).toFixed(2)} GB`
}
export function fmtAgo(v) {
  if (!v) return '从未'
  const t = typeof v === 'number' ? v : new Date(v).getTime() / 1000
  const s = Math.max(0, Math.floor(Date.now() / 1000 - t))
  if (s < 60) return `${s} 秒前`
  if (s < 3600) return `${Math.floor(s / 60)} 分钟前`
  if (s < 86400) return `${Math.floor(s / 3600)} 小时前`
  return `${Math.floor(s / 86400)} 天前`
}
export function fmtDur(rawSec) {
  const sec = Math.round(rawSec || 0)
  if (sec < 60) return `${sec}s`
  if (sec < 3600) return `${Math.floor(sec / 60)}m${sec % 60}s`
  return `${Math.floor(sec / 3600)}h${Math.floor((sec % 3600) / 60)}m`
}

export const MODE_LABEL = { quick: '快速扫描', full: '全盘扫描', custom: '指定目录', schedule: '定时扫描' }
export const DOW = ['周日', '周一', '周二', '周三', '周四', '周五', '周六']
export const ENGINE_META = {
  clamav: { title: 'ClamAV 病毒引擎', key: 'engine_av', updatePath: '/api/av/update' },
  yara: { title: 'YARA-X 行为引擎', key: 'engine_yara', updatePath: '/api/yara/update' },
}

export function cronLabel(c) {
  if (!c) return '—'
  const parts = c.trim().split(/\s+/)
  if (parts.length < 5) return c
  const mi = parts[0], hh = parts[1], dw = parts[4]
  const hm = `${p2(hh)}:${p2(mi)}`
  if (dw === '*') return `每天 ${hm}`
  if (/^\d$/.test(dw)) { const day = DOW[Number(dw)] || `周${dw}`; return `${day} ${hm}` }
  return c
}

/* finding 去重：双引擎同文件只留一条（engine 合并显示） */
export function dedupeFindings(list) {
  const byPath = new Map()
  for (const f of list) {
    const path = f.path || f.file || ''
    const name = f.signature || f.name || f.rule || 'threat'
    const engine = f.engine || ''
    const exist = byPath.get(path)
    if (!exist) { byPath.set(path, { ...f, path, name, engine, _engines: [engine] }); continue }
    if (!exist._engines.includes(engine)) {
      exist._engines.push(engine)
      exist.engine = exist._engines.join('+')
      // 保留更严重的名字
      if (exist.name === name) continue
      exist.name = exist.name.includes(name) ? exist.name : `${exist.name} / ${name}`
    }
  }
  return [...byPath.values()]
}
