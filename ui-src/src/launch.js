import { tr } from './i18n/index.js'
/* 文件管理器右键「用 Runiu Antivirus 扫描」：飞牛打开 /app/runiu-security/?path=<file>（query 在 search，不在 hash）。
   解析与清 URL 分离，便于单测；只认单文件、绝对路径、非空。 */
export function parseLaunchRequest(search) {
  const raw = new URLSearchParams(typeof search === 'string' ? search : (search || '')).get('path')
  // decodeURIComponent 已由 URLSearchParams 处理；飞牛传的是原始路径，可能是中文/空格
  if (!raw || !raw.startsWith('/') || raw.includes('\0')) return null
  return { kind: 'file', path: raw }
}

/** 从地址栏摘掉 path，防止刷新/分享链接时重复发起同一文件的扫描。返回被摘掉的请求（无则 null）。 */
export function takeLaunchRequest(location, replace = (u) => history.replaceState(null, '', u)) {
  const req = parseLaunchRequest(location.search)
  if (!req) return null
  const q = new URLSearchParams(location.search)
  q.delete('path')
  const qs = q.toString()
  replace(location.pathname + (qs ? '?' + qs : '') + location.hash)
  return req
}

/** 启动失败归因（toast 文案用）。后端 409 SCAN_REJECTED 带 msg：越界 / 未选文件 / 引擎全关 / Kaspersky 未就绪。 */
export function launchFailure(r) {
  const code = r?.error?.code, msg = r?.error?.message || ''
  if (code === 'NETWORK') return { reason: 'network', text: tr('无法连接安全中心，请稍后重试。', 'Cannot reach Security Center. Try again later.') }
  if (code === 'VALIDATION') return { reason: 'invalid', text: msg || tr('文件路径无效。', 'Invalid file path.') }
  if (code === 'SCAN_SLOT_BUSY') return { reason: 'busy', text: tr('已有扫描在进行中，请等它完成或停止后再试。', 'A scan is running. Wait for it to finish or stop it before trying again.') }
  if (code === 'SCAN_REJECTED') {
    if (/授权/.test(msg)) return { reason: 'forbidden', text: msg }
    if (/引擎/.test(msg)) return { reason: 'no_engine', text: msg, to: 'settings' }
    return { reason: 'rejected', text: msg || tr('无法扫描该文件。', 'Cannot scan this file.') }
  }
  return { reason: 'failed', text: msg || tr('无法扫描该文件。', 'Cannot scan this file.') }
}
