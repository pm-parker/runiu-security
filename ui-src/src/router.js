/* hash 路由：#home / #scan / #scan/42 / #plans … 未知页回总览。
   一级段 = view（白名单），其后的路径段 = param（目前只有 scan 用：#scan/<id> 任务详情页）；
   ?query 仍按原样解析（threats?scanId=…）。 */
import { reactive, readonly } from 'vue'

const ROUTES = ['home', 'scan', 'plans', 'monitor', 'threats', 'vault', 'logs', 'settings', 'updates', 'advanced', 'about']
export function parse(hash) {
  const raw = String(hash == null ? '' : hash).replace(/^#\/?/, '')
  const [path, query] = raw.split('?')
  const segs = path.split('/').filter(Boolean).map(decodeURIComponent)
  const view = ROUTES.includes(segs[0]) ? segs[0] : 'home'
  // 非白名单 view 回 home 时 param 一并丢弃，避免 #nope/42 产生 view=home&param=42 的怪状态
  const param = view === segs[0] && segs.length > 1 ? segs.slice(1).join('/') : ''
  return { view, param, query: Object.fromEntries(new URLSearchParams(query || '')) }
}
const state = reactive(parse(location.hash))
function sync() { Object.assign(state, parse(location.hash)) }
/** goto(view, query?) 或 goto(view, param, query?)：param 为字符串/数字时拼成 #view/param（任务详情 #scan/42）。 */
export function goto(view, queryOrParam = {}, maybeQuery) {
  if (!ROUTES.includes(view)) return
  const hasParam = typeof queryOrParam === 'string' || typeof queryOrParam === 'number'
  const param = hasParam ? String(queryOrParam) : ''
  const query = hasParam ? (maybeQuery || {}) : queryOrParam
  const search = new URLSearchParams(query).toString()
  location.hash = view + (param ? '/' + encodeURIComponent(param) : '') + (search ? '?' + search : '')
  sync()
}
window.addEventListener('hashchange', sync)
export function useRoute() { return readonly(state) }
