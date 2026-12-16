/* hash 路由：#home / #scan / #plans … 未知页回总览 */
import { reactive, readonly } from 'vue'

const ROUTES = ['home', 'scan', 'plans', 'monitor', 'threats', 'vault', 'settings', 'updates', 'about']
function parse() {
  const [view, query] = location.hash.replace(/^#\/?/, '').split('?')
  return ROUTES.includes(view) ? { view, query: Object.fromEntries(new URLSearchParams(query)) } : { view: 'home', query: {} }
}
const state = reactive(parse())
function sync() { Object.assign(state, parse()) }
export function goto(view, query = {}) {
  if (!ROUTES.includes(view)) return
  const search = new URLSearchParams(query).toString()
  location.hash = view + (search ? '?' + search : '')
  sync()
}
window.addEventListener('hashchange', sync)
export function useRoute() { return readonly(state) }
