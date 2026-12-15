/* hash 路由：#home / #scan / #plans … 未知页回总览 */
import { reactive, readonly } from 'vue'

const ROUTES = ['home', 'scan', 'plans', 'monitor', 'threats', 'vault', 'settings', 'updates', 'about']
const state = reactive({ view: 'home' })

function parse() {
  const raw = location.hash.replace(/^#\/?/, '').split('?')[0]
  return ROUTES.includes(raw) ? raw : 'home'
}
state.view = parse()

export function goto(k) {
  if (!ROUTES.includes(k)) return
  if (parse() === k) { state.view = k; return }
  location.hash = k
}
window.addEventListener('hashchange', () => { state.view = parse() })

export function useRoute() { return readonly(state) }
