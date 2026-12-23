// bundle_smoke.test.mjs 的子进程：在 jsdom 里加载真实构建产物并挂载 Vue app，断言 <main> 出现。
// 独立进程运行是为了让 app 的轮询定时器 / jsdom 句柄不挂住 node --test 的 event loop。
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const uiDir = join(root, 'fpk/app/ui')
const index = join(uiDir, 'index.html')

const { JSDOM, VirtualConsole } = await import('jsdom')
const html = readFileSync(index, 'utf8')
const errors = []
const vc = new VirtualConsole()
vc.on('jsdomError', (e) => errors.push(String(e?.detail?.stack || e?.stack || e)))
vc.on('error', (...a) => errors.push(a.map(String).join(' ')))
const dom = new JSDOM(html, { url: 'http://localhost/app/runiu-security/', runScripts: 'outside-only', virtualConsole: vc, pretendToBeVisual: true })
const { window } = dom
const assets = [...html.matchAll(/<script[^>]*src="([^"]+)"[^>]*>/g)].map((m) => m[1])
if (!assets.length) { console.error('index.html 未引用入口脚本'); process.exit(2) }
const entry = assets[0]

// jsdom 缺 fetch / matchMedia / IntersectionObserver 等浏览器 API，补最小桩；fetch 模拟后端 overview 返回最小可用结构
window.fetch = (input, _init) => {
  const url = typeof input === 'string' ? input : input.url
  const path = new URL(url, 'http://localhost').pathname
  const body = path.endsWith('/overview') ? {
    authorization: { authorized: true, roots: [] }, engines: { av: true, yara: true, kvrt: false },
    active: null, scans: [], threats: { open: 0 }, protection: { enabled: true }, version: '0.0.0-test',
  } : (path.endsWith('/health') ? { ok: true, version: '0.0.0-test' } : {})
  return Promise.resolve({ ok: true, status: 200, json: async () => body, headers: new Map(), text: async () => JSON.stringify(body) })
}
window.matchMedia = window.matchMedia || (() => ({ matches: false, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {} }))
window.IntersectionObserver = window.IntersectionObserver || class { observe() {} unobserve() {} disconnect() {} }
window.ResizeObserver = window.ResizeObserver || class { observe() {} unobserve() {} disconnect() {} }
window.requestAnimationFrame = window.requestAnimationFrame || ((cb) => setTimeout(() => cb(Date.now()), 16))
window.cancelAnimationFrame = window.cancelAnimationFrame || clearTimeout
window.scrollTo = window.scrollTo || (() => {})
window.HTMLElement.prototype.scrollIntoView = window.HTMLElement.prototype.scrollIntoView || (() => {})

// vue 运行时会直接引用 SVGElement / Element / ShadowRoot 等全局构造器，所以不能手写白名单，
// 而是把 window 全部自有属性镜像到 globalThis；node 的 navigator 等是只读 getter，需 defineProperty 覆盖。
for (const k of Object.getOwnPropertyNames(window)) {
  if (k in globalThis && k !== 'window') continue
  try { Object.defineProperty(globalThis, k, { value: window[k], writable: true, configurable: true, enumerable: true }) } catch {}
}
for (const k of ['window', 'document', 'navigator', 'location', 'history', 'localStorage', 'sessionStorage', 'fetch', 'getComputedStyle', 'requestAnimationFrame', 'cancelAnimationFrame', 'HTMLElement', 'Element', 'Node', 'Event', 'MutationObserver']) {
  if (window[k] !== undefined) Object.defineProperty(globalThis, k, { value: window[k], writable: true, configurable: true, enumerable: true })
}
Object.defineProperty(globalThis, 'self', { value: window, writable: true, configurable: true })

try {
  await import('file://' + uiDir + '/' + entry.replace(/^\//, ''))
} catch (e) {
  errors.push('entry import failed: ' + (e?.stack || e))
}

const deadline = Date.now() + 8000
while (Date.now() < deadline && !window.document.querySelector('main')) await new Promise((r) => setTimeout(r, 50))
await new Promise((r) => setTimeout(r, 100))

const main = window.document.querySelector('main')
const setupErrors = errors.filter((e) => /ReferenceError|TypeError|SyntaxError|Cannot access|before initialization|is not defined/.test(e))
if (!main) {
  console.error('app 未渲染出 <main>；错误：\n' + errors.join('\n---\n') + '\nbody=' + (window.document.body?.innerHTML.slice(0, 400) || ''))
  process.exit(1)
}
if (setupErrors.length) {
  console.error('运行期报错：\n' + setupErrors.join('\n---\n'))
  process.exit(1)
}
console.log('MAIN_OK')
process.exit(0)
