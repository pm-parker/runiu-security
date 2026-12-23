import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'
import { createRequire } from 'node:module'
const vue = createRequire(new URL('../ui-src/package.json', import.meta.url))('vue')
const src = readFileSync(new URL('../ui-src/src/router.js', import.meta.url), 'utf8')
function router(hash = '#home') {
  // 真浏览器 location.hash 赋值会自动加 '#' 前缀，假对象模拟同样行为
  const location = { _h: hash, get hash() { return this._h }, set hash(v) { this._h = v.startsWith('#') ? v : '#' + v } }, window = { addEventListener() {} }
  const api = runInNewContext(src.replace(/^import .*$/gm, '').replace(/^export /gm, '') + '\n;({ goto, useRoute, parse })', { ...vue, location, window, URLSearchParams })
  return { ...api, location }
}
// vm 新 context 里的对象原型与主 realm 不同，deepEqual 会判「结构相同但非引用相等」→ 先归一化为普通 JSON
const P = (h) => JSON.parse(JSON.stringify(router().parse(h)))

test('一级路由不变：view + query', () => {
  assert.deepEqual(P('#scan'), { view: 'scan', param: '', query: {} })
  assert.deepEqual(P('#/threats?scanId=42'), { view: 'threats', param: '', query: { scanId: '42' } })
  assert.deepEqual(P(''), { view: 'home', param: '', query: {} })
  assert.deepEqual(P('#nope/42'), { view: 'home', param: '', query: {} }, '未知 view 回 home 且丢弃 param')
})

test('#scan/<id> 任务详情：param 解析、刷新还原、goto 字符串形态', () => {
  const r = router('#scan/42')
  const route = r.useRoute()
  assert.equal(route.view, 'scan')
  assert.equal(route.param, '42')
  r.goto('scan', 'A/B')
  assert.equal(r.location.hash, '#scan/A%2FB')
  assert.equal(router(r.location.hash).useRoute().param, 'A/B', '刷新后 param 还原')
  r.goto('scan', 7, { tab: 'x' })
  assert.equal(r.location.hash, '#scan/7?tab=x')
  r.goto('scan')
  assert.equal(r.location.hash, '#scan', '回到扫描中心无 param')
})

test('goto 对象形态向后兼容', () => {
  const r = router()
  r.goto('threats', { scanId: 9 })
  assert.equal(r.location.hash, '#threats?scanId=9')
  r.goto('home')
  assert.equal(r.location.hash, '#home')
})
