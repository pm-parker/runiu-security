/* U3 轮询退订回归：onPoll 在组件 setup 内调用 → 卸载自动退订；组件外调用 → 返回手动退订。
   用 vue 的 createSSRApp + renderToString 做挂载/卸载（不依赖 DOM）；轮询是模块内部 Set，用 fake overview 驱动 tick。 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'

// vue 装在 ui-src/node_modules；本文件在 tests/ 下，按 ui-src/package.json 解析
const require = createRequire(new URL('../ui-src/package.json', import.meta.url))
const { h, defineComponent, createRenderer } = await import(require.resolve('vue'))

globalThis.document = { hidden: false, addEventListener() {}, removeEventListener() {} }
globalThis.window = { addEventListener() {}, removeEventListener() {}, location: { hash: '' }, history: { replaceState() {} } }
// api.js 顶层用裸 `location.pathname`（浏览器里等价 window.location）
globalThis.location = { pathname: '/ui/', hash: '', search: '' }
globalThis.localStorage = { getItem: () => null, setItem() {}, removeItem() {} }

const { onPoll, subscriberCount } = await import('../ui-src/src/core.js')

// 用 runtime-core 的 createRenderer + 最小假 host（不依赖 DOM），能 mount/unmount 真实组件实例
const node = (tag) => ({ tag, children: [], parent: null, props: {} })
function makeRenderer() {
  return createRenderer({
    createElement: (tag) => node(tag),
    createText: () => node('#text'),
    createComment: () => node('#comment'),
    setText: () => {}, setElementText: () => {},
    patchProp: () => {}, parentNode: (n) => n.parent,
    nextSibling: () => null,
    insert: (c, p) => { c.parent = p; p.children.push(c) },
    remove: () => {},
  })
}

test('组件外调用：返回退订函数，subscriberCount 正确', () => {
  const before = subscriberCount()
  const off = onPoll(() => {})
  assert.equal(subscriberCount(), before + 1)
  off(); off()   // 幂等
  assert.equal(subscriberCount(), before)
})

test('组件内调用：卸载后自动退订（换页不再发旧页的请求）', async () => {
  const before = subscriberCount()
  const r = makeRenderer()
  const Page = defineComponent({ setup() { onPoll(() => {}); return () => h('div') } })
  const app = r.createApp(Page)
  const root = node('root')
  app.mount(root)
  assert.equal(subscriberCount(), before + 1, '挂载后应多一个订阅')
  app.unmount()
  assert.equal(subscriberCount(), before, '卸载后必须自动退订')
})

test('组件内调用：两个实例各自独立退订', async () => {
  const before = subscriberCount()
  const r = makeRenderer()
  const Page = defineComponent({ setup() { onPoll(() => {}); return () => h('div') } })
  const a = r.createApp(Page), b = r.createApp(Page)
  a.mount(node('root')); b.mount(node('root'))
  assert.equal(subscriberCount(), before + 2)
  a.unmount()
  assert.equal(subscriberCount(), before + 1)
  b.unmount()
  assert.equal(subscriberCount(), before)
})

test('组件内调用返回的退订函数也能手动退订，卸载时再调无害', async () => {
  const before = subscriberCount()
  const r = makeRenderer()
  let off
  const Page = defineComponent({ setup() { off = onPoll(() => {}); return () => h('div') } })
  const app = r.createApp(Page)
  app.mount(node('root'))
  assert.equal(subscriberCount(), before + 1)
  off()
  assert.equal(subscriberCount(), before)
  app.unmount()
  assert.equal(subscriberCount(), before)
})
