/* 空闲态顶栏任务条回归：首载未返回前占位（避免任务条出现时推走内容），首载后无活动任务时不渲染，
   不留下 45px 空白行（4.0.11 用户反馈：总览/设置页顶部多一个空行）。 */
import test from 'node:test'
import assert from 'node:assert/strict'

globalThis.location = { pathname: '/ui/' }
const core = await import('../ui-src/src/core.js')   // 先 import：runtime-dom 顶层读 document 时为 undefined，安全跳过
const { showTaskSlot, scanTerminal, store } = core
globalThis.document = { hidden: false }                 // 轮询 tick 读 document.hidden

test('showTaskSlot：首载前恒占位；首载后只在有非终态任务时渲染', () => {
  // 首载未返回（ready=false）：无论 active 是什么，都占位
  assert.equal(showTaskSlot(false, null), true, 'ready=false + 无任务 → 占位')
  assert.equal(showTaskSlot(false, { id: 'A', state: 'running' }), true)
  // 首载已返回（ready=true）：空闲/终态 → 不渲染；活动任务 → 渲染
  assert.equal(showTaskSlot(true, null), false, 'ready=true + 无任务 → 不渲染（修复点）')
  assert.equal(showTaskSlot(true, { id: 'A', state: 'completed' }), false, '终态 completed → 不渲染')
  assert.equal(showTaskSlot(true, { id: 'A', state: 'stopped' }), false)
  assert.equal(showTaskSlot(true, { id: 'A', state: 'failed' }), false)
  assert.equal(showTaskSlot(true, { id: 'A', state: 'running' }), true)
  assert.equal(showTaskSlot(true, { id: 'A', state: 'paused' }), true)
  assert.equal(showTaskSlot(true, { id: 'A', state: 'stopping' }), true, 'stopping 仍是非终态，继续显示「正在停止」')
  // 与 scanTerminal 口径一致
  for (const s of [null, { state: 'completed' }, { state: 'running' }, { state: 'paused' }]) {
    assert.equal(showTaskSlot(true, s), !scanTerminal(s))
  }
})

test('showTaskSlot 默认读 store：bootstrap 失败后 ready 仍为 false → 继续占位（与「加载中」占位一致）', async t => {
  t.mock.method(globalThis, 'setInterval', () => 1)
  t.mock.method(globalThis, 'clearInterval', () => {})
  t.mock.method(globalThis, 'fetch', async () => ({ ok: false, status: 503, json: async () => ({}) }))
  t.after(() => core.stopPoll())
  assert.equal(store.ready, false)
  assert.equal(showTaskSlot(), true)
  assert.equal(await core.bootstrap(), false)
  assert.equal(store.ready, false); assert.equal(showTaskSlot(), true)
})

test('showTaskSlot 默认读 store：overview 返回 activeScanId=null → ready=true、active=null → 不渲染', async t => {
  t.mock.method(globalThis, 'setInterval', () => 1)
  t.mock.method(globalThis, 'clearInterval', () => {})
  t.mock.method(globalThis, 'fetch', async url => ({ ok: true, status: 200, json: async () => url.endsWith('/overview') ? { activeScanId: null } : {} }))
  t.after(() => core.stopPoll())
  store.ready = false
  assert.equal(showTaskSlot(), true, '轮询前占位')
  assert.equal(await core.bootstrap(), true)
  assert.equal(store.ready, true); assert.equal(store.active, null)
  assert.equal(showTaskSlot(), false, '轮询确认空闲后不渲染')
})
