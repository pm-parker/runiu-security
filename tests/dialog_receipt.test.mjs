/* U2 确认框按回执关框回归。dialog.js 是纯状态机（DOM 副作用经 focusHooks 注入），node 直接 import。
   契约：onConfirm 返回 false → 留框 + dlg.error；抛出 → 留框 + error；其他返回 → 关框。 */
import { test } from 'node:test'
import assert from 'node:assert/strict'

// vue 装在 ui-src/node_modules，dialog.js 从 ui-src/src/ 解析得到
const { dlg, confirm, closeModal, _dlgConfirm, focusHooks } = await import('../ui-src/src/dialog.js')

async function run(cb) {
  confirm({ title: 't', body: 'b', onConfirm: cb })
  assert.equal(dlg.open, true)
  await _dlgConfirm()
  return { open: dlg.open, error: dlg.error, busy: dlg.busy }
}

test('onConfirm 正常返回 → 关框、无错误', async () => {
  const r = await run(async () => {})
  assert.equal(r.open, false); assert.equal(r.error, ''); assert.equal(r.busy, false)
})

test('onConfirm 返回 false → 留框、显示错误', async () => {
  const r = await run(async () => false)
  assert.equal(r.open, true, '失败必须留框'); assert.ok(r.error); assert.equal(r.busy, false)
})

test('onConfirm 抛出 → 留框、错误为异常消息', async () => {
  const r = await run(async () => { throw new Error('socket 拒绝') })
  assert.equal(r.open, true); assert.equal(r.error, 'socket 拒绝'); assert.equal(r.busy, false)
})

test('busy 在 onConfirm 期间为 true，结束后复位（防双击）', async () => {
  let seen = null
  const r = await run(async () => { seen = dlg.busy; return undefined })
  assert.equal(seen, true); assert.equal(r.busy, false)
})

test('返回 0 / null / "" 等假值不等于 false：仍关框', async () => {
  for (const v of [0, null, undefined, '']) {
    const r = await run(async () => v)
    assert.equal(r.open, false, String(v))
  }
})

test('closeModal 清空 error；再次打开不残留上次错误', async () => {
  await run(async () => false)
  assert.ok(dlg.error)
  closeModal()
  assert.equal(dlg.error, '')
  const r = await run(async () => {})
  assert.equal(r.error, '')
})

test('返回 false 时 onConfirm 自己不 toast 也能看到默认错误文案', async () => {
  const r = await run(async () => false)
  assert.match(r.error, /操作失败/)
})

test('无 onConfirm（纯 modal）：_dlgConfirm 直接关框', async () => {
  confirm({ title: 't', body: 'b' })
  dlg._onConfirm = null
  await _dlgConfirm()
  assert.equal(dlg.open, false)
})

test('焦点：打开时记录、关框时恢复；失败留框不恢复焦点（用户还要看错误）', async () => {
  let got = null, restored = []
  focusHooks.get = () => 'BTN'
  focusHooks.restore = (el) => restored.push(el)
  try {
    await run(async () => {})
    assert.equal(got, null); assert.deepEqual(restored, ['BTN'])
    restored.length = 0
    await run(async () => false)
    assert.deepEqual(restored, [], '留框时不能把焦点拉回背后的按钮')
    closeModal(); assert.deepEqual(restored, ['BTN'])
  } finally { focusHooks.get = () => null; focusHooks.restore = () => {} }
})
