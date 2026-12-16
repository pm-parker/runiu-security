/* U1 列表加载原语回归：刷新失败保留数据 / 首载失败可重试 / 旧回包不覆盖新结果。
   运行：cd ui-src && node --test ../tests/useList.test.mjs   （CI 同命令） */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { useList, sameItems } from '../ui-src/src/useList.js'

const ok = (items, total = items.length) => ({ ok: true, data: { items, total } })
const bad = (msg = 'boom') => ({ ok: false, error: { message: msg } })

test('首载成功：loading=false, items 就位, total 取 data.total', async () => {
  const l = useList(async () => ok([{ id: 1 }], 42))
  assert.equal(l.loading, true)
  await l.load()
  assert.equal(l.loading, false); assert.deepEqual(l.items, [{ id: 1 }]); assert.equal(l.total, 42)
  assert.equal(l.err, ''); assert.equal(l.refreshFailed, ''); assert.equal(l.hasData, true)
})

test('首载失败：err 有值、items 空、refreshFailed 空 → 模板走 Empty+重试', async () => {
  const l = useList(async () => bad('socket 拒绝'))
  const r = await l.load()
  assert.equal(r.ok, false)
  assert.equal(l.loading, false); assert.equal(l.err, 'socket 拒绝'); assert.equal(l.refreshFailed, '')
  assert.deepEqual(l.items, []); assert.equal(l.hasData, false)
})

test('首载失败后重试成功：err 清空、items 就位', async () => {
  let n = 0
  const l = useList(async () => (++n === 1 ? bad() : ok([{ id: 7 }])))
  await l.load(); await l.load()
  assert.equal(l.err, ''); assert.deepEqual(l.items, [{ id: 7 }])
})

test('有数据后刷新失败：items/err 不动，refreshFailed=msg（表格/勾选/滚动保留）', async () => {
  let n = 0
  const l = useList(async () => (++n === 1 ? ok([{ id: 1 }, { id: 2 }]) : bad('网关 502')))
  await l.load()
  const before = l.items
  await l.load()
  assert.equal(l.items, before, 'items 引用必须不变（否则勾选/滚动会被重置）')
  assert.equal(l.refreshFailed, '网关 502'); assert.equal(l.err, ''); assert.equal(l.hasData, true)
})

test('刷新失败后再成功：refreshFailed 清空', async () => {
  let n = 0
  const l = useList(async () => (++n === 2 ? bad() : ok([{ id: 1 }])))
  await l.load(); await l.load(); assert.equal(l.refreshFailed, 'boom')
  await l.load(); assert.equal(l.refreshFailed, '')
})

test('旧回包不覆盖新结果：先发出、后返回的请求回包被丢弃（恢复隔离文件后的列表不被 onPoll 旧回包推翻）', async () => {
  const pend = {}
  const l = useList(() => new Promise((res) => { pend[l.items.length] = res }))   // 用 items.length 占位区分，下面手动 resolve
  // 手动构造：两次请求，第二次先回
  let k = 0
  const l2 = useList(() => new Promise((res) => { pend[++k] = res }))
  const p1 = l2.load()   // seq=1
  const p2 = l2.load()   // seq=2（处置后刷新）
  pend[2](ok([{ id: 'new' }]))   // 新请求先返回
  await p2
  assert.deepEqual(l2.items, [{ id: 'new' }])
  pend[1](ok([{ id: 'old' }]))   // 旧请求后返回 → 必须被丢弃
  await p1
  assert.deepEqual(l2.items, [{ id: 'new' }], '旧回包不得覆盖新列表')
})

test('旧回包是失败也不能把新成功结果标成 refreshFailed', async () => {
  const pend = {}
  let k = 0
  const l = useList(() => new Promise((res) => { pend[++k] = res }))
  const p1 = l.load(); const p2 = l.load()
  pend[2](ok([{ id: 'new' }])); await p2
  pend[1](bad('超时')); await p1
  assert.equal(l.refreshFailed, ''); assert.equal(l.err, '')
  assert.deepEqual(l.items, [{ id: 'new' }])
})

test('内容不变时 items 引用不变；内容变化时替换', async () => {
  let items = [{ id: 1, s: 'a' }]
  const l = useList(async () => ok(items))
  await l.load(); const a = l.items
  await l.load(); assert.equal(l.items, a, '同内容不替换')
  items = [{ id: 1, s: 'b' }]
  await l.load(); assert.notEqual(l.items, a, '内容变化必须替换')
  assert.equal(l.items[0].s, 'b')
})

test('fetcher 抛异常等同于失败，不炸页面', async () => {
  let n = 0
  const l = useList(async () => { if (++n === 1) return ok([{ id: 1 }]); throw new Error('网络断了') })
  await l.load(); await l.load()
  assert.equal(l.refreshFailed, '网络断了'); assert.deepEqual(l.items, [{ id: 1 }])
})

test('map 可定制（如排序）', async () => {
  const l = useList(async () => ok([{ id: 1, t: 'b' }, { id: 2, t: 'a' }]), { map: (d) => [...d.items].sort((x, y) => x.t.localeCompare(y.t)) })
  await l.load()
  assert.deepEqual(l.items.map((x) => x.id), [2, 1])
})

test('sameItems：长度/内容/顺序任一不同即 false', () => {
  assert.equal(sameItems([{ a: 1 }], [{ a: 1 }]), true)
  assert.equal(sameItems([{ a: 1 }], [{ a: 2 }]), false)
  assert.equal(sameItems([{ a: 1 }], [{ a: 1 }, { a: 1 }]), false)
  assert.equal(sameItems([{ a: 1 }, { a: 2 }], [{ a: 2 }, { a: 1 }]), false)
  assert.equal(sameItems(null, []), false)
  assert.equal(sameItems([], []), true)
})
