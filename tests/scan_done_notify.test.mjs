import test from 'node:test'
import assert from 'node:assert/strict'

/* 扫描终态通知链：outcomeOf 四态分类 + store.tasks（active 别名 / last 快照）+ sticky toast（key 替换、不自动消失） */
const { outcomeOf, OUTCOME_LABEL } = await import('../ui-src/src/scanOutcome.js')

globalThis.location = { pathname: '/app/review/' }
const core = await import('../ui-src/src/core.js')
globalThis.document = { hidden: false, activeElement: null }
const response = (data, status = 200) => ({ ok: status < 400, status, json: async () => data })

test('outcomeOf：failed / stopped±error / infected / clean，非终态 null', () => {
  assert.equal(outcomeOf(null), null)
  assert.equal(outcomeOf({ state: 'running' }), null)
  assert.equal(outcomeOf({ state: 'paused' }), null)
  assert.equal(outcomeOf({ state: 'failed', error: 'x' }), 'failed')
  assert.equal(outcomeOf({ state: 'stopped', error: 'engine crashed' }), 'failed', '停止但带 error = 异常中止 → failed')
  assert.equal(outcomeOf({ state: 'stopped', detectedFiles: 3 }), 'stopped', '用户主动停止，即使有检出也是 stopped（不是感染完成态）')
  assert.equal(outcomeOf({ state: 'completed', detectedFiles: 0 }), 'clean')
  assert.equal(outcomeOf({ state: 'completed', detectedFiles: '2' }), 'infected', '按检出文件数，不按引擎计数')
  assert.equal(outcomeOf({ state: 'completed', detectedFiles: undefined }), 'clean')
  for (const k of ['clean', 'infected', 'stopped', 'failed']) assert.ok(OUTCOME_LABEL[k])
})

test('store.active 是 tasks.current 的只读别名；终态写 tasks.last 再清 current；seen 不变', async t => {
  let tick
  t.mock.method(globalThis, 'setInterval', cb => { tick = cb; return 1 })
  t.mock.method(globalThis, 'clearInterval', () => {})
  t.mock.method(globalThis, 'fetch', async (url) => {
    if (url.endsWith('/overview')) return response({ activeScanId: 'T1' })
    return response({ id: 'T1', state: 'running', detectedFiles: 0 })
  })
  t.after(() => core.stopPoll())
  assert.equal(core.store.active, null)
  assert.equal(core.store.active, core.store.tasks.current, '别名同一引用')
  assert.throws(() => { core.store.active = {} }, TypeError, 'getter 无 setter：旧代码若赋值会立刻抛错暴露，而不是静默失效')
  await core.bootstrap(); await tick()
  assert.equal(core.store.active?.id, 'T1')
  assert.equal(core.store.tasks.last, null)
  // 第二轮：/scans/T1 返回终态（overview 仍报 activeScanId=T1，这样终态必须由 readScan 而非 overview 判定）
  t.mock.method(globalThis, 'fetch', async (url) => url.endsWith('/overview') ? response({ activeScanId: 'T1' }) : response({ id: 'T1', state: 'completed', detectedFiles: 1 }))
  await tick()
  await new Promise(resolve => setImmediate(resolve))  // tick 内 onPoll 订阅的 readScan 是 void 异步，等它落地
  assert.equal(core.store.active, null, '终态后活动任务清空')
  assert.equal(core.store.tasks.last?.id, 'T1', '终态快照留在 last')
  assert.equal(outcomeOf(core.store.tasks.last), 'infected')
  assert.deepEqual(core.store.tasks.seen, [], 'seen 由 ScanTask 维护，core 不写')
})

test('toast sticky：不设自动消失定时器；同 key 只保留最新；dismissToastKey 按 key 清', t => {
  const timers = []
  t.mock.method(globalThis, 'setTimeout', (fn) => { timers.push(fn); return timers.length })
  core.toast('普通', 'info')
  core.toast('A 完成', 'success', { sticky: true, key: 'scan-done', action: { label: '查看', onClick() {} } })
  core.toast('B 完成', 'danger', { sticky: true, key: 'scan-done' })
  const list = core.useToasts().value
  assert.equal(list.length, 2, '普通 1 条 + sticky 1 条（同 key 替换）')
  assert.equal(list.filter(x => x.key === 'scan-done').length, 1)
  assert.equal(list.find(x => x.key === 'scan-done').text, 'B 完成')
  assert.equal(timers.length, 1, '只有非 sticky 的那条设了自动消失')
  core.dismissToastKey('scan-done')
  assert.equal(core.useToasts().value.some(x => x.key === 'scan-done'), false)
  assert.equal(core.useToasts().value.length, 1, '普通 toast 不受影响')
})
