import test from 'node:test'
import assert from 'node:assert/strict'
import { createScanControls } from '../ui-src/src/scanControls.js'

function deferred() {
  let resolve
  const promise = new Promise(r => { resolve = r })
  return { promise, resolve }
}
function fixture() {
  const scan = { id: 'A', state: 'running' }, calls = [], reads = [], text = new Map()
  const receipt = deferred(), detail = deferred()
  const controls = createScanControls({ current: () => scan,
    post: (...args) => { calls.push(args); return receipt.promise },
    read: id => { reads.push(id); return detail.promise },
    publish: (id, t) => text.set(id, t),
  })
  return { scan, calls, reads, text, receipt, detail, ...controls }
}
test('shared pause: one POST; 202 is not paused, late running does not unlock', async () => {
  const f = fixture(), a = f.send('A', 'pause')
  assert.equal(f.text.get('A'), '正在请求暂停')
  assert.equal(f.send('A', 'pause'), a)
  await assert.rejects(f.send('A', 'stop'), /等待/)
  f.receipt.resolve({ ok: true }); await a
  assert.deepEqual(f.reads, ['A']); assert.equal(f.text.get('A'), '正在暂停')
  f.observe(f.scan); assert.equal(f.send('A', 'pause'), a)
  assert.deepEqual(f.calls, [['A', 'pause']])
  f.observe({ id: 'A', state: 'paused' }); assert.equal(f.text.get('A'), '')
})
test('202 stop resolves confirmation with GET still pending', async () => {
  const f = fixture(), action = f.send('A', 'stop')
  f.receipt.resolve({ ok: true }); await action
  assert.equal(f.text.get('A'), '正在停止'); assert.deepEqual(f.reads, ['A'])
})
test('A confirmation after B becomes active never posts to either task', async () => {
  const f = fixture(); f.scan.id = 'B'
  const action = f.send('A', 'stop'); f.detail.resolve({ id: 'A', state: 'completed' }); await action
  assert.deepEqual(f.reads, ['A']); assert.deepEqual(f.calls, [])
})
for (const [code, state, ok] of [['SCAN_TERMINATED','stopped',true],['SCAN_ACTION_REJECTED','running',false],['NETWORK','completed',true]]) {
  test(`${code}: verify original id, ${state}`, async () => {
    const f = fixture(), action = f.send('A','stop')
    f.receipt.resolve({ ok: false, status: code === 'NETWORK' ? undefined : 409, error: { code, message: '服务端原因' } })
    f.detail.resolve({ id: 'A', state })
    if (ok) await action; else await assert.rejects(action, /服务端原因/)
    assert.deepEqual(f.reads,['A']); assert.equal(f.text.get('A'), '')
  })
}
test('terminal 409 naming the original ID dismisses without waiting on a slow detail GET', async () => {
  const f = fixture(), action = f.send('A','stop')
  f.receipt.resolve({ ok: false, status: 409, error: { code: 'SCAN_TERMINATED', fields: { scanId:'A', state:'completed' } } })
  await action
  assert.deepEqual(f.calls,[['A','stop']]); assert.deepEqual(f.reads,['A']); assert.equal(f.text.get('A'),'')
})
test('a 409 about a different ID is not proof that A ended', async () => {
  const f = fixture(), action = f.send('A','stop')
  f.receipt.resolve({ ok: false, status:409, error:{ code:'SCAN_TERMINATED', message:'任务状态不同', fields:{scanId:'B',state:'completed'} } })
  f.detail.resolve({id:'A',state:'running'})
  await assert.rejects(action,/任务状态不同/)
})
test('missing POST receipt: overview switches to B, verify A terminal to dismiss', async () => {
  const f = fixture(), action = f.send('A','stop'); f.scan.id = 'B'; f.detach('A')
  f.detail.resolve({ id: 'A', state: 'completed' }); await action
  assert.deepEqual(f.reads, ['A']); assert.deepEqual(f.calls, [['A','stop']]); assert.equal(f.text.has('B'), false)
})
test('lost pause POST: pendingAction is accepted intent, not final paused state', async () => {
  const f = fixture(), action = f.send('A', 'pause')
  f.receipt.resolve({ ok: false, error: { code: 'NETWORK' } })
  f.detail.resolve({ id: 'A', state: 'running', pendingAction: 'pause' }); await action
  assert.equal(f.text.get('A'), '正在暂停'); assert.equal(f.send('A','pause'), action)
  f.observe({ id: 'A', state: 'paused' }); assert.equal(f.text.get('A'), '')
})
