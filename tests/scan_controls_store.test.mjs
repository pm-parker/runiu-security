import test from 'node:test'
import assert from 'node:assert/strict'

globalThis.location = { pathname: '/app/review/' }
const core = await import('../ui-src/src/core.js')
globalThis.document = { hidden: false, activeElement: null }
const response = (data, status = 200) => ({ ok: status < 400, status, json: async () => data })
const turn = () => new Promise(resolve => setImmediate(resolve))
function deferred() {
  let resolve
  const promise = new Promise(r => { resolve = r })
  return { promise, resolve }
}

test('bootstrap retries; superseded detail cannot replace B; slow GET does not hold native dialog state', async t => {
  let tick, tries = 0, id = 'A', a = deferred(), b = deferred(), post = deferred()
  const calls = []
  t.mock.method(globalThis, 'setInterval', cb => { tick = cb; return 1 })
  t.mock.method(globalThis, 'clearInterval', () => {})
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    calls.push([options?.method || 'GET', url])
    if (url.endsWith('/overview')) return ++tries === 1 ? response({}, 503) : response({ activeScanId: id })
    if (url.endsWith('/actions')) return post.promise
    if (url.includes('/scans?')) return response({ items: [], nextCursor: null })   // bootstrap 并行预取：立即回，不进 A/B 延迟池
    return url.endsWith('/A') ? a.promise : b.promise
  })
  t.after(() => { core.closeModal(); core.stopPoll() })
  assert.equal(await core.bootstrap(), false)
  assert.ok(tick); await tick(); assert.equal(core.store.ready, true)
  id = 'B'; await tick(); b.resolve(response({ id, state: 'running' })); await turn()
  a.resolve(response({ id: 'A', state: 'paused' })); await turn()
  assert.equal(core.store.active.id, 'B')
  b = deferred(); core.scanControl(core.store.active, 'stop')
  const first = core._dlgConfirm(), second = core._dlgConfirm()
  assert.equal(core.scanCommandText(core.store.active), '正在请求停止')
  post.resolve(response({ id: 'B', state: 'running' }, 202)); await Promise.all([first, second])
  assert.equal(core.dlg.open, false); assert.equal(core.scanCommandText(core.store.active), '正在停止')
  assert.deepEqual(calls.filter(([method]) => method === 'POST'), [['POST','/app/review/api/v1/scans/B/actions']])
  b.resolve(response({ id: 'B', state: 'stopped' })); await turn(); assert.equal(core.store.active, null)
})
