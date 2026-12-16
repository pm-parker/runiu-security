/* Transport-independent scan command coordinator. Never retarget a captured ID. */
const terminal = new Set(['completed', 'stopped', 'failed'])
const verb = { pause: '暂停', resume: '继续', stop: '停止' }
const arrived = (op, state) => terminal.has(state) || ({ pause: 'paused', resume: 'running', stop: 'stopping' })[op] === state

export function createScanControls({ current, post, read, publish = () => {} }) {
  const pending = new Map()
  function clear(id, entry) {
    if (pending.get(id) !== entry) return
    pending.delete(id)
    publish(id, '')
  }
  function observe(scan) {
    const entry = pending.get(scan?.id)
    if (entry?.op === 'pause' && scan.pendingAction === 'pause') {
      publish(scan.id, '正在暂停')
      entry.resolve()
    }
    if (entry && arrived(entry.op, scan.state)) {
      clear(scan.id, entry)
      entry.resolve()
    }
  }
  function detach(id) {
    const entry = pending.get(id)
    if (!entry) return
    clear(id, entry)
    // Overview can drop A before its POST returns. Verify A itself, never B.
    void read(id).then(s => { if (s?.id === id && arrived(entry.op, s.state)) entry.resolve() }).catch(() => {})
  }
  function send(id, op) {
    const existing = pending.get(id)
    if (existing) return existing.op === op ? existing.result : Promise.reject(new Error('请等待当前操作完成'))
    const scan = current()
    if (!scan || scan.id !== id || terminal.has(scan.state)) {
      return read(id).then(s => { if (!terminal.has(s?.state) || s.id !== id) throw new Error('当前任务已切换，请重新查看') })
    }
    if (arrived(op, scan.state) || scan.state === 'stopping') return Promise.resolve()
    const entry = { op }
    const observed = new Promise(resolve => { entry.resolve = resolve })
    pending.set(id, entry)
    publish(id, '正在请求' + verb[op])
    async function request() {
      const r = await post(id, op)
      if (r.ok) {
        if (pending.get(id) === entry) publish(id, '正在' + verb[op])
        // A 202 acknowledges intent. Don't await detail (including for modal dismissal).
        void read(id).catch(() => {}) // Regular polling continues if this read fails.
        return
      }
      // New servers supply an authoritative terminal receipt for the captured task.
      // A stale/missing ID (including older server versions) still requires a GET for that ID.
      const proof = r.error?.fields
      if (r.status === 409 && r.error?.code === 'SCAN_TERMINATED' && proof?.scanId === id && terminal.has(proof.state)) {
        observe({ id, state: proof.state })
        void read(id).catch(() => {})
        return
      }
      if (r.error?.code === 'NETWORK' || (r.status === 409 && ['SCAN_TERMINATED', 'SCAN_ACTION_REJECTED'].includes(r.error?.code))) {
        const s = await read(id)
        if (s?.id === id && (arrived(op, s.state) || (op === 'pause' && s.pendingAction === op))) {
          if (pending.get(id) === entry) observe(s)
          return
        }
      }
      throw new Error(r.error?.message || '操作失败')
    }
    entry.result = Promise.race([request(), observed]).catch(error => { clear(id, entry); throw error })
    return entry.result
  }
  return { send, observe, detach }
}
