import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'
import { createRequire } from 'node:module'
const vue = createRequire(new URL('../ui-src/package.json', import.meta.url))('vue')
const src = readFileSync(new URL('../ui-src/src/pages/ScanTask.vue', import.meta.url), 'utf8')
const script = src.match(/<script setup>([\s\S]*?)<\/script>/)[1].replace(/^import .*$/gm, '').replace(/^export /gm, '')

/* 用最小 stub 执行 ScanTask.vue 的 <script setup>：只验证终态通知分流（弹窗 vs sticky toast）与 seen 去重，
   不挂 DOM。store 是手写 reactive，watch 是 Vue 真 watch（需要 scope 收集）。 */
function setup(propsId, { last = null, current = null, get } = {}) {
  const calls = { modal: [], toast: [], goto: [], dismiss: 0 }
  const store = vue.reactive({ ready: true, overview: { clamav: true }, tasks: { current, last, seen: [] } })
  const scope = vue.effectScope()
  const outcomeOf = (s) => !s ? null : s.state === 'failed' ? 'failed' : s.state === 'stopped' ? (s.error ? 'failed' : 'stopped') : s.state !== 'completed' ? null : (s.detectedFiles > 0 ? 'infected' : 'clean')
  const scanOutcome = { outcomeOf, OUTCOME_LABEL: { clean: '未发现威胁', infected: '发现威胁', stopped: '已停止', failed: '失败' }, coverageNotice: () => '', progressOf: (t) => t?.progressPercent ?? null }
  const core = {
    store, hasEngine: vue.computed(() => true), num: (n) => String(n ?? 0), fmt: String, fmtDur: () => '1s', MODE_LABEL: { quick: '快速扫描', file: '单文件扫描' }, SCAN_STATE_LABEL: { completed: '已完成', stopped: '已停止', failed: '失败', running: '进行中' },
    ENGINE_LABEL: {}, SOURCE_LABEL: {}, DISPOSITION_LABEL: {},
    scanTerminal: (s) => !s || ['completed', 'stopped', 'failed'].includes(s.state), refreshActive: async () => {}, onPoll: () => {}, startedScan: () => {}, scanCommandText: () => '', scanControl: () => {}, scanControlHint: () => '',
    modal: (o) => calls.modal.push(o), closeModal: () => { calls.modal.push('close') }, toast: (t, tone, opts) => calls.toast.push({ t, tone, opts }), dismissToastKey: () => { calls.dismiss++ }, esc: (s) => String(s ?? ''),
  }
  const api = { get: get || (async () => ({ ok: true, data: { id: propsId, state: 'running', detectedFiles: 0 } })), post: async () => ({ ok: false }) }
  const useList = () => ({ items: [], loading: false, err: '', refreshFailed: '', load: async () => {} })
  const router = { goto: (...a) => calls.goto.push(a) }
  const dialog = { whenDialogIdle: () => Promise.resolve() }
  const exposed = {}
  const onMountedFns = []
  const vueShim = { ...vue, defineProps: () => ({ id: propsId }), defineEmits: () => () => {}, defineExpose: (o) => Object.assign(exposed, o), onMounted: (fn) => onMountedFns.push(fn), onBeforeUnmount: () => {}, nextTick: (fn) => fn ? fn() : Promise.resolve() }
  const scopeRun = scope.run(() => runInNewContext(script + '\n;({ showResult, rescan, task, detections })', { ...vueShim, URLSearchParams, console, ...core, ...api, ...scanOutcome, useList, goto: router.goto, whenDialogIdle: dialog.whenDialogIdle, Ic: {}, Badge: {}, Empty: {}, props: { id: propsId } }))
  onMountedFns.forEach((fn) => fn())
  return { calls, store, scope, api, ...scopeRun, async flush() { await new Promise((r) => setImmediate(r)) } }
}

test('活动任务终态到达本页：弹结果 modal（不重复弹），不发 toast', async () => {
  const s = setup('42')
  await s.flush()
  s.store.tasks.last = { id: '42', state: 'completed', detectedFiles: 0, scannedFiles: 5, skippedFiles: 1, mode: 'file', targetPath: '/x/a.exe' }
  await s.flush()
  assert.equal(s.calls.modal.length, 1)
  assert.equal(s.calls.modal[0].title, '未发现威胁')
  assert.match(s.calls.modal[0].body, /已处理 <b>5<\/b> 个文件（跳过 1）/)
  assert.equal(s.calls.modal[0].closeLabel, null, 'clean 档不渲染默认「关闭」，只有主按钮')
  assert.equal(s.calls.modal[0].actions[0].primary, true)
  assert.equal(s.calls.toast.length, 0, '本页不 toast')
  assert.deepEqual(s.store.tasks.seen, ['42'])
  // 同一任务重复到达：seen 拦截
  s.store.tasks.last = { id: '42', state: 'completed', detectedFiles: 0 }
  await s.flush()
  assert.equal(s.calls.modal.length, 1, 'seen 去重')
  s.scope.stop()
})

test('别页任务终态：sticky toast（key=scan-done，带「查看」跳转），不弹窗', async () => {
  const s = setup('42')
  await s.flush()
  s.store.tasks.last = { id: '43', state: 'completed', detectedFiles: 2, mode: 'quick' }
  await s.flush()
  assert.equal(s.calls.modal.length, 0)
  assert.equal(s.calls.toast.length, 1)
  const t = s.calls.toast[0]
  assert.equal(t.t, '快速扫描完成，发现 2 个威胁')
  assert.equal(t.tone, 'danger')
  assert.equal(t.opts.sticky, true)
  assert.equal(t.opts.key, 'scan-done')
  assert.equal(t.opts.action.label, '查看')
  t.opts.action.onClick()
  assert.equal(JSON.stringify(s.calls.goto), JSON.stringify([['scan', '43', {}]]))
  assert.ok(s.calls.dismiss >= 1, '点「查看」同时清掉 toast')
  s.scope.stop()
})

test('直接打开已完成任务（历史/刷新）：只标 seen、清 toast，不弹窗', async () => {
  const done = async () => ({ ok: true, data: { id: '7', state: 'stopped', detectedFiles: 0, scannedFiles: 3 } })
  const s = setup('7', { get: done })
  await s.flush()
  assert.equal(s.calls.modal.length, 0)
  assert.deepEqual(s.store.tasks.seen, ['7'], '打开已终态任务只标 seen')
  assert.ok(s.calls.dismiss >= 1, '并清掉可能的跨页 toast')
  // 之后 store.tasks.last 变成它（别的路径触达）也不弹
  s.store.tasks.last = { id: '7', state: 'stopped', detectedFiles: 0 }
  await s.flush()
  assert.equal(s.calls.modal.length, 0)
  s.scope.stop()
})

test('四档文案：infected 列前 5 条 + 处置入口；stopped / failed 标题与按钮', async () => {
  const s = setup('42')
  await s.flush()
  const show = s.showResult
  show({ id: '42', state: 'completed', detectedFiles: 7, scannedFiles: 10, skippedFiles: 0, mode: 'quick' })
  assert.equal(s.calls.modal.at(-1).title, '发现 7 个威胁')
  assert.match(s.calls.modal.at(-1).body, /以及另外 7 个，见威胁记录/, '列表未到时仍按总数提示余量')
  show({ id: '42', state: 'stopped', detectedFiles: 1, scannedFiles: 4, skippedFiles: 0 })
  assert.equal(s.calls.modal.at(-1).title, '扫描已停止')
  show({ id: '42', state: 'stopped', error: 'boom', scannedFiles: 0, skippedFiles: 0 })
  assert.equal(s.calls.modal.at(-1).title, '扫描失败', 'stopped+error 归 failed 档')
  assert.match(s.calls.modal.at(-1).body, /boom/)
  assert.ok(s.calls.modal.at(-1).actions.some((a) => a.label === '重新扫描' && a.primary))
  show({ id: '42', state: 'failed', error: 'disk', scannedFiles: 0, skippedFiles: 0 })
  assert.equal(s.calls.modal.at(-1).title, '扫描失败')
  assert.equal(s.calls.toast.length, 0)
  s.scope.stop()
})
