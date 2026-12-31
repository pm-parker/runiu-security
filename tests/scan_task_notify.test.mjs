import { tr, isEnglish } from '../ui-src/src/i18n/index.js'
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'
import { createRequire } from 'node:module'
const vue = createRequire(new URL('../ui-src/package.json', import.meta.url))('vue')
const { outcomeOf, outcomeToast, TOAST_KEY } = await import('../ui-src/src/scanOutcome.js')

/* 剥掉 import（含多行 `import {\n a,\n b\n} from '…'`）与 `export `，让 <script setup> 能在 vm 沙箱里当普通脚本跑 */
const strip = (src) => src.match(/<script setup>([\s\S]*?)<\/script>/)[1].replace(/^import [\s\S]*?from\s+['"][^'"]+['"];?[ \t]*$/gm, '').replace(/^import ['"][^'"]+['"];?[ \t]*$/gm, '').replace(/^export /gm, '')
const taskSrc = strip(readFileSync(new URL('../ui-src/src/pages/ScanTask.vue', import.meta.url), 'utf8'))
/* core.js 顶层触碰 document（focusHooks / tick），node 下不能整模块 import；只切出 watchScanOutcome 函数体在 stub 下执行。 */
const coreSrc = readFileSync(new URL('../ui-src/src/core.js', import.meta.url), 'utf8')
/* 切出整个 watchScanOutcome 函数（花括号配平，忽略字符串/模板/注释里的括号） */
function sliceFn(src, head) {
  const start = src.indexOf(head); if (start < 0) throw new Error('not found: ' + head)
  // 跳过参数列表 ( … )（内部可能嵌套 () => 默认值），再从函数体第一个 { 开始配平
  let i = src.indexOf('(', start), paren = 0, q = null
  for (; i < src.length; i++) { const c = src[i]; if (c === '(') paren++; else if (c === ')' && --paren === 0) break }
  i = src.indexOf('{', i); let depth = 0
  for (; i < src.length; i++) {
    const c = src[i], n = src[i + 1]
    if (q) { if (c === '\\') i++; else if (c === q) q = null; continue }
    if (c === '/' && n === '/') { i = src.indexOf('\n', i); continue }
    if (c === '/' && n === '*') { i = src.indexOf('*/', i) + 1; continue }
    if (c === "'" || c === '"' || c === '`') { q = c; continue }
    if (c === '{') depth++
    else if (c === '}' && --depth === 0) return src.slice(start, i + 1)
  }
  throw new Error('unbalanced')
}
const watchFnSrc = sliceFn(coreSrc, 'export function watchScanOutcome').replace(/^export /gm, '')

/* 用最小 stub 执行 <script setup>：只验证终态通知分流（本页弹窗 vs 跨页 sticky toast）与 seen 去重，不挂 DOM。
   store 是手写 reactive；watch 是 Vue 真 watch（effectScope 收集，便于 stop）。 */
function stubs({ last = null, current = null, route = { view: 'scan', param: '42' }, get } = {}) {
  const calls = { modal: [], toast: [], goto: [], dismissKey: 0 }
  const store = vue.reactive({ ready: true, overview: { clamav: true }, tasks: { current, last, seen: [] } })
  const scope = vue.effectScope()
  const core = {
    store, hasEngine: vue.computed(() => true), num: (n) => String(n ?? 0), fmt: String, fmtDur: () => '1s', MODE_LABEL: { quick: '快速扫描', file: '单文件扫描' }, SCAN_STATE_LABEL: { completed: '已完成', stopped: '已停止', failed: '失败', running: '进行中' },
    ENGINE_LABEL: {}, SOURCE_LABEL: {}, DISPOSITION_LABEL: {},
    scanTerminal: outcomeOf ? (s) => !s || ['completed', 'stopped', 'failed'].includes(s.state) : null, refreshActive: async () => {}, onPoll: () => {}, startedScan: () => {}, scanCommandText: () => '', scanControl: () => {}, scanControlHint: () => '',
    modal: (o) => calls.modal.push(o), closeModal: () => { calls.modal.push('close') },
    // #97：ScanTask 改用 core.js 的 dlg（reactive 对象，open/_onConfirm/confirmLabel 被 watch）；SSR 测试里给最小 reactive stub
    dlg: vue.reactive({ open: false, _onConfirm: null, _dlgConfirm: null, confirmLabel: '', error: '', busy: false }),
    toast: (t, tone, opts) => calls.toast.push({ t, tone, opts }), dismissToastKey: () => { calls.dismissKey++ },
    esc: (s) => String(s ?? ''), icon: () => '',
  }
  const api = { get: get || (async () => ({ ok: true, data: { id: '42', state: 'running', detectedFiles: 0 } })), post: async () => ({ ok: false }) }
  const useList = () => ({ items: [], loading: false, err: '', refreshFailed: '', load: async () => {} })
  const router = { goto: (...a) => calls.goto.push(a), useRoute: () => vue.readonly(route) }
  const onMountedFns = []
  const vueShim = { ...vue, defineProps: () => ({ id: route.param }), defineEmits: () => () => {}, defineExpose: () => {}, onMounted: (fn) => onMountedFns.push(fn), onBeforeUnmount: () => {}, nextTick: (fn) => fn ? fn() : Promise.resolve() }
  const run = (src, exported) => scope.run(() => runInNewContext(src + `\n;\n;(${exported})`, { tr, isEnglish, ...vueShim, URLSearchParams, console, ...core, ...api, ...router, outcomeOf, outcomeToast, TOAST_KEY, coverageNotice: () => '', progressOf: (t) => t?.progressPercent ?? null, OUTCOME_LABEL: {}, useList, Ic: {}, Badge: {}, Empty: {}, PageHome: {}, ROUTES: {}, BRAND: 'x' }))
  return { calls, store, scope, api, route, onMountedFns, run, async flush() { await new Promise((r) => setImmediate(r)) } }
}

test('ScanTask：活动任务终态到达本页 → 页内 outcome 更新（不自动弹窗），点「查看报告」弹 modal；不发 toast', async () => {
  const s = stubs()
  const { showResult, task, outcome } = s.run(taskSrc, '{ showResult, task, outcome }')
  s.onMountedFns.forEach((fn) => fn())
  await s.flush()
  s.store.tasks.last = { id: '42', state: 'completed', detectedFiles: 0, scannedFiles: 5, skippedFiles: 1, mode: 'file', targetPath: '/x/a.exe' }
  await s.flush()
  // #97：终态到达本页不再自动弹 modal，改为页内状态呈现（outcome 响应式渲染）；用户点「查看报告」才弹四档 modal
  assert.equal(s.calls.modal.length, 0, '#97 终态到达不自动弹窗')
  assert.equal(outcome.value, 'clean', '页内 outcome 落到 clean')
  assert.ok(s.calls.dismissKey >= 1, '本页终态到达即清跨页 toast（避免与页内结果重复）')
  showResult(task.value)   // 「查看报告」按钮 @click="showResult(task)"；模板自动解包 task ref
  assert.equal(s.calls.modal.length, 1)
  assert.equal(s.calls.modal[0].title, '已检查部分未发现威胁')
  assert.match(s.calls.modal[0].body, /已处理 <b>5<\/b> 个文件（跳过 1）/)
  assert.equal(s.calls.modal[0].closeLabel, '返回')
  assert.equal(s.calls.modal[0].actions[0].primary, true)
  assert.equal(s.calls.toast.length, 0, '本页不 toast')
  assert.deepEqual(s.store.tasks.seen, ['42'])
  assert.ok(s.calls.dismissKey >= 1, '进本页时清掉跨页 toast')
  s.store.tasks.last = { id: '42', state: 'completed', detectedFiles: 0 }
  await s.flush()
  assert.equal(s.calls.modal.length, 1, 'seen 去重')
  s.scope.stop()
})

test('ScanTask：本页弹窗不等「停止」确认框空闲（已无 whenDialogIdle 依赖）', () => {
  assert.doesNotMatch(taskSrc, /whenDialogIdle/)
})

test('watchScanOutcome（App 常驻）：别页任务终态 → sticky toast（key=scan-done，带「查看」跳转），不弹窗；seen 去重', async () => {
  const s = stubs({ route: { view: 'home', param: '' } })
  s.run(watchFnSrc, 'watchScanOutcome({ isTaskPage: () => false, navigate: goto })')
  await s.flush()
  s.store.tasks.last = { id: '43', state: 'completed', detectedFiles: 2, mode: 'quick' }
  await s.flush()
  assert.equal(s.calls.modal.length, 0)
  assert.equal(s.calls.toast.length, 1)
  const t = s.calls.toast[0]
  assert.equal(t.t, '快速扫描完成，发现 2 个威胁')
  assert.equal(t.tone, 'danger')
  assert.equal(t.opts.sticky, true)
  assert.equal(t.opts.key, TOAST_KEY)
  assert.equal(t.opts.action.label, '查看')
  t.opts.action.onClick()
  assert.equal(JSON.stringify(s.calls.goto), JSON.stringify([['scan', '43', {}]]))
  assert.ok(s.calls.dismissKey >= 1, '点「查看」同时清掉 toast')
  s.store.tasks.last = { id: '43', state: 'completed', detectedFiles: 2 }
  await s.flush()
  assert.equal(s.calls.toast.length, 1, 'seen 去重')
  s.store.tasks.last = { id: '44', state: 'stopped', mode: 'quick' }
  await s.flush()
  assert.equal(s.calls.toast.at(-1).t, '快速扫描已停止', '新任务终态替换旧 toast')
  s.scope.stop()
})

test('watchScanOutcome：本页任务终态不在 App 层处理（交给 ScanTask 弹窗）', async () => {
  const s = stubs({ route: { view: 'scan', param: '42' } })
  s.run(watchFnSrc, 'watchScanOutcome({ isTaskPage: (key) => key === "42", navigate: goto })')
  await s.flush()
  s.store.tasks.last = { id: '42', state: 'completed', detectedFiles: 0 }
  await s.flush()
  assert.equal(s.calls.toast.length, 0)
  assert.deepEqual(s.store.tasks.seen, [], 'App 不抢标 seen，ScanTask 自己标')
  s.scope.stop()
})

test('ScanTask：直接打开已完成任务（历史/刷新）只标 seen、清 toast，不弹窗', async () => {
  const done = async () => ({ ok: true, data: { id: '7', state: 'stopped', detectedFiles: 0, scannedFiles: 3 } })
  const s = stubs({ get: done, route: { view: 'scan', param: '7' } })
  s.store.tasks.last = { id: '7', state: 'stopped', detectedFiles: 0 }   // 跨页 toast 已由 App 发出，本任务即 last → 挂载即清
  s.run(taskSrc, '0')
  s.onMountedFns.forEach((fn) => fn())  // 直接打开页面：onMounted 跑 load()
  await s.flush()
  await s.flush()
  assert.equal(s.calls.modal.length, 0)
  assert.deepEqual(s.store.tasks.seen, ['7'], '打开已终态任务只标 seen')
  assert.ok(s.calls.dismissKey >= 1, '挂载时清掉跨页 toast')
  s.store.tasks.last = { id: '8', state: 'stopped', detectedFiles: 0 }   // 之后别的任务终态到达
  await s.flush()
  assert.equal(s.calls.modal.length, 0, '之后别的任务终态到达也不弹')
  s.scope.stop()
})

test('ScanTask 四档文案：infected 列前 5 条 + 处置入口；stopped / failed 标题与按钮', async () => {
  const s = stubs()
  const { showResult, task } = s.run(taskSrc, '{ showResult, task }')
  s.onMountedFns.forEach((fn) => fn())
  await s.flush()
  task.value = { id: '42', state: 'completed', detectedFiles: 7, scannedFiles: 10, skippedFiles: 0, mode: 'quick' }   // 四档文案按 task.value 渲染（detections/openCount 引用 task）
  await s.flush()
  showResult(task.value)
  assert.equal(s.calls.modal.at(-1).title, '发现 7 个威胁')
  assert.match(s.calls.modal.at(-1).body, /以及另外 7 个，见威胁记录/, '列表未到时仍按总数提示余量')
  showResult({ id: '42', state: 'stopped', detectedFiles: 1, scannedFiles: 4, skippedFiles: 0 })
  assert.equal(s.calls.modal.at(-1).title, '扫描已停止')
  showResult({ id: '42', state: 'stopped', error: 'boom', scannedFiles: 0, skippedFiles: 0 })
  assert.equal(s.calls.modal.at(-1).title, '扫描失败', 'stopped+error 归 failed 档')
  assert.match(s.calls.modal.at(-1).body, /boom/)
  assert.ok(s.calls.modal.at(-1).actions.some((a) => a.label === '重新扫描' && a.primary))
  showResult({ id: '42', state: 'failed', error: 'disk', scannedFiles: 0, skippedFiles: 0 })
  assert.equal(s.calls.modal.at(-1).title, '扫描失败')
  assert.equal(s.calls.toast.length, 0)
  s.scope.stop()
})
