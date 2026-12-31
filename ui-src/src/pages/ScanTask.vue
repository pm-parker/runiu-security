<script setup>
import { tr } from '../i18n/index.js'
import { ref, computed, watch, onMounted, nextTick } from 'vue'
import { store, hasEngine, num, fmt, fmtDur, MODE_LABEL, SCAN_STATE_LABEL, ENGINE_LABEL, dlg, DISPOSITION_LABEL, scanTerminal, refreshActive, onPoll, startedScan, scanCommandText, scanControl, scanControlHint, confirm, modal, closeModal, toast, dismissToastKey, esc } from '../core.js'
import { get, post } from '../api.js'
import { coverageNotice, progressOf, outcomeOf, TOAST_KEY } from '../scanOutcome.js'
import { useList } from '../useList.js'
import { goto } from '../router.js'
import { signatureLabel } from '../detectionDisplay.js'
import Badge from '../components/Badge.vue'
import Empty from '../components/Empty.vue'

const props = defineProps({ id: { type: String, required: true } })
const emit = defineEmits(['back'])

/* 任务本体：进行中任务直接用 store.tasks.current（轮询已在 core 维护），否则自取 */
const task = ref(null), loading = ref(true), notFound = ref(false), loadErr = ref('')
let seq = 0
async function load() {
  const my = ++seq
  const live = store.tasks.current
  if (live && String(live.id) === props.id) { task.value = live; loading.value = false; notFound.value = false; return }
  const r = await get('/scans/' + encodeURIComponent(props.id))
  if (my !== seq) return
  loading.value = false
  if (!r.ok) {
    if (r.error?.code === 'SCAN_NOT_FOUND') notFound.value = true
    else loadErr.value = r.error.message || tr('加载失败', 'Failed to load')
    return
  }
  notFound.value = false; loadErr.value = ''
  task.value = r.data
}
/* 进行中任务：轮询跟随 store；历史任务每轮刷新一次（计数 / coverage 可能在收尾时落库） */
watch(() => store.tasks.current, (v) => { if (v && String(v.id) === props.id) task.value = v })
onPoll(() => { if (!store.tasks.current || String(store.tasks.current.id) !== props.id) void load() })
onMounted(load)

const live = computed(() => task.value && !scanTerminal(task.value) ? task.value : null)
const pct = computed(() => progressOf(task.value))
const outcome = computed(() => outcomeOf(task.value))
const busy = computed(() => scanCommandText(task.value))
const scopeText = (s) => {
  if (!s) return ''
  if (s.mode === 'file') return s.targetPath || (s.resolvedDisplayPaths || [])[0] || tr('单个文件', 'Single file')
  if (s.mode === 'custom') return (s.resolvedDisplayPaths || []).join(tr('、', ', ')) || tr('指定目录', 'Selected folder')
  if (s.mode === 'full') return tr('授权的数据卷', 'Authorized volumes')
  return (s.resolvedDisplayPaths || []).length ? tr('授权目录 · 可执行文件', 'Authorized folders · Executables') : MODE_LABEL[s.mode]
}
const enginesOf = (s) => { const sp = s?.snapshot || {}; const n = [sp.kaspersky && 'Kaspersky', sp.clamav && 'ClamAV', sp.yaraX && 'YARA-X'].filter(Boolean); return n.length ? n.join(' + ') : '—' }
const duration = computed(() => {
  const s = task.value
  if (!s?.startedAt) return null
  const end = s.finishedAt ? Date.parse(s.finishedAt) : (live.value ? Date.now() : null)
  if (!end) return null
  return fmtDur(end - Date.parse(s.startedAt))
})
const statusText = computed(() => {
  const s = task.value
  if (!s) return ''
  if (s.state === 'queued') return tr('排队中', 'Queued')
  if (s.state === 'running') return s.currentFilePath ? tr('进行中', 'Running') : tr('正在枚举文件…', 'Listing files…')
  return SCAN_STATE_LABEL[s.state] || s.state
})

/* 本次检出：按 scanId 过滤，任务进行中也实时出现 */
const detections = useList(() => get('/detections?scanId=' + encodeURIComponent(props.id) + '&limit=50'), { map: (d) => d.items || [] })
onPoll(() => { if (task.value && (live.value || task.value.detectedFiles > 0)) void detections.load() })
onMounted(() => { void detections.load() })
const isOpen = d => ['not_quarantined', 'quarantine_failed'].includes(d.status)
const actionable = computed(() => detections.items.filter(isOpen))
const openCount = computed(() => actionable.value.length)
const checked = ref([])
watch(actionable, items => { checked.value = checked.value.filter(id => items.some(d => d.id === id)) })
function batch(action) {
  const ids = [...checked.value]
  if (!ids.length) return
  const isolate = action === 'quarantine'
  const label = isolate ? tr('隔离', 'Quarantine') : tr('忽略', 'Ignore')
  confirm({
    title: tr(`${label}所选 ${ids.length} 项？`, `${label} selected items (${ids.length})?`), danger: isolate, confirmLabel: tr(`${label}所选`, `${label} selected`),
    body: tr(`<p>仅处理任务 ${esc(props.id)} 本页勾选的文件。</p><p>`, `<p>Only the files selected on this page for task ${esc(props.id)} will be affected.</p><p>`) +
      (isolate ? tr('文件将移入隔离区，原目录不再保留副本，可在隔离区恢复。', 'Files will move to quarantine without leaving copies in their original folders. You can restore them from quarantine.') : tr('文件保持原位，不再提醒，记录保留。', 'Files stay in place. Alerts stop and records are kept.')) + '</p>' +
      '<ul class="sc-review">' + actionable.value.filter(d => ids.includes(d.id)).map(d => '<li>' + esc(d.displayPath || d.fileName) + '</li>').join('') + '</ul>',
    onConfirm: async () => {
      if (!ids.every(id => actionable.value.some(d => d.id === id))) {
        toast(tr('检出列表已变化，请取消后重新选择', 'The detection list changed. Cancel and select again.'), 'warn'); return false
      }
      const r = await post('/detections/actions', { action, ids })
      if (!r.ok) { toast(r.error.message || tr('处置失败', 'Action failed'), 'danger'); return false }
      const failed = r.data.failed?.length || 0
      const done = r.data.succeeded?.length || 0
      const result = tr(`已${label}${done} 项`, isolate ? `Quarantined: ${done}` : `Ignored: ${done}`)
      toast(result + (failed ? tr(`，失败 ${failed} 项`, `. Failed: ${failed}`) : ''), failed ? 'warn' : 'success')
      checked.value = []
      await detections.load(); refreshActive()
    },
  })
}

/* 顶栏任务条 / 历史表的操作按钮在本页同样可用 */
function control(op) { if (live.value) scanControl(live.value, op) }

const panelEl = ref(null)
function focusTask() { panelEl.value?.scrollIntoView({ block: 'start' }); panelEl.value?.focus({ preventScroll: true }) }
defineExpose({ focusTask })

const details = ref(false)
const severity = { high: tr('高危', 'High'), medium: tr('中危', 'Medium'), low: tr('低危', 'Low') }
const notice = computed(() => coverageNotice(task.value))
const summary = computed(() => {
  if (live.value) return busy.value || statusText.value
  if (outcome.value === 'failed') return tr('扫描失败，未完成全部检查。', 'Scan failed. Not all checks were completed.')
  if (outcome.value === 'stopped') return tr('扫描已停止，已保留本次检出记录。', 'Scan stopped. Detections have been saved.')
  if (outcome.value === 'infected') return tr(`扫描完成，检出 ${num(task.value.detectedFiles)} 个威胁文件。`, `Scan complete. Threat files detected: ${num(task.value.detectedFiles)}.`)
  return tr('扫描完成，已检查部分未发现威胁。', 'Scan complete. No threats found in the files checked.')
})
function showResult(scan) {
  const o = outcomeOf(scan)
  const count = `<b>${num(scan.scannedFiles)}</b>`
  const processed = tr(`已处理 ${count} 个文件`, `Files processed: ${count}`) +
    (scan.skippedFiles ? tr(`（跳过 ${num(scan.skippedFiles)}）`, ` (skipped: ${num(scan.skippedFiles)})`) : '')
  const scope = `<div class="scan-kv"><span>${tr('扫描范围', 'Scan scope')}</span><strong>${esc(scopeText(scan))}</strong></div>`
  const dur = duration.value ? `<div class="scan-kv"><span>${tr('耗时', 'Duration')}</span><strong>${esc(duration.value)}</strong></div>` : ''
  const warn = coverageNotice(scan) ? `<p class="ops-note adm-warn"><strong>${tr('注意', 'Note')}</strong> ${esc(coverageNotice(scan))}</p>` : ''
  const back = { label: tr('返回扫描中心', 'Back to Scan Center'), onClick: () => { closeModal(); emit('back') } }
  if (o === 'clean') {
    modal({ title: tr('已检查部分未发现威胁', 'No threats found in the files checked'), eyebrow: tr('扫描完成', 'Scan complete'), closeLabel: tr('返回', 'Back'),
      body: `<p>${processed}${tr('，已检查部分未发现威胁。', '. No threats found in the files checked.')}</p>${scope}${dur}${warn}`, actions: [{ ...back, primary: true, icon: 'shield' }] })
  } else if (o === 'infected') {
    const rows = detections.items.slice(0, 5).map((d) => `<li><strong>${esc(d.fileName)}</strong><small>${esc(d.signature || ENGINE_LABEL[d.engine] || d.engine)} · ${esc(ENGINE_LABEL[d.engine] || d.engine)}</small></li>`).join('')
    // 列表最多展示 5 条；「以及另外 N 个」按总数算，不依赖列表是否已到（detections 可能还在加载 / 刷新失败）
    const shown = Math.min(detections.items.length, 5), more = scan.detectedFiles > shown ? `<li class="muted">${tr(`…以及另外 ${scan.detectedFiles - shown} 个，见威胁记录`, `…and ${scan.detectedFiles - shown} more in threat history`)}</li>` : ''
    const actions = [{ label: tr(`查看威胁（${scan.detectedFiles}）`, `View threats (${scan.detectedFiles})`), primary: true, icon: 'bug', onClick: () => { closeModal(); goto('threats', { scanId: String(scan.id) }) } }]
    if (openCount.value) actions.unshift({ label: tr(`处置 ${openCount.value} 项`, `Review pending items (${openCount.value})`), icon: 'archive', onClick: () => { closeModal(); goto('threats', { scanId: String(scan.id), status: 'open' }) } })
    modal({ title: tr(`发现 ${scan.detectedFiles} 个威胁`, `Threats found: ${scan.detectedFiles}`), eyebrow: tr('扫描完成', 'Scan complete'), closeLabel: tr('返回', 'Back'),
      body: `<p>${processed}${tr('，', '. ')}<strong class="danger-text">${tr(`检出 ${scan.detectedFiles} 个威胁`, `Threats detected: ${scan.detectedFiles}`)}</strong>${tr('。', '.')}</p>${scope}${dur}${warn}${rows || more ? `<ul class="scan-result-list">${rows}${more}</ul>` : ''}`, actions })
  } else if (o === 'stopped') {
    modal({ title: tr('扫描已停止', 'Scan stopped'), eyebrow: tr('扫描结束', 'Scan ended'), closeLabel: tr('返回', 'Back'),
      body: `<p>${processed}${tr('。扫描被手动停止，已处理的检出记录已保留，未检查部分未执行。', '. The scan was stopped manually. Detections were saved. Remaining files were not checked.')}</p>${scope}${dur}${warn}`, actions: [{ ...back, primary: true }] })
  } else {
    modal({ title: tr('扫描失败', 'Scan failed'), eyebrow: tr('扫描结束', 'Scan ended'), closeLabel: tr('返回', 'Back'),
      body: `<p>${processed}${tr('。扫描未能完成。', '. The scan could not finish.')}</p>${scan.error ? `<p class="ops-note adm-warn"><strong>${tr('原因', 'Reason')}</strong> ${esc(scan.error)}</p>` : ''}${scope}${dur}${warn}`,
      actions: [{ label: tr('返回扫描中心', 'Back to Scan Center'), onClick: () => { closeModal(); emit('back') } }, { label: tr('重新扫描', 'Rescan'), primary: true, icon: 'refresh', onClick: () => { closeModal(); rescan(scan) } }] })
  }
}
async function rescan(scan) {
  const body = scan.mode === 'file' ? { mode: 'file', targetPath: scan.targetPath }
    : scan.mode === 'custom' ? { mode: 'custom', targetDirectoryId: scan.targetDirectoryId }
    : { mode: scan.mode }
  const r = await post('/scans', body)
  if (!r.ok) return toast(r.error.message || tr('启动失败', 'Failed to start scan'), 'danger')
  startedScan(r.data)
  goto('scan', String(r.data.id), {})
  await refreshActive()
}
// 页内与顶栏共用 scanControl。记录本任务停止确认的回调，避免误关后续窗口。
let stopOwner = null
watch(() => dlg._onConfirm, cb => {
  const current = store.tasks.current
  stopOwner = cb && dlg.confirmLabel === tr('停止扫描', 'Stop scan') &&
    (current ? String(current.id) === props.id : !!live.value) ? cb : null
}, { flush: 'sync' })

// 跨页通知仍由 App 处理。本页优先采用终态快照，避免在途请求把进度回滚。
watch(() => store.tasks.last, last => {
  if (!last || String(last.id) !== props.id || !scanTerminal(last) || (task.value && scanTerminal(task.value))) return
  ++seq
  task.value = last
  loading.value = false; notFound.value = false; loadErr.value = ''
}, { immediate: true })
watch(outcome, (result, previous) => {
  if (!result) return
  if (stopOwner && dlg.open && dlg._onConfirm === stopOwner) closeModal()
  if (!store.tasks.seen.includes(props.id)) {
    store.tasks.seen.push(props.id)
    if (store.tasks.seen.length > 50) store.tasks.seen.shift()
  }
  if (String(store.tasks.last?.id) === props.id) dismissToastKey(TOAST_KEY)
  if (previous === null) void detections.load()
}, { immediate: true })
watch(panelEl, el => { if (el && !dlg.open) void nextTick(focusTask) })
</script>

<template>
  <div class="wb-page task-page">
    <Empty v-if="loading" :title="tr('加载中', 'Loading')" />
    <Empty v-else-if="notFound" :title="tr('扫描任务不存在', 'Scan task not found')" :body="tr('任务记录可能已被清理。', 'The task record may have been cleared.')" :retry-label="tr('返回扫描中心', 'Back to Scan Center')" @retry="emit('back')" />
    <Empty v-else-if="loadErr" :title="tr('加载失败', 'Failed to load')" :body="loadErr" :retry-label="tr('重试', 'Retry')" @retry="load" />
    <template v-else-if="task">
      <section id="scan-task" ref="panelEl" tabindex="-1" :data-outcome="outcome || task.state" :aria-label="live ? tr('扫描进度', 'Scan progress') : tr('扫描结果', 'Scan results')">
        <div class="task-heading">
          <h2>{{ live ? tr('扫描进度', 'Scan progress') : tr('扫描结果', 'Scan results') }}</h2>
          <button class="task-link" :aria-expanded="details" aria-controls="task-info" @click="details = !details">{{ details ? tr('收起详情', 'Hide details') : tr('查看详情', 'View details') }}</button>
          <button v-if="!live && hasEngine" class="task-link" @click="rescan(task)">{{ tr('重新扫描', 'Rescan') }}</button>
          <button v-if="live" class="task-link" @click="emit('back')">{{ tr('返回扫描中心', 'Back to Scan Center') }}</button>
        </div>
        <div v-show="details" id="task-info">
          <div>{{ MODE_LABEL[task.mode] }} {{ tr('· 任务 ID：', '· Task ID: ') }}{{ id }} {{ tr('· 范围：', '· Scope: ') }}{{ scopeText(task) }}</div>
          <div v-if="task.snapshot">{{ enginesOf(task) }} {{ tr('· 单文件上限', '· File size limit') }} {{ task.snapshot.maxFileMiB }} MiB</div>
          <div v-if="task.finishedAt">{{ tr('结束于', 'Finished at') }} {{ fmt(task.finishedAt) }}</div>
        </div>
        <div class="task-summary" role="status">
          <strong>{{ summary }}</strong>
          <template v-if="live">
            <span :title="live.currentFilePath || scopeText(task)">{{ live.currentFilePath || scopeText(task) }}</span>
            <b>{{ pct === null ? tr('进度未知', 'Progress unknown') : pct + '%' }}</b>
            <progress max="100" :value="pct ?? undefined" :aria-label="tr('扫描进度', 'Scan progress')"></progress>
          </template>
        </div>
        <p v-if="!live && task.error" class="task-warning">{{ tr('原因：', 'Reason: ') }}{{ task.error }}</p>
        <p v-if="notice" class="task-warning">{{ notice }}</p>
        <p v-if="detections.refreshFailed" class="task-warning">{{ tr('刷新失败：', 'Refresh failed: ') }}{{ detections.refreshFailed }}{{ tr('。已保留上次数据。', '. Showing previous data.') }}<button class="task-link" @click="detections.load">{{ tr('重试', 'Retry') }}</button></p>
        <div class="task-results">
          <Empty v-if="detections.err" :title="tr('加载失败', 'Failed to load')" :body="detections.err" :retry-label="tr('重试', 'Retry')" @retry="detections.load" />
          <table v-else :aria-label="tr('本次检出', 'Detections in this scan')">
            <thead><tr>
              <th class="pick"><input type="checkbox" :aria-label="tr('全选本页待处置项', 'Select all pending items on this page')" :disabled="!openCount" :checked="openCount > 0 && checked.length === openCount" :indeterminate="checked.length > 0 && checked.length < openCount" @change="checked = $event.target.checked ? actionable.map(d => d.id) : []"></th>
              <th>{{ tr('检出名', 'Detection') }}</th><th>{{ tr('文件 / 路径', 'File / path') }}</th><th>{{ tr('分类', 'Category') }}</th><th>{{ tr('引擎', 'Engine') }}</th><th>{{ tr('状态', 'Status') }}</th>
            </tr></thead>
            <tbody>
              <tr v-for="d in detections.items" :key="d.id" :class="{ selected: checked.includes(d.id) }">
                <td class="pick"><input v-if="isOpen(d)" v-model="checked" type="checkbox" :value="d.id" :aria-label="tr('选择 ', 'Select ') + d.fileName"></td>
                <td>{{ signatureLabel(d.signature) }}</td>
                <td class="task-file">{{ d.fileName }}<small>{{ d.displayPath || tr('（路径不可见）', '(Path unavailable)') }}</small></td>
                <td>{{ severity[d.severity] || d.severity || '—' }}</td>
                <td>{{ ENGINE_LABEL[d.engine] || d.engine }}</td>
                <td><Badge :tone="isOpen(d) ? 'danger' : 'neutral'">{{ DISPOSITION_LABEL[d.status] || d.status }}</Badge></td>
              </tr>
              <tr v-if="!detections.items.length"><td colspan="6" class="task-empty">{{ detections.loading ? tr('加载中', 'Loading') : task.detectedFiles ? tr('暂无可显示的检出记录', 'No detection records to display') : tr('暂无检出', 'No detections') }}</td></tr>
            </tbody>
          </table>
        </div>
        <div class="task-status">
          <span>{{ MODE_LABEL[task.mode] }} {{ tr('· 耗时', '· Duration') }} {{ duration || '—' }}</span>
          <label v-if="openCount"><input type="checkbox" :aria-label="tr('选择全部待处置文件', 'Select all pending files')" :disabled="!openCount" :checked="openCount > 0 && checked.length === openCount" :indeterminate="checked.length > 0 && checked.length < openCount" @change="checked = $event.target.checked ? actionable.map(d => d.id) : []"> {{ tr('本页已选', 'Selected on this page:') }} {{ checked.length }} / {{ openCount }}</label>
          <button v-if="task.detectedFiles || detections.items.length" class="task-link" @click="goto('threats', { scanId: String(task.id) })">{{ tr('查看全部威胁（', 'View all threats (') }}{{ detections.items.length }} / {{ num(task.detectedFiles) }}{{ tr('）', ')') }}</button>
        </div>
        <div class="task-counts">
          <div>{{ tr('已处理', 'Processed') }}<strong>{{ num(task.scannedFiles) }}</strong></div>
          <div>{{ tr('检出', 'Detections') }}<strong>{{ num(task.detectedFiles) }}</strong></div>
          <div>{{ tr('跳过', 'Skipped') }}<strong>{{ num(task.skippedFiles) }}</strong></div>
        </div>
        <div class="task-actions">
          <button class="btn" :disabled="!checked.length" @click="batch('quarantine')">{{ tr('隔离所选', 'Quarantine selected') }}</button>
          <button class="btn" :disabled="!checked.length" @click="batch('ignore')">{{ tr('忽略所选', 'Ignore selected') }}</button>
          <template v-if="live">
        <button type="button" class="btn" :title="scanControlHint(live, live.state === 'paused' ? 'resume' : 'pause')" :disabled="!!busy" @click="control(live.state === 'paused' ? 'resume' : 'pause')">{{ live.state === 'paused' ? tr('继续', 'Resume') : tr('暂停', 'Pause') }}</button>
        <button type="button" class="btn danger" :title="scanControlHint(live, 'stop')" :disabled="!!busy" @click="control('stop')">{{ tr('停止', 'Stop') }}</button>
          </template>
          <template v-else>
            <button class="btn primary" @click="emit('back')">{{ tr('关闭', 'Close') }}</button>
            <button class="btn task-report" @click="showResult(task)">{{ tr('查看报告', 'View report') }}</button>
          </template>
        </div>
        <p v-if="!live && !hasEngine">{{ tr('重新扫描前请先开启引擎。', 'Enable an engine before rescanning.') }}<button class="task-link" @click="goto('settings')">{{ tr('去设置', 'Open settings') }}</button></p>
      </section>
    </template>
  </div>
</template>

<style scoped>
#scan-task {
  min-width: 0; padding: 16px 22px 22px; scroll-margin-top: var(--pad-y);
  background: var(--panel); color: var(--muted); box-shadow: var(--shadow); border-radius: 4px;
  overflow-wrap: anywhere;
}
.task-heading, .task-summary, .task-status, .task-actions {
  display: flex; align-items: center; flex-wrap: wrap; gap: 6px 16px;
}
.task-heading { border-bottom: 1px solid var(--line); }
#scan-task .task-counts div {border-bottom:1px solid var(--line); padding: 0 9px 3px}
#scan-task .task-counts strong {color:var(--primary);font-size:16px}
#scan-task .task-counts {gap:22px;margin:5px 0 16px}
#scan-task .task-results {height:170px}
#scan-task .task-summary {font-size:16px;margin:30px 0 18px}
#scan-task .task-summary strong {font-weight:400}
@media(min-width:900px){#scan-task .task-actions .btn{min-width:150px}}
@media(max-width:760px){#scan-task .task-results{height:220px} #scan-task .task-summary{font-size:14px;margin:16px 0 12px} #scan-task .task-counts{gap:10px}}
.task-heading h2 {
  margin: 0 auto 0 0; font-size: 14px; font-weight: 650; line-height: 31px; color: var(--muted);
}
.task-link { background: none; border: none; padding: 4px 0; color: var(--primary); font-size: 13px; cursor: pointer }
.task-link:hover { text-decoration: underline }
#task-info { margin-top: 12px; background: var(--bg); padding: 8px 12px; font-size: 13px }
.task-summary { margin: 30px 0 17px; line-height: 24px; color: var(--ink) }
.task-summary strong { font-weight: 500 }
[data-outcome="failed"] .task-summary, [data-outcome="infected"] .task-summary, .task-warning { color: var(--bad) }
[data-outcome="stopped"] .task-summary strong { font-weight: 700 }
.task-summary span { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap }
.task-summary progress { width: 100%; height: 6px; accent-color: var(--primary) }
.task-warning { margin: 0 0 10px; font-size: 13px }
.task-results { height: 160px; box-sizing: border-box; overflow: auto; border: 1px solid var(--line); border-radius: 3px }
.task-results table { width: 100%; table-layout: fixed; border-spacing: 0; border-collapse: separate; color: var(--muted); font-size: 13px }
.task-results :is(th, td) { padding: 5px 7px; text-align: left; border: 0; border-bottom: 1px solid var(--line); white-space: normal }
.task-results th { position: sticky; top: 0; z-index: 1; background: var(--bg); font-weight: 500 }
.task-results .pick { width: 36px; text-align: center }
.task-results th:nth-child(2) { width: 24% }
.task-results th:nth-child(3) { width: 37% }
.task-results tr:is(:hover, .selected) td { background: var(--soft) }
.task-results .task-empty { text-align: center; height: 112px; border: none }
.task-file { color: var(--ink) }
.task-file small { display: block; color: var(--muted) }
#scan-task input[type="checkbox"] { accent-color: var(--primary); vertical-align: middle; margin: 0; cursor: pointer }
.task-status { min-height: 38px; font-size: 13px }
.task-status span { margin-right: auto }
.task-counts { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 36px; margin: 9px 0 24px }
.task-counts div { display: flex; justify-content: space-between; align-items: baseline; border-bottom: 2px solid var(--primary); padding-bottom: 4px }
.task-counts strong { font-size: 19px; font-weight: 500; font-variant-numeric: tabular-nums; color: var(--ink) }
.task-actions { gap: 10px }
.task-actions .btn { min-width: 120px; min-height: 36px; border: 1px solid var(--primary); border-radius: 3px; justify-content: center }
.task-actions .btn:nth-child(3) { margin-left: auto }
.task-actions .btn:not(.primary) { background: var(--panel); color: var(--primary) }
.task-actions .btn:not(.primary):enabled:hover { background: var(--soft) }
.task-actions .btn.danger { color: var(--bad); border-color: currentColor }
@media (max-width: 760px) {
  #scan-task { padding: 12px }
  .task-heading, .task-status { gap: 4px 10px }
  .task-summary { margin: 16px 0 12px }
  .task-results { height: 230px }
  .task-results table { min-width: 680px }
  .task-status { padding: 6px 0 }
  .task-counts { gap: 12px; margin-bottom: 16px }
  .task-counts div { display: grid; font-size: 13px }
  .task-counts strong { text-align: right; font-size: 16px }
  .task-actions { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)) }
  .task-actions .btn { min-width: 0; width: 100%; min-height: 40px }
}
</style>
