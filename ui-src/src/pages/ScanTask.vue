<script setup>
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
    else loadErr.value = r.error.message || '加载失败'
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
  if (s.mode === 'file') return s.targetPath || (s.resolvedDisplayPaths || [])[0] || '单个文件'
  if (s.mode === 'custom') return (s.resolvedDisplayPaths || []).join('、') || '指定目录'
  if (s.mode === 'full') return '授权的数据卷'
  return (s.resolvedDisplayPaths || []).length ? '授权目录 · 可执行文件' : MODE_LABEL[s.mode]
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
  if (s.state === 'queued') return '排队中'
  if (s.state === 'running') return s.currentFilePath ? '进行中' : '正在枚举文件…'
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
  const label = isolate ? '隔离' : '忽略'
  confirm({
    title: label + '所选 ' + ids.length + ' 项？', danger: isolate, confirmLabel: label + '所选',
    body: '<p>仅处理任务 ' + esc(props.id) + ' 本页勾选的文件。</p><p>' +
      (isolate ? '文件将移入隔离区，原目录不再保留副本，可在隔离区恢复。' : '文件保持原位，不再提醒，记录保留。') + '</p>' +
      '<ul class="sc-review">' + actionable.value.filter(d => ids.includes(d.id)).map(d => '<li>' + esc(d.displayPath || d.fileName) + '</li>').join('') + '</ul>',
    onConfirm: async () => {
      if (!ids.every(id => actionable.value.some(d => d.id === id))) {
        toast('检出列表已变化，请取消后重新选择', 'warn'); return false
      }
      const r = await post('/detections/actions', { action, ids })
      if (!r.ok) { toast(r.error.message || '处置失败', 'danger'); return false }
      const failed = r.data.failed?.length || 0
      toast('已' + label + (r.data.succeeded?.length || 0) + ' 项' + (failed ? '，失败 ' + failed + ' 项' : ''), failed ? 'warn' : 'success')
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
const severity = { high: '高危', medium: '中危', low: '低危' }
const notice = computed(() => coverageNotice(task.value))
const summary = computed(() => {
  if (live.value) return busy.value || statusText.value
  if (outcome.value === 'failed') return '扫描失败，未完成全部检查。'
  if (outcome.value === 'stopped') return '扫描已停止，已保留本次检出记录。'
  if (outcome.value === 'infected') return '扫描完成，检出 ' + num(task.value.detectedFiles) + ' 个威胁文件。'
  return '扫描完成，已检查部分未发现威胁。'
})
function showResult(scan) {
  const o = outcomeOf(scan)
  const processed = `已处理 <b>${num(scan.scannedFiles)}</b> 个文件${scan.skippedFiles ? `（跳过 ${num(scan.skippedFiles)}）` : ''}`
  const scope = `<div class="scan-kv"><span>扫描范围</span><strong>${esc(scopeText(scan))}</strong></div>`
  const dur = duration.value ? `<div class="scan-kv"><span>耗时</span><strong>${esc(duration.value)}</strong></div>` : ''
  const warn = coverageNotice(scan) ? `<p class="ops-note adm-warn"><strong>注意</strong> ${esc(coverageNotice(scan))}</p>` : ''
  const back = { label: '返回扫描中心', onClick: () => { closeModal(); emit('back') } }
  if (o === 'clean') {
    modal({ title: '已检查部分未发现威胁', eyebrow: '扫描完成', closeLabel: '返回',
      body: `<p>${processed}，已检查部分未发现威胁。</p>${scope}${dur}${warn}`, actions: [{ ...back, primary: true, icon: 'shield' }] })
  } else if (o === 'infected') {
    const rows = detections.items.slice(0, 5).map((d) => `<li><strong>${esc(d.fileName)}</strong><small>${esc(d.signature || ENGINE_LABEL[d.engine] || d.engine)} · ${esc(ENGINE_LABEL[d.engine] || d.engine)}</small></li>`).join('')
    // 列表最多展示 5 条；「以及另外 N 个」按总数算，不依赖列表是否已到（detections 可能还在加载 / 刷新失败）
    const shown = Math.min(detections.items.length, 5), more = scan.detectedFiles > shown ? `<li class="muted">…以及另外 ${scan.detectedFiles - shown} 个，见威胁记录</li>` : ''
    const actions = [{ label: `查看威胁（${scan.detectedFiles}）`, primary: true, icon: 'bug', onClick: () => { closeModal(); goto('threats', { scanId: String(scan.id) }) } }]
    if (openCount.value) actions.unshift({ label: `处置 ${openCount.value} 项`, icon: 'archive', onClick: () => { closeModal(); goto('threats', { scanId: String(scan.id), status: 'open' }) } })
    modal({ title: `发现 ${scan.detectedFiles} 个威胁`, eyebrow: '扫描完成', closeLabel: '返回',
      body: `<p>${processed}，<strong class="danger-text">检出 ${scan.detectedFiles} 个威胁</strong>。</p>${scope}${dur}${warn}${rows || more ? `<ul class="scan-result-list">${rows}${more}</ul>` : ''}`, actions })
  } else if (o === 'stopped') {
    modal({ title: '扫描已停止', eyebrow: '扫描结束', closeLabel: '返回',
      body: `<p>${processed}。扫描被手动停止，已处理的检出记录已保留，未检查部分未执行。</p>${scope}${dur}${warn}`, actions: [{ ...back, primary: true }] })
  } else {
    modal({ title: '扫描失败', eyebrow: '扫描结束', closeLabel: '返回',
      body: `<p>${processed}。扫描未能完成。</p>${scan.error ? `<p class="ops-note adm-warn"><strong>原因</strong> ${esc(scan.error)}</p>` : ''}${scope}${dur}${warn}`,
      actions: [{ label: '返回扫描中心', onClick: () => { closeModal(); emit('back') } }, { label: '重新扫描', primary: true, icon: 'refresh', onClick: () => { closeModal(); rescan(scan) } }] })
  }
}
async function rescan(scan) {
  const body = scan.mode === 'file' ? { mode: 'file', targetPath: scan.targetPath }
    : scan.mode === 'custom' ? { mode: 'custom', targetDirectoryId: scan.targetDirectoryId }
    : { mode: scan.mode }
  const r = await post('/scans', body)
  if (!r.ok) return toast(r.error.message || '启动失败', 'danger')
  startedScan(r.data)
  goto('scan', String(r.data.id), {})
  await refreshActive()
}
// 页内与顶栏共用 scanControl。记录本任务停止确认的回调，避免误关后续窗口。
let stopOwner = null
watch(() => dlg._onConfirm, cb => {
  const current = store.tasks.current
  stopOwner = cb && dlg.confirmLabel === '停止扫描' &&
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
    <Empty v-if="loading" title="加载中" />
    <Empty v-else-if="notFound" title="扫描任务不存在" body="任务记录可能已被清理。" retry-label="返回扫描中心" @retry="emit('back')" />
    <Empty v-else-if="loadErr" title="加载失败" :body="loadErr" retry-label="重试" @retry="load" />
    <template v-else-if="task">
      <section id="scan-task" ref="panelEl" tabindex="-1" :data-outcome="outcome || task.state" :aria-label="live ? '扫描进度' : '扫描结果'">
        <div class="task-heading">
          <h2>{{ live ? '扫描进度' : '扫描结果' }}</h2>
          <button class="task-link" :aria-expanded="details" aria-controls="task-info" @click="details = !details">{{ details ? '收起详情' : '查看详情' }}</button>
          <button v-if="!live && hasEngine" class="task-link" @click="rescan(task)">重新扫描</button>
          <button v-if="live" class="task-link" @click="emit('back')">返回扫描中心</button>
        </div>
        <div v-show="details" id="task-info">
          <div>{{ MODE_LABEL[task.mode] }} · 任务 ID：{{ id }} · 范围：{{ scopeText(task) }}</div>
          <div v-if="task.snapshot">{{ enginesOf(task) }} · 单文件上限 {{ task.snapshot.maxFileMiB }} MiB</div>
          <div v-if="task.finishedAt">结束于 {{ fmt(task.finishedAt) }}</div>
        </div>
        <div class="task-summary" role="status">
          <strong>{{ summary }}</strong>
          <template v-if="live">
            <span :title="live.currentFilePath || scopeText(task)">{{ live.currentFilePath || scopeText(task) }}</span>
            <b>{{ pct === null ? '进度未知' : pct + '%' }}</b>
            <progress max="100" :value="pct ?? undefined" aria-label="扫描进度"></progress>
          </template>
        </div>
        <p v-if="!live && task.error" class="task-warning">原因：{{ task.error }}</p>
        <p v-if="notice" class="task-warning">{{ notice }}</p>
        <p v-if="detections.refreshFailed" class="task-warning">刷新失败：{{ detections.refreshFailed }}。已保留上次数据。<button class="task-link" @click="detections.load">重试</button></p>
        <div class="task-results">
          <Empty v-if="detections.err" title="加载失败" :body="detections.err" retry-label="重试" @retry="detections.load" />
          <table v-else aria-label="本次检出">
            <thead><tr>
              <th class="pick"><input type="checkbox" aria-label="全选本页待处置项" :disabled="!openCount" :checked="openCount > 0 && checked.length === openCount" :indeterminate="checked.length > 0 && checked.length < openCount" @change="checked = $event.target.checked ? actionable.map(d => d.id) : []"></th>
              <th>检出名</th><th>文件 / 路径</th><th>分类</th><th>引擎</th><th>状态</th>
            </tr></thead>
            <tbody>
              <tr v-for="d in detections.items" :key="d.id" :class="{ selected: checked.includes(d.id) }">
                <td class="pick"><input v-if="isOpen(d)" v-model="checked" type="checkbox" :value="d.id" :aria-label="'选择 ' + d.fileName"></td>
                <td>{{ signatureLabel(d.signature) }}</td>
                <td class="task-file">{{ d.fileName }}<small>{{ d.displayPath || '（路径不可见）' }}</small></td>
                <td>{{ severity[d.severity] || d.severity || '—' }}</td>
                <td>{{ ENGINE_LABEL[d.engine] || d.engine }}</td>
                <td><Badge :tone="isOpen(d) ? 'danger' : 'neutral'">{{ DISPOSITION_LABEL[d.status] || d.status }}</Badge></td>
              </tr>
              <tr v-if="!detections.items.length"><td colspan="6" class="task-empty">{{ detections.loading ? '加载中' : task.detectedFiles ? '暂无可显示的检出记录' : '暂无检出' }}</td></tr>
            </tbody>
          </table>
        </div>
        <div class="task-status">
          <span>{{ MODE_LABEL[task.mode] }} · 耗时 {{ duration || '—' }}</span>
          <label v-if="openCount"><input type="checkbox" aria-label="选择全部待处置文件" :disabled="!openCount" :checked="openCount > 0 && checked.length === openCount" :indeterminate="checked.length > 0 && checked.length < openCount" @change="checked = $event.target.checked ? actionable.map(d => d.id) : []"> 本页已选 {{ checked.length }} / {{ openCount }}</label>
          <button v-if="task.detectedFiles || detections.items.length" class="task-link" @click="goto('threats', { scanId: String(task.id) })">查看全部威胁（{{ detections.items.length }} / {{ num(task.detectedFiles) }}）</button>
        </div>
        <div class="task-counts">
          <div>已处理<strong>{{ num(task.scannedFiles) }}</strong></div>
          <div>检出<strong>{{ num(task.detectedFiles) }}</strong></div>
          <div>跳过<strong>{{ num(task.skippedFiles) }}</strong></div>
        </div>
        <div class="task-actions">
          <button class="btn" :disabled="!checked.length" @click="batch('quarantine')">隔离所选</button>
          <button class="btn" :disabled="!checked.length" @click="batch('ignore')">忽略所选</button>
          <template v-if="live">
        <button type="button" class="btn" :title="scanControlHint(live, live.state === 'paused' ? 'resume' : 'pause')" :disabled="!!busy" @click="control(live.state === 'paused' ? 'resume' : 'pause')">{{ live.state === 'paused' ? '继续' : '暂停' }}</button>
        <button type="button" class="btn danger" :title="scanControlHint(live, 'stop')" :disabled="!!busy" @click="control('stop')">停止</button>
          </template>
          <template v-else>
            <button class="btn primary" @click="emit('back')">关闭</button>
            <button class="btn task-report" @click="showResult(task)">查看报告</button>
          </template>
        </div>
        <p v-if="!live && !hasEngine">重新扫描前请先开启引擎。<button class="task-link" @click="goto('settings')">去设置</button></p>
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
