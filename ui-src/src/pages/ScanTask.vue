<script setup>
/* 2 · 扫描详情页（#scan/<id>）：单个任务的实时进度 / 本次检出 / 终态结果弹窗。
   数据自取 GET /scans/<id>（不依赖 store.active）→ 已完成 / 失败的历史任务也能打开（只读态）。
   终态通知策略（用户 m01313 选 A：toast 不自动消失）：
     - 本页且 id === store.tasks.last.id  → modal 四档（clean / infected / stopped / failed）
     - 其他页面                          → App.vue 的 sticky toast（可点「查看」跳回本页）
   tasks.seen 保证同一任务只提示一次（右键首载轮询第一拍就是终态 / 重复轮询 / 处置威胁不重弹）。 */
import { ref, computed, watch, onMounted, onBeforeUnmount, nextTick } from 'vue'
import { store, hasEngine, num, fmt, fmtDur, MODE_LABEL, SCAN_STATE_LABEL, ENGINE_LABEL, SOURCE_LABEL, DISPOSITION_LABEL, scanTerminal, refreshActive, onPoll, startedScan, scanCommandText, scanControl, scanControlHint, modal, closeModal, toast, dismissToastKey, esc } from '../core.js'
import { get, post } from '../api.js'
import { whenDialogIdle } from '../dialog.js'
import { coverageNotice, progressOf, outcomeOf, OUTCOME_LABEL } from '../scanOutcome.js'
import { useList } from '../useList.js'
import { goto } from '../router.js'
import Ic from '../components/Ic.vue'
import Badge from '../components/Badge.vue'
import Empty from '../components/Empty.vue'

const props = defineProps({ id: { type: String, required: true } })
const emit = defineEmits(['back'])
const TOAST_KEY = 'scan-done'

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
const openCount = computed(() => detections.items.filter((d) => d.status === 'not_quarantined' || d.status === 'quarantine_failed').length)

/* 顶栏任务条 / 历史表的操作按钮在本页同样可用 */
function control(op) { if (live.value) scanControl(live.value, op) }

/* ---- 终态通知（弹窗 / sticky toast 分流，见文件头） ---- */
const panelEl = ref(null)
function focusTask() { panelEl.value?.scrollIntoView({ block: 'start' }); panelEl.value?.focus({ preventScroll: true }) }
defineExpose({ focusTask })

const lastId = () => { const l = store.tasks.last; return l ? String(l.id) : '' }
function showResult(scan) {
  const o = outcomeOf(scan)
  const processed = `已处理 <b>${num(scan.scannedFiles)}</b> 个文件${scan.skippedFiles ? `（跳过 ${num(scan.skippedFiles)}）` : ''}`
  const scope = `<div class="scan-kv"><span>扫描范围</span><strong>${esc(scopeText(scan))}</strong></div>`
  const dur = duration.value ? `<div class="scan-kv"><span>耗时</span><strong>${esc(duration.value)}</strong></div>` : ''
  const warn = coverageNotice(scan) ? `<p class="ops-note adm-warn"><strong>注意</strong> ${esc(coverageNotice(scan))}</p>` : ''
  const back = { label: '返回扫描中心', onClick: () => { closeModal(); emit('back') } }
  if (o === 'clean') {
    modal({ title: '未发现威胁', eyebrow: '扫描完成', closeLabel: null,
      body: `<p>${processed}，未发现威胁。</p>${scope}${dur}${warn}`, actions: [{ ...back, primary: true, icon: 'shield' }] })
  } else if (o === 'infected') {
    const rows = detections.items.slice(0, 5).map((d) => `<li><strong>${esc(d.fileName)}</strong><small>${esc(d.signature || ENGINE_LABEL[d.engine] || d.engine)} · ${esc(ENGINE_LABEL[d.engine] || d.engine)}</small></li>`).join('')
    // 列表最多展示 5 条；「以及另外 N 个」按总数算，不依赖列表是否已到（detections 可能还在加载 / 刷新失败）
    const shown = Math.min(detections.items.length, 5), more = scan.detectedFiles > shown ? `<li class="muted">…以及另外 ${scan.detectedFiles - shown} 个，见威胁记录</li>` : ''
    const actions = [{ label: `查看威胁（${scan.detectedFiles}）`, primary: true, icon: 'bug', onClick: () => { closeModal(); goto('threats', { scanId: String(scan.id) }) } }]
    if (openCount.value) actions.unshift({ label: `处置 ${openCount.value} 项`, icon: 'archive', onClick: () => { closeModal(); goto('threats', { scanId: String(scan.id), status: 'open' }) } })
    modal({ title: `发现 ${scan.detectedFiles} 个威胁`, eyebrow: '扫描完成', closeLabel: '返回',
      body: `<p>${processed}，<strong class="danger-text">检出 ${scan.detectedFiles} 个威胁</strong>。</p>${scope}${dur}${warn}${rows || more ? `<ul class="scan-result-list">${rows}${more}</ul>` : ''}`, actions })
  } else if (o === 'stopped') {
    modal({ title: '扫描已停止', eyebrow: '扫描结束', closeLabel: null,
      body: `<p>${processed}。扫描被手动停止，已处理的检出记录已保留，未检查部分未执行。</p>${scope}${dur}${warn}`, actions: [{ ...back, primary: true }] })
  } else {
    modal({ title: '扫描失败', eyebrow: '扫描结束', closeLabel: null,
      body: `<p>${processed}。扫描未能完成。</p>${scan.error ? `<p class="ops-note adm-warn"><strong>原因</strong> ${esc(scan.error)}</p>` : ''}${scope}${dur}${warn}`,
      actions: [{ label: '返回扫描中心', onClick: () => { closeModal(); emit('back') } }, { label: '重新扫描', primary: true, icon: 'refresh', onClick: () => rescan(scan) }] })
  }
}
async function rescan(scan) {
  const body = scan.mode === 'file' ? { mode: 'file', targetPath: scan.targetPath }
    : scan.mode === 'custom' ? { mode: 'custom', targetDirectoryId: scan.targetDirectoryId }
    : { mode: scan.mode }
  closeModal()
  const r = await post('/scans', body)
  if (!r.ok) return toast(r.error.message || '启动失败', 'danger')
  startedScan(r.data)
  goto('scan', String(r.data.id), {})
  await refreshActive()
}
/* 终态到达：在本页 → 弹窗；在别页 → sticky toast（进入本页时清掉）。seen 去重。 */
watch(() => store.tasks.last, (l) => {
  if (!l) return
  const key = String(l.id)
  if (store.tasks.seen.includes(key)) return
  store.tasks.seen.push(key)
  if (store.tasks.seen.length > 50) store.tasks.seen.shift()
  if (key === props.id) {
    // 终态可能在「停止」确认框的 POST 还在飞时到达：等对话框空闲再弹，避免被确认框收尾的 closeModal 关掉
    void whenDialogIdle().then(() => { if (String(props.id) === key) showResult(l) })
  }
  else {
    const o = outcomeOf(l)
    const text = o === 'clean' ? `${MODE_LABEL[l.mode] || '扫描'}完成，未发现威胁`
      : o === 'infected' ? `${MODE_LABEL[l.mode] || '扫描'}完成，发现 ${l.detectedFiles} 个威胁`
      : o === 'stopped' ? `${MODE_LABEL[l.mode] || '扫描'}已停止` : `${MODE_LABEL[l.mode] || '扫描'}失败`
    toast(text, o === 'infected' || o === 'failed' ? 'danger' : o === 'clean' ? 'success' : 'info', { sticky: true, key: TOAST_KEY, icon: o === 'clean' ? 'shield' : 'alert', action: { label: '查看', onClick: () => { dismissToastKey(TOAST_KEY); goto('scan', key, {}) } } })
  }
}, { immediate: true })
/* 直接打开一个已完成任务（历史「详情」/ 浏览器刷新）：不弹终态，只标记 seen（避免之后 store.tasks.last 变成它时再弹）。
   只看挂载后首次拿到的快照——活动任务进行中本页自取轮询也会更新 task，终态若先经这里到达就把 seen 标了，
   store.tasks.last 的 watch 会被 seen 挡住、本页反而不弹（E2E：C 完成后弹窗等不到）。 */
let firstSnapshot = true
watch(task, (t) => {
  if (!firstSnapshot || !t) return
  firstSnapshot = false
  if (scanTerminal(t) && !store.tasks.seen.includes(String(t.id))) { store.tasks.seen.push(String(t.id)); dismissToastKey(TOAST_KEY) }
})
onMounted(() => { dismissToastKey(TOAST_KEY); void nextTick(() => focusTask()) })
</script>

<template>
  <div class="wb-page ops-page scan-task-page">
    <div class="page-heading scan-task-head">
      <div>
        <button type="button" class="btn quiet small scan-back" @click="emit('back')"><Ic k="chevron-right" :n="14" />扫描中心</button>
        <h1>{{ task ? MODE_LABEL[task.mode] || '扫描' : '扫描详情' }}</h1>
        <p v-if="task" class="mono scan-scope" :title="scopeText(task)">{{ scopeText(task) }}</p>
      </div>
      <div v-if="live" class="panel-trailing">
        <button type="button" class="btn" :title="scanControlHint(live, live.state === 'paused' ? 'resume' : 'pause')" :disabled="!!busy" @click="control(live.state === 'paused' ? 'resume' : 'pause')"><Ic :k="live.state === 'paused' ? 'play' : 'pause'" :n="16" />{{ live.state === 'paused' ? '继续' : '暂停' }}</button>
        <button type="button" class="btn danger" :title="scanControlHint(live, 'stop')" :disabled="!!busy" @click="control('stop')"><Ic k="square" :n="16" />停止</button>
      </div>
      <div v-else-if="task" class="panel-trailing">
        <Badge :tone="outcome === 'clean' ? 'ok' : outcome === 'infected' ? 'danger' : outcome === 'failed' ? 'warn' : 'neutral'">{{ busy || OUTCOME_LABEL[outcome] || SCAN_STATE_LABEL[task.state] }}</Badge>
      </div>
    </div>

    <Empty v-if="loading" title="加载中" />
    <Empty v-else-if="notFound" title="扫描任务不存在" body="任务记录可能已被清理。" retry-label="返回扫描中心" @retry="emit('back')" />
    <Empty v-else-if="loadErr" title="加载失败" :body="loadErr" retry-label="重试" @retry="load" />
    <template v-else-if="task">
      <section id="scan-task" ref="panelEl" tabindex="-1" aria-label="扫描进度" class="panel ops-panel scan-task-panel">
        <div class="panel-head">
          <div><h2>{{ statusText }}</h2><p role="status" v-if="busy">{{ busy }}</p><p v-else-if="live">{{ live.state === 'paused' ? '已暂停，可随时继续' : '正在检查文件…' }}</p><p v-else>{{ task.finishedAt ? '结束于 ' + fmt(task.finishedAt) : '已结束' }}</p></div>
          <div v-if="duration" class="scan-dur"><Ic k="clock" :n="14" />{{ duration }}</div>
        </div>
        <div class="ops-live">
          <div class="ops-line"><strong>{{ live ? (live.currentFilePath || (live.state === 'queued' ? '排队中…' : '枚举文件…')) : (outcome ? OUTCOME_LABEL[outcome] : SCAN_STATE_LABEL[task.state]) }}</strong><b>{{ live && live.state === 'paused' ? '已暂停 ' : '' }}{{ pct === null ? (live ? '进度未知' : '—') : pct + '%' }}</b></div>
          <progress max="100" :value="pct ?? undefined" :aria-label="live ? '扫描进度' : '最终进度'"></progress>
          <div class="ops-counts">已处理 <b>{{ num(task.scannedFiles) }}</b> 跳过 <b>{{ num(task.skippedFiles) }}</b> 检出 <b :class="{ 'danger-text': task.detectedFiles > 0 }">{{ num(task.detectedFiles) }}</b></div>
          <div class="ops-counts" v-if="task.snapshot">引擎 <b>{{ enginesOf(task) }}</b> 单文件上限 <b>{{ task.snapshot.maxFileMiB }} MiB</b></div>
          <p v-if="coverageNotice(task)" class="ops-note adm-warn">{{ coverageNotice(task) }}</p>
          <p v-if="!live && task.error" class="ops-note adm-warn"><strong>原因</strong> {{ task.error }}</p>
          <div v-if="!live && !hasEngine" class="ops-note"><Ic k="info" :n="16" /><span>当前未启用引擎，重新扫描前请先到引擎设置开启。</span><button type="button" class="btn quiet" @click="goto('settings')">去设置</button></div>
          <div v-if="!live" class="scan-result-actions">
            <button v-if="hasEngine" type="button" class="btn primary" @click="rescan(task)"><Ic k="refresh" :n="16" />重新扫描</button>
            <button v-if="task.detectedFiles" type="button" class="btn" @click="goto('threats', { scanId: String(task.id) })"><Ic k="bug" :n="16" />查看全部威胁</button>
          </div>
        </div>
      </section>

      <section class="panel ops-panel">
        <div class="panel-head"><div><h2>本次检出的威胁</h2><p>{{ detections.loading ? '加载中' : detections.items.length ? `显示 ${detections.items.length} / ${task.detectedFiles}` : (live ? '暂无检出' : '未检出威胁') }}</p></div>
          <button v-if="detections.items.length" type="button" class="btn quiet" @click="goto('threats', { scanId: String(task.id) })">在威胁记录中查看</button></div>
        <div v-if="detections.refreshFailed" class="ops-note adm-warn">刷新失败：{{ detections.refreshFailed }}。已保留上次数据。<button type="button" class="btn quiet" @click="detections.load">重试</button></div>
        <Empty v-if="detections.err" title="加载失败" :body="detections.err" retry-label="重试" @retry="detections.load" />
        <div v-else-if="detections.items.length" class="table-wrap capped-scroll"><table class="ops-table"><thead><tr><th>文件</th><th>威胁名</th><th>引擎</th><th>状态</th><th><span class="sr-only">操作</span></th></tr></thead>
          <tbody><tr v-for="d in detections.items" :key="d.id">
            <td data-l="文件"><div class="adm-file"><span class="adm-glyph"><Ic k="file" :n="16" /></span><div><strong>{{ d.fileName }}</strong><small class="adm-path" :title="d.displayPath || ''">{{ d.displayPath || '（路径不可见）' }}</small></div></div></td>
            <td data-l="威胁名"><strong>{{ d.signature || '—' }}</strong></td>
            <td data-l="引擎">{{ ENGINE_LABEL[d.engine] || d.engine }}</td>
            <td data-l="状态"><Badge :tone="d.status === 'not_quarantined' || d.status === 'quarantine_failed' ? 'danger' : 'ok'">{{ DISPOSITION_LABEL[d.status] || d.status }}</Badge></td>
            <td class="ops-row-actions"><button type="button" class="btn quiet" @click="goto('threats', { scanId: String(task.id) })">处置</button></td>
          </tr></tbody></table></div>
      </section>
    </template>
  </div>
</template>
