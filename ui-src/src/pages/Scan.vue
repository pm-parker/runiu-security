<script setup>
/* 2 · 扫描中心：三种方式入口 + 当前任务（实时进度）+ 扫描历史 */
import { watch, ref, computed, onMounted, onBeforeUnmount } from 'vue'
import { store, hasEngine, icon, fmt, num, MODE_LABEL, SCAN_STATE_LABEL, scanTerminal, refreshActive, onPoll, ensurePoll, toast, confirm } from '../core.js'
import { get, post } from '../api.js'
import Ic from '../components/Ic.vue'
import Badge from '../components/Badge.vue'
import Empty from '../components/Empty.vue'

const active = computed(() => (store.active && !scanTerminal(store.active) ? store.active : null))
const disabledReason = computed(() => active.value ? '已有任务，请先完成或停止扫描。' : (!hasEngine.value ? '未启用引擎，请先前往设置。' : ''))

const MODES = [
  { id: 'quick', icon: 'zap', label: '授权目录', desc: '抽样检查已授权共享目录中的可执行文件。' },
  { id: 'custom', icon: 'folder', label: '指定目录', desc: '只检查所选目录中的文件。' },
  { id: 'full', icon: 'hard-drive', label: '授权的数据卷', desc: '遍历全部已授权的已挂载数据卷。' },
]
const starting = ref('')
/* 指定目录：单选卷或目录；未选不能「使用此目录」 */
const picker = ref({ open: false, items: [], value: '', loading: false, err: '', parents: [] })
async function openPicker() {
  picker.value = { open: true, items: [], value: '', loading: true, err: '', parents: [] }
  const r = await get('/directories')
  picker.value.loading = false
  if (!r.ok) { picker.value.err = r.error.message; return }
  picker.value.items = r.data.items || []
}
function pick(d) { picker.value.value = d.id; picker.value.picked = d }
async function useDir() {
  const d = picker.value.picked
  if (!d) return
  picker.value.open = false
  await start('custom', d.id)
}
async function start(mode, dirId) {
  if (disabledReason.value) return toast(disabledReason.value)
  if (mode === 'custom' && !dirId) return openPicker()
  starting.value = mode
  try {
    const r = await post('/scans', mode === 'custom' ? { mode, targetDirectoryId: dirId } : { mode })
    if (!r.ok) return toast(r.error.message || '启动失败')
    store.active = r.data
    ensurePoll(true)
    await refreshActive()
  } finally { starting.value = '' }
}
async function control(op) {
  const a = active.value
  if (!a) return
  if (op === 'stop') {
    confirm({
      title: '停止本次扫描？', confirmLabel: '停止扫描', danger: true,
      body: `<p>已处理的文件计数（已扫 ${num(a.scannedFiles)}、跳过 ${num(a.skippedFiles)}、检出 ${a.detectedFiles}）和检出记录会保留，未检查部分不再执行。</p>`,
      onConfirm: async () => { const r = await post(`/scans/${encodeURIComponent(a.id)}/actions`, { action: 'stop' }); if (!r.ok) { toast(r.error.message, 'danger'); return false } await refreshActive() }, // U2：失败留框
    })
    return
  }
  const r = await post(`/scans/${encodeURIComponent(a.id)}/actions`, { action: op })
  if (!r.ok) toast(r.error.message)
  await refreshActive()
}

/* 历史 */
const history = ref({ items: [], loading: true, err: '' })
async function loadHistory() {
  const r = await get('/scans?limit=50')
  history.value.loading = false
  if (!r.ok) { history.value.err = r.error.message; return }
  history.value.items = (r.data.items || []).filter((s) => scanTerminal(s)).sort((a, b) => String(b.finishedAt).localeCompare(String(a.finishedAt)))
}
const unsub = onPoll(() => { loadHistory() })
onMounted(loadHistory)
onBeforeUnmount(unsub)
const pct = computed(() => Math.max(0, Math.min(100, Math.round(+active.value?.progressPercent || 0))))
const scopeLabel = (s) => s.mode === 'custom' ? (s.resolvedDisplayPaths?.[0] || '指定目录') : MODE_LABEL[s.mode]

/* 真 modal 同步：state 开合 → showModal()/close()（open 属性会挤占文档流） */
const scanPickerDlg = ref(null)
watch(() => picker.open, (v) => {
  const el = scanPickerDlg.value
  if (!el) return
  if (v && !el.open) el.showModal()
  if (!v && el.open) el.close()
})
</script>

<template>
  <div class="wb-page ops-page">
    <div class="page-heading"><div><h1>扫描中心</h1><p>选择扫描范围，查看任务进度与检出结果。</p></div></div>

    <section class="ops-commands" aria-label="扫描方式">
      <div v-for="m in MODES" :key="m.id" class="ops-command">
        <span class="ops-icon"><Ic :k="m.icon" :n="20" /></span>
        <div><h2>{{ MODE_LABEL[m.id] }}</h2><small>{{ m.desc }}</small></div>
        <span class="ops-range">{{ m.label }}</span>
        <button type="button" class="btn" :class="m.id === 'quick' ? 'primary' : ''" :disabled="!!disabledReason || starting === m.id" @click="start(m.id)">
          <Ic :k="m.id === 'custom' ? 'folder' : 'play'" :n="16" />{{ starting === m.id ? '启动中…' : (m.id === 'custom' ? '选择目录' : '开始扫描') }}
        </button>
      </div>
    </section>
    <div v-if="disabledReason" class="ops-note"><Ic k="info" :n="16" /><span>{{ disabledReason }}</span></div>
    <div class="ops-note"><Ic k="info" :n="16" /><span>快速扫描只检查可执行文件；全盘扫描遍历已授权的数据卷。超过单文件上限的文件将跳过。</span></div>

    <section class="panel ops-panel">
      <div class="panel-head"><div><h2>当前任务</h2><p v-if="active">{{ active.state === 'paused' ? '已暂停' : SCAN_STATE_LABEL[active.state] || '进行中' }}</p><p v-else>扫描队列空闲</p></div>
        <div v-if="active" class="panel-trailing">
          <button type="button" class="btn" @click="control(active.state === 'paused' ? 'resume' : 'pause')"><Ic :k="active.state === 'paused' ? 'play' : 'pause'" :n="16" />{{ active.state === 'paused' ? '继续' : '暂停' }}</button>
          <button type="button" class="btn danger" @click="control('stop')"><Ic k="square" :n="16" />停止</button>
        </div>
      </div>
      <div v-if="active" class="ops-live">
        <div class="ops-line"><strong>{{ scopeLabel(active) }}<span v-if="active.mode === 'full'"> · 授权数据卷</span></strong><b>{{ active.state === 'paused' ? '已暂停 ' : '' }}{{ pct }}%</b></div>
        <progress max="100" :value="pct" aria-label="扫描进度"></progress>
        <div class="ops-file mono">{{ active.currentFilePath || (active.state === 'queued' ? '正在排队…' : '正在枚举文件…') }}</div>
        <div class="ops-counts">已扫描 <b>{{ num(active.scannedFiles) }}</b> 跳过 <b>{{ num(active.skippedFiles) }}</b> 检出 <b>{{ active.detectedFiles }}</b></div>
        <div class="ops-counts" v-if="active.snapshot">引擎 <b>{{ [active.snapshot.clamav && 'ClamAV', active.snapshot.yaraX && 'YARA-X'].filter(Boolean).join(' + ') || '无' }}</b> 单文件上限 <b>{{ active.snapshot.maxFileMiB }} MiB</b></div>
      </div>
      <Empty v-else-if="!store.ready" title="加载中" />
      <Empty v-else title="当前没有扫描任务" body="从上方选择一种扫描方式开始。" />
    </section>

    <section class="panel ops-panel">
      <div class="panel-head"><div><h2>扫描历史</h2><p>按结束时间排列</p></div></div>
      <div v-if="history.err" class="ops-note"><Ic k="alert" :n="16" /><span>{{ history.err }}</span></div>
      <Empty v-else-if="history.loading" title="加载中" />
      <Empty v-else-if="!history.items.length" title="暂无扫描记录" body="启动扫描后，完成或停止的任务会显示在这里。" />
      <div v-else class="table-wrap"><table class="ops-table"><thead><tr><th>完成时间</th><th>扫描范围</th><th>结果</th><th>已扫 / 跳过</th><th>检出</th></tr></thead>
        <tbody><tr v-for="s in history.items" :key="s.id">
          <td class="mono">{{ fmt(s.finishedAt) }}</td>
          <td><strong>{{ MODE_LABEL[s.mode] }}</strong><small>{{ s.mode === 'custom' ? (s.resolvedDisplayPaths || []).join('、') : (s.mode === 'full' ? '授权数据卷' : '授权目录 · 可执行文件') }}</small></td>
          <td><Badge :tone="s.state === 'completed' ? 'ok' : 'neutral'">{{ s.state === 'completed' ? '已完成' : SCAN_STATE_LABEL[s.state] }}</Badge></td>
          <td class="mono">{{ num(s.scannedFiles) }} / {{ num(s.skippedFiles) }}</td>
          <td>{{ s.detectedFiles }} <button v-if="s.detectedFiles" type="button" class="btn quiet" @click="$router !== undefined || (location.hash = 'threats')">查看威胁</button></td>
        </tr></tbody></table></div>
    </section>

    <!-- 目录选择器 -->
    <dialog class="dialog" ref="scanPickerDlg" @cancel.prevent="picker.open = false" @click.self="picker.open = false">
      <div class="dialog-head"><div><h2>选择扫描目录</h2></div><button class="icon-btn" type="button" aria-label="关闭弹窗" @click="picker.open = false"><Ic k="x" /></button></div>
      <div class="dialog-body">
        <p class="picker-intro">选择飞牛已授权给本应用的一个目录。</p>
        <div v-if="picker.err" class="ops-note"><Ic k="alert" :n="16" /><span>{{ picker.err }}</span></div>
        <Empty v-else-if="picker.loading" title="加载中" />
        <Empty v-else-if="!picker.items.length" title="没有可用目录" body="请先在飞牛「应用中心 → 儒牛安全中心 → 应用访问权限」授权目录。" />
        <div v-else class="path-list">
          <label v-for="d in picker.items" :key="d.id" class="path-row" :class="{ selected: picker.value === d.id }">
            <input type="radio" name="scan-dir" :value="d.id" :checked="picker.value === d.id" @change="pick(d)">
            <Ic k="folder" :n="14" /><span class="mono">{{ d.displayPath }}</span>
          </label>
        </div>
      </div>
      <div class="dialog-footer">
        <button type="button" class="btn" @click="picker.open = false">取消</button>
        <button type="button" class="btn primary" :disabled="!picker.value" @click="useDir">使用此目录</button>
      </div>
    </dialog>
  </div>
</template>
