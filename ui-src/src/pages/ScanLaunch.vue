<script setup>
import { tr } from '../i18n/index.js'
/* 2 · 扫描中心（发起页）：三种方式入口 + 扫描历史。进度 / 检出 / 控制都在任务详情页（ScanTask.vue，#scan/<id>），
   本页只保留一条「有任务在进行」的横幅引过去，不再重复渲染当前任务区块。 */
import { watch, ref, computed, reactive, onMounted } from 'vue'
import { store, enginesEnabled, hasEngine, fmt, num, MODE_LABEL, SCAN_STATE_LABEL, scanTerminal, onPoll, startedScan, toast, scansPrefetch } from '../core.js'
import * as api from '../api.js'
import SkyGlyph from '../components/SkyGlyph.vue'
const { get, post } = api
import { coverageNotice, coverageShort } from '../scanOutcome.js'
import { useList } from '../useList.js'
import { goto, useRoute } from '../router.js'
import Ic from '../components/Ic.vue'
import Badge from '../components/Badge.vue'
import Empty from '../components/Empty.vue'

const active = computed(() => (store.active && !scanTerminal(store.active) ? store.active : null))
const disabledReason = computed(() => active.value ? tr('已有扫描任务在进行。', 'A scan is already in progress.') : (!hasEngine.value ? tr('未启用引擎，请先前往设置。', 'No engine is enabled. Enable one in Settings first.') : ''))

const route = useRoute()
const custom = computed(() => route.query.mode === 'custom')
const target = ref(null)
const expanded = ref(true)
const settingsOpen = ref(false)
const help = ref('')
// Only the offline API exports authorizeDemo. Never open a local file picker.
const demo = typeof Reflect.get(api, 'authorizeDemo') === 'function'
const engineText = computed(() => [...enginesEnabled.value, store.overview?.heuristic && tr('启发式检测', 'Heuristic detection')].filter(Boolean).join(' + ') || tr('未启用', 'Disabled'))
const engines = [
  ['kaspersky', 'Kaspersky', tr('使用 Kaspersky 引擎检测恶意文件。', 'Use Kaspersky to detect malicious files.')],
  ['clamav', 'ClamAV', tr('使用 ClamAV 病毒库匹配已知威胁。', 'Match known threats against ClamAV definitions.')],
  ['yaraX', 'YARA-X', tr('根据 YARA-X 规则匹配文件特征。', 'Match file characteristics against YARA-X rules.')],
  ['heuristic', tr('启发式检测', 'Heuristic detection'), tr('根据可疑特征识别潜在威胁。', 'Identify potential threats from suspicious characteristics.')],
]
const MODES = [
  { id: 'quick', icon: 'quick', label: tr('快速扫描', 'Quick scan'), desc: tr('抽查已授权共享目录中的可执行文件。', 'Spot-check executables in authorized shared folders.') },
  { id: 'full', icon: 'scan', label: tr('全盘扫描', 'Full scan'), desc: tr('检查所有已授权且已挂载的数据卷。', 'Check all mounted volumes you have authorized.') },
  { id: 'custom', icon: 'custom', label: tr('自定义扫描', 'Custom scan'), desc: tr('选择要检查的文件或目录。', 'Select a file or folder to check.') },
]
const starting = ref('')
const picker = reactive({ open: false, file: false, items: [], loading: false, err: '', picked: null })
async function openPicker(file = false) {
  if (file && !demo) return toast(tr('请在 NAS 文件管理器中右键单个文件，选择「用 Runiu Antivirus 扫描」。', 'In the NAS file manager, right-click a single file and choose “Scan with Runiu Antivirus”.'))
  Object.assign(picker, { open: true, file, items: [], loading: !file, err: '', picked: null })
  if (file) {
    picker.items = [{ id: 'demo-file', displayPath: '/共享/演示文件.pdf' }]
    return
  }
  const r = await get('/directories')
  if (picker.file) return
  picker.loading = false
  if (!r.ok) { picker.err = r.error.message; return }
  picker.items = r.data.items || []
}
function useTarget() {
  if (!picker.picked) return
  target.value = { ...picker.picked, file: picker.file }
  picker.open = false
}
async function start(mode) {
  if (starting.value) return
  if (disabledReason.value) return toast(disabledReason.value)
  const body = { mode }
  if (mode === 'custom') {
    if (!target.value) return openPicker()
    if (target.value.file && demo) Object.assign(body, { mode: 'file', targetPath: target.value.displayPath })
    else body.targetDirectoryId = target.value.id
  }
  starting.value = mode
  try {
    const r = await post('/scans', body)
    if (!r.ok) return toast(r.error.message || tr('启动失败', 'Failed to start scan'))
    startedScan(r.data)
    goto('scan', String(r.data.id), {})
  } finally { starting.value = '' }
}

/* 历史：首载吃 bootstrap 的并行预取（scansPrefetch），没有就挂载即发——两条路都不等轮询第一拍。
 * 以前只挂 onPoll：组件已挂载却要等下一个 tick 才发 /scans，是「首次打开历史列表慢」的第二段空白。 */
const history = useList(() => get('/scans?limit=50'), {
  map: d => (d.items || []).filter(scanTerminal).sort((a,b) => String(b.finishedAt).localeCompare(String(a.finishedAt))),
  initial: scansPrefetch,
})
onMounted(() => { void history.load() })
onPoll(() => { void history.load() })
/* 扫描范围文案：历史表用全量路径 */
const historyScope = (s) => {
  const paths = s.resolvedDisplayPaths || []
  if (s.mode === 'custom') return paths.join(tr('、', ', ')) || tr('指定目录', 'Selected folder')
  if (s.mode === 'file') return s.targetPath || paths[0] || tr('单个文件', 'Single file')
  if (s.mode === 'full') return tr('授权数据卷', 'Authorized volumes')
  return paths.length ? tr('授权目录 · 可执行文件', 'Authorized folders · Executables') : MODE_LABEL[s.mode]
}
/* 历史行的引擎列：用任务启动时的快照，不读当前设置（用户 m06438 ③：只显示 ClamAV，卡巴斯基无处可见） */
const enginesOf = (s) => { const sp = s.snapshot || {}; const n = [sp.kaspersky && 'Kaspersky', sp.clamav && 'ClamAV', sp.yaraX && 'YARA-X'].filter(Boolean); return n.length ? n.join(' + ') : '—' }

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
  <div class="wb-page sc-page sl-page">
    <section id="scan-commands" tabindex="-1" class="sc-box sl-card" :aria-label="tr('扫描方式', 'Scan types')">
      <h2 v-if="custom" class="sl-heading">{{ tr('新建扫描', 'New scan') }}<button class="btn quiet" @click="goto('scan')">{{ tr('返回扫描方式', 'Back to scan types') }}</button></h2>
      <h2 v-else><button class="sl-heading" :aria-expanded="expanded" @click="expanded = !expanded">{{ tr('新建扫描', 'New scan') }}<Ic k="chevron-right" :n="14" /></button></h2>
      <div v-if="custom" class="sl-custom">
        <h3>{{ tr('自定义扫描', 'Custom scan') }}</h3>
        <table class="sl-path"><thead><tr><th>{{ tr('文件或目录路径', 'File or folder path') }}</th><th>{{ tr('操作', 'Actions') }}</th></tr></thead>
          <tbody><tr v-if="target"><td><Ic :k="target.file ? 'file' : 'folder'" /> {{ target.displayPath }}</td><td><button class="btn quiet" @click="target = null">{{ tr('移除', 'Remove') }}</button></td></tr>
            <tr v-else><td colspan="2">{{ tr('每次可选择一个文件或目录。', 'Select one file or folder at a time.') }}</td></tr></tbody>
        </table>
        <div class="sl-add"><button @click="openPicker(true)"><Ic k="plus" />{{ tr('添加文件', 'Add file') }}</button><button @click="openPicker()"><Ic k="plus" />{{ tr('添加目录', 'Add folder') }}</button></div>
        <div class="sl-row"><h3>{{ tr('扫描选项', 'Scan options') }}</h3><button class="btn quiet" @click="goto('settings')">{{ tr('转到配置', 'Open settings') }}</button></div>
        <div class="sl-options">
          <div v-for="[key, label, hint] in engines" :key="key">
            <label><input type="checkbox" disabled :checked="!!store.overview?.[key]">{{ label }}</label>
            <button class="sl-info" :aria-label="label + tr(' 说明', ' help')" :aria-expanded="help === key" @click="help = help === key ? '' : key">i</button>
            <p v-if="help === key">{{ hint }}</p>
          </div>
        </div>
        <div class="sl-row"><span>{{ tr('以上为当前配置，只能在设置中修改。', 'These options can only be changed in Settings.') }}</span><button class="btn primary" :disabled="!target || !!disabledReason || !!starting" @click="start('custom')">{{ starting ? tr('启动中…', 'Starting…') : tr('开始扫描', 'Start scan') }}</button></div>
      </div>
      <div v-else-if="expanded" class="sl-columns">
        <div>
          <h3>{{ tr('扫描 NAS', 'Scan NAS') }}</h3>
          <div v-for="m in MODES" :key="m.id" class="ops-command sl-mode">
            <button :class="{ primary: m.id === 'quick' }" :aria-label="m.id === 'quick' ? tr('开始扫描', 'Start scan') : m.label" :aria-describedby="'sl-'+m.id" :disabled="!!disabledReason || !!starting" @click="m.id === 'custom' ? goto('scan', { mode: 'custom' }) : start(m.id)">
              <SkyGlyph :name="m.icon" :size="34" />
              <span :id="'sl-'+m.id"><strong>{{ starting === m.id ? tr('启动中…', 'Starting…') : m.label }}</strong>{{ m.desc }}</span>
            </button>
          </div>
        </div>
        <div class="sl-guide">
          <h3>{{ tr('如何选择？', 'Which scan should I choose?') }}</h3>
          <p>{{ tr('首次检查 NAS，建议选择全盘扫描。它会遍历已授权的数据卷，文件越多，所需时间越长。', 'For your first NAS check, choose Full scan. It checks all authorized volumes. More files take longer to scan.') }}</p>
          <p>{{ tr('日常检查可用快速扫描。它只抽查共享目录中的可执行文件，不能替代全盘扫描。要检查某个下载文件或目录，请选择自定义扫描。', 'For routine checks, Quick scan samples only executables in shared folders. It does not replace a full scan. To check a specific download or folder, choose Custom scan.') }}</p>
          <p>{{ tr('所有扫描都受 NAS 授权范围限制。未授权的路径不会被访问，超过单文件大小上限的文件会跳过。', 'All scans respect NAS permissions. Unauthorized paths are never accessed. Files over the size limit are skipped.') }}</p>
        </div>
      </div>
      <div v-if="active" class="ops-note" role="status"><Ic k="clock" /><span>{{ MODE_LABEL[active.mode] }} · {{ SCAN_STATE_LABEL[active.state] }}</span><button class="btn quiet" @click="goto('scan', String(active.id), {})">{{ tr('查看进度', 'View progress') }}</button></div>
      <div v-else-if="disabledReason" class="ops-note"><Ic k="info" /><span>{{ disabledReason }}</span><button class="btn quiet" @click="goto('settings')">{{ tr('去设置', 'Open settings') }}</button></div>
    </section>
    <section v-if="!custom" class="sc-box sl-card">
      <h2><button class="sl-heading" :aria-expanded="settingsOpen" @click="settingsOpen = !settingsOpen">{{ tr('扫描设置', 'Scan settings') }}<Ic k="chevron-right" :n="14" /></button></h2>
      <div v-if="settingsOpen" class="sl-row"><span>{{ tr('检测引擎：', 'Detection engines: ') }}{{ engineText }}</span><button class="btn quiet" @click="goto('settings')">{{ tr('转到配置', 'Open settings') }}</button></div>
    </section>

    <section v-if="!custom" class="sc-box sc-grid">
      <div class="sc-bar sc-bar--rule"><h2 class="sc-rule">{{ tr('扫描历史', 'Scan history') }}</h2><span>{{ tr('最近完成优先', 'Most recently finished first') }}</span></div>
      <div v-if="history.refreshFailed" class="ops-note adm-warn">{{ tr('刷新失败：', 'Refresh failed: ') }}{{ history.refreshFailed }}{{ tr('。已保留上次数据。', '. Showing previous data.') }}<button type="button" class="btn quiet" @click="history.load">{{ tr('重试', 'Retry') }}</button></div>
      <Empty v-if="history.err" :title="tr('加载失败', 'Failed to load')" :body="history.err" :retry-label="tr('重试', 'Retry')" @retry="history.load" />
      <Empty v-else-if="history.loading" :title="tr('加载中', 'Loading')" />
      <Empty v-else-if="!history.items.length" :title="tr('暂无扫描记录', 'No scans yet')" :body="tr('启动扫描后，完成或停止的任务会显示在这里。', 'Completed and stopped scans will appear here.')" />
      <div v-else class="sc-scroll"><table class="sc-table sc-history"><thead><tr><th>{{ tr('完成时间', 'Finished') }}</th><th class="sc-wide">{{ tr('扫描范围', 'Scope') }}</th><th>{{ tr('引擎', 'Engines') }}</th><th>{{ tr('结果', 'Result') }}</th><th>{{ tr('已扫 / 跳过', 'Scanned / skipped') }}</th><th>{{ tr('检出', 'Detections') }}</th><th class="sc-short">{{ tr('操作', 'Actions') }}</th></tr></thead>
        <tbody><tr v-for="s in history.items" :key="s.id">
          <td :data-l="tr('完成时间', 'Finished')">{{ fmt(s.finishedAt) }}</td>
          <td :data-l="tr('扫描范围', 'Scope')"><strong>{{ MODE_LABEL[s.mode] }}</strong><small :title="historyScope(s)">{{ historyScope(s) }}</small></td>
          <td :data-l="tr('引擎', 'Engines')">{{ enginesOf(s) }}</td>
          <td :data-l="tr('结果', 'Result')"><Badge :tone="coverageNotice(s) ? 'warn' : s.state === 'completed' ? 'ok' : 'neutral'">{{ SCAN_STATE_LABEL[s.state] || s.state }}</Badge><small v-if="coverageNotice(s)" class="adm-warn ops-cover" :title="coverageNotice(s)">{{ coverageShort(s) }}</small></td>
          <td class="mono" :data-l="tr('已扫 / 跳过', 'Scanned / skipped')">{{ num(s.scannedFiles) }} / {{ num(s.skippedFiles) }}</td>
          <td :data-l="tr('检出', 'Detections')">{{ s.detectedFiles }} <button v-if="s.detectedFiles" type="button" class="btn quiet" @click="goto('threats', { scanId: s.id })">{{ tr('查看威胁', 'View threats') }}</button></td>
          <td :data-l="tr('操作', 'Actions')"><button type="button" class="btn quiet" :aria-label="tr(`查看扫描 ${s.id} 详情`, `View details for scan ${s.id}`)" @click="goto('scan', String(s.id), {})">{{ tr('详情', 'Details') }}</button></td>
        </tr></tbody></table></div>
    </section>

    <!-- 目录选择器 -->
    <dialog class="dialog sc-picker" :aria-label="picker.file ? tr('选择演示文件', 'Select demo file') : tr('选择扫描目录', 'Select scan folder')" ref="scanPickerDlg" @cancel.prevent="picker.open = false" @click.self="picker.open = false">
      <div class="dialog-head"><div><h2>{{ picker.file ? tr('选择演示文件', 'Select demo file') : tr('选择扫描目录', 'Select scan folder') }}</h2></div><button class="icon-btn" type="button" :aria-label="tr('关闭弹窗', 'Close dialog')" @click="picker.open = false"><Ic k="x" /></button></div>
      <div class="dialog-body" :class="{ 'has-picker': !picker.loading && picker.items.length > 0 }">
        <p class="sc-meta">{{ picker.file ? tr('仅使用预设示例，不读取或上传本机文件。', 'Only a preset sample is used. No local files are read or uploaded.') : tr('选择飞牛已授权给本应用的一个目录。', 'Select a folder authorized for this app in fnOS.') }}</p>
        <div v-if="picker.err" class="ops-note"><Ic k="alert" :n="16" /><span>{{ picker.err }}</span></div>
        <Empty v-else-if="picker.loading" :title="tr('加载中', 'Loading')" />
        <Empty v-else-if="!picker.items.length" :title="tr('没有可用目录', 'No folders available')" :body="tr('请先在飞牛「应用中心 → Runiu Antivirus → 应用访问权限」授权目录。', 'Grant folder access in fnOS under App Center → Runiu Antivirus → App permissions.')" />
        <div v-else class="sc-paths">
          <label v-for="d in picker.items" :key="d.id" class="sc-path" :class="{ selected: picker.picked?.id === d.id }">
            <input type="radio" name="scan-dir" :value="d.id" :checked="picker.picked?.id === d.id" @change="picker.picked = d">
            <Ic :k="picker.file ? 'file' : 'folder'" :n="14" /><span class="mono">{{ d.displayPath }}</span>
          </label>
        </div>
      </div>
      <div class="dialog-footer">
        <button type="button" class="btn" @click="picker.open = false">{{ tr('取消', 'Cancel') }}</button>
        <button type="button" class="btn primary" :disabled="!picker.picked" @click="useTarget">{{ picker.file ? tr('使用此文件', 'Use this file') : tr('使用此目录', 'Use this folder') }}</button>
      </div>
    </dialog>
  </div>
</template>
