<script setup>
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
const disabledReason = computed(() => active.value ? '已有扫描任务在进行。' : (!hasEngine.value ? '未启用引擎，请先前往设置。' : ''))

const route = useRoute()
const custom = computed(() => route.query.mode === 'custom')
const target = ref(null)
const expanded = ref(true)
const settingsOpen = ref(false)
const help = ref('')
// Only the offline API exports authorizeDemo. Never open a local file picker.
const demo = typeof Reflect.get(api, 'authorizeDemo') === 'function'
const engineText = computed(() => [...enginesEnabled.value, store.overview?.heuristic && '启发式检测'].filter(Boolean).join(' + ') || '未启用')
const engines = [
  ['kaspersky', 'Kaspersky', '使用 Kaspersky 引擎检测恶意文件。'],
  ['clamav', 'ClamAV', '使用 ClamAV 病毒库匹配已知威胁。'],
  ['yaraX', 'YARA-X', '根据 YARA-X 规则匹配文件特征。'],
  ['heuristic', '启发式检测', '根据可疑特征识别潜在威胁。'],
]
const MODES = [
  { id: 'quick', icon: 'quick', label: '快速扫描', desc: '抽查已授权共享目录中的可执行文件。' },
  { id: 'full', icon: 'scan', label: '全盘扫描', desc: '检查所有已授权且已挂载的数据卷。' },
  { id: 'custom', icon: 'custom', label: '自定义扫描', desc: '选择要检查的文件或目录。' },
]
const starting = ref('')
const picker = reactive({ open: false, file: false, items: [], loading: false, err: '', picked: null })
async function openPicker(file = false) {
  if (file && !demo) return toast('请在 NAS 文件管理器中右键单个文件，选择「用 Runiu Antivirus 扫描」。')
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
    if (!r.ok) return toast(r.error.message || '启动失败')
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
  if (s.mode === 'custom') return paths.join('、') || '指定目录'
  if (s.mode === 'file') return s.targetPath || paths[0] || '单个文件'
  if (s.mode === 'full') return '授权数据卷'
  return paths.length ? '授权目录 · 可执行文件' : MODE_LABEL[s.mode]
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
    <section id="scan-commands" tabindex="-1" class="sc-box sl-card" aria-label="扫描方式">
      <h2 v-if="custom" class="sl-heading">新建扫描<button class="btn quiet" @click="goto('scan')">返回扫描方式</button></h2>
      <h2 v-else><button class="sl-heading" :aria-expanded="expanded" @click="expanded = !expanded">新建扫描<Ic k="chevron-right" :n="14" /></button></h2>
      <div v-if="custom" class="sl-custom">
        <h3>自定义扫描</h3>
        <table class="sl-path"><thead><tr><th>文件或目录路径</th><th>操作</th></tr></thead>
          <tbody><tr v-if="target"><td><Ic :k="target.file ? 'file' : 'folder'" /> {{ target.displayPath }}</td><td><button class="btn quiet" @click="target = null">移除</button></td></tr>
            <tr v-else><td colspan="2">每次可选择一个文件或目录。</td></tr></tbody>
        </table>
        <div class="sl-add"><button @click="openPicker(true)"><Ic k="plus" />添加文件</button><button @click="openPicker()"><Ic k="plus" />添加目录</button></div>
        <div class="sl-row"><h3>扫描选项</h3><button class="btn quiet" @click="goto('settings')">转到配置</button></div>
        <div class="sl-options">
          <div v-for="[key, label, hint] in engines" :key="key">
            <label><input type="checkbox" disabled :checked="!!store.overview?.[key]">{{ label }}</label>
            <button class="sl-info" :aria-label="label + ' 说明'" :aria-expanded="help === key" @click="help = help === key ? '' : key">i</button>
            <p v-if="help === key">{{ hint }}</p>
          </div>
        </div>
        <div class="sl-row"><span>以上为当前配置，只能在设置中修改。</span><button class="btn primary" :disabled="!target || !!disabledReason || !!starting" @click="start('custom')">{{ starting ? '启动中…' : '开始扫描' }}</button></div>
      </div>
      <div v-else-if="expanded" class="sl-columns">
        <div>
          <h3>扫描 NAS</h3>
          <div v-for="m in MODES" :key="m.id" class="ops-command sl-mode">
            <button :class="{ primary: m.id === 'quick' }" :aria-label="m.id === 'quick' ? '开始扫描' : m.label" :aria-describedby="'sl-'+m.id" :disabled="!!disabledReason || !!starting" @click="m.id === 'custom' ? goto('scan', { mode: 'custom' }) : start(m.id)">
              <SkyGlyph :name="m.icon" :size="34" />
              <span :id="'sl-'+m.id"><strong>{{ starting === m.id ? '启动中…' : m.label }}</strong>{{ m.desc }}</span>
            </button>
          </div>
        </div>
        <div class="sl-guide">
          <h3>如何选择？</h3>
          <p>首次检查 NAS，建议选择全盘扫描。它会遍历已授权的数据卷，文件越多，所需时间越长。</p>
          <p>日常检查可用快速扫描。它只抽查共享目录中的可执行文件，不能替代全盘扫描。要检查某个下载文件或目录，请选择自定义扫描。</p>
          <p>所有扫描都受 NAS 授权范围限制。未授权的路径不会被访问，超过单文件大小上限的文件会跳过。</p>
        </div>
      </div>
      <div v-if="active" class="ops-note" role="status"><Ic k="clock" /><span>{{ MODE_LABEL[active.mode] }} · {{ SCAN_STATE_LABEL[active.state] }}</span><button class="btn quiet" @click="goto('scan', String(active.id), {})">查看进度</button></div>
      <div v-else-if="disabledReason" class="ops-note"><Ic k="info" /><span>{{ disabledReason }}</span><button class="btn quiet" @click="goto('settings')">去设置</button></div>
    </section>
    <section v-if="!custom" class="sc-box sl-card">
      <h2><button class="sl-heading" :aria-expanded="settingsOpen" @click="settingsOpen = !settingsOpen">扫描设置<Ic k="chevron-right" :n="14" /></button></h2>
      <div v-if="settingsOpen" class="sl-row"><span>检测引擎：{{ engineText }}</span><button class="btn quiet" @click="goto('settings')">转到配置</button></div>
    </section>

    <section v-if="!custom" class="sc-box sc-grid">
      <div class="sc-bar sc-bar--rule"><h2 class="sc-rule">扫描历史</h2><span>最近完成优先</span></div>
      <div v-if="history.refreshFailed" class="ops-note adm-warn">刷新失败：{{ history.refreshFailed }}。已保留上次数据。<button type="button" class="btn quiet" @click="history.load">重试</button></div>
      <Empty v-if="history.err" title="加载失败" :body="history.err" retry-label="重试" @retry="history.load" />
      <Empty v-else-if="history.loading" title="加载中" />
      <Empty v-else-if="!history.items.length" title="暂无扫描记录" body="启动扫描后，完成或停止的任务会显示在这里。" />
      <div v-else class="sc-scroll"><table class="sc-table sc-history"><thead><tr><th>完成时间</th><th class="sc-wide">扫描范围</th><th>引擎</th><th>结果</th><th>已扫 / 跳过</th><th>检出</th><th class="sc-short">操作</th></tr></thead>
        <tbody><tr v-for="s in history.items" :key="s.id">
          <td data-l="完成时间">{{ fmt(s.finishedAt) }}</td>
          <td data-l="扫描范围"><strong>{{ MODE_LABEL[s.mode] }}</strong><small :title="historyScope(s)">{{ historyScope(s) }}</small></td>
          <td data-l="引擎">{{ enginesOf(s) }}</td>
          <td data-l="结果"><Badge :tone="coverageNotice(s) ? 'warn' : s.state === 'completed' ? 'ok' : 'neutral'">{{ SCAN_STATE_LABEL[s.state] || s.state }}</Badge><small v-if="coverageNotice(s)" class="adm-warn ops-cover" :title="coverageNotice(s)">{{ coverageShort(s) }}</small></td>
          <td class="mono" data-l="已扫 / 跳过">{{ num(s.scannedFiles) }} / {{ num(s.skippedFiles) }}</td>
          <td data-l="检出">{{ s.detectedFiles }} <button v-if="s.detectedFiles" type="button" class="btn quiet" @click="goto('threats', { scanId: s.id })">查看威胁</button></td>
          <td data-l="操作"><button type="button" class="btn quiet" :aria-label="`查看扫描 ${s.id} 详情`" @click="goto('scan', String(s.id), {})">详情</button></td>
        </tr></tbody></table></div>
    </section>

    <!-- 目录选择器 -->
    <dialog class="dialog sc-picker" :aria-label="picker.file ? '选择演示文件' : '选择扫描目录'" ref="scanPickerDlg" @cancel.prevent="picker.open = false" @click.self="picker.open = false">
      <div class="dialog-head"><div><h2>{{ picker.file ? '选择演示文件' : '选择扫描目录' }}</h2></div><button class="icon-btn" type="button" aria-label="关闭弹窗" @click="picker.open = false"><Ic k="x" /></button></div>
      <div class="dialog-body" :class="{ 'has-picker': !picker.loading && picker.items.length > 0 }">
        <p class="sc-meta">{{ picker.file ? '仅使用预设示例，不读取或上传本机文件。' : '选择飞牛已授权给本应用的一个目录。' }}</p>
        <div v-if="picker.err" class="ops-note"><Ic k="alert" :n="16" /><span>{{ picker.err }}</span></div>
        <Empty v-else-if="picker.loading" title="加载中" />
        <Empty v-else-if="!picker.items.length" title="没有可用目录" body="请先在飞牛「应用中心 → Runiu Antivirus → 应用访问权限」授权目录。" />
        <div v-else class="sc-paths">
          <label v-for="d in picker.items" :key="d.id" class="sc-path" :class="{ selected: picker.picked?.id === d.id }">
            <input type="radio" name="scan-dir" :value="d.id" :checked="picker.picked?.id === d.id" @change="picker.picked = d">
            <Ic :k="picker.file ? 'file' : 'folder'" :n="14" /><span class="mono">{{ d.displayPath }}</span>
          </label>
        </div>
      </div>
      <div class="dialog-footer">
        <button type="button" class="btn" @click="picker.open = false">取消</button>
        <button type="button" class="btn primary" :disabled="!picker.picked" @click="useTarget">{{ picker.file ? '使用此文件' : '使用此目录' }}</button>
      </div>
    </dialog>
  </div>
</template>
