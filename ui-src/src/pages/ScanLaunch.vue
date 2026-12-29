<script setup>
/* 2 · 扫描中心（发起页）：三种方式入口 + 扫描历史。进度 / 检出 / 控制都在任务详情页（ScanTask.vue，#scan/<id>），
   本页只保留一条「有任务在进行」的横幅引过去，不再重复渲染当前任务区块。 */
import { watch, ref, computed, reactive, onMounted } from 'vue'
import { store, hasEngine, icon, fmt, num, MODE_LABEL, SCAN_STATE_LABEL, scanTerminal, onPoll, startedScan, toast, scansPrefetch } from '../core.js'
import { get, post } from '../api.js'
import { coverageNotice, coverageShort } from '../scanOutcome.js'
import { useList } from '../useList.js'
import { goto } from '../router.js'
import Ic from '../components/Ic.vue'
import Badge from '../components/Badge.vue'
import Empty from '../components/Empty.vue'

const active = computed(() => (store.active && !scanTerminal(store.active) ? store.active : null))
const disabledReason = computed(() => active.value ? '已有扫描任务在进行。' : (!hasEngine.value ? '未启用引擎，请先前往设置。' : ''))

const MODES = [
  { id: 'quick', icon: 'zap', label: '授权目录', desc: '抽样检查已授权共享目录中的可执行文件。' },
  { id: 'custom', icon: 'folder', label: '指定目录', desc: '只检查所选目录中的文件。' },
  { id: 'full', icon: 'hard-drive', label: '授权的数据卷', desc: '遍历全部已授权的已挂载数据卷。' },
]
const starting = ref('')
/* 指定目录：单选卷或目录；未选不能「使用此目录」 */
const picker = reactive({ open: false, items: [], value: '', loading: false, err: '', picked: null })
/* 4.1.9 修复：此前是 ref()，但模板/watcher 按 reactive 写（picker.open）→ watcher 读到 undefined 永不触发，
   目录选择器自 4.0.0 起从未打开过（真机 Playwright 点「选择目录」无 dialog[open]）。与 Plans/Monitor 统一 reactive。 */
async function openPicker() {
  Object.assign(picker, { open: true, items: [], value: '', loading: true, err: '', picked: null })
  const r = await get('/directories')
  picker.loading = false
  if (!r.ok) { picker.err = r.error.message; return }
  picker.items = r.data.items || []
}
function pick(d) { picker.value = d.id; picker.picked = d }
async function useDir() {
  const d = picker.picked
  if (!d) return
  picker.open = false
  await start('custom', d.id)
}
/* 发起成功 → 直达任务详情页（进度 / 检出 / 终态弹窗都在那里） */
async function start(mode, dirId) {
  if (disabledReason.value) return toast(disabledReason.value)
  if (mode === 'custom' && !dirId) return openPicker()
  starting.value = mode
  try {
    const r = await post('/scans', mode === 'custom' ? { mode, targetDirectoryId: dirId } : { mode })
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
  <div class="wb-page ops-page">
    <div class="page-heading"><div><h1>扫描中心</h1><p>选择扫描范围发起扫描；进度、检出与结果在任务详情页查看。</p></div></div>

    <section id="scan-commands" tabindex="-1" style="scroll-margin-top: 6rem" class="ops-commands" aria-label="扫描方式">
      <div v-for="m in MODES" :key="m.id" class="ops-command">        <span class="ops-icon"><Ic :k="m.icon" :n="20" /></span>
        <div><h2>{{ MODE_LABEL[m.id] }}</h2><small>{{ m.desc }}</small></div>
        <span class="ops-range">{{ m.label }}</span>
        <button type="button" class="btn" :class="m.id === 'quick' ? 'primary' : ''" :disabled="!!disabledReason || starting === m.id" @click="start(m.id)">
          <Ic :k="m.id === 'custom' ? 'folder' : 'play'" :n="16" />{{ starting === m.id ? '启动中…' : (m.id === 'custom' ? '选择目录' : '开始扫描') }}
        </button>
      </div>
    </section>
    <!-- 有任务在进行：不在这里重复渲染进度，给一条能直接跳到任务页的横幅 -->
    <div v-if="active" class="ops-note adm-warn" role="status"><Ic k="alert" :n="16" /><span>{{ disabledReason }}</span><button type="button" class="btn quiet" @click="goto('scan', String(active.id), {})"><Ic k="expand" :n="16" />查看进度</button></div>
    <div v-else-if="disabledReason" class="ops-note"><Ic k="info" :n="16" /><span>{{ disabledReason }}</span></div>
    <div class="ops-note"><Ic k="info" :n="16" /><span>快速扫描只检查可执行文件；全盘扫描遍历已授权的数据卷。超过单文件上限的文件将跳过。</span></div>

    <section class="panel ops-panel">
      <div class="panel-head"><div><h2>扫描历史</h2><p>按结束时间排列</p></div></div>
      <div v-if="history.refreshFailed" class="ops-note adm-warn">刷新失败：{{ history.refreshFailed }}。已保留上次数据。<button type="button" class="btn quiet" @click="history.load">重试</button></div>
      <Empty v-if="history.err" title="加载失败" :body="history.err" retry-label="重试" @retry="history.load" />
      <Empty v-else-if="history.loading" title="加载中" />
      <Empty v-else-if="!history.items.length" title="暂无扫描记录" body="启动扫描后，完成或停止的任务会显示在这里。" />
      <div v-else class="table-wrap capped-scroll"><table class="ops-table"><thead><tr><th>完成时间</th><th>扫描范围</th><th>引擎</th><th>结果</th><th>已扫 / 跳过</th><th>检出</th><th><span class="sr-only">操作</span></th></tr></thead>
        <tbody><tr v-for="s in history.items" :key="s.id">
          <td class="mono" data-l="完成时间">{{ fmt(s.finishedAt) }}</td>
          <td data-l="扫描范围"><strong>{{ MODE_LABEL[s.mode] }}</strong><small :title="historyScope(s)">{{ historyScope(s) }}</small></td>
          <td data-l="引擎">{{ enginesOf(s) }}</td>
          <td class="ops-result" data-l="结果"><Badge :tone="coverageNotice(s) ? 'warn' : s.state === 'completed' ? 'ok' : 'neutral'">{{ SCAN_STATE_LABEL[s.state] || s.state }}</Badge><small v-if="coverageNotice(s)" class="adm-warn ops-cover" :title="coverageNotice(s)">{{ coverageShort(s) }}</small></td>
          <td class="mono" data-l="已扫 / 跳过">{{ num(s.scannedFiles) }} / {{ num(s.skippedFiles) }}</td>
          <td data-l="检出">{{ s.detectedFiles }} <button v-if="s.detectedFiles" type="button" class="btn quiet" @click="goto('threats', { scanId: s.id })">查看威胁</button></td>
          <td class="ops-row-actions"><button type="button" class="btn quiet" :aria-label="`查看扫描 ${s.id} 详情`" @click="goto('scan', String(s.id), {})">详情</button></td>
        </tr></tbody></table></div>
    </section>

    <!-- 目录选择器 -->
    <dialog class="dialog" ref="scanPickerDlg" @cancel.prevent="picker.open = false" @click.self="picker.open = false">
      <div class="dialog-head"><div><h2>选择扫描目录</h2></div><button class="icon-btn" type="button" aria-label="关闭弹窗" @click="picker.open = false"><Ic k="x" /></button></div>
      <div class="dialog-body" :class="{ 'has-picker': !picker.loading && picker.items.length > 0 }">
        <p class="picker-intro">选择飞牛已授权给本应用的一个目录。</p>
        <div v-if="picker.err" class="ops-note"><Ic k="alert" :n="16" /><span>{{ picker.err }}</span></div>
        <Empty v-else-if="picker.loading" title="加载中" />
        <Empty v-else-if="!picker.items.length" title="没有可用目录" body="请先在飞牛「应用中心 → Runiu Antivirus → 应用访问权限」授权目录。" />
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
