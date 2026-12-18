<script setup>
/* 7 · 设置：草稿模式（输入只改草稿 → 保存才生效；与其它页「即改即生效」不同，此页按规格用保存按钮）
   4.1：《多引擎整合方案》P0 — 第三方签名库（SaneSecurity）+ PUA 开关
   4.1.5：第三方库不再逐库暴露给用户（太工程化），改为「增强防护」统一开关：
   开 → 恢复默认推荐组合（THIRD_PARTY_DEFAULT），关 → 全部不勾选；后端 enhanced 布尔同步生效
   4.2：方案 P1 — Kaspersky Anti-Virus（第三引擎）。默认关闭；开启保存后后端后台拉取部署
   （165 MB，慢链路要 10~15 分钟），本页轮询 /engines/kaspersky 显示进度，绝不阻塞保存 */
import { ref, reactive, computed, onMounted, onUnmounted } from 'vue'
import { toast, confirm } from '../core.js'
import { get, put, post } from '../api.js'
import Ic from '../components/Ic.vue'

const saved = ref({ clamav: true, yaraX: true, maxFileMiB: 100, clamavIdleMinutes: 15, enhanced: true, detectPUA: true, kaspersky: false, heuristic: true })
const draft = reactive({ clamav: true, yaraX: true, maxFileMiB: 100, clamavIdleMinutes: 15, enhanced: true, detectPUA: true, kaspersky: false, heuristic: true })
const loading = ref(true), err = ref(''), saving = ref(false)
const installed = ref([])        // [{id,installed,sigs,updated}] 已落盘状态，只用于副标题显示「已安装 N 条签名」
const loadDraft = () => Object.assign(draft, saved.value)
function accept(data, before) {
  if (Array.isArray(data?.thirdPartyInstalled)) installed.value = data.thirdPartyInstalled
  for (const key of Object.keys(saved.value)) {
    saved.value[key] = data[key]
    if (Object.is(draft[key], before[key])) draft[key] = data[key]
  }
}
const sig = (d) => JSON.stringify([d.clamav, d.yaraX, Number(d.maxFileMiB), Number(d.clamavIdleMinutes), d.enhanced, d.detectPUA, d.kaspersky, d.heuristic])
const dirty = computed(() => sig(draft) !== sig(saved.value))
// 引擎权重对齐（m05894 ①）：卡巴斯基可以独立承担扫描/监控，所以「全关」要把它算进去
const allOff = computed(() => !draft.clamav && !draft.yaraX && !draft.kaspersky && !draft.heuristic)
// 本次保存是否会把卡巴斯基「从关变开」→ 后端会自动关掉 ClamAV / YARA-X，保存前要让用户知道
const kvrtTurningOn = computed(() => draft.kaspersky && !saved.value.kaspersky && (draft.clamav || draft.yaraX))
async function load() {
  const before = JSON.parse(JSON.stringify({ ...draft }))
  const r = await get('/settings')
  loading.value = false
  if (!r.ok) { err.value = r.error.message; return }
  accept(r.data, before)
  err.value = ''
}
const sigInstalled = computed(() => installed.value.filter(i => i.installed).reduce((s, i) => s + (i.sigs || 0), 0))
function discard() { loadDraft(); toast('已还原为保存的设置') }
async function doSave(confirmDisableAll) {
  const before = JSON.parse(JSON.stringify({ ...draft }))
  saving.value = true
  try {
    const r = await put('/settings', { clamav: draft.clamav, yaraX: draft.yaraX, maxFileMiB: Number(draft.maxFileMiB), clamavIdleMinutes: Number(draft.clamavIdleMinutes),
      enhanced: draft.enhanced, detectPUA: draft.detectPUA, kaspersky: draft.kaspersky, heuristic: draft.heuristic, confirmDisableAll })
    if (!r.ok) { toast(r.error.message, 'danger'); return false }  // U2：确认框内失败留框
    accept(r.data, before)
    const notes = []
    if (draft.enhanced && !before.enhanced) notes.push('新增签名库将在下次「检查并更新」时下载')
    // 后端自动关掉了其他引擎（卡巴斯基从关变开）：明说，别让用户以为是自己误操作
    const autoOff = r.data?.enginesAutoDisabled
    if (autoOff?.length) notes.push(`已自动关闭 ${autoOff.join(' / ')}（Kaspersky开启时默认不使用其他引擎；如需双引擎可手动再开）`)
    if (r.data?.kasperskyDeployStarted) { notes.push('Kaspersky开始后台部署'); kvPoll(true) }
    toast(notes.length ? '设置已保存。' + notes.join('；') : '设置已保存')
  } finally { saving.value = false }
}

/* 卡巴斯基引擎状态面板：部署中每 2s 轮询，空闲/完成后停 */
const kv = ref({ phase: 'idle', running: false, available: false, received: 0, total: 0, log: [], error: '' })
let kvTimer = null
const kvPct = computed(() => kv.value.total ? Math.min(100, Math.floor(kv.value.received * 100 / kv.value.total)) : 0)
const kvLabel = computed(() => {
  const s = kv.value
  if (!draft.kaspersky && !saved.value.kaspersky) return '未开启'
  if (s.running) return s.phase === 'download' ? `正在部署 ${kvPct.value}%` : ({ check: '检查远端…', verify: '校验…', install: '安装…' }[s.phase] || '部署中…')
  if (s.available) return s.age_days != null && s.age_days >= 7 ? '有可用更新' : '已就绪'
  if (s.phase === 'failed') return '部署失败'
  return '待部署'
})
async function kvPoll(start = false) {
  if (start && !saved.value.kaspersky) return
  if (!saved.value.kaspersky) { if (kvTimer) clearInterval(kvTimer); kvTimer = null; return }
  const r = await get('/engines/kaspersky')
  if (r.ok) kv.value = r.data
  if (r.ok && r.data?.running) {
    if (!kvTimer) kvTimer = setInterval(() => kvPoll(), 2000)
  } else if (kvTimer) { clearInterval(kvTimer); kvTimer = null }
}
async function kvRetry() {
  const r = await post('/engines/kaspersky/deploy', { force: true })
  if (!r.ok) return toast(r.error.message, 'danger')
  toast(r.data?.started ? '已重新开始部署' : '部署已在进行中')
  kvPoll(true)
}
const fmtMB = (b) => (b ? (b / 1048576).toFixed(1) + ' MB' : '—')
onMounted(() => { load().then(() => { if (saved.value.kaspersky) kvPoll(true) }) })
onUnmounted(() => { if (kvTimer) clearInterval(kvTimer) })
function save() {
  if (saving.value || loading.value) return
  if (!dirty.value) return toast('设置未改变')
  const n1 = Number(draft.maxFileMiB), n2 = Number(draft.clamavIdleMinutes)
  if (!Number.isInteger(n1) || n1 < 1 || n1 > 4096) return toast('单文件上限需为 1–4096 的整数')
  if (!Number.isInteger(n2) || n2 < 0 || n2 > 1440) return toast('空闲回收需为 0–1440 的整数')
  if (kvrtTurningOn.value) {
    // 开启卡巴斯基 = 其他引擎自动关闭（m05936 用户确认）：保存前说清楚，包含部署中的回退行为
    confirm({
      title: '开启Kaspersky Anti-Virus？', confirmLabel: '开启并关闭其他引擎',
      body: '<div class="ops-note"><span>Kaspersky是最强引擎，开启后默认不再使用 ClamAV / YARA-X，以节省系统资源。'
        + '内置的 NAS 启发式规则（Windows 可执行落地、勒索说明文档等）仍然生效。</span></div>'
        + '<p class="muted" style="margin:8px 0 0">首次开启需要从Kaspersky官方下载约 165 MB 引擎，期间扫描暂时沿用当前引擎，部署完成后自动切换。如需双引擎，保存后可再手动打开 ClamAV / YARA-X。</p>',
      onConfirm: () => doSave(false),
    })
  } else if (allOff.value) {
    confirm({
      title: '关闭全部检测引擎？', confirmLabel: '确认无引擎运行', danger: true,
      body: '<div class="ops-note adm-warn"><span>新扫描无法启动，目录检测将停用。正在运行的任务继续使用启动时的配置。历史威胁记录和隔离文件不受影响。</span></div>',
      onConfirm: () => doSave(true),
    })
  } else doSave(false)
}
</script>

<template>
  <div class="wb-page adm-page">
    <div class="page-heading"><div><h1>设置</h1><p>配置检测引擎与资源限制。更改仅在保存后生效。</p></div></div>
    <div v-if="err" class="ops-note"><Ic k="alert" :n="16" /><span>{{ err }}</span></div>
    <form id="adm-settings" class="adm-stack" @submit.prevent="save">
      <section class="panel adm-panel">
        <div class="panel-head"><div><h2>检测引擎</h2><p>进行中的扫描沿用启动时的配置，新任务使用保存后的设置。</p></div></div>
        <label class="adm-line"><span><strong>Kaspersky Anti-Virus</strong><small>检测能力最强，适合作为主引擎。首次开启需下载约 165 MB。</small></span><input class="adm-switch" type="checkbox" role="switch" v-model="draft.kaspersky" :disabled="loading || saving"></label>
        <label class="adm-line"><span><strong>ClamAV</strong><small>基于病毒特征库检测已知威胁。</small></span><input class="adm-switch" type="checkbox" role="switch" v-model="draft.clamav" :disabled="loading || saving"></label>
        <label class="adm-line adm-line-last"><span><strong>YARA-X</strong><small>使用规则匹配可疑文件。</small></span><input class="adm-switch" type="checkbox" role="switch" v-model="draft.yaraX" :disabled="loading || saving"></label>
        <div v-if="allOff" class="ops-note adm-warn"><Ic k="alert" :n="16" /><span>所有检测引擎均已关闭。保存后将进入无引擎模式，新扫描无法启动，目录检测将停用。</span></div>
      </section>

      <section class="panel adm-panel">
        <div class="panel-head"><div><h2>启发式规则</h2><p>针对 NAS 场景的轻量规则，不依赖病毒库。</p></div></div>
        <label class="adm-line adm-line-last"><span><strong>启用启发式规则</strong><small>对「共享目录里出现 Windows 可执行文件」「勒索说明文档」「双扩展名伪装」等情况提醒。关闭后威胁记录不再出现「内置规则」命中。</small></span><input class="adm-switch" type="checkbox" role="switch" v-model="draft.heuristic" :disabled="loading || saving"></label>
      </section>

      <section v-if="saved.kaspersky" class="panel adm-panel" id="adm-kaspersky" aria-live="polite">
        <div class="panel-head"><div><h2>Kaspersky</h2><p>状态：{{ kvLabel }}<template v-if="kv.available"> · {{ fmtMB(kv.size) }}</template><template v-else-if="kv.running && kv.total"> · {{ fmtMB(kv.received) }} / {{ fmtMB(kv.total) }}</template></p></div>
          <button v-if="kv.phase === 'failed'" type="button" class="btn quiet" :disabled="kv.running" @click="kvRetry">重试</button>
          <button v-else-if="kv.available && !kv.running" type="button" class="btn quiet" @click="kvRetry">检查更新</button>
        </div>
        <div v-if="kv.running" class="adm-progress" role="progressbar" :aria-valuenow="kvPct" aria-valuemin="0" aria-valuemax="100"><div class="adm-progress-bar" :style="{ width: kvPct + '%' }"></div></div>
        <div v-if="kv.error" class="ops-note adm-warn"><Ic k="alert" :n="16" /><span>{{ kv.error }}</span></div>
        <p v-if="kv.log?.length" class="adm-kv-log">{{ kv.log.slice(-3).join('\n') }}</p>
      </section>

      <section v-if="draft.clamav" class="panel adm-panel">
        <div class="panel-head">
          <div><h2>增强防护</h2><p>在 ClamAV 官方病毒库之外，叠加第三方签名库：恶意脚本、钓鱼链接、恶意宏等。更新随「检查并更新」一起进行；命中记为「可疑」，不单独定恶意。{{ sigInstalled ? `已安装 ${sigInstalled.toLocaleString('zh-CN')} 条签名。` : '开启后将在下次「检查并更新」时下载。' }}</p></div>
        </div>
        <label class="adm-line adm-line-last"><span><strong>增强防护</strong><small>使用推荐的签名库组合，覆盖恶意脚本、钓鱼链接、恶意宏等 ClamAV 官方库未收录的威胁；关闭后不再加载。</small></span><input class="adm-switch" type="checkbox" role="switch" v-model="draft.enhanced" :disabled="loading || saving"></label>
        <label class="adm-line adm-line-last"><span><strong>检测潜在有害程序（PUA）</strong><small>打包器/远程工具等「不是病毒但常被滥用」的程序记为「可疑」；已排除安装包、Java 等误报多的类别。</small></span><input class="adm-switch" type="checkbox" role="switch" v-model="draft.detectPUA" :disabled="loading || saving || !draft.clamav"></label>
      </section>

      <section class="panel adm-panel">
        <div class="panel-head"><div><h2>资源限制</h2><p>按 NAS 负载调整扫描范围和引擎驻留时间。</p></div></div>
        <label class="adm-line"><span><strong>单文件扫描上限</strong><small>允许 1–4096 MiB 的整数，超过上限的文件将跳过。</small></span><span class="adm-number"><input type="number" :disabled="loading || saving" required step="1" min="1" max="4096" v-model.number="draft.maxFileMiB"><span>MiB</span></span></label>
        <label class="adm-line"><span><strong>ClamAV 空闲回收</strong><small>允许 0–1440 分钟的整数；0 表示不自动回收。</small></span><span class="adm-number"><input type="number" :disabled="loading || saving" required step="1" min="0" max="1440" v-model.number="draft.clamavIdleMinutes"><span>分钟</span></span></label>
      </section>
      <div class="adm-footer">
        <span id="adm-dirty" role="status">{{ dirty ? '有未保存的更改' : '与已保存设置一致' }}</span>
        <div class="adm-buttons"><button type="button" class="btn quiet" :disabled="saving || loading" @click="discard">放弃更改</button><button type="submit" class="btn primary" :disabled="saving || loading"><Ic k="check" :n="16" />{{ saving ? '保存中…' : '保存设置' }}</button></div>
      </div>
    </form>
  </div>
</template>
