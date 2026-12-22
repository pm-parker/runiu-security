<script setup>
/* 7 · 设置：草稿模式（输入只改草稿 → 保存才生效；与其它页「即改即生效」不同，此页按规格用保存按钮）
   4.1：《多引擎整合方案》P0 — 第三方签名库（SaneSecurity）+ PUA 开关
   4.1.5：第三方库不再逐库暴露给用户（太工程化），改为「增强防护」统一开关：
   开 → 恢复默认推荐组合（THIRD_PARTY_DEFAULT），关 → 全部不勾选；后端 enhanced 布尔同步生效
   4.2：方案 P1 — Kaspersky Anti-Virus（第三引擎）。默认关闭；开启保存后后端后台拉取部署
   （165 MB，慢链路要 10~15 分钟），本页轮询 /engines/kaspersky 显示进度，绝不阻塞保存 */
import { ref, reactive, computed, watch, onMounted, onUnmounted } from 'vue'
import { toast, confirm, store } from '../core.js'
import { get, put, post } from '../api.js'
import Ic from '../components/Ic.vue'

const saved = ref({ clamav: true, yaraX: true, maxFileMiB: 100, clamavIdleMinutes: 15, enhanced: true, detectPUA: true, kaspersky: false, heuristic: true, kvrtConsent: false })
const draft = reactive({ clamav: true, yaraX: true, maxFileMiB: 100, clamavIdleMinutes: 15, enhanced: true, detectPUA: true, kaspersky: false, heuristic: true, kvrtConsent: false })

// UX②：参数按用户心智而非底层技术定义 —— 档位选择，后端 API 字段不变
const SIZE_TIERS = [
  { v: 4,    label: '仅小文件',   hint: '超过 4 MB 的文件不扫，速度最快' },
  { v: 50,   label: '均衡',       hint: '超过 50 MB 的文件不扫，推荐' },
  { v: 200,  label: '更彻底',     hint: '超过 200 MB 的文件不扫' },
  { v: 4096, label: '尽量都扫',   hint: '几乎不跳过文件，大文件多时明显变慢' },
]
const IDLE_TIERS = [
  { v: 5,    label: '用完就退',   hint: '空闲 5 分钟后退出病毒查杀进程，最省资源' },
  { v: 15,   label: '推荐',       hint: '空闲 15 分钟后退出，兼顾响应速度' },
  { v: 60,   label: '常驻更久',   hint: '空闲 1 小时后才退出' },
  { v: 0,    label: '一直常驻',   hint: '不自动退出，占用资源但实时扫描响应最快' },
]
const tierLabel = (tiers, v) => (tiers.find(t => t.v === Number(v)) || {}).label || '自定义'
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
const sig = (d) => JSON.stringify([d.clamav, d.yaraX, Number(d.maxFileMiB), Number(d.clamavIdleMinutes), d.enhanced, d.detectPUA, d.kaspersky, d.heuristic, d.kvrtConsent])
const dirty = computed(() => sig(draft) !== sig(saved.value))
// 向窗口外壳登记脏状态：App.vue 据此调飞牛 setExitPageTips，关闭窗口前弹确认
watch(dirty, (d) => { store.settingsDirty = d }, { immediate: true })
// 引擎权重对齐（m05894 ①）：卡巴斯基可以独立承担扫描/监控，所以「全关」要把它算进去
const allOff = computed(() => !draft.clamav && !draft.yaraX && !draft.kaspersky && !draft.heuristic)
// 本次保存是否会把卡巴斯基「从关变开」→ 后端会自动关掉 ClamAV / YARA-X，保存前要让用户知道
const kvrtTurningOn = computed(() => draft.kaspersky && !saved.value.kaspersky && (draft.clamav || draft.yaraX))
// KVRT 三协议（EULA / 隐私政策 / KSN 声明）：-accepteula 会替用户接受 KSN（上传检测对象信息），
// 必须用户明确同意。引擎可以先部署，但未同意前后端拒绝 fork kvrt，开关开了也不会扫。
const KVRT_DOCS = 'https://support.kaspersky.com/kvrt-for-linux/2026/269465'
const kvrtConsentNeeded = computed(() => draft.kaspersky && !draft.kvrtConsent)
const kvrtConsentBody = () => '<div class="ops-note"><span>Kaspersky 以静默模式运行时，必须同时接受以下三份协议（官方命令行参数 <code>-accepteula</code>），三者绑定、不可单独拒绝：</span></div>'
  + '<ol class="adm-terms"><li><strong>End User License Agreement（最终用户许可协议）</strong></li><li><strong>Privacy Policy（隐私政策）</strong></li>'
  + '<li><strong>Kaspersky Security Network Statement（KSN 声明）</strong> — KSN 是云端安全服务。参与后，<u>本机检测到的对象信息会发送给 Kaspersky</u>，用于进一步分析并纳入信誉与统计数据库。</li></ol>'
  + `<p class="muted" style="margin:8px 0 0">不同意则无法使用 Kaspersky 引擎（可改用 ClamAV / YARA-X）。协议全文见 <a href="${KVRT_DOCS}" target="_blank" rel="noopener">Kaspersky 官方说明</a>。同意后可随时在本页撤回。</p>`
function kvrtAgree() {
  // 存量用户（开着 Kaspersky 但从未同意）：页面可能是干净的（无未保存改动），走不到 save() 的弹窗 → 警示行上直接给入口
  confirm({
    title: '同意 Kaspersky 三份协议', confirmLabel: '同意三份协议并开启', cancelLabel: '不同意',
    body: kvrtConsentBody(),
    onConfirm: async () => {
      const r = await put('/settings', { kvrtConsent: true })
      if (!r.ok) { toast(r.error.message, 'danger'); return false }
      saved.value.kvrtConsent = true; draft.kvrtConsent = true
      toast('已同意，Kaspersky 可以开始扫描')
    },
  })
}
function revokeConsent() {
  confirm({
    title: '撤回 Kaspersky 协议同意？', confirmLabel: '撤回同意', danger: true,
    body: '<div class="ops-note adm-warn"><span>撤回后 Kaspersky 引擎将不再进行任何扫描（引擎文件保留，不删除）。正在运行的任务不受影响。</span></div>',
    onConfirm: async () => {
      const r = await put('/settings', { kvrtConsent: false })
      if (!r.ok) { toast(r.error.message, 'danger'); return }
      saved.value.kvrtConsent = false; draft.kvrtConsent = false
      toast('已撤回同意，Kaspersky 已停止扫描')
    },
  })
}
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
      enhanced: draft.enhanced, detectPUA: draft.detectPUA, kaspersky: draft.kaspersky, heuristic: draft.heuristic, kvrtConsent: draft.kvrtConsent, confirmDisableAll })
    if (!r.ok) { toast(r.error.message, 'danger'); return false }  // U2：确认框内失败留框
    accept(r.data, before)
    const notes = []
    if (draft.enhanced && !before.enhanced) notes.push('新增签名库将在下次「检查并更新」时下载')
    // 后端自动关掉了其他引擎（卡巴斯基从关变开）：明说，别让用户以为是自己误操作
    const autoOff = r.data?.enginesAutoDisabled
    if (autoOff?.length) notes.push(`已自动关闭 ${autoOff.join(' / ')}（Kaspersky开启时默认不使用其他引擎；如需双引擎可手动再开）`)
    if (r.data?.kasperskyDeployStarted) { notes.push('Kaspersky 后台部署中，完成后再通知'); kvTrack() }
    toast(notes.length ? '设置已保存。' + notes.join('；') : '设置已保存')
  } finally { saving.value = false }
}

/* Kaspersky 首次开启后的后台部署：设置页不再放卡片（m08788），完成/失败各 toast 一次。
   进度与重试入口在「更新」页引擎块；用户离开设置页就停跟踪。 */
let kvTimer = null
async function kvTrack() {
  if (kvTimer) return
  const tick = async () => {
    const r = await get('/engines/kaspersky')
    if (!r.ok) return
    if (r.data?.running) return
    clearInterval(kvTimer); kvTimer = null
    if (r.data?.available) toast('Kaspersky Anti-Virus 部署完成，已可使用')
    else if (r.data?.phase === 'failed') toast(`Kaspersky 部署失败：${r.data.error || '未知错误'}。可到「更新」页重试`, 'danger')
  }
  kvTimer = setInterval(tick, 3000)
  tick()
}
const cacheEntries = ref(0)
const cacheOn = ref(true)
async function loadCache() {
  try {
    const r = await get('/cache')
    cacheEntries.value = (r.cache && r.cache.entries) || 0
    cacheOn.value = cacheEntries.value > 0 || !!r.meta
  } catch { cacheEntries.value = 0 }
}
function clearCache() {
  confirm({
    title: '清除扫描缓存？',
    body: '<div class="ops-note"><span>已缓存的清洁结论将被删除，下次全量扫描将重新检测所有文件。</span></div>',
    confirmLabel: '清除', danger: true,
    onConfirm: async () => {
      await post('/cache/clear', {})
      toast('缓存已清除')
      loadCache()
    },
  })
}
onMounted(() => { load(); loadCache() })
onUnmounted(() => { if (kvTimer) clearInterval(kvTimer); store.settingsDirty = false })
function save() {
  if (saving.value || loading.value) return
  if (!dirty.value) return toast('设置未改变')
  const n1 = Number(draft.maxFileMiB), n2 = Number(draft.clamavIdleMinutes)
  if (!Number.isInteger(n1) || n1 < 1 || n1 > 4096) return toast('单文件上限需为 1–4096 的整数')
  if (!Number.isInteger(n2) || n2 < 0 || n2 > 1440) return toast('空闲回收需为 0–1440 的整数')
  if (kvrtConsentNeeded.value) {
    // 开了 Kaspersky 但未同意三协议：先弹协议（优先于「关闭其他引擎」提示）。同意 → 开关 + 同意一起提交；
    // 拒绝 → 不保存、开关弹回已保存状态
    confirm({
      title: '同意 Kaspersky 三份协议', confirmLabel: '同意三份协议并开启', cancelLabel: '不同意',
      body: kvrtConsentBody(),
      onConfirm: () => { draft.kvrtConsent = true; doSave(false) },
    })
  } else if (kvrtTurningOn.value) {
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
      <section class="panel adm-panel adm-primary">
        <div class="panel-head"><div><h2>检测引擎</h2><p>进行中的扫描沿用启动时的配置，新任务使用保存后的设置。</p></div></div>
        <label class="adm-line"><span><strong>Kaspersky Anti-Virus</strong><small>检测能力最强，适合作为主引擎。首次开启需下载约 165 MB。</small></span><input class="adm-switch" type="checkbox" role="switch" v-model="draft.kaspersky" :disabled="loading || saving"></label>
        <div v-if="kvrtConsentNeeded" class="ops-note adm-warn kvrt-consent-row"><Ic k="alert" :n="16" /><span>Kaspersky 需要你同意 End User License Agreement、Privacy Policy 与 KSN Statement 后才会实际扫描（KSN 会将检测到的对象信息发送给 Kaspersky）。<a href="#" @click.prevent="kvrtAgree()">立即确认</a>（也可修改任意设置后保存）</span></div>
        <div v-else-if="draft.kaspersky && draft.kvrtConsent" class="ops-note kvrt-consent-row"><Ic k="shield" :n="16" /><span>已同意 Kaspersky 三份协议。<a href="#" @click.prevent="revokeConsent">撤回同意</a>（撤回后 Kaspersky 不再扫描，直到重新同意）</span></div>
        <label class="adm-line"><span><strong>ClamAV</strong><small>基于病毒特征库检测已知威胁。</small></span><input class="adm-switch" type="checkbox" role="switch" v-model="draft.clamav" :disabled="loading || saving"></label>
        <label class="adm-line adm-line-last"><span><strong>YARA-X</strong><small>使用规则匹配可疑文件。</small></span><input class="adm-switch" type="checkbox" role="switch" v-model="draft.yaraX" :disabled="loading || saving"></label>
        <div class="adm-line adm-line-last"><span><strong>扫描结果缓存</strong><small>已检文件的清洁结论会被缓存，下次扫描跳过以提速降载（文件变化或病毒库更新后自动失效）。当前缓存 {{ (cacheEntries || 0).toLocaleString('zh-CN') }} 条。<a href="#" @click.prevent="clearCache">清除缓存</a></small></span><span class="adm-cache-chip">{{ cacheOn ? '生效中' : '已关闭' }}</span></div>
        <div v-if="allOff" class="ops-note adm-warn"><Ic k="alert" :n="16" /><span>所有检测引擎均已关闭。保存后将进入无引擎模式，新扫描无法启动，目录检测将停用。</span></div>
      </section>

      <section class="panel adm-panel">
        <div class="panel-head"><div><h2>启发式规则</h2><p>针对 NAS 场景的轻量规则，不依赖病毒库。</p></div></div>
        <label class="adm-line adm-line-last"><span><strong>启用启发式规则</strong><small>对「共享目录里出现 Windows 可执行文件」「勒索说明文档」「双扩展名伪装」等情况提醒。关闭后威胁记录不再出现「内置规则」命中。</small></span><input class="adm-switch" type="checkbox" role="switch" v-model="draft.heuristic" :disabled="loading || saving"></label>
      </section>

      <section v-if="draft.clamav" class="panel adm-panel">
        <div class="panel-head">
          <div><h2>增强防护</h2><p>在 ClamAV 官方病毒库之外，叠加第三方签名库：恶意脚本、钓鱼链接、恶意宏等。更新随「检查并更新」一起进行；命中记为「可疑」，不单独定恶意。{{ sigInstalled ? `已安装 ${sigInstalled.toLocaleString('zh-CN')} 条签名。` : '开启后将在下次「检查并更新」时下载。' }}</p></div>
        </div>
        <label class="adm-line adm-line-last"><span><strong>第三方签名库</strong><small>使用推荐的签名库组合，覆盖恶意脚本、钓鱼链接、恶意宏等 ClamAV 官方库未收录的威胁；关闭后不再加载。</small></span><input class="adm-switch" type="checkbox" role="switch" v-model="draft.enhanced" :disabled="loading || saving"></label>
        <label class="adm-line adm-line-last"><span><strong>PUA 检测</strong><small>打包器/远程工具等「不是病毒但常被滥用」的程序记为「可疑」；已排除安装包、Java 等误报多的类别。</small></span><input class="adm-switch" type="checkbox" role="switch" v-model="draft.detectPUA" :disabled="loading || saving || !draft.clamav"></label>
      </section>

      <section class="panel adm-panel">
        <div class="panel-head"><div><h2>资源限制</h2><p>按 NAS 负载调整扫描范围和引擎驻留时间。</p></div></div>
        <label class="adm-line"><span><strong>大文件处理</strong><small>{{ SIZE_TIERS.find(t => t.v === Number(draft.maxFileMiB))?.hint || '超过上限的文件将跳过' }}</small></span><span class="adm-tiers" role="radiogroup" aria-label="大文件处理">
          <button v-for="t in SIZE_TIERS" :key="t.v" type="button" class="tier-btn" :class="{ on: Number(draft.maxFileMiB) === t.v }" :disabled="loading || saving" :aria-pressed="Number(draft.maxFileMiB) === t.v" @click="draft.maxFileMiB = t.v">{{ t.label }}</button>
        </span></label>
        <label class="adm-line"><span><strong>病毒查杀引擎驻留</strong><small>{{ IDLE_TIERS.find(t => t.v === Number(draft.clamavIdleMinutes))?.hint || '空闲一段时间后自动退出' }}</small></span><span class="adm-tiers" role="radiogroup" aria-label="病毒查杀引擎驻留">
          <button v-for="t in IDLE_TIERS" :key="t.v" type="button" class="tier-btn" :class="{ on: Number(draft.clamavIdleMinutes) === t.v }" :disabled="loading || saving" :aria-pressed="Number(draft.clamavIdleMinutes) === t.v" @click="draft.clamavIdleMinutes = t.v">{{ t.label }}</button>
        </span></label>
      </section>
      <div class="adm-footer">
        <span id="adm-dirty" role="status">{{ dirty ? '有未保存的更改' : '与已保存设置一致' }}</span>
        <div class="adm-buttons"><button type="button" class="btn quiet" :disabled="saving || loading" @click="discard">放弃更改</button><button type="submit" class="btn primary" :disabled="saving || loading"><Ic k="check" :n="16" />{{ saving ? '保存中…' : '保存设置' }}</button></div>
      </div>
    </form>
  </div>
</template>
