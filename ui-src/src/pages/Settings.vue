<script setup>
// 草稿统一保存；已保存的协议可单独撤回。
import { ref, reactive, computed, watch, onMounted, onUnmounted } from 'vue'
import { toast, confirm, store } from '../core.js'
import { get, put, post } from '../api.js'
import Ic from '../components/Ic.vue'

const saved = ref({ clamav: true, yaraX: true, maxFileMiB: 100, clamavIdleMinutes: 15, enhanced: true, detectPUA: true, kaspersky: false, heuristic: true, kvrtConsent: false })
const draft = reactive({ clamav: true, yaraX: true, maxFileMiB: 100, clamavIdleMinutes: 15, enhanced: true, detectPUA: true, kaspersky: false, heuristic: true, kvrtConsent: false })

// UX②：参数按用户心智而非底层技术定义 —— 档位选择，后端 API 字段不变
const SIZE_TIERS = [
  { v: 4,    label: '仅小文件',   hint: '超过 4 MiB 的文件不扫，速度最快' },
  { v: 50,   label: '均衡',       hint: '超过 50 MiB 的文件不扫，推荐' },
  { v: 200,  label: '更彻底',     hint: '超过 200 MiB 的文件不扫' },
  { v: 4096, label: '尽量都扫',   hint: '几乎不跳过文件，大文件多时明显变慢' },
]
const IDLE_TIERS = [
  { v: 5,    label: '用完就退',   hint: '空闲 5 分钟后退出病毒查杀进程，最省资源' },
  { v: 15,   label: '推荐',       hint: '空闲 15 分钟后退出，兼顾响应速度' },
  { v: 60,   label: '常驻更久',   hint: '空闲 1 小时后才退出' },
  { v: 0,    label: '一直常驻',   hint: '不自动退出，占用资源但实时扫描响应最快' },
]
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
// 本页显式提交全部开关，后端只对请求中省略的引擎应用默认关闭。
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
      toast('已同意，部署完成后可参与新扫描')
    },
  })
}
function revokeConsent() {
  confirm({
    title: '撤回 Kaspersky 协议同意？', confirmLabel: '撤回同意', danger: true,
    body: '<div class="ops-note adm-warn"><span>撤回后 Kaspersky 引擎将不再进行任何扫描（引擎文件保留，不删除）。正在运行的任务不受影响。</span></div>',
    onConfirm: async () => {
      const r = await put('/settings', { kvrtConsent: false })
      if (!r.ok) { toast(r.error.message, 'danger'); return false }
      saved.value.kvrtConsent = false; draft.kvrtConsent = false
      toast('已撤回同意，不再启动新的 Kaspersky 扫描')
    },
  })
}
async function load() {
  loading.value = true
  const before = JSON.parse(JSON.stringify({ ...draft }))
  const r = await get('/settings')
  loading.value = false
  if (!r.ok) { err.value = r.error.message; return }
  accept(r.data, before)
  err.value = ''
}
const sigInstalled = computed(() => installed.value.filter(i => i.installed).reduce((s, i) => s + (i.sigs || 0), 0))
function discard() { loadDraft(); toast('已还原为保存的设置') }
async function doSave(confirmDisableAll, consent = draft.kvrtConsent) {
  const before = JSON.parse(JSON.stringify({ ...draft }))
  const wasEnhanced = saved.value.enhanced
  saving.value = true
  try {
    const r = await put('/settings', { clamav: draft.clamav, yaraX: draft.yaraX, maxFileMiB: Number(draft.maxFileMiB), clamavIdleMinutes: Number(draft.clamavIdleMinutes),
      enhanced: draft.enhanced, detectPUA: draft.detectPUA, kaspersky: draft.kaspersky, heuristic: draft.heuristic, kvrtConsent: consent, confirmDisableAll })
    if (!r.ok) { toast(r.error.message, 'danger'); return false }  // U2：确认框内失败留框
    accept(r.data, before)
    const notes = []
    if (draft.enhanced && !wasEnhanced) notes.push('新增签名库将在下次「检查并更新」时下载')
    if (r.data?.enginesAutoDisabled?.length) notes.push('当前关闭：' + r.data.enginesAutoDisabled.join(' / '))
    if (r.data?.kasperskyDeployStarted) { notes.push('Kaspersky 后台部署中，可在本页等待部署结果'); kvTrack() }
    toast(notes.length ? `设置已保存。${notes.join('；')}` : '设置已保存')
  } finally { saving.value = false }
}

/* Kaspersky 首次开启后的后台部署：设置页不再放卡片（m08788），完成/失败各 toast 一次。
   用户离开设置页就停跟踪。 */
let kvTimer = null
async function kvTrack() {
  if (kvTimer) return
  const tick = async () => {
    const r = await get('/engines/kaspersky')
    if (!r.ok) return
    if (r.data?.running) return
    clearInterval(kvTimer); kvTimer = null
    if (r.data?.available) toast('Kaspersky（KVRT）部署完成')
    else if (r.data?.phase === 'failed') toast(`Kaspersky 部署失败：${r.data.error || '未知错误'}。请检查网络后重试`, 'danger')
  }
  kvTimer = setInterval(tick, 3000)
  tick()
}
const cacheEntries = ref(null)
async function loadCache() {
  const r = await get('/cache')
  cacheEntries.value = r.ok ? r.data?.cache?.entries ?? null : null
}
function clearCache() {
  confirm({
    title: '清除扫描缓存？',
    body: '<div class="ops-note"><span>已缓存的清洁结论将被删除，下次全量扫描将重新检测所有文件。</span></div>',
    confirmLabel: '清除', danger: true,
    onConfirm: async () => {
      const r = await post('/cache/clear', {})
      if (!r.ok) { toast(r.error.message, 'danger'); return false }
      toast('缓存已清除')
      loadCache()
    },
  })
}
onMounted(() => { load(); loadCache(); cvapLoad() })
onUnmounted(() => { if (kvTimer) clearInterval(kvTimer); store.settingsDirty = false })
function save() {
  if (saving.value || loading.value) return
  if (!dirty.value) return toast('设置未改变')
  const n1 = Number(draft.maxFileMiB), n2 = Number(draft.clamavIdleMinutes)
  if (!Number.isInteger(n1) || n1 < 1 || n1 > 4096) return toast('单文件上限需为 1–4096 的整数')
  if (!Number.isInteger(n2) || n2 < 0 || n2 > 1440) return toast('空闲回收需为 0–1440 的整数')
  if (kvrtConsentNeeded.value) {
    confirm({
      title: '同意 Kaspersky 三份协议', confirmLabel: '同意三份协议并保存', cancelLabel: '不同意',
      body: kvrtConsentBody() + '<p>本次将一并保存所有改动，其他引擎按当前勾选启用。</p>',
      onConfirm: () => doSave(false, true),
    })
  } else if (kvrtTurningOn.value) {
    confirm({
      title: '开启 Kaspersky 深度扫描（KVRT）？', confirmLabel: '确认保存',
      body: '首次部署需下载约 165 MB。其他引擎按当前勾选保存，同时启用可能增加资源占用。',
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
const help = ref('')
const tips = {
  kaspersky: '静默运行需要同时接受三份协议。撤回同意不会卸载引擎。',
  clamav: '关闭后不使用第三方签名库和 PUA 检测，保留它们的设置。',
  yaraX: '可以与其他引擎同时启用，也可以单独启用。',
  heuristic: '关闭后不再产生新的内置规则命中记录。',
  enhanced: '关闭后不再加载第三方库，重新启用需再次更新。',
  detectPUA: '已排除安装包、Java 等容易误报的类别。',
}
const groups = [
  { title: '检测引擎', rows: [
    ['kaspersky', 'Kaspersky 深度扫描（KVRT）', '首次部署约 165 MB。其他引擎按当前勾选保存。'],
    ['clamav', 'ClamAV', '通过病毒特征库识别已知威胁。'],
    ['yaraX', 'YARA-X', '按规则匹配可疑文件。'],
    ['heuristic', 'NAS 启发式规则', '识别双扩展名伪装、勒索说明等，不依赖病毒库。'],
  ] },
  { title: 'ClamAV 增强检测', rows: [
    ['enhanced', '第三方签名库', '补充脚本、钓鱼链接和恶意宏检测，命中记为可疑。'],
    ['detectPUA', '潜在不受欢迎程序（PUA）', '将可能被滥用的打包器、远程工具等记为可疑。'],
  ] },
]
const limits = [
  ['maxFileMiB', '单文件扫描上限', SIZE_TIERS, 'MiB'],
  ['clamavIdleMinutes', 'ClamAV 空闲回收', IDLE_TIERS, '分钟'],
]

/* CVAP 复核查询（Issue #99 接 UI）：独立第三方服务，不进草稿/保存流程 —— key 即时保存、同意单独闸。
   GET /cvap 永不回显 key（只 hasKey + 掩码），所以输入框永远是空的，只在新输入时提交。 */
const CVAP_DOCS = 'https://virus.cverc.org.cn/#/api/info'
const cvap = reactive({ hasKey: false, keyHint: '', consent: false, loading: true, saving: false, apiKey: '', showKey: false, testing: false, testOk: null, testMsg: '' })
async function cvapLoad() {
  cvap.loading = true
  const r = await get('/cvap')
  if (r.ok) { cvap.hasKey = !!r.data?.hasKey; cvap.keyHint = r.data?.keyHint || ''; cvap.consent = !!r.data?.consent }
  cvap.loading = false
}
async function cvapSaveKey() {
  const k = cvap.apiKey.trim()
  if (!k) return
  cvap.saving = true
  try {
    const r = await put('/cvap', { apiKey: k })
    cvap.apiKey = ''; cvap.showKey = false
    if (!r.ok) { toast(`保存失败：${r.error.message}`, 'danger'); return }
    cvap.hasKey = true; cvap.keyHint = r.data?.keyHint || ''
    toast('CVAP API Key 已保存（不会显示明文）')
  } finally { cvap.saving = false }
}
function cvapClearKey() {
  confirm({
    title: '清除 CVAP API Key？',
    body: '<div class="ops-note"><span>将同时撤回数据发送同意；威胁详情页的「CVAP 复核」入口会隐藏。Key 不会保存在本机其他位置。</span></div>',
    confirmLabel: '清除', danger: true,
    onConfirm: async () => {
      const r = await put('/cvap', { apiKey: '' })
      if (!r.ok) { toast(r.error.message, 'danger'); return false }
      Object.assign(cvap, { hasKey: false, keyHint: '', consent: false })
      toast('已清除 CVAP API Key 并撤回同意')
    },
  })
}
// 同意闸正文：说清楚「发什么、发给谁、不发什么、能撤回」
const cvapConsentBody = () => '<div class="ops-note"><span>CVAP 是国家计算机病毒应急处理中心运营的第三方平台。开启后，<strong>只在你手动点击「CVAP 复核」时</strong>，儒牛安全会把该文件的 <strong>SHA-256 哈希（64 位十六进制）</strong> 通过 HTTPS 发往 <code>virus.cverc.org.cn</code> 查询已有分析报告。</span></div>'
  + '<ul class="adm-terms"><li><strong>不会上传文件本身、文件名或路径</strong>，也不会触发平台重新扫描</li><li>不会接入默认扫描、实时监控或自动处置，纯属手动复核</li><li>平台无收录 / 无结论时，不等于文件安全</li><li>API Key 由你在 CVAP 官网申请，存在本机应用数据目录，不进日志</li></ul>'
  + `<p class="muted" style="margin:8px 0 0">接口说明见 <a href="${CVAP_DOCS}" target="_blank" rel="noopener">CVAP 官方文档</a>。同意后可随时在本页撤回或清除 Key。</p>`
function cvapAgree() {
  confirm({
    title: '同意把文件哈希发往 CVAP 平台', confirmLabel: '同意并开启', cancelLabel: '暂不',
    body: cvapConsentBody(),
    onConfirm: async () => {
      const r = await put('/cvap', { consent: true })
      if (!r.ok) { toast(r.error.message, 'danger'); return false }
      cvap.consent = true
      toast('已同意，威胁详情页可使用「CVAP 复核」')
    },
  })
}
function cvapRevoke() {
  confirm({
    title: '撤回 CVAP 同意？', confirmLabel: '撤回同意', danger: true,
    body: '<div class="ops-note"><span>撤回后不再发送任何哈希到 CVAP；已保存的 Key 保留（方便重新开启），也可下方「清除」。</span></div>',
    onConfirm: async () => {
      const r = await put('/cvap', { consent: false })
      if (!r.ok) { toast(r.error.message, 'danger'); return false }
      cvap.consent = false
      toast('已撤回 CVAP 同意')
    },
  })
}
// 用 EICAR 公开摘要做连通性/鉴权自检（不涉及用户文件）
const CVAP_TEST_SHA = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f'
async function cvapTest() {
  cvap.testing = true; cvap.testOk = null; cvap.testMsg = ''
  try {
    const r = await post('/cvap/lookup', { sha256: CVAP_TEST_SHA })
    if (!r.ok) { cvap.testOk = false; cvap.testMsg = r.error.message; return }
    const rep = r.data?.reputation, ms = r.data?.multiscan
    if (rep?.error && ms?.error) { cvap.testOk = false; cvap.testMsg = rep.error.message; return }
    cvap.testOk = true
    cvap.testMsg = `连通正常 · 平台信誉 ${rep?.conclusive ? 'trust=' + rep.trust : '无结论'} · 多引擎 ${ms?.positives ?? 0}/${ms?.total ?? 0} 检出`
  } finally { cvap.testing = false }
}
</script>

<template>
  <div class="wb-page mg">
    <div v-if="loading" role="status">正在读取设置…</div>
    <div v-else-if="err" class="mg-row panel"><span>{{ err }}</span><button class="btn" @click="load">重试</button></div>
    <form v-else class="mg-stack" @submit.prevent="save">
      <details v-for="group in groups.filter((g,i) => !i || draft.clamav)" :key="group.title" open class="panel">
        <summary>{{ group.title }}<small>{{ group.rows.filter(([key]) => draft[key]).length }} / {{ group.rows.length }} 已选</small></summary>
        <template v-for="[key,name,hint] in group.rows" :key="key">
          <div class="mg-row mg-check">
            <label><input type="checkbox" v-model="draft[key]" :disabled="saving">
              <span><strong>{{ name }}</strong><small>{{ hint }}<template v-if="key === 'enhanced'">{{ sigInstalled ? '已安装 ' + sigInstalled.toLocaleString() + ' 条签名。' : '启用后下次更新时下载。' }}</template></small>
                <small v-if="help === key" class="mg-tip">{{ tips[key] }}</small>
              </span>
            </label>
            <button type="button" class="mg-help" :aria-label="name + '说明'" :aria-expanded="help === key" @click="help = help === key ? '' : key">?</button>
          </div>
          <div v-if="key === 'kaspersky' && (draft.kaspersky || saved.kvrtConsent)" class="mg-row mg-consent">
            <span><strong :class="saved.kvrtConsent ? 'mg-good' : 'mg-warn'">{{ saved.kvrtConsent ? '已同意三份协议' : '未同意，KVRT 不参与扫描' }}</strong>
              <small>许可协议、隐私政策与 KSN 声明须一并接受。KSN 会向 Kaspersky 发送检测对象信息。</small>
              <small v-if="saved.kaspersky && saved.kvrtConsent && typeof store.overview?.kasperskyCloud === 'boolean'" :class="store.overview.kasperskyCloud ? 'mg-good' : 'mg-warn'">KSN 网络{{ store.overview.kasperskyCloud ? '可达' : '不可达' }} · 仅表示网络连通性，不代表文件已做云端检测。</small></span>
            <button v-if="saved.kvrtConsent" type="button" class="btn quiet" :disabled="saving" @click="revokeConsent">撤回同意</button>
            <button v-else-if="saved.kaspersky" type="button" class="btn" :disabled="saving" @click="kvrtAgree">查看并同意</button>
            <small v-else>保存时确认</small>
          </div>
        </template>
      </details>
      <details open id="cvap-panel" class="panel">
        <summary>CVAP 云端复核<small>{{ cvap.loading ? '读取中…' : cvap.consent ? '已开启' : cvap.hasKey ? '待同意' : '未配置' }}</small></summary>
        <div class="mg-row"><span><strong>独立的第二意见</strong><small>本地引擎结论不一致时，把文件 <strong>SHA-256 哈希</strong>发往国家计算机病毒应急处理中心平台查已有报告。只在你手动点击时发生，<strong>不上传文件</strong>，不接入扫描或监控。</small></span>
          <a class="btn quiet" :href="CVAP_DOCS" target="_blank" rel="noopener">官方文档</a></div>
        <form class="mg-row" @submit.prevent="cvapSaveKey">
          <label class="cv-key"><span><strong>API Key</strong>
            <small v-if="cvap.hasKey" class="mg-good">已保存 {{ cvap.keyHint }}（不显示明文）</small>
            <small v-else>在 CVAP 官网申请个人 Key，粘贴到此处。仅存本机应用数据目录，不进日志。</small></span>
            <span class="cv-key-input"><input v-model="cvap.apiKey" :type="cvap.showKey ? 'text' : 'password'" autocomplete="off" spellcheck="false" placeholder="{{ cvap.hasKey ? '输入新 Key 以替换' : '粘贴 API Key' }}" :disabled="cvap.saving">
              <button type="button" class="icon-btn" :aria-label="cvap.showKey ? '隐藏' : '显示'" @click="cvap.showKey = !cvap.showKey"><Ic :k="cvap.showKey ? 'eyeOff' : 'eye'" /></button></span></label>
          <button class="btn" :disabled="cvap.saving || !cvap.apiKey.trim()">{{ cvap.saving ? '保存中…' : cvap.hasKey ? '替换 Key' : '保存 Key' }}</button>
          <button v-if="cvap.hasKey" type="button" class="btn quiet" :disabled="cvap.saving" @click="cvapClearKey">清除</button>
        </form>
        <div class="mg-row mg-consent">
          <span><strong :class="cvap.consent ? 'mg-good' : 'mg-warn'">{{ cvap.consent ? '已同意发送哈希到 CVAP' : cvap.hasKey ? '未同意，复核入口不可用' : '填写 Key 后可开启' }}</strong>
            <small>只发送 64 位哈希到 virus.cverc.org.cn；不发文件、文件名或路径。平台无收录不等于安全。</small>
            <small v-if="cvap.testMsg" :class="cvap.testOk ? 'mg-good' : 'mg-warn'" role="status">{{ cvap.testMsg }}</small></span>
          <div class="mg-actions">
            <button v-if="cvap.consent" type="button" class="btn" :disabled="cvap.testing" @click="cvapTest">{{ cvap.testing ? '测试中…' : '测试连通' }}</button>
            <button v-if="cvap.consent" type="button" class="btn quiet" :disabled="cvap.saving" @click="cvapRevoke">撤回同意</button>
            <button v-else-if="cvap.hasKey" type="button" class="btn" :disabled="cvap.saving" @click="cvapAgree">查看并同意</button>
          </div>
        </div>
      </details>
      <details open class="panel">
        <summary>资源与缓存</summary>
        <label class="mg-row mg-limit" v-for="[key,name,tiers,unit] in limits" :key="key">
          <span><strong>{{ name }}</strong><small>{{ tiers.find(t => t.v === Number(draft[key]))?.hint || '沿用已保存的自定义值' }}</small></span>
          <select v-model.number="draft[key]" :disabled="saving">
            <option v-if="!tiers.some(t => t.v === Number(saved[key]))" :value="Number(saved[key])">{{ saved[key] }} {{ unit }}</option>
            <option v-for="t in tiers" :key="t.v" :value="t.v">{{ t.v ? t.v + ' ' + unit + ' · ' : '' }}{{ t.label }}</option>
          </select>
        </label>
        <div class="mg-row"><span><strong>扫描结果缓存</strong><small>{{ cacheEntries == null ? '暂未获取数量' : cacheEntries.toLocaleString() + ' 条' }} · 文件或病毒库变化后自动失效。</small></span>
          <button type="button" class="btn" :disabled="saving || cacheEntries === 0" @click="clearCache">清除缓存</button></div>
      </details>
      <footer class="panel mg-row mg-save">
        <span role="status" :class="{ 'mg-warn': dirty || allOff }">{{ allOff ? '未选引擎，新扫描将无法启动' : dirty ? '更改尚未保存' : '已保存 · 新任务生效' }}</span>
        <div class="mg-actions"><button type="button" class="btn quiet" :disabled="saving || !dirty" @click="discard">放弃更改</button>
          <button class="btn primary" :disabled="saving || !dirty"><Ic k="check" :n="15" />{{ saving ? '保存中…' : '保存设置' }}</button></div>
      </footer>
    </form>
  </div>
</template>
