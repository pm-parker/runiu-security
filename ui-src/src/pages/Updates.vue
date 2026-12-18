<script setup>
/* 8 · 更新：引擎版本 + 病毒库版本（Kaspersky 库也算一种病毒库）+ 一个「检查并更新」按钮 + 最近 2 条日志。
   用户 m08306：原「病毒库」页信息不全（只有 ClamAV daily）、更新入口分散、日志太长。 */
import { ref, computed, onMounted, onBeforeUnmount } from 'vue'
import { fmt, onPoll, toast, modal, esc } from '../core.js'
import { get, post, ENGINE_LABEL } from '../api.js'
import Ic from '../components/Ic.vue'
import Badge from '../components/Badge.vue'
import Empty from '../components/Empty.vue'

const defs = ref(null), logs = ref({ items: [], loading: true })
const checking = ref(false)
const check = ref(null)  // /definitions/check 的回执：{ status, engines: {name: {current, updateAvailable}}, checkedAt }
const job = ref(null)    // 安装任务（轮询到终态）
let jobTimer = null
const jobRetry = ref(0)
let disposed = false, generation = 0, loading = false

const recentLogs = computed(() => (logs.value.items || []).slice(0, 2))   // 只保留最新两条
const anyUpdateAvailable = computed(() => [...engineRows.value, ...dbRows.value].some((e) => e?.updateAvailable === true))
const checkFailed = computed(() => !!check.value?.error)   // #71：检查失败 ≠ 已是最新，必须如实提示
// 引擎 = 可执行程序（有版本号，可升级）；病毒库 = 签名/规则数据。Kaspersky 是后者（用户 m08306：卡巴斯基也算一种病毒库）
const engineRows = computed(() => {
  const eng = defs.value?.engines || {}
  const c = check.value?.engines || {}
  return [
    { key: 'clamav', label: 'ClamAV', ...eng.clamav, ...(c.clamav || {}) },
    { key: 'yara', label: 'YARA-X', ...eng.yara, ...(c.yara || {}) },
    // m08788 ②：引擎块也含 Kaspersky（用户视角它就是引擎）；check 回执里的 kaspersky 结果同时喂引擎块和病毒库块
    { key: 'kaspersky-engine', label: 'Kaspersky Anti-Virus', ...eng.kaspersky_engine, ...(c.kaspersky || {}) },
  ].filter((e) => e.enabled !== false)
})
const dbRows = computed(() => [
  { key: 'clamav-db', label: 'ClamAV（main + daily）', current: defs.value?.dbVersion?.main ? `${defs.value.dbVersion.main} / ${defs.value.dbVersion.daily || '—'}` : (defs.value?.currentVersion || '—'), ...(check.value?.engines?.clamav || {}) },
  { key: 'kaspersky', label: 'Kaspersky Anti-Virus', ...defs.value?.engines?.kaspersky, ...(check.value?.engines?.kaspersky || {}) },
])

async function load() {
  loading = true
  const request = ++generation
  const [d, l] = await Promise.all([get('/definitions'), get('/definitions/logs')])
  if (request === generation) loading = false
  if (disposed || request !== generation) return
  if (d.ok) defs.value = d.data
  logs.value.loading = false
  if (l.ok) logs.value.items = l.data.items || []
  if (d.ok && d.data.activeInstallJobId) follow(d.data.activeInstallJobId)
}
onMounted(load)
onPoll(() => { if (!loading && !job.value && !checking.value) load() })
onBeforeUnmount(() => { disposed = true; clearTimeout(jobTimer) })

/* 统一入口：检查 +（有更新才）安装。一个按钮，用户不用理解「检查」和「安装」是两件事。 */
async function updateAll() {
  if (disposed || checking.value || job.value) return
  checking.value = true
  try {
    const r = await post('/definitions/check')
    if (disposed) return
    checking.value = false
    if (!r.ok) { toast(r.error.message || '检查失败', 'danger'); return }
    check.value = r.data
    if (r.data.status === 'error') { toast(`检查失败：${r.data.error?.message || '上游不可达'}`, 'danger'); return }
    if (!anyUpdateAvailable.value) { toast('引擎与病毒库均已是最新版本', 'success'); await load(); return }
    await install()
  } catch { checking.value = false }
}
async function install() {
  if (disposed || checking.value || job.value) return   // follow() 在 post 返回后才置 job，这里必须用 checking 做同步锁
  generation++; loading = false
  checking.value = true
  try {
    const r = await post('/definitions/install', {})
    if (disposed) return
    checking.value = false
    if (!r.ok) {
      // 409（INSTALL_IN_PROGRESS / UPDATE_BUSY）带 jobId：不要只 toast，要接管那个任务继续展示进度
      const jid = r.error?.fields?.jobId
      if (r.status === 409 && jid) { toast(r.error.message || '已有更新任务在进行', 'warn'); follow(jid); return }
      toast(r.error.message || '更新失败', 'danger'); return
    }
    follow(r.data.id)
  } catch { checking.value = false }
}
function follow(id) {
  if (disposed || !id || job.value) return
  generation++; loading = false
  jobRetry.value = 0
  job.value = { id, state: 'queued' }
  pollJob(id)
}
async function pollJob(id) {
  if (disposed || job.value?.id !== id) return   // 卸载后迟到的定时器不得再发请求
  const r = await get(`/definitions/jobs/${encodeURIComponent(id)}`)
  if (disposed || job.value?.id !== id) return
  if (!r.ok) {
    if (r.status === 404) { job.value = null; toast(r.error.message || '更新任务不存在'); return }
    jobRetry.value += 1
    jobTimer = setTimeout(() => pollJob(id), Math.min(30000, 1000 * 2 ** jobRetry.value))
    return
  }
  jobRetry.value = 0
  job.value = { ...r.data, id }
  if (['queued', 'running'].includes(r.data.state)) { jobTimer = setTimeout(() => pollJob(id), 1500); return }
  job.value = null
  const e = r.data.error
  const lbl = (k) => (k === 'yara' ? 'YARA-X' : ENGINE_LABEL[k] || k)
  toast(r.data.state === 'completed' ? `更新完成 ${r.data.version ? '· ' + r.data.version : ''}`
    : `更新失败：${e?.message || ''}${e?.okEngines?.length ? '（' + e.okEngines.map(lbl).join('、') + '已更新）' : ''}`,
    r.data.state === 'completed' ? 'success' : 'danger')
  check.value = null
  await load()
}
function showLog(l) {
  modal({ title: l.version ? `版本 ${l.version}` : '更新日志', eyebrow: '更新日志', body: `<p class="muted">安装时间 ${fmt(l.installedAt)}</p><ul class="adm-notes">${(l.notes || []).map((n) => `<li>${esc(String(n))}</li>`).join('')}</ul>` })
}
</script>

<template>
  <div class="wb-page adm-page">
    <div class="page-heading"><div><h1>更新</h1><p>检查并更新扫描引擎与病毒库（Kaspersky 的库也在这里一起更新）。</p></div>
      <button type="button" class="btn primary" :disabled="checking || !!job" @click="updateAll">
        <Ic k="refresh" :n="15" />{{ job ? '更新中…' : (checking ? '正在检查…' : '检查并更新') }}
      </button>
    </div>
    <!-- #71：检查失败 ≠ 已是最新。不能因为回包不完整就显示「最新」或什么都不显示。 -->
    <div v-if="checkFailed" class="ops-note warn"><Ic k="alert" :n="16" /><span>检查失败：{{ check.error?.message || '上游不可达' }}。这不代表已是最新版本，请稍后重试。</span></div>

    <Empty v-if="!defs && loading" title="加载中" />
    <template v-else>
      <section class="panel adm-panel">
        <div class="panel-head"><div><h2>引擎</h2><p>扫描程序本体。随应用一起更新，这里展示当前版本与上游状态。</p></div>
          <span v-if="check" class="muted">最近检查 {{ fmt(check.checkedAt) }}</span></div>
        <div class="upd-grid">
          <div v-for="e in engineRows" :key="e.key" class="upd-card">
            <div class="upd-name">{{ e.label }}</div>
            <div class="upd-ver mono">{{ e.current || '—' }}</div>
            <Badge v-if="e.updateAvailable === true" tone="warn">有更新</Badge>
            <Badge v-else-if="e.updateAvailable === false" tone="ok">最新</Badge>
            <Badge v-else tone="muted">未检查</Badge>
          </div>
        </div>
      </section>
      <section class="panel adm-panel">
        <div class="panel-head"><div><h2>病毒库</h2><p>特征库版本。ClamAV 的 main/daily 与 Kaspersky 反病毒库都在这里更新。</p></div></div>
        <div class="upd-grid">
          <div v-for="r in dbRows" :key="r.key" class="upd-card">
            <div class="upd-name">{{ r.label }}</div>
            <div class="upd-ver mono">{{ r.current }}</div>
            <Badge v-if="r.disabled" tone="muted">未开启</Badge>
            <Badge v-else-if="r.updateAvailable === true" tone="warn">有更新</Badge>
            <Badge v-else-if="r.updateAvailable === false" tone="ok">最新</Badge>
            <Badge v-else tone="muted">未检查</Badge>
          </div>
        </div>
        <p v-if="job" class="ops-note"><Ic k="refresh" :n="15" />更新任务 {{ job.state === 'queued' ? '排队中' : '进行中' }}…完成后自动刷新版本。</p>
        <p v-else-if="defs?.installedAt" class="muted upd-last">上次安装 {{ fmt(defs.installedAt) }}</p>
      </section>

      <section class="panel adm-panel">
        <div class="panel-head"><div><h2>最近更新</h2><p>只显示最新两条；更早的记录在「活动记录」。</p></div></div>
        <Empty v-if="logs.loading" title="加载中" />
        <Empty v-else-if="!recentLogs.length" title="暂无更新记录" body="执行「检查并更新」后将在这里记录。" />
        <div v-else class="upd-logs">
          <div v-for="(l, i) in recentLogs" :key="i" class="adm-line"><div><strong class="mono">{{ l.version || '（版本未记录）' }}</strong><small>{{ fmt(l.installedAt) }}</small></div><button type="button" class="btn quiet" @click="showLog(l)"><Ic k="history" :n="14" />查看日志</button></div>
        </div>
      </section>
    </template>
  </div>
</template>

<style scoped>
.upd-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(200px, 1fr)); gap: 10px }
.upd-card { border: 1px solid var(--line); padding: 12px; display: flex; flex-direction: column; gap: 4px; background: #fff }
.upd-name { font-weight: 600; font-size: 13px }
.upd-ver { font-size: 15px; word-break: break-all }
.upd-card .badge { align-self: flex-start }
.upd-last { margin: 10px 2px 0 }
.upd-logs .adm-line { border-top: 1px solid var(--line); padding-top: 10px }
.upd-logs .adm-line:first-child { border-top: 0; padding-top: 0 }
@media (max-width: 650px) { .upd-grid { grid-template-columns: 1fr 1fr } }
</style>
