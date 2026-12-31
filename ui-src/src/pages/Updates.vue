<script setup>
import { tr } from '../i18n/index.js'
/* 8 · 更新：引擎版本 + 病毒库版本（Kaspersky 库也算一种病毒库）+ 一个「检查并更新」按钮 + 最近 2 条日志。
   用户 m08306：原「病毒库」页信息不全（只有 ClamAV daily）、更新入口分散、日志太长。 */
import { ref, computed, onMounted, onBeforeUnmount } from 'vue'
import { store, fmt, onPoll, toast, modal, esc } from '../core.js'
import { get, post, ENGINE_LABEL } from '../api.js'
import Ic from '../components/Ic.vue'
import Badge from '../components/Badge.vue'
import Empty from '../components/Empty.vue'

const defs = ref(null), logs = ref({ items: [], loading: true })
const checking = ref(false), installing = ref(false)
const loadError = ref(''), result = ref(''), failed = ref(false)
function report(text, error = true) {
  result.value = text
  failed.value = error
  toast(text, error ? 'danger' : 'success')
}
const check = ref(null)  // /definitions/check 的回执：{ status, engines: {name: {current, updateAvailable}}, checkedAt }
const job = ref(null)    // 安装任务（轮询到终态）
let jobTimer = null
const jobRetry = ref(0)
let disposed = false, generation = 0, loading = false

const recentLogs = computed(() => (logs.value.items || []).slice(0, 2))   // 只保留最新两条
const anyUpdateAvailable = computed(() => [...engineRows.value, ...dbRows.value].some((e) => e?.updateAvailable === true))
const checkFailed = computed(() => check.value?.status === 'error' || !!check.value?.error)   // #71：检查失败 ≠ 已是最新，必须如实提示
// 扫描进行中不得重载病毒库（clamd reload 期间拒服务 → 剩余文件静默退化到启发式）。检查仍可做（只读上游），安装被拒
const scanBusy = computed(() => defs.value?.blockedBy === 'scan')
// 引擎 = 可执行程序（有版本号，可升级）；病毒库 = 签名/规则数据。Kaspersky 是后者（用户 m08306：卡巴斯基也算一种病毒库）
const engineRows = computed(() => {
  const eng = defs.value?.engines || {}
  const c = check.value?.engines || {}
  return [
    { key: 'clamav', label: 'ClamAV', ...eng.clamav, bundled: true },
    { key: 'yara', label: 'YARA-X', ...c.yara, ...eng.yara },
    // m08788 ②：引擎块也含 Kaspersky（用户视角它就是引擎）；check 回执里的 kaspersky 结果同时喂引擎块和病毒库块
    { key: 'kaspersky-engine', label: tr('Kaspersky（KVRT）', 'Kaspersky (KVRT)'), ...c.kaspersky, ...eng.kaspersky_engine },
  ]
})
const dbRows = computed(() => [
  { key: 'clamav-db', label: tr('ClamAV（main / daily）', 'ClamAV (main / daily)'), ...check.value?.engines?.clamav, current: defs.value?.dbVersion?.main ? `${defs.value.dbVersion.main} / ${defs.value.dbVersion.daily || '—'}` : (defs.value?.currentVersion || '—') },
  { key: 'kaspersky', label: tr('Kaspersky（KVRT）', 'Kaspersky (KVRT)'), ...defs.value?.engines?.kaspersky, ...(check.value?.engines?.kaspersky || {}) },
])

async function load() {
  loading = true
  const request = ++generation
  const [d, l] = await Promise.all([get('/definitions'), get('/definitions/logs')])
  if (request === generation) loading = false
  if (disposed || request !== generation) return
  loadError.value = d.ok ? '' : d.error.message
  logs.value.err = l.ok ? '' : l.error.message
  if (d.ok) defs.value = d.data
  logs.value.loading = false
  if (l.ok) logs.value.items = l.data.items || []
  if (d.ok && d.data.activeInstallJobId) follow(d.data.activeInstallJobId)
}
onMounted(async () => {
  const requested = store.updateFromHome === true
  store.updateFromHome = false
  await load()
  if (requested && !disposed && !job.value && defs.value && !loadError.value) await updateAll()
})
onPoll(() => { if (!loading && !job.value && !checking.value) load() })
onBeforeUnmount(() => { disposed = true; clearTimeout(jobTimer) })

/* 统一入口：检查 +（有更新才）安装。一个按钮，用户不用理解「检查」和「安装」是两件事。 */
async function updateAll() {
  if (disposed || checking.value || job.value) return
  result.value = ''; check.value = null; installing.value = false
  checking.value = true
  try {
    const r = await post('/definitions/check')
    if (disposed) return
    checking.value = false
    if (!r.ok) { report(r.error.message || tr('检查失败', 'Check failed')); return }
    check.value = r.data
    if (checkFailed.value) { toast(`${tr('检查失败：', 'Check failed: ')}${r.data.error?.message || tr('上游不可达', 'Update server unreachable')}`, 'danger'); return }
    if (!anyUpdateAvailable.value) { report(r.data.status === 'upToDate' ? tr('未发现可用更新', 'No updates available') : tr('检查结果不完整，请重试', 'Incomplete check results. Please try again.'), r.data.status !== 'upToDate'); await load(); return }
    await install()
  } catch { checking.value = false; report(tr('更新请求异常，请重试', 'Update request failed. Please try again.')) }
}
async function install() {
  if (disposed || checking.value || job.value) return   // follow() 在 post 返回后才置 job，这里必须用 checking 做同步锁
  if (scanBusy.value) { result.value = tr('有更新，扫描结束后请再次检查并更新', 'Updates available. Check and update again after the scan finishes.'); failed.value = false; return }
  installing.value = true
  generation++; loading = false
  checking.value = true
  try {
    const r = await post('/definitions/install', {})
    if (disposed) return
    checking.value = false
    if (!r.ok) {
      // 409（INSTALL_IN_PROGRESS / UPDATE_BUSY）带 jobId：不要只 toast，要接管那个任务继续展示进度
      const jid = r.error?.fields?.jobId
      if (r.status === 409 && jid) { toast(r.error.message || tr('已有更新任务在进行', 'An update is already in progress'), 'warn'); follow(jid); return }
      report(r.error.message || tr('更新失败', 'Update failed')); return
    }
    follow(r.data.id)
  } catch { checking.value = false; report(tr('更新请求异常，请重试', 'Update request failed. Please try again.')) }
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
    if (r.status === 404) { job.value = null; report(r.error.message || tr('更新任务不存在', 'Update job not found')); return }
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
  report(r.data.state === 'completed' ? `${tr('更新完成 ', 'Update complete ')}${r.data.version ? '· ' + r.data.version : ''}`
    : `${tr('更新失败：', 'Update failed: ')}${e?.message || ''}${e?.okEngines?.length ? tr('（', ' (') + e.okEngines.map(lbl).join(tr('、', ', ')) + tr('已更新）', ' updated)') : ''}`,
    r.data.state !== 'completed')
  check.value = null
  await load()
}
function showLog(l) {
  modal({ title: l.version ? `${tr('版本 ', 'Version ')}${l.version}` : tr('更新日志', 'Update log'), eyebrow: tr('更新日志', 'Update log'), body: `<p class="muted">${tr('安装时间 ', 'Installed: ')}${fmt(l.installedAt)}</p><ul class="adm-notes">${(l.notes || []).map((n) => `<li>${esc(String(n))}</li>`).join('')}</ul>` })
}
const phase = computed(() => {
  if (jobRetry.value && job.value) return tr('进度暂不可用，正在重连…', 'Progress unavailable. Reconnecting…')
  if (job.value) return job.value.state === 'queued' ? tr('等待安装…', 'Waiting to install…') : tr('安装中…', 'Installing…')
  if (checking.value) return installing.value ? tr('提交更新…', 'Submitting update…') : tr('检查中…', 'Checking…')
  return tr('检查并更新', 'Check and update')
})
const groups = computed(() => [
  { title: tr('引擎版本', 'Engine versions'), rows: engineRows.value },
  { title: tr('病毒库', 'Virus definitions'), rows: dbRows.value },
])
</script>

<template>
  <div class="wb-page mg mg-stack">
    <section class="panel">
      <header class="mg-row mg-update">
        <span role="status"><strong :class="{ 'mg-bad': failed && !job && !checking }">{{ job || checking ? phase : result || tr('引擎与病毒库更新', 'Engine and definition updates') }}</strong>
          <small>{{ tr('最近检查 ', 'Last checked: ') }}{{ fmt(check?.checkedAt || defs?.lastCheckedAt) }}{{ tr(' · 上次安装 ', ' · Last installed: ') }}{{ fmt(defs?.installedAt) }}</small>
          <small v-if="scanBusy">{{ tr('扫描期间仅可检查，结束后才能安装。', 'You can check for updates during a scan, but installation must wait until it finishes.') }}</small>
        </span>
        <button class="btn primary" :disabled="checking || !!job" @click="updateAll"><Ic k="refresh" :n="15" />{{ job || checking ? tr('更新中…', 'Updating…') : tr('检查并更新', 'Check and update') }}</button>
      </header>
      <progress v-if="checking || job" max="100" :value="job?.progressPercent > 0 ? job.progressPercent : null" :aria-label="phase"></progress>
      <div v-if="checkFailed" class="mg-row mg-warn">{{ tr('检查失败：', 'Check failed: ') }}{{ check.error?.message || tr('上游不可达', 'Update server unreachable') }}{{ tr('，版本是否最新尚未确认。', '. Could not confirm whether the versions are up to date.') }}</div>
      <div v-if="loadError" class="mg-row mg-warn">{{ tr('读取版本失败：', 'Failed to load versions: ') }}{{ loadError }}<button class="btn" @click="load">{{ tr('重试', 'Retry') }}</button></div>
    </section>
    <Empty v-if="!defs && !loadError" :title="tr('加载中', 'Loading')" />
    <template v-else-if="defs">
      <details open class="panel" v-for="group in groups" :key="group.title">
        <summary>{{ group.title }}</summary>
        <div class="mg-row" v-for="e in group.rows" :key="e.key">
          <span><strong>{{ e.label }}</strong><small>{{ e.current || '—' }}</small></span>
          <Badge v-if="e.disabled || e.enabled === false" tone="muted">{{ tr('未开启', 'Disabled') }}</Badge>
          <small v-else-if="e.bundled">{{ tr('随应用更新', 'Updated with the app') }}</small>
          <Badge v-else-if="checkFailed" tone="warn">{{ tr('未确认', 'Unconfirmed') }}</Badge>
          <Badge v-else-if="e.updateAvailable === true" tone="warn">{{ tr('有更新', 'Update available') }}</Badge>
          <Badge v-else-if="e.updateAvailable === false" tone="ok">{{ tr('最新', 'Up to date') }}</Badge>
          <Badge v-else tone="muted">{{ tr('未检查', 'Not checked') }}</Badge>
        </div>
      </details>
    </template>
    <details open class="panel">
      <summary>{{ tr('最近更新', 'Recent updates') }}</summary>
      <div v-if="logs.err" class="mg-row mg-warn">{{ logs.err }}<button class="btn" @click="load">{{ tr('重试', 'Retry') }}</button></div>
      <Empty v-else-if="logs.loading" :title="tr('加载中', 'Loading')" />
      <Empty v-else-if="!recentLogs.length" :title="tr('暂无更新记录', 'No update history')" />
      <div v-for="(l,i) in recentLogs" :key="i" class="mg-row"><span><strong>{{ l.version || tr('版本未记录', 'Version not recorded') }}</strong><small>{{ fmt(l.installedAt) }}</small></span><button class="btn" @click="showLog(l)">{{ tr('查看日志', 'View log') }}</button></div>
    </details>
  </div>
</template>
