<script setup>
/* 8 · 病毒库：当前版本 + 检查更新（等待回执）+ 安装（任务进度）+ 更新日志 */
import { ref, computed, onMounted, onBeforeUnmount } from 'vue'
import { fmt, onPoll, toast, modal, esc } from '../core.js'
import { get, post, ENGINE_LABEL } from '../api.js'
import Ic from '../components/Ic.vue'
import Badge from '../components/Badge.vue'
import Empty from '../components/Empty.vue'

const defs = ref(null), logs = ref({ items: [], loading: true })
const checking = ref(false), installing = ref(false)
const check = ref(null)  // { status, availableVersion, checkedAt }
const job = ref(null)    // 安装任务（轮询到终态）
let jobTimer = null
let jobRetry = 0          // 弱网退避计数：非 404 错误不能卡死在「安装中」

async function load() {
  const [d, l] = await Promise.all([get('/definitions'), get('/definitions/logs')])
  if (d.ok) defs.value = d.data
  logs.value.loading = false
  if (l.ok) logs.value.items = l.data.items || []
  if (d.ok && d.data.activeInstallJobId) follow(d.data.activeInstallJobId)
}
onMounted(load)
onPoll(() => { if (!job.value) load() })
onBeforeUnmount(() => { if (jobTimer) clearTimeout(jobTimer) })

async function doCheck() {
  checking.value = true
  try {
    const r = await post('/definitions/check')
    checking.value = false
    if (!r.ok) { toast(r.error.message || '检查失败', 'danger'); return }
    check.value = r.data
    if (r.data.status === 'error') toast(`检查失败：${r.data.error?.message || '上游不可达'}`, 'danger')
    else toast(r.data.status === 'available' ? `发现新版本 ${r.data.availableVersion}` : '病毒库已是最新版本', r.data.status === 'available' ? 'warn' : 'success')
    await load()
  } catch { checking.value = false }
}
async function install() {
  installing.value = true
  try {
    const r = await post('/definitions/install', { version: check.value?.availableVersion })
    installing.value = false
    if (!r.ok) {
      // 409（INSTALL_IN_PROGRESS / UPDATE_BUSY）带 jobId：不要只 toast，要接管那个任务继续展示进度
      const jid = r.error?.fields?.jobId
      if (r.status === 409 && jid) { toast(r.error.message || '已有安装任务在进行', 'warn'); follow(jid); return }
      toast(r.error.message || '安装失败', 'danger'); return
    }
    follow(r.data.id)
  } catch { installing.value = false }
}
async function follow(id) {
  const r = await get(`/definitions/jobs/${encodeURIComponent(id)}`)
  if (!r.ok) {
    // 404 = 任务不存在（服务重启丢了内存 job）→ 终止；其他错误（网络/5xx）→ 退避续查，上限 30s
    if (r.status === 404) { job.value = null; toast(r.error.message || '安装任务不存在'); await load(); return }
    jobRetry += 1
    jobTimer = setTimeout(() => follow(id), Math.min(30000, 1000 * 2 ** jobRetry))
    return
  }
  jobRetry = 0
  job.value = r.data
  if (['queued', 'running'].includes(r.data.state)) { jobTimer = setTimeout(() => follow(id), 1500); return }
  job.value = null
  const e = r.data.error
  // 后端引擎 key 是 clamav/yara；api.js 的 ENGINE_LABEL 用 yaraX（扫描快照命名）
  const lbl = (k) => (k === 'yara' ? 'YARA-X' : ENGINE_LABEL[k] || k)
  toast(r.data.state === 'completed' ? `病毒库已更新至 ${r.data.version}` : `更新失败：${e?.message || ''}${e?.okEngines?.length ? '（' + e.okEngines.map(lbl).join('、') + '已更新）' : ''}`, r.data.state === 'completed' ? 'success' : 'danger')
  check.value = null
  await load()
}
const checkFailed = computed(() => check.value?.status === 'error')
const available = computed(() => check.value?.status === 'available')
function showLog(l) {
  modal({ title: `版本 ${l.version}`, eyebrow: '更新日志', body: `<p class="muted">安装时间 ${fmt(l.installedAt)}</p><ul class="adm-notes">${(l.notes || []).map((n) => `<li>${esc(String(n))}</li>`).join('')}</ul>` })
}
</script>

<template>
  <div class="wb-page adm-page">
    <div class="page-heading"><div><h1>病毒库</h1><p>检查并安装病毒库与规则库更新。</p></div></div>

    <section class="panel adm-release">
      <div class="adm-emblem"><Ic k="database" :n="30" /></div>
      <div><div class="adm-label">当前病毒库</div><h2 class="mono">{{ defs?.currentVersion || (defs ? '—' : '加载中') }}</h2><p>安装时间 {{ defs?.installedAt ? fmt(defs.installedAt) : '—' }}</p></div>
      <Badge :tone="available ? 'warn' : checkFailed ? 'danger' : check ? 'ok' : 'neutral'">{{ available ? '有可用更新' : checkFailed ? '检查失败' : check ? '已是最新' : job ? '安装中' : defs ? '已就绪' : '待检查' }}</Badge>
    </section>

    <section class="panel adm-panel">
      <div class="panel-head"><div><h2>版本检查</h2><p>{{ check ? '最近检查：' + fmt(check.checkedAt) : (defs?.lastCheckedAt ? '最近检查：' + fmt(defs.lastCheckedAt) : '尚未检查') }}</p></div></div>
      <div class="adm-block">
        <div v-if="job" class="ops-live">
          <div class="ops-line"><strong>正在安装 {{ job.version }}</strong><b>{{ job.progressPercent ?? '…' }}%</b></div>
          <progress max="100" :value="job.progressPercent || 0" aria-label="安装进度"></progress>
          <p v-if="jobRetry" class="muted">网络不稳定，正在重试连接（第 {{ jobRetry }} 次）…</p>
        </div>
        <div v-else-if="checkFailed" class="ops-note"><Ic k="alert" :n="16" /><span>检查失败：{{ check.error?.message || '上游不可达' }}。这不代表病毒库已是最新，请稍后重试。</span></div>
        <div v-else class="ops-note"><Ic :k="available ? 'refresh' : 'info'" :n="16" /><span>{{ available ? `可更新至 ${check.availableVersion}。` : check ? '病毒库已是最新版本。' : '检查 ClamAV 病毒库与 YARA 规则库是否有更新。' }}</span></div>
        <div class="adm-buttons">
          <button type="button" class="btn" :class="available ? '' : 'primary'" :disabled="checking || installing || !!job" @click="doCheck"><Ic k="refresh" :n="16" />{{ checking ? '检查中…' : '检查更新' }}</button>
          <button v-if="available" type="button" class="btn primary" :disabled="installing || !!job" @click="install"><Ic k="download" :n="16" />{{ installing ? '提交中…' : '更新病毒库' }}</button>
        </div>
      </div>
    </section>

    <section class="panel adm-panel">
      <div class="panel-head"><div><h2>更新日志</h2><p>选择版本查看更新内容。</p></div></div>
      <Empty v-if="logs.loading" title="加载中" />
      <Empty v-else-if="!logs.items.length" title="暂无更新日志" body="安装更新后将在此记录变更。" />
      <div v-else><div v-for="(l, i) in logs.items" :key="i" class="adm-line"><div><strong class="mono">{{ l.version }}</strong><small>{{ fmt(l.installedAt) }}</small></div><button type="button" class="btn quiet" @click="showLog(l)"><Ic k="history" :n="14" />查看日志</button></div></div>
    </section>
  </div>
</template>
