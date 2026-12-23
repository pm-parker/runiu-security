<script setup>
/* 儒牛安全 · 银雾版窗口外壳：烟灰顶栏（三项主导航）+ 二级栏 + 跨页任务条 + 页脚 + 对话框 + toast */
import { ref, computed, onMounted, onBeforeUnmount, watch, nextTick } from 'vue'
import { useRoute, goto } from './router.js'
import { store, scanTerminal, showTaskSlot, MODE_LABEL, refreshActive, bootstrap, stopPoll, startedScan, scanControl, scanCommandText, scanControlHint, modal, useToasts, dlg, closeModal, _dlgConfirm, icon, esc, fmt, fmtNext, toast, dismissToastKey, watchScanOutcome } from './core.js'
import { get, post, EMBEDDED } from './api.js'
import { takeLaunchRequest, launchFailure } from './launch.js'
import { initHost, setTitle, setExitTips, inHost, pickAuthorizedDirs } from './host.js'
import Ic from './components/Ic.vue'

/* 嵌入模式：飞牛应用窗口内（网关前缀），去假桌面舞台；独立打开保留原型预览 */
if (EMBEDDED) document.documentElement.classList.add('embedded')
import PageHome from './pages/Home.vue'
import PageScan from './pages/Scan.vue'
import PagePlans from './pages/Plans.vue'
import PageMonitor from './pages/Monitor.vue'
import PageThreats from './pages/Threats.vue'
import PageVault from './pages/Vault.vue'
import PageSettings from './pages/Settings.vue'
import PageUpdates from './pages/Updates.vue'
import PageAbout from './pages/About.vue'

const route = useRoute()
const view = computed(() => route.view)
/* 页面切换过渡时长（与 glass.css .page-leave-active 一致）：out-in 模式下离场结束后再聚焦，避免过渡中抢焦点 */
const PAGE_LEAVE_MS = 100
const GROUPS = [['home', '总览', 'home'], ['av', '防病毒', 'scan'], ['mg', '设置', 'settings']]
const ROUTES = {
  home: ['总览', 'home'], scan: ['扫描中心', 'av'], plans: ['定时计划', 'av'], monitor: ['目录防护', 'av'],
  threats: ['威胁记录', 'av'], vault: ['隔离区', 'av'], settings: ['引擎设置', 'mg'], updates: ['更新', 'mg'], about: ['关于', 'mg'],
}
/* 窗口标题跟随页面：飞牛多窗口标题 / 浏览器标签。右键扫描等带 query 的启动态不影响。
   注意：必须声明在 ROUTES 之后——watch immediate 会同步求值，引用 TDZ 里的 const 会让整个 setup 抛错、app 挂不上（CI E2E 抓到的就是这个）。 */
const BRAND = 'Runiu Antivirus'
const windowTitle = computed(() => { const r = ROUTES[view.value]; return r ? `${route.param ? '扫描详情' : r[0]} · ${BRAND}` : BRAND })
watch(windowTitle, (t) => setTitle(t), { immediate: true })
/* 离开提示：引擎设置页有未保存开关（store.settingsDirty）时，飞牛关闭窗口会弹确认；其它情况取消 */
watch(() => !!store.settingsDirty, (dirty) => setExitTips(dirty ? { title: '有未保存的设置', content: '引擎开关尚未保存，离开后修改会丢失。' } : null), { immediate: true })
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const PAGES = { home: PageHome, scan: PageScan, plans: PagePlans, monitor: PageMonitor, threats: PageThreats, vault: PageVault, settings: PageSettings, updates: PageUpdates, about: PageAbout }
const group = computed(() => (ROUTES[view.value] || ROUTES.home)[1])
const subTabs = computed(() => Object.entries(ROUTES).filter(([, v]) => v[1] === group.value && group.value !== 'home').map(([k, [label]]) => ({ key: k, label })))
const toasts = useToasts()
const dismissToast = (id) => { toasts.value = toasts.value.filter((t) => t.id !== id) }
watchScanOutcome({ isTaskPage: (key) => route.view === 'scan' && route.param === key, navigate: goto })
const active = computed(() => store.active && !scanTerminal(store.active) ? store.active : null)
const activePct = computed(() => typeof active.value?.progressPercent === 'number' ? Math.max(0, Math.min(100, Math.round(active.value.progressPercent))) : null)
const pageTitle = computed(() => (view.value === 'scan' && route.param) ? '扫描详情' : (ROUTES[view.value]?.[0] || '总览'))
/* 未授权引导横幅（m09292）：授权目录为空时全页顶部常驻，直到用户在飞牛授权（overview 轮询会自动消失）。
   飞牛没给应用内跳转「应用访问权限」的 API，只能 window.open 到应用中心 + 可复制文字指引兑底。 */
const authBanner = computed(() => {
  const a = store.overview?.authorization
  if (!a || a.authorized) return null
  if (!a.fnosApi) return { tone: 'warn', title: '无法读取飞牛授权目录', lead: '飞牛应用接口不可用，请到应用中心确认 Runiu Antivirus 状态正常。', dismissible: false }
  return { tone: 'off', title: '监控未生效：尚未授权目录', lead: '授权后落地监控、扫描和隔离才会工作。', dismissible: true }
})
const authDismissed = ref(false)
/* 应用内授权目录：pickUserFile 选完目录即由飞牛完成对本应用的授权，成功后立即拉一次 /overview，
   授权生效后横幅自动消失（overview 轮询也会收敛）。cancel / 非宿主不打扰。 */
const authPicking = ref(false)
async function pickDirs() {
  if (authPicking.value) return
  authPicking.value = true
  try {
    const r = await pickAuthorizedDirs()
    if (r.ok) {
      // 带上 refresh=1：后端有 30s 授权缓存，不带会拿到授权前的空列表，横幅不消失（实机 m01159）
      const res = await get('/overview?refresh=1')
      if (res.ok) store.overview = res.data
      toast(`已授权 ${r.paths.length} 个目录，监控与扫描范围已更新`)
    } else if (r.reason === 'error') {
      toast(`授权失败：${r.message || '飞牛未返回结果'}，可到应用中心手动授权`)
    }
  } finally {
    authPicking.value = false
  }
}
const nodeInfo = computed(() => {
  const o = store.overview
  return {
    version: o?.productVersion || '—', tz: o?.timezone || '—', engines: (o?.availableEngines || []).join('、') || '无',
    dirs: o ? `${o.effectiveDirectoryCount} / ${o.configuredDirectoryCount}` : '—',
  }
})

/* 任务条操作：暂停/继续/停止（等待同一任务 ID 的回执） */
const ctlBusy = computed(() => scanCommandText(active.value))
const nodeOpen = ref(false)
const nodeDlg = ref(null)
const mainDlg = ref(null)

/* 真 modal：showModal() 进浏览器顶层（fixed 居中 + 自带遮罩），非模态 open 会挤占文档流 */
function syncNodeDlg(v) {
  const el = nodeDlg.value
  if (!el) return
  if (v && !el.open) el.showModal()
  if (!v && el.open) el.close()
}
function syncMainDlg(v) {
  const el = mainDlg.value
  if (!el) return
  if (v && !el.open) el.showModal()
  if (!v && el.open) el.close()
}
watch(nodeOpen, syncNodeDlg)
watch(() => dlg.open, syncMainDlg)
function showNode() { nodeOpen.value = true }
const ACT_KIND = { scan: '扫描', schedule: '计划', protection: '目录防护', detection: '检出', quarantine: '隔离处置', definitions: '病毒库', setting: '设置' }
let activityGeneration = 0
async function openActivities() {
  const generation = ++activityGeneration
  const r = await get('/activities?limit=200')
  if (generation !== activityGeneration || dlg.open || nodeOpen.value) return
  const rows = r.ok ? (r.data.items || []) : []
  const OUTCOME = { success: '成功', skipped: '跳过', failed: '失败' }
  const body = rows.length
    ? `<ul class="event-log">${rows.map((x) => `<li><time>${fmt(x.at)}</time><div><strong>${ACT_KIND[x.kind] || x.kind} · ${OUTCOME[x.outcome] || x.outcome}</strong><p>${esc(x.summary)}</p></div></li>`).join('')}</ul>`
    : '<div class="empty"><strong>没有这类活动</strong></div>'
  modal({ title: '活动记录', eyebrow: '最近操作', body })
}
function hideNode() { nodeOpen.value = false }

/* 切页聚焦 main；hash 定位 */
const mainEl = ref(null)
const pageComponent = ref(null)
let detailFocus = false
function showDetails() {
  const id = store.active?.id
  if (view.value === 'scan' && id && route.param === String(id)) return pageComponent.value?.focusTask()
  detailFocus = true
  goto('scan', id ? String(id) : '', {})
}
watch(view, async (v, old) => {
  activityGeneration++
  const task = detailFocus && v === 'scan'
  detailFocus = false
  if (v !== old) {
    // 滚动容器是 main.page（body 不滚），切页时回到顶部；等离场动画结束（out-in）再聚焦
    if (mainEl.value) mainEl.value.scrollTop = 0
    await nextTick()
    await sleep(view.value !== v ? 0 : PAGE_LEAVE_MS)
    if (view.value !== v) return
    if (task) pageComponent.value?.focusTask()
    else mainEl.value?.focus({ preventScroll: true })
  }
  document.title = `${pageTitle.value} · Runiu Antivirus`
})

/* 文件管理器右键「用 Runiu Antivirus 扫描」：飞牛打开 /?path=<file>。首载 overview 就绪后发起单文件扫描并直达任务详情页（#scan/<id>，
   终态结果在那里弹窗）；先把 path 从地址栏摘掉（刷新不重复扫）。失败按原因 toast；引擎全关则引到设置页。 */
async function launchFromFileScan() {
  const req = takeLaunchRequest(location)
  if (!req) return
  const r = await post('/scans', { mode: 'file', targetPath: req.path })
  if (r.ok) {
    startedScan(r.data)
    goto('scan', String(r.data.id), {})
    await refreshActive()
    return
  }
  const f = launchFailure(r)
  toast(f.text)
  if (f.to) goto(f.to)
  else goto('scan')
}

let visibleHandler = null
onMounted(() => {
  void initHost()
  void bootstrap().then((ready) => { if (ready) return launchFromFileScan() }).catch(() => {})
  visibleHandler = () => { if (!document.hidden) refreshActive() }
  document.addEventListener('visibilitychange', visibleHandler)
})
onBeforeUnmount(() => { activityGeneration++; stopPoll(); if (visibleHandler) document.removeEventListener('visibilitychange', visibleHandler) })
</script>

<template>
  <a class="skip-link" href="#page" @click.prevent="mainEl?.focus()">跳到主内容</a>
  <div class="desk">
    <div class="window" id="app-window" :data-group="group">
      <header class="mast" id="mast">
        <div class="wordmark" aria-label="Runiu Antivirus">
          <svg class="brand-mark" viewBox="4 9.5 50 46" width="57" height="51" aria-hidden="true" focusable="false"><path transform="translate(1 1)" fill="#FFFFFF" d="M11 53V21.6C7.6 19.9 5.3 16.2 5.1 10.9 8.2 14.4 11.2 15.3 16.1 15H27c4.5 0 9.1.8 13.3 2.2 5-.3 9.6-3.1 13-8.2.8 6.3-1.6 11.5-7 15 1.4 6.4-1.4 12.5-7.9 15.4L51.8 53H38.5L25.1 38.2v-5.6h4.8c5.1 0 7.9-1.6 7.9-5.1s-2.8-5.3-8.2-5.3H21V53Z"/></svg>
          <strong><span class="sr-only">R</span>uniu Antivirus</strong>
        </div>
        <nav class="primary-nav" aria-label="主导航">
          <button v-for="[key, title, to] in GROUPS" :key="key" type="button" class="mast-tab" :class="{ active: group === key }" :aria-current="group === key ? 'true' : undefined" @click="goto(to)">{{ title }}</button>
        </nav>
        <button type="button" class="mast-node" aria-label="查看当前节点信息" @click="showNode">
          <svg class="icon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="18" height="7" rx="2"/><rect x="3" y="14" width="18" height="7" rx="2"/><path d="M7 6.5h.1m-.1 11h.1m6-11h4m-4 11h4"/></svg>
          <span>本机 NAS</span>
          <svg class="icon" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m5 9 7 7 7-7"/></svg>
        </button>
      </header>

      <nav v-if="group !== 'home'" class="subnav" id="subnav" aria-label="二级导航">
        <button v-for="t in subTabs" :key="t.key" type="button" class="sub-tab" :class="{ active: view === t.key }" :aria-current="view === t.key ? 'page' : undefined" @click="goto(t.key)">
          {{ t.label }}<small v-if="t.key === 'vault' && store.quarantineCount">{{ store.quarantineCount }}</small>
        </button>
      </nav>

      <div v-if="authBanner && !(authDismissed && authBanner.dismissible)" class="auth-banner" :class="authBanner.tone" role="status" aria-live="polite" id="auth-banner">
        <Ic k="alert" :n="18" />
        <div class="auth-copy"><strong>{{ authBanner.title }}</strong><p>{{ authBanner.lead }}</p></div>
        <div v-if="authBanner.dismissible" class="auth-actions">
          <button v-if="inHost" type="button" class="btn primary" :disabled="authPicking" @click="pickDirs">{{ authPicking ? '授权中…' : '授权目录' }}</button>
          <button type="button" class="btn quiet" aria-label="暂不提醒" @click="authDismissed = true">暂不提醒</button>
        </div>
      </div>

      <div v-if="showTaskSlot()" class="task-slot"><div v-if="active" class="task-strip" id="mini-task" aria-label="当前扫描">
        <div class="task-caption" v-html="icon('scan', 16)"></div>
        <div class="task-caption"><span>{{ MODE_LABEL[active.mode] }} · <span role="status">{{ ctlBusy || (active.state === 'paused' ? '已暂停' : '进行中') }}</span></span></div>
        <div class="task-meter"><div class="mini-track" aria-hidden="true"><i v-if="activePct !== null" :style="{ width: activePct + '%' }"></i></div><b>{{ activePct === null ? '—' : activePct + '%' }}</b></div>
        <div class="task-commands">
          <button type="button" :aria-label="active.state === 'paused' ? '继续扫描' : '暂停扫描'" :title="scanControlHint(active, active.state === 'paused' ? 'resume' : 'pause')" :disabled="!!ctlBusy" @click="scanControl(active, active.state === 'paused' ? 'resume' : 'pause')">
            <svg v-if="active.state === 'paused'" class="icon" width="13" height="13" viewBox="0 0 24 24" fill="currentColor" stroke="none" aria-hidden="true"><path d="m7 4 13 8-13 8z"/></svg>
            <svg v-else class="icon" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" aria-hidden="true"><path d="M8 5v14m8-14v14"/></svg>
            <span>{{ active.state === 'paused' ? '继续' : '暂停' }}</span>
          </button>
          <button type="button" aria-label="停止扫描" :title="scanControlHint(active, 'stop')" :disabled="!!ctlBusy" @click="scanControl(active, 'stop')">
            <svg class="icon" width="12" height="12" viewBox="0 0 24 24" fill="currentColor" stroke="none" aria-hidden="true"><rect x="5" y="5" width="14" height="14" rx="1.5"/></svg><span>停止</span>
          </button>
          <button type="button" aria-label="查看扫描详情" :title="scanControlHint(active, 'details')" @click="showDetails">
            <svg class="icon" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 9V3h6m6 0h6v6M3 15v6h6m6 0h6v-6"/></svg><span>详情</span>
          </button>
        </div>
      </div></div>

      <main class="page" id="page" :data-view="view" ref="mainEl" tabindex="-1">
        <div v-if="!store.ready && !store.failed" class="empty">加载中…</div>
        <div v-else-if="!store.ready && store.failed" class="empty conn-fail">
          <strong>无法连接安全中心</strong><p>{{ store.failed }}</p>
          <p class="conn-hint">如果刚刚打开应用，服务可能还在启动，几秒后会自动恢复；也可以手动重试。若反复出现，请在飞牛「应用中心」里重启或重装本应用。</p>
          <p style="margin-top:8px"><button type="button" class="btn" @click="bootstrap()">重试</button></p>
        </div>
        <Transition v-else name="page" mode="out-in">
          <component ref="pageComponent" :is="PAGES[view] || PageHome" :key="view + (route.param ? '/' + route.param : '')" />
        </Transition>
      </main>

      <div v-if="store.stale" class="stale-bar" role="status">数据可能已过时（{{ fmt(store.staleAt) }}）{{ store.pollError ? ' · ' + store.pollError : '' }} <button type="button" class="btn quiet" @click="bootstrap()">重试</button></div>

      <footer class="window-foot" id="window-foot">
        <span class="foot-signature"><svg class="foot-brand-mark" viewBox="4 9.5 50 46" aria-hidden="true" focusable="false"><path fill="currentColor" d="M11 53V21.6C7.6 19.9 5.3 16.2 5.1 10.9 8.2 14.4 11.2 15.3 16.1 15H27c4.5 0 9.1.8 13.3 2.2 5-.3 9.6-3.1 13-8.2.8 6.3-1.6 11.5-7 15 1.4 6.4-1.4 12.5-7.9 15.4L51.8 53H38.5L25.1 38.2v-5.6h4.8c5.1 0 7.9-1.6 7.9-5.1s-2.8-5.3-8.2-5.3H21V53Z"/></svg>uniu Antivirus</span>
        <div class="foot-actions">
          <span class="demo-label"><i></i>{{ store.overview?.productVersion ? 'v' + store.overview.productVersion : '' }}</span>
          <span class="foot-divider"></span>
          <button type="button" @click="openActivities"><span v-html="icon('history', 14)"></span>活动记录</button>
          <span class="foot-divider"></span>
          <button type="button" @click="goto('about')">关于</button>
        </div>
      </footer>
    </div>
  </div>

  <!-- 节点信息 -->
  <dialog class="dialog" ref="nodeDlg" @close="hideNode" @cancel.prevent="hideNode" @click.self="hideNode">
    <div class="dialog-head"><div><h2 id="dialog-title">当前节点</h2></div><button class="icon-btn" type="button" aria-label="关闭弹窗" @click="hideNode" v-html="icon('x')"></button></div>
    <div class="dialog-body">
      <div class="node-summary"><span v-html="icon('server', 28)"></span><div><strong>本机 NAS</strong><p>飞牛 fnOS · 由飞牛应用网关接入</p></div></div>
      <dl class="keyvals">
        <dt>产品版本</dt><dd>{{ nodeInfo.version }}</dd>
        <dt>时区</dt><dd>{{ nodeInfo.tz }}</dd>
        <dt>已启用引擎</dt><dd>{{ nodeInfo.engines }}</dd>
        <dt>生效 / 配置目录</dt><dd>{{ nodeInfo.dirs }}</dd>
      </dl>
    </div>
    <div class="dialog-footer"><button type="button" class="btn" @click="hideNode">关闭</button></div>
  </dialog>

  <!-- 通用对话框（确认 / 模态） -->
  <dialog class="dialog" ref="mainDlg" @cancel.prevent="closeModal" @click.self="closeModal">
    <div class="dialog-head"><div><div class="eyebrow head-code"><i></i>{{ dlg.eyebrow }}</div><h2>{{ dlg.title }}</h2></div><button class="icon-btn" type="button" aria-label="关闭弹窗" @click="closeModal" v-html="icon('x')"></button></div>
    <div class="dialog-body" v-html="dlg.body"></div>
    <div v-if="dlg.error" role="alert" class="dialog-error ops-note adm-warn"><Ic k="alert" :n="16" /><span>{{ dlg.error }}</span></div>
    <div class="dialog-footer" v-if="dlg._onConfirm">
      <button type="button" class="btn" @click="closeModal" ref="cancelBtn">{{ dlg.cancelLabel }}</button>
      <button type="button" class="btn" :class="dlg.danger ? 'danger' : 'primary'" :disabled="dlg.busy" @click="_dlgConfirm">{{ dlg.busy && dlg.confirmLabel === '停止扫描' ? '正在请求停止' : dlg.confirmLabel }}</button>
    </div>
    <div class="dialog-footer" v-else-if="dlg.actions && dlg.actions.length">
      <button v-for="(a, i) in dlg.actions" :key="i" type="button" class="btn" :class="a.primary ? 'primary' : 'quiet'" @click="a.onClick && a.onClick()">
        <Ic v-if="a.icon" :k="a.icon" :n="14" />{{ a.label }}
      </button>
      <button v-if="dlg.closeLabel" type="button" class="btn" @click="closeModal">{{ dlg.closeLabel }}</button>
    </div>
    <div class="dialog-footer" v-else-if="dlg.footer" v-html="dlg.footer"></div>
  </dialog>

  <div class="toasts" id="toasts" role="status" aria-live="polite">
    <!-- 普通 toast 3.8s 自动消失；t.sticky 的（扫描终态跨页通知）不自动消失，带「查看」跳转 + 手动关闭，用户选 A（m01313） -->
    <div v-for="t in toasts" :key="t.id" class="toast" :class="{ sticky: t.sticky }">
      <span v-html="icon(t.icon || 'info', 17)"></span><span class="toast-text">{{ t.text }}</span>
      <button v-if="t.action" type="button" class="btn quiet small" @click="t.action.onClick()">{{ t.action.label }}</button>
      <button v-if="t.sticky" type="button" class="icon-btn small" aria-label="关闭提示" @click="dismissToast(t.id)"><Ic k="x" :n="13" /></button>
    </div>
  </div>
</template>
