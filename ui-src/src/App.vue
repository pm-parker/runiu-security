<script setup>
/* 儒牛安全 · 晴蓝版。业务保留宿主/任务协议，预览在构建时替换传输与宿主。 */
import SkyGlyph from './components/SkyGlyph.vue'
import { pref, restoreAppearance } from './preferences.js'
import PageLogs from './pages/Logs.vue'
import PageAdvanced from './pages/Advanced.vue'
import { ref, computed, onMounted, onBeforeUnmount, watch, nextTick } from 'vue'
import { useRoute, goto } from './router.js'
import { store, scanTerminal, refreshActive, bootstrap, stopPoll, startedScan, scanControl, modal, useToasts, dlg, closeModal, _dlgConfirm, icon, esc, fmt, fmtNext, toast, dismissToastKey, watchScanOutcome } from './core.js'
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
const GROUPS = [['home','总览'], ['scan','扫描与清理'], ['vault','隔离区'], ['logs','日志'], ['settings','设置']]
const ROUTES = {
  home:['总览','home'], scan:['新建扫描','scan'], threats:['威胁记录','scan'], plans:['定时计划','scan'],
  vault:['隔离区','vault'], logs:['日志','logs'], settings:['引擎设置','settings'], monitor:['目录防护','settings'],
  updates:['更新','settings'], advanced:['高级设置','settings'], about:['关于','about'],
}
const demo = window.__RUNIU_DEMO__ === true
const drawer = ref(false), scenarioMenu = ref(false)
const framed=ref(true)
const compactScreen=window.matchMedia('(max-width: 730px)')
const isNarrow=ref(compactScreen.matches)
function resizeMenu(){isNarrow.value=compactScreen.matches; drawer.value=false}
const expanded=computed(()=>!isNarrow.value && pref.expand)
function toggleMenu(){ if(isNarrow.value)drawer.value=!drawer.value;else pref.expand=!pref.expand }
function toggleTheme(){ pref.theme=document.documentElement.dataset.theme==='dark'?'light':'dark' }
function scene(key){
  if(!demo)return
  try{localStorage.removeItem('runiu-sky-state-v1'); if(key==='reset')restoreAppearance()}catch{}
  const url=new URL(location.href);url.hash='';url.searchParams.delete('path');url.searchParams.set('scenario',key==='reset'?'normal':key)
  if(url.href===location.href)location.reload();else location.href=url.href
}
function nav(key){
  drawer.value=false;scenarioMenu.value=false
  if(key==='scan' && active.value && view.value!=='scan')return showDetails()
  goto(key)
}
function keyHandler(e){if(e.key==='Escape'){drawer.value=false;scenarioMenu.value=false}}
function guide(){
  modal({title:'使用帮助',body:`<div class="guide"><h3>从哪里开始？</h3><p>在「扫描与清理」中选择快速、全盘或自定义扫描。全盘扫描只覆盖飞牛已授权的数据卷。</p><h3>发现威胁后怎么做？</h3><p>先在「威胁记录」核对原路径和检测方式，再决定隔离或忽略。已隔离的文件可以在「隔离区」恢复。</p><h3>保护新的共享目录</h3><p>先通过飞牛授权，再到「设置 → 目录防护」选择目录。新文件写入后将被检查。</p>${demo?'<p class="muted">这是离线演示。点标题栏的「演示」可以切换情景或重置，不会读取、移动或删除真实文件。</p>':''}</div>`,actions:[{label:'管理目录防护',onClick:()=>{closeModal();goto('monitor')}}]})
}
/* 窗口标题跟随页面：飞牛多窗口标题 / 浏览器标签。右键扫描等带 query 的启动态不影响。
   注意：必须声明在 ROUTES 之后——watch immediate 会同步求值，引用 TDZ 里的 const 会让整个 setup 抛错、app 挂不上（CI E2E 抓到的就是这个）。 */
const BRAND = 'Runiu Antivirus'
const windowTitle = computed(() => { const r = ROUTES[view.value]; return r ? `${route.param ? '扫描详情' : r[0]} · ${BRAND}` : BRAND })
watch(windowTitle, (t) => setTitle(t), { immediate: true })
/* 离开提示：引擎设置页有未保存开关（store.settingsDirty）时，飞牛关闭窗口会弹确认；其它情况取消 */
watch(() => !!store.settingsDirty, (dirty) => setExitTips(dirty ? { title: '有未保存的设置', content: '引擎开关尚未保存，离开后修改会丢失。' } : null), { immediate: true })
const PAGES = { home: PageHome, scan: PageScan, plans: PagePlans, monitor: PageMonitor, threats: PageThreats, vault: PageVault, settings: PageSettings, updates: PageUpdates, about: PageAbout, logs: PageLogs, advanced: PageAdvanced }
const group = computed(() => (ROUTES[view.value] || ROUTES.home)[1])
const subTabs = computed(() => Object.entries(ROUTES).filter(([, v]) => v[1] === group.value && group.value !== 'home').map(([k, [label]]) => ({ key: k, label })))
const toasts = useToasts()
const dismissToast = (id) => { toasts.value = toasts.value.filter((t) => t.id !== id) }
watchScanOutcome({ isTaskPage: (key) => route.view === 'scan' && route.param === key, navigate: goto })
const active = computed(() => store.active && !scanTerminal(store.active) ? store.active : null)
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
  if (v && !el.open) { el.showModal(); if (dlg.danger) nextTick(()=>el.querySelector('.dialog-footer button')?.focus()) }
  if (!v && el.open) el.close()
}
watch(nodeOpen, syncNodeDlg)
watch(() => dlg.open, syncMainDlg)
function showNode() { nodeOpen.value = true }
const logUnread=ref(demo && view.value!=='logs')
watch(view, v=>{if(v==='logs')logUnread.value=false})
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
  drawer.value=false; scenarioMenu.value=false
  const task = detailFocus && v === 'scan'
  detailFocus = false
  if (v !== old) {
    // 滚动容器是 main.page（body 不滚），切页时回到顶部并移交焦点
    if (mainEl.value) mainEl.value.scrollTop = 0
    await nextTick()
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
  compactScreen.addEventListener?.('change',resizeMenu)
  window.addEventListener('keydown',keyHandler)
  void initHost()
  void bootstrap().then((ready) => { if (ready) return launchFromFileScan() }).catch(() => {})
  visibleHandler = () => { if (!document.hidden) refreshActive() }
  document.addEventListener('visibilitychange', visibleHandler)
})
onBeforeUnmount(() => { compactScreen.removeEventListener?.('change',resizeMenu); window.removeEventListener('keydown',keyHandler); stopPoll(); if (visibleHandler) document.removeEventListener('visibilitychange', visibleHandler) })
</script>

<template>
  <a class="skip-link" href="#page" @click.prevent="mainEl?.focus()">跳到主内容</a>
  <div class="sky-desk" @keydown.esc="keyHandler">
    <div class="sky-window" id="app-window" :class="{framed:framed && !isNarrow, expanded, drawer}" :data-group="group">
      <header class="sky-mast" id="mast">
        <button class="sky-hamburger" :aria-expanded="drawer || expanded" aria-label="切换导航栏" @click="toggleMenu"><SkyGlyph name="menu" :size="22"/></button>
        <button class="sky-word" aria-label="Runiu Antivirus 总览" @click="nav('home')"><svg class="brand-mark" viewBox="-3 -2.5 63 56" role="img" aria-hidden="true"><defs><linearGradient id="shield-g" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#1cacf5"/><stop offset="1" stop-color="#1fa3e6"/></linearGradient></defs><path d="M28.5 1.6 3.2 8.9c-1.3.4-2.2 1.6-2.2 3v14.5c0 12.6 10.6 19.9 27.5 22.1 16.9-2.2 27.5-9.5 27.5-22.1V11.9c0-1.4-.9-2.6-2.2-3Z" fill="url(#shield-g)"/><path transform="translate(8.2 6.8) scale(0.70)" fill="#fff" d="M11 53V21.6C7.6 19.9 5.3 16.2 5.1 10.9 8.2 14.4 11.2 15.3 16.1 15H27c4.5 0 9.1.8 13.3 2.2 5-.3 9.6-3.1 13-8.2.8 6.3-1.6 11.5-7 15 1.4 6.4-1.4 12.5-7.9 15.4L51.8 53H38.5L25.1 38.2v-5.6h4.8c5.1 0 7.9-1.6 7.9-5.1s-2.8-5.3-8.2-5.3H21V53Z"/></svg><span class="brand-type"><b>RUNIU</b><small>ANTIVIRUS</small></span></button>
        <div class="sky-window-actions">
          <button v-if="demo" class="demo-open" :aria-expanded="scenarioMenu" @click="scenarioMenu=!scenarioMenu">演示<Ic k="chevron-down" :n="11"/></button>
          <button v-else class="sky-node-link" @click="showNode"><Ic k="server"/> 本机 NAS</button>
          <!-- 飞牛宿主在应用外层提供统一的关闭/最小化/最大化顶栏，这里不再绘制窗口控件 -->
        </div>
        <template v-if="scenarioMenu">
          <button class="sky-shade menu-close" aria-label="关闭演示选项" @click="scenarioMenu=false"></button>
          <div class="scene-pop"><strong>离线演示</strong><p>切换情景会重置模拟数据，不会访问 NAS。</p>
            <button v-for="[k,label] in [['normal','正常防护'],['alert','有威胁待处置'],['empty','首次授权'],['offline','连接失败与重试']]" :key="k" @click="scene(k)">{{ label }}</button>
            <hr><button @click="toggleTheme();scenarioMenu=false">切换浅色 / 深色</button><button @click="scenarioMenu=false;showNode()">查看本机 NAS</button><button @click="scene('reset')">重置演示</button>
          </div>
        </template>
      </header>
      <button v-if="drawer" class="sky-shade drawer-close" aria-label="收起导航" @click="drawer=false"></button>
      <nav class="primary-nav sky-rail" aria-label="主导航">
        <button v-for="[key,label] in GROUPS" :key="key" :data-route="key" :title="label" :aria-label="label" :aria-current="group===key?'page':undefined" class="rail-control" @click="nav(key)">
          <SkyGlyph :name="key" :size="21" variant="solid"/><span>{{label}}</span>
          <i v-if="key==='scan' && (active || store.overview?.openDetectionCount)" :class="{busy:!store.overview?.openDetectionCount}"></i>
          <i v-if="key==='logs' && logUnread" class="unread"></i>
        </button>
        <div class="rail-space"></div>
        <button class="rail-control" title="本机 NAS 信息" aria-label="本机 NAS 信息" @click="drawer=false;showNode()"><SkyGlyph name="message" :size="21" variant="solid"/><span>本机信息</span></button>
        <button class="rail-control" title="使用帮助" aria-label="使用帮助" @click="drawer=false;guide()"><SkyGlyph name="help" :size="21" variant="solid"/><span>使用帮助</span></button>
      </nav>
      <div class="sky-content">
      <nav v-if="group !== 'home'" class="subnav" id="subnav" aria-label="二级导航">
        <button v-for="t in subTabs" :key="t.key" type="button" class="sub-tab" :class="{ active: view === t.key }" :aria-current="view === t.key ? 'page' : undefined" @click="goto(t.key)">
          {{ t.label }}<small v-if="t.key==='threats' && store.overview?.openDetectionCount">{{ store.overview.openDetectionCount }}</small>
        </button>
        <button v-if="group==='settings'" class="sub-tab" @click="goto('about')">关于</button>
        <button v-if="group==='about'" class="sub-tab" @click="goto('settings')">返回设置</button>
      </nav>

      <div v-if="authBanner && !(authDismissed && authBanner.dismissible)" class="auth-banner" :class="authBanner.tone" role="status" aria-live="polite" id="auth-banner">
        <Ic k="alert" :n="18" />
        <div class="auth-copy"><strong>{{ authBanner.title }}</strong><p>{{ authBanner.lead }}</p></div>
        <div v-if="authBanner.dismissible" class="auth-actions">
          <button v-if="inHost" type="button" class="btn primary" :disabled="authPicking" @click="pickDirs">{{ authPicking ? '授权中…' : '授权目录' }}</button>
          <button type="button" class="btn quiet" aria-label="暂不提醒" @click="authDismissed = true">暂不提醒</button>
        </div>
      </div>

      <!-- 顶部任务条已按定案移除：扫描状态与控制统一由扫描详情/结果页承担，避免重复信息 -->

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

      </div>
    </div>
  </div>

  <!-- 节点信息 -->
  <dialog class="dialog" ref="nodeDlg" @close="hideNode" @cancel.prevent="hideNode" @click.self="hideNode">
    <div class="dialog-head"><div><h2 id="dialog-title">当前节点</h2></div><button class="icon-btn" type="button" aria-label="关闭弹窗" @click="hideNode" v-html="icon('x')"></button></div>
    <div class="dialog-body">
      <div class="node-summary"><span v-html="icon('server', 28)"></span><div><strong>本机 NAS</strong><p>{{demo?'飞牛 fnOS · 模拟节点':'飞牛 fnOS · 由飞牛应用网关接入'}}</p></div></div>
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
    <div v-for="t in toasts" :key="t.id" class="toast" :class="[t.tone,{ sticky:t.sticky }]">
      <span v-html="icon(t.icon || 'info', 17)"></span><span class="toast-text">{{ t.text }}</span>
      <button v-if="t.action" type="button" class="btn quiet small" @click="t.action.onClick()">{{ t.action.label }}</button>
      <button v-if="t.sticky" type="button" class="icon-btn small" aria-label="关闭提示" @click="dismissToast(t.id)"><Ic k="x" :n="13" /></button>
    </div>
  </div>
</template>
