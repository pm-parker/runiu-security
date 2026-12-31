import { tr, isEnglish } from '../ui-src/src/i18n/index.js'
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { runInNewContext } from 'node:vm'
import { createRequire } from 'node:module'
import * as dialog from '../ui-src/src/dialog.js'
import { signatureLabel, detectionLabel, evidence, matchesDetection } from '../ui-src/src/detectionDisplay.js'

const src = name => readFileSync(new URL(`../ui-src/src/${name}`, import.meta.url), 'utf8')

// m08614 真机：列表页固定头方案用 CSS :has() 推导高度链，飞牛 WebView 不支持 → 列表只剥 2 行。
// 高度链必须显式：.wb-page.is-fixscroll → panel → .adm-fixscroll 每级 flex:1 + min-height:0。
test('列表页固定头：不用 :has()，页面根显式 is-fixscroll，滚动容器 flex:1+min-height:0', () => {
  const css = [...readdirSync(new URL('../ui-src/src/', import.meta.url)).filter((f) => f.endsWith('.css')).map((f) => src(f)),
    ...readdirSync(new URL('../ui-src/src/pages/', import.meta.url)).map((f) => src(`pages/${f}`))].join('\n').replace(/\/\*[\s\S]*?\*\//g, '')   // 剥注释：注释里提到 :has() 不算用
  assert.doesNotMatch(css, /:has\(/, ':has() 在飞牛 WebView 不生效（m08614 真机复现）')
  assert.match(css, /\.wb-page\.is-fixscroll\s*\{[^}]*flex:\s*1[^}]*min-height:\s*0/, '页面根必须参与高度链')
  assert.match(css, /\.adm-fixscroll\s*\{[^}]*flex:\s*1[^}]*min-height:\s*0/, '滚动容器必须吃掉剩余高度')
  // #97 重设计后：Monitor 改为 .mg-stack 卡片堆叠（不再有表格 + 固定头），不再要求内滚；Vault 隔离/信任两张表接入
  for (const p of ['Threats.vue', 'Vault.vue']) {
    const vue = src(`pages/${p}`)
    assert.match(vue, /<div class="wb-page [^"]*is-fixscroll">/, `${p} 根节点要声明 is-fixscroll`)
    assert.match(vue, /class="sc-scroll adm-fixscroll/, `${p} 要有内滚容器`)
  }
  assert.doesNotMatch(src('pages/Monitor.vue'), /<table[ >]/, 'Monitor 已改为卡片行列表，不再渲染表格')
  assert.doesNotMatch(src('pages/Threats.vue'), /adm-selbar\.is-empty\s*\{[^}]*visibility/, 'selbar 空态不该占位（白吃一行）')
})
function defer() {
  let resolve, reject
  const promise = new Promise((yes, no) => { resolve = yes; reject = no })
  return { promise, resolve, reject }
}

test('旧记录保留规则标识；可按中文方式、多命中证据和真实引擎名搜索', () => {
  const t = { engine: 'heuri', signature: 'r_double_ext', hits: [{ engine: 'heuri', rule: 'hash_blocklist' }] }
  assert.match(signatureLabel(t.signature), /启发式规则.*r_double_ext/)
  for (const q of ['内置规则', '启发式规则', '哈希黑名单']) assert.ok(matchesDetection(t, q))
  assert.doesNotMatch([detectionLabel(t), ...evidence(t)].join(' '), /heuri/)
  assert.equal(signatureLabel('heuristic:DoubleExt'), '启发式规则 · DoubleExt')
  assert.equal(detectionLabel({ engine: 'heuri', signature: 'r_unrecognized' }), '内置规则')
  assert.equal(detectionLabel({ engine: 'future' }), '未知来源')
  assert.equal(detectionLabel({ engine: 'clamav' }), 'ClamAV')
  assert.equal(detectionLabel({ engine: 'yaraX' }), 'YARA-X')
})

// Exercise the real handlers with controlled responses; no DOM, network or installer.
function setup(source, bindings, exports) {
  const js = source.replace(/^import .*$/gm, '').replace(/^export /gm, '')
  return runInNewContext(`${js}\n;({${exports}})`, { tr, isEnglish, ...bindings })
}
for (const outcome of ['success', 'false', 'throw']) test(`迟到确认 ${outcome} 不修改新弹窗`, async () => {
  const m = dialog
  const a = defer(), b = defer()
  m.confirm({ onConfirm: () => a.promise }); const old = m._dlgConfirm()
  m.confirm({ title: '新确认', onConfirm: () => b.promise }); const current = m._dlgConfirm()
  if (outcome === 'throw') a.reject(Error('old')); else a.resolve(outcome !== 'false')
  await old
  assert.ok(m.dlg.open); assert.ok(m.dlg.busy); assert.equal(m.dlg.error, '')
  b.resolve(); await current; assert.equal(m.dlg.open, false)
})

test('安装 ID 立即锁定；弱网只重查同一个任务，卸载后不重排定时器', async () => {
  const a = defer(), b = defer(), replies = [a, b], timers = [], posts = [], reads = []
  let unmount
  const m = setup(src('pages/Updates.vue').split('<script setup>')[1].split('</script>')[0], {
    ref: value => ({ value }), computed: fn => fn, onMounted() {}, onPoll() {},
    onBeforeUnmount(fn) { unmount = fn }, setTimeout(fn) { timers.push(fn); return timers.length }, clearTimeout() {},
    get(path) { reads.push(path); return replies.shift().promise },
    post(path) { posts.push(path); return { ok: true, data: { id: 'job1' } } }, toast() {},
  }, 'install,follow,pollJob,job')
  await m.install(); await m.install()
  assert.deepEqual(posts, ['/definitions/install'], 'job 锁定后第二次 install 不得重发'); assert.equal(m.job.value.id, 'job1')
  a.resolve({ ok: false, error: { message: 'offline' } }); await new Promise(setImmediate)
  assert.equal(timers.length, 1, '弱网失败只排 1 个退避重查'); await m.install()
  unmount()   // 先卸载，再让迟到的退避重查触发：不得发请求、不得再排定时器
  timers.shift()()
  assert.deepEqual(reads, ['/definitions/jobs/job1'], '卸载后迟到的重查不得再发请求'); assert.equal(posts.length, 1)
  b.resolve({ ok: true, data: { state: 'running' } }); await new Promise(setImmediate)
  assert.equal(timers.length, 0); assert.equal(m.job.value.state, 'queued')
})

test('总览：待处置优先，未就绪不等于用户双关，其余警告保留服务端原因', () => {
  // #97 重设计：health 变为 [主文案, CTA 文案, 路由] 三元组；hasEngine 为 computed 包装
  const store = { overview: { health: 'warn', healthReason: '监听部分失败', availableEngines: [], clamav: true, yaraX: false, openDetectionCount: 1 } }
  const { health } = setup(src('pages/Home.vue').split('<script setup>')[1].split('</script>')[0], {
    store, computed: fn => ({ get value() { return fn() } }), ref: value => ({ value }), num: String, onMounted() {}, scanTerminal: () => true,
    hasEngine: { get value() { return !!(store.overview.clamav || store.overview.yaraX) } },
  }, 'health')
  assert.deepEqual([...health.value], ['1 项威胁待处置', '前往处置', 'threats'])   // 跨 vm realm 的 Array 要先展开再 deepEqual
  store.overview.openDetectionCount = 0
  assert.deepEqual([...health.value], ['目录防护需要检查', '查看详情', 'monitor'], '未就绪（availableEngines 空）不等于用户双关，保留服务端原因')
  store.overview.availableEngines = ['clamav']; assert.equal(health.value[2], 'monitor')
  store.overview.health = 'ok'; assert.equal(health.value[2], 'monitor', '健康时仍给 monitor 入口')
  store.overview.clamav = false; assert.equal(health.value[0], '没有可用的检测引擎'); assert.equal(health.value[2], 'settings')
})

const requireUI = createRequire(new URL('../ui-src/package.json', import.meta.url))
const Vue = requireUI('vue'), { renderToString } = requireUI('vue/server-renderer')
const { parse } = requireUI('@vue/compiler-sfc')
async function renderPage(name, fields) {
  const template = parse(src('pages/' + name + '.vue')).descriptor.template.content
  const noop = () => {}, stub = { render: () => null }
  const app = Vue.createSSRApp({ render: Vue.compile(template), setup: () => ({ tr, isEnglish, ...fields }) })
  for (const tag of ['Ic', 'Empty', 'Switch', 'Badge']) app.component(tag, stub)
  app.config.warnHandler = noop
  return renderToString(app)
}
// #97 重设计：三页都从 <table> 改为 article.mg-row 行列表（卡片内行间细线，见 workbench.css adm/mg 注释）
// renderPage 不跑 computed：Vault 的 matches（过滤后列表）/picked/trusted/query 要直接给值
const LIST_FIELDS = () => ({ list: { items: [{ id: 'one', displayPath: '/demo', name: 'plan', fileName: 'plan', directoryId: 'one', enabled: true }], refreshFailed: 'offline' },
  form: {}, picker: { items: [] }, prot: {}, alreadyWatched: () => true, blocked: () => '', MODE_LABEL: {}, MODE_OPTS: [], FREQ_OPTS: [], DOW: [],
  fmtNext: () => '', fmt: () => '', fmtSize: () => '', num: String, signatureLabel, store: {}, enginesEnabled: [], scope: () => '', hasEngine: { value: true },
  trusted: false, query: '', picked: [], processing: false, matches: [{ id: 'one', displayPath: '/demo', fileName: 'plan' }],
  // 4.1 Vault 信任列表面板（useList 同构）
  trust: { items: [], loading: false, err: '', refreshFailed: '' }, trustMeta: { dpkgFiles: 0, dpkgPkgs: 0, fpkFiles: 0, fpkApps: 0 }, loadTrust: () => {}, removeTrust: () => {}, esc: String,
})
for (const [name, sel] of [['Plans', 'mg-plan'], ['Monitor', 'mg-watch']]) test(name + ' 刷新失败仍渲染上次行列表', async () => {
  const html = await renderPage(name, LIST_FIELDS())
  assert.match(html, /offline/); assert.match(html, new RegExp(`<article class="[^"]*${sel}`), '上次数据仍渲染为 article 行')
  assert.doesNotMatch(html, /<table[ >]/, '#97 后 Plans/Monitor 不再用 table')
})
test('Vault 刷新失败仍渲染上次表格（sc-scroll adm-fixscroll 内滚容器）', async () => {
  const html = await renderPage('Vault', LIST_FIELDS())
  assert.match(html, /offline/); assert.match(html, /class="sc-scroll adm-fixscroll"/, '#97/#111：Vault 两张表保留 table，挂在 adm-fixscroll 内滚容器里')
  assert.match(html, /<table class="sc-table">/, '上次数据仍渲染为表格')
})

test('更新页：一个「检查并更新」按钮；引擎与病毒库分组；日志只留最新两条（m08306 ②③④ → #97 mg 卡片）', async () => {
  const logs = { items: [{ version: '1.2.3', installedAt: 1 }, { version: '1.2.2', installedAt: 2 }, { version: '1.2.1', installedAt: 3 }] }
  const fields = { defs: { engines: { clamav: { current: '1.4.2', enabled: true }, yara: { current: '1.3.0', enabled: true }, kaspersky: { current: '20.0', enabled: true } },
      dbVersion: { main: '62', daily: '28211' }, currentVersion: '28211', installedAt: 1 }, logs, check: null, job: null, checking: false,
    // renderPage 的 setup 直接返回 fields，computed 不会重算：这里给的是真实 computed 应产出的形态（#97：groups 行列表）
    recentLogs: logs.items.slice(0, 2), loadError: '', result: '', failed: false, scanBusy: false, progress: null, phase: '',
    groups: [
      { title: '引擎', rows: [{ key: 'clamav', label: 'ClamAV', current: '1.4.2', enabled: true }, { key: 'yara', label: 'YARA-X', current: '1.3.0', enabled: true }] },
      { title: '病毒库', rows: [{ key: 'clamav-db', label: 'ClamAV（main + daily）', current: '62 / 28211' }, { key: 'kaspersky', label: 'Kaspersky Anti-Virus', current: '20.0' }] },
    ],
    updateAll() {}, install() {}, pollJob() {}, showLog() {}, fmt: () => '', esc: String }
  const html = await renderPage('Updates', fields)
  assert.equal((html.match(/检查并更新/g) || []).length, 1, '只能有一个统一按钮，不再有分开的「检查」/「安装」')
  assert.equal((html.match(/class="btn primary"/g) || []).length, 1, '只有一个 primary 动作按钮（日志行的「查看日志」不是 primary）')
  assert.doesNotMatch(html, />病毒库更新<|立即安装|检查更新到的新版本/, '旧入口文案不残留（标题「引擎与病毒库更新」是 #97 新文案，不算）')
  assert.match(html, /<summary>引擎/, '引擎分组'); assert.match(html, /<summary>病毒库/, '病毒库分组')
  assert.match(html, /Kaspersky Anti-Virus/); assert.doesNotMatch(html, /卡巴斯基/)
  assert.match(html, /62 \/ 28211/, 'ClamAV 库显示 main / daily')
  assert.equal((html.match(/查看日志/g) || []).length, 2, '只渲染最新两条')
  assert.doesNotMatch(html, /1\.2\.1/, '第三条旧日志不渲染')
  assert.match(readFileSync(new URL('../ui-src/src/App.vue', import.meta.url), 'utf8'), /updates:\s*\[tr\('更新',\s*'Updates'\),\s*'settings'\]/, '导航文案同步（#97：更新归入 settings 分组）')
  assert.doesNotMatch(html, /upd-grid|upd-card/, '引擎/病毒库不再用方框卡片，行间细线即可')
  assert.ok((html.match(/class="mg-row/g) || []).length >= 6, '引擎 2 行 + 库 2 行 + 日志 2 行，全部是 mg 行列表')
})


test('设置页：第三方签名库不逐库暴露，统一为「增强防护」开关（4.1.5）', async () => {
  // 4.1.1 曾渲染 9 个逐库 checkbox（用户反馈太工程化，m03258 截图）。锁定：不再有 .adm-sig / 逐库勾选，
  // 只有一个 enhanced 开关 + PUA 开关 + 副标题显示已安装签名总数
  const installed = [{ id: 'jurlbla', installed: true, sigs: 677 }, { id: 'foxhole', installed: true, sigs: 101 }]
  const TIERS = { SIZE_TIERS: [{ v: 4, label: '仅小文件', hint: 'x' }, { v: 50, label: '均衡', hint: 'y' }], IDLE_TIERS: [{ v: 5, label: '用完就退', hint: 'x' }, { v: 15, label: '推荐', hint: 'y' }] }
  const html = await renderPage('Settings', {
    ...TIERS,
    installed, loading: false, saving: false, dirty: false, upToDate: false, checking: false,
    draft: { clamav: true, yaraX: true, maxFileMiB: 100, clamavIdleMinutes: 30, enhanced: true, detectPUA: true },
    saved: { clamav: true, yaraX: true, maxFileMiB: 100, clamavIdleMinutes: 30, enhanced: true, detectPUA: true },
    // #97：模板改为 groups 分组卡片（details.panel）+ sigInstalled 计数；renderPage 不跑 computed，直接给结果值
    groups: [{ title: '检测引擎', rows: [['enhanced', '第三方签名库', '补充脚本、钓鱼链接和恶意宏检测，命中记为可疑。'], ['detectPUA', '潜在不受欢迎程序（PUA）', '将可能被滥用的打包器、远程工具等记为可疑。']] }],
    sigInstalled: 778, allOff: false, KVRT: {}, KSN: {}, Kaspersky: {}, tips: [], help: {}, tiers: [], unit: '', err: '',
    load() {}, doSave() {}, checkNow() {}, installNow() {}, cacheEntries: 0, cacheOn: false, clearCache() {},
    fmt: () => '', fmtDur: () => '', enginesEnabled: [], store: {}, version: '4.1.5', defs: {}, defsBusy: false, upd: {}, sigLabel: signatureLabel, toast() {}, confirm() {},
    // Issue #99：CVAP 面板是独立 details（不进草稿），renderPage 不跑 onMounted，直接给初始态
    cvap: { loading: false, hasKey: false, keyHint: '', consent: false, saving: false, apiKey: '', showKey: false, testing: false, testOk: null, testMsg: '' },
    CVAP_DOCS: 'https://virus.cverc.org.cn/#/api/info', cvapSaveKey() {}, cvapClearKey() {}, cvapAgree() {}, cvapRevoke() {}, cvapTest() {},
  })
  assert.doesNotMatch(html, /adm-sig/, '不得再渲染逐库勾选行')
  assert.match(html, /第三方签名库/, '#97 后「增强防护」以「第三方签名库」分组行呈现，不再逐库暴露')
  assert.match(html, /已安装 778 条签名/)
  assert.match(html, /PUA/, 'PUA 开关保留为独立开关')
  assert.doesNotMatch(html, /目录尚未加载/)
})

test('隔离区：/allowlist 的 dpkg/fpk 是对象，信任列表面板统计不得出现 NaN（4.1 P4）', async () => {
  // 真机曾显示「dpkg NaN / fpk NaN」：map 直接把对象赋给数字。锁定：用真实 useList + 真实 map 逻辑跑一次
  const { useList } = await import('../ui-src/src/useList.js')
  const vue = requireUI('vue')
  const meta = vue.reactive({ dpkgFiles: 0, dpkgPkgs: 0, fpkFiles: 0, fpkApps: 0 })
  const list = useList(async () => ({ ok: true, data: { dpkg: { files: 83375, packages: 1270 }, fpk: { files: 41, apps: 5, labels: [] }, user: [] } }), { map: (d) => {
    if (d) { meta.dpkgFiles = d.dpkg?.files || 0; meta.dpkgPkgs = d.dpkg?.packages || 0; meta.fpkFiles = d.fpk?.files || 0; meta.fpkApps = d.fpk?.apps || 0 }
    return d?.user ?? []
  } })
  await list.load()
  const html = await renderPage('Vault', { ...LIST_FIELDS(),
    trusted: true, matches: [],   // 信任列表面板在 v-if="trusted" 内，要切到信任页才能看到统计行
    list: { items: [], refreshFailed: '' },
    num: n => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ','),
    trust: list, trustMeta: meta, loadTrust() {}, removeTrust() {}, esc: String,
  })
  assert.doesNotMatch(html, /NaN/)
  assert.match(html, /系统软件 1,270 个 \/ 83,375 个文件/, 'm06438 ④：不暴露 dpkg 内部术语')  // 原文案「dpkg N 个包」是内部术语，已改为「系统软件」
  assert.match(html, /飞牛应用 5 个 \/ 41 个文件/)
})

test('script 里 ref({...}) 对象不得裸读属性（Scan 目录选择器自 4.0.0 打不开的根因，4.1.9）', () => {
  // 真机 Playwright：点「选择目录」→ /directories 200 → 列表填充，但 dialog 从不 open。
  // 原因：const picker = ref({...}) 而 watch(() => picker.open) 在 script 里裸读 → 永远 undefined。
  // 模板里 Vue 自动解包 ref，不算；只查 <script> 段。
  const dir = new URL('../ui-src/src/pages/', import.meta.url)
  for (const name of readdirSync(dir).filter((f) => f.endsWith('.vue'))) {
    const sfc = parse(readFileSync(new URL(name, dir), 'utf8')).descriptor
    const script = (sfc.scriptSetup || sfc.script || {}).content || ''
    for (const m of script.matchAll(/const (\w+) = ref\(\s*\{/g)) {
      const id = m[1]
      const bare = [...script.matchAll(new RegExp('(?<![\\w.])' + id + '\\.(?!value\\b)\\w+', 'g'))].map((x) => x[0])
      assert.deepEqual([...new Set(bare)], [], `${name}: ${id} 是 ref() 却在 script 里裸读 ${[...new Set(bare)].join(', ')}（用 .value 或改 reactive）`)
    }
  }
})

test('关于页：运行环境块已移除（用户 m03874：不要展示）', async () => {
  // 产品区 + 引擎与授权表，仅此两块。锁定不再出现「运行环境」面板及其三行 dt。
  const html = await renderPage('About', {
    comps: { items: [{ name: 'ClamAV', version: '1.4.2', runtimeState: 'running', licenseName: 'GPL-2.0' }], loading: false, err: '' },
    store: { overview: { productVersion: '4.1.11', productUpdatedAt: '2026-12-17T06:30:00Z' } },
    stateLabel: { running: '运行中', idle: '空闲', disabled: '已停用', failed: '异常' }, license() {},
    buildDate: () => ' · 构建于 2026-12-17',
  })
  assert.doesNotMatch(html, /运行环境/)
  assert.doesNotMatch(html, /运行身份|产品更新时间/)
  assert.match(html, /引擎与授权/)
  assert.match(html, /版本 4\.1\.11 · 构建于 2026-12-17/, '#97 后版本号在品牌头部，紧眼构建日期（原「产品版本 …」dt 行已移除）')
  assert.match(html, /class="panel mg-row mg-brand"/, '#97：品牌头部为 panel 行，不再单独 h1')
})

test('关于页：旧包无构建时间时不显示「构建于」段（不显示占位符）', async () => {
  const src2 = src('pages/About.vue').split('<script setup>')[1].split('</script>')[0]
  const { buildDate } = setup(src2, { store: { overview: { productVersion: '4.0.7', productUpdatedAt: null } }, ref: v => ({ value: v }), onMounted() {}, get() {}, modal() {}, Ic: {}, Empty: {} }, 'buildDate')
  assert.equal(buildDate(), '', 'productUpdatedAt 为 null 时返回空串')
  // #97：运行环境块已移除（m03874），版本行内联 buildDate()；无 h1 标题
  const html = await renderPage('About', {
    comps: { items: [], loading: false, err: '' }, store: { overview: { productVersion: '4.0.7' } },
    stateLabel: {}, license() {}, buildDate,
  })
  assert.doesNotMatch(html, /构建于|——/, '不显示占位符')
  assert.match(html, /版本 4\.0\.7/, '#97 后版本号仍在关于页头部')
  assert.doesNotMatch(html, /运行环境/, '运行环境块已移除')
  assert.doesNotMatch(html, /<h1/, '关于页不再有大标题（#97 减少装饰层）')
})

test('页面切换有过渡（Transition out-in + key + CSS 类）', () => {
  const app = src('App.vue')
  assert.match(app, /<Transition[^>]*name="page"[^>]*mode="out-in"/, 'App.vue 必须用 <Transition name="page" mode="out-in"> 包页面组件')
  assert.match(app, /<component[^>]*:key="view \+ \(route\.param \? '\/' \+ route\.param : ''\)"/, '页面组件必须带 :key="view…"（含子页 param，#scan → #scan/42 同 view 也要重建），否则同类型组件切换不触发过渡')
  const css = src('glass.css')
  for (const cls of ['.page-enter-active', '.page-leave-active', '.page-enter-from', '.page-leave-to']) {
    assert.ok(css.includes(cls), `glass.css 缺少 ${cls}`)
  }
  assert.match(css, /@media\(prefers-reduced-motion:reduce\)/, '必须保留 prefers-reduced-motion 兜底')
})

/* ===== #3 最后一条：删除计划/监控目录按回执只提示一次 =====
   四个子项在 4.1.x 均已实现，这里做源码级锁定，防回退：
   ① 成功关框、失败留框（onConfirm 返回 false）
   ② 重复目录可就地改选（不关 picker、就地 err、按钮置灰）
   ③ 换页后慢响应不抢焦点（picker.open 在请求前置位，回包不碰 dialog） */
test('#3 删除回执：Plans/Monitor 的 remove 失败 return false 留框，成功才关框', () => {
  for (const f of ['pages/Plans.vue', 'pages/Monitor.vue']) {
    const s = src(f)
    const body = s.slice(s.indexOf('function remove('), s.indexOf('\n}', s.indexOf('function remove(')))
    assert.match(body, /if \(!r\.ok\) \{ toast\(r\.error\.message, 'danger'\); return false \}/, `${f} remove 失败必须 return false`)
  }
})

test('#3 重复目录：Monitor picker 就地提示并可改选，不关框', () => {
  const s = src('pages/Monitor.vue')
  const add = s.slice(s.indexOf('async function addDir('), s.indexOf('\n}', s.indexOf('async function addDir(')))
  assert.match(add, /if \(alreadyWatched\(d\.id\)\) \{ picker\.err = tr\('该目录已在防护列表中',\s*'[^']+'\); return \}/, '重复目录就地报错不关框')
  assert.match(add, /if \(!r\.ok\) \{ picker\.err = r\.error\.message; return \}/, '服务端拒绝也留框')
  assert.match(add, /picker\.open = false[\s\S]*toast\(tr\('已启用目录配置',\s*'[^']+'\)\)/, '成功才关框（#97 文案：添加 → 启用目录配置）')
  assert.match(s, /:disabled="adding \|\| !picker\.value \|\| alreadyWatched\(picker\.value\)"/, '重复项按钮置灰')
})

test('#3 慢响应不抢焦点：picker.open 在请求前重置，回包只写 items/err，不碰 dialog', () => {
  for (const f of ['pages/Plans.vue', 'pages/Monitor.vue']) {
    const s = src(f)
    const op = s.slice(s.indexOf('async function openPicker('), s.indexOf('\n}', s.indexOf('async function openPicker(')))
    assert.match(op, /Object\.assign\(picker, \{ open: true,[\s\S]*loading: true/, 'open 在 await 之前置位')
    assert.ok(op.indexOf('await') > op.indexOf('open: true'), `${f}: await 必须在 open: true 之后`)
    const after = op.slice(op.indexOf('await'))
    assert.doesNotMatch(after, /showModal|\.focus\(|form\.open/, `${f}: 回包后不得抢焦点/开新框`)
  }
})

test('#3 Plans 表单：保存成功先关框再 load，慢刷新不拖住表单', () => {
  const s = src('pages/Plans.vue')
  const save = s.slice(s.indexOf('async function save('), s.indexOf('\n}', s.indexOf('async function save(')))
  const iLoad = save.indexOf('await load()'), iClose = save.indexOf('form.open = false')
  assert.ok(iClose > 0 && iLoad > 0, 'save 必须同时有 load 和关框')
  assert.ok(iClose < iLoad, '关框必须在 await load() 之前，否则慢回包时表单多挂几秒（用户会重复点保存）')
})

// Issue #99：CVAP 云端复核接 UI（设置页独立面板 + 威胁详情入口）。锁定：
// ① key 永不回显——输入框 value 空、只显示掩码 keyHint；② 未同意时是「待同意」且没有「测试连通」；
// ③ 同意后才有「测试连通 / 撤回同意」；④ 面板不依赖草稿保存（有独立的「保存 Key」按钮，不在 mg-save 里）
const CVAP_BASE = { loading: false, hasKey: false, keyHint: '', consent: false, saving: false, apiKey: '', showKey: false, testing: false, testOk: null, testMsg: '' }
const SETTINGS_FIELDS = (cvap) => ({
  SIZE_TIERS: [], IDLE_TIERS: [], installed: [], loading: false, saving: false, dirty: false,
  draft: { clamav: true, yaraX: true, maxFileMiB: 100, clamavIdleMinutes: 30, enhanced: true, detectPUA: true, kaspersky: false, heuristic: true },
  saved: { clamav: true, yaraX: true, maxFileMiB: 100, clamavIdleMinutes: 30, enhanced: true, detectPUA: true, kaspersky: false, kvrtConsent: false, heuristic: true },
  groups: [], limits: [], sigInstalled: 0, allOff: false, tips: [], help: '', err: '', cacheEntries: 0,
  load() {}, doSave() {}, clearCache() {}, store: {},
  cvap, CVAP_DOCS: 'https://virus.cverc.org.cn/#/api/info', cvapSaveKey() {}, cvapClearKey() {}, cvapAgree() {}, cvapRevoke() {}, cvapTest() {},
})
test('设置页 CVAP：Key 永不回显，输入框无 value；未同意时无「测试连通」入口（Issue #99）', async () => {
  const html = await renderPage('Settings', SETTINGS_FIELDS({ ...CVAP_BASE, hasKey: true, keyHint: 'unit…6789' }))
  assert.match(html, /CVAP 云端复核/)
  assert.match(html, /已保存 unit…6789/, '只显示掩码，不显示明文')
  assert.match(html, /待同意/, '有 Key 未同意 → 待同意')
  assert.match(html, /查看并同意/)
  assert.doesNotMatch(html, /测试连通/, '未同意不得出现自检入口')
  assert.doesNotMatch(html, /value="unit/, '输入框不得回填 key')
  // 「保存 Key」按钮在 CVAP 面板内，不在底部 mg-save 里
  const saveBar = html.slice(html.indexOf('mg-save'))
  assert.doesNotMatch(saveBar, /CVAP|保存 Key/)
})
test('设置页 CVAP：同意后露出「测试连通 / 撤回同意」；未配置时引导填 Key（Issue #99）', async () => {
  const on = await renderPage('Settings', SETTINGS_FIELDS({ ...CVAP_BASE, hasKey: true, keyHint: 'unit…6789', consent: true, testOk: true, testMsg: '连通正常' }))
  assert.match(on, /已同意发送哈希到 CVAP/)
  assert.match(on, /测试连通/)
  assert.match(on, /撤回同意/)
  assert.match(on, /连通正常/)
  const off = await renderPage('Settings', SETTINGS_FIELDS(CVAP_BASE))
  assert.match(off, /未配置/)
  assert.match(off, /填写 Key 后可开启/)
  assert.doesNotMatch(off, /查看并同意|测试连通|撤回同意/)
  assert.match(off, /粘贴 API Key/)
})
