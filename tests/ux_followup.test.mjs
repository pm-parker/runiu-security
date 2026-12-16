import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'
import { createRequire } from 'node:module'
import * as dialog from '../ui-src/src/dialog.js'
import { signatureLabel, detectionLabel, evidence, matchesDetection } from '../ui-src/src/detectionDisplay.js'

const src = name => readFileSync(new URL(`../ui-src/src/${name}`, import.meta.url), 'utf8')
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
  return runInNewContext(`${js}\n;({${exports}})`, bindings)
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
  let unmount, poll
  const m = setup(src('pages/Updates.vue').split('<script setup>')[1].split('</script>')[0], {
    ref: value => ({ value }), computed: fn => fn, onMounted() {}, onPoll(fn) { poll = fn },
    onBeforeUnmount(fn) { unmount = fn }, setTimeout(fn) { timers.push(fn); return timers.length }, clearTimeout() {},
    get(path) { reads.push(path); return replies.shift().promise },
    post(path) { posts.push(path); return { ok: true, data: { id: 'job1' } } }, toast() {},
  }, 'install,doCheck,job')
  await m.install(); await m.install(); await m.doCheck(); poll()
  assert.deepEqual(posts, ['/definitions/install']); assert.equal(m.job.value.id, 'job1')
  a.resolve({ ok: false, error: { message: 'offline' } }); await new Promise(setImmediate)
  assert.equal(timers.length, 1); await m.install(); poll(); const late = timers.shift()()
  assert.deepEqual(reads, ['/definitions/jobs/job1', '/definitions/jobs/job1']); assert.equal(posts.length, 1)
  unmount(); b.resolve({ ok: true, data: { state: 'running' } }); await late
  assert.equal(timers.length, 0); assert.equal(m.job.value.state, 'queued')
})

test('总览：待处置优先，未就绪不等于用户双关，其余警告保留服务端原因', () => {
  const store = { overview: { health: 'warn', healthReason: '监听部分失败', availableEngines: [], clamav: true, yaraX: false, openDetectionCount: 1 } }
  const { health } = setup(src('pages/Home.vue').split('<script setup>')[1].split('</script>')[0], {
    store, computed: fn => ({ get value() { return fn() } }), ref: value => ({ value }), num: String,
  }, 'health')
  assert.equal(health.value.to, 'threats')
  store.overview.openDetectionCount = 0
  assert.equal(health.value.to, 'settings'); assert.equal(health.value.lead, '监听部分失败')
  store.overview.availableEngines = ['clamav']; assert.equal(health.value.to, 'monitor'); assert.equal(health.value.lead, '监听部分失败')
  store.overview.health = 'off'; assert.notEqual(health.value.tone, 'off')
  store.overview.clamav = false; assert.equal(health.value.tone, 'off')
})

const requireUI = createRequire(new URL('../ui-src/package.json', import.meta.url))
const Vue = requireUI('vue'), { renderToString } = requireUI('vue/server-renderer')
const { parse } = requireUI('@vue/compiler-sfc')
async function renderPage(name, fields) {
  const template = parse(src('pages/' + name + '.vue')).descriptor.template.content
  const noop = () => {}, stub = { render: () => null }
  const app = Vue.createSSRApp({ render: Vue.compile(template), setup: () => fields })
  for (const tag of ['Ic', 'Empty', 'Switch', 'Badge']) app.component(tag, stub)
  app.config.warnHandler = noop
  return renderToString(app)
}
for (const name of ['Plans', 'Monitor', 'Vault']) test(name + ' 刷新失败仍渲染上次表格', async () => {
  const html = await renderPage(name, { list: { items: [{ id: 'one', displayPath: '/demo', name: 'plan' }], refreshFailed: 'offline' },
    form: {}, picker: { items: [] }, prot: {}, alreadyWatched: () => true, blocked: () => '', MODE_LABEL: {}, MODE_OPTS: [], FREQ_OPTS: [], DOW: [],
    fmtNext: () => '', fmt: () => '', fmtSize: () => '', num: String, signatureLabel, store: {}, enginesEnabled: [], scope: () => '',
    // 4.1 Vault 信任列表面板（useList 同构）
    trust: { items: [], loading: false, err: '', refreshFailed: '' }, trustMeta: { dpkgFiles: 0, dpkgPkgs: 0, fpkFiles: 0, fpkApps: 0 }, loadTrust: () => {}, removeTrust: () => {}, esc: String,
  })
  assert.match(html, /offline/); assert.match(html, /<table[ >]/)
})

test('设置页：第三方签名库目录渲染为逐库勾选（4.1 P0）', async () => {
  // 真机曾因模板引用已删除的 tp.catalog 抛 TypeError → 页面空白；锁定：目录非空时必须出 9 个 checkbox + 库标签 + 已安装条数
  const catalog = ['foxhole', 'foxhole_js', 'jurlbla', 'phish', 'badmacro', 'porcupine', 'rogue', 'ftm', 'msr'].map((id, i) => ({ id, label: '库' + i, sigs: 100 * (i + 1), size_kb: 500, mem_mb: i % 3 ? 10 : 0 }))
  const installed = [{ id: 'jurlbla', installed: true, sigs: 677 }]
  const html = await renderPage('Settings', {
    catalog, installed, loading: false, saving: false, dirty: false, upToDate: false, checking: false,
    draft: { clamav: true, yaraX: true, maxFileMiB: 100, clamavIdleMinutes: 30, thirdPartySigs: ['jurlbla', 'rogue'], detectPUA: true },
    saved: { clamav: true, yaraX: true, maxFileMiB: 100, clamavIdleMinutes: 30, thirdPartySigs: ['jurlbla', 'rogue'], detectPUA: true },
    memTotal: 10, installedStatus: id => installed.find(i => i.id === id), toggleSig() {}, load() {}, doSave() {}, checkNow() {}, installNow() {},
    fmt: () => '', fmtDur: () => '', enginesEnabled: [], store: {}, version: '4.1.1', defs: {}, defsBusy: false, upd: {}, sigLabel: signatureLabel, toast() {}, confirm() {},
  })
  const n = (html.match(/class="adm-line adm-sig/g) || []).length
  assert.equal(n, 9, 'catalog 有 9 项时应渲染 9 个 .adm-sig')
  assert.match(html, /已安装 677 条/)
  assert.match(html, /预估内存 \+10 MB/)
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
  const html = await renderPage('Vault', {
    list: { items: [], refreshFailed: '' }, form: {}, picker: { items: [] }, prot: {}, alreadyWatched: () => true, blocked: () => '', MODE_LABEL: {}, MODE_OPTS: [], FREQ_OPTS: [], DOW: [],
    fmtNext: () => '', fmt: () => '', fmtSize: () => '', num: n => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ','), signatureLabel, store: {}, enginesEnabled: [], scope: () => '',
    trust: list, trustMeta: meta, loadTrust() {}, removeTrust() {}, esc: String,
  })
  assert.doesNotMatch(html, /NaN/)
  assert.match(html, /dpkg 1,270 个包 \/ 83,375 个文件/)
  assert.match(html, /飞牛应用 5 个 \/ 41 个文件/)
})
