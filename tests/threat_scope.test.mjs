import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'
import { createRequire } from 'node:module'
const vue = createRequire(new URL('../ui-src/package.json', import.meta.url))('vue')
const src = p => readFileSync(new URL('../ui-src/src/' + p, import.meta.url), 'utf8')
function setup(p, env, exports) {
  const text = src(p), script = text.match(/<script setup>([\s\S]*?)<\/script>/)?.[1] ?? text
  return runInNewContext(script.replace(/^import .*$/gm, '').replace(/^export /gm, '') + `\n;({${exports}})`, { ...vue, URLSearchParams, ...env })
}
const tick = () => new Promise(setImmediate)
function router(hash = '#home') {
  const location = { hash }, window = { addEventListener() {} }
  const api = setup('router.js', { location, window }, 'goto,useRoute')
  return { ...api, location }
}
function click(page, label, env) {
  const code = src(`pages/${page}.vue`).match(new RegExp(`@click="([^"]+)"[^>]*>${label}`))[1]
  runInNewContext(code, env)
}
test('历史入口编码任务 ID、刷新还原；总览 CTA 替换范围', () => {
  const r = router(), id = 'A & B'
  click('ScanLaunch', '查看威胁', { goto: r.goto, s: { id } })
  const refreshed = router(r.location.hash)
  assert.equal(refreshed.useRoute().query.scanId, id)
  refreshed.goto('home')
  click('Home', '{{ health.link }}', { goto: refreshed.goto, health: { to: 'threats' } })
  assert.equal(refreshed.location.hash, 'threats?status=open')
})
test('筛选或任务变化清除旧游标、勾选和迟到回包；批量仅提交本页可处置 ID', async () => {
  const r = router('#threats?scanId=A'), requests = [], posts = []
  let confirmation
  const m = setup('pages/Threats.vue', { ...r, onPoll() {}, num: String, toast() {}, refreshActive() {},
    get(url) { return new Promise(resolve => requests.push({ params: new URL(url, 'http://local').searchParams, resolve })) },
    post(url, body) { posts.push(body); return { ok: true, data: {} } }, confirm(c) { confirmation = c },
  }, 'turn,toggle,f,rows,page,visibleOpen,selectedRows,ignoreMany')
  const reply = (i, items, nextCursor) => requests[i].resolve({ ok: true, data: { items, filtered: 210, nextCursor } })
  assert.equal(requests[0].params.get('scanId'), 'A'); assert.ok(!requests[0].params.has('status'))
  reply(0, [{ id: 'a', status: 'not_quarantined' }], 'a'); await tick(); m.toggle('a'); m.turn(1)
  assert.equal(requests[1].params.get('cursor'), 'a')
  r.goto('threats', { scanId: 'B' }); await tick()
  assert.equal(requests[2].params.get('scanId'), 'B'); assert.ok(!requests[2].params.has('cursor'))
  assert.equal(m.rows.value.length, 0); assert.equal(m.selectedRows.value.length, 0)
  Object.assign(m.f.value, { status: 'open', q: '启发式', source: 'scan' }); await tick()
  const params = requests[3].params
  assert.deepEqual(['scanId','q','source','status','cursor'].map(k => params.get(k)), ['B','启发式','scan','open',null])
  reply(3, [{ id: 'b', status: 'quarantine_failed' }], null); reply(1, [{ id: 'wrong' }], null); await tick()
  assert.equal(m.page.value, 0); await m.ignoreMany(m.visibleOpen.value.map(t => t.id)); assert.match(confirmation.title, /1/)
  const pending = confirmation.onConfirm(); assert.deepEqual(Array.from(posts[0].ids), ['b']); await tick(); reply(4, [], null); await pending
  assert.equal(await confirmation.onConfirm(), false); assert.equal(posts.length, 1)
})
test('设置初载和保存回执保留较新的草稿', async () => {
  let resolve
  const request = () => new Promise(r => { resolve = r })
  const m = setup('pages/Settings.vue', { get: request, put: request, toast() {}, onMounted() {}, watch() {}, store: {} }, 'load,doSave,draft,saved,dirty')
  const loaded = m.load(); m.draft.maxFileMiB = 131
  const response = { ...m.saved.value, maxFileMiB: 123, clamavIdleMinutes: 19 }
  resolve({ ok: true, data: response }); await loaded
  assert.equal(m.draft.maxFileMiB, 131); assert.equal(m.draft.clamavIdleMinutes, 19)
  const saved = m.doSave(false); m.draft.maxFileMiB = 150
  resolve({ ok: true, data: { ...response, maxFileMiB: 131 } }); await saved
  assert.equal(m.saved.value.maxFileMiB, 131); assert.equal(m.draft.maxFileMiB, 150); assert.ok(m.dirty.value)
})
test('翻页器固定在 panel-head、页大小 50、跳页逐页取游标且单次最多前进 50 页', async () => {
  const text = src('pages/Threats.vue')
  assert.match(text, /limit: String\(PAGE_SIZE\)/); assert.match(text, /const PAGE_SIZE = 50\b/)
  // 翻页器必须在 panel-head 内（固定不滚），不再挂在列表底部的 adm-count
  const head = text.match(/<div class="panel-head">([\s\S]*?)<\/div>\s*<div v-if="scanId"/)?.[1] ?? ''
  assert.match(head, /class="adm-pager"/, '翻页器要在 panel-head 里')
  assert.doesNotMatch(text, /class="adm-count"/, '底部旧翻页器已移除')
  const r = router('#threats'), requests = [], toasts = []
  const m = setup('pages/Threats.vue', { ...r, onPoll() {}, num: String, toast(t) { toasts.push(t) }, refreshActive() {},
    get(url) { return new Promise(resolve => requests.push({ params: new URL(url, 'http://local').searchParams, resolve })) },
    post() { return { ok: true, data: {} } }, confirm() {},
  }, 'turn,jump,jumpTo,page,next,totalPages,f')
  const reply = (i, cursor) => requests[i].resolve({ ok: true, data: { items: [], filtered: 1682, nextCursor: cursor } })
  assert.equal(requests[0].params.get('limit'), '50'); reply(0, 'c1'); await tick()
  assert.equal(m.totalPages.value, 34, '1682 / 50 → 34 页')
  m.jumpTo.value = '3'; const j = m.jump()                    // 0 → 2：逐页拿 c1、c2；每步让出一拍再回包
  await tick(); assert.equal(requests[1].params.get('cursor'), 'c1'); reply(1, 'c2')
  await tick(); assert.equal(requests[2].params.get('cursor'), 'c2'); reply(2, 'c3')
  await j; assert.equal(m.page.value, 2)
  m.jumpTo.value = '1'; const back = m.jump()                  // 回退：游标已有，直接 loadPage(0)（无 cursor）
  await tick(); assert.equal(requests.at(-1).params.has('cursor'), false); reply(requests.length - 1, 'c1')
  await back; assert.equal(m.page.value, 0)
  // 单次前进上限：filtered 很大时直接拒绝
  const m2 = setup('pages/Threats.vue', { ...r, onPoll() {}, num: String, toast(t) { toasts.push(t) }, refreshActive() {},
    get() { return { ok: true, data: { items: [], filtered: 100000, nextCursor: 'x' } } }, post() {}, confirm() {},
  }, 'jump,jumpTo,page,totalPages')
  await tick(); assert.equal(m2.totalPages.value, 2000); m2.jumpTo.value = '60'; await m2.jump()   // 等初始 load 把 filtered 写入
  assert.match(toasts.at(-1), /最多 50 页/)
})
