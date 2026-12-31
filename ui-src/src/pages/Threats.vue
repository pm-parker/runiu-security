<script setup>
/* 5 · 威胁记录（方案 B 处置中心，用户 m06679 定）：
   - 扫描/监控检出后列在这里，由用户确认处理：单个隔离 / 一键全部隔离 / 忽略（关闭后当没发生）
   - 忽略 = status:ignored，不计入待处置角标，记录保留可审计；已隔离项去隔离区恢复/删除
   - 批量接口 POST /detections/actions {action, ids}，仅提交确认的 ID */
import { ref, reactive, computed, watch, onMounted } from 'vue'
import { fmt, fmtSize, num, esc, SOURCE_LABEL, DISPOSITION_LABEL, onPoll, modal, confirm, toast, refreshActive } from '../core.js'
import { get, post } from '../api.js'
import { signatureLabel, detectionLabel, evidence } from '../detectionDisplay.js'
import { useRoute, goto } from '../router.js'
import { inHost, openParentFolder, showFileDetails, fileStillAtOriginalPath } from '../host.js'
import Ic from '../components/Ic.vue'
import Badge from '../components/Badge.vue'
import Empty from '../components/Empty.vue'

const route = useRoute()
const f = ref({ q: '', status: 'open', source: '' })
const scanId = computed(() => route.query.scanId || '')
watch(() => [scanId.value, route.query.status], ([id, status], old) => {
  if (!old || id !== old[0] || status !== old[1]) f.value = { q: '', source: '', status: status ?? (id ? '' : 'open') }
}, { immediate: true })
const PAGE_SIZE = 50   // 游标分页页大小。之前 200 条撑满内滚容器、翻页器被挤到可视区外（用户 m08306 截图：1682 条待处置看不到下一页）
const page = ref(0), next = ref(''), moving = ref(false), selected = ref(new Set())
const totalPages = computed(() => Math.max(1, Math.ceil((all.filtered || 0) / PAGE_SIZE)))
const jumpTo = ref('')
const all = reactive({ items: [], filtered: 0, loading: true, err: '', refreshFailed: '', loadedAt: null })
let cursors = [''], seq = 0
const filters = computed(() => {
  const params = new URLSearchParams({ limit: String(PAGE_SIZE) })
  for (const [k,v] of Object.entries({ ...f.value, q: f.value.q.trim(), scanId: scanId.value })) if (v) params.set(k,v)
  return params.toString()
})
async function loadPage(target) {
  const request = ++seq
  const cursor = cursors[target]
  const r = await get('/detections?' + filters.value + (cursor ? '&cursor=' + encodeURIComponent(cursor) : ''))
  if (request !== seq) return
  moving.value = false
  all.loading = false
  if (!r.ok) {
    if (cursor && r.error.code === 'INVALID_CURSOR') return reset()
    all[all.loadedAt ? 'refreshFailed' : 'err'] = r.error.message
    return
  }
  if (page.value !== target) selected.value = new Set()
  else selected.value = new Set(r.data.items.filter(t => selected.value.has(t.id) && isOpen(t)).map(t => t.id))
  page.value = target
  next.value = r.data.nextCursor
  Object.assign(all, { items: r.data.items, filtered: r.data.filtered, err: '', refreshFailed: '', loadedAt: Date.now() })
}
function reset() {
  cursors = ['']; page.value = 0; next.value = ''; moving.value = false; selected.value = new Set()
  Object.assign(all, { items: [], filtered: 0, loadedAt: null, loading: true, err: '', refreshFailed: '' })
  return loadPage(0)
}
const load = () => loadPage(page.value)
function turn(delta) {
  if (moving.value || busy.value || (delta > 0 ? !next.value : !page.value)) return
  if (delta > 0) cursors[page.value + 1] = next.value
  moving.value = true
  return loadPage(page.value + delta)
}
async function jump() {
  const target = Math.min(totalPages.value, Math.max(1, parseInt(jumpTo.value, 10) || 1))
  jumpTo.value = ''
  if (target === page.value + 1 || moving.value || busy.value) return
  if (target < page.value + 1) { moving.value = true; cursors = cursors.slice(0, target); await loadPage(target - 1); return }   // 回退：cursor 已有
  if (target - page.value - 1 > 50) { toast('只能逐页前进，单次最多 50 页', 'warn'); return }
  moving.value = true
  for (let p = page.value; p < target - 1; p++) {          // 前进：逐页取 nextCursor，直到目标页
    if (!next.value) break
    moving.value = true
    cursors[p + 1] = next.value
    const request = seq + 1
    await loadPage(p + 1)
    if (seq !== request || page.value !== p + 1) return
  }
  moving.value = false
}
watch(filters, reset, { immediate: true })
const busy = ref('')            // 正在处置的 id 或 'all'
const STATUS = { '': '全部处置', open: '待处置', quarantined: '已隔离', ignored: '已忽略', trusted: '已信任', restored: '已恢复', deleted: '已删除', quarantine_failed: '隔离失败', not_quarantined: '未处置' }
/* 列表第二行：引擎分类 · 危险度。内置规则的「方法」已在第一行（检出名），这里不重复 */
const SEV = { high: '高危', low: '低危', medium: '中危' }
const methodLine = (t) => [detectionLabel(t).split(' · ')[0], SEV[t.severity] || '中危'].join(' · ')
const SOURCE = { scan: '扫描任务', monitor: '实时监控' }
const OPEN = new Set(['not_quarantined', 'quarantine_failed'])
const isOpen = (t) => OPEN.has(t.status)
onPoll(() => { if (!busy.value && !moving.value) load() })

const openCount = computed(() => all.items.filter(isOpen).length)

const rows = computed(() => all.items)
const selectedRows = computed(() => rows.value.filter((t) => selected.value.has(t.id) && isOpen(t)))
function toggle(id) { const s = new Set(selected.value); if (s.has(id)) s.delete(id); else s.add(id); selected.value = s }
function toggleAll() {
  const ids = rows.value.filter(isOpen).map((t) => t.id)
  selected.value = selectedRows.value.length === ids.length ? new Set() : new Set(ids)
}
function clearFilters() { f.value = { q: '', status: '', source: '' } }

function scopeNote(ids) {
  const files = ids.map(id => all.items.find(t => t.id === id)).filter(Boolean)
  return '<p>仅处理第 ' + num(page.value + 1) + ' 页勾选的 ' + num(ids.length) + ' 项' +
    (scanId.value ? ' · 任务 ' + esc(scanId.value) : '') + '。</p><ul class="sc-review">' +
    files.map(t => '<li>' + esc(t.displayPath || t.fileName) + '</li>').join('') + '</ul>'
}

const tone = (s) => {
  if (s === 'quarantined') return 'warn'
  if (s === 'quarantine_failed') return 'danger'
  if (s === 'ignored' || s === 'restored' || s === 'deleted' || s === 'trusted') return 'neutral'
  return 'danger'   // not_quarantined 待处置
}
async function openFolder(path) {
  const ok = await openParentFolder(path)
  if (!ok) toast('无法打开文件管理器，请确认目录仍在授权范围内', 'warn')
}
async function openDetails(path) {
  const ok = await showFileDetails(path)
  if (!ok) toast('无法打开文件详情，文件可能已被移动或删除', 'warn')
}

function detail(t) {
  const ev = evidence(t)
  // 宿主内且路径已授权（displayPath 非空）：提供「打开所在目录」；文件仍在原位时额外提供「文件详情」
  const actions = []
  if (inHost.value && t.displayPath) {
    actions.push({ label: '打开所在目录', icon: 'folder', onClick: () => openFolder(t.displayPath) })
    if (fileStillAtOriginalPath(t)) {
      actions.push({ label: '文件详情', icon: 'file', onClick: () => openDetails(t.displayPath) })
    }
  }
  if (cvapReady.value) actions.push({ label: 'CVAP 复核', icon: 'search', onClick: () => cvapCheck(t) })
  modal({
    title: '威胁详情',
    body: `<dl class="adm-detail">
      <div><dt>文件名</dt><dd>${esc(t.fileName)}</dd></div>
      <div><dt>原始路径</dt><dd class="mono">${esc(t.displayPath)}</dd></div>
      <div><dt>检出名</dt><dd>${esc(signatureLabel(t.signature))}</dd></div>
      <div><dt>检出方式</dt><dd>${esc(detectionLabel(t))}</dd></div>
      ${ev.length ? `<div><dt>规则证据</dt><dd>${ev.map(esc).join('<br>')}</dd></div>` : ''}
      <div><dt>来源</dt><dd>${esc(SOURCE_LABEL[t.source] || t.source)}</dd></div>
      <div><dt>检出时间</dt><dd>${fmt(t.detectedAt)}</dd></div>
      <div><dt>文件大小</dt><dd>${fmtSize(t.sizeBytes)}</dd></div>
      <div><dt>当前处置</dt><dd>${esc(DISPOSITION_LABEL[t.status] || t.status)}</dd></div>
      ${t.quarantineError ? `<div><dt>处置失败原因</dt><dd>${esc(t.quarantineError.message)}</dd></div>` : ''}
    </dl>`,
    actions,
    eyebrow: isOpen(t) || t.status === 'ignored' ? '检出历史 · 可在列表中「信任」此文件' : '检出历史',
  })
}
const TRUSTED_NOTE = '按文件内容（SHA-256）加入信任列表，同内容文件不再告警；可在隔离区页「信任列表」中移除。'
async function trustOne(t) {
  busy.value = t.id
  try {
    const r = await post(`/detections/${t.id}/trust`)
    if (!r.ok) { toast(`信任失败：${r.error.message}`, 'danger'); return false }
    toast(`已信任 ${t.fileName}，同内容文件将不再告警`, 'success')
    selected.value = new Set()
    await load(); refreshActive()
    return true
  } finally { busy.value = '' }
}
function confirmTrust(t) {
  confirm({
    title: '信任此文件？', eyebrow: '我的信任', confirmLabel: '信任并停止告警',
    body: `<dl class="adm-detail">
        <div><dt>文件名</dt><dd>${esc(t.fileName)}</dd></div>
        <div><dt>原始路径</dt><dd class="mono">${esc(t.displayPath)}</dd></div>
        <div><dt>检出名</dt><dd>${esc(signatureLabel(t.signature))}</dd></div>
      </dl>
      <div class="ops-note"><span>${TRUSTED_NOTE}</span></div>`,
    onConfirm: () => trustOne(t),
  })
}

/* CVAP 云端复核（Issue #99）：仅当用户已在设置页同意 + 配了 Key 才露出入口（GET /cvap）。
   两步：①确认弹窗说清「只发哈希」；②POST /cvap/lookup {detectionId}（服务端取 sha256，前端不经手哈希与 Key）。
   结果语义：平台无收录 / 无结论 / 失败 → 不作判定，文案不说「安全」。 */
const cvapReady = ref(false)
onMounted(async () => { const r = await get('/cvap'); cvapReady.value = !!(r.ok && r.data?.hasKey && r.data?.consent) })
const CVAP_TRUST = { yes: '平台信誉：可信', no: '平台信誉：恶意', suspicious: '平台信誉：可疑', unknown: '平台未判定' }
const cvapErrorText = (e) => ({
  auth: 'CVAP 鉴权失败：API Key 无效或已失效，请到设置页更换', network: '无法连接 CVAP 平台（网络不可达 / 超时）',
  http: 'CVAP 返回 HTTP 错误（可能配额超限）', api: 'CVAP 平台未返回数据', protocol: 'CVAP 返回了无法解析的内容', invalid: '请求参数不合法',
}[e?.kind] || 'CVAP 查询失败')
function cvapResultRows(res) {
  const rep = res?.reputation, ms = res?.multiscan
  const rows = []
  if (rep?.error) rows.push(`<div><dt>平台信誉</dt><dd class="mg-warn">查询失败 · ${esc(cvapErrorText(rep.error))}</dd></div>`)
  else if (!rep?.conclusive) rows.push(`<div><dt>平台信誉</dt><dd>${esc(CVAP_TRUST.unknown)}${rep?.reason ? ' · ' + esc(rep.reason) : ''}</dd></div>`)
  else rows.push(`<div><dt>平台信誉</dt><dd class="${rep.trust === 'no' ? 'mg-warn' : rep.trust === 'yes' ? 'mg-good' : ''}">${esc(CVAP_TRUST[rep.trust] || rep.trust)}${rep.malware_name ? ' · ' + esc(rep.malware_name) : ''}</dd></div>`)
  if (ms?.error) rows.push(`<div><dt>多引擎</dt><dd class="mg-warn">查询失败 · ${esc(cvapErrorText(ms.error))}</dd></div>`)
  else if (!ms?.conclusive && !ms?.total) rows.push(`<div><dt>多引擎</dt><dd>无数据</dd></div>`)
  else {
    const det = (ms.detected || []).map(e => `${esc(e.name)}${e.malname && e.malname !== 'Undetected' ? ' → ' + esc(e.malname) : ''}`)
    rows.push(`<div><dt>多引擎</dt><dd><strong class="${ms.positives ? 'mg-warn' : ''}">${num(ms.positives)} / ${num(ms.total)}</strong> 引擎检出${ms.reason === 'no_engine_verdict' ? '（各引擎均未给出结论）' : ''}</dd></div>`)
    if (det.length) rows.push(`<div><dt>检出引擎</dt><dd>${det.join('<br>')}</dd></div>`)
  }
  return rows.join('')
}
function cvapCheck(t) {
  confirm({
    title: '发送到 CVAP 复核？', eyebrow: '云端第二意见', confirmLabel: '发送哈希并查询', cancelLabel: '取消',
    body: `<dl class="adm-detail">
        <div><dt>文件名</dt><dd>${esc(t.fileName)}</dd></div>
        <div><dt>本地检出</dt><dd>${esc(signatureLabel(t.signature))} · ${esc(detectionLabel(t))}</dd></div>
      </dl>
      <div class="ops-note"><span>将把该文件的 <strong>SHA-256 哈希</strong>发往国家计算机病毒应急处理中心平台查询已有报告。<strong>不会上传文件、文件名或路径</strong>，不触发平台重新扫描。平台无收录不等于文件安全。</span></div>`,
    onConfirm: async () => {
      const r = await post('/cvap/lookup', { detectionId: t.id })
      if (!r.ok) { toast(`CVAP 复核失败：${r.error.message}`, 'danger'); return false }
      cvapShow(t, r.data)
    },
  })
}
function cvapShow(t, res) {
  const rep = res?.reputation, ms = res?.multiscan
  const bad = rep?.conclusive && rep.trust === 'no' || (ms?.conclusive && ms.positives > 0)
  const note = bad
    ? '<div class="ops-note"><span>平台多引擎同样判定为恶意，建议隔离或删除；仍以本地处置流程为准。</span></div>'
    : (rep?.conclusive && rep.trust === 'yes')
      ? '<div class="ops-note"><span>平台判定可信；本地检出可能为误报，可考虑「信任此文件」，但请自行确认。</span></div>'
      : '<div class="ops-note"><span><strong>无结论不等于安全</strong>：平台未收录或引擎未判定时，请以本地引擎结论与文件来源判断。</span></div>'
  modal({
    title: 'CVAP 复核结果', eyebrow: '云端第二意见 · 仅为参考', closeLabel: '关闭',
    body: `<dl class="adm-detail">
      <div><dt>文件名</dt><dd>${esc(t.fileName)}</dd></div>
      <div><dt>SHA-256</dt><dd class="mono" style="word-break:break-all;font-size:11px">${esc(res?.sha256 || '')}</dd></div>
      ${cvapResultRows(res)}
      ${res?.fetchedAt ? `<div><dt>查询时间</dt><dd>${fmt(res.fetchedAt)}</dd></div>` : ''}
    </dl>${note}`,
    actions: [{ label: '再查一次', icon: 'refresh', onClick: () => cvapCheck(t) }],
  })
}

/* ---------- 处置动作 ---------- */
/* UX-01 锁定对象与范围：确认框里展示的是哪些文件，提交的就是这些文件的 id。
   - 「全部隔离/忽略」= 当前筛选结果（rows）里能看到的待处置项，不是库里全部待处置项
   - ids 在 confirm() 打开时就固化成数组；轮询刷新 / 用户改筛选都不影响这次提交 */
const visibleOpen = computed(() => rows.value.filter(isOpen))

function stillActionable(ids) {
  const allowed = new Set(visibleOpen.value.map(t => t.id))
  if (ids.length && ids.every(id => allowed.has(id))) return true
  toast('列表范围已变化，请取消后重新选择', 'warn')
  return false
}

async function quarantineOne(t) {
  busy.value = t.id
  const r = await post(`/detections/${t.id}/quarantine`)
  busy.value = ''
  if (!r.ok) {
    const e = r.error
    if (e.code === 'NEED_WRITE_PERMISSION' || e.code === 'FORBIDDEN' || e.status === 403) {
      modal({ title: '无法隔离', eyebrow: '需要目录权限', body: `<p>${esc(e.message)}</p><p class="muted">请到飞牛「应用中心 → Runiu Antivirus → 设置 → 应用访问权限」给对应目录开启<b>读写</b>权限，然后重试。</p>` })
    } else toast(`隔离失败：${e.message}`, 'danger')
    return
  }
  toast(`已隔离 ${t.fileName}`, 'success')
  selected.value = new Set()
  await load(); refreshActive()
}

async function quarantineMany(ids) {
  ids = [...new Set(ids)]
  const ok = await confirm({
    title: `隔离 ${num(ids.length)} 个文件`, eyebrow: '批量隔离', danger: true, confirmLabel: `隔离这 ${num(ids.length)} 个`,
    body: `<p>文件将改名并移入隔离区（原目录不再保留副本），可在隔离区恢复。</p>${scopeNote(ids)}`,
    onConfirm: async () => {
      if (!stillActionable(ids)) return false
      const r = await post('/detections/actions', { action: 'quarantine', ids })
      if (!r.ok) { toast(`批量隔离失败：${r.error.message}`, 'danger'); return false }  // U2：留框
      const n = (r.data.succeeded || []).length, fl = (r.data.failed || [])
      toast(fl.length ? `已隔离 ${n} 个，${fl.length} 个失败` : `已隔离 ${n} 个文件`, fl.length ? 'warn' : 'success')
      selected.value = new Set()
      await load(); refreshActive()
    },
  })
  return ok
}

async function ignoreOne(t) {
  busy.value = t.id
  const r = await post(`/detections/${t.id}/ignore`)
  busy.value = ''
  if (!r.ok) { toast(`操作失败：${r.error.message}`, 'danger'); return }
  toast('已忽略，不再提醒', 'info')
  await load(); refreshActive()
}

async function ignoreMany(ids) {
  ids = [...new Set(ids)]
  await confirm({
    title: `忽略 ${num(ids.length)} 项威胁`, eyebrow: '批量忽略', confirmLabel: `忽略这 ${num(ids.length)} 项`,
    body: `<p>忽略后不再计入待处置，文件保持原位。记录会保留，之后仍可改为隔离。</p>${scopeNote(ids)}`,
    onConfirm: async () => {
      if (!stillActionable(ids)) return false
      const r = await post('/detections/actions', { action: 'ignore', ids })
      if (!r.ok) { toast(`批量忽略失败：${r.error.message}`, 'danger'); return false }  // U2：留框
      toast(`已忽略 ${(r.data.succeeded || []).length} 项`, 'info')
      selected.value = new Set()
      await load(); refreshActive()
    },
  })
}
</script>

<template>
  <div class="wb-page sc-page is-fixscroll">
    <section class="sc-box sc-grid">
      <div v-if="scanId" class="sc-toolbar sc-scope"><span>任务范围：{{ scanId }}</span><button type="button" class="btn quiet" @click="goto('threats', { status: f.status })">清除任务范围</button></div>
      <div class="sc-toolbar">
        <label class="sc-search"><Ic k="search" :n="16" /><input type="search" v-model="f.q" aria-label="搜索威胁记录" placeholder="搜索文件、检出名或方式"></label>
        <select v-model="f.status" aria-label="按处置筛选"><option v-for="(v, k) in STATUS" :key="k" :value="k">{{ v }}</option></select>
        <select v-model="f.source" aria-label="按来源筛选"><option value="">全部来源</option><option v-for="(v, k) in SOURCE" :key="k" :value="k">{{ v }}</option></select>
        <button type="button" class="btn quiet" @click="clearFilters">清除筛选</button>
      </div>
      <div v-if="all.refreshFailed" class="ops-note adm-warn"><Ic k="alert" :n="16" /><span>刷新失败：{{ all.refreshFailed }}。已保留上次数据。</span><button type="button" class="btn quiet" @click="load">重试</button></div>
      <Empty v-if="all.loading" title="加载中" />
      <Empty v-else-if="all.err" title="加载失败" :body="all.err" retry-label="重试" @retry="load" />
      <Empty v-else-if="!rows.length && (f.q || scanId || f.source || f.status)" title="没有匹配的记录" body="请更换关键词或清除筛选条件。" />
      <Empty v-else-if="!rows.length" title="暂无威胁记录" body="监控或扫描检出威胁后，会在这里留下记录。" />
      <div v-else class="sc-scroll adm-fixscroll" :key="page"><table class="sc-table"><thead><tr>        <th class="sc-check"><input type="checkbox" aria-label="全选当前列表中的待处置项" :checked="openCount > 0 && selectedRows.length === openCount" :disabled="!openCount || moving || !!busy" :indeterminate="selectedRows.length > 0 && selectedRows.length < openCount" @change="toggleAll"></th>
        <th class="sc-wide">文件 / 原路径</th><th>检出名 / 方式</th><th>来源</th><th>检出时间</th><th>处置</th><th class="sc-tools">操作</th></tr></thead>
        <tbody><tr v-for="t in rows" :key="t.id" :class="{ 'sc-selected': isOpen(t) && selected.has(t.id) }">
          <td class="sc-check" data-l="选择"><input v-if="isOpen(t)" :disabled="!!busy || moving" type="checkbox" :aria-label="`选择 ${t.fileName}`" :checked="selected.has(t.id)" @change="toggle(t.id)"></td>
          <td data-l="文件"><div class="sc-file"><span class="sc-glyph"><Ic k="file" :n="16" /></span><div><strong>{{ t.fileName }}</strong><small class="sc-path" :title="t.displayPath">{{ t.displayPath || '（路径不可见）' }}</small></div></div></td>
          <td data-l="检出名"><span class="sc-sign" :title="signatureLabel(t.signature)">{{ signatureLabel(t.signature) }}</span><small>{{ methodLine(t) }}</small></td>
          <td data-l="来源">{{ SOURCE[t.source] || t.source }}</td>
          <td class="mono" data-l="检出时间">{{ fmt(t.detectedAt) }}</td>
          <td data-l="处置"><Badge :tone="tone(t.status)">{{ DISPOSITION_LABEL[t.status] || t.status }}</Badge><small v-if="t.quarantineError" class="sc-err">{{ t.quarantineError.message }}</small></td>
          <td data-l="操作"><div class="sc-actions">
            <div v-if="isOpen(t)" class="sc-actions">
              <button type="button" class="btn quiet sm" :disabled="!!busy || moving" @click="quarantineOne(t)">{{ busy === t.id ? '处理中…' : '隔离' }}</button>
              <button type="button" class="btn quiet sm" :disabled="!!busy || moving" @click="ignoreOne(t)">忽略</button>
            </div>
            <button v-else-if="t.status === 'ignored'" type="button" class="btn quiet sm" :disabled="!!busy || moving" @click="quarantineOne(t)">改为隔离</button>
            <button v-if="isOpen(t) || t.status === 'ignored'" type="button" class="btn quiet sm" :disabled="!!busy || moving" @click="confirmTrust(t)">信任</button>
            <button type="button" class="btn quiet sm" @click="detail(t)">详情</button></div>
          </td>
        </tr></tbody></table>
      </div>
      <div v-if="openCount || page || rows.length" class="sc-foot">
        <template v-if="openCount">
          <label><input type="checkbox" :checked="selectedRows.length === openCount" :indeterminate="selectedRows.length > 0 && selectedRows.length < openCount" :disabled="!!busy || moving" @change="toggleAll">本页待处置 {{ openCount }} · 已选 {{ selectedRows.length }}</label>
          <button class="btn primary" :disabled="!!busy || moving || !selectedRows.length" @click="quarantineMany(selectedRows.map(t => t.id))">隔离所选</button>
          <button class="btn" :disabled="!!busy || moving || !selectedRows.length" @click="ignoreMany(selectedRows.map(t => t.id))">忽略所选</button>
        </template>
        <nav v-if="all.loadedAt && (rows.length || page)" class="sc-pager" aria-label="翻页">
          <span class="muted">第 <b>{{ num(page + 1) }}</b> / {{ num(totalPages) }} 页 · 筛选共 {{ num(all.filtered) }} 条</span>
          <button type="button" class="btn quiet sm" :disabled="!page || moving || !!busy" @click="turn(-1)">上一页</button>
          <button type="button" class="btn quiet sm" :disabled="!next || moving || !!busy" @click="turn(1)">下一页</button>
          <form class="sc-jump" @submit.prevent="jump"><input v-model="jumpTo" inputmode="numeric" aria-label="跳转到页" :placeholder="'1-' + num(totalPages)"><button type="submit" class="btn quiet sm" :disabled="moving || !!busy">跳转</button></form>
        </nav>
      </div>
    </section>
  </div>
</template>
