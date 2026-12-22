<script setup>
/* 5 · 威胁记录（方案 B 处置中心，用户 m06679 定）：
   - 扫描/监控检出后列在这里，由用户确认处理：单个隔离 / 一键全部隔离 / 忽略（关闭后当没发生）
   - 忽略 = status:ignored，不计入待处置角标，记录保留可审计；已隔离项去隔离区恢复/删除
   - 批量接口 POST /detections/actions {action, ids}，仅提交确认的 ID */
import { ref, reactive, computed, watch } from 'vue'
import { fmt, fmtSize, num, SOURCE_LABEL, DISPOSITION_LABEL, onPoll, modal, confirm, toast, refreshActive } from '../core.js'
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
  if (target < page.value + 1) { cursors = cursors.slice(0, target); await loadPage(target - 1); return }   // 回退：cursor 已有
  if (target - page.value - 1 > 50) { toast('只能逐页前进，单次最多 50 页', 'warn'); return }
  moving.value = true
  for (let p = page.value; p < target - 1; p++) {          // 前进：逐页取 nextCursor，直到目标页
    cursors[p + 1] = next.value
    await loadPage(p + 1)
    if (!next.value) break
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
const esc = (s) => String(s ?? '').replace(/[&<>]/g, '')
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
function clearFilters() { f.value = { q: '', status: scanId.value ? '' : 'open', source: '' } }

/* ---------- 范围说明 + 「处理全部筛选结果」 ---------- */
/* UX-01 延伸：确认框必须说清楚「这次处理哪些、不处理哪些」。三种范围：
   - 本页：当前页可见的待处置项（游标分页一页 200）
   - 所选：用户勾选的项
   - 全部筛选结果：跨页的当前筛选条件下全部待处置项（服务端枚举 ids → 确认 → 提交） */
function scopeNote(n, scope) {
  if (scope === '全部筛选结果') return `<p class="muted">范围：当前筛选条件下<b>全部</b> ${num(n)} 项待处置（含未翻到的页）。不属于此筛选条件的记录不受影响。</p>`
  if (scope === '所选') return `<p class="muted">范围：你勾选的 ${num(n)} 项。</p>`
  return openCount.value > n ? `<p class="muted">仅处理当前列表中可见的 ${num(n)} 项；其余 ${num(openCount.value - n)} 项待处置不在本次范围。</p>` : ''
}

const resolving = ref('')   // 正在向服务端枚举 ids 的动作：'quarantine' | 'ignore'
/* 「全部筛选结果」入口仅在 status=open 且筛选后总数 > 本页待处置数时显示：
   filtered 已是筛选后总数；status 非 open 时 filtered 含非待处置项，不显示入口 */
async function disposeAllFiltered(action) {
  if (resolving.value) return
  resolving.value = action
  const r = await get('/detections/ids?' + filters.value)
  resolving.value = ''
  if (!r.ok) {
    if (r.error.code === 'TOO_MANY') { toast(`筛选结果 ${num(r.error.fields.filtered)} 项超过单次上限，请先缩小筛选范围（如按来源或关键词）再处理`, 'warn'); return }
    toast(`无法确定处理范围：${r.error.message}`, 'danger'); return
  }
  const ids = r.data.ids
  if (!ids.length) { toast('当前筛选条件下没有待处置项', 'info'); await load(); return }
  if (action === 'ignore') await ignoreMany(ids, '全部筛选结果')
  else await quarantineMany(ids, '全部筛选结果')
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

async function quarantineMany(ids, scope = '本页') {
  ids = [...new Set(ids)]
  const ok = await confirm({
    title: `隔离 ${num(ids.length)} 个文件`, eyebrow: '批量隔离', danger: true, confirmLabel: `隔离这 ${num(ids.length)} 个`,
    body: `<p>文件将改名并移入隔离区（原目录不再保留副本），可在隔离区恢复。</p><ul class="adm-list">${ids.slice(0, 5).map((i) => { const t = all.items.find((x) => x.id === i); return t ? `<li>${esc(t.fileName)}</li>` : '' }).join('')}${ids.length > 5 ? `<li class="muted">…以及另外 ${ids.length - 5} 个</li>` : ''}</ul>${scopeNote(ids.length, scope)}`,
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

async function ignoreMany(ids, scope = '本页') {
  ids = [...new Set(ids)]
  await confirm({
    title: `忽略 ${num(ids.length)} 项威胁`, eyebrow: '批量忽略', confirmLabel: `忽略这 ${num(ids.length)} 项`,
    body: `<p>忽略后不再计入待处置，文件保持原位。记录会保留，之后仍可改为隔离。</p>${scopeNote(ids.length, scope)}`,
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
  <div class="wb-page adm-page is-fixscroll">
    <div class="page-heading">
      <div><h1>威胁记录</h1><p>扫描或监控检出的文件列在这里，由你确认处理：隔离、忽略，或先不管。</p></div>
      <div v-if="openCount" class="adm-bulk">
        <span class="adm-bulk-n">本页 {{ num(openCount) }} 项待处置</span>
        <button type="button" class="btn danger" :disabled="!!busy || !visibleOpen.length" @click="quarantineMany(visibleOpen.map((t) => t.id))"><Ic k="vault" :n="14" />隔离本页待处置项</button>
        <button type="button" class="btn quiet" :disabled="!!busy || !visibleOpen.length" @click="ignoreMany(visibleOpen.map((t) => t.id))">忽略本页待处置项</button>
        <template v-if="f.status === 'open' && all.filtered > openCount">
          <span class="adm-bulk-sep"></span>
          <span class="adm-bulk-n muted">筛选共 {{ num(all.filtered) }} 项待处置</span>
          <button type="button" class="btn danger" :disabled="!!busy || !!resolving" @click="disposeAllFiltered('quarantine')"><Ic k="vault" :n="14" />{{ resolving === 'quarantine' ? '正在统计…' : '隔离全部筛选结果' }}</button>
          <button type="button" class="btn quiet" :disabled="!!busy || !!resolving" @click="disposeAllFiltered('ignore')">{{ resolving === 'ignore' ? '正在统计…' : '忽略全部筛选结果' }}</button>
        </template>
      </div>
    </div>

    <section class="panel adm-panel">
      <div class="panel-head"><div><h2>检出记录</h2><p>忽略的记录会保留但不再提醒；已隔离的文件可在「隔离区」恢复或彻底删除。</p></div>
        <div class="adm-selbar" :class="{ 'is-empty': !selectedRows.length }" :aria-hidden="!selectedRows.length">
          <span>已选 {{ num(selectedRows.length) }} 项</span>
          <button type="button" class="btn danger" :disabled="!!busy || !selectedRows.length" @click="quarantineMany(selectedRows.map((t) => t.id))">隔离所选</button>
          <button type="button" class="btn quiet" :disabled="!!busy || !selectedRows.length" @click="ignoreMany(selectedRows.map((t) => t.id))">忽略所选</button>
          <button type="button" class="btn quiet" :disabled="!selectedRows.length" @click="selected = new Set()">取消选择</button>
        </div>
        <nav v-if="all.loadedAt && rows.length" class="adm-pager" aria-label="翻页">
          <span class="muted">第 <b>{{ num(page + 1) }}</b> / {{ num(totalPages) }} 页 · 筛选共 {{ num(all.filtered) }} 条</span>
          <button type="button" class="btn quiet sm" :disabled="!page || moving || !!busy" @click="turn(-1)">上一页</button>
          <button type="button" class="btn quiet sm" :disabled="!next || moving || !!busy" @click="turn(1)">下一页</button>
          <form class="adm-jump" @submit.prevent="jump"><input v-model="jumpTo" inputmode="numeric" aria-label="跳转到页" :placeholder="'1-' + num(totalPages)"><button type="submit" class="btn quiet sm" :disabled="moving || !!busy">跳转</button></form>
        </nav>
      </div>
      <div v-if="scanId" class="adm-toolbar"><span>任务范围：{{ scanId }}</span><button type="button" class="btn quiet" @click="goto('threats', { status: f.status })">清除任务范围</button></div>
      <div class="adm-toolbar">
        <label class="adm-search"><Ic k="search" :n="16" /><input type="search" v-model="f.q" aria-label="搜索威胁记录" placeholder="搜索文件、检出名或方式"></label>
        <select v-model="f.status" aria-label="按处置筛选"><option v-for="(v, k) in STATUS" :key="k" :value="k">{{ v }}</option></select>
        <select v-model="f.source" aria-label="按来源筛选"><option value="">全部来源</option><option v-for="(v, k) in SOURCE" :key="k" :value="k">{{ v }}</option></select>
        <button type="button" class="btn quiet" @click="clearFilters">清除筛选</button>
      </div>
      <div v-if="all.refreshFailed" class="ops-note adm-warn"><Ic k="alert" :n="16" /><span>刷新失败：{{ all.refreshFailed }}。已保留上次数据。</span><button type="button" class="btn quiet" @click="load">重试</button></div>
      <Empty v-if="all.loading" title="加载中" />
      <Empty v-else-if="all.err" title="加载失败" :body="all.err" retry-label="重试" @retry="load" />
      <Empty v-else-if="!rows.length && (f.q || scanId || f.source || f.status)" title="没有匹配的记录" body="请更换关键词或清除筛选条件。" />
      <Empty v-else-if="!rows.length" title="暂无威胁记录" body="监控或扫描检出威胁后，会在这里留下记录。" />
      <div v-else class="table-wrap adm-scroll adm-fixscroll"><table class="adm-table"><thead><tr>        <th class="adm-chk"><input type="checkbox" aria-label="全选当前列表中的待处置项" :checked="rows.filter(isOpen).length > 0 && selectedRows.length === rows.filter(isOpen).length" @change="toggleAll"></th>
        <th>文件 / 原路径</th><th>检出名 / 方式</th><th>来源</th><th>检出时间</th><th>处置</th><th>操作</th></tr></thead>
        <tbody><tr v-for="t in rows" :key="t.id" :class="{ 'is-open': isOpen(t), 'is-dim': !isOpen(t) }">
          <td class="adm-chk" data-l="选择"><input v-if="isOpen(t)" type="checkbox" :aria-label="`选择 ${t.fileName}`" :checked="selected.has(t.id)" @change="toggle(t.id)"></td>
          <td data-l="文件"><div class="adm-file"><span class="adm-glyph"><Ic k="file" :n="16" /></span><div><strong>{{ t.fileName }}</strong><small class="adm-path" :title="t.displayPath">{{ t.displayPath || '（路径不可见）' }}</small></div></div></td>
          <td data-l="检出名"><span class="adm-sign" :title="signatureLabel(t.signature)">{{ signatureLabel(t.signature) }}</span><small>{{ methodLine(t) }}</small></td>
          <td data-l="来源">{{ SOURCE[t.source] || t.source }}</td>
          <td class="mono" data-l="检出时间">{{ fmt(t.detectedAt) }}</td>
          <td data-l="处置"><Badge :tone="tone(t.status)">{{ DISPOSITION_LABEL[t.status] || t.status }}</Badge><small v-if="t.quarantineError" class="adm-err">{{ t.quarantineError.message }}</small></td>
          <td data-l="操作">
            <div v-if="isOpen(t)" class="adm-actions">
              <button type="button" class="btn primary sm" :disabled="!!busy" @click="quarantineOne(t)"><Ic k="vault" :n="14" />{{ busy === t.id ? '处理中…' : '隔离' }}</button>
              <button type="button" class="btn quiet sm" :disabled="!!busy" @click="ignoreOne(t)">忽略</button>
            </div>
            <button v-else-if="t.status === 'ignored'" type="button" class="btn quiet sm" :disabled="!!busy" @click="quarantineOne(t)">改为隔离</button>
            <button v-if="isOpen(t) || t.status === 'ignored'" type="button" class="btn quiet sm" :disabled="!!busy" @click="confirmTrust(t)">信任</button>
            <button type="button" class="btn quiet sm" @click="detail(t)"><Ic k="eye" :n="14" />详情</button>
          </td>
        </tr></tbody></table>
      </div>
    </section>
  </div>
</template>

<style scoped>
/* m08614 真机：固定区（标题/批量/翻页/已选/筛选/表头）堆到 400px，列表只剩 2 行。紧凑化：
   page-heading 与 panel-head 间距缩到 10px；selbar 空态不再占位；panel-head 不换行让翻页器贴右；筛选栏 padding 减半。 */
.is-fixscroll .page-heading { margin-bottom: 10px; align-items: center; flex-wrap: wrap; gap: 8px 16px; }
.is-fixscroll .page-heading h1 { font-size: 20px; }
.is-fixscroll .page-heading p { font-size: 12px; }
.adm-bulk { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.adm-bulk-n { font-size: 13px; color: var(--warn, #b45309); font-weight: 600; margin-right: 4px; }
.adm-bulk-n.muted { color: var(--sub); font-weight: 400; }
.adm-bulk-sep { width: 1px; height: 18px; background: var(--line); margin: 0 4px; }
/* selbar 未选中时收起（display:none），选中后与翻页器同行。空态占位在窄屏会把翻页器挤成第二行，白吃一行高度。 */
.adm-selbar { display: flex; align-items: center; gap: 8px; font-size: 13px; padding: 6px 10px; border: 1px solid var(--line); border-radius: 8px; background: var(--surface-2, rgba(127,127,127,.06)); flex: none; }
.adm-selbar.is-empty { display: none; }
.is-fixscroll .panel-head { flex-wrap: nowrap; gap: 12px; padding: 8px 0 6px; }
.is-fixscroll .panel-head h2 { font-size: 15px; }
.is-fixscroll .panel-head p { display: none; }   /* 说明文案已在 page-heading 讲过一遍，固定区不重复占高度 */
.is-fixscroll .adm-toolbar { padding: 2px 0 8px; }
.is-fixscroll .adm-toolbar select { padding: 4px 8px; }
@media (max-width: 650px) {
  .panel-head { flex-wrap: wrap; }
  .adm-selbar { flex-basis: 100%; justify-content: flex-start; flex-wrap: wrap; }
  .adm-bulk { flex-basis: 100%; flex-wrap: wrap; }
}
.adm-chk { width: 36px; text-align: center; }
.adm-chk input { width: 14px; height: 14px; accent-color: var(--accent, #2563eb); cursor: pointer; }
tr.is-open td { background: rgba(220, 38, 38, .035); }
tr.is-dim td { opacity: .72; }
.adm-actions { display: flex; gap: 6px; }
.adm-err { display: block; color: var(--danger, #dc2626); font-size: 11.5px; max-width: 200px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.adm-list { margin: 8px 0 0; padding-left: 18px; }
.btn.sm { padding: 4px 10px; font-size: 12.5px; }
</style>
