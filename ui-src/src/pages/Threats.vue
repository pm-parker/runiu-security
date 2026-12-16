<script setup>
/* 5 · 威胁记录（方案 B 处置中心，用户 m06679 定）：
   - 扫描/监控检出后列在这里，由用户确认处理：单个隔离 / 一键全部隔离 / 忽略（关闭后当没发生）
   - 忽略 = status:ignored，不计入待处置角标，记录保留可审计；已隔离项去隔离区恢复/删除
   - 批量接口 POST /detections/actions {action, ids?}，ids 省略 = 全部待处置 */
import { ref, computed, onMounted } from 'vue'
import { fmt, fmtSize, num, ENGINE_LABEL, SOURCE_LABEL, DISPOSITION_LABEL, onPoll, modal, confirm, toast, refreshActive, useList } from '../core.js'
import { get, post } from '../api.js'
import Ic from '../components/Ic.vue'
import Badge from '../components/Badge.vue'
import Empty from '../components/Empty.vue'

// U1：useList 带请求序号守卫（处置后的新列表不被 onPoll 旧回包推翻）、刷新失败保留表格/勾选/滚动、首载失败可重试
const all = useList(async () => {
  const r = await get('/detections?limit=500')
  if (!r.ok) return r
  return { ok: true, data: { ...r.data, items: [...(r.data.items || [])].sort((a, b) => String(b.detectedAt).localeCompare(String(a.detectedAt))) } }
})
const f = ref({ q: '', status: 'open', source: '' })
const busy = ref('')            // 正在处置的 id 或 'all'
const STATUS = { open: '待处置', quarantined: '已隔离', ignored: '已忽略', restored: '已恢复', deleted: '已删除', quarantine_failed: '隔离失败', not_quarantined: '未处置' }
const SOURCE = { scan: '扫描任务', monitor: '实时监控' }
const OPEN = new Set(['not_quarantined', 'quarantine_failed'])
const esc = (s) => String(s ?? '').replace(/[&<>]/g, '')
const isOpen = (t) => OPEN.has(t.status)
const load = all.load
onMounted(load)
onPoll(() => { if (!busy.value) load() })

const openCount = computed(() => all.items.filter(isOpen).length)

const rows = computed(() => {
  const q = f.value.q.trim().toLowerCase()
  return all.items.filter((t) => {
    const stOk = f.value.status === 'open' ? isOpen(t) : (!f.value.status || t.status === f.value.status)
    const qOk = !q || [t.fileName, t.displayPath, t.signature, ENGINE_LABEL[t.engine]].some((v) => String(v).toLowerCase().includes(q))
    return stOk && (!f.value.source || t.source === f.value.source) && qOk
  })
})
const selected = ref(new Set())
const selectedRows = computed(() => rows.value.filter((t) => selected.value.has(t.id) && isOpen(t)))
function toggle(id) { const s = new Set(selected.value); if (s.has(id)) s.delete(id); else s.add(id); selected.value = s }
function toggleAll() {
  const ids = rows.value.filter(isOpen).map((t) => t.id)
  selected.value = selectedRows.value.length === ids.length ? new Set() : new Set(ids)
}
function clearFilters() { f.value = { q: '', status: 'open', source: '' } }

const tone = (s) => {
  if (s === 'quarantined') return 'warn'
  if (s === 'quarantine_failed') return 'danger'
  if (s === 'ignored' || s === 'restored' || s === 'deleted') return 'neutral'
  return 'danger'   // not_quarantined 待处置
}
function detail(t) {
  modal({
    title: '威胁详情', eyebrow: '检出历史',
    body: `<dl class="adm-detail">
      <div><dt>文件名</dt><dd>${esc(t.fileName)}</dd></div>
      <div><dt>原始路径</dt><dd class="mono">${esc(t.displayPath)}</dd></div>
      <div><dt>检出名</dt><dd>${esc(t.signature)}</dd></div>
      <div><dt>检出引擎</dt><dd>${ENGINE_LABEL[t.engine] || t.engine}</dd></div>
      <div><dt>来源</dt><dd>${SOURCE_LABEL[t.source] || t.source}</dd></div>
      <div><dt>检出时间</dt><dd>${fmt(t.detectedAt)}</dd></div>
      <div><dt>文件大小</dt><dd>${fmtSize(t.sizeBytes)}</dd></div>
      <div><dt>当前处置</dt><dd>${DISPOSITION_LABEL[t.status] || t.status}</dd></div>
      ${t.quarantineError ? `<div><dt>处置失败原因</dt><dd>${esc(t.quarantineError.message)}</dd></div>` : ''}
    </dl>`,
  })
}

/* ---------- 处置动作 ---------- */
/* UX-01 锁定对象与范围：确认框里展示的是哪些文件，提交的就是这些文件的 id。
   - 「全部隔离/忽略」= 当前筛选结果（rows）里能看到的待处置项，不是库里全部待处置项
   - ids 在 confirm() 打开时就固化成数组；轮询刷新 / 用户改筛选都不影响这次提交 */
const visibleOpen = computed(() => rows.value.filter(isOpen))

async function quarantineOne(t) {
  busy.value = t.id
  const r = await post(`/detections/${t.id}/quarantine`)
  busy.value = ''
  if (!r.ok) {
    const e = r.error
    if (e.code === 'NEED_WRITE_PERMISSION' || e.code === 'FORBIDDEN' || e.status === 403) {
      modal({ title: '无法隔离', eyebrow: '需要目录权限', body: `<p>${esc(e.message)}</p><p class="muted">请到飞牛「应用中心 → 儒牛安全中心 → 设置 → 应用访问权限」给对应目录开启<b>读写</b>权限，然后重试。</p>` })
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
    body: `<p>文件将改名并移入隔离区（原目录不再保留副本），可在隔离区恢复。</p><ul class="adm-list">${ids.slice(0, 5).map((i) => { const t = all.items.find((x) => x.id === i); return t ? `<li>${esc(t.fileName)}</li>` : '' }).join('')}${ids.length > 5 ? `<li class="muted">…以及另外 ${ids.length - 5} 个</li>` : ''}</ul>${openCount.value > ids.length ? `<p class="muted">仅处理当前列表中可见的 ${num(ids.length)} 项；其余 ${num(openCount.value - ids.length)} 项待处置不在本次范围。</p>` : ''}`,
    onConfirm: async () => {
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
    body: `<p>忽略后不再计入待处置，文件保持原位。记录会保留，之后仍可改为隔离。</p>${openCount.value > ids.length ? `<p class="muted">仅处理当前列表中可见的 ${num(ids.length)} 项；其余 ${num(openCount.value - ids.length)} 项待处置不在本次范围。</p>` : ''}`,
    onConfirm: async () => {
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
  <div class="wb-page adm-page">
    <div class="page-heading">
      <div><h1>威胁记录</h1><p>扫描或监控检出的文件列在这里，由你确认处理：隔离、忽略，或先不管。</p></div>
      <div v-if="openCount" class="adm-bulk">
        <span class="adm-bulk-n">{{ num(openCount) }} 项待处置</span>
        <button type="button" class="btn danger" :disabled="!!busy || !visibleOpen.length" @click="quarantineMany(visibleOpen.map((t) => t.id))"><Ic k="vault" :n="14" />{{ f.q || f.source ? '隔离筛选结果' : '全部隔离' }}</button>
        <button type="button" class="btn quiet" :disabled="!!busy || !visibleOpen.length" @click="ignoreMany(visibleOpen.map((t) => t.id))">{{ f.q || f.source ? '忽略筛选结果' : '全部忽略' }}</button>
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
      </div>
      <div class="adm-toolbar">
        <label class="adm-search"><Ic k="search" :n="16" /><input type="search" v-model="f.q" aria-label="搜索威胁记录" placeholder="搜索文件、路径或检出名"></label>
        <select v-model="f.status" aria-label="按处置筛选"><option v-for="(v, k) in STATUS" :key="k" :value="k">{{ v }}</option></select>
        <select v-model="f.source" aria-label="按来源筛选"><option value="">全部来源</option><option v-for="(v, k) in SOURCE" :key="k" :value="k">{{ v }}</option></select>
        <button type="button" class="btn quiet" @click="clearFilters">清除筛选</button>
      </div>
      <div v-if="all.refreshFailed" class="ops-note adm-warn"><Ic k="alert" :n="16" /><span>刷新失败：{{ all.refreshFailed }}。已保留上次数据。</span><button type="button" class="btn quiet" @click="load">重试</button></div>
      <Empty v-if="all.loading" title="加载中" />
      <Empty v-else-if="all.err" title="加载失败" :body="all.err" retry-label="重试" @retry="load" />
      <Empty v-else-if="!rows.length && all.items.length" title="没有匹配的记录" body="请更换关键词或清除筛选条件。" />
      <Empty v-else-if="!rows.length" title="暂无威胁记录" body="监控或扫描检出威胁后，会在这里留下记录。" />
      <div v-else class="table-wrap adm-scroll"><table class="adm-table"><thead><tr>
        <th class="adm-chk"><input type="checkbox" aria-label="全选当前列表中的待处置项" :checked="rows.filter(isOpen).length > 0 && selectedRows.length === rows.filter(isOpen).length" @change="toggleAll"></th>
        <th>文件 / 原路径</th><th>检出名 / 引擎</th><th>来源</th><th>检出时间</th><th>处置</th><th>操作</th></tr></thead>
        <tbody><tr v-for="t in rows" :key="t.id" :class="{ 'is-open': isOpen(t), 'is-dim': !isOpen(t) }">
          <td class="adm-chk"><input v-if="isOpen(t)" type="checkbox" :aria-label="`选择 ${t.fileName}`" :checked="selected.has(t.id)" @change="toggle(t.id)"></td>
          <td><div class="adm-file"><span class="adm-glyph"><Ic k="file" :n="16" /></span><div><strong>{{ t.fileName }}</strong><small class="adm-path" :title="t.displayPath">{{ t.displayPath || '（路径不可见）' }}</small></div></div></td>
          <td><span class="adm-sign">{{ t.signature }}</span><small>{{ ENGINE_LABEL[t.engine] || t.engine }} · {{ t.severity === 'high' ? '高危' : t.severity === 'low' ? '低危' : '中危' }}</small></td>
          <td>{{ SOURCE[t.source] || t.source }}</td>
          <td class="mono">{{ fmt(t.detectedAt) }}</td>
          <td><Badge :tone="tone(t.status)">{{ DISPOSITION_LABEL[t.status] || t.status }}</Badge><small v-if="t.quarantineError" class="adm-err">{{ t.quarantineError.message }}</small></td>
          <td>
            <div v-if="isOpen(t)" class="adm-actions">
              <button type="button" class="btn primary sm" :disabled="!!busy" @click="quarantineOne(t)"><Ic k="vault" :n="14" />{{ busy === t.id ? '处理中…' : '隔离' }}</button>
              <button type="button" class="btn quiet sm" :disabled="!!busy" @click="ignoreOne(t)">忽略</button>
            </div>
            <button v-else-if="t.status === 'ignored'" type="button" class="btn quiet sm" :disabled="!!busy" @click="quarantineOne(t)">改为隔离</button>
            <button type="button" class="btn quiet sm" @click="detail(t)"><Ic k="eye" :n="14" />详情</button>
          </td>
        </tr></tbody></table>
        <div class="adm-count">显示 {{ num(rows.length) }} 条，共 {{ num(all.items.length) }} 条记录</div>
      </div>
    </section>
  </div>
</template>

<style scoped>
.adm-bulk { display: flex; align-items: center; gap: 8px; }
.adm-bulk-n { font-size: 13px; color: var(--warn, #b45309); font-weight: 600; margin-right: 4px; }
/* U3 窄屏勾选不推走操作：selbar 始终占位，未选中时 visibility 隐藏（不像 v-if 那样插入/移除导致 panel-head 跳动） */
.adm-selbar { display: flex; align-items: center; gap: 8px; font-size: 13px; padding: 6px 10px; border: 1px solid var(--line); border-radius: 8px; background: var(--surface-2, rgba(127,127,127,.06)); flex: none; }
.adm-selbar.is-empty { visibility: hidden; pointer-events: none; }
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
