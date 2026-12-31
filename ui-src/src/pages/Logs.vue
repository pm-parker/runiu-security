<script setup>
import { tr } from '../i18n/index.js'
import { computed, onBeforeUnmount, onMounted, ref, shallowRef, watch } from 'vue'
import { get } from '../api.js'
import { confirm, modal, esc, toast, onPoll } from '../core.js'
import Ic from '../components/Ic.vue'

const kinds = new Map(Object.entries({
  scan: tr('扫描', 'Scan'), schedule: tr('计划任务', 'Scheduled tasks'), protection: tr('实时防护', 'Real-time protection'), detection: tr('威胁检测', 'Threat detection'),
  quarantine: tr('隔离区', 'Quarantine'), definitions: tr('病毒库', 'Virus definitions'), setting: tr('设置', 'Settings'),
}))
const outcomes = new Map(Object.entries({
  success: tr('成功', 'Success'), ok: tr('成功', 'Success'), completed: tr('已完成', 'Completed'), clean: tr('未发现威胁', 'No threats found'),
  started: tr('已启动', 'Started'), running: tr('进行中', 'Running'), stopped: tr('已停止', 'Stopped'), cancelled: tr('已取消', 'Canceled'),
  enabled: tr('已启用', 'Enabled'), disabled: tr('已禁用', 'Disabled'), updated: tr('已更新', 'Updated'), saved: tr('已保存', 'Saved'),
  detected: tr('发现威胁', 'Threat detected'), blocked: tr('已拦截', 'Blocked'), quarantined: tr('已隔离', 'Quarantined'), restored: tr('已恢复', 'Restored'),
  deleted: tr('已删除', 'Deleted'), failed: tr('失败', 'Failed'), error: tr('错误', 'Error'), warning: tr('警告', 'Warning'), info: tr('信息', 'Info'),
}))
const columns = [ ['date', tr('日期', 'Date')], ['component', tr('组件', 'Component')], ['action', tr('操作', 'Action')], ['summary', tr('详情', 'Details')] ]
const entries = shallowRef([])
const hidden = ref(new Set())
const query = ref('')
const kind = ref('')
const selected = ref('')
const sortKey = ref('date')
const descending = ref(true)
const busy = ref(false)
const error = ref('')
const viewport = ref(null)
const options = computed(() => {
  const list = new Map(kinds)
  for (const row of entries.value) if (row.kind) list.set(row.kind, row.component)
  if (kind.value && !list.has(kind.value)) list.set(kind.value, kind.value)
  return list
})

function readPreset() {
  if (!/^#logs(?:\?|$)/.test(location.hash)) return
  const value = new URLSearchParams(location.hash.split('?')[1] || '').get('kind')
  kind.value = kinds.has(value) ? value : ''
}
function toneFor(outcome, kind) {
  if (/^(failed|failure|error|失败|错误)$/i.test(outcome)) return 'bad'
  if (/^(detected|blocked|warn|warning|threat|警告|发现威胁)$/i.test(outcome)) return 'warn'
  if (/^(ok|success|completed|clean|quarantined|restored|updated|saved|成功|已完成)$/i.test(outcome)) return 'good'
  return kind === 'detection' ? 'warn' : 'info'
}
const pad = n => String(n).padStart(2, '0')
function formatDate(d) {
  return `${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}
function normalize(items) {
  // 接口没有记录 ID。重复活动按出现次数区分，插入其他活动时不依赖列表下标。
  const counts = new Map()
  return items.map(item => {
    const { at } = item
    const kind = String(item.kind ?? '')
    const outcome = String(item.outcome ?? '')
    const summary = String(item.summary ?? '')
    const signature = JSON.stringify([at, kind, outcome, summary])
    const count = counts.get(signature) || 0
    counts.set(signature, count + 1)
    const d = new Date(at ?? NaN)
    const date = Number.isNaN(+d) ? String(at || '—') : formatDate(d)
    const component = kinds.get(kind) || kind || '—'
    const action = outcomes.get(outcome) || outcome || '—'
    return { id: signature + count, kind, component, date, time: +d || 0, action, summary,
      tone: toneFor(outcome, kind), search: [date, kind, component, outcome, action, summary].join(' ').toLowerCase() }
  })
}
async function load() {
  if (busy.value) return
  busy.value = true
  try {
    const r = await get('/activities?limit=200')
    if (!r.ok || !Array.isArray(r.data?.items)) {
      if (r.status === 401 || r.status === 403) entries.value = []
      error.value = r.error?.message || tr('无法读取活动日志', 'Could not read activity logs')
      return
    }
    entries.value = normalize(r.data.items)
    error.value = ''
  } catch {
    error.value = tr('无法读取活动日志', 'Could not read activity logs')
  } finally {
    busy.value = false
  }
}
onMounted(() => {
  readPreset()
  window.addEventListener('hashchange', readPreset)
  load()
})
onBeforeUnmount(() => window.removeEventListener('hashchange', readPreset))
onPoll(load)

const collator = new Intl.Collator('zh-CN', { numeric: true })
const rows = computed(() => {
  const text = query.value.trim().toLowerCase()
  const key = sortKey.value
  return entries.value.filter(row => !hidden.value.has(row.id) && (!kind.value || row.kind === kind.value)
    && row.search.includes(text)).sort((a, b) => {
    const result = key === 'date' ? a.time - b.time : collator.compare(a[key], b[key])
    return descending.value ? -result : result
  })
})
const current = computed(() => rows.value.find(row => row.id === selected.value) || rows.value[0])
watch(rows, () => { if (current.value) selected.value = current.value.id })
watch([query, kind, sortKey, descending], () => { if (viewport.value) viewport.value.scrollTop = 0 })
function sortBy(key) {
  descending.value = key === sortKey.value ? !descending.value : key === 'date'
  sortKey.value = key
}
function details(row) {
  if (!row) return
  selected.value = row.id
  modal({ eyebrow: tr('活动日志', 'Activity log'), title: tr('日志详情', 'Log details'),
    body: `<dl style="display:grid;grid-template-columns:max-content minmax(0,1fr);gap:12px;margin:0">
      ${columns.map(([key, label]) => `<dt style="color:var(--muted)">${label}</dt><dd style="margin:0;white-space:pre-wrap;overflow-wrap:anywhere">${esc(row[key] || '—')}</dd>`).join('')}
    </dl>` })
}
function clearView() {
  const ids = rows.value.map(row => row.id)
  if (!ids.length) return
  confirm({ title: tr('清除当前视图？', 'Clear current view?'), confirmLabel: tr('清除', 'Clear'),
    body: tr(`<p>仅在本页隐藏当前显示的 ${ids.length} 条记录，可点击“复原”重新显示。不会删除 NAS 上的日志。</p>`, `<p>Records hidden on this page: ${ids.length}. Choose Undo to show them again. Logs on the NAS will not be deleted.</p>`),
    onConfirm() {
      for (const id of ids) hidden.value.add(id)
      toast(tr(`已在本页隐藏 ${ids.length} 条记录`, `Records hidden on this page: ${ids.length}`))
    },
  })
}
function csvField(value) {
  // 双引号只处理 CSV 分隔符，公式前缀还需单独转为文本。
  const text = String(value).replace(/[\u0000-\u001f\u007f]/g, ' ')
  const safe = /^[\s\u200b-\u200f]*[=+@\-＝＋＠－]/.test(text) ? "'" + text : text
  return `"${safe.replace(/"/g, '""')}"`
}
function exportCsv() {
  const lines = [columns.map(([, label]) => label), ...rows.value.map(row => columns.map(([key]) => row[key]))]
  const csv = lines.map(line => line.map(csvField).join(',')).join('\r\n')
  const url = URL.createObjectURL(new Blob(['\ufeff', csv], { type: 'text/csv;charset=utf-8' }))
  const link = document.createElement('a')
  link.download = tr(`活动日志-${formatDate(new Date()).slice(0, 10)}.csv`, `Activity-log-${formatDate(new Date()).slice(0, 10)}.csv`)
  link.href = url
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
</script>

<template>
  <div class="wb-page logs">
    <section class="log-panel" :aria-label="tr('活动日志', 'Activity log')">
      <div class="filters">
        <label class="search-box">
          <Ic k="search" :n="16" />
          <input v-model="query" type="search" :aria-label="tr('搜索日志', 'Search logs')" :placeholder="tr('搜索日志', 'Search logs')" />
        </label>
        <select v-model="kind" :aria-label="tr('按组件筛选', 'Filter by component')">
          <option value="">{{ tr('所有组件', 'All components') }}</option>
          <option v-for="[key, label] in options" :key="key" :value="key">{{ label }}</option>
        </select>
      </div>
      <div v-if="error" class="load-error" role="status">
        <span>{{ error }}{{ entries.length ? tr('，当前显示上次读取的记录', '. Showing previously loaded records.') : '' }}</span>
        <button class="btn quiet" :disabled="busy" @click="load">{{ tr('重试', 'Retry') }}</button>
      </div>
      <div ref="viewport" class="log-grid">
        <table :aria-label="tr('活动日志记录', 'Activity log entries')">
          <colgroup><col class="date-col"><col class="kind-col"><col class="action-col"><col></colgroup>
          <thead><tr>
            <th v-for="[key, label] in columns" :key="key" scope="col"
              :aria-sort="sortKey === key ? (descending ? 'descending' : 'ascending') : 'none'">
              <button @click="sortBy(key)">{{ label }}<i v-if="sortKey === key" :class="{ up: !descending }" /></button>
            </th>
          </tr></thead>
          <tbody>
            <tr v-for="row in rows" :key="row.id" :aria-selected="current?.id === row.id"
              tabindex="0" @click="selected = row.id" @dblclick="details(row)"
              @keydown.space.prevent="selected = row.id" @keydown.enter.prevent="details(row)">
              <td>{{ row.date }}</td>
              <td :title="row.component">{{ row.component }}</td>
              <td :title="row.action"><span class="signal" :class="row.tone" aria-hidden="true">
                <Ic v-if="row.tone === 'good'" k="check" :n="12" />
                <template v-else>{{ row.tone === 'info' ? 'i' : '!' }}</template>
              </span>{{ row.action }}</td>
              <td :title="row.summary">{{ row.summary || '—' }}</td>
            </tr>
          </tbody>
        </table>
        <div v-if="!rows.length && !error" class="empty" role="status">
          {{ busy && !entries.length ? tr('正在读取日志…', 'Reading logs…') : hidden.size ? tr('当前视图没有记录', 'No records in this view') : query || kind ? tr('未找到匹配的记录', 'No matching records') : tr('暂无活动日志', 'No activity yet') }}
        </div>
      </div>
      <div class="actions">
        <button class="btn" :disabled="!rows.length" :title="tr('将当前视图导出为 CSV', 'Export current view as CSV')" @click="exportCsv">{{ tr('导出', 'Export') }}</button>
        <button class="btn" :disabled="!current" @click="details(current)">{{ tr('查看详情', 'View details') }}</button>
        <div class="clear-actions">
          <button v-if="hidden.size" class="btn" @click="hidden.clear()">{{ tr('复原', 'Undo') }}</button>
          <button class="btn" :disabled="!rows.length" @click="clearView">{{ tr('清除', 'Clear') }}</button>
        </div>
      </div>
    </section>
  </div>
</template>

<style scoped>
.logs {
  box-sizing: border-box;
  display: flex;
  flex: 1 1 auto;
  min-width: 0;
  min-height: 330px;
  height: 100%;
  padding: 28px 32px 24px 13px;
  color: var(--ink);
  font-size: 13px;
  container-type: inline-size;
}
.log-panel {
  --edge: #dbdbdb;
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  padding: 44px 30px 28px;
  border-radius: 4px;
  background: var(--panel);
  box-shadow: var(--shadow);
}
[data-theme="dark"] .log-panel, .dark .log-panel { --edge: var(--line); }
.filters, .actions, .clear-actions, .search-box, .load-error { display: flex; align-items: center; gap: 10px; }
.filters { margin-bottom: 10px; gap: 16px; }
.search-box, select {
  box-sizing: border-box;
  min-width: 0;
  height: 32px;
  border: 1px solid var(--edge);
  border-radius: 2px;
  padding: 0 9px;
  color: var(--ink);
  background: var(--panel);
  font: inherit;
}
.search-box { flex: 1; gap: 7px; color: var(--muted); }
.search-box input { flex: 1; width: 0; min-width: 0; border: 0; outline: 0; padding: 0; font: inherit; background: transparent; color: var(--ink); }
input::placeholder { color: var(--muted); }
select { width: 24%; min-width: min(115px, 100%); }
.search-box:focus-within, select:focus { border-color: var(--primary); }
.load-error { color: var(--bad); overflow-wrap: anywhere; margin-bottom: 6px; }
.log-grid { flex: 1; min-height: 90px; overflow: auto; border: 1px solid var(--edge); }
table { width: 100%; min-width: 570px; table-layout: fixed; border-spacing: 0; border-collapse: separate; color: inherit; font: inherit; text-align: left; }
.date-col { width: 174px; }
.kind-col { width: 16%; }
.action-col { width: max(126px, 19%); }
th, td { box-sizing: border-box; text-align: left; padding: 0 10px; white-space: nowrap; }
th { position: sticky; top: 0; z-index: 1; background: var(--panel); border-bottom: 1px solid var(--edge); font-weight: 500; }
th + th { border-left: 1px solid var(--edge); padding-left: 9px; }
th button { display: flex; align-items: center; gap: 7px; width: 100%; height: 30px; padding: 0; border: none; background: none; color: inherit; font: inherit; cursor: pointer; }
th button:hover { color: var(--primary); }
th i { border: 4px solid transparent; border-top-color: var(--muted); transform: translateY(2px); }
th i.up { transform: rotate(180deg) translateY(2px); }
td { height: 26px; overflow: hidden; text-overflow: ellipsis; font-variant-numeric: tabular-nums; }
tbody tr { cursor: default; scroll-margin-top: 32px; }
tbody tr:hover { background: var(--hover); }
tbody tr[aria-selected="true"] { background: var(--soft); }
tbody tr:focus-visible { outline: 1px solid var(--primary); outline-offset: -1px; }
.signal { display: inline-flex; align-items: center; justify-content: center; width: 14px; height: 14px; margin-right: 7px; border-radius: 50%; vertical-align: -1px; color: white; background: var(--primary); font: bold 11px/14px Arial, sans-serif; }
.signal.good { background: var(--good); vertical-align: -2px; }
.signal.warn { background: var(--warn); }
.signal.bad { background: var(--bad); }
.empty { position: sticky; left: 0; padding: 20px 0; color: var(--muted); text-align: center; }
.actions { margin-top: 16px; flex-wrap: wrap; }
.clear-actions { margin-left: auto; }
.actions .btn { min-width: 92px; height: 32px; padding: 0 16px; border: 1px solid var(--primary); border-radius: 3px; background: var(--panel); color: var(--primary); font: inherit; box-shadow: none; }
.actions .btn:enabled:hover { background: var(--hover); }
.actions .btn:disabled { opacity: .5; cursor: default; }
@container (max-width: 680px) {
  .log-panel { padding: 22px 14px 18px; }
  .filters, .actions, .clear-actions { gap: 6px; }
  .actions .btn { min-width: 0; padding: 0 10px; }
}
@container (max-width: 340px) {
  .filters { flex-direction: column; align-items: stretch; }
  .search-box { flex: none; }
  select { width: 100%; }
  .actions { margin-top: 8px; }
}
</style>
