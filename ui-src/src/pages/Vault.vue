<script setup>
/* 6 · 隔离区：只列仍隔离文件；恢复/永久删除二次确认（文件名+完整路径）；按隔离对象 ID 处置 */
import { ref, reactive, computed, watch, onMounted } from 'vue'
import { store, esc, fmt, fmtSize, num, onPoll, toast, confirm, useList } from '../core.js'
import { get, post, del } from '../api.js'
import { signatureLabel } from '../detectionDisplay.js'
import { inHost, openParentFolder, showFileDetails } from '../host.js'
import Ic from '../components/Ic.vue'
import Empty from '../components/Empty.vue'

// 4.1 P4：用户层白名单（信任列表）——按 SHA-256 信任，同内容文件不再告警；系统层（dpkg/fpk）只显示计数
// /allowlist 返回 {dpkg, fpk, user:[…], catalog}：用 map 拆成列表项 + 旁路统计（catalog 供设置页，不在此展示）
let trustMeta = reactive({ dpkgFiles: 0, dpkgPkgs: 0, fpkFiles: 0, fpkApps: 0 })
const trust = useList(() => get('/allowlist'), { map: (d) => {
  // dpkg={files,packages} / fpk={files,apps,labels} 是对象不是数字（真机曾显示 NaN）
  if (d) { trustMeta.dpkgFiles = d.dpkg?.files || 0; trustMeta.dpkgPkgs = d.dpkg?.packages || 0; trustMeta.fpkFiles = d.fpk?.files || 0; trustMeta.fpkApps = d.fpk?.apps || 0 }
  return d?.user ?? []
} })
async function loadTrust() { return await trust.load() }
function removeTrust(item) {
  confirm({
    title: '移除信任？', eyebrow: '我的信任', confirmLabel: '移除', danger: false,
    body: `<dl class="adm-detail">
        <div><dt>文件</dt><dd>${esc(item.path)}</dd></div>
        <div><dt>SHA-256</dt><dd class="mono">${esc(item.sha256)}</dd></div>
      </dl>
      <div class="ops-note"><span>移除后，同内容文件再次检出时将重新告警。</span></div>`,
    onConfirm: async () => {
      const r = await del(`/allowlist/${encodeURIComponent(item.sha256)}`)
      if (!r.ok) { toast(`移除失败：${r.error.message}`, 'danger'); return false }
      toast('已移除信任')
      await loadTrust()
    },
  })
}

// U1：useList 带请求序号守卫（恢复/删除后的新列表不被旧回包推翻）、刷新失败保留表格、首载失败可重试
const list = useList(() => get('/quarantine'))
async function load() {
  const r = await list.load()
  if (r.ok) store.quarantineCount = list.items.length   // 仅在回包生效时同步计数
  return r
}
onMounted(() => { load(); loadTrust() })
onPoll(() => { load(); loadTrust() })

async function openFolder(path) {
  const ok = await openParentFolder(path)
  if (!ok) toast('无法打开文件管理器，请确认目录仍在授权范围内', 'warn')
}
async function openDetails(path) {
  const ok = await showFileDetails(path)
  if (!ok) toast('无法打开文件详情，文件可能已被移动或删除', 'warn')
}
function dispose(q, restore) {
  const label = restore ? '恢复至原路径' : '永久删除'
  confirm({
    title: `${label}？`, confirmLabel: label, danger: true,
    body: `<dl class="adm-detail">
        <div><dt>文件名</dt><dd>${esc(q.fileName)}</dd></div>
        <div><dt>原始路径</dt><dd class="mono">${esc(q.displayPath)}</dd></div>
      </dl>
      <div class="ops-note adm-warn"><span>${restore ? '仅当已确认误报时恢复。文件将重新暴露于原路径，不再受隔离保护。' : '删除后不可恢复。威胁记录仍会保留。'}</span></div>`,
    onConfirm: async () => {
      const r = await submit(q, restore)
      if (!r.ok) { toast(r.error.hint ? `${r.error.message}（${r.error.hint}）` : r.error.message); await load(); return false }
      toast(restore ? '文件已恢复，威胁记录已更新' : '文件已永久删除，威胁记录已更新')
      await load()
    },
  })
}
function submit(q, restore) {
  return post(`/quarantine/${encodeURIComponent(q.id)}/actions`, { action: restore ? 'restore' : 'delete', ...(restore ? {} : { confirmName: q.fileName }) })
}
const trusted = ref(false), query = ref(''), picked = ref([]), processing = ref(false)
const matches = computed(() => {
  const key = query.value.trim().toLowerCase()
  const items = trusted.value ? trust.items : list.items
  return key ? items.filter(it => [it.fileName, it.displayPath, it.signature, it.path, it.sha256, it.note]
    .some(v => v?.toLowerCase().includes(key))) : items
})
watch(trusted, () => { query.value = '' })
watch([trusted, query], () => { picked.value = [] })
watch(matches, items => {
  if (picked.value.length) picked.value = picked.value.filter(id => items.some(q => q.id === id))
})
function toggleAll(e) { picked.value = e.target.checked ? matches.value.map(q => q.id) : [] }
function disposePicked(restore) {
  const files = matches.value.filter(q => picked.value.includes(q.id))
  if (!files.length || trusted.value) return
  if (files.length === 1) return dispose(files[0], restore)
  const label = restore ? '恢复至原路径' : '永久删除'
  confirm({
    title: label + '（本页所选 ' + files.length + ' 项）？', confirmLabel: label, danger: true,
    body: '<ul class="sc-review">' + files.map(q => '<li>' + esc(q.fileName) + '<br>' + esc(q.displayPath) + '</li>').join('') +
      '</ul><div class="ops-note adm-warn">' + (restore ? '只恢复已确认误报的文件。恢复后原路径将重新暴露，不再受隔离保护。' : '删除后不可恢复。威胁记录仍会保留。') + '</div>',
    onConfirm: async () => {
      if (trusted.value || !files.every(q => picked.value.includes(q.id) && matches.value.some(it => it.id === q.id && it.fileName === q.fileName && it.displayPath === q.displayPath))) {
        toast('列表已变化，请取消后重新选择', 'warn'); return false
      }
      processing.value = true
      let done = 0, error = ''
      try {
        for (const q of files) {
          const r = await submit(q, restore)
          if (!r.ok) { error = r.error.message || '操作失败'; break }
          done++
        }
        picked.value = []
        await load()
        toast(label + '：完成 ' + done + ' / ' + files.length + (error ? '，已停止：' + error : ''), error ? 'warn' : 'success')
      } finally { processing.value = false }
    },
  })
}
</script>

<template>
  <div class="wb-page sc-page is-fixscroll">
    <section class="sc-box sc-grid">
      <div class="sc-toolbar">
        <div class="sc-switch"><button :aria-pressed="!trusted" @click="trusted = false">隔离记录 {{ list.items.length }}</button><button :aria-pressed="trusted" @click="trusted = true">信任列表 {{ trust.items.length }}</button></div>
        <label class="sc-search"><Ic k="search" /><input v-model="query" type="search" :aria-label="trusted ? '搜索信任列表' : '搜索隔离文件'" :placeholder="trusted ? '搜索路径、备注或 SHA-256' : '搜索文件、路径或检出名'"></label>
      </div>
      <template v-if="!trusted">
        <div class="sc-bar"><Ic k="alert" />只恢复已确认误报的文件。恢复会使文件重新暴露于原路径；永久删除无法撤销。</div>
      <div v-if="list.refreshFailed" class="ops-note adm-warn"><Ic k="alert" :n="16" /><span>刷新失败：{{ list.refreshFailed }}。已保留上次数据。</span><button type="button" class="btn quiet" @click="load">重试</button></div>
      <Empty v-if="list.loading" title="加载中" />
      <Empty v-else-if="list.err" title="加载失败" :body="list.err" retry-label="重试" @retry="load" />
      <Empty v-else-if="!list.items.length" title="隔离区为空" body="没有待处置的隔离文件。历史处置可在威胁记录中查看。" />
      <Empty v-else-if="!matches.length" title="没有匹配的记录" />
      <div v-else class="sc-scroll adm-fixscroll"><table class="sc-table"><thead><tr><th class="sc-check"><input type="checkbox" aria-label="全选本页隔离文件" :disabled="processing" :checked="picked.length === matches.length" :indeterminate="picked.length > 0 && picked.length < matches.length" @change="toggleAll"></th><th class="sc-wide">文件 / 原路径</th><th>检出名</th><th>大小</th><th>隔离时间</th><th>操作</th></tr></thead>
        <tbody><tr v-for="q in matches" :key="q.id" :class="{ 'sc-selected': picked.includes(q.id) }">
          <td class="sc-check"><input type="checkbox" v-model="picked" :value="q.id" :disabled="processing" :aria-label="'选择 ' + q.fileName"></td>
          <td data-l="文件"><div class="sc-file"><span class="sc-glyph"><Ic k="file" :n="16" /></span><div><strong>{{ q.fileName }}</strong><small class="sc-path" :title="q.displayPath">{{ q.displayPath }}</small></div></div></td>
          <td data-l="检出名"><span class="sc-sign">{{ signatureLabel(q.signature) }}</span></td>
          <td class="mono" data-l="大小">{{ fmtSize(q.sizeBytes) }}</td>
          <td class="mono" data-l="隔离时间">{{ fmt(q.quarantinedAt) }}</td>
          <td data-l="操作"><div class="sc-buttons">
            <button v-if="inHost && q.displayPath" type="button" class="icon-btn" title="打开原所在目录" aria-label="打开原所在目录" @click="openFolder(q.displayPath)"><Ic k="folder" :n="15" /></button>
            <button type="button" class="icon-btn" title="恢复到原路径" aria-label="恢复到原路径" :disabled="processing" @click="dispose(q, true)"><Ic k="restore" :n="15" /></button>
            <button type="button" class="icon-btn icon-btn-danger" title="永久删除" aria-label="永久删除" :disabled="processing" @click="dispose(q, false)"><Ic k="trash" :n="15" /></button>
          </div></td>
        </tr></tbody></table></div>
      <div v-if="matches.length" class="sc-foot">
        <label><input type="checkbox" :checked="picked.length === matches.length" :indeterminate="picked.length > 0 && picked.length < matches.length" :disabled="processing" @change="toggleAll">本页已选 {{ picked.length }} / {{ matches.length }}</label>
        <button class="btn" :disabled="processing || !picked.length" @click="disposePicked(true)">恢复所选</button>
        <button class="btn danger" :disabled="processing || !picked.length" @click="disposePicked(false)">永久删除所选</button>
      </div>
      </template>
      <template v-else>
        <div class="sc-bar">自动信任（只读）　系统软件 {{ num(trustMeta.dpkgPkgs) }} 个 / {{ num(trustMeta.dpkgFiles) }} 个文件 · 飞牛应用 {{ num(trustMeta.fpkApps) }} 个 / {{ num(trustMeta.fpkFiles) }} 个文件</div>
      <div v-if="trust.refreshFailed" class="ops-note adm-warn"><Ic k="alert" :n="16" /><span>信任列表刷新失败：{{ trust.refreshFailed }}。已保留上次数据。</span></div>
      <Empty v-if="trust.loading" title="加载中" />
      <Empty v-else-if="trust.err" title="信任列表加载失败" :body="trust.err" retry-label="重试" @retry="loadTrust" />
      <Empty v-else-if="!trust.items.length" title="暂无用户信任项" body="在威胁记录中对误报文件点「信任」，同内容文件不再告警。" />
      <Empty v-else-if="!matches.length" title="没有匹配的记录" />
      <div v-else class="sc-scroll adm-fixscroll"><table class="sc-table"><thead><tr><th>文件 / 路径</th><th>SHA-256</th><th>信任时间</th><th>操作</th></tr></thead>
        <tbody><tr v-for="it in matches" :key="it.sha256">
          <td data-l="文件"><div class="sc-file"><span class="sc-glyph"><Ic k="shield" :n="16" /></span><div><strong>{{ it.path.split('/').pop() || it.path }}</strong><small class="sc-path" :title="it.path">{{ it.path }}</small><small v-if="it.note" class="muted">{{ it.note }}</small></div></div></td>
          <td class="mono sc-sha" data-l="SHA-256">{{ it.sha256 }}</td>
          <td class="mono" data-l="信任时间">{{ fmt(it.ts) }}</td>
          <td data-l="操作"><div class="sc-buttons">
            <button v-if="inHost && it.path" type="button" class="icon-btn" title="打开所在目录" aria-label="打开所在目录" @click="openFolder(it.path)"><Ic k="folder" :n="15" /></button>
            <button v-if="inHost && it.path" type="button" class="icon-btn" title="文件详情" aria-label="文件详情" @click="openDetails(it.path)"><Ic k="file" :n="15" /></button>
            <button type="button" class="icon-btn icon-btn-danger" title="移除信任" aria-label="移除信任" @click="removeTrust(it)"><Ic k="trash" :n="15" /></button>
          </div></td>
        </tr></tbody></table></div>
      </template>
    </section>
  </div>
</template>
