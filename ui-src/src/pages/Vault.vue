<script setup>
import { tr } from '../i18n/index.js'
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
    title: tr('移除信任？', 'Remove trust?'), eyebrow: tr('我的信任', 'My trusted files'), confirmLabel: tr('移除', 'Remove'), danger: false,
    body: `<dl class="adm-detail">
        <div><dt>${tr('文件', 'File')}</dt><dd>${esc(item.path)}</dd></div>
        <div><dt>SHA-256</dt><dd class="mono">${esc(item.sha256)}</dd></div>
      </dl>
      <div class="ops-note"><span>${tr('移除后，同内容文件再次检出时将重新告警。', 'After removal, files with identical content will trigger alerts again if detected.')}</span></div>`,
    onConfirm: async () => {
      const r = await del(`/allowlist/${encodeURIComponent(item.sha256)}`)
      if (!r.ok) { toast(tr(`移除失败：${r.error.message}`, `Removal failed: ${r.error.message}`), 'danger'); return false }
      toast(tr('已移除信任', 'Trust removed'))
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
  if (!ok) toast(tr('无法打开文件管理器，请确认目录仍在授权范围内', 'Cannot open the file manager. Check that folder access is still authorized.'), 'warn')
}
async function openDetails(path) {
  const ok = await showFileDetails(path)
  if (!ok) toast(tr('无法打开文件详情，文件可能已被移动或删除', 'Cannot open file details. The file may have been moved or deleted.'), 'warn')
}
function dispose(q, restore) {
  const label = restore ? tr('恢复至原路径', 'Restore to original path') : tr('永久删除', 'Delete permanently')
  confirm({
    title: tr(`${label}？`, `${label}?`), confirmLabel: label, danger: true,
    body: `<dl class="adm-detail">
        <div><dt>${tr('文件名', 'File name')}</dt><dd>${esc(q.fileName)}</dd></div>
        <div><dt>${tr('原始路径', 'Original path')}</dt><dd class="mono">${esc(q.displayPath)}</dd></div>
      </dl>
      <div class="ops-note adm-warn"><span>${restore ? tr('仅当已确认误报时恢复。文件将重新暴露于原路径，不再受隔离保护。', 'Restore only confirmed false positives. The file will be exposed at its original path and no longer protected by quarantine.') : tr('删除后不可恢复。威胁记录仍会保留。', 'Deletion is permanent. Threat records will be kept.')}</span></div>`,
    onConfirm: async () => {
      const r = await submit(q, restore)
      if (!r.ok) { toast(r.error.hint ? tr(`${r.error.message}（${r.error.hint}）`, `${r.error.message} (${r.error.hint})`) : r.error.message); await load(); return false }
      toast(restore ? tr('文件已恢复，威胁记录已更新', 'File restored. Threat history updated.') : tr('文件已永久删除，威胁记录已更新', 'File permanently deleted. Threat history updated.'))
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
  const label = restore ? tr('恢复至原路径', 'Restore to original path') : tr('永久删除', 'Delete permanently')
  confirm({
    title: tr(`${label}（本页所选 ${files.length} 项）？`, `${label} (${files.length} selected on this page)?`), confirmLabel: label, danger: true,
    body: '<ul class="sc-review">' + files.map(q => '<li>' + esc(q.fileName) + '<br>' + esc(q.displayPath) + '</li>').join('') +
      '</ul><div class="ops-note adm-warn">' + (restore ? tr('只恢复已确认误报的文件。恢复后原路径将重新暴露，不再受隔离保护。', 'Restore only confirmed false positives. Restored files will be exposed at their original paths and no longer protected by quarantine.') : tr('删除后不可恢复。威胁记录仍会保留。', 'Deletion is permanent. Threat records will be kept.')) + '</div>',
    onConfirm: async () => {
      if (trusted.value || !files.every(q => picked.value.includes(q.id) && matches.value.some(it => it.id === q.id && it.fileName === q.fileName && it.displayPath === q.displayPath))) {
        toast(tr('列表已变化，请取消后重新选择', 'The list changed. Cancel and select again.'), 'warn'); return false
      }
      processing.value = true
      let done = 0, error = ''
      try {
        for (const q of files) {
          const r = await submit(q, restore)
          if (!r.ok) { error = r.error.message || tr('操作失败', 'Action failed'); break }
          done++
        }
        picked.value = []
        await load()
        toast(label + tr('：完成 ', ': completed ') + done + ' / ' + files.length + (error ? tr('，已停止：', '. Stopped: ') + error : ''), error ? 'warn' : 'success')
      } finally { processing.value = false }
    },
  })
}
</script>

<template>
  <div class="wb-page sc-page is-fixscroll">
    <section class="sc-box sc-grid">
      <div class="sc-toolbar">
        <div class="sc-switch"><button :aria-pressed="!trusted" @click="trusted = false">{{ tr('隔离记录', 'Quarantined files') }} {{ list.items.length }}</button><button :aria-pressed="trusted" @click="trusted = true">{{ tr('信任列表', 'Trust list') }} {{ trust.items.length }}</button></div>
        <label class="sc-search"><Ic k="search" /><input v-model="query" type="search" :aria-label="trusted ? tr('搜索信任列表', 'Search trust list') : tr('搜索隔离文件', 'Search quarantined files')" :placeholder="trusted ? tr('搜索路径、备注或 SHA-256', 'Search path, note or SHA-256') : tr('搜索文件、路径或检出名', 'Search files, paths or detections')"></label>
      </div>
      <template v-if="!trusted">
        <div class="sc-bar"><Ic k="alert" />{{ tr('只恢复已确认误报的文件。恢复会使文件重新暴露于原路径；永久删除无法撤销。', 'Restore only confirmed false positives. Restoring exposes files at their original paths. Permanent deletion cannot be undone.') }}</div>
      <div v-if="list.refreshFailed" class="ops-note adm-warn"><Ic k="alert" :n="16" /><span>{{ tr('刷新失败：', 'Refresh failed: ') }}{{ list.refreshFailed }}{{ tr('。已保留上次数据。', '. Showing previous data.') }}</span><button type="button" class="btn quiet" @click="load">{{ tr('重试', 'Retry') }}</button></div>
      <Empty v-if="list.loading" :title="tr('加载中', 'Loading')" />
      <Empty v-else-if="list.err" :title="tr('加载失败', 'Failed to load')" :body="list.err" :retry-label="tr('重试', 'Retry')" @retry="load" />
      <Empty v-else-if="!list.items.length" :title="tr('隔离区为空', 'Quarantine is empty')" :body="tr('没有待处置的隔离文件。历史处置可在威胁记录中查看。', 'No quarantined files require action. See threat history for past actions.')" />
      <Empty v-else-if="!matches.length" :title="tr('没有匹配的记录', 'No matching records')" />
      <div v-else class="sc-scroll adm-fixscroll"><table class="sc-table"><thead><tr><th class="sc-check"><input type="checkbox" :aria-label="tr('全选本页隔离文件', 'Select all quarantined files on this page')" :disabled="processing" :checked="picked.length === matches.length" :indeterminate="picked.length > 0 && picked.length < matches.length" @change="toggleAll"></th><th class="sc-wide">{{ tr('文件 / 原路径', 'File / original path') }}</th><th>{{ tr('检出名', 'Detection') }}</th><th>{{ tr('大小', 'Size') }}</th><th>{{ tr('隔离时间', 'Quarantined at') }}</th><th>{{ tr('操作', 'Actions') }}</th></tr></thead>
        <tbody><tr v-for="q in matches" :key="q.id" :class="{ 'sc-selected': picked.includes(q.id) }">
          <td class="sc-check"><input type="checkbox" v-model="picked" :value="q.id" :disabled="processing" :aria-label="tr('选择 ', 'Select ') + q.fileName"></td>
          <td :data-l="tr('文件', 'File')"><div class="sc-file"><span class="sc-glyph"><Ic k="file" :n="16" /></span><div><strong>{{ q.fileName }}</strong><small class="sc-path" :title="q.displayPath">{{ q.displayPath }}</small></div></div></td>
          <td :data-l="tr('检出名', 'Detection')"><span class="sc-sign">{{ signatureLabel(q.signature) }}</span></td>
          <td class="mono" :data-l="tr('大小', 'Size')">{{ fmtSize(q.sizeBytes) }}</td>
          <td class="mono" :data-l="tr('隔离时间', 'Quarantined at')">{{ fmt(q.quarantinedAt) }}</td>
          <td :data-l="tr('操作', 'Actions')"><div class="sc-buttons">
            <button v-if="inHost && q.displayPath" type="button" class="icon-btn" :title="tr('打开原所在目录', 'Open original folder')" :aria-label="tr('打开原所在目录', 'Open original folder')" @click="openFolder(q.displayPath)"><Ic k="folder" :n="15" /></button>
            <button type="button" class="icon-btn" :title="tr('恢复到原路径', 'Restore to original path')" :aria-label="tr('恢复到原路径', 'Restore to original path')" :disabled="processing" @click="dispose(q, true)"><Ic k="restore" :n="15" /></button>
            <button type="button" class="icon-btn icon-btn-danger" :title="tr('永久删除', 'Delete permanently')" :aria-label="tr('永久删除', 'Delete permanently')" :disabled="processing" @click="dispose(q, false)"><Ic k="trash" :n="15" /></button>
          </div></td>
        </tr></tbody></table></div>
      <div v-if="matches.length" class="sc-foot">
        <label><input type="checkbox" :checked="picked.length === matches.length" :indeterminate="picked.length > 0 && picked.length < matches.length" :disabled="processing" @change="toggleAll">{{ tr('本页已选', 'Selected on this page:') }} {{ picked.length }} / {{ matches.length }}</label>
        <button class="btn" :disabled="processing || !picked.length" @click="disposePicked(true)">{{ tr('恢复所选', 'Restore selected') }}</button>
        <button class="btn danger" :disabled="processing || !picked.length" @click="disposePicked(false)">{{ tr('永久删除所选', 'Permanently delete selected') }}</button>
      </div>
      </template>
      <template v-else>
        <div class="sc-bar">{{ tr('自动信任（只读）　系统软件', 'Automatically trusted (read-only) · System packages:') }} {{ num(trustMeta.dpkgPkgs) }} {{ tr('个 /', '/') }} {{ num(trustMeta.dpkgFiles) }} {{ tr('个文件 · 飞牛应用', 'files · fnOS apps:') }} {{ num(trustMeta.fpkApps) }} {{ tr('个 /', '/') }} {{ num(trustMeta.fpkFiles) }} {{ tr('个文件', 'files') }}</div>
      <div v-if="trust.refreshFailed" class="ops-note adm-warn"><Ic k="alert" :n="16" /><span>{{ tr('信任列表刷新失败：', 'Failed to refresh trust list: ') }}{{ trust.refreshFailed }}{{ tr('。已保留上次数据。', '. Showing previous data.') }}</span></div>
      <Empty v-if="trust.loading" :title="tr('加载中', 'Loading')" />
      <Empty v-else-if="trust.err" :title="tr('信任列表加载失败', 'Failed to load trust list')" :body="trust.err" :retry-label="tr('重试', 'Retry')" @retry="loadTrust" />
      <Empty v-else-if="!trust.items.length" :title="tr('暂无用户信任项', 'No trusted files yet')" :body="tr('在威胁记录中对误报文件点「信任」，同内容文件不再告警。', 'Choose Trust for a false positive in threat history to stop alerts for files with identical content.')" />
      <Empty v-else-if="!matches.length" :title="tr('没有匹配的记录', 'No matching records')" />
      <div v-else class="sc-scroll adm-fixscroll"><table class="sc-table"><thead><tr><th>{{ tr('文件 / 路径', 'File / path') }}</th><th>SHA-256</th><th>{{ tr('信任时间', 'Trusted at') }}</th><th>{{ tr('操作', 'Actions') }}</th></tr></thead>
        <tbody><tr v-for="it in matches" :key="it.sha256">
          <td :data-l="tr('文件', 'File')"><div class="sc-file"><span class="sc-glyph"><Ic k="shield" :n="16" /></span><div><strong>{{ it.path.split('/').pop() || it.path }}</strong><small class="sc-path" :title="it.path">{{ it.path }}</small><small v-if="it.note" class="muted">{{ it.note }}</small></div></div></td>
          <td class="mono sc-sha" data-l="SHA-256">{{ it.sha256 }}</td>
          <td class="mono" :data-l="tr('信任时间', 'Trusted at')">{{ fmt(it.ts) }}</td>
          <td :data-l="tr('操作', 'Actions')"><div class="sc-buttons">
            <button v-if="inHost && it.path" type="button" class="icon-btn" :title="tr('打开所在目录', 'Open containing folder')" :aria-label="tr('打开所在目录', 'Open containing folder')" @click="openFolder(it.path)"><Ic k="folder" :n="15" /></button>
            <button v-if="inHost && it.path" type="button" class="icon-btn" :title="tr('文件详情', 'File details')" :aria-label="tr('文件详情', 'File details')" @click="openDetails(it.path)"><Ic k="file" :n="15" /></button>
            <button type="button" class="icon-btn icon-btn-danger" :title="tr('移除信任', 'Remove trust')" :aria-label="tr('移除信任', 'Remove trust')" @click="removeTrust(it)"><Ic k="trash" :n="15" /></button>
          </div></td>
        </tr></tbody></table></div>
      </template>
    </section>
  </div>
</template>
