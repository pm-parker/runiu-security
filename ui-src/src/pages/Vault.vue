<script setup>
/* 6 · 隔离区：只列仍隔离文件；恢复/永久删除二次确认（文件名+完整路径）；按隔离对象 ID 处置 */
import { ref, computed, onMounted } from 'vue'
import { store, icon, fmt, fmtSize, num, onPoll, toast, confirm, useList } from '../core.js'
import { get, post } from '../api.js'
import { signatureLabel } from '../detectionDisplay.js'
import Ic from '../components/Ic.vue'
import Empty from '../components/Empty.vue'

// U1：useList 带请求序号守卫（恢复/删除后的新列表不被旧回包推翻）、刷新失败保留表格、首载失败可重试
const list = useList(() => get('/quarantine'))
async function load() {
  const r = await list.load()
  if (r.ok) store.quarantineCount = list.items.length   // 仅在回包生效时同步计数
  return r
}
onMounted(load)
onPoll(() => { load() })

const esc = (s) => String(s ?? '').replace(/[&<>]/g, '')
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
      const r = await post(`/quarantine/${encodeURIComponent(q.id)}/actions`, { action: restore ? 'restore' : 'delete', ...(restore ? {} : { confirmName: q.fileName }) })
      if (!r.ok) { toast(r.error.hint ? `${r.error.message}（${r.error.hint}）` : r.error.message); await load(); return false }
      toast(restore ? '文件已恢复，威胁记录已更新' : '文件已永久删除，威胁记录已更新')
      await load()
    },
  })
}
</script>

<template>
  <div class="wb-page adm-page">
    <div class="page-heading"><div><h1>隔离区</h1><p>管理仍在隔离中的文件。</p></div></div>
    <div class="ops-note adm-warn"><Ic k="alert" :n="16" /><span>只恢复已确认误报的文件。恢复会使文件重新暴露于原路径；永久删除无法撤销。</span></div>
    <section class="panel adm-panel">
      <div class="panel-head"><div><h2>隔离文件</h2><p>当前隔离 {{ num(list.items.length) }} 个文件</p></div></div>
      <div v-if="list.refreshFailed" class="ops-note adm-warn"><Ic k="alert" :n="16" /><span>刷新失败：{{ list.refreshFailed }}。已保留上次数据。</span><button type="button" class="btn quiet" @click="load">重试</button></div>
      <Empty v-if="list.loading" title="加载中" />
      <Empty v-else-if="list.err" title="加载失败" :body="list.err" retry-label="重试" @retry="load" />
      <Empty v-else-if="!list.items.length" title="隔离区为空" body="没有待处置的隔离文件。历史处置可在威胁记录中查看。" />
      <div v-else class="table-wrap adm-scroll"><table class="adm-table"><thead><tr><th>文件 / 原路径</th><th>检出名</th><th>大小</th><th>隔离时间</th><th>操作</th></tr></thead>
        <tbody><tr v-for="q in list.items" :key="q.id">
          <td><div class="adm-file"><span class="adm-glyph"><Ic k="file" :n="16" /></span><div><strong>{{ q.fileName }}</strong><small class="adm-path" :title="q.displayPath">{{ q.displayPath }}</small></div></div></td>
          <td><span class="adm-sign">{{ signatureLabel(q.signature) }}</span></td>
          <td class="mono">{{ fmtSize(q.sizeBytes) }}</td>
          <td class="mono">{{ fmt(q.quarantinedAt) }}</td>
          <td><div class="adm-buttons">
            <button type="button" class="btn" @click="dispose(q, true)"><Ic k="restore" :n="14" />恢复</button>
            <button type="button" class="btn danger" @click="dispose(q, false)"><Ic k="trash" :n="14" />永久删除</button>
          </div></td>
        </tr></tbody></table></div>
    </section>
  </div>
</template>
