<script setup>
/* 6 · 隔离区：只列仍隔离文件；恢复/永久删除二次确认（文件名+完整路径）；按隔离对象 ID 处置 */
import { ref, reactive, computed, onMounted } from 'vue'
import { store, icon, fmt, fmtSize, num, onPoll, toast, confirm, useList } from '../core.js'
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

const esc = (s) => String(s ?? '').replace(/[&<>]/g, '')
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
      <div v-else class="table-wrap adm-scroll capped-scroll"><table class="adm-table"><thead><tr><th>文件 / 原路径</th><th>检出名</th><th>大小</th><th>隔离时间</th><th>操作</th></tr></thead>
        <tbody><tr v-for="q in list.items" :key="q.id">
          <td data-l="文件"><div class="adm-file"><span class="adm-glyph"><Ic k="file" :n="16" /></span><div><strong>{{ q.fileName }}</strong><small class="adm-path" :title="q.displayPath">{{ q.displayPath }}</small></div></div></td>
          <td data-l="检出名"><span class="adm-sign">{{ signatureLabel(q.signature) }}</span></td>
          <td class="mono" data-l="大小">{{ fmtSize(q.sizeBytes) }}</td>
          <td class="mono" data-l="隔离时间">{{ fmt(q.quarantinedAt) }}</td>
          <td data-l="操作"><div class="adm-buttons">
            <button v-if="inHost && q.displayPath" type="button" class="icon-btn" title="打开原所在目录" aria-label="打开原所在目录" @click="openFolder(q.displayPath)"><Ic k="folder" :n="15" /></button>
            <button type="button" class="icon-btn" title="恢复到原路径" aria-label="恢复到原路径" @click="dispose(q, true)"><Ic k="restore" :n="15" /></button>
            <button type="button" class="icon-btn icon-btn-danger" title="永久删除" aria-label="永久删除" @click="dispose(q, false)"><Ic k="trash" :n="15" /></button>
          </div></td>
        </tr></tbody></table></div>
    </section>

    <section class="panel adm-panel adm-trust">
      <div class="panel-head"><div><h2>信任列表</h2><p>用户信任 {{ num(trust.items.length) }} 项 · 系统软件 {{ num(trustMeta.dpkgPkgs) }} 个 / {{ num(trustMeta.dpkgFiles) }} 个文件、飞牛应用 {{ num(trustMeta.fpkApps) }} 个 / {{ num(trustMeta.fpkFiles) }} 个文件已自动信任（不可编辑）</p></div></div>
      <div v-if="trust.refreshFailed" class="ops-note adm-warn"><Ic k="alert" :n="16" /><span>信任列表刷新失败：{{ trust.refreshFailed }}。已保留上次数据。</span></div>
      <Empty v-if="trust.loading" title="加载中" />
      <Empty v-else-if="trust.err" title="信任列表加载失败" :body="trust.err" retry-label="重试" @retry="loadTrust" />
      <Empty v-else-if="!trust.items.length" title="暂无用户信任项" body="在威胁记录中对误报文件点「信任」，同内容文件不再告警。" />
      <div v-else class="table-wrap adm-scroll capped-scroll"><table class="adm-table"><thead><tr><th>文件 / 路径</th><th>SHA-256</th><th>信任时间</th><th></th></tr></thead>
        <tbody><tr v-for="it in trust.items" :key="it.sha256">
          <td data-l="文件"><div class="adm-file"><span class="adm-glyph"><Ic k="shield" :n="16" /></span><div><strong>{{ it.path.split('/').pop() || it.path }}</strong><small class="adm-path" :title="it.path">{{ it.path }}</small><small v-if="it.note" class="muted">{{ it.note }}</small></div></div></td>
          <td class="mono adm-sha" data-l="SHA-256">{{ it.sha256 }}</td>
          <td class="mono" data-l="信任时间">{{ fmt(it.ts) }}</td>
          <td data-l="操作"><div class="adm-buttons">
            <button v-if="inHost && it.path" type="button" class="icon-btn" title="打开所在目录" aria-label="打开所在目录" @click="openFolder(it.path)"><Ic k="folder" :n="15" /></button>
            <button v-if="inHost && it.path" type="button" class="icon-btn" title="文件详情" aria-label="文件详情" @click="openDetails(it.path)"><Ic k="file" :n="15" /></button>
            <button type="button" class="icon-btn icon-btn-danger" title="移除信任" aria-label="移除信任" @click="removeTrust(it)"><Ic k="trash" :n="15" /></button>
          </div></td>
        </tr></tbody></table></div>
    </section>
  </div>
</template>
