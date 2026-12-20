<script setup>
/* 9 · 关于：产品区（柑橙 R 标）+ 引擎与授权（实机取真实分发组件）。运行环境块已按用户要求移除（m03874） */
import { ref, onMounted } from 'vue'
import { store, modal } from '../core.js'
import { get } from '../api.js'
import Ic from '../components/Ic.vue'
import Empty from '../components/Empty.vue'

const comps = ref({ items: [], loading: true, err: '' })
onMounted(async () => {
  const r = await get('/components')
  comps.value.loading = false
  if (!r.ok) { comps.value.err = r.error.message; return }
  comps.value.items = r.data.engines || r.data.items || []
})
const esc = (s) => String(s ?? '').replace(/[&<>]/g, '')
function license(c) {
  modal({
    title: `${c.name} 授权说明`, eyebrow: '开源组件',
    body: `<dl class="adm-detail">
      <div><dt>上游协议</dt><dd>${esc(c.licenseName)}</dd></div>
      <div><dt>授权摘要</dt><dd>${esc(c.licenseSummary)}</dd></div>
      <div><dt>协议来源</dt><dd>${esc(c.licenseSource)}</dd></div>
    </dl><div class="ops-note"><span>这里显示上游协议摘要，不代替完整授权文本。</span></div>`,
  })
}
const stateLabel = { running: '运行中', idle: '空闲', disabled: '已停用', failed: '异常' }
/* 构建时间（server._pkg_build_time 读包内 BUILD_TIME，RFC3339 UTC）：本地时区显示「YYYY-MM-DD」；旧包无该字段不显示 */
const buildDate = () => {
  const s = store.overview?.productUpdatedAt
  if (!s) return ''
  const d = new Date(s)
  return isNaN(d) ? '' : ' · 构建于 ' + d.toLocaleDateString('sv-SE')
}
</script>

<template>
  <div class="wb-page adm-page">
    <div class="page-heading"><div><h1>关于</h1><p>查看产品版本与检测引擎信息。</p></div></div>
    <section class="panel adm-release adm-product">
      <span class="about-brand"><img src="/runiu-desktop-orange.svg" width="58" height="58" alt="Runiu Antivirus"></span>
      <div><h2>Runiu Antivirus</h2><p>产品版本 {{ store.overview?.productVersion || '—' }}{{ buildDate() }}</p></div>
    </section>
    <section class="panel adm-panel">
      <div class="panel-head"><div><h2>引擎与授权</h2><p>以下为实机实际分发的组件版本。</p></div></div>
      <div v-if="comps.err" class="ops-note"><Ic k="alert" :n="16" /><span>{{ comps.err }}</span></div>
      <Empty v-else-if="comps.loading" title="加载中" />
      <Empty v-else-if="!comps.items.length" title="未读取到组件信息" />
      <div v-else class="table-wrap"><table class="adm-table"><thead><tr><th>组件</th><th>版本</th><th>状态</th><th>上游协议</th><th>授权</th></tr></thead>
        <tbody><tr v-for="(c, i) in comps.items" :key="i"><td data-l="组件"><strong>{{ c.name }}</strong></td><td class="mono" data-l="版本">{{ c.version }}</td><td data-l="状态">{{ stateLabel[c.runtimeState] || c.runtimeState }}</td><td data-l="上游协议">{{ c.licenseName }}</td><td data-l="授权"><button type="button" class="btn quiet" @click="license(c)"><Ic k="eye" :n="14" />查看授权</button></td></tr></tbody></table></div>
    </section>
  </div>
</template>
