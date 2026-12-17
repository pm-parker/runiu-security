<script setup>
/* 9 · 关于：产品区（柑橙 R 标）+ 引擎与授权（实机取真实分发组件） */
import { ref, onMounted } from 'vue'
import { store, fmt, modal } from '../core.js'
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
</script>

<template>
  <div class="wb-page adm-page">
    <div class="page-heading"><div><h1>关于</h1><p>查看产品版本与检测引擎信息。</p></div></div>
    <section class="panel adm-release adm-product">
      <span class="about-brand"><img src="/runiu-desktop-orange.svg" width="58" height="58" alt="儒牛安全"></span>
      <div><h2>儒牛安全</h2><p>Runiu Antivirus · NAS 版 · 产品版本 {{ store.overview?.productVersion || '—' }}</p></div>
    </section>
    <section class="panel adm-panel">
      <div class="panel-head"><div><h2>引擎与授权</h2><p>以下为实机实际分发的组件版本。</p></div></div>
      <div v-if="comps.err" class="ops-note"><Ic k="alert" :n="16" /><span>{{ comps.err }}</span></div>
      <Empty v-else-if="comps.loading" title="加载中" />
      <Empty v-else-if="!comps.items.length" title="未读取到组件信息" />
      <div v-else class="table-wrap"><table class="adm-table"><thead><tr><th>组件</th><th>版本</th><th>状态</th><th>上游协议</th><th>授权</th></tr></thead>
        <tbody><tr v-for="(c, i) in comps.items" :key="i"><td><strong>{{ c.name }}</strong></td><td class="mono">{{ c.version }}</td><td>{{ stateLabel[c.runtimeState] || c.runtimeState }}</td><td>{{ c.licenseName }}</td><td><button type="button" class="btn quiet" @click="license(c)"><Ic k="eye" :n="14" />查看授权</button></td></tr></tbody></table></div>
    </section>
    <section class="panel adm-panel">
      <div class="panel-head"><div><h2>运行环境</h2></div></div>
      <dl class="adm-detail">
        <div><dt>运行身份</dt><dd>非 root（飞牛包用户）</dd></div>
        <div><dt>网络</dt><dd>仅本地 unix socket；病毒库/规则库更新时才出站</dd></div>
        <div><dt>产品更新时间</dt><dd>{{ store.overview?.productUpdatedAt ? fmt(store.overview.productUpdatedAt) : '不可用（旧包无构建时间）' }}</dd></div>
      </dl>
    </section>
  </div>
</template>
