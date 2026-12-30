<script setup>
/* 9 · 关于：产品区（柑橙 R 标）+ 引擎与授权（实机取真实分发组件）。运行环境块已按用户要求移除（m03874） */
import { ref, onMounted } from 'vue'
import { store, modal } from '../core.js'
import { get } from '../api.js'

import Empty from '../components/Empty.vue'

const comps = ref({ items: [], loading: true, err: '' })
onMounted(load)
async function load() {
  comps.value.loading = true
  comps.value.err = ''
  const r = await get('/components')
  comps.value.loading = false
  if (!r.ok) { comps.value.err = r.error.message; return }
  comps.value.items = r.data.engines || r.data.items || []
}
const esc = (s) => String(s ?? '').replace(/[&<>]/g, '')
function license(c) {
  modal({
    title: `${c.name} 授权说明`, eyebrow: '组件授权',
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
  <div class="wb-page mg mg-stack">
    <header class="panel mg-row mg-brand">
      <img src="/runiu-desktop-orange.svg" width="56" height="56" alt="双角 R">
      <span><strong>Runiu Antivirus</strong><small>版本 {{ store.overview?.productVersion || '—' }}{{ buildDate() }}</small></span>
    </header>
    <details class="panel" open>
      <summary>引擎与授权<small v-if="comps.items.length">{{ comps.items.length }} 个组件</small></summary>
      <Empty v-if="comps.loading" title="加载中" />
      <Empty v-else-if="comps.err" title="读取失败" :body="comps.err" retry-label="重试" @retry="load" />
      <Empty v-else-if="!comps.items.length" title="未读取到组件信息" />
      <article v-for="(c,i) in comps.items" :key="i" class="mg-row">
        <span><strong>{{ c.name }} · {{ c.version || '—' }}</strong>
          <small><span :class="{ 'mg-good': c.runtimeState === 'running', 'mg-bad': c.runtimeState === 'failed' }">{{ stateLabel[c.runtimeState] || c.runtimeState || '状态未知' }}</span> · {{ c.licenseName || '协议未注明' }}</small></span>
        <button class="btn" @click="license(c)">查看授权</button>
      </article>
    </details>
  </div>
</template>
