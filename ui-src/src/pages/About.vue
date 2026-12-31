<script setup>
import { tr } from '../i18n/index.js'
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
    title: `${c.name} ${tr('授权说明', 'license details')}`, eyebrow: tr('组件授权', 'Component license'),
    body: `<dl class="adm-detail">
      <div><dt>${tr('上游协议', 'Upstream license')}</dt><dd>${esc(c.licenseName)}</dd></div>
      <div><dt>${tr('授权摘要', 'License summary')}</dt><dd>${esc(c.licenseSummary)}</dd></div>
      <div><dt>${tr('协议来源', 'License source')}</dt><dd>${esc(c.licenseSource)}</dd></div>
    </dl><div class="ops-note"><span>${tr('这里显示上游协议摘要，不代替完整授权文本。', 'This summary is not a substitute for the full upstream license.')}</span></div>`,
  })
}
const stateLabel = { running: tr('运行中', 'Running'), idle: tr('空闲', 'Idle'), disabled: tr('已停用', 'Disabled'), failed: tr('异常', 'Failed') }
/* 构建时间（server._pkg_build_time 读包内 BUILD_TIME，RFC3339 UTC）：本地时区显示「YYYY-MM-DD」；旧包无该字段不显示 */
const buildDate = () => {
  const s = store.overview?.productUpdatedAt
  if (!s) return ''
  const d = new Date(s)
  return isNaN(d) ? '' : tr(' · 构建于 ', ' · Built on ') + d.toLocaleDateString('sv-SE')
}
</script>

<template>
  <div class="wb-page mg mg-stack">
    <header class="panel mg-row mg-brand">
      <img src="/runiu-desktop-orange.svg" width="56" height="56" :alt="tr('双角 R', 'R logo with two horns')">
      <span><strong>Runiu Antivirus</strong><small>{{ tr('版本 ', 'Version ') }}{{ store.overview?.productVersion || '—' }}{{ buildDate() }}</small></span>
    </header>
    <details class="panel" open>
      <summary>{{ tr('引擎与授权', 'Engines and licenses') }}<small v-if="comps.items.length">{{ comps.items.length }}{{ comps.items.length === 1 ? tr(' 个组件', ' component') : tr(' 个组件', ' components') }}</small></summary>
      <Empty v-if="comps.loading" :title="tr('加载中', 'Loading')" />
      <Empty v-else-if="comps.err" :title="tr('读取失败', 'Failed to load')" :body="comps.err" :retry-label="tr('重试', 'Retry')" @retry="load" />
      <Empty v-else-if="!comps.items.length" :title="tr('未读取到组件信息', 'No component information available')" />
      <article v-for="(c,i) in comps.items" :key="i" class="mg-row">
        <span><strong>{{ c.name }} · {{ c.version || '—' }}</strong>
          <small><span :class="{ 'mg-good': c.runtimeState === 'running', 'mg-bad': c.runtimeState === 'failed' }">{{ stateLabel[c.runtimeState] || c.runtimeState || tr('状态未知', 'Unknown state') }}</span> · {{ c.licenseName || tr('协议未注明', 'License not specified') }}</small></span>
        <button class="btn" @click="license(c)">{{ tr('查看授权', 'View license') }}</button>
      </article>
    </details>
  </div>
</template>
