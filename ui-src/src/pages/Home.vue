<script setup>
/* 1 · 总览：健康判定（按下表取首个匹配）+ 上次扫描/下次计划折叠 + 三栏 */
import { ref, computed } from 'vue'
import { store, hasEngine, icon, fmt, MODE_LABEL, num, toast, startedScan, refreshActive } from '../core.js'
import { goto } from '../router.js'
import { post } from '../api.js'

const open = ref({ run: true, next: true })
const o = computed(() => store.overview)
const latest = computed(() => {
  const v = o.value
  if (!v?.latestScanId) return null
  return { mode: v.latestScanMode, state: v.latestScanState, at: v.latestScanFinishedAt, files: v.latestScanScannedFiles }
})
const next = computed(() => {
  const v = o.value
  if (!v?.nextScheduleId) return null
  return { mode: v.nextScheduleMode, at: v.nextRunAt, frequency: v.nextScheduleFrequency, weekday: v.nextScheduleWeekday }
})

/* 待处置威胁数：优先用服务端 openDetectionCount（overview 字段），没有则回退 0 */
const openDets = computed(() => num(o.value?.openDetectionCount ?? 0) && Number(o.value?.openDetectionCount || 0))

/* 健康判定：优先用服务端 health + healthReason，前端只负责文案与去向 */
const health = computed(() => {
  const v = o.value
  if (!v) return { tone: 'off', title: '状态未知', lead: '尚未取得防护状态。', copy: '', to: '', link: '' }
  const n = v.effectiveDirectoryCount
  // 引擎名单（卡巴斯基排首位，用户 m06438 ②）；启发式不是病毒引擎，不计入
  const names = [v.kaspersky && 'Kaspersky', v.clamav && 'ClamAV', v.yaraX && 'YARA-X'].filter(Boolean)
  const allOff = v.clamav === false && v.yaraX === false && !v.kaspersky
  switch (v.health) {
    case 'ok': return { tone: 'ok', title: `正在保护 ${n} 个共享目录`, lead: '目录中的新文件会在写入后自动检查。', copy: names.length > 1 ? `${names.join(' 与 ')} 已启用。` : `${names[0] || '启发式规则'} 已启用。`, to: '', link: '' }
    case 'off':
      if (allOff) return { tone: 'off', title: '扫描引擎已全部停用', lead: '新任务和目录新文件暂不接受病毒检测。', copy: '启用任一引擎即可恢复检测能力。', to: 'settings', link: '前往引擎设置' }
      // Older servers also used off for unavailable directories or engines.
    case 'warn':
      if (openDets.value > 0) return { tone: 'warn', title: `${openDets.value} 项威胁待处置`, lead: '检测到可疑文件，请到威胁记录查看待处置项。', copy: '', to: 'threats', link: '前往处置' }
      if (Array.isArray(v.availableEngines) && !v.availableEngines.length) return { tone: 'warn', title: '检测引擎不可用', lead: v.healthReason || '', copy: '', to: 'settings', link: '查看引擎设置' }
      return { tone: 'warn', title: '防护需要注意', lead: v.healthReason || '', copy: '', to: 'monitor', link: '管理目录防护' }
    default: return { tone: 'warn', title: '需要注意', lead: v.healthReason || '', copy: '', to: 'monitor', link: '管理目录防护' }
  }
})

function when(iso) {
  if (!iso) return '—'
  const d = new Date(iso), today = new Date()
  if (Number.isNaN(+d)) return '—'
  const hm = `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`
  if (d.toDateString() === today.toDateString()) return `今天 ${hm}`
  const t = new Date(today); t.setDate(t.getDate() + 1)
  return d.toDateString() === t.toDateString() ? `明天 ${hm}` : fmt(iso)
}
const sealGlyph = computed(() => {
  const t = health.value.tone
  const SEAL = {
    warn: '<path d="M12 6.2v7.1"/><circle cx="12" cy="17.1" r="1.05" fill="currentColor" stroke="none"/>',
    off: '<path d="M9 7.5v9m6-9v9"/>',
    ok: '<path d="m5.6 12.5 4.1 4 8.7-9"/>',
  }
  return SEAL[t] || SEAL.ok
})
const quickBusy = ref(false)
async function quick() {
  if (store.active) return goto('scan', String(store.active.id), {})
  if (!hasEngine.value) return goto('settings')
  quickBusy.value = true
  try {
    const r = await post('/scans', { mode: 'quick' })
    if (!r.ok) return toast(r.error.message || '启动失败')
    startedScan(r.data)
    await refreshActive()
    goto('scan', String(r.data.id), {})
  } finally { quickBusy.value = false }
}
</script>

<template>
  <section class="status-glass" :class="health.tone" aria-label="当前防护状态">
    <div class="status-main">
      <div class="status-device"><img class="fnos-monitor" src="/fnos-monitor.png" width="1024" height="708" alt="飞牛 NAS 显示器示意" draggable="false"></div>
      <div class="status-copy">
        <h1 class="health-heading"><span class="health-seal" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.7" stroke-linecap="round" stroke-linejoin="round" focusable="false" v-html="sealGlyph"></svg></span><span>{{ health.title }}</span></h1>
        <p>{{ health.lead }}</p>
        <p v-if="health.copy">{{ health.copy }}</p>
        <button v-if="health.link" type="button" class="recovery-link" @click="goto(health.to, health.to === 'threats' ? { status: 'open' } : {})">{{ health.link }} <svg class="icon" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m9 5 7 7-7 7"/></svg></button>
      </div>
    </div>
    <aside class="status-side" aria-label="扫描与排期">
      <section class="live-fold">
        <button type="button" class="fold-title" :aria-expanded="open.run" aria-controls="info-run" @click="open.run = !open.run"><span>上次扫描</span><svg class="icon" width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m5 9 7 7 7-7"/></svg></button>
        <div class="fold-content" id="info-run" :hidden="!open.run">
          <template v-if="latest">
            <div class="fold-line"><span>{{ MODE_LABEL[latest.mode] || '扫描' }}</span><strong>{{ when(latest.at) }}</strong></div>
            <div class="fold-line"><span>{{ latest.state === 'stopped' ? '已处理（已停止）' : '已检查文件' }}</span><strong>{{ num(latest.files) }} 个</strong></div>
          </template>
          <template v-else><div class="fold-line"><span>尚无扫描记录</span><strong>—</strong></div></template>
        </div>
      </section>
      <section class="live-fold">
        <button type="button" class="fold-title" :aria-expanded="open.next" aria-controls="info-next" @click="open.next = !open.next"><span>下次计划</span><svg class="icon" width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m5 9 7 7 7-7"/></svg></button>
        <div class="fold-content" id="info-next" :hidden="!open.next">
          <template v-if="next">
            <div class="fold-line"><span>{{ MODE_LABEL[next.mode] || '扫描' }}</span><strong>{{ when(next.at) }}</strong></div>
            <div class="fold-line"><span>执行周期</span><strong>{{ next.frequency === 'weekly' ? '每周' + ['日','一','二','三','四','五','六'][next.weekday] : '每日' }}</strong></div>
          </template>
          <template v-else><div class="fold-line"><span>暂无启用计划</span><strong>—</strong></div></template>
        </div>
      </section>
    </aside>
  </section>

  <div class="overview-columns">
    <section class="overview-col">
      <h2 class="overview-col-title">防护状态</h2>
      <button class="prop-row" type="button" @click="goto('monitor')"><span>目录自动防护</span><span class="status-value" :class="o?.effectiveDirectoryCount > 0 ? 'on' : 'off'"><svg v-if="o?.effectiveDirectoryCount > 0" class="icon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m4 12 5 5L20 6"/></svg><i v-else></i>{{ o?.effectiveDirectoryCount > 0 ? '已启用' : '未启用' }}</span></button>
      <button class="prop-row" type="button" @click="goto('settings')"><span>Kaspersky</span><span class="status-value" :class="o?.kaspersky ? 'on' : 'off'"><svg v-if="o?.kaspersky" class="icon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m4 12 5 5L20 6"/></svg><i v-else></i>{{ o?.kaspersky ? (o?.kasperskyReady ? '已启用' : '部署中') : '未启用' }}</span></button>
      <button v-if="o?.kasperskyCloud === true || o?.kasperskyCloud === false" class="prop-row prop-sub" type="button" @click="goto('settings')"><span>KSN 云引擎</span><span class="status-value" :class="o.kasperskyCloud ? 'on' : 'warn'"><svg v-if="o.kasperskyCloud" class="icon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m4 12 5 5L20 6"/></svg><i v-else></i>{{ o.kasperskyCloud ? '已连接' : '未连接' }}</span></button>
      <button class="prop-row" type="button" @click="goto('settings')"><span>ClamAV 引擎</span><span class="status-value" :class="o?.clamav ? 'on' : 'off'"><svg v-if="o?.clamav" class="icon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m4 12 5 5L20 6"/></svg><i v-else></i>{{ o?.clamav ? '已启用' : '未启用' }}</span></button>
      <button class="prop-row" type="button" @click="goto('settings')"><span>YARA-X 引擎</span><span class="status-value" :class="o?.yaraX ? 'on' : 'off'"><svg v-if="o?.yaraX" class="icon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m4 12 5 5L20 6"/></svg><i v-else></i>{{ o?.yaraX ? '已启用' : '未启用' }}</span></button>
    </section>
    <section class="overview-col">
      <h2 class="overview-col-title">版本信息</h2>
      <button class="prop-row version-row" type="button" @click="goto('about')"><span>产品版本</span><span>{{ o?.productVersion || '—' }}</span></button>
      <button class="prop-row version-row" type="button" @click="goto('updates')"><span>病毒库版本</span><span>{{ o?.definitionsVersion || '—' }}</span></button>
      <button class="prop-row version-row" type="button" @click="goto('updates')"><span>上次更新</span><span>{{ o?.definitionsUpdatedAt ? fmt(o.definitionsUpdatedAt) : '—' }}</span></button>
    </section>
    <section class="overview-col">
      <h2 class="overview-col-title">常用操作</h2>
      <button v-if="!hasEngine && !store.active" class="quick-row" type="button" @click="goto('settings')"><svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.55" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 7h4m5 0h7M4 17h9m5 0h2"/><circle cx="10.5" cy="7" r="2.5"/><circle cx="15.5" cy="17" r="2.5"/></svg><span>启用检测引擎</span><svg class="icon" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m9 5 7 7-7 7"/></svg></button>
      <button v-else class="quick-row" type="button" :disabled="quickBusy" @click="quick"><svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.55" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 9V5a2 2 0 0 1 2-2h4m6 0h4a2 2 0 0 1 2 2v4m0 6v4a2 2 0 0 1-2 2h-4m-6 0H5a2 2 0 0 1-2-2v-4M3 12h18"/></svg><span>{{ store.active ? '查看当前扫描' : '快速扫描' }}</span><svg class="icon" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m9 5 7 7-7 7"/></svg></button>
      <button class="quick-row" type="button" @click="goto('updates')"><svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.55" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20.5 8a9 9 0 0 0-15-3l-2.5 3m0-5v5h5m-4.5 8a9 9 0 0 0 15 3l2.5-3m0 5v-5h-5"/></svg><span>检查更新</span><svg class="icon" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m9 5 7 7-7 7"/></svg></button>
      <button class="quick-row" type="button" @click="goto('vault')"><svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.55" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="18" height="5" rx="1"/><path d="M5 8v12h14V8m-10 4h6"/></svg><span>打开隔离区</span><small>{{ num(store.quarantineCount) }} 个文件</small><svg class="icon" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m9 5 7 7-7 7"/></svg></button>
    </section>
  </div>
</template>
