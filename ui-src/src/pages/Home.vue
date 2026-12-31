<script setup>
import { tr } from '../i18n/index.js'
import { ref, computed, onMounted } from 'vue'
import { store, hasEngine, fmt, num, MODE_LABEL, startedScan, toast, scanTerminal, bootstrap, fmtNext } from '../core.js'
import { get, post, fmtAgo } from '../api.js'
import { goto } from '../router.js'
import SkyGlyph from '../components/SkyGlyph.vue'
import Ic from '../components/Ic.vue'
import { pref } from '../preferences.js'
import './home-sky.css'

const o = computed(() => store.overview || {})
const active = computed(() => !scanTerminal(store.active) ? store.active : null)
const pending = computed(() => Number(o.value.openDetectionCount) || 0)
const blocked = computed(() => !hasEngine.value || o.value.authorization?.authorized === false)
const starting = ref(''), slide = ref(0), recent = ref(null)
const healthy = computed(() => !store.stale && !pending.value && o.value.health === 'ok' && !blocked.value)
const health = computed(() => {
  const v=o.value
  if(store.stale) return [tr('防护状态已过期', 'Protection status is out of date'),tr('重新连接', 'Reconnect'),'retry']
  if(pending.value) return [tr(`${num(pending.value)} 项威胁待处置`, `Threats to review: ${num(pending.value)}`),tr('前往处置', 'Review threats'),'threats']
  if(v.authorization?.authorized === false) return [tr('尚未授权共享目录', 'No shared folders authorized'),tr('查看详情', 'View details'),'monitor']
  if(!hasEngine.value || v.health==='off' && !v.availableEngines?.length) return [tr('没有可用的检测引擎', 'No scan engine available'),tr('检查设置', 'Check settings'),'settings']
  if(!v.protectionEnabled && v.protectionEnabled!==undefined) return [tr('目录防护已关闭', 'Folder protection is off'),tr('开启防护', 'Enable protection'),'monitor']
  if(!healthy.value) return [tr('目录防护需要检查', 'Folder protection needs attention'),tr('查看详情', 'View details'),'monitor']
  return [tr(`正在保护 ${num(v.effectiveDirectoryCount)} 个共享目录`, `Shared folders protected: ${num(v.effectiveDirectoryCount)}`),tr('详情', 'Details'),'monitor']
})
const healthTitle = computed(() => {
  const reason = o.value.healthReason || ''
  switch (reason) {
    case '尚未授权目录': return tr('尚未授权目录', 'No folders authorized')
    case '防护与引擎均已关闭': return tr('防护与引擎均已关闭', 'Protection and scan engines are off')
    case '没有可用引擎': return tr('没有可用引擎', 'No engine available')
    case '落地监控已关闭': return tr('落地监控已关闭', 'File monitoring is off')
    case '未取得监控目录的注册状态': return tr('未取得监控目录的注册状态', 'Folder monitoring registration status unavailable')
    case '监控未完整覆盖已启用目录': return tr('监控未完整覆盖已启用目录', 'Monitoring does not fully cover all enabled folders')
    case '防护正常': return tr('防护正常', 'Protection is working normally')
  }
  const threats = /^(d+) 项威胁待处置$/.exec(reason)
  if (threats) return tr(reason, 'Threats to review: ' + threats[1])
  const prefix = '落地监控未运行：'
  if (reason.startsWith(prefix)) {
    const detail = reason.slice(prefix.length)
    return tr(prefix, 'File monitoring is not running: ') + (detail === '请检查授权目录' ? tr('请检查授权目录', 'Check authorized folders') : detail)
  }
  return reason
})
const openHealth=()=>health.value[2]==='retry' ? bootstrap() : goto(health.value[2],pending.value?{status:'open'}:{})
const entries = [ ['quick',tr('快速扫描', 'Quick scan'),'quick'], ['full',tr('全盘扫描', 'Full scan'),'scan'], ['custom',tr('自定义扫描', 'Custom scan'),'custom'] ]
async function start(mode) {
  if (starting.value) return
  if (active.value) return goto('scan',String(active.value.id))
  if (blocked.value) return openHealth()
  if (mode==='custom') return goto('scan',{mode:'custom'})
  starting.value=mode
  try {
    const r=await post('/scans',{mode})
    if(!r.ok) return toast(r.error.message||tr('未能启动扫描', 'Could not start scan'),'danger')
    startedScan(r.data);goto('scan',String(r.data.id))
  } finally { starting.value='' }
}
const slides=computed(()=>{
  const v=o.value
  const last = v.latestScanId ? `${MODE_LABEL[v.latestScanMode]||tr('扫描', 'Scan')} · ${v.latestScanState==='stopped'?tr('已停止', 'Stopped'):v.latestScanState==='failed'?tr('失败', 'Failed'):tr(`已处理 ${num(v.latestScanScannedFiles)} 个文件`, `Files processed: ${num(v.latestScanScannedFiles)}`)} · ${fmtAgo(v.latestScanFinishedAt)}` : tr('还没有任务，选择一种扫描方式', 'No scans yet. Choose a scan type.')
  const next = v.nextScheduleId ? `${fmtNext(v.nextRunAt)} · ${MODE_LABEL[v.nextScheduleMode]||tr('扫描', 'Scan')}` : tr('设置定期扫描时间', 'Schedule regular scans')
  return [ [tr('上次扫描', 'Last scan'),last,()=>v.latestScanId?goto('scan',String(v.latestScanId)):goto('scan')], [tr('下次计划', 'Next scan'),next,()=>goto('plans')], [tr('安全提示', 'Security tip'),tr('查看检测记录，确认哪些文件需要处理', 'Review detections to see which files need attention.'),()=>goto('threats')]]
})
function updateNow(){store.updateFromHome=true;goto('updates')}
function themeName(k){return {light:tr('浅色', 'Light'),dark:tr('深色', 'Dark'),auto:tr('跟随系统', 'Use system theme')}[k]}
onMounted(async()=>{
  const r=await get('/activities?limit=200'); if(r.ok) recent.value=r.data?.items?.length??null
})
</script>
<template>
  <div class="sky-home">
    <h1 class="sr-only">{{ tr('安全总览', 'Security overview') }}</h1>
    <section class="home-tiles" :aria-label="tr('常用操作', 'Quick actions')">
      <div class="action-tile scan-and-clean" :class="{ 'is-scanning': !!active }">
        <button class="tile-hit" :aria-label="tr('扫描与清理', 'Scan & clean')" @click="active ? goto('scan',String(active.id)) : goto('scan')">
          <svg viewBox="0 0 88 88" class="tile-art" fill="none" stroke="currentColor" stroke-width="11" stroke-linecap="round" aria-hidden="true">
            <g v-if="active" class="lens-sweep">
              <!-- 扫描中：像人拿放大镜看报纸——文稿行打底，放大镜保持朝向逐行横扫，扫过处行变亮 -->
              <g class="doc-lines">
                <line x1="18" y1="26" x2="70" y2="26" stroke-width="6"/>
                <line x1="18" y1="42" x2="70" y2="42" stroke-width="6"/>
                <line x1="18" y1="58" x2="70" y2="58" stroke-width="6"/>
              </g>
              <g class="lens-move">
                <circle cx="36.5" cy="36.5" r="15.5" stroke-width="8"/>
                <path d="m48.5 48.5 10 10" stroke-width="8"/>
              </g>
            </g>
            <g v-else class="lens-spin">
              <circle cx="36.5" cy="36.5" r="27.4"/>
              <path d="m56.5 56.5 22.8 22.8"/>
            </g>
          </svg>
          <span class="tile-title">{{ tr('扫描与清理', 'Scan & clean') }}</span>
        </button>
        <div v-if="!active" class="tile-menu">
          <button v-for="[key,title,icon] in entries" :key="key" :disabled="!!starting" @click="start(key)"><SkyGlyph :name="icon" :size="18"/>{{ starting===key?tr('正在启动…', 'Starting…'):title }}</button>
        </div>
        <button v-else class="tile-sub live-shortcut" @click="goto('scan',String(active.id))">
          <span class="live-dot" aria-hidden="true"></span>{{ MODE_LABEL[active.mode] }} · {{ active.state==='paused'?tr('已暂停', 'Paused'): active.state==='stopping'?tr('正在停止', 'Stopping'):(active.progressPercent==null?tr('进行中', 'In progress'):Math.round(active.progressPercent)+'%') }}<br>{{ tr('查看任务', 'View scan') }}
        </button>
      </div>
      <button class="action-tile" @click="goto('vault')">
        <svg class="tile-art" viewBox="0 0 88 88" fill="none" stroke="currentColor" stroke-width="6" aria-hidden="true"><rect x="8" y="8" width="72" height="72" rx="1.5"/><circle cx="44" cy="44" r="12.5"/></svg>
        <span class="tile-title">{{ tr('隔离区', 'Quarantine') }}</span>
        <span class="tile-sub">{{ num(o.quarantineCount) }} {{ tr('个文件', Number(o.quarantineCount) === 1 ? 'file' : 'files') }}<br>{{ tr('已隔离', 'quarantined') }}</span>
      </button>
      <button class="action-tile" @click="goto('logs')">
        <svg class="tile-art tile-log" viewBox="0 0 88 88" fill="none" stroke="currentColor" stroke-width="8.5" stroke-linecap="round" aria-hidden="true"><path d="M10 10h68M10 27h68M10 44h68M10 61h68M10 78h47"/></svg>
        <span class="tile-title">{{ tr('日志', 'Logs') }}</span>
        <span class="tile-sub">{{ recent===null?tr('查看', 'View'):tr(`最近 ${num(recent)} 条`, `Last ${num(recent)}`) }}<br>{{ tr('活动记录', recent === null ? 'activity log' : recent === 1 ? 'event' : 'events') }}</span>
      </button>
      <button class="action-tile" @click="goto('settings')">
        <svg class="tile-art tile-gear" viewBox="0 0 88 88" fill="currentColor" aria-hidden="true">
          <path fill-rule="evenodd" d="M39 10q-1-4 5-4t6 4q1 7 8 8 4 1 8-3 3-3 7 1t1 7q-6 6-2 12 2 4 7 4 4 0 4 6 0 5-5 6-6 1-8 7-1 5 3 9 3 3-1 7t-8 0q-5-5-11-1-3 1-4 6-1 4-6 4-6 0-6-4-1-7-8-8-4 0-8 3-3 3-7-1t0-8q5-5 1-11-2-4-7-4-4 0-4-6t5-6q7-1 8-8 0-4-3-8-3-3 1-7t8 0q5 5 11 1 4-2 5-6ZM55 44a11.4 11.4 0 1 1-22.8 0A11.4 11.4 0 1 1 55 44Z"/>
        </svg>
        <span class="tile-title">{{ tr('设置', 'Settings') }}</span>
        <span class="tile-sub">{{ tr('安全与防护设置', 'Security settings') }}<template v-if="typeof o.kasperskyCloud === 'boolean'"><br>{{ tr('KSN 网络', 'KSN ') }}{{ o.kasperskyCloud ? tr('可达', 'online') : tr('不可达', 'offline') }}</template></span>
      </button>
    </section>
    <div class="home-status">
      <div class="status-pair">
        <span class="home-health" :class="{warning:!healthy}" :title="healthTitle"><Ic :k="healthy ? 'shield':'alert'" :n="18"/>{{ health[0] }}</span>
        <button class="sky-link recovery-link" @click="openHealth">{{health[1]}}</button>
      </div>
      <div class="status-pair">
        <span class="updated"><SkyGlyph name="sync" :size="17"/>{{ tr('上次更新：', 'Last update: ') }}<span :title="fmt(o.definitionsUpdatedAt)">{{ o.definitionsUpdatedAt ? fmtAgo(o.definitionsUpdatedAt) : tr('尚未更新', 'Never') }}</span></span>
        <button class="sky-link" @click="updateNow">{{ tr('立即更新', 'Update now') }}</button>
      </div>
    </div>
    <div class="home-divider"><span>Runiu Antivirus {{ o.productVersion ? 'v'+o.productVersion : '' }}&ensp;·&ensp;<button class="sky-link" @click="goto('about')">{{ tr('关于', 'About') }}</button></span></div>
    <footer class="home-floor">
      <div v-if="pref.hints" class="home-tip" aria-live="polite"><span>{{slides[slide][0]}}</span><button class="sky-link" @click="slides[slide][2]()">{{slides[slide][1]}}</button></div>
      <div v-if="pref.hints" class="tip-nav"><button :title="tr('上一条', 'Previous tip')" :aria-label="tr('上一条', 'Previous tip')" @click="slide=(slide+slides.length-1)%slides.length"><SkyGlyph name="back" :size="16"/></button><button :title="tr('下一条', 'Next tip')" :aria-label="tr('下一条', 'Next tip')" @click="slide=(slide+1)%slides.length"><SkyGlyph name="next" :size="16"/></button></div>
      <div class="home-themes" role="group" :aria-label="tr('外观', 'Appearance')"><span>{{ tr('外观', 'Appearance') }}</span>
        <button v-for="[k,i] in [['light','sun'],['dark','moon'],['auto','auto']]" :key="k" :aria-label="themeName(k)" :title="themeName(k)" :aria-pressed="pref.theme===k" @click="pref.theme=k"><SkyGlyph :name="i" :size="16"/></button>
      </div>
    </footer>
  </div>
</template>
