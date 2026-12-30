<script setup>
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
  if(store.stale) return ['防护状态已过期','重新连接','retry']
  if(pending.value) return [`${num(pending.value)} 项威胁待处置`,'前往处置','threats']
  if(v.authorization?.authorized === false) return ['尚未授权共享目录','查看详情','monitor']
  if(!hasEngine.value || v.health==='off' && !v.availableEngines?.length) return ['没有可用的检测引擎','检查设置','settings']
  if(!v.protectionEnabled && v.protectionEnabled!==undefined) return ['目录防护已关闭','开启防护','monitor']
  if(!healthy.value) return ['目录防护需要检查','查看详情','monitor']
  return [`正在保护 ${num(v.effectiveDirectoryCount)} 个共享目录`,'详情','monitor']
})
const openHealth=()=>health.value[2]==='retry' ? bootstrap() : goto(health.value[2],pending.value?{status:'open'}:{})
const entries = [ ['quick','快速扫描','quick'], ['full','全盘扫描','scan'], ['custom','自定义扫描','custom'] ]
async function start(mode) {
  if (starting.value) return
  if (active.value) return goto('scan',String(active.value.id))
  if (blocked.value) return openHealth()
  if (mode==='custom') return goto('scan',{mode:'custom'})
  starting.value=mode
  try {
    const r=await post('/scans',{mode})
    if(!r.ok) return toast(r.error.message||'未能启动扫描','danger')
    startedScan(r.data);goto('scan',String(r.data.id))
  } finally { starting.value='' }
}
const slides=computed(()=>{
  const v=o.value
  const last = v.latestScanId ? `${MODE_LABEL[v.latestScanMode]||'扫描'} · ${v.latestScanState==='stopped'?'已停止':v.latestScanState==='failed'?'失败':`已处理 ${num(v.latestScanScannedFiles)} 个文件`} · ${fmtAgo(v.latestScanFinishedAt)}` : '还没有任务，选择一种扫描方式'
  const next = v.nextScheduleId ? `${fmtNext(v.nextRunAt)} · ${MODE_LABEL[v.nextScheduleMode]||'扫描'}` : '设置定期扫描时间'
  return [ ['上次扫描',last,()=>v.latestScanId?goto('scan',String(v.latestScanId)):goto('scan')], ['下次计划',next,()=>goto('plans')], ['安全提示','查看检测记录，确认哪些文件需要处理',()=>goto('threats')]]
})
function updateNow(){store.updateFromHome=true;goto('updates')}
function themeName(k){return {light:'浅色',dark:'深色',auto:'跟随系统'}[k]}
onMounted(async()=>{
  const r=await get('/activities?limit=200'); if(r.ok) recent.value=r.data?.items?.length??null
})
</script>
<template>
  <div class="sky-home">
    <h1 class="sr-only">安全总览</h1>
    <section class="home-tiles" aria-label="常用操作">
      <div class="action-tile scan-and-clean" :class="{ 'is-scanning': !!active }">
        <button class="tile-hit" aria-label="扫描与清理" @click="active ? goto('scan',String(active.id)) : goto('scan')">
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
          <span class="tile-title">扫描与清理</span>
        </button>
        <div v-if="!active" class="tile-menu">
          <button v-for="[key,title,icon] in entries" :key="key" :disabled="!!starting" @click="start(key)"><SkyGlyph :name="icon" :size="18"/>{{ starting===key?'正在启动…':title }}</button>
        </div>
        <button v-else class="tile-sub live-shortcut" @click="goto('scan',String(active.id))">
          <span class="live-dot" aria-hidden="true"></span>{{ MODE_LABEL[active.mode] }} · {{ active.state==='paused'?'已暂停': active.state==='stopping'?'正在停止':(active.progressPercent==null?'进行中':Math.round(active.progressPercent)+'%') }}<br>查看任务
        </button>
      </div>
      <button class="action-tile" @click="goto('vault')">
        <svg class="tile-art" viewBox="0 0 88 88" fill="none" stroke="currentColor" stroke-width="6" aria-hidden="true"><rect x="8" y="8" width="72" height="72" rx="1.5"/><circle cx="44" cy="44" r="12.5"/></svg>
        <span class="tile-title">隔离区</span>
        <span class="tile-sub">{{ num(o.quarantineCount) }} 个文件<br>已隔离</span>
      </button>
      <button class="action-tile" @click="goto('logs')">
        <svg class="tile-art tile-log" viewBox="0 0 88 88" fill="none" stroke="currentColor" stroke-width="8.5" stroke-linecap="round" aria-hidden="true"><path d="M10 10h68M10 27h68M10 44h68M10 61h68M10 78h47"/></svg>
        <span class="tile-title">日志</span>
        <span class="tile-sub">{{ recent===null?'查看':`最近 ${num(recent)} 条` }}<br>活动记录</span>
      </button>
      <button class="action-tile" @click="goto('settings')">
        <svg class="tile-art tile-gear" viewBox="0 0 88 88" fill="currentColor" aria-hidden="true">
          <path fill-rule="evenodd" d="M39 10q-1-4 5-4t6 4q1 7 8 8 4 1 8-3 3-3 7 1t1 7q-6 6-2 12 2 4 7 4 4 0 4 6 0 5-5 6-6 1-8 7-1 5 3 9 3 3-1 7t-8 0q-5-5-11-1-3 1-4 6-1 4-6 4-6 0-6-4-1-7-8-8-4 0-8 3-3 3-7-1t0-8q5-5 1-11-2-4-7-4-4 0-4-6t5-6q7-1 8-8 0-4-3-8-3-3 1-7t8 0q5 5 11 1 4-2 5-6ZM55 44a11.4 11.4 0 1 1-22.8 0A11.4 11.4 0 1 1 55 44Z"/>
        </svg>
        <span class="tile-title">设置</span>
        <span class="tile-sub">安全与防护设置<template v-if="typeof o.kasperskyCloud === 'boolean'"><br>KSN 网络{{ o.kasperskyCloud ? '可达' : '不可达' }}</template></span>
      </button>
    </section>
    <div class="home-status">
      <div class="status-pair">
        <span class="home-health" :class="{warning:!healthy}" :title="o.healthReason || ''"><Ic :k="healthy ? 'shield':'alert'" :n="18"/>{{ health[0] }}</span>
        <button class="sky-link recovery-link" @click="openHealth">{{health[1]}}</button>
      </div>
      <div class="status-pair">
        <span class="updated"><SkyGlyph name="sync" :size="17"/>上次更新：<span :title="fmt(o.definitionsUpdatedAt)">{{ o.definitionsUpdatedAt ? fmtAgo(o.definitionsUpdatedAt) : '尚未更新' }}</span></span>
        <button class="sky-link" @click="updateNow">立即更新</button>
      </div>
    </div>
    <div class="home-divider"><span>Runiu Antivirus {{ o.productVersion ? 'v'+o.productVersion : '' }}&ensp;·&ensp;<button class="sky-link" @click="goto('about')">关于</button></span></div>
    <footer class="home-floor">
      <div v-if="pref.hints" class="home-tip" aria-live="polite"><span>{{slides[slide][0]}}</span><button class="sky-link" @click="slides[slide][2]()">{{slides[slide][1]}}</button></div>
      <div v-if="pref.hints" class="tip-nav"><button title="上一条" aria-label="上一条" @click="slide=(slide+slides.length-1)%slides.length"><SkyGlyph name="back" :size="16"/></button><button title="下一条" aria-label="下一条" @click="slide=(slide+1)%slides.length"><SkyGlyph name="next" :size="16"/></button></div>
      <div class="home-themes" role="group" aria-label="外观"><span>外观</span>
        <button v-for="[k,i] in [['light','sun'],['dark','moon'],['auto','auto']]" :key="k" :aria-label="themeName(k)" :title="themeName(k)" :aria-pressed="pref.theme===k" @click="pref.theme=k"><SkyGlyph :name="i" :size="16"/></button>
      </div>
    </footer>
  </div>
</template>
