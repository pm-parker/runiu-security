<script setup>
/* 4 · 目录防护：全局开关 + 受保护目录表（生效状态按：全局关 → 目录停用 → 无引擎 → 防护中）+ 添加/移除 */
import { ref, reactive, computed, watch, onMounted } from 'vue'
import { enginesEnabled, toast, confirm, onPoll, esc, useList } from '../core.js'
import { get, post, patch, del } from '../api.js'
import Ic from '../components/Ic.vue'
import Badge from '../components/Badge.vue'
import Empty from '../components/Empty.vue'
import Switch from '../components/Switch.vue'

const prot = ref({ enabled: true, loading: true })
const list = useList(async () => {           // U1：watches 列表走 useList；protection 开关单独维护
  const [, w] = await Promise.all([get('/protection').then((p) => { prot.value.loading = false; if (p.ok) prot.value.enabled = !!p.data.enabled; return p }), get('/watches')])
  return w
})
const load = list.load
onMounted(load)
onMounted(loadKvrtStatus)
onPoll(() => { load(); loadKvrtStatus() })

function blocked(w) {
  if (!prot.value.enabled) return '全局防护已关闭'
  if (!w.enabled) return '目录防护已停用'
  if (!enginesEnabled.value.length) return '未启用检测引擎'
  if (w.available === false) return '目录不可用'
  return ''
}
const effectiveCount = computed(() => list.items.filter((w) => !blocked(w)).length)

/* 卡巴斯基落地补扫状态（PR-B）：KVRT 启动开销 ~15s，不能在 2s drain 里同步跑，由独立线程攒批异步补扫。
   只在Kaspersky开着时显示一行：队列 / 补扫中 / 上次结果 / 跳过的大目录 / 错误。 */
const kvrt = ref({ on: false, warn: false })
const kvrtLine = computed(() => {
  const k = kvrt.value
  if (!k.on) return ''
  if (k.error) return `Kaspersky补扫出错：${k.error}`
  if (k.running) return `Kaspersky补扫中（${k.dirs || 0} 个目录）…`
  const bits = []
  if (k.queued) bits.push(`待补扫 ${k.queued} 个文件`)
  if (k.skipped) bits.push(`跳过 ${k.skipped} 个大目录（>${k.max} 个文件，请手动扫描）`)
  if (k.hits) bits.push(`上次补扫检出 ${k.hits} 个`)
  if (k.rounds) bits.push(`已补扫 ${k.rounds} 轮`)
  return bits.length ? `Kaspersky落地补扫：${bits.join(' · ')}` : 'Kaspersky落地补扫：待命'
})
async function loadKvrtStatus() {
  const r = await get('/status')
  if (!r.ok || !r.data || !r.data.watch) return
  const k = r.data.watch.kvrt || {}
  kvrt.value = { on: !!(r.data.settings && r.data.settings.engine_kvrt), warn: !!(k.last_error || k.last_skipped),
    error: k.last_error || '', running: !!k.running, dirs: k.last_dirs || 0, queued: k.queued || 0, skipped: k.last_skipped || 0,
    hits: k.last_hits || 0, rounds: k.rounds || 0, max: k.max_dir || 500 }
}
const globalBusy = ref(false)
async function setGlobal(v) {
  globalBusy.value = true
  try {
    const r = await patch('/protection', { enabled: v })
    if (!r.ok) { toast(r.error.message); return }
    prot.value.enabled = v
  } finally { globalBusy.value = false }
}
async function toggleWatch(w, v) {
  const r = await patch('/watches/' + encodeURIComponent(w.id), { enabled: v })
  if (!r.ok) { toast(r.error.message); return }
  w.enabled = v
}
function remove(w) {
  confirm({
    title: '移除防护目录？', confirmLabel: '确认移除', danger: true,
    body: `将移除 <strong class="mono">${esc(w.displayPath || '')}</strong>，已有记录不受影响。`,
    onConfirm: async () => {
      // U2：按回执——失败留框显示原因，成功才关框（_dlgConfirm 按 return 值决定）
      const r = await del('/watches/' + encodeURIComponent(w.id))
      if (!r.ok) { toast(r.error.message, 'danger'); return false }  // 留框
      toast('防护目录已移除', 'success')
      await load()
    },
  })
}
const picker = reactive({ open: false, items: [], value: '', loading: false, err: '' })
async function openPicker() {
  Object.assign(picker, { open: true, items: [], value: '', loading: true, err: '' })
  const r = await get('/directories')
  picker.loading = false
  if (!r.ok) { picker.err = r.error.message; return }
  picker.items = r.data.items || []
}
const alreadyWatched = (id) => list.items.some((w) => w.directoryId === id)
const adding = ref(false)
async function addDir() {
  if (adding.value) return
  const d = picker.items.find((x) => x.id === picker.value)
  if (!d) return
  if (alreadyWatched(d.id)) { picker.err = '该目录已在防护列表中'; return }
  adding.value = true
  const r = await post('/watches', { directoryId: d.id, enabled: true })
  adding.value = false
  if (!r.ok) { picker.err = r.error.message; return }
  picker.open = false
  toast('已添加防护目录')
  await load()
}

/* 真 modal 同步：state 开合 → showModal()/close()（open 属性会挤占文档流） */
const monitorPickerDlg = ref(null)
watch(() => picker.open, (v) => {
  const el = monitorPickerDlg.value
  if (!el) return
  if (v && !el.open) el.showModal()
  if (!v && el.open) el.close()
})
</script>

<template>
  <div class="wb-page ops-page is-fixscroll">
    <div class="page-heading"><div><h1>目录防护</h1><p>管理受保护目录，新文件写入后自动检查。</p></div>
      <div class="heading-actions"><button type="button" class="btn primary" @click="openPicker"><Ic k="plus" :n="16" />添加目录</button></div></div>

    <section class="panel ops-banner">
      <span class="ops-icon"><Ic k="shield" :n="24" /></span>
      <div><h2>全局目录防护</h2><p>{{ effectiveCount }} 个目录防护中 · {{ enginesEnabled.join(' + ') || '未启用检测引擎' }}</p>
        <p v-if="kvrtLine" class="ops-sub" :class="{ warn: kvrt.warn }">{{ kvrtLine }}</p></div>
      <Switch :model-value="prot.enabled" label="全局目录防护" :disabled="globalBusy" @change="setGlobal" />
    </section>

    <section class="panel ops-panel">
      <div class="panel-head"><div><h2>受保护目录</h2><p>已添加 {{ list.items.length }} 个目录</p></div></div>
      <div v-if="list.refreshFailed" class="ops-note adm-warn"><Ic k="alert" :n="16" /><span>刷新失败：{{ list.refreshFailed }}。已保留上次数据。</span><button type="button" class="btn quiet" @click="load">重试</button></div>
      <Empty v-if="list.loading" title="加载中" />
      <Empty v-else-if="list.err" title="加载失败" :body="list.err" retry-label="重试" @retry="load" />
      <Empty v-else-if="!list.items.length" title="尚未添加目录" body="目录授权在飞牛「应用中心 → Runiu Antivirus → 应用访问权限」中设置；授权后在这里启用防护。" />
      <div v-else class="table-wrap ops-fixscroll"><table class="ops-table"><thead><tr><th>目录路径</th><th>生效状态</th><th>目录开关</th><th>操作</th></tr></thead>
        <tbody><tr v-for="w in list.items" :key="w.id">
          <td><div class="ops-dir"><Ic k="folder" :n="16" /><strong class="mono">{{ w.displayPath || w.directoryId }}</strong></div><small v-if="w.effectiveReason && w.effectiveReason !== 'active'">{{ w.effectiveReason }}</small></td>
          <td><Badge :tone="blocked(w) ? 'neutral' : 'ok'">{{ blocked(w) || '防护中' }}</Badge></td>
          <td><Switch :model-value="w.enabled" :label="w.displayPath" :disabled="!prot.enabled" @change="(v) => toggleWatch(w, v)" /></td>
          <td><button type="button" class="btn quiet" @click="remove(w)"><Ic k="trash" :n="14" />移除</button></td>
        </tr></tbody></table></div>
    </section>
    <div class="ops-note"><Ic k="info" :n="16" /><span>目录授权由飞牛管理：要新增监控目录，请先在飞牛应用设置中授权，再在这里添加。卷卸载或权限不足会显示为「目录不可用」。</span></div>

    <dialog class="dialog" ref="monitorPickerDlg" @cancel.prevent="!adding && (picker.open = false)">
      <div class="dialog-head"><div><h2>添加受保护目录</h2></div><button class="icon-btn" type="button" aria-label="关闭弹窗" @click="!adding && (picker.open = false)"><Ic k="x" /></button></div>
      <div class="dialog-body" :class="{ 'has-picker': !picker.loading && picker.items.length > 0 }">
        <p class="picker-intro">选择飞牛已授权给本应用的一个目录。</p>
        <div v-if="picker.err" class="ops-note"><Ic k="alert" :n="16" /><span>{{ picker.err }}</span></div>
        <Empty v-if="picker.loading" title="加载中" />
        <Empty v-else-if="!picker.items.length" title="没有可用目录" body="请先在飞牛「应用中心 → Runiu Antivirus → 应用访问权限」授权目录。" />
        <div v-else class="path-list">
          <label v-for="d in picker.items" :key="d.id" class="path-row" :class="{ selected: picker.value === d.id }">
            <input v-model="picker.value" type="radio" :disabled="adding || alreadyWatched(d.id)" name="watch-dir" :value="d.id"><Ic k="folder" :n="14" /><span class="mono">{{ d.displayPath }}{{ alreadyWatched(d.id) ? '（已添加）' : '' }}</span>
          </label>
        </div>
      </div>
      <div class="dialog-footer"><button type="button" class="btn" @click="!adding && (picker.open = false)">取消</button><button type="button" class="btn primary" :disabled="adding || !picker.value || alreadyWatched(picker.value)" @click="addDir">添加目录</button></div>
    </dialog>
  </div>
</template>
