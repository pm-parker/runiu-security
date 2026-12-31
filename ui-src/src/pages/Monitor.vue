<script setup>
import { tr } from '../i18n/index.js'
/* 4 · 目录防护：全局开关 + 受保护目录表（生效状态按：全局关 → 目录停用 → 无引擎 → 防护中）+ 添加/移除 */
import { ref, reactive, computed, watch, onMounted } from 'vue'
import { enginesEnabled, toast, confirm, onPoll, esc, useList } from '../core.js'
import { get, post, patch, del } from '../api.js'
import Ic from '../components/Ic.vue'
import Badge from '../components/Badge.vue'
import Empty from '../components/Empty.vue'

const prot = ref({ enabled: false, loading: true, err: '' })
let generation = 0
const list = useList(async () => {
  const seq = ++generation
  const [p,w] = await Promise.all([get('/protection'), get('/watches')])
  if (seq === generation) {
    prot.value.loading = false
    prot.value.err = p.ok ? '' : p.error.message
    if (p.ok) prot.value.enabled = !!p.data.enabled
  }
  return w
})
const load = list.load
onMounted(load)
onMounted(loadKvrtStatus)
onPoll(() => { load(); loadKvrtStatus() })

const reasons = {
  directory_unavailable: tr('目录不可用', 'Folder unavailable'), watch_disabled: tr('目录已停用', 'Folder disabled'), protection_disabled: tr('全局已关闭', 'Globally disabled'),
  no_available_engine: tr('无可用引擎', 'No engine available'), watcher_failed: tr('监控服务异常', 'Monitor error'), watch_partial: tr('部分覆盖', 'Partial coverage'),
  watch_unregistered: tr('注册失败', 'Registration failed'), coverage_unknown: tr('覆盖待确认', 'Coverage unconfirmed'),
}
function blocked(w) {
  if (prot.value.err || list.refreshFailed) return tr('状态待刷新', 'Status out of date')
  if (!prot.value.enabled) return tr('全局已关闭', 'Globally disabled')
  if (!w.enabled) return tr('目录已停用', 'Folder disabled')
  if (w.available === false) return tr('目录不可用', 'Folder unavailable')
  if (w.effectiveReason && w.effectiveReason !== 'active') return reasons[w.effectiveReason] || w.effectiveReason
  if (w.effective === false || (!w.effective && w.effectiveReason !== 'active')) return tr('覆盖待确认', 'Coverage unconfirmed')
  return ''
}
const effectiveCount = computed(() => list.items.filter((w) => !blocked(w)).length)

/* 卡巴斯基落地补扫状态（PR-B）：KVRT 启动开销 ~15s，不能在 2s drain 里同步跑，由独立线程攒批异步补扫。
   只在Kaspersky开着时显示一行：队列 / 补扫中 / 上次结果 / 跳过的大目录 / 错误。 */
const kvrt = ref({ on: false, warn: false })
const kvrtLine = computed(() => {
  const k = kvrt.value
  if (!k.on) return ''
  if (k.error) return tr(`Kaspersky（KVRT）补扫出错：${k.error}`, `Kaspersky (KVRT) follow-up scan failed: ${k.error}`)
  if (k.running) return tr(`Kaspersky（KVRT）补扫中（${k.dirs || 0} 个目录）…`, `Kaspersky (KVRT) follow-up scan in progress (folders: ${k.dirs || 0})…`)
  const bits = []
  if (k.queued) bits.push(tr(`待补扫 ${k.queued} 个文件`, `Files queued: ${k.queued}`))
  if (k.skipped) bits.push(tr(`跳过 ${k.skipped} 个大目录（>${k.max} 个文件，请手动扫描）`, `Large folders skipped: ${k.skipped} (over ${k.max} files; scan manually)`))
  if (k.hits) bits.push(tr(`上次补扫检出 ${k.hits} 个`, `Last scan detections: ${k.hits}`))
  if (k.rounds) bits.push(tr(`已补扫 ${k.rounds} 轮`, `Scans completed: ${k.rounds}`))
  return bits.length ? tr(`Kaspersky（KVRT）落地补扫：${bits.join(' · ')}`, `Kaspersky (KVRT) follow-up scan: ${bits.join(' · ')}`) : tr('Kaspersky（KVRT）落地补扫：待命', 'Kaspersky (KVRT) follow-up scan: idle')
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
    await load()
  } finally { globalBusy.value = false }
}
const pending = ref('')
async function toggleWatch(w, v) {
  if (pending.value) return
  pending.value = w.id
  try {
    const r = await patch('/watches/' + encodeURIComponent(w.id), { enabled: v })
    if (!r.ok) return toast(r.error.message)
    await load()
  } finally { pending.value = '' }
}
function remove(w) {
  confirm({
    title: tr('移除防护目录？', 'Remove protected folder?'), confirmLabel: tr('确认移除', 'Remove'), danger: true,
    body: tr(`将停止防护 <strong class="mono">${esc(w.displayPath || '')}</strong>，目录授权与已有记录不受影响。`, `Stop protecting <strong class="mono">${esc(w.displayPath || '')}</strong>? Folder permissions and existing records will be kept.`),
    onConfirm: async () => {
      // U2：按回执——失败留框显示原因，成功才关框（_dlgConfirm 按 return 值决定）
      const r = await del('/watches/' + encodeURIComponent(w.id))
      if (!r.ok) { toast(r.error.message, 'danger'); return false }  // 留框
      toast(tr('已停止该目录的防护', 'Protection stopped for this folder'), 'success')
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
const alreadyWatched = (id) => list.items.some((w) => w.directoryId === id && w.enabled)
const adding = ref(false)
async function addDir() {
  if (adding.value) return
  const d = picker.items.find((x) => x.id === picker.value)
  if (!d) return
  if (alreadyWatched(d.id)) { picker.err = tr('该目录已在防护列表中', 'This folder is already protected.'); return }
  adding.value = true
  const r = await post('/watches', { directoryId: d.id, enabled: true })
  adding.value = false
  if (!r.ok) { picker.err = r.error.message; return }
  picker.open = false
  toast(tr('已启用目录配置', 'Folder configuration enabled'))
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
  <div class="wb-page mg mg-stack">
    <details open class="panel">
      <summary>{{ tr('目录防护', 'Folder protection') }}<small>{{ enginesEnabled.join(' + ') || tr('未启用检测引擎', 'No scan engine enabled') }}</small></summary>
      <div v-if="prot.err" class="mg-row mg-warn">{{ prot.err }}<button class="btn" @click="load">{{ tr('重试', 'Retry') }}</button></div>
      <div v-else class="mg-row mg-check">
        <label><input type="checkbox" :disabled="prot.loading || globalBusy" :checked="prot.enabled" @click.prevent="setGlobal(!prot.enabled)">
          <span><strong>{{ tr('自动检查新写入的文件', 'Automatically scan newly written files') }}</strong><small>{{ prot.loading ? tr('读取中…', 'Loading…') : prot.enabled ? tr('按下方目录配置执行，实际覆盖以服务状态为准。', 'The settings below apply. Check service status for actual coverage.') : tr('全局防护已关闭，目录配置保留。', 'Global protection is off. Folder settings are saved.') }}</small></span>
        </label>
      </div>
      <div v-if="kvrtLine" class="mg-row" :class="{ 'mg-warn': kvrt.warn }">{{ kvrtLine }}</div>
    </details>
    <section class="panel">
      <header class="mg-row"><span><strong>{{ tr('目录配置', 'Folder settings') }}</strong><small v-if="list.loadedAt">{{ tr(`已配置 ${list.items.length} 个`, `${list.items.length} configured`) }} · {{ prot.err || list.refreshFailed ? tr('状态待刷新', 'Status out of date') : tr('完整生效 ' + effectiveCount + ' 个', effectiveCount + ' fully protected') }}</small></span>
        <button class="btn primary" :disabled="list.loading || !!list.err" @click="openPicker"><Ic k="plus" :n="14" />{{ tr('添加目录', 'Add folder') }}</button></header>
      <div v-if="list.refreshFailed" class="mg-row mg-warn">{{ tr('刷新失败：', 'Refresh failed: ') }}{{ list.refreshFailed }}<button class="btn" @click="load">{{ tr('重试', 'Retry') }}</button></div>
      <Empty v-if="list.loading" :title="tr('加载中', 'Loading')" />
      <Empty v-else-if="list.err" :title="tr('加载失败', 'Could not load data')" :body="list.err" :retry-label="tr('重试', 'Retry')" @retry="load" />
      <Empty v-else-if="!list.items.length" :title="tr('尚未添加目录', 'No folders added')" :body="tr('请先在飞牛应用访问权限中授权，再选择添加目录。', 'Grant access in fnOS App Permissions, then select Add folder.')" />
      <article v-for="w in list.items" :key="w.id" class="mg-row mg-watch">
        <label><input type="checkbox" :checked="w.enabled" :disabled="!!pending || !prot.enabled || globalBusy || !!prot.err" @click.prevent="toggleWatch(w,!w.enabled)">
          <span><strong>{{ w.displayPath || w.directoryId }}</strong><small>{{ w.enabled ? tr('配置已启用', 'Enabled') : tr('配置已停用', 'Disabled') }}</small></span></label>
        <div class="mg-actions"><Badge :tone="blocked(w) ? 'neutral' : 'ok'">{{ blocked(w) || tr('防护中', 'Protected') }}</Badge>
          <button class="btn quiet" :disabled="pending === w.id || !w.enabled" @click="remove(w)"><Ic k="trash" :n="14" />{{ tr('移除', 'Remove') }}</button></div>
      </article>
    </section>
    <small>{{ tr('目录授权由飞牛管理。权限不足或卷已卸载时，请检查应用访问权限和存储状态。', 'fnOS manages folder permissions. If access is denied or a volume is unmounted, check app permissions and storage status.') }}</small>

    <dialog class="dialog" ref="monitorPickerDlg" @cancel.prevent="!adding && (picker.open = false)">
      <div class="dialog-head"><div><h2>{{ tr('添加受保护目录', 'Add a protected folder') }}</h2></div><button class="icon-btn" type="button" :aria-label="tr('关闭弹窗', 'Close dialog')" @click="!adding && (picker.open = false)"><Ic k="x" /></button></div>
      <div class="dialog-body" :class="{ 'has-picker': !picker.loading && picker.items.length > 0 }">
        <p class="picker-intro">{{ tr('选择已授权目录。已停用的目录可在此重新启用。', 'Choose an authorized folder. You can also re-enable disabled folders here.') }}</p>
        <div v-if="picker.err" class="ops-note"><Ic k="alert" :n="16" /><span>{{ picker.err }}</span><button class="btn" @click="openPicker">{{ tr('重试', 'Retry') }}</button></div>
        <Empty v-if="picker.loading" :title="tr('加载中', 'Loading')" />
        <Empty v-else-if="!picker.items.length && !picker.err" :title="tr('没有可用目录', 'No folders available')" :body="tr('请先在飞牛「应用中心 → Runiu Antivirus → 应用访问权限」授权目录。', 'Grant folder access in fnOS under App Center → Runiu Antivirus → App Permissions.')" />
        <div v-else class="path-list">
          <label v-for="d in picker.items" :key="d.id" class="path-row" :class="{ selected: picker.value === d.id }">
            <input v-model="picker.value" type="radio" :disabled="adding || alreadyWatched(d.id)" name="watch-dir" :value="d.id"><Ic k="folder" :n="14" /><span class="mono">{{ d.displayPath }}{{ alreadyWatched(d.id) ? tr('（已启用）', ' (enabled)') : '' }}</span>
          </label>
        </div>
      </div>
      <div class="dialog-footer"><button type="button" class="btn" @click="!adding && (picker.open = false)">{{ tr('取消', 'Cancel') }}</button><button type="button" class="btn primary" :disabled="adding || !picker.value || alreadyWatched(picker.value)" @click="addDir">{{ tr('添加目录', 'Add folder') }}</button></div>
    </dialog>
  </div>
</template>

<style scoped>
:lang(en).mg :is(header, summary, .mg-watch, .dialog-footer) { flex-wrap: wrap }
:lang(en).mg .mg-watch label { flex: 1 1 14rem }
:lang(en).mg :is(small, .mg-row) { white-space: normal; overflow-wrap: anywhere }
</style>
