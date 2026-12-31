<script setup>
import { tr } from '../i18n/index.js'
/* 3 · 定时计划：列表 + 新建/编辑弹窗（草稿、校验失败留在表单）+ 启停/立即运行/删除 */
import { watch, ref, reactive, computed, onMounted } from 'vue'
import { store, hasEngine, fmt, fmtNext, MODE_LABEL, DOW, toast, confirm, onPoll, esc, useList } from '../core.js'
import { get, post, patch, del } from '../api.js'
import Ic from '../components/Ic.vue'
import Empty from '../components/Empty.vue'

const list = useList(() => get('/schedules'))   // U1：刷新失败保留列表、首载失败可重试、旧回包不覆盖新结果
const load = list.load
const tz = computed(() => store.overview?.timezone || 'Asia/Shanghai')
onMounted(load)
onPoll(() => { if (!store.active) load() })

/* 表单 */
const MODE_OPTS = [['quick', tr('快速扫描', 'Quick scan')], ['custom', tr('指定目录', 'Selected folder')], ['full', tr('全盘扫描', 'Full scan')]]
const FREQ_OPTS = [['daily', tr('每日', 'Daily')], ['weekly', tr('每周', 'Weekly')]]
const form = reactive({ open: false, id: '', name: '', mode: 'quick', dirId: '', dirLabel: '', frequency: 'daily', weekday: 1, time: '02:00', enabled: true, saving: false, err: '' })
function openNew() { Object.assign(form, { open: true, id: '', name: '', mode: 'quick', dirId: '', dirLabel: '', frequency: 'daily', weekday: 1, time: '02:00', enabled: true, saving: false, err: '' }) }
function openEdit(p) { Object.assign(form, { open: true, id: p.id, name: p.name, mode: p.mode, dirId: p.targetDirectoryId || '', dirLabel: p.displayPath || '', frequency: p.frequency, weekday: p.weekday ?? 1, time: p.time, enabled: p.enabled, saving: false, err: '' }) }
const needDir = computed(() => form.mode === 'custom')

/* 目录选择（嵌套在表单里；取消只返回草稿） */
const picker = reactive({ open: false, items: [], value: '', loading: false, err: '' })
async function openPicker() {
  Object.assign(picker, { open: true, items: [], value: form.dirId, loading: true, err: '' })
  const r = await get('/directories')
  picker.loading = false
  if (!r.ok) { picker.err = r.error.message; return }
  picker.items = r.data.items || []
}
function useDir() {
  const d = picker.items.find((x) => x.id === picker.value)
  if (!d) return
  form.dirId = d.id; form.dirLabel = d.displayPath
  picker.open = false
}

function validate() {
  const name = form.name.trim()
  if (!name || name.length > 50) return tr('计划名称需为 1–50 字', 'Enter a schedule name of 1–50 characters.')
  if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(form.time)) return tr('请输入有效时间（HH:mm）', 'Enter a valid time (HH:mm).')
  if (!Number.isInteger(form.weekday) || form.weekday < 0 || form.weekday > 6) return tr('请选择星期', 'Select a day of the week.')
  if (form.mode === 'custom' && !form.dirId) return tr('请选择扫描目录', 'Select a folder to scan.')
  return ''
}
async function save() {
  if (form.saving) return
  const err = validate()
  if (err) { form.err = err; return }
  form.saving = true; form.err = ''
  try {
    const body = { name: form.name.trim(), mode: form.mode, frequency: form.frequency, weekday: form.weekday, time: form.time, timezone: tz.value }
    if (form.mode === 'custom') body.targetDirectoryId = form.dirId
    const r = form.id ? await patch('/schedules/' + encodeURIComponent(form.id), body) : await post('/schedules', Object.assign({ enabled: true }, body))
    if (!r.ok) { form.err = r.error.message; return }
    toast(form.id ? tr('计划已更新', 'Schedule updated') : tr('计划已创建', 'Schedule created'))
    form.open = false   // 先关框再刷新列表：慢回包不拖住表单（避免用户重复点保存）
    await load()
  } finally { form.saving = false }
}
const busy = ref('')
async function perform(p, action) {
  if (busy.value) return
  busy.value = p.id
  try { await action() } finally { busy.value = '' }
}
async function toggle(p, v) {
  const r = await patch('/schedules/' + encodeURIComponent(p.id), { enabled: v })
  if (!r.ok) { toast(r.error.message); return }
  p.enabled = v; toast(v ? tr('计划已启用', 'Schedule enabled') : tr('计划已停用', 'Schedule disabled'))
  await load()
}
async function runNow(p) {
  const r = await post('/schedules/' + encodeURIComponent(p.id) + '/run')
  if (!r.ok) return toast(r.error.message)
  toast(tr('已按计划启动扫描', 'Scheduled scan started')); await load()
}
function remove(p) {
  confirm({
    title: tr('移除扫描计划？', 'Remove scan schedule?'), confirmLabel: tr('确认移除', 'Remove'), danger: true,
    body: tr(`将移除 <strong>${esc(p.name)}</strong>，已有记录不受影响。`, `Remove <strong>${esc(p.name)}</strong>? Existing records will be kept.`),
    onConfirm: async () => {
      // U2：按回执——失败留框显示原因，成功才关框
      const r = await del('/schedules/' + encodeURIComponent(p.id))
      if (!r.ok) { toast(r.error.message, 'danger'); return false }
      toast(tr('扫描计划已移除', 'Scan schedule removed'), 'success')
      await load()
    },
  })
}
function skipReason(reason) {
  const prefix = '以下目录不在飞牛授权给本应用的范围内：'
  if (reason?.startsWith(prefix)) return tr(prefix, 'Folder outside the access granted by fnOS: ') + reason.slice(prefix.length)
  switch (reason) {
    case '已有扫描在进行中': return tr('已有扫描在进行中', 'Another scan is running')
    case '病毒库/规则更新中，完成后再开始扫描': return tr('病毒库/规则更新中，完成后再开始扫描', 'Wait for definitions and rules to finish updating')
    case '未选择扫描目录': return tr('未选择扫描目录', 'No folder selected')
    case '没有可扫描的目录（未授权或存储卷未挂载）': return tr('没有可扫描的目录（未授权或存储卷未挂载）', 'No folders available (access not granted or volume not mounted)')
    case '引擎忙': return tr('引擎忙', 'Engine busy')
    default: return reason || tr('原因未知', 'Unknown reason')
  }
}
const scope = (p) => p.mode === 'custom' ? (p.displayPath || tr('指定目录', 'Selected folder')) : (p.mode === 'full' ? tr('授权数据卷', 'Authorized volumes') : tr('授权目录 · 可执行文件', 'Executables in authorized folders'))

/* 真 modal 同步：state 开合 → showModal()/close()（open 属性会挤占文档流） */
const plansFormDlg = ref(null)
watch(() => form.open, (v) => {
  const el = plansFormDlg.value
  if (!el) return
  if (v && !el.open) el.showModal()
  if (!v && el.open) el.close()
})

/* 真 modal 同步：state 开合 → showModal()/close()（open 属性会挤占文档流） */
const plansPickerDlg = ref(null)
watch(() => picker.open, (v) => {
  const el = plansPickerDlg.value
  if (!el) return
  if (v && !el.open) el.showModal()
  if (!v && el.open) el.close()
})
</script>

<template>
  <div class="wb-page mg mg-stack">
    <section class="panel">
      <header class="mg-row"><span><strong>{{ tr('扫描计划', 'Scan schedules') }} · {{ list.items.length }}</strong><small>{{ tr('设备时区', 'Device time zone:') }} {{ tz }}</small></span>
        <button class="btn primary" @click="openNew"><Ic k="plus" :n="15" />{{ tr('新增计划', 'New schedule') }}</button>
      </header>
      <div v-if="list.refreshFailed" class="mg-row mg-warn">{{ tr('刷新失败，显示上次数据：', 'Refresh failed. Showing previous data: ') }}{{ list.refreshFailed }}<button class="btn" @click="load">{{ tr('重试', 'Retry') }}</button></div>
      <Empty v-if="list.loading" :title="tr('加载中', 'Loading')" />
      <Empty v-else-if="list.err" :title="tr('加载失败', 'Could not load data')" :body="list.err" :retry-label="tr('重试', 'Retry')" @retry="load" />
      <Empty v-else-if="!list.items.length" :title="tr('暂无定时计划', 'No schedules yet')" :body="tr('新增计划，选择每日或每周自动扫描。', 'Create a schedule to scan automatically every day or week.')" />
      <article v-for="p in list.items" :key="p.id" class="mg-row mg-plan">
        <label><input type="checkbox" :checked="p.enabled" :disabled="!!busy" :aria-label="tr('启用 ', 'Enable ') + p.name" @click.prevent="perform(p, () => toggle(p, !p.enabled))">
          <span><strong>{{ p.name }}</strong><small>{{ MODE_LABEL[p.mode] }} · {{ scope(p) }}</small></span>
        </label>
        <div><strong>{{ p.frequency === 'weekly' ? tr('每', 'Every ') + DOW[p.weekday] : tr('每日', 'Daily') }} {{ p.time }}</strong>
          <small>{{ p.enabled ? tr('下次 ', 'Next: ') + fmtNext(p.nextRunAt) : tr('已暂停', 'Paused') }}</small>
          <small v-if="p.lastRun" :class="{ 'mg-warn': p.lastRun.outcome === 'skipped' }">{{ p.lastRun.outcome === 'skipped' ? tr('上次跳过：', 'Last run skipped: ') + skipReason(p.lastRun.reason) : tr('上次 ', 'Last: ') + fmt(p.lastRun.at) }}</small>
        </div>
        <div class="mg-actions">
          <button class="btn" :disabled="!!busy || !hasEngine || !!store.active" @click="perform(p, () => runNow(p))"><Ic k="play" :n="14" />{{ tr('立即运行', 'Run now') }}</button>
          <button class="btn quiet" :disabled="busy === p.id" @click="openEdit(p)">{{ tr('编辑', 'Edit') }}</button>
          <button class="btn quiet" :disabled="busy === p.id" @click="remove(p)">{{ tr('删除', 'Delete') }}</button>
        </div>
      </article>
    </section>
    <small>{{ tr('勾选启用定时执行。已有扫描任务或没有启用引擎时跳过本次。「立即运行」不改变排期。', 'Check a schedule to enable it. Scans are skipped if another scan is running or no engine is enabled. Run now does not change the schedule.') }}</small>

    <!-- 新建 / 编辑 -->
    <dialog class="dialog" ref="plansFormDlg" @cancel.prevent="!form.saving && (form.open = false)">
      <div class="dialog-head"><div><h2>{{ form.id ? tr('编辑计划', 'Edit schedule') : tr('新增计划', 'New schedule') }}</h2></div><button class="icon-btn" type="button" :aria-label="tr('关闭弹窗', 'Close dialog')" :disabled="form.saving" @click="form.open = false"><Ic k="x" /></button></div>
      <form id="ops-plan" class="mg-form dialog-body" @submit.prevent="save">
        <label class="field ops-field"><span>{{ tr('计划名称', 'Schedule name') }}</span><input :disabled="form.saving" v-model="form.name" maxlength="50" required :placeholder="tr('例如：共享目录夜间检查', 'e.g. Nightly shared folder scan')"></label>
        <label class="field ops-field"><span>{{ tr('扫描方式', 'Scan type') }}</span><select :disabled="form.saving" v-model="form.mode"><option v-for="[v, t] in MODE_OPTS" :key="v" :value="v">{{ t }}</option></select></label>
        <div class="ops-field" v-if="needDir">
          <span>{{ tr('扫描目录', 'Folder to scan') }}</span>
          <div class="mg-actions"><input class="mono" :value="form.dirLabel" readonly :placeholder="tr('未选择', 'None selected')" :required="needDir"><button type="button" class="btn" :disabled="form.saving" @click="openPicker"><Ic k="folder" :n="14" />{{ tr('选择目录', 'Choose folder') }}</button></div>
        </div>
        <label class="field ops-field"><span>{{ tr('执行周期', 'Frequency') }}</span><select :disabled="form.saving" v-model="form.frequency"><option v-for="[v, t] in FREQ_OPTS" :key="v" :value="v">{{ t }}</option></select></label>
        <label v-if="form.frequency === 'weekly'" class="field ops-field"><span>{{ tr('星期', 'Day of week') }}</span><select :disabled="form.saving" v-model.number="form.weekday"><option v-for="(d, i) in DOW" :key="i" :value="i">{{ tr('星期' + d.replace('周', ''), d) }}</option></select></label>
        <label class="field ops-field"><span>{{ tr('执行时间', 'Run time') }} · {{ tz }}</span><input :disabled="form.saving" v-model="form.time" type="time" required></label>
        <div v-if="form.err" class="ops-note adm-warn"><Ic k="alert" :n="16" /><span>{{ form.err }}</span></div>
      </form>
      <div class="dialog-footer"><button type="button" class="btn" :disabled="form.saving" @click="form.open = false">{{ tr('取消', 'Cancel') }}</button><button type="submit" form="ops-plan" class="btn primary" :disabled="form.saving">{{ form.saving ? tr('保存中…', 'Saving…') : tr('保存计划', 'Save schedule') }}</button></div>
    </dialog>

    <!-- 嵌套目录选择 -->
    <dialog class="dialog" ref="plansPickerDlg" @cancel.prevent="picker.open = false">
      <div class="dialog-head"><div><h2>{{ tr('选择计划目录', 'Choose a folder for this schedule') }}</h2></div><button class="icon-btn" type="button" :aria-label="tr('关闭弹窗', 'Close dialog')" @click="picker.open = false"><Ic k="x" /></button></div>
      <div class="dialog-body" :class="{ 'has-picker': !picker.loading && picker.items.length > 0 }">
        <p class="picker-intro">{{ tr('选择飞牛已授权给本应用的一个目录；取消不会改变表单。', 'Choose a folder this app can access in fnOS. Cancel to keep the form unchanged.') }}</p>
        <div v-if="picker.err" class="ops-note"><Ic k="alert" :n="16" /><span>{{ picker.err }}</span><button class="btn" @click="openPicker">{{ tr('重试', 'Retry') }}</button></div>
        <Empty v-else-if="picker.loading" :title="tr('加载中', 'Loading')" />
        <Empty v-else-if="!picker.items.length" :title="tr('没有可用目录', 'No folders available')" :body="tr('请先在飞牛应用设置中授权目录。', 'Grant folder access in fnOS app settings first.')" />
        <div v-else class="path-list">
          <label v-for="d in picker.items" :key="d.id" class="path-row" :class="{ selected: picker.value === d.id }">
            <input v-model="picker.value" type="radio" name="plan-dir" :value="d.id"><Ic k="folder" :n="14" /><span class="mono">{{ d.displayPath }}</span>
          </label>
        </div>
      </div>
      <div class="dialog-footer"><button type="button" class="btn" @click="picker.open = false">{{ tr('取消', 'Cancel') }}</button><button type="button" class="btn primary" :disabled="!picker.items.some(d => d.id === picker.value)" @click="useDir">{{ tr('使用此目录', 'Use this folder') }}</button></div>
    </dialog>
  </div>
</template>

<style scoped>
:lang(en).mg header, :lang(en).mg .dialog-footer { flex-wrap: wrap }
:lang(en).mg .mg-plan small { white-space: normal; overflow-wrap: anywhere }
:lang(en).mg .mg-form .mg-actions input { flex-basis: 10rem }
@media (max-width: 960px) {
  :lang(en).mg .mg-plan { grid-template-columns: repeat(2,minmax(0,1fr)) }
  :lang(en).mg .mg-plan .mg-actions { grid-column: 1 / -1 }
}
</style>
