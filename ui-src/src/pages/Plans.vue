<script setup>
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
const MODE_OPTS = [['quick', '快速扫描'], ['custom', '指定目录'], ['full', '全盘扫描']]
const FREQ_OPTS = [['daily', '每日'], ['weekly', '每周']]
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
  if (!name || name.length > 50) return '计划名称需为 1–50 字'
  if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(form.time)) return '请输入有效时间（HH:mm）'
  if (!Number.isInteger(form.weekday) || form.weekday < 0 || form.weekday > 6) return '请选择星期'
  if (form.mode === 'custom' && !form.dirId) return '请选择扫描目录'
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
    toast(form.id ? '计划已更新' : '计划已创建')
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
  p.enabled = v; toast(v ? '计划已启用' : '计划已停用')
  await load()
}
async function runNow(p) {
  const r = await post('/schedules/' + encodeURIComponent(p.id) + '/run')
  if (!r.ok) return toast(r.error.message)
  toast('已按计划启动扫描'); await load()
}
function remove(p) {
  confirm({
    title: '移除扫描计划？', confirmLabel: '确认移除', danger: true,
    body: `将移除 <strong>${esc(p.name)}</strong>，已有记录不受影响。`,
    onConfirm: async () => {
      // U2：按回执——失败留框显示原因，成功才关框
      const r = await del('/schedules/' + encodeURIComponent(p.id))
      if (!r.ok) { toast(r.error.message, 'danger'); return false }
      toast('扫描计划已移除', 'success')
      await load()
    },
  })
}
const scope = (p) => p.mode === 'custom' ? (p.displayPath || '指定目录') : (p.mode === 'full' ? '授权数据卷' : '授权目录 · 可执行文件')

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
      <header class="mg-row"><span><strong>扫描计划 · {{ list.items.length }}</strong><small>设备时区 {{ tz }}</small></span>
        <button class="btn primary" @click="openNew"><Ic k="plus" :n="15" />新增计划</button>
      </header>
      <div v-if="list.refreshFailed" class="mg-row mg-warn">刷新失败，显示上次数据：{{ list.refreshFailed }}<button class="btn" @click="load">重试</button></div>
      <Empty v-if="list.loading" title="加载中" />
      <Empty v-else-if="list.err" title="加载失败" :body="list.err" retry-label="重试" @retry="load" />
      <Empty v-else-if="!list.items.length" title="暂无定时计划" body="新增计划，选择每日或每周自动扫描。" />
      <article v-for="p in list.items" :key="p.id" class="mg-row mg-plan">
        <label><input type="checkbox" :checked="p.enabled" :disabled="!!busy" :aria-label="'启用 ' + p.name" @click.prevent="perform(p, () => toggle(p, !p.enabled))">
          <span><strong>{{ p.name }}</strong><small>{{ MODE_LABEL[p.mode] }} · {{ scope(p) }}</small></span>
        </label>
        <div><strong>{{ p.frequency === 'weekly' ? '每' + DOW[p.weekday] : '每日' }} {{ p.time }}</strong>
          <small>{{ p.enabled ? '下次 ' + fmtNext(p.nextRunAt) : '已暂停' }}</small>
          <small v-if="p.lastRun" :class="{ 'mg-warn': p.lastRun.outcome === 'skipped' }">{{ p.lastRun.outcome === 'skipped' ? '上次跳过：' + p.lastRun.reason : '上次 ' + fmt(p.lastRun.at) }}</small>
        </div>
        <div class="mg-actions">
          <button class="btn" :disabled="!!busy || !hasEngine || !!store.active" @click="perform(p, () => runNow(p))"><Ic k="play" :n="14" />立即运行</button>
          <button class="btn quiet" :disabled="busy === p.id" @click="openEdit(p)">编辑</button>
          <button class="btn quiet" :disabled="busy === p.id" @click="remove(p)">删除</button>
        </div>
      </article>
    </section>
    <small>勾选启用定时执行。已有扫描任务或没有启用引擎时跳过本次。「立即运行」不改变排期。</small>

    <!-- 新建 / 编辑 -->
    <dialog class="dialog" ref="plansFormDlg" @cancel.prevent="!form.saving && (form.open = false)">
      <div class="dialog-head"><div><h2>{{ form.id ? '编辑计划' : '新增计划' }}</h2></div><button class="icon-btn" type="button" aria-label="关闭弹窗" :disabled="form.saving" @click="form.open = false"><Ic k="x" /></button></div>
      <form id="ops-plan" class="mg-form dialog-body" @submit.prevent="save">
        <label class="field ops-field"><span>计划名称</span><input :disabled="form.saving" v-model="form.name" maxlength="50" required placeholder="例如：共享目录夜间检查"></label>
        <label class="field ops-field"><span>扫描方式</span><select :disabled="form.saving" v-model="form.mode"><option v-for="[v, t] in MODE_OPTS" :key="v" :value="v">{{ t }}</option></select></label>
        <div class="ops-field" v-if="needDir">
          <span>扫描目录</span>
          <div class="mg-actions"><input class="mono" :value="form.dirLabel" readonly placeholder="未选择" :required="needDir"><button type="button" class="btn" :disabled="form.saving" @click="openPicker"><Ic k="folder" :n="14" />选择目录</button></div>
        </div>
        <label class="field ops-field"><span>执行周期</span><select :disabled="form.saving" v-model="form.frequency"><option v-for="[v, t] in FREQ_OPTS" :key="v" :value="v">{{ t }}</option></select></label>
        <label v-if="form.frequency === 'weekly'" class="field ops-field"><span>星期</span><select :disabled="form.saving" v-model.number="form.weekday"><option v-for="(d, i) in DOW" :key="i" :value="i">星期{{ d.replace('周', '') }}</option></select></label>
        <label class="field ops-field"><span>执行时间 · {{ tz }}</span><input :disabled="form.saving" v-model="form.time" type="time" required></label>
        <div v-if="form.err" class="ops-note adm-warn"><Ic k="alert" :n="16" /><span>{{ form.err }}</span></div>
      </form>
      <div class="dialog-footer"><button type="button" class="btn" :disabled="form.saving" @click="form.open = false">取消</button><button type="submit" form="ops-plan" class="btn primary" :disabled="form.saving">{{ form.saving ? '保存中…' : '保存计划' }}</button></div>
    </dialog>

    <!-- 嵌套目录选择 -->
    <dialog class="dialog" ref="plansPickerDlg" @cancel.prevent="picker.open = false">
      <div class="dialog-head"><div><h2>选择计划目录</h2></div><button class="icon-btn" type="button" aria-label="关闭弹窗" @click="picker.open = false"><Ic k="x" /></button></div>
      <div class="dialog-body" :class="{ 'has-picker': !picker.loading && picker.items.length > 0 }">
        <p class="picker-intro">选择飞牛已授权给本应用的一个目录；取消不会改变表单。</p>
        <div v-if="picker.err" class="ops-note"><Ic k="alert" :n="16" /><span>{{ picker.err }}</span><button class="btn" @click="openPicker">重试</button></div>
        <Empty v-else-if="picker.loading" title="加载中" />
        <Empty v-else-if="!picker.items.length" title="没有可用目录" body="请先在飞牛应用设置中授权目录。" />
        <div v-else class="path-list">
          <label v-for="d in picker.items" :key="d.id" class="path-row" :class="{ selected: picker.value === d.id }">
            <input v-model="picker.value" type="radio" name="plan-dir" :value="d.id"><Ic k="folder" :n="14" /><span class="mono">{{ d.displayPath }}</span>
          </label>
        </div>
      </div>
      <div class="dialog-footer"><button type="button" class="btn" @click="picker.open = false">取消</button><button type="button" class="btn primary" :disabled="!picker.items.some(d => d.id === picker.value)" @click="useDir">使用此目录</button></div>
    </dialog>
  </div>
</template>
