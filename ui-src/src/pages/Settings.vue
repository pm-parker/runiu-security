<script setup>
/* 7 · 设置：草稿模式（输入只改草稿 → 保存才生效；与其它页「即改即生效」不同，此页按规格用保存按钮）
   4.1：《多引擎整合方案》P0 — 第三方签名库（SaneSecurity）逐库开关 + 预估内存 + PUA 开关 */
import { ref, reactive, computed, watch, onMounted } from 'vue'
import { toast, confirm, store } from '../core.js'
import { get, put } from '../api.js'
import Ic from '../components/Ic.vue'

const saved = ref({ clamav: true, yaraX: true, maxFileMiB: 100, clamavIdleMinutes: 15, thirdPartySigs: [], detectPUA: true })
const draft = reactive({ clamav: true, yaraX: true, maxFileMiB: 100, clamavIdleMinutes: 15, thirdPartySigs: [], detectPUA: true })
const loading = ref(true), err = ref(''), saving = ref(false)
const catalog = ref([])          // [{id,label,file,category,size_kb,sigs,mem_mb,default}] 来自 /api/status av.thirdparty.catalog
const installed = ref([])        // [{id,installed,sigs,updated}] 已落盘状态
const loadDraft = () => Object.assign(draft, saved.value, { thirdPartySigs: [...saved.value.thirdPartySigs] })
function accept(data, before) {
  for (const key of Object.keys(saved.value)) {
    const v = key === 'thirdPartySigs' ? [...(data[key] || [])] : data[key]
    saved.value[key] = v
    if (Object.is(draft[key], before[key]) || (key === 'thirdPartySigs' && JSON.stringify(draft[key]) === JSON.stringify(before[key]))) draft[key] = Array.isArray(v) ? [...v] : v
  }
}
const sig = (d) => JSON.stringify([d.clamav, d.yaraX, Number(d.maxFileMiB), Number(d.clamavIdleMinutes), [...d.thirdPartySigs].sort(), d.detectPUA])
const dirty = computed(() => sig(draft) !== sig(saved.value))
async function load() {
  const before = JSON.parse(JSON.stringify({ ...draft }))
  const r = await get('/settings')
  loading.value = false
  if (!r.ok) { err.value = r.error.message; return }
  accept(r.data, before)
  err.value = ''
}
/* 第三方库目录：/api/status 的 av.thirdparty（已有轮询，直接读 store）；store 未就绪时退回默认不显示 */
const tp = computed(() => store.status?.av?.thirdparty || null)
const memTotal = computed(() => catalog.value.filter(c => draft.thirdPartySigs.includes(c.id)).reduce((s, c) => s + (c.mem_mb || 0), 0))
/* 目录与已安装状态都来自 /api/status av.thirdparty（轮询已覆盖，不另发请求） */
watch(tp, (v) => { if (v?.catalog) catalog.value = v.catalog; if (v?.installed) installed.value = v.installed }, { immediate: true })
const installedStatus = (id) => installed.value.find(i => i.id === id)
onMounted(() => { load() })
const bothOff = computed(() => !draft.clamav && !draft.yaraX)
function discard() { loadDraft(); toast('已还原为保存的设置') }
async function doSave(confirmDisableAll) {
  const before = JSON.parse(JSON.stringify({ ...draft }))
  saving.value = true
  try {
    const r = await put('/settings', { clamav: draft.clamav, yaraX: draft.yaraX, maxFileMiB: Number(draft.maxFileMiB), clamavIdleMinutes: Number(draft.clamavIdleMinutes),
      thirdPartySigs: [...draft.thirdPartySigs], detectPUA: draft.detectPUA, confirmDisableAll })
    if (!r.ok) { toast(r.error.message, 'danger'); return false }  // U2：确认框内失败留框
    accept(r.data, before)
    toast('设置已保存' + (r.data.thirdPartySigs?.length !== undefined ? '。新增的第三方库将在下次病毒库更新时下载' : ''))
  } finally { saving.value = false }
}
function save() {
  if (saving.value || loading.value) return
  if (!dirty.value) return toast('设置未改变')
  const n1 = Number(draft.maxFileMiB), n2 = Number(draft.clamavIdleMinutes)
  if (!Number.isInteger(n1) || n1 < 1 || n1 > 4096) return toast('单文件上限需为 1–4096 的整数')
  if (!Number.isInteger(n2) || n2 < 0 || n2 > 1440) return toast('空闲回收需为 0–1440 的整数')
  if (bothOff.value) {
    confirm({
      title: '关闭全部检测引擎？', confirmLabel: '确认无引擎运行', danger: true,
      body: '<div class="ops-note adm-warn"><span>新扫描无法启动，目录检测将停用。正在运行的任务继续使用启动时的配置。历史威胁记录和隔离文件不受影响。</span></div>',
      onConfirm: () => doSave(true),
    })
  } else doSave(false)
}
function toggleSig(id) {
  const i = draft.thirdPartySigs.indexOf(id)
  if (i >= 0) draft.thirdPartySigs.splice(i, 1)
  else draft.thirdPartySigs.push(id)
}
</script>

<template>
  <div class="wb-page adm-page">
    <div class="page-heading"><div><h1>设置</h1><p>配置检测引擎与资源限制。更改仅在保存后生效。</p></div></div>
    <div v-if="err" class="ops-note"><Ic k="alert" :n="16" /><span>{{ err }}</span></div>
    <form id="adm-settings" class="adm-stack" @submit.prevent="save">
      <section class="panel adm-panel">
        <div class="panel-head"><div><h2>检测引擎</h2><p>引擎可独立启停；进行中的扫描沿用启动时配置，新任务使用保存后的设置。</p></div></div>
        <label class="adm-line"><span><strong>ClamAV</strong><small>基于病毒特征库检测已知威胁。</small></span><input class="adm-switch" type="checkbox" role="switch" v-model="draft.clamav" :disabled="loading || saving"></label>
        <label class="adm-line"><span><strong>YARA-X</strong><small>使用规则匹配可疑文件。</small></span><input class="adm-switch" type="checkbox" role="switch" v-model="draft.yaraX" :disabled="loading || saving"></label>
        <div v-if="bothOff" class="ops-note adm-warn"><Ic k="alert" :n="16" /><span>两个引擎均已关闭。保存后将进入无引擎模式，新扫描无法启动，目录检测将停用。</span></div>
      </section>

      <section v-if="draft.clamav" class="panel adm-panel">
        <div class="panel-head">
          <div><h2>ClamAV 第三方签名库</h2><p>免费、免账号（SaneSecurity）。只访问 ftp.swin.edu.au，更新随病毒库一起进行；第三方库命中记为「可疑」，不单独定恶意。</p></div>
          <span v-if="memTotal" class="adm-tag">预估内存 +{{ memTotal }} MB</span>
        </div>
        <div v-if="tp?.catalog?.length" class="adm-sigs">
          <label v-for="c in tp.catalog" :key="c.id" class="adm-line adm-sig" :class="{ off: !draft.clamav }">
            <input type="checkbox" :checked="draft.thirdPartySigs.includes(c.id)" :disabled="loading || saving" @change="toggleSig(c.id)">
            <span><strong>{{ c.label }}</strong>
              <small>{{ c.sigs ? `${c.sigs.toLocaleString('zh-CN')} 条签名 · 约 ${c.size_kb >= 1024 ? (c.size_kb / 1024).toFixed(1) + ' MB' : c.size_kb + ' KB'}` : '体积很小' }}
                <template v-if="c.mem_mb"> · 内存 +{{ c.mem_mb }} MB</template>
                <template v-if="installedStatus(c.id)?.installed"> · <em class="ok">已安装 {{ installedStatus(c.id).sigs.toLocaleString('zh-CN') }} 条</em></template>
                <template v-else-if="draft.thirdPartySigs.includes(c.id)"> · <em>保存后下次更新下载</em></template>
              </small>
            </span>
          </label>
        </div>
        <div v-else class="ops-note"><Ic k="alert" :n="16" /><span>第三方库目录尚未加载（引擎状态同步中），保存其它设置不受影响。</span></div>
        <label class="adm-line adm-line-last"><span><strong>检测潜在有害程序（PUA）</strong><small>打包器/远程工具等「不是病毒但常被滥用」的程序记为「可疑」；已排除安装包、Java 等误报多的类别。</small></span><input class="adm-switch" type="checkbox" role="switch" v-model="draft.detectPUA" :disabled="loading || saving || !draft.clamav"></label>
      </section>

      <section class="panel adm-panel">
        <div class="panel-head"><div><h2>资源限制</h2><p>按 NAS 负载调整扫描范围和引擎驻留时间。</p></div></div>
        <label class="adm-line"><span><strong>单文件扫描上限</strong><small>允许 1–4096 MiB 的整数，超过上限的文件将跳过。</small></span><span class="adm-number"><input type="number" :disabled="loading || saving" required step="1" min="1" max="4096" v-model.number="draft.maxFileMiB"><span>MiB</span></span></label>
        <label class="adm-line"><span><strong>ClamAV 空闲回收</strong><small>允许 0–1440 分钟的整数；0 表示不自动回收。</small></span><span class="adm-number"><input type="number" :disabled="loading || saving" required step="1" min="0" max="1440" v-model.number="draft.clamavIdleMinutes"><span>分钟</span></span></label>
      </section>
      <div class="adm-footer">
        <span id="adm-dirty" role="status">{{ dirty ? '有未保存的更改' : '与已保存设置一致' }}</span>
        <div class="adm-buttons"><button type="button" class="btn quiet" :disabled="saving || loading" @click="discard">放弃更改</button><button type="submit" class="btn primary" :disabled="saving || loading"><Ic k="check" :n="16" />{{ saving ? '保存中…' : '保存设置' }}</button></div>
      </div>
    </form>
  </div>
</template>
