<script setup>
import { computed, nextTick, reactive, ref } from 'vue'
import { pref } from '../preferences.js'

const checks = [
  { key: 'hints', name: '在首页底部显示建议', help: '关闭后，首页底部不再显示使用建议。' },
  { key: 'reduced', name: '减少界面动画', help: '减少页面切换和控件的动画效果。' },
  { key: 'expand', name: '宽屏时展开导航栏', help: '窗口足够宽时，在导航图标旁显示栏目名称。窄屏布局不变。' },
  { key: 'review', name: '更新后复查隔离文件', help: '此选项用于演示更新后重新判断隔离文件是否仍有风险。不会读取、恢复或删除任何文件。' }
]
const preview = reactive({ review: false, channel: '稳定版', proxy: '不使用代理', port: 8080 })
const folders = ['示例盘 / 设计素材', '示例盘 / 构建缓存', '示例盘 / 测试副本']
const excluded = ref([])
const available = computed(() => folders.filter(path => !excluded.value.includes(path)))
const folder = ref('')
const proxy = ref('')
const port = ref(8080)
const modal = ref(null)
const mode = ref('')
const help = ref(null)
const titles = { add: '添加扫描排除项', remove: '移除扫描排除项', proxy: '代理设置' }

async function open(kind, item) {
  mode.value = kind
  if (kind === 'help') help.value = item
  if (kind === 'add') folder.value = available.value[0]
  if (kind === 'remove') folder.value = item
  if (kind === 'proxy') {
    proxy.value = preview.proxy
    port.value = preview.port
  }
  await nextTick()
  modal.value.showModal()
}

function confirm() {
  if (mode.value === 'proxy') {
    preview.proxy = proxy.value
    if (proxy.value === '示例代理') preview.port = port.value
  } else if (mode.value === 'add' && available.value.includes(folder.value)) {
    excluded.value.push(folder.value)
  } else if (mode.value === 'remove') {
    excluded.value = excluded.value.filter(path => path !== folder.value)
  }
  modal.value.close()
}
</script>

<template>
  <div class="wb-page advanced" :class="{ compact: pref.density === 'compact' }">
    <details>
      <summary>扫描排除项<span class="note">预览{{ excluded.length ? ` · ${excluded.length} 项` : '' }}</span></summary>
      <div class="body exclusions">
        <p>这里只演示虚拟目录，未应用于真实扫描。实际排除目录可能导致威胁漏检。</p>
        <div aria-live="polite">
          <p v-if="!excluded.length" class="empty-list">暂无排除项</p>
          <div v-for="path in excluded" :key="path" class="entry">
            {{ path }}
            <button type="button" class="outline" :aria-label="`移除 ${path}`" @click="open('remove', path)">移除</button>
          </div>
        </div>
        <button type="button" class="outline" :disabled="!available.length" @click="open('add')">
          {{ available.length ? '添加示例目录' : '已添加全部示例目录' }}
        </button>
      </div>
    </details>

    <details open>
      <summary>高级设置</summary>
      <div class="body">
        <div v-for="item in checks" :key="item.key" class="check-row">
          <label>
            <input v-if="item.key === 'review'" v-model="preview.review" type="checkbox">
            <input v-else v-model="pref[item.key]" type="checkbox">
            <span>{{ item.name }}<span v-if="item.key === 'review'" class="note">预览</span></span>
          </label>
          <button class="info" type="button" aria-haspopup="dialog" :aria-label="`${item.name}的说明`" @click="open('help', item)">i</button>
        </div>
        <div class="fields">
          <label class="field">外观主题
            <select v-model="pref.theme">
              <option value="light">浅色</option><option value="dark">深色</option><option value="auto">跟随系统</option>
            </select>
          </label>
          <label class="field">界面密度
            <select v-model="pref.density">
              <option value="normal">标准</option><option value="compact">紧凑</option>
            </select>
          </label>
          <div class="field">
            <span>代理设置<span class="note">预览</span></span>
            <button class="outline" type="button" aria-haspopup="dialog" :aria-label="`代理设置预览，当前${preview.proxy}`" @click="open('proxy')">{{ preview.proxy }}…</button>
          </div>
          <label class="field">
            <span>更新通道<span class="note">预览</span></span>
            <select v-model="preview.channel"><option>稳定版</option><option>测试版</option><option>延迟更新版</option></select>
          </label>
        </div>
      </div>
    </details>

    <dialog ref="modal" aria-labelledby="advanced-title" aria-describedby="advanced-description">
      <form @submit.prevent="confirm">
        <h2 id="advanced-title">{{ mode === 'help' ? help.name : titles[mode] }}</h2>
        <p v-if="mode === 'help'" id="advanced-description">{{ help.help }}</p>
        <template v-else-if="mode === 'proxy'">
          <p id="advanced-description">仅供预览，不会连接代理或更改系统网络设置。</p>
          <label>连接方式<select v-model="proxy"><option>不使用代理</option><option>跟随系统</option><option>示例代理</option></select></label>
          <label v-if="proxy === '示例代理'">示例代理端口（proxy.example）
            <input v-model.number="port" type="number" min="1" max="65535" step="1" required>
          </label>
        </template>
        <template v-else>
          <p id="advanced-description">仅更改本页的预览列表，不影响真实扫描。实际排除目录可能导致威胁漏检。</p>
          <label v-if="mode === 'add'">选择虚拟目录
            <select v-model="folder" required><option v-for="path in available" :key="path">{{ path }}</option></select>
          </label>
          <p v-else>确定移除「{{ folder }}」吗？</p>
        </template>
        <footer>
          <button v-if="mode !== 'help'" type="button" class="outline" @click="modal.close()">取消</button>
          <button class="outline" type="submit">{{ ({ help: '知道了', add: '确认添加', remove: '确认移除', proxy: '确认预览' })[mode] }}</button>
        </footer>
      </form>
    </dialog>
  </div>
</template>

<style scoped>
.advanced { --inset:30px; --row:51px; --check:30px; min-width:0; font-size:14px; line-height:1.5; color:var(--ink); }
.advanced.compact { --row:42px; --check:26px; }
.advanced * { box-sizing:border-box; }
details { background:var(--panel); }
details + details { margin-top:10px; }
summary { display:flex; align-items:center; height:47px; padding:0 22px 0 var(--inset); font-weight:700; list-style:none; cursor:pointer; }
summary::-webkit-details-marker { display:none; }
summary::after { content:''; margin-left:auto; width:8px; height:8px; border:solid var(--muted); border-width:0 1.5px 1.5px 0; transform:translateY(-2px) rotate(45deg); }
details[open] summary::after { transform:translateY(2px) rotate(225deg); }
.body { margin:0 var(--inset); padding:11px 0 16px; border-top:1px solid var(--line); }
.advanced .note { margin-left:8px; font-size:12px; font-weight:400; color:var(--muted); white-space:nowrap; }
.advanced :is(button,select,input) { margin:0; font:inherit; color:inherit; cursor:pointer; }
.advanced :focus-visible { outline:2px solid var(--primary); outline-offset:3px; }
.check-row,.check-row label { display:flex; align-items:center; min-height:var(--check); }
.check-row label { gap:10px; cursor:pointer; }
.advanced input[type=checkbox] { appearance:none; flex:none; display:grid; place-content:center; width:18px; height:18px; padding:0; border:1px solid var(--muted); border-radius:1px; background:var(--panel); }
.advanced input:checked { background:var(--primary); border-color:var(--primary); }
input:checked::after { content:''; width:5px; height:10px; border:solid white; border-width:0 2px 2px 0; transform:translateY(-1px) rotate(45deg); }
.advanced .info { display:grid; place-items:center; flex:none; width:26px; height:26px; padding:0; border:none; background:none; color:var(--muted); font:bold 12px/1 Georgia,serif; position:relative; }
.info::before { content:''; position:absolute; inset:5px; border:1px solid currentColor; border-radius:50%; }
.advanced .info:hover { color:var(--primary); }
.fields { margin-top:9px; }
.field { display:grid; grid-template-columns:minmax(150px, 250px) minmax(130px, 285px); align-items:center; min-height:var(--row); }
.advanced :is(.outline,select,input[type=number]) { min-width:0; height:34px; border:1px solid var(--primary); border-radius:1px; padding:0 12px; background:var(--panel); }
.advanced select { width:100%; padding-right:6px; }
.advanced .outline { color:var(--primary); }
.advanced .outline:hover:not(:disabled),summary:hover { background:var(--hover); }
.advanced button:disabled { color:var(--muted); border-color:var(--line); cursor:default; }
.exclusions { display:grid; justify-items:start; gap:12px; padding-block:18px; }
.exclusions > div { width:100%; }
.empty-list { color:var(--muted); }
.entry { display:flex; align-items:center; justify-content:space-between; gap:8px; min-height:var(--row); border-bottom:1px solid var(--line); }
.entry button { flex:none; }
dialog { width:min(390px, calc(100% - 32px)); max-height:90dvh; margin:auto; padding:24px; color:var(--ink); background:var(--panel); border:1px solid var(--line); box-shadow:var(--shadow); }
dialog::backdrop { background:rgb(10 24 39 / 42%); }
dialog form { display:grid; gap:16px; }
.advanced dialog h2 { margin:0; font-size:16px; font-weight:700; }
.advanced p { margin:0; }
dialog label { display:grid; gap:6px; }
dialog footer { display:flex; gap:10px; justify-content:flex-end; }
dialog footer button { min-width:80px; }
@media (max-width:600px) {
  .advanced { --inset:16px; --check:40px; }
  .advanced.compact { --check:34px; }
  .field { grid-template-columns:minmax(0,1fr); gap:5px; margin-top:14px; }
  .compact .field { margin-top:9px; }
  .advanced .info { width:34px; height:34px; }
  .info::before { inset:9px; }
  .advanced :is(.outline,select,input[type=number]) { height:40px; }
}
</style>
