<script setup>
import { tr } from '../i18n/index.js'
import { computed, nextTick, reactive, ref } from 'vue'
import { pref } from '../preferences.js'

const checks = [
  { key: 'hints', name: tr('在首页底部显示建议', 'Show tips at the bottom of Home'), help: tr('关闭后，首页底部不再显示使用建议。', 'Turn this off to hide usage tips at the bottom of Home.') },
  { key: 'reduced', name: tr('减少界面动画', 'Reduce motion'), help: tr('减少页面切换和控件的动画效果。', 'Reduce animations for page transitions and controls.') },
  { key: 'expand', name: tr('宽屏时展开导航栏', 'Expand navigation on wide screens'), help: tr('窗口足够宽时，在导航图标旁显示栏目名称。窄屏布局不变。', 'Show labels beside navigation icons when the window is wide enough. Narrow layouts are unchanged.') },
  { key: 'review', name: tr('更新后复查隔离文件', 'Recheck quarantined files after updates'), help: tr('此选项用于演示更新后重新判断隔离文件是否仍有风险。不会读取、恢复或删除任何文件。', 'This simulates checking whether quarantined files still pose a risk after an update. No files are read, restored or deleted.') }
]
const preview = reactive({ review: false, channel: tr('稳定版', 'Stable'), proxy: tr('不使用代理', 'No proxy'), port: 8080 })
const folders = [tr('示例盘 / 设计素材', 'Sample drive / Design assets'), tr('示例盘 / 构建缓存', 'Sample drive / Build cache'), tr('示例盘 / 测试副本', 'Sample drive / Test copies')]
const excluded = ref([])
const available = computed(() => folders.filter(path => !excluded.value.includes(path)))
const folder = ref('')
const proxy = ref('')
const port = ref(8080)
const modal = ref(null)
const mode = ref('')
const help = ref(null)
const titles = { add: tr('添加扫描排除项', 'Add scan exclusion'), remove: tr('移除扫描排除项', 'Remove scan exclusion'), proxy: tr('代理设置', 'Proxy settings') }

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
    if (proxy.value === tr('示例代理', 'Sample proxy')) preview.port = port.value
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
      <summary>{{ tr('扫描排除项', 'Scan exclusions') }}<span class="note">{{ tr('预览', 'Preview') }}{{ excluded.length ? ` · ${excluded.length}${tr(' 项', '')}` : '' }}</span></summary>
      <div class="body exclusions">
        <p>{{ tr('这里只演示虚拟目录，未应用于真实扫描。实际排除目录可能导致威胁漏检。', 'These virtual folders are for demonstration only. Real scans are unchanged. Excluding real folders can leave threats undetected.') }}</p>
        <div aria-live="polite">
          <p v-if="!excluded.length" class="empty-list">{{ tr('暂无排除项', 'No exclusions') }}</p>
          <div v-for="path in excluded" :key="path" class="entry">
            {{ path }}
            <button type="button" class="outline" :aria-label="`${tr('移除', 'Remove')} ${path}`" @click="open('remove', path)">{{ tr('移除', 'Remove') }}</button>
          </div>
        </div>
        <button type="button" class="outline" :disabled="!available.length" @click="open('add')">
          {{ available.length ? tr('添加示例目录', 'Add sample folder') : tr('已添加全部示例目录', 'All sample folders added') }}
        </button>
      </div>
    </details>

    <details open>
      <summary>{{ tr('高级设置', 'Advanced settings') }}</summary>
      <div class="body">
        <div v-for="item in checks" :key="item.key" class="check-row">
          <label>
            <input v-if="item.key === 'review'" v-model="preview.review" type="checkbox">
            <input v-else v-model="pref[item.key]" type="checkbox">
            <span>{{ item.name }}<span v-if="item.key === 'review'" class="note">{{ tr('预览', 'Preview') }}</span></span>
          </label>
          <button class="info" type="button" aria-haspopup="dialog" :aria-label="item.name + tr('的说明', ' help')" @click="open('help', item)">i</button>
        </div>
        <div class="fields">
          <label class="field">{{ tr('外观主题', 'Theme') }}
            <select v-model="pref.theme">
              <option value="light">{{ tr('浅色', 'Light') }}</option><option value="dark">{{ tr('深色', 'Dark') }}</option><option value="auto">{{ tr('跟随系统', 'Use system settings') }}</option>
            </select>
          </label>
          <label class="field">{{ tr('界面密度', 'Interface density') }}
            <select v-model="pref.density">
              <option value="normal">{{ tr('标准', 'Standard') }}</option><option value="compact">{{ tr('紧凑', 'Compact') }}</option>
            </select>
          </label>
          <div class="field">
            <span>{{ tr('代理设置', 'Proxy settings') }}<span class="note">{{ tr('预览', 'Preview') }}</span></span>
            <button class="outline" type="button" aria-haspopup="dialog" :aria-label="tr('代理设置预览，当前', 'Proxy settings preview, current setting: ') + preview.proxy" @click="open('proxy')">{{ preview.proxy }}…</button>
          </div>
          <label class="field">
            <span>{{ tr('更新通道', 'Update channel') }}<span class="note">{{ tr('预览', 'Preview') }}</span></span>
            <select v-model="preview.channel"><option>{{ tr('稳定版', 'Stable') }}</option><option>{{ tr('测试版', 'Beta') }}</option><option>{{ tr('延迟更新版', 'Deferred') }}</option></select>
          </label>
        </div>
      </div>
    </details>

    <dialog ref="modal" aria-labelledby="advanced-title" aria-describedby="advanced-description">
      <form @submit.prevent="confirm">
        <h2 id="advanced-title">{{ mode === 'help' ? help.name : titles[mode] }}</h2>
        <p v-if="mode === 'help'" id="advanced-description">{{ help.help }}</p>
        <template v-else-if="mode === 'proxy'">
          <p id="advanced-description">{{ tr('仅供预览，不会连接代理或更改系统网络设置。', 'Preview only. No proxy connection will be made and system network settings will not change.') }}</p>
          <label>{{ tr('连接方式', 'Connection type') }}<select v-model="proxy"><option>{{ tr('不使用代理', 'No proxy') }}</option><option>{{ tr('跟随系统', 'Use system settings') }}</option><option>{{ tr('示例代理', 'Sample proxy') }}</option></select></label>
          <label v-if="proxy === tr('示例代理', 'Sample proxy')">{{ tr('示例代理端口（proxy.example）', 'Sample proxy port (proxy.example)') }}
            <input v-model.number="port" type="number" min="1" max="65535" step="1" required>
          </label>
        </template>
        <template v-else>
          <p id="advanced-description">{{ tr('仅更改本页的预览列表，不影响真实扫描。实际排除目录可能导致威胁漏检。', 'Only the preview list on this page changes. Real scans are unaffected. Excluding real folders can leave threats undetected.') }}</p>
          <label v-if="mode === 'add'">{{ tr('选择虚拟目录', 'Choose a virtual folder') }}
            <select v-model="folder" required><option v-for="path in available" :key="path">{{ path }}</option></select>
          </label>
          <p v-else>{{ tr('确定移除「', 'Remove “') }}{{ folder }}{{ tr('」吗？', '”?') }}</p>
        </template>
        <footer>
          <button v-if="mode !== 'help'" type="button" class="outline" @click="modal.close()">{{ tr('取消', 'Cancel') }}</button>
          <button class="outline" type="submit">{{ ({ help: tr('知道了', 'Got it'), add: tr('确认添加', 'Add'), remove: tr('确认移除', 'Remove'), proxy: tr('确认预览', 'Apply preview') })[mode] }}</button>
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
