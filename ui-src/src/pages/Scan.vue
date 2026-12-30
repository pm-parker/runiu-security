<script setup>
/* 2 · 扫描中心容器：按路由 param 切换 —— #scan 发起页（ScanLaunch） / #scan/<id> 任务详情页（ScanTask）。 */
import { computed } from 'vue'
import { useRoute, goto } from '../router.js'
import ScanLaunch from './ScanLaunch.vue'
import ScanTask from './ScanTask.vue'

const route = useRoute()
const taskId = computed(() => route.param || '')
/* 必须是 <script setup> 顶层绑定：模板 @back="back" 编译为 _ctx.back，只从 setupState 解析；
   放在 defineExpose 对象里时它只对父组件 ref 可见，emit('back') 会静默无效（结果弹窗/页头「扫描中心」回不去）。 */
function back() { goto('scan') }
defineExpose({
  /* 顶栏任务条「详情」：在发起页时（没有活动任务）滚到扫描方式入口；在任务页时聚焦进度区（由 ScanTask 自己实现）。 */
  focusTask() {
    const el = document.getElementById(taskId.value ? 'scan-task' : 'scan-commands')
    el?.scrollIntoView({ block: 'start' })
    el?.focus({ preventScroll: true })
  },
  back,
})
</script>

<template>
  <ScanTask v-if="taskId" :key="taskId" :id="taskId" @back="back" />
  <ScanLaunch v-else />
</template>
