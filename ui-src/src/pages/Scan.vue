<script setup>
/* 2 · 扫描中心容器：按路由 param 切换 —— #scan 发起页（ScanLaunch） / #scan/<id> 任务详情页（ScanTask）。 */
import { computed } from 'vue'
import { useRoute, goto } from '../router.js'
import ScanLaunch from './ScanLaunch.vue'
import ScanTask from './ScanTask.vue'

const route = useRoute()
const taskId = computed(() => route.param || '')
defineExpose({
  /* 顶栏任务条「详情」：在发起页时滚到当前任务区块；在任务页时聚焦进度区（由 ScanTask 自己实现）。 */
  focusTask() {
    const el = document.getElementById(taskId.value ? 'scan-task' : 'current-task')
    el?.scrollIntoView({ block: 'start' })
    el?.focus({ preventScroll: true })
  },
  back() { goto('scan') },
})
</script>

<template>
  <ScanTask v-if="taskId" :id="taskId" @back="back" />
  <ScanLaunch v-else />
</template>
