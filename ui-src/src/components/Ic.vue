<script setup>
/* 通用小组件：图标（SVG 静态串，不含用户数据）、徽章 */
import { computed } from 'vue'
import { icon } from '../core.js'
const props = defineProps({ k: String, n: { type: [Number, String], default: 16 } })
const html = computed(() => icon(props.k, Number(props.n) || 16))
</script>
<template><span class="ic" v-html="html"></span></template>
