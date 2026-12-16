<script setup>
// U1：首载失败时可带重试按钮
defineProps({ title: String, body: String, retryLabel: String })
defineEmits(['retry'])
</script>
<template><div class="empty"><span class="empty-icon">◈</span><strong>{{ title }}</strong><p v-if="body">{{ body }}</p><button v-if="retryLabel" type="button" class="btn" @click="$emit('retry')">{{ retryLabel }}</button></div></template>
