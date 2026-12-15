<script setup>
defineProps({ title: String, body: String })
</script>
<template><div class="empty"><span class="empty-icon">◈</span><strong>{{ title }}</strong><p v-if="body">{{ body }}</p></div></template>
