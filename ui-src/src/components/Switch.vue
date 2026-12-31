<script setup>
import { tr } from '../i18n/index.js'
/* 行内开关：role=switch，与原型 ops-toggle 一致（方块勾选样式）。v-model + @change */
const props = defineProps({ modelValue: Boolean, disabled: Boolean, label: String })
const emit = defineEmits(['update:modelValue', 'change'])
const on = () => !props.modelValue
const fire = (v) => { emit('update:modelValue', v); emit('change', v) }
</script>
<template>
  <button type="button" class="btn quiet ops-toggle" role="switch" :aria-checked="modelValue ? 'true' : 'false'" :aria-label="label" :disabled="disabled" @click="fire(on())"><i></i><span>{{ modelValue ? tr('已启用', 'Enabled') : tr('已停用', 'Disabled') }}</span></button>
</template>
