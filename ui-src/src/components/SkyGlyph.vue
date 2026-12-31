<script setup>
// 线框（默认）与实心（variant="solid"）两套同几何图标。实心版用于主导航：晴蓝 --primary 填充 + 挖空细节，
// 与首页磁贴 / 顶栏 wordmark 同色系；暗色主题由 .sky-rail 把 currentColor 切到 --blueLine。
defineProps({name:String,size:{type:Number,default:22},variant:{type:String,default:'line'}})
</script>
<template>
  <svg v-if="variant==='solid'" class="sky-glyph sky-glyph-solid" :width="size" :height="size" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
    <path v-if="name==='home'" fill-rule="evenodd" d="M11.3 2.6a1.1 1.1 0 0 1 1.4 0l9.2 7.4a1.1 1.1 0 0 1-1.4 1.7l-1-0.8V20a1.5 1.5 0 0 1-1.5 1.5h-4V15h-4v6.5H5A1.5 1.5 0 0 1 3.5 20v-9.1l-1 .8a1.1 1.1 0 0 1-1.4-1.7Z"/>
    <path v-else-if="name==='scan'" fill-rule="evenodd" d="M10 2a8 8 0 1 0 4.9 14.3l5.4 5.4a1.3 1.3 0 0 0 1.8-1.8l-5.4-5.4A8 8 0 0 0 10 2Zm0 2.6a5.4 5.4 0 1 1 0 10.8 5.4 5.4 0 0 1 0-10.8Z"/>
    <path v-else-if="name==='vault'" fill-rule="evenodd" d="M4.5 2.5h15a2 2 0 0 1 2 2v15a2 2 0 0 1-2 2h-15a2 2 0 0 1-2-2v-15a2 2 0 0 1 2-2Zm1.5 4v11h12v-11H6Zm6 2.2a3.3 3.3 0 1 1 0 6.6 3.3 3.3 0 0 1 0-6.6Z"/>
    <path v-else-if="name==='logs'" d="M2.5 4.3h19v2.2h-19zM2.5 8.2h19v2.2h-19zM2.5 12h19v2.2h-19zM2.5 15.8h19V18h-19zM2.5 19.7h13v1.9h-13z"/>
    <path v-else-if="name==='settings'" fill-rule="evenodd" d="m10 2-.5 2.7-2 1-2.6-1.2L2.5 8l2 2.1V14l-2 2 2.4 3.5 2.6-1.2 2 1 .5 2.7h4l.5-2.7 2-1 2.6 1.2 2.4-3.5-2-2v-3.9l2-2.1-2.4-3.5-2.6 1.2-2-1L14 2Zm2 6.5a3.5 3.5 0 1 1 0 7 3.5 3.5 0 0 1 0-7Z"/>
    <path v-else-if="name==='help'" fill-rule="evenodd" d="M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20Zm.1 4.4c-2 0-3.4 1.2-3.7 3.1a1.1 1.1 0 0 0 2.2.4c.1-.9.6-1.4 1.5-1.4.8 0 1.4.5 1.4 1.2 0 .6-.3 1-1.3 1.7-1 .8-1.5 1.6-1.5 2.9v.3a1.1 1.1 0 0 0 2.2 0c0-.7.3-1.1 1.2-1.8 1.1-.8 1.7-1.7 1.7-3 0-2-1.5-3.4-3.7-3.4Zm-.1 10.3a1.3 1.3 0 1 0 0 2.6 1.3 1.3 0 0 0 0-2.6Z"/>
    <path v-else-if="name==='message'" fill-rule="evenodd" d="M2.5 3.5h15A1.5 1.5 0 0 1 19 5v8.5a1.5 1.5 0 0 1-1.5 1.5H9.6l-4 3a.8.8 0 0 1-1.3-.7V15H2.5A1.5 1.5 0 0 1 1 13.5V5a1.5 1.5 0 0 1 1.5-1.5Zm4 4.2a1.1 1.1 0 1 0 0 2.2 1.1 1.1 0 0 0 0-2.2Zm3.5 0a1.1 1.1 0 1 0 0 2.2 1.1 1.1 0 0 0 0-2.2Zm3.5 0a1.1 1.1 0 1 0 0 2.2 1.1 1.1 0 0 0 0-2.2Z"/><path d="M21.5 8.5a1 1 0 0 0-1 1V18h-2.2a1 1 0 0 0-.6.2l-2.7 2 .1-1.2a1 1 0 0 0-1-1h-1.3v-2h2.3a1.5 1.5 0 0 1 1.5 1.5v.1l.6-.4V17h.4v-6.5h-2.5V8.5h5.4a1.5 1.5 0 0 1 1 1.5Z" opacity=".55"/>
  </svg>
  <svg v-else class="sky-glyph" :width="size" :height="size" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <g v-if="name==='home'"><path d="M2.5 10.7 12 3l9.5 7.7M5 9.2V21h5v-6h4v6h5V9.2"/></g>
    <g v-else-if="name==='scan'"><circle cx="10" cy="10" r="7.25"/><path d="m15.2 15.2 6.2 6.2"/></g>
    <g v-else-if="name==='vault'"><rect x="2.7" y="2.7" width="18.6" height="18.6" rx=".9"/><circle cx="12" cy="12" r="3.3"/></g>
    <path v-else-if="name==='logs'" d="M2.5 4.3h19M2.5 8.2h19M2.5 12h19m-19 3.8h19m-19 3.9h13"/>
    <g v-else-if="name==='settings'"><path d="m10 2-.5 2.7-2 1-2.6-1.2L2.5 8l2 2.1V14l-2 2 2.4 3.5 2.6-1.2 2 1 .5 2.7h4l.5-2.7 2-1 2.6 1.2 2.4-3.5-2-2v-3.9l2-2.1-2.4-3.5-2.6 1.2-2-1L14 2Z"/><circle cx="12" cy="12" r="3.3"/></g>
    <g v-else-if="name==='help'"><circle cx="12" cy="12" r="9.5"/><path d="M9.2 9a2.9 2.9 0 1 1 4.5 2.4C12.1 12.5 12 13 12 14.1m0 3.2v.1"/></g>
    <g v-else-if="name==='message'"><path d="M2 4.5h16V15H9l-4 3v-3H2zM21 8v10h-3v3l-4-3h-3M6 10h.1m3.5 0h.1m3.5 0h.1"/></g>
    <g v-else-if="name==='quick'" stroke-width="2"><path d="M8 12h13m-6-6 6 6-6 6M3 6h6m-3-3 3 3-3 3M2 18h6m-3-3 3 3-3 3"/></g>
    <g v-else-if="name==='custom'" stroke-width="2"><path d="M5 2v8m0 6v6m7-20v3m0 6v11m7-20v10m0 6v4"/><circle cx="5" cy="13" r="2.6"/><circle cx="12" cy="8" r="2.6"/><circle cx="19" cy="15" r="2.6"/></g>
    <g v-else-if="name==='sync'" stroke-width="1.9"><path d="M19 6a8.1 8.1 0 0 1-4.5 14l2.7-3M5 18A8.1 8.1 0 0 1 9.5 4L6.8 7M9.5 4 7 1m7.5 19 2.5 3"/></g>
    <path v-else-if="name==='moon'" d="M11 2.5a9.5 9.5 0 1 0 10.5 10.6A8 8 0 0 1 11 2.5Z"/>
    <g v-else-if="name==='sun'"><circle cx="12" cy="12" r="4.3"/><path d="M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.4 1.4m11.2 11.2L19 19M5 19l1.4-1.4M17.6 6.4 19 5"/></g>
    <g v-else-if="name==='auto'"><rect x="2" y="4" width="20" height="14" rx="1.5"/><path d="M8 21h8m-4-3v3"/></g>
    <path v-else-if="name==='menu'" d="M1.8 7.5h20.4M1.8 12h20.4M1.8 16.5h20.4"/>
    <path v-else-if="name==='back'" d="m15 5-7 7 7 7" stroke-width="2"/>
    <path v-else-if="name==='next'" d="m9 5 7 7-7 7" stroke-width="2"/>
  </svg>
</template>
