import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// 产物直接输出到 fpk/app/ui（飞牛 fpk 的 desktop_uidir），server.py 静态托管该目录。
// base './'：飞牛网关用 /app/<name>/ 前缀访问，不能用绝对 /assets/。
export default defineConfig({
  base: './',
  plugins: [vue()],
  build: {
    outDir: '../fpk/app/ui',
    emptyOutDir: false, // 保留 config/ images/（飞牛要求）
    assetsDir: 'assets',
    sourcemap: false,
    minify: 'esbuild',
    rollupOptions: {
      output: {
        manualChunks: {
          vue: ['vue'],
          'element-plus': ['element-plus'],
        },
      },
    },
  },
})
