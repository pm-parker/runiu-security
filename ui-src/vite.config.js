import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import { rmSync } from 'node:fs'
import { resolve } from 'node:path'

// 产物直接输出到 fpk/app/ui（飞牛 fpk 的 desktop_uidir），server.py 静态托管该目录。
// base './'：飞牛网关用 /app/<name>/ 前缀访问，不能用绝对 /assets/。
export default defineConfig({
  base: './',
  plugins: [vue()],
  build: {
    outDir: '../fpk/app/ui',
    // 不能 emptyOutDir（会连 config/ images/ 一起删，飞牛要求保留）；
    // 但 assets/ 必须清，否则换 hash 后旧产物（含 956KB 的 Element Plus）永远跟着打进 fpk。
    emptyOutDir: false,
    assetsDir: 'assets',
    sourcemap: false,
    minify: 'esbuild',
    rollupOptions: { output: { manualChunks: { vue: ['vue'] } } },
  },
})

// 构建前清空 assets/：只删自己生成的东西，不碰飞牛要求的 config/ images/
rmSync(resolve(import.meta.dirname, '../fpk/app/ui/assets'), { recursive: true, force: true })
