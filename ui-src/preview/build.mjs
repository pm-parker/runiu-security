import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { build, normalizePath } from 'vite'
import vue from '@vitejs/plugin-vue'

const root = fileURLToPath(new URL('../', import.meta.url))
const local = path => normalizePath(resolve(root, path))
const target = resolve(process.argv[2] || local('dist-preview/runiu-sky.html'))
const replacements = new Map([
  [local('src/api.js'), local('preview/mock.js')],
  [local('src/host.js'), local('preview/host.js')],
])
const icon = local('public/runiu-desktop-orange.svg')
const favicon = 'data:image/svg+xml;base64,' + (await readFile(icon)).toString('base64')
const asset = /\.(?:svg|png|jpe?g|webp|gif|avif|ico|woff2?|ttf|otf)(?:[?#]|$)/i

const offline = {
  name: 'runiu-offline',
  enforce: 'pre',
  resolveId(id, importer) {
    if (/^@trimjs\/web-app(?:\/|$)/.test(id)) this.error('预览禁止加载宿主 SDK')
    if (importer?.startsWith(local('src') + '/') && id.startsWith('.')) {
      const dest = normalizePath(resolve(dirname(importer.split('?')[0]), id))
      if (replacements.has(dest)) return replacements.get(dest)
    }
    // public 不参与复制；根路径图片、字体也交给 Vite 的资源内联器。
    if (id.startsWith('/') && !id.startsWith(root) && asset.test(id)) {
      const file = local('public' + id)
      if (!file.startsWith(local('public') + '/')) this.error(`非法资源路径：${id}`)
      return file
    }
  },
  load(id) {
    const file = normalizePath(id.split('?')[0])
    if (replacements.has(file) || file.includes('/@trimjs/web-app/')) this.error(`禁止加载 ${file}`)
    if (asset.test(file) && /emsisoft|fnos-monitor|kaspersky|clamav|yara-x/i.test(file)) {
      this.error(`请移除非项目图标或旧首页图片：${file}`)
    }
  },
  transform(code, id) {
    if (!id.startsWith(local('src') + '/')) return
    // 协议说明经 v-html 渲染；不保留可通过右键打开的外部地址。
    return code.replace(/https:\/\/support\.kaspersky\.com\/[^'"\s]+/g, '#offline-docs')
  },
}

const { output } = await build({
  root, configFile: false, envFile: false, publicDir: false,
  plugins: [offline, vue({ template: { transformAssetUrls: { includeAbsolute: true } } })],
  build: {
    write: false, emptyOutDir: false, copyPublicDir: false, modulePreload: false,
    cssCodeSplit: false, assetsInlineLimit: () => true, sourcemap: false,
    rollupOptions: {
      input: local('preview/entry.js'),
      output: { format: 'iife', inlineDynamicImports: true },
    },
  },
})
const chunks = output.filter(item => item.type === 'chunk')
const styles = output.filter(item => item.type === 'asset' && item.fileName.endsWith('.css'))
if (chunks.length !== 1 || chunks[0].imports.length || chunks[0].dynamicImports.length ||
    !styles.length || output.length !== 1 + styles.length) {
  throw new Error(`预览必须仅生成一个脚本及内联样式：${output.map(item => item.fileName)}`)
}
const js = chunks[0].code.replace(/<\/script/gi, '<\\/script')
const css = styles.map(item => item.source).join('\n').replace(/<\/style/gi, '<\\/style')
if (/@import\b|url\(\s*['"]?(?!['"\s]|data:|#)/i.test(css) || /@trimjs\/web-app|\/runiu-desktop-orange\.svg|\/fnos-monitor\.png/.test(js)) {
  throw new Error('预览仍含外部样式、未内联资源或 SDK 引用')
}
const html = `<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; connect-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; font-src data:; base-uri 'none'; form-action 'none'">
<meta http-equiv="x-dns-prefetch-control" content="off">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" href="${favicon}">
<title>儒牛安全 · 脱机演示</title>
<style>${css}</style>
</head><body><div id="app"></div><script>${js}</script></body></html>`
await mkdir(dirname(target), { recursive: true })
await writeFile(target, html)
console.log(`脱机预览：${target} (${Buffer.byteLength(html)} bytes)`)
