// 应用图标生成：原始风格——蓝色渐变圆角方底 + 居中白色牛角 R（无盾牌、无胶囊字标；用户指定回归）。
// 渐变色采样自历史原图（60bd547 版 ICON_256.PNG）：#0e96db → #0378b8。
// 产出：fpk/ICON.PNG(64) / fpk/ICON_256.PNG(256) / ui/images/{icon_64,icon_256}.png / runiu-shield.svg（沿用文件名，避免引用面变动）
// 用法：CHROME_BIN=... node scripts/gen_shield_icon.mjs
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const chrome = process.env.CHROME_BIN || 'google-chrome'

// 品牌牛角 R（顶栏 wordmark 同一矢量）
const R_PATH = 'M11 53V21.6C7.6 19.9 5.3 16.2 5.1 10.9 8.2 14.4 11.2 15.3 16.1 15H27c4.5 0 9.1.8 13.3 2.2 5-.3 9.6-3.1 13-8.2.8 6.3-1.6 11.5-7 15 1.4 6.4-1.4 12.5-7.9 15.4L51.8 53H38.5L25.1 38.2v-5.6h4.8c5.1 0 7.9-1.6 7.9-5.1s-2.8-5.3-8.2-5.3H21V53Z'

const iconSvg = (size) => `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96" width="${size}" height="${size}">
  <defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1">
    <stop offset="0" stop-color="#0e96db"/><stop offset="1" stop-color="#0378b8"/>
  </linearGradient></defs>
  <rect x="0" y="0" width="96" height="96" rx="21" fill="url(#g)"/>
  <path transform="translate(13.9 11.4) scale(1.2)" fill="#ffffff" d="${R_PATH}"/>
</svg>`

await writeFile(join(root, 'fpk/app/ui/images/runiu-shield.svg'), iconSvg(64))

const profile = await mkdtemp(join(root, 'tmp/shield-gen-'))
let child
try {
  child = spawn(chrome, ['--headless=new', '--remote-debugging-address=127.0.0.1', '--remote-debugging-port=0', '--disable-gpu', '--no-first-run', '--no-default-browser-check',
    '--disable-extensions', '--disable-dev-shm-usage', `--user-data-dir=${profile}`, 'about:blank'],
    { stdio: ['ignore', 'ignore', 'pipe'] })
  child.stderr.setEncoding('utf8').on('data', () => {})
  await once(child, 'spawn')
  const deadline = Date.now() + 60000
  let wsPort = null, wsPath = null
  do {
    await delay(60)
    try { const t = (await readFile(join(profile, 'DevToolsActivePort'), 'utf8')).trim().split('\n'); wsPort = Number(t[0]); wsPath = t[1] } catch {}
  } while ((!wsPort || !wsPath) && Date.now() < deadline)
  if (!wsPort || !wsPath) throw Error('no DevToolsActivePort')

  const socket = new WebSocket(`ws://127.0.0.1:${wsPort}${wsPath}`)
  await once(socket, 'open')
  let id = 0
  const call = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    const key = ++id
    const timer = setTimeout(() => reject(Error('timeout: ' + method)), 15000)
    const onmsg = ({ data }) => { const m = JSON.parse(data); if (m.id === key) { clearTimeout(timer); socket.removeEventListener('message', onmsg); if (m.error) reject(Error(m.error.message)); else resolve(m.result) } }
    socket.addEventListener('message', onmsg)
    socket.send(JSON.stringify({ id: key, method, params, sessionId }))
  })
  const shot = async size => {
    const { targetId } = await call('Target.createTarget', { url: 'about:blank' })
    const { sessionId } = await call('Target.attachToTarget', { targetId, flatten: true })
    await call('Emulation.setDeviceMetricsOverride', { width: size, height: size, deviceScaleFactor: 1, mobile: false }, sessionId)
    // 强制页面底色透明：仅靠 omitBackground + CSS 对 data: 页不生效，四角会变白（ctype 2）
    await call('Emulation.setDefaultBackgroundColorOverride', { color: { r: 0, g: 0, b: 0, a: 0 } }, sessionId)
    const svg64 = await readFile(join(root, 'fpk/app/ui/images/runiu-shield.svg'), 'utf8')
    const sized = svg64.replace(/width="64" height="64"/, `width="${size}" height="${size}"`)
    const html = `<!doctype html><html><style>*{margin:0}html,body{overflow:hidden;background:transparent}svg{display:block}</style><body>${sized}</body></html>`
    await call('Page.navigate', { url: 'data:text/html;charset=utf-8,' + encodeURIComponent(html) }, sessionId)
    await new Promise(r => setTimeout(r, 400))
    // omitBackground：页面底色透明，圆角四角才是真 alpha（tests/test_branding.py 要求 ctype=6 RGBA）
    const cap = await call('Page.captureScreenshot', { format: 'png', omitBackground: true }, sessionId)
    await call('Target.closeTarget', { targetId })
    return Buffer.from(cap.data, 'base64')
  }
  // 每个尺寸只渲染一次，同字节写两处：tests/test_branding.py 要求 ui/images/icon_*.png 与 ICON*.PNG 逐字节一致
  const png256 = await shot(256)
  const png64 = await shot(64)
  await writeFile(join(root, 'fpk/ICON_256.PNG'), png256)
  await writeFile(join(root, 'fpk/ICON.PNG'), png64)
  await writeFile(join(root, 'fpk/app/ui/images/icon_256.png'), png256)
  await writeFile(join(root, 'fpk/app/ui/images/icon_64.png'), png64)
  socket.close()
  console.log('OK: ICON.PNG/ICON_256.PNG + ui/images/{icon_64,icon_256}.png（蓝色渐变圆角方+白R）')
} finally {
  if (child) { child.kill(); const t = setTimeout(() => child.kill('SIGKILL'), 2000); try { await once(child, 'exit') } finally { clearTimeout(t) } }
  await rm(profile, { recursive: true, force: true, maxRetries: 3 })
}
