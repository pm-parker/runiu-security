// 应用图标生成：ESET ENDPOINT 风格（用户参考图 image-20261231-154048-1.png）。
// 结构：低饱和灰蓝 squircle 容器 + 右侧大幅白色 R（牛角 R，被图标右/下边缘裁切，视觉主角）
//       + 左上白色胶囊（内含牛角 R 缩微版）+ 两行留白大写字标「RUNIU / ANTIVIRUS」。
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
  <!-- squircle 容器：低饱和灰蓝（参考 ESET ENDPOINT 底色），单色安静，不做渐变 -->
  <rect x="0" y="0" width="96" height="96" rx="22" fill="#6d8fa8"/>
  <!-- 右侧视觉主角：大幅白 R，被右/下边缘裁切（clipPath 限定在圆角方内） -->
  <defs><clipPath id="sq"><rect x="0" y="0" width="96" height="96" rx="22"/></clipPath></defs>
  <g clip-path="url(#sq)">
    <path transform="translate(58 29) scale(1.22)" fill="#ffffff" d="${R_PATH}"/>
  </g>
  <!-- 左上品牌胶囊（ESET 的 eset 胶囊位）：白底圆角胶囊 + 蓝灰 R -->
  <g clip-path="url(#sq)">
    <rect x="12" y="15" width="31" height="13.5" rx="6.75" fill="#ffffff"/>
    <path transform="translate(16.6 17.3) scale(0.168)" fill="#5d82a0" d="${R_PATH}"/>
    <!-- 字标两行：RUNIU / ANTIVIRUS，textLength 锁宽保证不侵右列主角区 -->
    <text x="13" y="43.5" textLength="44" lengthAdjust="spacingAndGlyphs" font-family="system-ui, 'Segoe UI', Arial, sans-serif" font-size="7.5" font-weight="700" fill="#ffffff">RUNIU</text>
    <text x="13" y="54.5" textLength="44" lengthAdjust="spacingAndGlyphs" font-family="system-ui, 'Segoe UI', Arial, sans-serif" font-size="7.5" font-weight="700" fill="#ffffff">ANTIVIRUS</text>
  </g>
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
    const svg64 = await readFile(join(root, 'fpk/app/ui/images/runiu-shield.svg'), 'utf8')
    const sized = svg64.replace(/width="64" height="64"/, `width="${size}" height="${size}"`)
    const html = `<!doctype html><html><style>*{margin:0}html,body{overflow:hidden}svg{display:block}</style><body>${sized}</body></html>`
    await call('Page.navigate', { url: 'data:text/html;charset=utf-8,' + encodeURIComponent(html) }, sessionId)
    await new Promise(r => setTimeout(r, 400))
    const cap = await call('Page.captureScreenshot', { format: 'png' }, sessionId)
    await call('Target.closeTarget', { targetId })
    return Buffer.from(cap.data, 'base64')
  }
  await writeFile(join(root, 'fpk/ICON_256.PNG'), await shot(256))
  await writeFile(join(root, 'fpk/ICON.PNG'), await shot(64))
  await writeFile(join(root, 'fpk/app/ui/images/icon_256.png'), await shot(256))
  await writeFile(join(root, 'fpk/app/ui/images/icon_64.png'), await shot(64))
  socket.close()
  console.log('OK: ICON.PNG/ICON_256.PNG + ui/images/{icon_64,icon_256}.png + runiu-shield.svg（ESET 风格 squircle）')
} finally {
  if (child) { child.kill(); const t = setTimeout(() => child.kill('SIGKILL'), 2000); try { await once(child, 'exit') } finally { clearTimeout(t) } }
  await rm(profile, { recursive: true, force: true, maxRetries: 3 })
}
