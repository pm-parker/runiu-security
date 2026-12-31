// 盾徽生成：盾形轮廓 + 磁贴同款蓝渐变 + 白色 R（牛角保留）。
// 用 headless Chrome 把 SVG 栅格化成 fpk/ICON.PNG(64) / fpk/ICON_256.PNG(256)，
// 并把同样的矢量写成 fpk/app/ui/images/runiu-shield.svg（页内 favicon/apple-touch 用 icon_*.png）。
// 用法：CHROME_BIN=... node scripts/gen_shield_icon.mjs
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const chrome = process.env.CHROME_BIN || 'google-chrome'

// 盾形：宽高比 57/51 与原 R 版面一致，R 平移进盾心。渐变与 .action-tile 同源（#1cacf5→#1fa3e6）。
const shieldSvg = (size) => `<svg xmlns="http://www.w3.org/2000/svg" viewBox="-3 -2.5 63 56" width="${size}" height="${size}">
  <defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1">
    <stop offset="0" stop-color="#1cacf5"/><stop offset="1" stop-color="#1fa3e6"/>
  </linearGradient></defs>
  <path d="M28.5 1.6 3.2 8.9c-1.3.4-2.2 1.6-2.2 3v14.5c0 12.6 10.6 19.9 27.5 22.1 16.9-2.2 27.5-9.5 27.5-22.1V11.9c0-1.4-.9-2.6-2.2-3Z" fill="url(#g)"/>
  <path transform="translate(8.2 6.8) scale(0.70)" fill="#fff" d="M11 53V21.6C7.6 19.9 5.3 16.2 5.1 10.9 8.2 14.4 11.2 15.3 16.1 15H27c4.5 0 9.1.8 13.3 2.2 5-.3 9.6-3.1 13-8.2.8 6.3-1.6 11.5-7 15 1.4 6.4-1.4 12.5-7.9 15.4L51.8 53H38.5L25.1 38.2v-5.6h4.8c5.1 0 7.9-1.6 7.9-5.1s-2.8-5.3-8.2-5.3H21V53Z"/>
</svg>`

await writeFile(join(root, 'fpk/app/ui/images/runiu-shield.svg'), shieldSvg(64))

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
  console.log('OK: ICON.PNG/ICON_256.PNG + ui/images/{icon_64,icon_256,runiu-shield}.svg/png')
} finally {
  if (child) { child.kill(); const t = setTimeout(() => child.kill('SIGKILL'), 2000); try { await once(child, 'exit') } finally { clearTimeout(t) } }
  await rm(profile, { recursive: true, force: true, maxRetries: 3 })
}
