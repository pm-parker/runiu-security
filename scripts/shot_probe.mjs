// 截图探针：验证主导航实心蓝图标（颜色）+ 页脚贴底（位置）+ 暗色主题对照。复用 perf_audit.mjs 的 harness。
// 用法：[CHROME_BIN=...] node scripts/shot_probe.mjs   → 写 /tmp/shot-{light,dark}.png 并打印计算样式
import { writeFile } from 'node:fs/promises'
import { runHarness } from './perf_audit.mjs'

await runHarness(async (call, origin) => {
  const { targetId } = await call('Target.createTarget', { url: 'about:blank' })
  const { sessionId } = await call('Target.attachToTarget', { targetId, flatten: true })
  const page = async expr => {
    const { result, exceptionDetails } = await call('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true }, sessionId)
    if (exceptionDetails) throw Error('page eval failed: ' + (exceptionDetails.exception?.description || exceptionDetails.text))
    return result.value
  }
  const wait = async (expr, label) => {
    const deadline = Date.now() + 25000
    do { if (await page(expr)) return; await new Promise(r => setTimeout(r, 50)) } while (Date.now() < deadline)
    throw Error('Timed out: ' + label)
  }
  await call('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false }, sessionId)
  await call('Page.enable', {}, sessionId)
  await call('Page.navigate', { url: origin + '/' }, sessionId)
  await wait(`document.querySelector('#page')?.dataset.view === 'home'`, 'home view')
  await new Promise(r => setTimeout(r, 800))

  const probe = async theme => {
    await page(`document.documentElement.dataset.theme = ${JSON.stringify(theme)}`)
    await new Promise(r => setTimeout(r, 350))
    return page(`(() => {
      const rail = [...document.querySelectorAll('.primary-nav .rail-control')].map(b => {
        const svg = b.querySelector('.sky-glyph')
        const cs = getComputedStyle(svg)
        return { name: b.textContent.trim(), solid: svg.classList.contains('sky-glyph-solid'), fill: svg.getAttribute('fill'), color: cs.color, current: b.getAttribute('aria-current') }
      })
      const foot = document.querySelector('.page .sky-home > :last-child, .page > :last-child')
      const f = foot?.getBoundingClientRect()
      const win = document.querySelector('.sky-window')?.getBoundingClientRect()
      return { theme: document.documentElement.dataset.theme, rail, footerGapToWindowBottom: f && win ? Math.round(win.bottom - f.bottom) : null, footerText: foot?.textContent.trim().slice(0, 60) }
    })()`)
  }
  const light = await probe('light')
  const shotL = await call('Page.captureScreenshot', { format: 'png' }, sessionId)
  await writeFile('/tmp/shot-light.png', Buffer.from(shotL.data, 'base64'))
  const dark = await probe('dark')
  const shotD = await call('Page.captureScreenshot', { format: 'png' }, sessionId)
  await writeFile('/tmp/shot-dark.png', Buffer.from(shotD.data, 'base64'))
  await call('Target.closeTarget', { targetId })
  console.log(JSON.stringify({ light, dark }, null, 2))
})
