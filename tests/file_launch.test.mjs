import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const launch = await import('../ui-src/src/launch.js')
const { parseLaunchRequest, takeLaunchRequest, launchFailure } = launch

test('parseLaunchRequest：只认单文件绝对路径，中文/空格原样返回', () => {
  assert.deepEqual(parseLaunchRequest('?path=/vol1/1000/我的 文件.exe'), { kind: 'file', path: '/vol1/1000/我的 文件.exe' })
  assert.equal(parseLaunchRequest('?path=%2Fvol1%2Fa%26b.dll').path, '/vol1/a&b.dll')
  assert.equal(parseLaunchRequest('?path=relative/x.exe'), null, '相对路径拒绝')
  assert.equal(parseLaunchRequest('?path='), null, '空值')
  assert.equal(parseLaunchRequest(''), null, '无 query')
  assert.equal(parseLaunchRequest('?foo=1'), null, '无 path 参数')
  assert.equal(parseLaunchRequest('?path=%00x'), null, 'NUL 字节拒绝')
})

test('takeLaunchRequest：摘掉 path 但保留其它 query 与 hash，并返回请求', () => {
  const calls = []
  const loc = { pathname: '/app/runiu-security/', search: '?path=/vol1/a.doc&lang=zh', hash: '#/scan' }
  const req = takeLaunchRequest(loc, (u) => calls.push(u))
  assert.deepEqual(req, { kind: 'file', path: '/vol1/a.doc' })
  assert.deepEqual(calls, ['/app/runiu-security/?lang=zh#/scan'])
})

test('takeLaunchRequest：只剩 path 时地址变成干净的 pathname+hash；无请求时不碰地址栏', () => {
  const calls = []
  const loc = { pathname: '/app/runiu-security/', search: '?path=/vol1/a.doc', hash: '' }
  takeLaunchRequest(loc, (u) => calls.push(u))
  assert.deepEqual(calls, ['/app/runiu-security/'])
  calls.length = 0
  assert.equal(takeLaunchRequest({ pathname: '/', search: '', hash: '#/home' }, (u) => calls.push(u)), null)
  assert.deepEqual(calls, [])
})

test('launchFailure：按错误码/文案归因到不同 toast 与去向', () => {
  assert.deepEqual(launchFailure({ ok: false, error: { code: 'NETWORK' } }),
    { reason: 'network', text: '无法连接安全中心，请稍后重试。' })
  assert.equal(launchFailure({ ok: false, error: { code: 'VALIDATION', message: '请指定要扫描的文件' } }).reason, 'invalid')
  assert.equal(launchFailure({ ok: false, error: { code: 'SCAN_SLOT_BUSY', message: '已有扫描进行中' } }).reason, 'busy')
  const forbidden = launchFailure({ ok: false, error: { code: 'SCAN_REJECTED', message: '该文件不在飞牛授权给本应用的目录范围内' } })
  assert.equal(forbidden.reason, 'forbidden')
  assert.equal(forbidden.text, '该文件不在飞牛授权给本应用的目录范围内', '越界文案原样透传给用户（说明去哪里授权）')
  const noEngine = launchFailure({ ok: false, error: { code: 'SCAN_REJECTED', message: '所有检测引擎均已关闭，请在「设置」里至少开启一个' } })
  assert.equal(noEngine.reason, 'no_engine')
  assert.equal(noEngine.to, 'settings', '引擎全关引到设置页')
  assert.equal(launchFailure({ ok: false, error: { code: 'SCAN_REJECTED', message: 'x' } }).reason, 'rejected')
  assert.equal(launchFailure({ ok: false, error: { code: 'OTHER', message: 'boom' } }).reason, 'failed')
})

test('App.vue：首载 bootstrap 就绪后处理右键扫描，成功跳扫描中心，失败 toast', () => {
  const app = readFileSync(new URL('../ui-src/src/App.vue', import.meta.url), 'utf8')
  assert.match(app, /import \{ takeLaunchRequest, launchFailure \} from '\.\/launch\.js'/)
  assert.match(app, /async function launchFromFileScan\(\)/)
  assert.match(app, /post\('\/scans', \{ mode: 'file', targetPath: req\.path \}\)/)
  assert.match(app, /bootstrap\(\)\.then\(\(ready\) => \{ if \(ready\) return launchFromFileScan\(\) \}\)/, '只在 overview 就绪后发起，避免与初始化竞态')
})

test('右键入口 ui/config：fileTypes 白名单、与主入口同网关、不在桌面显示', () => {
  const cfg = JSON.parse(readFileSync(new URL('../fpk/app/ui/config', import.meta.url), 'utf8'))
  const main = cfg['.url']['runiu-security.main'], scan = cfg['.url']['runiu-security.scan']
  assert.equal(scan.noDisplay, true)
  assert.equal(scan.gatewayPrefix, main.gatewayPrefix)
  assert.equal(scan.url, main.url, '同一 SPA，靠 ?path= 区分；飞牛按文档示例在入口 url 后追加 path')
  assert.equal(scan.allUsers, true, '普通用户也能右键扫描自己的文件（飞牛自动完成个人授权）')
  assert.ok(scan.fileTypes.length > 50 && !scan.fileTypes.includes('*'))
})
