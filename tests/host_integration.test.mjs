import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

// host.js 只依赖 vue（reactive/readonly）；node 直接 import，SDK 走 _resetHostForTest 注入假工厂
const host = await import('../ui-src/src/host.js')
const { parentDir, fileStillAtOriginalPath, setTitle, setExitTips, inHost, initHost, openInFileManager, openParentFolder, showFileDetails, _resetHostForTest } = host

/** 假飞牛宿主：记录每次调用；standalone=true 模拟「浏览器直接打开」(isStandaloneWeb) */
function fakeHost({ standalone = false, fail = false } = {}) {
  const calls = []
  const app = {
    isStandaloneWeb: standalone,
    ready: async () => {},
    setTitle: async (t) => { if (fail) throw new Error('x'); calls.push(['setTitle', t]) },
    setExitPageTips: async (p) => { if (fail) throw new Error('x'); calls.push(['setExitPageTips', p]) },
    openFileManager: async (p) => { if (fail) throw new Error('x'); calls.push(['openFileManager', p]) },
    showFileDetails: async (paths, o) => { if (fail) throw new Error('x'); calls.push(['showFileDetails', paths, o]) },
  }
  function Ctor() { return app }
  return { Ctor, calls }
}

test('parentDir：取父目录，处理根/尾斜杠/无效输入', () => {
  assert.equal(parentDir('/vol1/1000/dir/a.exe'), '/vol1/1000/dir')
  assert.equal(parentDir('/vol1/1000/dir/'), '/vol1/1000')
  assert.equal(parentDir('/a.exe'), '/')
  assert.equal(parentDir('/'), '/')
  assert.equal(parentDir('relative/a.exe'), '')
  assert.equal(parentDir(''), '')
  assert.equal(parentDir(null), '')
})

test('fileStillAtOriginalPath：已隔离/已删除的文件不在原位', () => {
  assert.equal(fileStillAtOriginalPath({ status: 'not_quarantined' }), true)
  assert.equal(fileStillAtOriginalPath({ status: 'ignored' }), true)
  assert.equal(fileStillAtOriginalPath({ status: 'quarantined' }), false)
  assert.equal(fileStillAtOriginalPath({ status: 'deleted' }), false)
  assert.equal(fileStillAtOriginalPath(null), true)
})

test('握手前调 setTitle/setExitTips 不丢：宿主就绪后补发', async () => {
  _resetHostForTest()
  globalThis.window = globalThis   // 让 loadSdkCtor 认为「有 window」→ 走注入工厂
  const { Ctor, calls } = fakeHost()
  // 构造函数在 initHost 内部才被取到；先注入工厂
  _resetHostForTest(async () => Ctor)
  setTitle('总览 · Runiu Antivirus')
  setExitTips({ title: '有未保存的设置' })
  assert.equal(inHost.value, false, '握手前 inHost 仍为 false')
  const h = await initHost()
  assert.ok(h, '宿主可用')
  assert.equal(inHost.value, true)
  assert.deepEqual(calls.find((c) => c[0] === 'setTitle'), ['setTitle', '总览 · Runiu Antivirus'])
  assert.deepEqual(calls.find((c) => c[0] === 'setExitPageTips'), ['setExitPageTips', { title: '有未保存的设置' }])
  delete globalThis.window
})

test('setExitTips(null) 取消提示；握手后直接调用不再补发', async () => {
  _resetHostForTest()
  globalThis.window = globalThis
  const { Ctor, calls } = fakeHost()
  _resetHostForTest(async () => Ctor)
  await initHost()
  calls.length = 0
  setExitTips(null)
  assert.deepEqual(calls, [['setExitPageTips', undefined]])
  setTitle('隔离区 · Runiu Antivirus')
  assert.deepEqual(calls[1], ['setTitle', '隔离区 · Runiu Antivirus'])
  delete globalThis.window
})

test('独立浏览器（isStandaloneWeb=true）：inHost 保持 false，宿主调用全部短路返回 false', async () => {
  _resetHostForTest()
  globalThis.window = globalThis
  const { Ctor, calls } = fakeHost({ standalone: true })
  _resetHostForTest(async () => Ctor)
  assert.equal(await initHost(), null)
  assert.equal(inHost.value, false)
  assert.equal(await openInFileManager('/vol1/1000'), false)
  assert.equal(await openParentFolder('/vol1/1000/a.exe'), false)
  assert.equal(await showFileDetails('/vol1/1000/a.exe'), false)
  assert.deepEqual(calls, [], '独立浏览器下不得调用任何宿主方法')
  delete globalThis.window
})

test('openInFileManager / openParentFolder / showFileDetails：校验路径并转发；宿主抛错返回 false', async () => {
  _resetHostForTest()
  globalThis.window = globalThis
  const { Ctor, calls } = fakeHost()
  _resetHostForTest(async () => Ctor)
  await initHost()
  assert.equal(await openInFileManager('relative'), false, '相对路径拒绝')
  assert.equal(await openInFileManager('/vol1/1000'), true)
  assert.equal(await openParentFolder('/vol1/1000/dir/a.exe'), true)
  assert.equal(await showFileDetails('/vol1/1000/dir/a.exe', true), true)
  assert.deepEqual(calls, [
    ['openFileManager', '/vol1/1000'],
    ['openFileManager', '/vol1/1000/dir'],
    ['showFileDetails', ['/vol1/1000/dir/a.exe'], { admin: true }],
  ])
  _resetHostForTest()
  const bad = fakeHost({ fail: true })
  _resetHostForTest(async () => bad.Ctor)
  await initHost()
  assert.equal(await openInFileManager('/vol1/x'), false, '宿主拒绝时不抛')
  assert.equal(await showFileDetails('/vol1/x'), false)
  delete globalThis.window
})

test('document.title 立即更新（独立浏览器也生效）', () => {
  _resetHostForTest()
  const prev = globalThis.document
  globalThis.document = { title: 'Runiu Antivirus' }
  setTitle('扫描中心 · Runiu Antivirus')
  assert.equal(globalThis.document.title, '扫描中心 · Runiu Antivirus')
  if (prev === undefined) delete globalThis.document; else globalThis.document = prev
})

/* ---------- 接线断言（源码级，防回退） ---------- */
const read = (p) => readFileSync(new URL(p, import.meta.url), 'utf8')

test('App.vue：onMounted 启动宿主握手；标题随页面；脏状态驱动离开提示', () => {
  const app = read('../ui-src/src/App.vue')
  assert.match(app, /import \{ initHost, setTitle, setExitTips \} from '\.\/host\.js'/)
  assert.match(app, /void initHost\(\)/)
  assert.match(app, /watch\(windowTitle, \(t\) => setTitle\(t\), \{ immediate: true \}\)/)
  assert.match(app, /setExitTips\(dirty \? \{ title: '有未保存的设置'/)
  assert.match(app, /v-else-if="dlg\.actions && dlg\.actions\.length"/, '对话框 actions 渲染分支')
})

test('Settings.vue：脏状态登记到 store.settingsDirty，卸载清零', () => {
  const s = read('../ui-src/src/pages/Settings.vue')
  assert.match(s, /watch\(dirty, \(d\) => \{ store\.settingsDirty = d \}, \{ immediate: true \}\)/)
  assert.match(s, /onUnmounted\(\(\) => \{ if \(kvTimer\) clearInterval\(kvTimer\); store\.settingsDirty = false \}\)/)
})

test('Threats.vue / Vault.vue：宿主内且路径已授权时才渲染打开入口；已隔离项不给「文件详情」', () => {
  const t = read('../ui-src/src/pages/Threats.vue')
  assert.match(t, /if \(inHost\.value && t\.displayPath\)/)
  assert.match(t, /if \(fileStillAtOriginalPath\(t\)\)/)
  assert.match(t, /\{ label: '打开所在目录', icon: 'folder'/)
  const v = read('../ui-src/src/pages/Vault.vue')
  assert.match(v, /v-if="inHost && q\.displayPath"[^>]*打开原所在目录/)
  assert.match(v, /v-if="inHost && it\.path"[^>]*打开所在目录/)
})

test('dialog.js：modal 支持 actions，closeModal 清空', async () => {
  const { dlg, modal, closeModal } = await import('../ui-src/src/dialog.js')
  const onClick = () => {}
  modal({ title: 'x', body: 'y', actions: [{ label: '打开所在目录', icon: 'folder', onClick }] })
  assert.equal(dlg.actions.length, 1)
  assert.equal(dlg.actions[0].onClick, onClick)
  assert.equal(dlg._onConfirm, null, '有 actions 的模态不是确认框')
  closeModal()
  assert.deepEqual(dlg.actions, [])
  modal({ title: 'x' })
  assert.deepEqual(dlg.actions, [], '不传 actions 默认空数组')
  closeModal()
})

test('manifest：micro_app=true（JS SDK 前置）；package.json 锁定 SDK 版本', () => {
  const manifest = read('../fpk/manifest')
  assert.match(manifest, /^micro_app\s*=\s*true$/m)
  const pkg = JSON.parse(read('../ui-src/package.json'))
  assert.equal(pkg.dependencies['@trimjs/web-app'], '0.7.0', '精确锁定，避免飞牛侧 SDK 升级引入未验证行为')
})
