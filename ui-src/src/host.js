/* 飞牛宿主集成（@trimjs/web-app 0.7.0）。
   所有宿主能力都经这里，独立浏览器打开（非飞牛桌面/App 内）时 inHost 保持 false，各函数静默降级：
   - setTitle / setExitTips：页面交互（任务 8）
   - openInFileManager / openParentFolder / showFileDetails：页面路由（任务 6）
   为什么动态 import('@trimjs/web-app')：
   1) SDK 顶层访问 window，动态加载让 node 单测可直接 import 本文件零副作用；
   2) Vite 自动拆成独立 chunk，不阻塞首屏；
   3) SDK 的 isStandaloneWeb 初始为 false，直到 ready() 探测完成才设真假——所以用响应式 inHost（初始 false）防独立浏览器首帧闪现无效按钮。 */
import { ref, readonly } from 'vue'

const _inHost = ref(false)
/** 是否运行在飞牛宿主内（握手成功后才变 true；独立浏览器恒为 false）。模板用它决定是否渲染宿主按钮。 */
export const inHost = readonly(_inHost)

let sdkFactory = null
let initPromise = null
let instance = null
let pendingTitle = null
let pendingExitTips = undefined
let hasPendingExitTips = false

/** 测试注入假 SDK 工厂：() => Promise<TrimAppCtor>；传 null 还原默认并重置状态。 */
export function _resetHostForTest(factory = null) {
  sdkFactory = factory
  initPromise = null
  instance = null
  _inHost.value = false
  pendingTitle = null
  pendingExitTips = undefined
  hasPendingExitTips = false
}

async function loadSdkCtor() {
  if (sdkFactory) return sdkFactory()
  if (typeof window === 'undefined') return null
  const mod = await import('@trimjs/web-app')
  return mod?.default || mod?.TrimApp || null
}

/** 启动宿主握手（幂等）。返回可用宿主实例或 null。 */
export function initHost() {
  if (initPromise) return initPromise
  initPromise = (async () => {
    try {
      const Ctor = await loadSdkCtor()
      if (!Ctor) return null
      const app = new Ctor({ appName: 'runiu-security' })
      await app.ready()
      if (app.isStandaloneWeb) return null
      instance = app
      _inHost.value = true
      // 握手前页面可能已经设过标题或离开提示，补发一次确保宿主同步
      if (pendingTitle !== null) app.setTitle(pendingTitle).catch(() => {})
      if (hasPendingExitTips) app.setExitPageTips(pendingExitTips).catch(() => {})
      return app
    } catch {
      return null
    }
  })()
  return initPromise
}

/** 等宿主探测完成；返回宿主实例或 null。 */
export async function hostReady() {
  return initHost()
}

/** 取文件路径的父目录：/vol1/1000/dir/a.exe → /vol1/1000/dir；/a.exe → /；无效返回 ''。 */
export function parentDir(path) {
  if (typeof path !== 'string') return ''
  let p = path.trim()
  if (!p.startsWith('/')) return ''
  while (p.length > 1 && p.endsWith('/')) p = p.slice(0, -1)
  if (p === '/') return '/'
  const idx = p.lastIndexOf('/')
  return idx <= 0 ? '/' : p.slice(0, idx)
}

/** 威胁记录的文件是否仍在原路径（已隔离 / 已删除时文件已不在原位，系统文件详情会找不到文件）。 */
export function fileStillAtOriginalPath(det) {
  const s = det?.status
  return s !== 'quarantined' && s !== 'deleted'
}

/** 当前页标题：飞牛多窗口标题 / 浏览器标签。 */
export function setTitle(title) {
  const text = String(title || '')
  pendingTitle = text
  if (typeof document !== 'undefined') document.title = text
  if (instance) instance.setTitle(text).catch(() => {})
}

/** 有未保存改动时离开提示；传 null 取消。 */
export function setExitTips(tips) {
  pendingExitTips = tips || undefined
  hasPendingExitTips = true
  if (instance) instance.setExitPageTips(pendingExitTips).catch(() => {})
}

/** 在飞牛文件管理器里打开指定目录。文档要求传目录路径且位于授权范围内。 */
export async function openInFileManager(dirPath) {
  if (typeof dirPath !== 'string' || !dirPath.startsWith('/')) return false
  const h = await hostReady()
  if (!h) return false
  try {
    await h.openFileManager(dirPath)
    return true
  } catch {
    return false
  }
}

/** 打开文件所在父目录。 */
export async function openParentFolder(filePath) {
  const dir = parentDir(filePath)
  return dir ? openInFileManager(dir) : false
}

/** 打开飞牛系统文件详情面板（查看元数据 / 权限）。admin=true 为管理员视角。 */
export async function showFileDetails(filePath, admin = false) {
  if (typeof filePath !== 'string' || !filePath.startsWith('/')) return false
  const h = await hostReady()
  if (!h) return false
  try {
    await h.showFileDetails([filePath], { admin })
    return true
  } catch {
    return false
  }
}

/** 让用户在飞牛文件选择器里选目录，并**由飞牛完成对本应用的授权**（pickUserFile 语义即「选择并授权」）。
    取代「只能去应用中心手动授权」的旧引导。返回 { ok, paths, reason, message }：
    - no-host：不在飞牛宿主内（或宿主版本无 pickUserFile）→ 降级回文字指引
    - cancel  ：用户取消 / 没选任何目录
    - error   ：桥接报错（message 为原文）
    成功时 paths 只保留以 / 开头的绝对路径。 */
export async function pickAuthorizedDirs() {
  const h = await hostReady()
  if (!h || typeof h.pickUserFile !== 'function') return { ok: false, paths: [], reason: 'no-host' }
  try {
    const res = await h.pickUserFile({
      directory: true,
      multiple: true,
      sidebarGroup: ['myFiles', 'otherShare', 'external', 'favorites', 'storage'],
    })
    if (!res) return { ok: false, paths: [], reason: 'cancel' }
    if (!Array.isArray(res) && res.code !== 0) {
      return { ok: false, paths: [], reason: 'error', message: res.msg || `code ${res.code}` }
    }
    const raw = Array.isArray(res) ? res : res.data
    const paths = (Array.isArray(raw) ? raw : []).filter((p) => typeof p === 'string' && p.startsWith('/'))
    return paths.length ? { ok: true, paths } : { ok: false, paths: [], reason: 'cancel' }
  } catch (e) {
    const message = String(e?.message || e)
    return { ok: false, paths: [], reason: /cancel/i.test(message) ? 'cancel' : 'error', message }
  }
}
