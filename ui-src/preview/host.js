import { readonly, ref } from 'vue'
import { authorizeDemo, need } from './mock.js'

export const inHost = readonly(ref(true))
export function _resetHostForTest() {}
export function setExitTips() {}
export function setTitle(title) { document.title = String(title || '') }

export function parentDir(path) {
  if (typeof path !== 'string') return ''
  const p = path.trim()
  if (!p.startsWith('/')) return ''
  const clean = p.replace(/\/+$/, '')
  return clean.slice(0, Math.max(0, clean.lastIndexOf('/'))) || '/'
}

export function fileStillAtOriginalPath(det) {
  return det?.status !== 'quarantined' && det?.status !== 'deleted'
}

function simulate(action, path) {
  if (typeof path !== 'string' || !path.startsWith('/')) return false
  // 原生对话框仅显示纯文本，不将路径作为 HTML 解析。
  window.alert(`脱机模拟 · ${action}\n${path}\n\n未访问设备或真实文件。`)
  return true
}

export async function openInFileManager(dirPath) {
  return simulate('打开文件位置', dirPath)
}
export async function openParentFolder(filePath) {
  return openInFileManager(parentDir(filePath))
}
export async function showFileDetails(filePath) {
  return simulate('文件详情', filePath)
}

export async function pickAuthorizedDirs() {
  authorizeDemo()
  const { items } = await need('/directories')
  return { ok: true, paths: items.map(item => item.displayPath) }
}

const demoHost = {
  setTitle, setExitPageTips: setExitTips, openFileManager: openInFileManager,
  showFileDetails: ([path]) => showFileDetails(path),
  pickUserFile: async () => (await pickAuthorizedDirs()).paths,
}
export async function initHost() { return demoHost }
export const hostReady = initHost
