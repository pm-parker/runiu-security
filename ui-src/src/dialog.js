import { tr } from './i18n/index.js'
/** 对话框状态机（纯逻辑，node 可直接 import 测试）。
 *  DOM 副作用（document.activeElement / focus）通过 focusBack 钩子注入，默认空操作。
 *  U2 契约：_dlgConfirm 按 onConfirm 的返回值决定关框——返回 false 留框+error，抛出留框+error，其他关框。 */
import { reactive, watch } from 'vue'

export const dlg = reactive({
  open: false, title: '', eyebrow: '', body: '', footer: '', actions: [], danger: false,
  confirmLabel: tr('确认', 'Confirm'), cancelLabel: tr('取消', 'Cancel'), closeLabel: tr('关闭', 'Close'), busy: false, error: '',
  _onConfirm: null, _focusBack: null,
})

/** 注入：取当前焦点元素 / 恢复焦点。App 在启动时接上真实 DOM；测试留空。 */
export const focusHooks = { get: () => null, restore: () => {} }

let owner = 0
export function closeModal() {
  owner++
  dlg.open = false
  dlg._onConfirm = null
  dlg.actions = []
  dlg.busy = false
  dlg.error = ''
  const b = dlg._focusBack
  dlg._focusBack = null
  if (b) focusHooks.restore(b)
}

/** 对话框空闲（无 open 且无在飞确认）时 resolve；否则等 closeModal / 留框后 resolve。
 *  用于「后台到达的终态弹窗」——不能在另一个确认框的 POST 还在飞时抢开，否则确认框的收尾 closeModal 可能把刚开的结果弹窗关掉。 */
function openModal(o) {
  owner++
  if (!dlg.open) dlg._focusBack = focusHooks.get()
  Object.assign(dlg, {
    open: true, title: o.title || '', eyebrow: o.eyebrow || tr('操作确认', 'Confirm action'), body: o.body || '',
    footer: o.footer || '', actions: Array.isArray(o.actions) ? o.actions : [],
    danger: !!o.danger, confirmLabel: o.confirmLabel || tr('确认', 'Confirm'),
    cancelLabel: o.cancelLabel || tr('取消', 'Cancel'), closeLabel: o.closeLabel === undefined ? tr('关闭', 'Close') : o.closeLabel, busy: false, error: '', _onConfirm: o.onConfirm || null,
  })
}

/** 确认框：danger 时默认聚焦「取消」 */
export function confirm({ title, body, confirmLabel, cancelLabel, onConfirm, danger = false, eyebrow }) {
  openModal({ title, body, confirmLabel, cancelLabel, onConfirm, danger, eyebrow: eyebrow || tr('操作确认', 'Confirm action') })
}

/** 通用模态：body 是 HTML 字符串（调用方用 esc 转义用户数据）；actions 可选 [{ label, icon?, primary?, onClick }]。
 *  closeLabel：右下角「关闭」按钮文案（默认「关闭」）；传 null/'' 则不渲染该按钮（主操作在 actions 里时用）。 */
export function modal({ title, body, footer = '', actions = [], eyebrow = tr('操作确认', 'Confirm action'), closeLabel = tr('关闭', 'Close') }) {
  openModal({ title, body, footer, actions, eyebrow, onConfirm: null, closeLabel })
}

export async function _dlgConfirm() {
  if (dlg.busy) return
  const current = owner
  const cb = dlg._onConfirm
  if (!cb) return closeModal()
  dlg.error = ''
  dlg.busy = true
  try {
    // U2：按回执关框——onConfirm 返回 false（或抛出）则留框让用户看到错误/重试；返回其他值（含 undefined）则关框。
    // 这样每个调用点只需在失败分支 return false，不必自己记 closeModal。
    const r = await cb()
    if (current !== owner) return
    if (r === false) { dlg.error = dlg.error || tr('操作失败，请重试', 'Operation failed. Try again.'); return }
    closeModal()
  } catch (e) {
    if (current === owner) dlg.error = String(e?.message || e || tr('操作失败', 'Operation failed'))
  } finally { if (current === owner) dlg.busy = false }
}
