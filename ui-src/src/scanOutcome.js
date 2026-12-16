// Processed files and engine verdicts are different measures. Never add per-engine
// counts together to infer a number of unique files or claim that a run was clean.
const parts = (task) => {
  const s = task?.engineStats || {}
  const out = []
  const av = Number(s.av_errors) || 0, yara = Number(s.yara_errors) || 0, identity = Number(s.identity_errors) || 0
  if (av > 0) out.push(`ClamAV 未完成 ${av} 项`)
  if (yara > 0) out.push(`YARA-X 未完成 ${yara} 项`)
  if (identity > 0) out.push(`文件版本未确认 ${identity} 项`)
  return out
}
/** 完整说明（活动任务面板 / 历史表 title 悬浮）：「部分检查未完成：ClamAV 未完成 27 项；…。建议补查。」 */
export function coverageNotice(task) {
  const p = parts(task)
  return p.length ? `部分检查未完成：${p.join('；')}。建议补查。` : ''
}
/** 历史表结果列的短标签：「27 项未完成」（避免 192px 列里堆 4 行，PR-D） */
export function coverageShort(task) {
  const p = parts(task)
  if (!p.length) return ''
  const n = (task?.engineStats || {})
  const total = (Number(n.av_errors) || 0) + (Number(n.yara_errors) || 0) + (Number(n.identity_errors) || 0)
  return `${total} 项未完成`
}
export function progressOf(task) {
  const p = task?.progressPercent
  return typeof p === 'number' && Number.isFinite(p) ? Math.max(0, Math.min(100, Math.round(p))) : null
}
