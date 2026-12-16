// Processed files and engine verdicts are different measures. Never add per-engine
// counts together to infer a number of unique files or claim that a run was clean.
export function coverageNotice(task) {
  const s = task?.engineStats || {}
  const parts = []
  const av = Number(s.av_errors) || 0, yara = Number(s.yara_errors) || 0, identity = Number(s.identity_errors) || 0
  if (av > 0) parts.push(`ClamAV 未完成 ${av} 项`)
  if (yara > 0) parts.push(`YARA-X 未完成 ${yara} 项`)
  if (identity > 0) parts.push(`文件版本未确认 ${identity} 项`)
  return parts.length ? `部分检查未完成：${parts.join('；')}。建议补查。` : ''
}
export function progressOf(task) {
  const p = task?.progressPercent
  return typeof p === 'number' && Number.isFinite(p) ? Math.max(0, Math.min(100, Math.round(p))) : null
}
