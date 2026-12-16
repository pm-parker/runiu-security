// Persisted hits keep the original rule; older servers collapsed their engine to heuri.
const heuristicRules = new Set(['r_double_ext', 'r_ransom_note', 'r_autorun', 'r_hidden_exe_in_share', 'r_script_downloader', 'r_windows_binary', 'r_malformed_office', 'r_linux_persistence'])
function method(rule) {
  if (rule === 'hash_blocklist') return '哈希黑名单'
  if (heuristicRules.has(rule) || /^heuristic(?:$|:)/.test(rule)) return '启发式规则'
  return ''
}
export function signatureLabel(value) {
  if (value === 'heuri') return '内置规则'
  const label = method(value)
  if (!label) return value || '—'
  const id = heuristicRules.has(value) ? value : String(value).split(':').slice(1).join(':')
  return id ? `${label} · ${id}` : label
}
export function detectionLabel(t) {
  if (t.engine === 'clamav') return 'ClamAV'
  if (t.engine === 'yaraX' || t.engine === 'yara') return 'YARA-X'
  // Only use a hit to explain the primary detection when its signature matches.
  const hit = t.engine === 'heuri' && t.signature && Array.isArray(t.hits)
    ? t.hits.find(h => h?.signature === t.signature && h.engine === t.engine) : null
  const specific = method(t.detectionMethod) || method(t.engine) || method(t.rule) || method(hit?.rule) || method(t.signature)
  if (specific) return `内置规则 · ${specific}`
  return t.engine === 'heuri' ? '内置规则' : '未知来源'
}
export function evidence(t) {
  return (Array.isArray(t.hits) ? t.hits : []).filter(Boolean).map(h => [detectionLabel(h), ...new Set([h.rule, h.signature].filter(Boolean).map(signatureLabel))].join(' · '))
}
export function matchesDetection(t, query) {
  return [t.fileName, t.displayPath, t.signature, signatureLabel(t.signature), detectionLabel(t), ...evidence(t)].some(v => String(v ?? '').toLowerCase().includes(query))
}
