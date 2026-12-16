// 检出展示：威胁名 / 检出方式 / 规则证据 三字段的中文文案。
// 原则：每条证据一行、同一行内不重复同一标签（PR-B 修复前「内置规则 · 启发式规则 · 启发式规则 · r_windows_binary」三重重复）。
const heuristicRules = new Set(['r_double_ext', 'r_ransom_note', 'r_autorun', 'r_hidden_exe_in_share', 'r_script_downloader', 'r_windows_binary', 'r_malformed_office', 'r_linux_persistence'])
// 规则中文名：与 fpk/app/engine.py 里各 r_* 的 docstring 对齐；tests/detection_display.test.mjs 锁定与后端 _HEURISTIC_RULES 同步
const ruleNames = {
  r_double_ext: '双扩展名伪装', r_ransom_note: '勒索说明文件', r_autorun: '自启动脚本', r_hidden_exe_in_share: '共享目录隐藏可执行',
  r_script_downloader: '脚本下载远程载荷', r_windows_binary: '共享目录 Windows 可执行', r_malformed_office: 'Office 文档宏自启', r_linux_persistence: 'Linux 持久化脚本',
}
const methodNames = { hash_blocklist: '哈希黑名单', heuristic: '启发式规则' }
const uniq = (arr) => arr.filter((v, i) => v && arr.indexOf(v) === i)
function method(rule) {
  if (rule === 'hash_blocklist') return methodNames.hash_blocklist
  if (heuristicRules.has(rule) || /^heuristic(?:$|:)/.test(rule)) return methodNames.heuristic
  return ''
}
const ruleId = (rule) => heuristicRules.has(rule) ? rule : String(rule || '').startsWith('heuristic:') ? String(rule).slice('heuristic:'.length) : ''
/** 规则证据的一行第三段：启发式/黑名单 → 规则中文名（ID）；其它（ClamAV/YARA）→ 威胁名（signature） */
function ruleDetail(h) {
  const id = ruleId(h.rule) || ruleId(h.signature)
  if (id) return ruleNames[id] ? `${ruleNames[id]}（${id}）` : id
  if (h.rule === 'hash_blocklist' || h.signature === 'hash_blocklist') return '哈希黑名单'
  // 裸 engine 名（heuri/clamav/yaraX）不是证据，不展示；证据行退回「内置规则 · 启发式规则」
  if (['heuri', 'clamav', 'yaraX'].includes(h.signature)) return ''
  return h.signature || h.rule || ''
}
export function signatureLabel(value) {
  // 裸 engine 名不作为检出名：heuri 退回方法名，clamav/yaraX 无方法名 → '—'
  if (value === 'heuri') return methodNames.heuristic
  if (['clamav', 'yaraX'].includes(value)) return '—'
  const label = method(value)
  if (!label) return value || '—'
  // 「启发式规则 · 双扩展名伪装（r_double_ext）」：方法 + 规则中文名 + 裸 ID
  const id = ruleId(value)
  return id && ruleNames[id] ? `${label} · ${ruleNames[id]}（${id}）` : (id ? `${label} · ${id}` : label)
}
export function detectionLabel(t) {
  if (t.engine === 'clamav') return 'ClamAV'
  if (t.engine === 'yaraX' || t.engine === 'yara') return 'YARA-X'
  // Only use a hit to explain the primary detection when its signature matches.
  const hit = t.engine === 'heuri' && t.signature && Array.isArray(t.hits)
    ? t.hits.find(h => h?.signature === t.signature && h.engine === t.engine) : null
  const specific = method(t.detectionMethod) || method(t.engine) || method(t.rule) || method(hit?.rule) || method(t.signature)
  return specific ? `内置规则 · ${specific}` : (t.engine === 'heuri' ? '内置规则' : '未知来源')
}
/** 规则证据：每条 hit 一行 = 「引擎 · 方法 · 规则中文名（ID）」，同一行内去重；多 hit 完全相同也只留一行 */
export function evidence(t) {
  const hits = Array.isArray(t.hits) ? t.hits : []
  const lines = (hits.length ? hits : [t]).filter(Boolean).map(h =>
    [detectionLabel(h).split(' · ')[0], method(h.rule) || method(h.signature) || (h.engine === 'heuri' ? methodNames.heuristic : ''), ruleDetail(h)].filter(Boolean).join(' · '))
  return uniq(lines.filter(Boolean))
}
export function matchesDetection(t, query) {
  return [t.fileName, t.displayPath, t.signature, signatureLabel(t.signature), detectionLabel(t), ...evidence(t),
          ...(Array.isArray(t.hits) ? t.hits : []).flatMap(h => [h?.rule, h?.signature])].some(v => String(v ?? '').toLowerCase().includes(query))
}
