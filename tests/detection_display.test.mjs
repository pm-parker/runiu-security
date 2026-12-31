import { tr } from '../ui-src/src/i18n/index.js'
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'

const text = readFileSync(new URL('../ui-src/src/detectionDisplay.js', import.meta.url), 'utf8')
const mod = runInNewContext(text.replace(/^import .*$/gm, '').replace(/^export /gm, '') + '\n;({ signatureLabel, detectionLabel, evidence, matchesDetection, heuristicRules, ruleNames })', { tr })
const { signatureLabel, detectionLabel, evidence, matchesDetection, heuristicRules, ruleNames } = mod

// 真机实测样本（4.0.12 / fnos-testbox）：修复前 evidence 返回 '内置规则 · 启发式规则 · 启发式规则 · r_windows_binary'
const real = {
  engine: 'heuri', signature: 'r_windows_binary', detectionMethod: 'heuristic',
  hits: [{ engine: 'heuri', rule: 'r_windows_binary', signature: 'r_windows_binary' }],
}

test('规则证据同一行不重复标签，并给出规则中文名', () => {
  const lines = evidence(real)
  assert.equal(lines.length, 1)
  assert.equal(lines[0], '内置规则 · 启发式规则 · 共享目录 Windows 可执行（r_windows_binary）')
  assert.ok(!/启发式规则 · 启发式规则/.test(lines[0]), '不应出现重复的方法标签')
})

test('多条相同 hit 合并为一行；不同 hit 各一行', () => {
  const t = { ...real, hits: [...real.hits, ...real.hits, { engine: 'clamav', rule: 'clamav', signature: 'Eicar-Test-Signature' }] }
  assert.deepEqual(evidence(t), ['内置规则 · 启发式规则 · 共享目录 Windows 可执行（r_windows_binary）', 'ClamAV · Eicar-Test-Signature'])
})

test('检出方式保持原语义：内置规则 · 方法', () => {
  assert.equal(detectionLabel(real), '内置规则 · 启发式规则')
  assert.equal(detectionLabel({ engine: 'clamav' }), 'ClamAV')
  assert.equal(detectionLabel({ engine: 'heuri', signature: 'heuri' }), '内置规则')
})

test('检出名（列表列）带中文名和裸 ID；哈希黑名单不重复', () => {
  assert.equal(signatureLabel('r_double_ext'), '启发式规则 · 双扩展名伪装（r_double_ext）')
  assert.equal(signatureLabel('hash_blocklist'), '哈希黑名单')
  assert.equal(signatureLabel('Eicar-Test-Signature'), 'Eicar-Test-Signature')
  assert.equal(signatureLabel('heuri'), '启发式规则')   // 裸 engine 名不作为检出名，退回方法名（CI fixture 回归）
  assert.equal(signatureLabel('clamav'), '—')
  assert.equal(signatureLabel(''), '—')
})

test('CI fixture 回归：{engine:heuri,signature:heuri,rule:heuri} 这种无规则 ID 的 hit，证据/检出名都不出裸 heuri', () => {
  const fixture = { engine: 'heuri', signature: 'heuri', rule: 'heuri' }
  assert.doesNotMatch(evidence(fixture).join('|'), /\bheuri\b/i)
  assert.equal(evidence(fixture).join('|'), '内置规则 · 启发式规则')   // 退回方法名，不是空（vm context 数组原型不同，用 join 比较）
  assert.doesNotMatch(detectionLabel(fixture) + signatureLabel(fixture.signature), /\bheuri\b/i)
  // 正常 ClamAV fixture 也不出裸 clamav
  const av = { engine: 'clamav', signature: 'Eicar-Test-Signature', rule: 'Eicar-Test-Signature' }
  assert.equal(evidence(av)[0], 'ClamAV · Eicar-Test-Signature')
})

test('搜索命中中文名也能找到（matchesDetection 含 ruleNames）', () => {
  assert.ok(matchesDetection({ ...real, fileName: 'a.exe', displayPath: '/x/a.exe' }, 'windows 可执行'))
  assert.ok(matchesDetection({ ...real, fileName: 'a.exe', displayPath: '/x/a.exe' }, 'r_windows_binary'))
  assert.ok(!matchesDetection({ ...real, fileName: 'a.exe', displayPath: '/x/a.exe' }, '勒索'))
})

test('前端规则表与后端 _HEURISTIC_RULES 完全同步（防止后端新增规则前端显示裸 ID）', () => {
  const py = readFileSync(new URL('../fpk/app/detections.py', import.meta.url), 'utf8')
  const m = py.match(/_HEURISTIC_RULES = frozenset\(\(([\s\S]*?)\)\)/)
  assert.ok(m, '后端 _HEURISTIC_RULES 定义应可被找到')
  const backend = [...m[1].matchAll(/"([a-z_]+)"/g)].map(x => x[1]).sort()
  assert.deepEqual([...heuristicRules].sort(), backend)
  assert.deepEqual(Object.keys(ruleNames).sort(), backend, '每条规则都应有中文名')
})
