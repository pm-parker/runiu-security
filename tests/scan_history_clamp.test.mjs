import { tr } from '../ui-src/src/i18n/index.js'
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'

const text = readFileSync(new URL('../ui-src/src/scanOutcome.js', import.meta.url), 'utf8')
const { coverageNotice, coverageShort } = runInNewContext(text.replace(/^import .*$/gm, '').replace(/^export /gm, '') + '\n;({ coverageNotice, coverageShort })', { tr })

// 真机实测样本（4.0.12 / fnos-testbox）：历史表 192px 列里堆到 79px 高
const sample = { engineStats: { av_errors: 27, yara_errors: 0, identity_errors: 0 } }

test('coverageShort 给出短标签，完整说明走 title', () => {
  assert.equal(coverageShort(sample), '27 项未完成')
  assert.equal(coverageNotice(sample), '部分检查未完成：ClamAV 未完成 27 项。建议补查。')
})

test('多引擎未完成时 short 合计、notice 分列', () => {
  const t = { engineStats: { av_errors: 3, yara_errors: 2, identity_errors: 1 } }
  assert.equal(coverageShort(t), '6 项未完成')
  assert.equal(coverageNotice(t), '部分检查未完成：ClamAV 未完成 3 项；YARA-X 未完成 2 项；文件版本未确认 1 项。建议补查。')
})

test('无未完成项两者都为空（不渲染 small）', () => {
  assert.equal(coverageShort({ engineStats: { av_errors: 0 } }), '')
  assert.equal(coverageShort({}), '')
  assert.equal(coverageShort(null), '')
})

test('ScanLaunch.vue 历史表结果列使用短标签 + title 全文；范围列 small 有 title', () => {
  const vue = readFileSync(new URL('../ui-src/src/pages/ScanLaunch.vue', import.meta.url), 'utf8')
  assert.match(vue, /class="adm-warn ops-cover" :title="coverageNotice\(s\)">\{\{ coverageShort\(s\) \}\}/)
  assert.match(vue, /<small :title="historyScope\(s\)">/)
})

test('workbench.css 对历史表 small 做 2 行截断', () => {
  const css = readFileSync(new URL('../ui-src/src/workbench.css', import.meta.url), 'utf8')
  assert.match(css, /\.ops-table td small,\.ops-result \.ops-cover \{[^}]*-webkit-line-clamp:2/)
})
