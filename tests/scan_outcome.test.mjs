import test from 'node:test'
import assert from 'node:assert/strict'
import {coverageNotice, coverageShort, progressOf} from '../ui-src/src/scanOutcome.js'

test('unknown progress is distinct from an actual zero; no verdict is invented for old tasks', () => {
  assert.equal(progressOf({progressPercent:null}), null)
  assert.equal(progressOf({progressPercent:0}), 0)
  assert.equal(progressOf({progressPercent:48.8}), 49)
  assert.equal(coverageNotice({state:'completed',detectedFiles:0}), '')
})
test('a completed run still reports missing engine coverage and does not add counts across engines', () => {
  const notice=coverageNotice({state:'completed',engineStats:{av_errors:1,yara_errors:1,identity_errors:1}})
  for(const text of ['部分检查未完成','ClamAV 未完成 1','YARA-X 未完成 1','文件版本未确认 1']) assert.ok(notice.includes(text))
  assert.doesNotMatch(notice,/3 个文件|未发现威胁/)
})

test('partial (truncated container) is worded differently from unfinished and never says 建议补查', () => {
  // 4.2.49：被 clamd 递归限制截断的文件——不是失败，补查无意义，措辞必须区分
  const partialOnly=coverageNotice({state:'completed',engineStats:{av_partial:3}})
  assert.match(partialOnly, /3 个压缩包\/容器文件未能完整展开/)
  assert.doesNotMatch(partialOnly, /建议补查/, 'partial 不该提示补查')
  assert.doesNotMatch(partialOnly, /未完成/, 'partial 不是「未完成」')
  const both=coverageNotice({state:'completed',engineStats:{av_errors:2,av_partial:1}})
  assert.match(both, /ClamAV 未完成 2 项.*建议补查/)
  assert.match(both, /1 个压缩包/)
  assert.equal(coverageNotice({state:'completed',engineStats:{av_partial:0}}), '', '零 partial 不出告警')
})
test('coverageShort tags partial separately from unfinished count', () => {
  const t=coverageShort({state:'completed',engineStats:{av_errors:1,av_partial:2}})
  assert.equal(t, '1 项未完成 · 2 项部分检查')
  assert.equal(coverageShort({state:'completed',engineStats:{av_partial:5}}), '5 项部分检查')
})
