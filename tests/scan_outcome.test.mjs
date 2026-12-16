import test from 'node:test'
import assert from 'node:assert/strict'
import {coverageNotice, progressOf} from '../ui-src/src/scanOutcome.js'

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
