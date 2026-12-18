import test from 'node:test'
import assert from 'node:assert/strict'
import { coverageNotice, coverageShort } from '../ui-src/src/scanOutcome.js'

const task = {engineStats: {kvrt_requested: 5, kvrt_attempted: 3, kvrt_checked: 1, kvrt_unknown: 4}}
test('directory starts and per-file evidence are different', () => {
  for (const state of ['running', 'completed']) {
    const text = coverageNotice({...task, state})
    for (const label of ['候选 5', '已启动目录检查涉及 3', '已核实检查 1', '逐文件证明未知 4']) assert.ok(text.includes(label))
    assert.doesNotMatch(text, /失败|安全|未完成/)
  }
  assert.match(coverageShort(task), /未知 4/)
})
test('errors, skips and unknown are not summed', () => {
  const failed = {engineStats: {...task.engineStats, kvrt_errors: 1, kvrt_skipped: 2}}
  for (const text of [coverageNotice(failed), coverageShort(failed)]) {
    assert.match(text, /失败 1/)
    assert.match(text, /跳过 2/)
    assert.match(text, /未知 4/)
  }
})
test('legacy checked is not per-file proof', () => {
  assert.equal(coverageNotice({engineStats: {kvrt_checked: 99}}), '')
  assert.equal(coverageShort({engineStats: {kvrt_checked: 99}}), '')
})
