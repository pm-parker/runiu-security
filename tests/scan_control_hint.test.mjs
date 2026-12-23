import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

globalThis.location = { pathname: '/ui/' }   // core.js 顶层 router 读 location（同 task_slot.test.mjs）
const core = await import('../ui-src/src/core.js')
const { scanControlHint, scanCommandText } = core

// 真机实测样本（4.0.12 / fnos-testbox）：custom 扫描，已扫 775 检出 0
const scan = { id: 's1', mode: 'custom', scannedFiles: 775, detectedFiles: 0, state: 'running' }

test('顶栏任务条三按钮 + 任务详情页两按钮都有 title，文案与 aria-label 语义一致', () => {
  const app = readFileSync(new URL('../ui-src/src/App.vue', import.meta.url), 'utf8')
  // 扫描中心发起页（ScanLaunch）已不再渲染当前任务区块，控制按钮只在任务详情页（ScanTask）
  const scanVue = readFileSync(new URL('../ui-src/src/pages/ScanTask.vue', import.meta.url), 'utf8')
  assert.doesNotMatch(readFileSync(new URL('../ui-src/src/pages/ScanLaunch.vue', import.meta.url), 'utf8'), /scanControl\(/, '发起页不应再有暂停/停止控制')
  // 顶栏：暂停/继续、停止、详情
  assert.match(app, /:title="scanControlHint\(active, active\.state === 'paused' \? 'resume' : 'pause'\)"/)
  assert.match(app, /:title="scanControlHint\(active, 'stop'\)"/)
  assert.match(app, /:title="scanControlHint\(active, 'details'\)"/)
  // 任务详情页：暂停/继续、停止（无 aria-label，按钮文字可见，title 是补充）
  assert.match(scanVue, /:title="scanControlHint\(live, live\.state === 'paused' \? 'resume' : 'pause'\)"/)
  assert.match(scanVue, /:title="scanControlHint\(live, 'stop'\)"/)
})

test('暂停提示说明结果保留 + 可继续；停止提示说明保留结果但不再执行', () => {
  assert.equal(scanControlHint(scan, 'pause'), '暂停指定目录扫描（已扫 775、检出 0）；已处理的结果保留，可随时继续')
  assert.equal(scanControlHint(scan, 'stop'), '停止指定目录扫描（已扫 775、检出 0）；已处理的结果和检出记录保留，未检查部分不再执行')
  assert.equal(scanControlHint(scan, 'resume'), '从暂停处继续指定目录扫描（已扫 775、检出 0）')
  assert.equal(scanControlHint(scan, 'details'), '查看指定目录扫描（已扫 775、检出 0）的进度和详情')
})

test('无任务 / 未知 op 返回空串（不渲染 title 属性）', () => {
  assert.equal(scanControlHint(null, 'pause'), '')
  assert.equal(scanControlHint(scan, 'bogus'), '')
  assert.equal(scanCommandText(null), '')
})

test('MODE_LABEL 未知 mode 不崩，回退「扫描」', () => {
  const s = { ...scan, mode: 'weird' }
  assert.equal(scanControlHint(s, 'pause'), '暂停扫描（已扫 775、检出 0）；已处理的结果保留，可随时继续')
})
