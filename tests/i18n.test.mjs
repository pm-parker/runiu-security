import test from 'node:test'
import assert from 'node:assert/strict'
import { tr, isEnglish } from '../ui-src/src/i18n/index.js'

test('Node defaults to Chinese without browser globals', () => {
  assert.equal(isEnglish(), false)
  assert.equal(tr('扫描', 'Scan'), '扫描')
})

test('auto follows the browser; saved preferences apply on reload', async t => {
  const saved = new Map()
  let reloads = 0
  globalThis.document = { documentElement: {} }
  globalThis.window = {
    navigator: { language: 'en-US' },
    localStorage: { getItem: key => saved.get(key), setItem: (key, value) => saved.set(key, value) },
    location: { reload: () => reloads++ },
  }
  t.after(() => { delete globalThis.window; delete globalThis.document })
  const auto = await import('../ui-src/src/i18n/index.js?auto')
  assert.equal(auto.languagePreference, 'auto')
  assert.equal(document.documentElement.lang, 'en')
  assert.equal(auto.tr('扫描', 'Scan'), 'Scan')
  assert.equal(auto.setLanguagePreference('invalid'), false)
  assert.equal(auto.setLanguagePreference('zh-CN'), true)
  assert.equal(reloads, 1)
  const zh = await import('../ui-src/src/i18n/index.js?zh')
  assert.equal(zh.isEnglish(), false)
  assert.equal(document.documentElement.lang, 'zh-CN')
  window.navigator.language = 'zh-CN'
  zh.setLanguagePreference('en')
  const en = await import('../ui-src/src/i18n/index.js?en')
  assert.equal(en.isEnglish(), true)
  assert.equal(document.documentElement.lang, 'en')
  delete window.localStorage
  const restricted = await import('../ui-src/src/i18n/index.js?restricted')
  assert.equal(restricted.isEnglish(), false)
  assert.equal(restricted.setLanguagePreference('en'), false)
  assert.equal(reloads, 2)
})
