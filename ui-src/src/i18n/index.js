// Resolve once per document: page modules also translate constants at import time.
const key = 'runiu-language'
const choices = ['auto', 'zh-CN', 'en']
function readPreference() {
  try {
    const value = window.localStorage.getItem(key)
    if (choices.includes(value)) return value
  } catch { /* Node or restricted storage */ }
  return 'auto'
}

export const languagePreference = readPreference()
const browserLanguage = typeof window !== 'undefined' && window.navigator?.language
const english = languagePreference === 'auto'
  ? !!browserLanguage && !/^zh(?:-|$)/i.test(browserLanguage)
  : languagePreference === 'en'

export function isEnglish() { return english }
export function tr(zh, en) { return english ? en : zh }

if (typeof document !== 'undefined' && document.documentElement) {
  document.documentElement.lang = tr('zh-CN', 'en')
}

export function setLanguagePreference(value) {
  if (!choices.includes(value)) return false
  try { window.localStorage.setItem(key, value) } catch { return false }
  if (value !== languagePreference) window.location.reload()
  return true
}
