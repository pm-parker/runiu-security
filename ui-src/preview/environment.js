window.__RUNIU_DEMO__ = true

// CSP 不阻止顶层导航；仅保留应用内的 hash 链接。
function blockExternal(event) {
  const link = event.target.closest?.('a[href], area[href]')
  const href = link?.getAttribute('href')
  if (!link || (href.startsWith('#') && href !== '#offline-docs')) return
  event.preventDefault()
  window.alert('脱机演示不打开外部链接。')
}
document.addEventListener('click', blockExternal, true)
document.addEventListener('auxclick', blockExternal, true)
window.open = () => {
  window.alert('脱机演示不打开外部窗口。')
  return null
}
