// U1：列表页加载原语（无浏览器依赖，可被 node 直接 import 测试）。
// 语义：
//   - 首载失败：loading=false, err 有值, items=[] → 模板显示 Empty + 重试按钮
//   - 有数据后刷新失败：items/err 不动，refreshFailed=msg → 表格照常显示，顶部小条提示
//   - 请求序号守卫：只有最新一次发出的请求回包才生效（处置后的新列表不被 onPoll 旧回包推翻）
//   - 内容不变时不替换 items 引用（减少重渲染，保留勾选/滚动）
import { reactive, computed } from 'vue'

/** 两列表内容是否相同（引用相同或 JSON 相同） */
export function sameItems(a, b) {
  if (!a || !b || a.length !== b.length) return false
  return a.every((x, i) => x === b[i] || JSON.stringify(x) === JSON.stringify(b[i]))
}

function _fail(state, r) {
  const msg = r.error?.message || '请求失败'
  if (state.items.length) { state.refreshFailed = msg; return r }   // 保留表格/勾选/滚动
  state.err = msg; return r
}

export function useList(fetcher, { map = (d) => d?.items ?? [] } = {}) {
  const state = reactive({ items: [], total: 0, loading: true, err: '', refreshFailed: '', loadedAt: null })
  let seq = 0, last = null
  async function load() {
    const my = ++seq
    let r
    try { r = await fetcher() } catch (e) { r = { ok: false, error: { message: String(e?.message || e) } } }
    if (my !== seq) return r          // 已有更新的请求在路上，本次回包作废
    state.loading = false
    if (!r.ok) return _fail(state, r)
    const items = map(r.data) || []
    if (!sameItems(items, last)) state.items = items
    last = items
    state.total = r.data?.total ?? items.length
    state.err = ''; state.refreshFailed = ''; state.loadedAt = Date.now()
    return r
  }
  return Object.assign(state, { load, hasData: computed(() => state.items.length > 0) })
}
