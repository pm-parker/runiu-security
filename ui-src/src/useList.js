import { tr } from './i18n/index.js'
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
  const msg = r.error?.message || tr('请求失败', 'Request failed')
  if (state.items.length) { state.refreshFailed = msg; return r }   // 保留表格/勾选/滚动
  state.err = msg; return r
}

/** 预取句柄 → 初始 state 片段。句柄为空/取不到/没 items → null（调用方走原来的「loading=true 空列表」）。
 *  必须看 pre.items 而不是看 map 结果：合法的 /scans 回包永远有 items（空数组=真没记录，该显示「暂无」）；
 *  没有Items 的对象（{}）不是合法回包，不能把它当「已加载且为空」。 */
function _initial(initial, map) {
  let pre = null
  try { pre = initial?.take?.() ?? null } catch { pre = null }
  if (!pre || !Array.isArray(pre.items)) return null
  const items = map(pre) || []
  return { items, total: pre.total ?? items.length, loadedAt: Date.now() }
}

export function useList(fetcher, { map = (d) => d?.items ?? [], initial = null } = {}) {
  // initial：可选的一次性预取句柄（{ take(): data|null }）。有数据 → 直接用，loading 从一开始就是 false，
  // 模板不出现「加载中」；没数据（预取失败/已被消费）→ 行为与以前完全一致。take() 后句柄清空，不会两次拿到同一快照。
  const pre = _initial(initial, map)
  const state = reactive({
    items: pre?.items ?? [], total: pre?.total ?? 0,
    loading: pre === null, err: '', refreshFailed: '', loadedAt: pre?.loadedAt ?? null,
  })
  let seq = 0, last = pre?.items ?? null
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
