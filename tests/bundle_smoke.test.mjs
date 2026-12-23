// 对真实构建产物做冒烟：Vite 构建成功 ≠ app 能挂上（如 setup 里引用 TDZ 变量会让整个 app 静默不渲染，
// 只有 CI 的 Chrome E2E 能抓到）。这里用 jsdom 直接加载 fpk/app/ui/index.html + assets，断言 <main> 出现。
// 产物不存在时跳过（CI 先 build 再 node --test，所以会跑；本地未 build 时 skip 不报错）。
//
// 真正加载在子进程 tests/bundle_smoke_child.mjs 里做：app 的轮询定时器 / jsdom 句柄会挂住 event loop，
// 在 node --test 的并行文件模式下拖死整批；子进程跑完直接退出，不污染同批测试。
import test from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const index = join(root, 'fpk/app/ui/index.html')

test('构建产物冒烟：真实 bundle 在 jsdom 里能挂载出 <main>', { skip: !existsSync(index) }, () => {
  const r = spawnSync(process.execPath, [join(root, 'tests/bundle_smoke_child.mjs')], { encoding: 'utf8', timeout: 60_000 })
  if (r.error) throw r.error
  assert.equal(r.status, 0, '冒烟子进程失败：\n' + (r.stdout || '') + '\n' + (r.stderr || ''))
  assert.match(r.stdout, /MAIN_OK/)
})
