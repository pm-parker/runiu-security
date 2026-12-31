import { tr } from './i18n/index.js'
// Processed files and engine verdicts are different measures. Never add per-engine
// counts together to infer a number of unique files or claim that a run was clean.
const parts = (task) => {
  const s = task?.engineStats || {}
  const out = []
  const av = Number(s.av_errors) || 0, yara = Number(s.yara_errors) || 0, identity = Number(s.identity_errors) || 0
  if (av > 0) out.push(tr(`ClamAV 未完成 ${av} 项`, `ClamAV incomplete: ${av}`))
  if (yara > 0) out.push(tr(`YARA-X 未完成 ${yara} 项`, `YARA-X incomplete: ${yara}`))
  if (identity > 0) out.push(tr(`文件版本未确认 ${identity} 项`, `Unverified file versions: ${identity}`))
  return out
}
/** 完整说明（活动任务面板 / 历史表 title 悬浮）：「部分检查未完成：ClamAV 未完成 27 项；…。建议补查。」 */
export function coverageNotice(task) {
  const p = parts(task)
  const s = task?.engineStats || {}
  const notices = p.length ? [tr(`部分检查未完成：${p.join('；')}。建议补查。`, `Some checks were incomplete: ${p.join('; ')}. A follow-up scan is recommended.`)] : []
  // 4.2.49：被 clamd 递归限制截断的容器文件（zip 展开超 400MB / 条目超 1 万 / 嵌套容器）——
  // 不是失败，是「只扫了外层能确认的部分」；补查无意义（结果相同），措辞必须与「未完成」区分，否则用户会反复点补查。
  const partial = Number(s.av_partial) || 0
  if (partial > 0) notices.push(tr(`ClamAV 对 ${partial} 个压缩包/容器文件未能完整展开检查（已超出引擎递归限制），这些文件不会计入扫描缓存。`, `ClamAV could not fully unpack ${partial} archives or containers due to recursion limits. These files are excluded from the scan cache.`))
  const k = []
  // 旧任务的 checked 曾按候选数写入，不能反推逐文件证据。
  if (s.kvrt_requested > 0) {
    k.push(tr(`候选 ${s.kvrt_requested} 个文件`, `candidate files: ${s.kvrt_requested}`), tr(`已启动目录检查涉及 ${s.kvrt_attempted} 个候选`, `candidates in started directory scans: ${s.kvrt_attempted}`),
      tr(`已核实检查 ${s.kvrt_checked} 个`, `verified checks: ${s.kvrt_checked}`), tr(`逐文件证明未知 ${s.kvrt_unknown} 个`, `files without individual verification: ${s.kvrt_unknown}`))
  }
  if (s.kvrt_errors > 0) k.push(tr(`失败 ${s.kvrt_errors} 项`, `failed: ${s.kvrt_errors}`))
  if (s.kvrt_skipped > 0) k.push(tr(`跳过 ${s.kvrt_skipped} 个文件`, `files skipped: ${s.kvrt_skipped}`))
  if (k.length) notices.push(tr(`Kaspersky：${k.join('，')}。`, `Kaspersky: ${k.join(', ')}.`))
  return notices.join(' ')
}
/** 历史表结果列的短标签：「27 项未完成」（避免 192px 列里堆 4 行，PR-D） */
export function coverageShort(task) {
  const n = task?.engineStats || {}
  const total = (Number(n.av_errors) || 0) + (Number(n.yara_errors) || 0) + (Number(n.identity_errors) || 0)
  const tags = total ? [tr(`${total} 项未完成`, `${total} incomplete`)] : []
  const partial = Number(n.av_partial) || 0
  if (partial > 0) tags.push(tr(`${partial} 项部分检查`, `${partial} partially checked`))
  if (n.kvrt_errors > 0) tags.push(tr(`KVRT 失败 ${n.kvrt_errors}`, `KVRT failures: ${n.kvrt_errors}`))
  if (n.kvrt_unknown > 0) tags.push(tr(`逐文件未知 ${n.kvrt_unknown}`, `Unverified files: ${n.kvrt_unknown}`))
  if (n.kvrt_skipped > 0) tags.push(tr(`KVRT 跳过 ${n.kvrt_skipped}`, `KVRT skipped: ${n.kvrt_skipped}`))
  if (n.kvrt_requested > 0 && !tags.length) tags.push(tr(`KVRT 已核实 ${n.kvrt_checked}`, `KVRT verified: ${n.kvrt_checked}`))
  return tags.join(' · ')
}
export function progressOf(task) {
  const p = task?.progressPercent
  return typeof p === 'number' && Number.isFinite(p) ? Math.max(0, Math.min(100, Math.round(p))) : null
}

/** 终态任务的唯一结果分类（弹窗 / toast / 历史 Badge / 详情页共用）。
 *  - failed  ：后端标记失败，或「已停止」但带 error（异常中止，非用户主动）
 *  - stopped ：用户主动停止
 *  - infected：完成且有检出（按检出文件数，不按引擎计数相加）
 *  - clean   ：完成且无检出
 *  非终态返回 null。 */
export function outcomeOf(s) {
  if (!s || typeof s !== 'object') return null
  if (s.state === 'failed') return 'failed'
  if (s.state === 'stopped') return s.error ? 'failed' : 'stopped'
  if (s.state !== 'completed') return null
  return (Number(s.detectedFiles) || 0) > 0 ? 'infected' : 'clean'
}
export const OUTCOME_LABEL = { clean: tr('未发现威胁', 'No threats found'), infected: tr('发现威胁', 'Threats found'), stopped: tr('已停止', 'Stopped'), failed: tr('失败', 'Failed') }

/** 跨页终态 sticky toast 的文案与语气（App.vue 常驻 watch 用；任务页内不 toast，直接弹窗）。 */
export const TOAST_KEY = 'scan-done'
export function outcomeToast(scan, modeLabel) {
  const o = outcomeOf(scan), name = modeLabel || tr('扫描', 'Scan')
  if (!o) return null
  const text = o === 'clean' ? tr(`${name}完成，未发现威胁`, `${name} complete. No threats found.`)
    : o === 'infected' ? tr(`${name}完成，发现 ${Number(scan.detectedFiles) || 0} 个威胁`, `${name} complete. Threats found: ${Number(scan.detectedFiles) || 0}.`)
    : o === 'stopped' ? tr(`${name}已停止`, `${name} stopped`) : tr(`${name}失败`, `${name} failed`)
  const tone = o === 'infected' || o === 'failed' ? 'danger' : o === 'clean' ? 'success' : 'info'
  return { text, tone, icon: o === 'clean' ? 'shield' : 'alert' }
}
