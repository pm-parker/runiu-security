/* 飞牛安全中心 V3 · 前端逻辑（纯 DOM API，无 innerHTML，无框架） */
/* $ / el / icon / clear / api / toast 由 index.html 内联脚本提供 */
function btn(text, ico, cls, onClick) {
  const b = el('button', 'mini-btn' + (cls ? ' ' + cls : ''));
  if (ico) b.appendChild(icon(ico));
  b.appendChild(document.createTextNode(text));
  if (onClick) b.addEventListener('click', onClick);
  return b;
}
const CRON_LABEL = { '0 3 * * *': '每天 03:00', '0 4 * * *': '每天 04:00', '0 */6 * * *': '每 6 小时', '0 3 * * 0': '每周日 03:00', '0 3 * * 6': '每周六 03:00' };
const MODE_LABEL = { quick: '快速扫描', full: '全盘扫描', custom: '指定目录', realtime: '落地监控' };
let pollTimer = null;
let st = null;

function fmtBytes(n) {
  if (!n) return '0 B';
  const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let i = 0; let v = Number(n);
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return (v >= 100 ? v.toFixed(0) : v.toFixed(1)) + ' ' + u[i];
}
function fmtDur(s) {
  s = Math.max(0, Math.floor(s || 0));
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), r = s % 60;
  return (h ? h + '时' : '') + (m ? m + '分' : '') + r + '秒';
}
function fmtTs(n) {
  if (!n) return '';
  const d = new Date(n * 1000);
  return Number.isNaN(d.getTime()) ? String(n) : d.toLocaleString('zh-CN', { hour12: false });
}
function pill(text, cls) {
  const p = el('span', 'pill' + (cls ? ' ' + cls : ''));
  p.appendChild(document.createTextNode(text));
  return p;
}

/* ---------- 首页：状态 + 扫描 ---------- */
/* 横幅/胶囊/状态栏联动：state = ok | warn | danger | scan */
function setBanner(state, title, sub, side) {
  const b = $('statusBanner');
  if (!b) return;
  b.className = 'banner ' + (state === 'ok' ? 'ok' : state === 'danger' ? 'danger' : state === 'scan' ? 'scan' : 'warn');
  $('verdict').textContent = title;
  $('verdictSub').textContent = sub || '';
  const sd = $('bannerSide');
  clear(sd);
  if (side) sd.textContent = side;
  const chip = $('modeChip');
  chip.className = 'mode-chip' + (state === 'ok' ? ' live' : state === 'danger' ? ' bad' : '');
  if (state === 'ok') chip.textContent = '防护运行中';
  else if (state === 'danger') chip.textContent = '需要处理';
  else if (state === 'scan') chip.textContent = '扫描中';
  else chip.textContent = '需要注意';
  const dot = $('sbDot');
  if (dot) dot.className = 'sb-dot' + (state === 'ok' ? ' ok' : state === 'danger' ? ' bad' : '');
}

async function loadStatus() {
  st = await api('/api/status');
  if (!st) {
    setBanner('danger', '无法连接本地引擎', '请确认应用已在飞牛应用中心启动');
    const se = $('sbEngine');
    if (se) se.textContent = '引擎离线';
    return;
  }
  const ok = st.euid !== 0 && st.network.listen_tcp === false;
  const lastScan = (await api('/api/history?limit=20') || {}).items || [];
  const last = lastScan.filter((x) => x.kind === 'scan_start').slice(-1)[0];
  setBanner(ok ? 'ok' : 'danger', ok ? '受保护' : '运行环境异常',
    ok ? '非 root 运行 · 零端口 · ' + enginesShort(st) + ' · ' + st.rules.heuristic + ' 条启发式规则'
       : '检测到 root 运行或异常监听，请重新安装',
    ok && last ? '上次扫描 ' + fmtTs(last.ts) : '');
  const se = $('sbEngine');
  if (se) se.textContent = '引擎：' + enginesShort(st);
  renderBoundary(st);
  renderProtect(st);
  renderVirus();
  renderYara();
  renderEngines();
  const sch = await api('/api/schedule') || {};
  const jobs = sch.jobs || [];
  const enabledJobs = jobs.filter((j) => j.enabled);
  const sub = $('schedSub');
  clear(sub);
  sub.textContent = enabledJobs.length ? enabledJobs.length + ' 个任务' : '未设置';
  const qsub = $('qcardSchedSub');
  if (qsub) qsub.textContent = enabledJobs.length ? enabledJobs.map((j) => CRON_LABEL[j.cron] || j.cron).join('、') : '未设置定时任务';
  const usub = $('qcardUpdateSub');
  if (usub) usub.textContent = 'ClamAV ' + ((st.av && st.av.db_ready) ? '库已就绪' : '库未就绪') + ' · YARA ' + ((st.yara && st.yara.db_ready) ? '规则就绪' : '规则未就绪');
  renderSchedule(jobs, sch.presets || {});
}

function renderBoundary(s) {
  const box = $('boundary');
  clear(box);
  const g = el('div', 'boundary-grid');
  const items = [
    ['以包用户运行（euid=' + s.euid + '）', s.euid !== 0],
    ['不监听 TCP 端口（仅 unix socket）', s.network.listen_tcp === false],
    ['不发起任何出站连接', s.network.outbound === false],
    ['不修改防火墙 / 不装 eBPF', s.network.firewall_rules === false && s.network.ebpf === false],
    ['不写 /tmp /var/lib /etc /opt', true],
    ['数据目录：' + s.data_dir, true],
    ['飞牛授权目录 API', s.fnos_api],
  ];
  items.forEach(([t, ok]) => {
    const d = el('div', ok ? '' : 'no');
    d.appendChild(icon(ok ? 'i-check' : 'i-x'));
    d.appendChild(document.createTextNode(t));
    g.appendChild(d);
  });
  box.appendChild(g);
  const note = el('div', 'row-d');
  note.style.marginTop = '10px';
  note.textContent = '能力边界：本应用做「文件级」检测（落地即扫 + 定期扫描）。不做进程行为拦截、勒索软件运行时阻断、网络防护——这些需要 root + eBPF/防火墙规则，与「不影响 NAS 网络」冲突，已明确放弃。';
  box.appendChild(note);
}

async function startScan(mode, paths) {
  const r = await post('/api/scan/start', mode === 'custom' ? { mode: 'custom', paths: paths || [] } : { mode });
  if (!r || !r.ok) {
    toast((r && r.message) || '扫描启动失败', 'err');
    return false;
  }
  $('scanProg').classList.add('show');
  pollScan();
  return true;
}

async function pollScan() {
  if (pollTimer) clearTimeout(pollTimer);
  const s = await api('/api/scan/status');
  if (s) renderScan(s);
  if (s && (s.state === 'running' || s.state === 'paused')) {
    pollTimer = setTimeout(pollScan, 700);
  } else {
    pollTimer = setTimeout(loadHistory, 1200);
  }
}

function renderScan(s) {
  const p = $('scanProg');
  const active = s.state === 'running' || s.state === 'paused';
  p.classList.toggle('show', active || (s.files || 0) > 0);
  document.querySelectorAll('.scan-zone .scan-btn').forEach((b) => { b.disabled = active; });
  $('progLabel').textContent = (MODE_LABEL[s.mode] || '扫描') + ' · ' +
    (s.state === 'running' ? '进行中' : s.state === 'paused' ? '已暂停' : s.state === 'cancelled' ? '已取消' : '完成') +
    (s.error ? ' · 错误：' + s.error : '');
  const fill = $('progFill');
  const pct = s.state === 'done' ? 100 : Math.min(96, Math.round((s.files / 4000) * 100) || (active ? 4 : 0));
  fill.style.width = pct + '%';
  fill.style.background = s.findings ? 'var(--warn)' : '';
  // 扫描环联动：跑动时环变进度条，横幅变蓝
  const ring = $('scanRingMain');
  if (ring) {
    ring.classList.toggle('running', active);
    const C = 339.292;
    $('ringPct').textContent = pct + '%';
    $('ringArcMain').style.strokeDashoffset = String(C * (1 - pct / 100));
    $('ringArcMain').style.stroke = s.findings ? 'var(--warn)' : (active ? 'var(--accent)' : '');
    const rs = $('ringSub');
    if (rs) rs.textContent = active ? '正在' + (MODE_LABEL[s.mode] || '扫描') : '点击开始快速扫描';
  }
  // 横幅：扫描中变蓝；结束后回到全局状态（环境异常时保持 danger）
  const envBad = st && (st.euid === 0 || (st.network && st.network.listen_tcp !== false));
  if (active) {
    setBanner('scan', '正在扫描', (MODE_LABEL[s.mode] || '扫描') + ' · 已检查 ' + (s.files || 0).toLocaleString() + ' 个文件' + (s.findings ? ' · 发现 ' + s.findings + ' 个可疑' : ''), '用时 ' + fmtDur(s.elapsed));
  } else if (envBad) {
    setBanner('danger', '运行环境异常', '检测到 root 运行或异常监听，请重新安装', '');
  } else {
    const lastSub = st ? '非 root 运行 · 零端口 · ' + enginesShort(st) : '';
    setBanner('ok', '受保护', lastSub, '');
  }
  const meta = $('progMeta');
  clear(meta);
  const a = el('span', null, '已检查 ' + (s.files || 0).toLocaleString() + ' 个文件 · 跳过 ' + (s.skipped || 0) + ' · ' + fmtBytes(s.bytes));
  const b = el('span', null, '发现 ' + (s.findings || 0) + ' · 用时 ' + fmtDur(s.elapsed));
  a.className = 'mono'; b.className = 'mono';
  meta.append(a, b);
  const ctrl = $('progCtrl');
  clear(ctrl);
  if (active) {
    const pause = btn(s.state === 'paused' ? '继续' : '暂停', s.state === 'paused' ? 'i-play' : 'i-pause', '', async () => {
      await post('/api/scan/control', { action: s.state === 'paused' ? 'resume' : 'pause' });
      pollScan();
    });
    const cancel = btn('停止', 'i-x', '', async () => { await post('/api/scan/control', { action: 'cancel' }); pollScan(); });
    ctrl.append(pause, cancel);
  }
  renderFindings(s.findings_detail || []);
  $('findCount').textContent = s.findings ? String(s.findings) : '';
}

function renderFindings(list) {
  const box = $('findList');
  clear(box);
  if (!list.length) {
    const e = el('div', 'empty');
    e.appendChild(icon('i-check'));
    e.appendChild(document.createTextNode('未发现可疑文件'));
    box.appendChild(e);
    return;
  }
  list.slice(0, 100).forEach((f) => {
    const row = el('div', 'find ' + (f.severity || ''));
    row.appendChild(icon('i-bug'));
    const body = el('div');
    body.style.flex = '1';
    const t = el('div', 'find-t', f.name);
    const d = el('div', 'find-d');
    d.appendChild(document.createTextNode(f.desc + ' · ' + fmtBytes(f.size) + ' · ' + fmtTs(f.ts)));
    const path = el('div', 'find-d mono', f.path);
    body.append(t, d, path);
    const sev = f.severity === 'high' ? ['高风险', 'high'] : f.severity === 'low' ? ['提示', 'off'] : ['中风险', 'medium'];
    row.appendChild(pill(sev[0], sev[1]));
    box.appendChild(row);
  });
}

async function loadHistory() {
  const r = await api('/api/history?limit=20');
  const items = (r && r.items) || [];
  const box = $('lastScanPanel');
  clear(box);
  const scans = items.filter((x) => x.kind === 'scan_start').slice(-5).reverse();
  if (!scans.length) {
    const e = el('div', 'empty');
    e.appendChild(icon('i-pulse'));
    e.appendChild(document.createTextNode('暂无扫描记录'));
    box.appendChild(e);
    return;
  }
  scans.forEach((h) => {
    const row = el('div', 'row');
    const left = el('div');
    left.appendChild(el('div', 'row-t', (MODE_LABEL[h.mode] || h.mode) + ' · ' + (h.source === 'manual' ? '手动' : h.source && h.source.startsWith('schedule') ? '定时' : h.source)));
    const d = el('div', 'row-d mono', fmtTs(h.ts) + (h.roots ? ' · ' + h.roots[0] + (h.roots.length > 1 ? ' 等 ' + h.roots.length + ' 个目录' : '') : ''));
    left.appendChild(d);
    row.append(left, el('span', 'mono', fmtTs(h.ts)));
    box.appendChild(row);
  });
}

/* ---------- 指定目录（授权目录树） ---------- */
const folderTree = { selected: new Set() };
async function openCustomScanDialog() {
  const r = await api('/api/folders');
  const dlg = el('div', 'fld-mask');
  dlg.addEventListener('click', (e) => { if (e.target === dlg) dlg.remove(); });
  const box = el('div', 'fld-dlg');
  box.appendChild(el('div', 't', '指定目录扫描'));
  const d = el('div', 'd');
  d.appendChild(document.createTextNode(r && r.available
    ? '这里只列出你在飞牛「文件管理」里授权给本应用的目录。要扫其他位置：文件管理 → 右键文件夹 → 授权应用访问 → 飞牛安全中心。'
    : '飞牛授权目录 API 当前不可用（未通过应用中心启动，或未声明 api-scope）。请从飞牛应用中心启动本应用后重试。'));
  box.appendChild(d);
  const tree = el('div', 'fld-tree');
  box.appendChild(tree);
  const hint = el('div', 'fld-hint');
  const hintL = el('span', null, '勾选要扫描的目录');
  const hintR = el('span', null, '');
  const refresh = el('a', null, '刷新列表');
  refresh.addEventListener('click', async () => { dlg.remove(); openCustomScanDialog(); });
  hintR.appendChild(refresh);
  hint.append(hintL, hintR);
  box.appendChild(hint);
  const actions = el('div', 'fld-actions');
  const ok = btn('开始扫描', 'i-scan', 'primary', async () => {
    const paths = Array.from(folderTree.selected);
    dlg.remove();
    if (paths.length) await startScan('custom', paths);
  });
  ok.disabled = true;
  actions.append(btn('取消', null, '', () => dlg.remove()), ok);
  box.appendChild(actions);
  document.body.appendChild(dlg);
  requestAnimationFrame(() => dlg.classList.add('show'));
  if (r && r.available) {
    folderTree.selected.clear();
    const roots = (r.paths || []).map((p) => ({ path: p, label: (r.semantic || {})[p] || p, open: false, children: null }));
    const update = () => {
      hintL.textContent = folderTree.selected.size ? '已选 ' + folderTree.selected.size + ' 个目录，将扫描其全部子内容' : '勾选要扫描的目录';
      ok.disabled = !folderTree.selected.size;
    };
    roots.forEach((n) => tree.appendChild(folderRow(n, 0, update)));
    if (!roots.length) {
      const e = el('div', 'fld-empty');
      e.appendChild(icon('i-folder'));
      e.appendChild(document.createTextNode('还没有授权任何目录。到文件管理右键文件夹 → 授权应用访问 → 飞牛安全中心'));
      tree.appendChild(e);
    }
    update();
  } else {
    const e = el('div', 'fld-empty');
    e.appendChild(icon('i-info'));
    e.appendChild(document.createTextNode('授权目录不可用'));
    tree.appendChild(e);
  }
}
function folderRow(node, depth, update) {
  const row = el('div', 'fld-row');
  row.style.paddingLeft = (10 + depth * 18) + 'px';
  const tw = el('span', 'fld-tw');
  tw.appendChild(icon('i-chevron'));
  tw.addEventListener('click', async (ev) => {
    ev.stopPropagation();
    node.open = !node.open;
    row.classList.toggle('open', node.open);
    if (node.open && node.children === null) {
      const r = await api('/api/folders/list?path=' + encodeURIComponent(node.path));
      node.children = ((r && r.dirs) || []).map((p) => ({ path: p, label: ((r.semantic || {})[p] || p).split('/').pop(), open: false, children: null }));
    }
    let n = row.nextSibling;
    while (n && n.dataset && Number(n.dataset.depth) > depth) { const nx = n.nextSibling; n.remove(); n = nx; }
    if (node.open) {
      let anchor = row;
      (node.children || []).forEach((c) => { const cr = folderRow(c, depth + 1, update); cr.dataset.depth = String(depth + 1); anchor.after(cr); anchor = cr; });
    }
  });
  const cb = el('input');
  cb.type = 'checkbox';
  cb.addEventListener('change', () => { if (cb.checked) folderTree.selected.add(node.path); else folderTree.selected.delete(node.path); update(); });
  row.append(tw, cb, icon('i-folder', 'fld-ico'));
  const lb = el('span', 'fld-label', node.label);
  lb.title = node.path;
  row.appendChild(lb);
  row.addEventListener('click', (ev) => { if (ev.target !== cb) { cb.checked = !cb.checked; cb.dispatchEvent(new Event('change')); } });
  return row;
}

/* ---------- 防护页 ---------- */
/* ---------- 病毒库页 ---------- */
let avTimer = null;

function setPill(node, text, cls) {
  clear(node);
  node.className = 'pill' + (cls ? ' ' + cls : '');
  node.appendChild(document.createTextNode(text));
}

function renderVirus() {
  return api('/api/av/status').then((a) => {
    if (!a) return;
    const state = $('avEngineState');
    const running = !!a.running;
    state.textContent = a.unavailable_reason ? '不可用' : running ? '运行中' : (a.available ? '待命（按需启动）' : '未安装');
    setPill($('avDbPill'), running ? '引擎运行中' : (a.available ? '引擎待命' : '未安装'), running ? 'ok' : (a.available ? '' : 'err'));
    $('avDbVer').textContent = 'ClamAV 病毒库 main.' + (a.db && a.db.main) + ' / daily.' + (a.db && a.db.daily) + ' / bytecode.' + (a.db && a.db.bytecode);
    $('avDbSub').textContent = a.db && a.db.updated
      ? '最近更新 ' + fmtTime(a.db.updated * 1000) + ' · 本地 ' + (a.db.size_mb || 0) + ' MB'
      : '病毒库尚未下载，请点击「立即更新」';
    const sigs = a.db && a.db.sigs ? a.db.sigs : 0;
    $('avSigs').textContent = sigs ? (sigs / 1e6).toFixed(2) + 'M' : '—';
    $('avSigsSub').textContent = sigs ? sigs.toLocaleString() + ' 条（含木马/蠕虫/勒索软件家族）' : '—';
    $('avMem').textContent = a.memory_mb ? a.memory_mb + ' MB' : '0 MB';
    const cfg = a.settings || {};
    $('avAutoToggle').checked = !!cfg.auto;
    if (cfg.time && $('avUpdateTime').value !== cfg.time) $('avUpdateTime').value = cfg.time;
    $('avIdleStop').value = String(cfg.idle_stop_min === undefined ? 30 : cfg.idle_stop_min);
    const u = a.update || {};
    $('avUpdateBtn').disabled = !!u.running;
    const ctl = $('avCtlBtn');
    ctl.textContent = running ? '停止引擎' : '启动引擎';
    const updRunning = !!u.running;
    $('avProg').style.display = updRunning ? '' : 'none';
    if (updRunning) {
      $('avProgLabel').textContent = '正在从 database.clamav.net 更新…';
      const last = (u.log || []).slice(-1)[0];
      $('avProgMeta').textContent = last || '';
      if (!avTimer) avTimer = setInterval(() => renderVirus(), 2000);
    } else {
      if (avTimer) { clearInterval(avTimer); avTimer = null; }
    }
    renderAvLog();
    // 落地监控引擎 pill
    const wp = $('watchAvPill');
    if (wp) setPill(wp, running ? 'ClamAV 运行中' : (a.available ? 'ClamAV 待命' : '仅启发式'), running ? 'ok' : (a.available ? '' : 'warn'));
    const wd = $('watchAvDesc');
    if (wd) wd.textContent = a.available ? '启发式 + 哈希黑名单 + ClamAV（' + (sigs ? sigs.toLocaleString() + ' 条签名' : '病毒库未就绪') + '）' : '启发式 + 哈希黑名单（ClamAV 引擎未安装）';
    return a;
  });
}

let yaraTimer = null;

function enginesShort(st) {
  // 首页一句话：哪些引擎开着、各自状态
  const parts = [];
  const avOn = st.av && st.av.enabled !== false;
  const yrOn = st.yara && st.yara.enabled !== false;
  if (avOn) parts.push('ClamAV ' + (st.av && st.av.db_ready ? Number(st.rules.clamav_sigs || 0).toLocaleString() + ' 条签名' : '库未就绪'));
  if (yrOn) parts.push('YARA-X ' + (st.yara && st.yara.db_ready ? Number((st.yara.db && st.yara.db.rules) || 0).toLocaleString() + ' 条规则' : '规则未就绪'));
  if (!parts.length) parts.push('两个引擎均已关闭');
  return parts.join(' + ');
}

function renderYara() {
  return api('/api/yara/status').then((y) => {
    if (!y) return;
    const ready = !!y.db_ready;
    const db = y.db || {};
    $('yaraEngineState').textContent = !y.enabled ? '已关闭' : y.unavailable_reason ? '不可用' : ready ? '就绪' : '规则未下载';
    setPill($('yaraDbPill'), !y.enabled ? '已关闭' : ready ? '规则已加载' : (y.available ? '待更新' : '未安装'), ready && y.enabled ? 'ok' : (y.available && y.enabled ? 'warn' : 'err'));
    $('yaraDbVer').textContent = 'yara-forge 规则集 ' + (db.version || '—') + ' · YARA-X ' + (y.version || '');
    $('yaraDbSub').textContent = ready
      ? '编译于 ' + fmtTime((db.created || 0) * 1000) + ' · 本地 ' + (db.size_mb || 0) + ' MB · ' + (db.source || '')
      : (y.available ? '规则尚未下载。首次安装会在服务启动 2 分钟后自动拉取，也可点「立即更新规则」' : '应用包内缺少 YARA-X 引擎（yr）');
    $('yaraRules').textContent = db.rules ? Number(db.rules).toLocaleString() : '—';
    const u = y.update || {};
    $('yaraUpdateBtn').disabled = !!u.running || !y.enabled;
    const updRunning = !!u.running;
    $('yaraProg').style.display = updRunning ? '' : 'none';
    if (updRunning) {
      const last = (u.log || []).slice(-1)[0];
      $('yaraProgLabel').textContent = /编译/.test(last || '') ? '正在本地编译规则（yr compile）…' : '正在从 github.com 下载 yara-forge 规则包…';
      $('yaraProgMeta').textContent = (u.log || []).slice(-3).join(' · ');
      if (!yaraTimer) yaraTimer = setInterval(() => renderYara(), 2000);
    } else if (yaraTimer) {
      clearInterval(yaraTimer); yaraTimer = null;
      if (u.last_ok === false && u.error) toast('YARA 规则更新失败：' + u.error, 'err');
      else if (u.finished && Date.now() / 1000 - u.finished < 5) { toast('YARA 规则已更新'); loadStatus(); }
    }
    const cfg = y.settings || {};
    $('yaraAutoToggle').checked = !!cfg.auto;
    if (cfg.time && $('yaraUpdateTime').value !== cfg.time) $('yaraUpdateTime').value = cfg.time;
    return y;
  });
}

function renderEngines() {
  return api('/api/engines').then((e) => {
    if (!e) return;
    const av = e.clamav || {}, yr = e.yara || {};
    // 概览行
    const on = [av.enabled && 'ClamAV', yr.enabled && 'YARA-X'].filter(Boolean);
    $('enginesSummary').textContent = on.length ? on.join(' + ') + ' 已开启' : '全部关闭';
    // ClamAV
    $('engAvToggle').checked = !!av.enabled;
    setPill($('engAvPill'), !av.enabled ? '已关闭' : !av.available ? '未安装' : av.running ? '运行中' : av.db_ready ? '待命' : '库未就绪', !av.enabled ? '' : av.running || (av.available && av.db_ready) ? 'ok' : av.available ? 'warn' : 'err');
    $('engAvDb').textContent = av.available ? '库版本 main.' + ((av.db || {}).main || '—') + ' / daily.' + ((av.db || {}).daily || '—') + (av.running ? ' · 内存 ' + (av.memory_mb || 0) + ' MB' : '') : (av.unavailable_reason || '未安装');
    $('engAvToggle').disabled = !av.available;
    // YARA
    $('engYaraToggle').checked = !!yr.enabled;
    setPill($('engYaraPill'), !yr.enabled ? '已关闭' : !yr.available ? '未安装' : yr.db_ready ? '就绪' : '规则未下载', !yr.enabled ? '' : yr.available && yr.db_ready ? 'ok' : yr.available ? 'warn' : 'err');
    $('engYaraDb').textContent = yr.available ? '规则版本 ' + ((yr.db || {}).version || '—') + ' · ' + Number((yr.db || {}).rules || 0).toLocaleString() + ' 条' : (yr.unavailable_reason || '未安装');
    $('engYaraToggle').disabled = !yr.available;
    return e;
  });
}

function renderAvLog() {
  const box = $('avLog');
  if (!box) return;
  clear(box);
  const rows = [];
  // 更新记录只从 history 读（av_update 写入 history，避免与 update.last_result 重复）
  return api('/api/history?limit=200').then((h) => {
    (h && h.items || []).forEach((it) => {
      if (it.kind === 'av_update') rows.push({ ts: it.ts, text: (it.source === 'schedule' ? '自动更新' : '手动更新') + '成功' + (it.changed ? '，更新了 ' + it.changed + ' 个病毒库文件' : '，病毒库已是最新') });
      if (it.kind === 'av_update_failed') rows.push({ ts: it.ts, text: 'ClamAV 更新失败：' + it.error });
      if (it.kind === 'av_idle_stop') rows.push({ ts: it.ts, text: 'ClamAV 引擎空闲退出，释放内存' });
      if (it.kind === 'yara_update') rows.push({ ts: it.ts, text: 'YARA 规则' + (it.source === 'schedule' ? '自动更新' : it.source === 'bootstrap' ? '首次拉取' : '手动更新') + '成功 → ' + it.version + '（' + Number(it.rules || 0).toLocaleString() + ' 条，' + Number(it.secs || 0) + 's）' });
      if (it.kind === 'yara_update_failed') rows.push({ ts: it.ts, text: 'YARA 规则更新失败：' + it.error });
    });
    if (!rows.length) { box.appendChild(el('div', 'empty', '暂无更新记录')); return; }
    rows.sort((x, y) => y.ts - x.ts);
    rows.slice(0, 12).forEach((r) => {
      const d = el('div', 'row-d');
      d.style.padding = '4px 0';
      d.appendChild(document.createTextNode(fmtTime(r.ts * 1000) + '  '));
      const b = el('span');
      b.style.color = 'var(--text)';
      b.appendChild(document.createTextNode(r.text));
      d.appendChild(b);
      box.appendChild(d);
    });
  });
}

function renderProtect(s) {
  const w = s.watch || {};
  const ws = $('watchState');
  clear(ws);
  if (!s.realtime_protect) ws.appendChild(pill('已关闭', 'off'));
  else if (w.running) ws.appendChild(pill('运行中 · ' + w.roots + ' 个目录', ''));
  else ws.appendChild(pill(w.roots === 0 && s.fnos_api ? '无授权目录' : '待同步', 'warn'));
  $('watchToggle').checked = !!s.settings.watch_enabled && !!s.settings.realtime_protect;
  const roots = s.authorized_roots || [];
  $('watchRoots').textContent = roots.length ? roots.slice(0, 5).join('、') + (roots.length > 5 ? ' 等 ' + roots.length + ' 个' : '') : (s.fnos_api ? '尚未授权目录（文件管理 → 右键 → 授权应用访问）' : '飞牛授权 API 不可用');
  const set = s.settings || {};
  $('setBps').value = String(set.max_read_bps || 0);
  $('setMaxSize').value = String(set.max_file_size || 0);
  $('setDepth').value = String(set.quick_depth || 6);
  $('ruleCount').textContent = s.rules.hash_blocklist ? s.rules.hash_blocklist + ' 条' : '空';
}

/* ---------- 定时页 ---------- */
function renderSchedule(jobs, presets) {
  const sel = $('schedCron');
  clear(sel);
  Object.keys(presets).forEach((k) => {
    const o = el('option', null, CRON_LABEL[presets[k]] || presets[k]);
    o.value = presets[k];
    sel.appendChild(o);
  });
  const list = $('schedList');
  clear(list);
  if (!jobs.length) {
    const e = el('div', 'empty');
    e.appendChild(icon('i-clock'));
    e.appendChild(document.createTextNode('暂无定时任务'));
    list.appendChild(e);
    return;
  }
  jobs.forEach((j) => {
    const row = el('div', 'row');
    const left = el('div');
    left.appendChild(el('div', 'row-t', (MODE_LABEL[j.mode] || j.mode) + ' · ' + (CRON_LABEL[j.cron] || j.cron)));
    left.appendChild(el('div', 'row-d', (j.enabled ? '下次 ' + (j.next || '计算中') : '已停用') + (j.id && String(j.id).includes('schedule') ? '' : '')));
    const right = el('div', 'prog-ctrl');
    right.appendChild(pill(j.enabled ? '启用' : '停用', j.enabled ? '' : 'off'));
    right.appendChild(btn('删除', 'i-x', '', async () => {
      await api('/api/schedule?id=' + encodeURIComponent(j.id), { method: 'DELETE' });
      loadStatus();
      loadSchedule();
    }));
    row.append(left, right);
    list.appendChild(row);
  });
}
async function loadSchedule() {
  const r = await api('/api/schedule');
  renderSchedule((r && r.jobs) || [], (r && r.presets) || {});
}

/* ---------- 绑定 ---------- */
$('scanQuick').addEventListener('click', () => startScan('quick'));
$('scanFull').addEventListener('click', () => startScan('full'));
$('scanCustom').addEventListener('click', openCustomScanDialog);
$('scanSchedBtn').addEventListener('click', () => { document.querySelector('.tab[data-page="page-schedule"]').click(); });
$('watchToggle').addEventListener('change', async (e) => { await post('/api/settings', { watch_enabled: e.target.checked }); loadStatus(); });
$('watchSync').addEventListener('click', async () => { const r = await post('/api/watcher/sync', {}); toast(r && r.result === 'running' ? '监控已在运行' : r && r.result === 'no-roots' ? '没有可监控的授权目录' : '已同步'); loadStatus(); });
$('setBps').addEventListener('change', (e) => post('/api/settings', { max_read_bps: Number(e.target.value) }));
$('setMaxSize').addEventListener('change', (e) => post('/api/settings', { max_file_size: Number(e.target.value) }));
$('setDepth').addEventListener('change', (e) => post('/api/settings', { quick_depth: Number(e.target.value) }));
$('avUpdateBtn').addEventListener('click', async () => {
  const r = await post('/api/av/update', {});
  toast(r && r.ok ? '已开始更新病毒库' : (r && r.message) || '更新失败', r && r.ok ? undefined : 'err');
  renderVirus();
});
$('avCtlBtn').addEventListener('click', async () => {
  const a = await api('/api/av/status');
  const r = await post('/api/av/control', { action: a && a.running ? 'stop' : 'start' });
  toast(r && r.ok ? (a && a.running ? '引擎已停止' : '引擎已启动') : (r && r.message) || '操作失败', r && r.ok ? undefined : 'err');
  loadStatus();
});
$('avAutoToggle').addEventListener('change', (e) => post('/api/settings', { av_auto_update: e.target.checked }));
$('avUpdateTime').addEventListener('change', (e) => post('/api/settings', { av_update_time: e.target.value }));
$('avIdleStop').addEventListener('change', (e) => post('/api/settings', { av_idle_stop_min: Number(e.target.value) }));
$('yaraUpdateBtn').addEventListener('click', async () => {
  $('yaraUpdateBtn').disabled = true;
  $('yaraProg').style.display = '';
  $('yaraProgLabel').textContent = '正在连接 github.com/YARAHQ/yara-forge…';
  $('yaraProgMeta').textContent = '';
  const r = await post('/api/yara/update', {});
  toast(r && r.ok ? 'YARA 规则已更新到 ' + ((r.yara && r.yara.db && r.yara.db.version) || '') : (r && r.message) || '更新失败', r && r.ok ? undefined : 'err');
  renderYara();
  renderAvLog();
  loadStatus();
});
$('yaraAutoToggle').addEventListener('change', (e) => post('/api/settings', { yara_auto_update: e.target.checked }));
$('yaraUpdateTime').addEventListener('change', (e) => post('/api/settings', { yara_update_time: e.target.value }));
// 引擎独立开关
$('engAvToggle').addEventListener('change', async (e) => {
  const r = await post('/api/settings', { engine_av: e.target.checked });
  toast(e.target.checked ? 'ClamAV 引擎已开启' : 'ClamAV 引擎已关闭并释放内存', r && r.ok ? undefined : 'err');
  loadStatus();
});
$('engYaraToggle').addEventListener('change', async (e) => {
  const r = await post('/api/settings', { engine_yara: e.target.checked });
  toast(e.target.checked ? 'YARA-X 引擎已开启' : 'YARA-X 引擎已关闭', r && r.ok ? undefined : 'err');
  loadStatus();
});
// 更新时间下拉：00:00–23:30 每 30 分钟（ClamAV / YARA 各一个）
(function fillTimeSelects() {
  [$('avUpdateTime'), $('yaraUpdateTime')].forEach((sel) => {
    for (let h = 0; h < 24; h++) {
      for (const m of ['00', '15', '30', '45']) {
        const v = String(h).padStart(2, '0') + ':' + m;
        const o = el('option', '', v);
        o.value = v;
        sel.appendChild(o);
      }
    }
  });
})();
$('ruleImport').addEventListener('click', async () => {
  const r = await post('/api/rules/import', { text: $('ruleText').value });
  if (r && r.imported) { toast('已导入 ' + r.imported + ' 条，黑名单共 ' + r.total + ' 条' + (r.persisted ? '' : '（未持久化）')); $('ruleText').value = ''; loadStatus(); }
  else toast('没有有效的 SHA-256 行', 'err');
});
$('schedAdd').addEventListener('click', async () => {
  const r = await post('/api/schedule', { job: { cron: $('schedCron').value, mode: $('schedMode').value } });
  if (r && r.ok) { toast('已添加，下次 ' + (r.job.next || '')); loadStatus(); } else toast((r && r.error) || '添加失败', 'err');
});
document.querySelectorAll('.tab').forEach((tab) => {
  tab.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach((t) => t.classList.remove('active'));
    tab.classList.add('active');
    document.querySelectorAll('.page').forEach((p) => p.classList.remove('active'));
    $(tab.dataset.page).classList.add('active');
    if (tab.dataset.page === 'page-schedule') loadSchedule();
  });
});

loadStatus();
pollScan();
