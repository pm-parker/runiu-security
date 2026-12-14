/* ============================================================
   飞牛安全中心 · 数据层（严格对齐 server.py 路由）
   GET  /api/health /api/status /api/scan/status /api/folders /api/folders/list?path=
        /api/av/status /api/yara/status /api/engines /api/watcher /api/schedule /api/history
   POST /api/scan/start {mode,paths?} /api/scan/control {action}
        /api/settings {k:v} /api/schedule {job:{cron,mode,roots,enabled}}
        /api/av/update /api/yara/update
   DEL  /api/schedule?id= /api/findings
   ============================================================ */
const $ = (id) => document.getElementById(id);
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = text;
  return e;
}
function icon(name) {
  const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  const u = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  u.setAttribute('href', '#i-' + name);
  s.appendChild(u);
  return s;
}
function btn(label, iconName, cls) {
  const b = el('button', 'btn' + (cls ? ' ' + cls : ''));
  if (iconName) b.appendChild(icon(iconName));
  if (label) b.appendChild(el('span', '', label));
  return b;
}
function toggle(on, onClick) {
  const t = el('button', 'toggle' + (on ? ' on' : ''));
  t.setAttribute('role', 'switch');
  t.setAttribute('aria-checked', on ? 'true' : 'false');
  if (onClick) t.onclick = onClick;
  return t;
}
function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
function p2(n) { return String(n).padStart(2, '0'); }
function fmtTs(v) {
  if (!v) return '—';
  const d = new Date(typeof v === 'number' ? (v < 1e12 ? v * 1000 : v) : v);
  if (Number.isNaN(d.getTime())) return String(v);
  return d.getFullYear() + '-' + p2(d.getMonth() + 1) + '-' + p2(d.getDate()) + ' ' + p2(d.getHours()) + ':' + p2(d.getMinutes());
}
function fmtAgo(v) {
  if (!v) return '从未';
  const s = Math.max(0, Math.floor(Date.now() / 1000 - (typeof v === 'number' ? v : new Date(v).getTime() / 1000)));
  if (s < 60) return s + ' 秒前';
  if (s < 3600) return Math.floor(s / 60) + ' 分钟前';
  if (s < 86400) return Math.floor(s / 3600) + ' 小时前';
  return Math.floor(s / 86400) + ' 天前';
}
function fmtDur(sec) {
  sec = Math.round(sec || 0);
  if (sec < 60) return sec + 's';
  if (sec < 3600) return Math.floor(sec / 60) + 'm' + (sec % 60) + 's';
  return Math.floor(sec / 3600) + 'h' + Math.floor((sec % 3600) / 60) + 'm';
}
function toast(msg, kind) {
  const t = el('div', 'toast' + (kind ? ' ' + kind : ''));
  t.appendChild(icon(kind === 'err' ? 'x' : kind === 'ok' ? 'check' : 'info'));
  t.appendChild(el('span', '', msg));
  $('toasts').appendChild(t);
  setTimeout(() => { t.classList.add('out'); setTimeout(() => t.remove(), 150); }, kind === 'err' ? 5000 : 2800);
}
function confirmDialog(title, msg, okText, onOk) {
  const mask = el('div', 'mask');
  const d = el('div', 'dialog');
  d.style.width = '400px';
  const h = el('header', '', title);
  const x = el('button', 'iconbtn');
  x.appendChild(icon('x'));
  x.onclick = () => mask.remove();
  h.appendChild(x);
  const b = el('div', 'body');
  b.appendChild(el('div', '', msg));
  const f = el('footer');
  const cancel = btn('取消');
  cancel.onclick = () => mask.remove();
  const ok = btn(okText || '确定', null, 'danger');
  ok.onclick = () => { mask.remove(); onOk(); };
  f.appendChild(cancel);
  f.appendChild(ok);
  d.appendChild(h);
  d.appendChild(b);
  d.appendChild(f);
  mask.appendChild(d);
  document.body.appendChild(mask);
  mask.onclick = (e) => { if (e.target === mask) mask.remove(); };
}

/* ---------- API ---------- */
const BASE = (function () {
  // 飞牛网关把 /app/<name>/ 原样转给应用 socket（不剥前缀），server 端也剥；这里按页面目录算基址，两边对齐
  const p = location.pathname.replace(/[^/]*$/, '');
  return p.replace(/\/$/, '') || '';
})();
async function api(path, opts) {
  try {
    const r = await fetch(BASE + path, Object.assign({ cache: 'no-store' }, opts || {}));
    let j = null;
    try { j = await r.json(); } catch (err) { void err; j = null; }
    if (!r.ok) return Object.assign({ error: (j && (j.error || j.message)) || ('HTTP ' + r.status), _status: r.status }, j || {});
    return j;
  } catch (e) {
    console.warn('[api]', path, e);
    return null;
  }
}
function post(path, body) {
  return api(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) });
}
function del(path) { return api(path, { method: 'DELETE' }); }
function fail(r, fallback) {
  if (!r) return fallback || '服务未响应';
  return r.message || r.error || fallback || '操作失败';
}

/* ---------- 主题 ---------- */
(function initTheme() {
  if (localStorage.getItem('theme') === 'dark') document.body.classList.add('dark');
  const sync = () => {
    const dark = document.body.classList.contains('dark');
    $('themeBtn').replaceChildren(icon(dark ? 'sun' : 'moon'));
    const tt = $('themeToggle');
    tt.classList.toggle('on', dark);
    tt.setAttribute('aria-checked', dark ? 'true' : 'false');
  };
  const flip = () => {
    document.body.classList.toggle('dark');
    localStorage.setItem('theme', document.body.classList.contains('dark') ? 'dark' : 'light');
    sync();
  };
  $('themeBtn').onclick = flip;
  $('themeToggle').onclick = flip;
  sync();
})();

/* ---------- 导航 ---------- */
document.querySelectorAll('.navitem[data-page]').forEach((b) => {
  b.onclick = () => {
    document.querySelectorAll('.navitem').forEach((x) => x.classList.toggle('active', x === b));
    document.querySelectorAll('.page').forEach((x) => x.classList.toggle('active', x.id === 'page-' + b.dataset.page));
    refreshPage(b.dataset.page);
  };
});
function currentPage() {
  const b = document.querySelector('.navitem.active');
  return b ? b.dataset.page : 'home';
}
function refreshPage(p) {
  if (p === 'home') loadStatus();
  else if (p === 'protect') loadProtect();
  else if (p === 'virus') loadFindings();
  else if (p === 'db') loadDb();
  else if (p === 'schedule') loadSchedule();
  else if (p === 'logs') loadLogs();
  else if (p === 'settings') loadSettings();
}

/* ---------- 常量 ---------- */
const MODE_LABEL = { quick: '快速扫描', full: '全盘扫描', custom: '指定目录', schedule: '定时扫描' };
const DOW = ['周日', '周一', '周二', '周三', '周四', '周五', '周六'];
const ENGINE_META = {
  clamav: { title: 'ClamAV', key: 'engine_av', updatePath: '/api/av/update' },
  yara: { title: 'YARA-X', key: 'engine_yara', updatePath: '/api/yara/update' },
};

/* ---------- 首页：状态 + 扫描 ---------- */
let pollTimer = null;
let lastStatus = null;
let updating = { clamav: false, yara: false };

async function loadStatus() {
  const [scan, st] = await Promise.all([api('/api/scan/status'), api('/api/status')]);
  if (!scan) return;
  lastStatus = st || lastStatus;
  const running = scan.state === 'running' || scan.state === 'paused';
  const s = (st && st.settings) || {};
  const avOn = s.engine_av !== false;
  const yaraOn = s.engine_yara !== false;
  const enginesOn = (avOn ? 1 : 0) + (yaraOn ? 1 : 0);
  const total = scan.findings_total || 0;
  const watchOn = !!(st && st.watch && st.watch.running);

  const h = $('statusbar');
  h.classList.remove('scan', 'bad');
  let title = '受保护';
  const desc = [];
  let right = '';
  if (running) {
    h.classList.add('scan');
    title = scan.state === 'paused' ? '已暂停' : '扫描中';
    desc.push((MODE_LABEL[scan.mode] || '扫描') + ' · 已扫描 ' + (scan.files || 0).toLocaleString() + ' 个文件');
  } else if (enginesOn === 0) {
    h.classList.add('bad');
    title = '未受保护';
    desc.push('两个引擎都已关闭');
  } else if (total > 0) {
    h.classList.add('bad');
    title = '发现威胁';
    desc.push(total + ' 个待处理');
  } else {
    desc.push(watchOn ? '实时防护运行中' : '实时防护未运行');
    if (scan.started) right = '上次扫描 ' + fmtAgo(scan.started);
  }
  $('statusTitle').textContent = title;
  $('statusDesc').textContent = desc.join(' · ');
  $('statusRight').textContent = right;
  $('navBadge').style.display = total ? '' : 'none';
  $('navBadge').textContent = total;
  $('ver').textContent = 'v' + (st ? st.version || '' : '');
  $('foot').textContent = (st && st.euid != null ? 'UID ' + st.euid : '') + (st && st.data_dir ? ' · ' + st.data_dir : '');

  // 环：engine 不提供总量，不伪造百分比。运行中 = 旋转的 1/4 弧；空闲 = 实心状态
  const C = 439.8;
  const bar = $('ringBar');
  if (running) {
    bar.style.strokeDashoffset = String(C * 0.75);
    bar.style.transformOrigin = '80px 80px';
    bar.style.animation = 'spin 1.4s linear infinite';
  } else {
    bar.style.strokeDashoffset = String(C);
    bar.style.animation = '';
  }
  const pct = $('ringPct');
  pct.replaceChildren();
  if (running) {
    pct.append((scan.files || 0).toLocaleString());
    pct.appendChild(el('small', '', '个文件'));
  } else {
    pct.textContent = '就绪';
    pct.style.fontSize = enginesOn === 0 ? '16px' : '';
  }
  $('ringState').textContent = running
    ? (MODE_LABEL[scan.mode] || '扫描中') + (scan.state === 'paused' ? ' · 已暂停' : '')
    : (enginesOn === 0 ? '引擎已关闭' : (watchOn ? '实时防护中' : '防护未开启'));
  $('mScanned').textContent = (scan.files || 0).toLocaleString();
  $('mFound').textContent = scan.findings || 0;
  $('mTime').textContent = fmtDur(scan.elapsed);
  const pbar = $('progressBar');
  pbar.classList.toggle('indet', running);
  pbar.style.width = running ? '' : '0%';
  pbar.style.animation = running ? 'indeterminate 1.4s ease-in-out infinite' : '';
  $('progress').classList.toggle('warn', running && (scan.findings || 0) > 0);
  document.querySelectorAll('.scan-btn').forEach((b) => { b.disabled = running || enginesOn === 0; });
  $('cancelBtn').style.display = running ? '' : 'none';

  if (running) {
    if (!pollTimer) pollTimer = setInterval(loadStatus, 1200);
  } else {
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
    loadLastScan();
  }
}

async function loadLastScan() {
  const r = await api('/api/history?limit=40');
  if (!r) return;
  const items = r.items || [];
  let done = null;
  for (let i = items.length - 1; i >= 0; i--) {
    const k = items[i].kind || '';
    if (k === 'scan_done' || k === 'scan_finish' || k === 'scan_end') { done = items[i]; break; }
  }
  if (!done) { $('lastScanSection').style.display = 'none'; return; }
  $('lastScanSection').style.display = '';
  const dur = done.duration != null ? done.duration : (done.finished && done.started ? done.finished - done.started : null);
  $('lastScanHint').textContent = (MODE_LABEL[done.mode] || done.mode || '扫描') + ' · ' + fmtTs(done.ts) + (dur != null ? ' · 用时 ' + fmtDur(dur) : '');
  const c = $('lastScanSummary');
  clear(c);
  const det = done.findings_detail || done.findings_list || (done.findings && Array.isArray(done.findings) ? done.findings : []);
  if (!det.length) {
    c.appendChild(el('div', 'empty', (done.files || 0).toLocaleString() + ' 个文件，未发现威胁'));
    return;
  }
  const tb = el('table');
  const thead = el('thead');
  const hr = el('tr');
  ['文件', '引擎', '威胁名'].forEach((t) => hr.appendChild(el('th', '', t)));
  thead.appendChild(hr);
  tb.appendChild(thead);
  const tbody = el('tbody');
  det.slice(0, 8).forEach((f) => tbody.appendChild(findingRow(f, false)));
  tb.appendChild(tbody);
  c.appendChild(tb);
  if (det.length > 8) {
    const more = el('div', 'hint', '还有 ' + (det.length - 8) + ' 项，到「威胁」页查看');
    more.style.padding = '8px 12px';
    c.appendChild(more);
  }
}
function findingRow(f, withTs) {
  const tr = el('tr');
  tr.appendChild(el('td', 'path', f.path || f.file || ''));
  tr.appendChild(el('td', '', f.engine || ''));
  const td = el('td');
  td.appendChild(el('span', 'tag danger', f.name || f.signature || f.rule || 'threat'));
  tr.appendChild(td);
  if (withTs) tr.appendChild(el('td', 'num', fmtTs(f.ts)));
  return tr;
}
$('viewLastBtn').onclick = () => document.querySelector('.navitem[data-page=virus]').click();

/* ---------- 扫描 ---------- */
document.querySelectorAll('.scan-btn').forEach((b) => {
  b.onclick = async () => {
    const mode = b.dataset.mode;
    if (mode === 'schedule') { document.querySelector('.navitem[data-page=schedule]').click(); return; }
    if (mode === 'custom') {
      openTreeDialog('选择要扫描的目录', '开始扫描', [], async (paths) => {
        if (!paths.length) { toast('请至少选择一个目录', 'warn'); return; }
        await startScan('custom', { paths });
      });
      return;
    }
    await startScan(mode);
  };
});
async function startScan(mode, extra) {
  const r = await post('/api/scan/start', Object.assign({ mode: mode }, extra || {}));
  if (!r || r.ok === false || r.error) { toast('无法启动扫描：' + fail(r), 'err'); return; }
  toast('已开始' + (MODE_LABEL[mode] || '扫描'), 'ok');
  loadStatus();
}
$('cancelBtn').onclick = async () => {
  const r = await post('/api/scan/control', { action: 'cancel' });
  toast(r && r.ok ? '已请求停止' : '停止失败：' + fail(r), r && r.ok ? 'ok' : 'err');
  loadStatus();
};

/* ---------- 目录树（/api/folders + /api/folders/list） ---------- */
let treeDialog = null;
async function listRoots() {
  const r = await api('/api/folders');
  if (!r || r.error) return { available: false, paths: [] };
  return r;
}
async function listKids(path) {
  const r = await api('/api/folders/list?path=' + encodeURIComponent(path));
  if (!r || r.error) return [];
  return (r.dirs || []).map((d) => (typeof d === 'string' ? { path: d, name: d.split('/').pop(), children: null } : Object.assign({ children: null }, d)));
}
function openTreeDialog(title, okLabel, preChecked, onConfirm) {
  treeDialog = { title: title, okLabel: okLabel, onConfirm: onConfirm, checked: new Set(preChecked || []), roots: [], loading: true, available: true };
  renderTreeDialog();
  listRoots().then((r) => {
    if (!treeDialog) return;
    treeDialog.loading = false;
    treeDialog.available = r.available !== false;
    treeDialog.roots = (r.paths || []).map((p) => ({ path: p, name: p, children: null, _open: false }));
    renderTreeDialog();
  });
}
async function toggleNode(n) {
  if (n._open) { n._open = false; renderTreeDialog(); return; }
  if (!n.children) n.children = await listKids(n.path);
  n._open = true;
  renderTreeDialog();
}
function renderTreeInto(container, nodes, depth) {
  nodes.forEach((n) => {
    const row = el('div', 'tree-node');
    row.style.paddingLeft = (depth * 16 + 8) + 'px';
    const mayHaveKids = n.children === null || n.children.length > 0;
    const tw = el('span', 'tw' + (mayHaveKids ? '' : ' leaf') + (n._open ? ' open' : ''));
    tw.appendChild(icon('chev-r'));
    if (mayHaveKids) tw.onclick = (e) => { e.stopPropagation(); toggleNode(n); };
    const cb = el('input');
    cb.type = 'checkbox';
    cb.checked = treeDialog.checked.has(n.path);
    cb.onchange = () => {
      if (cb.checked) treeDialog.checked.add(n.path); else treeDialog.checked.delete(n.path);
      row.classList.toggle('sel', cb.checked);
      syncTreeFooter();
    };
    row.appendChild(tw);
    row.appendChild(cb);
    row.appendChild(el('span', '', n.name));
    if (cb.checked) row.classList.add('sel');
    container.appendChild(row);
    if (mayHaveKids && n._open && n.children) renderTreeInto(container, n.children, depth + 1);
  });
}
function renderTreeDialog() {
  document.querySelectorAll('.mask.tree').forEach((m) => m.remove());
  if (!treeDialog) return;
  const mask = el('div', 'mask tree');
  const d = el('div', 'dialog');
  d.style.width = '560px';
  const h = el('header', '', treeDialog.title);
  const x = el('button', 'iconbtn');
  x.appendChild(icon('x'));
  x.onclick = () => { treeDialog = null; mask.remove(); };
  h.appendChild(x);
  const b = el('div', 'body');
  if (treeDialog.loading) {
    b.appendChild(el('div', 'empty', '加载目录…'));
  } else if (!treeDialog.available || !treeDialog.roots.length) {
    b.appendChild(el('div', 'empty', '没有可扫描的目录。请在飞牛「设置 → 应用访问权限」中给「飞牛安全中心」授权共享文件夹。'));
  } else {
    const t = el('div', 'tree');
    renderTreeInto(t, treeDialog.roots, 0);
    b.appendChild(t);
    const cnt = el('div', 'hint');
    cnt.id = 'treeCount';
    cnt.style.marginTop = '10px';
    b.appendChild(cnt);
  }
  const f = el('footer');
  const cancel = btn('取消');
  cancel.onclick = () => { treeDialog = null; mask.remove(); };
  const ok = btn(treeDialog.okLabel || '确定', null, 'primary');
  ok.id = 'treeOk';
  f.appendChild(cancel);
  f.appendChild(ok);
  d.appendChild(h);
  d.appendChild(b);
  d.appendChild(f);
  mask.appendChild(d);
  document.body.appendChild(mask);
  const sync = () => {
    const c = $('treeCount');
    if (c) c.textContent = '已选 ' + treeDialog.checked.size + ' 个目录';
    const o = $('treeOk');
    if (o) o.disabled = !treeDialog.checked.size;
  };
  treeDialog._sync = sync;
  sync();
  ok.onclick = () => {
    const c = Array.from(treeDialog.checked);
    const cb = treeDialog.onConfirm;
    treeDialog = null;
    mask.remove();
    cb(c);
  };
  mask.onclick = (e) => { if (e.target === mask) { treeDialog = null; mask.remove(); } };
}
function syncTreeFooter() { if (treeDialog && treeDialog._sync) treeDialog._sync(); }

/* ---------- 防护页 ---------- */
async function loadProtect() {
  const [st, eng] = await Promise.all([api('/api/status'), api('/api/engines')]);
  if (!st) return;
  const s = st.settings || {};
  const watchRunning = !!(st.watch && st.watch.running);
  const w = $('watchToggle');
  w.classList.toggle('on', !!s.watch_enabled);
  w.setAttribute('aria-checked', s.watch_enabled !== false ? 'true' : 'false');
  $('watchDesc').textContent = watchRunning
    ? '运行中 · 监控 ' + (st.watch.roots || 0) + ' 个授权目录 · ' + (st.watch.engine || 'inotify')
    : (s.watch_enabled !== false ? '已启用，等待授权目录' : '已关闭');
  w.onclick = async () => {
    const target = !(s.watch_enabled !== false);
    const res = await post('/api/settings', { watch_enabled: target });
    if (res && !res.error) { toast(target ? '落地监控已开启' : '落地监控已关闭', 'ok'); loadProtect(); loadStatus(); }
    else toast('设置失败：' + fail(res), 'err');
  };
  renderEngines(eng || {}, s);
}
function renderEngines(eng, s) {
  const c = $('engineList');
  clear(c);
  const mk = (id) => {
    const m = ENGINE_META[id];
    const e = eng[id] || {};
    const on = s[m.key] !== false && e.enabled !== false;
    const row = el('div', 'engine');
    const left = el('div');
    const nm = el('div', 'name');
    nm.appendChild(el('span', '', m.title));
    if (e.db && e.db.version) nm.appendChild(el('span', 'mono', e.db.version));
    if (!e.available) nm.appendChild(el('span', 'tag warn', '不可用'));
    left.appendChild(nm);
    const meta = el('div', 'meta');
    const add = (k, v) => { const sp = el('span', '', k + ' '); sp.appendChild(el('b', 'num', v)); meta.appendChild(sp); };
    if (id === 'clamav') {
      add('库', e.db_ready ? fmtAgo(e.db && e.db.updated) : '未就绪');
      add('签名', e.db && e.db.sigs ? e.db.sigs.toLocaleString() : '—');
      add('内存', e.running ? ((e.memory_mb || 0) + ' MB') : '空闲');
    } else {
      add('规则', e.db && e.db.rules ? e.db.rules.toLocaleString() : '—');
      add('库', e.db_ready ? fmtAgo(e.db && e.db.created) : '未就绪');
      add('来源', seedLabel(e.db && e.db.source));
    }
    left.appendChild(meta);
    if (e.unavailable_reason) left.appendChild(el('div', 'sub', e.unavailable_reason));
    const ctrl = el('div', 'ctrl');
    const ub = btn(updating[id] ? '更新中…' : '更新', 'refresh', 'sm');
    ub.disabled = !on || !!updating[id];
    ub.onclick = () => updateEngine(id);
    const tg = toggle(on, () => toggleEngine(id, on));
    ctrl.appendChild(ub);
    ctrl.appendChild(tg);
    row.appendChild(left);
    row.appendChild(ctrl);
    return row;
  };
  c.appendChild(mk('clamav'));
  c.appendChild(mk('yara'));
}
function seedLabel(src) {
  if (!src) return '—';
  return src.replace(/ \(builtin seed\)/, ' · 内置');
}
async function toggleEngine(id, on) {
  const m = ENGINE_META[id];
  const res = await post('/api/settings', { [m.key]: !on });
  if (res && !res.error) { toast(m.title + ' 已' + (on ? '关闭' : '启用'), 'ok'); loadProtect(); loadStatus(); }
  else toast('设置失败：' + fail(res), 'err');
}
async function updateEngine(id) {
  const m = ENGINE_META[id];
  updating[id] = true;
  const page = currentPage();
  if (page === 'protect') loadProtect(); else loadDb();
  const res = await post(m.updatePath);
  updating[id] = false;
  if (res && res.ok) toast(m.title + ' 已更新', 'ok');
  else toast(m.title + ' 更新失败：' + fail(res), 'err');
  if (page === 'protect') loadProtect(); else loadDb();
  loadStatus();
}

/* ---------- 威胁页 ---------- */
async function loadFindings() {
  const [hist, scan] = await Promise.all([api('/api/history?limit=300'), api('/api/scan/status')]);
  if (!hist) return;
  const items = hist.items || [];
  const fs = items.filter((x) => x.kind === 'finding' || x.kind === 'threat').map((x) => Object.assign({ ts: x.ts }, x.finding || x));
  const tb = $('virusBody');
  clear(tb);
  $('virusEmpty').style.display = fs.length ? 'none' : '';
  const total = scan ? scan.findings_total || 0 : fs.length;
  $('virusHint').textContent = total ? '共 ' + total + ' 条' : '';
  fs.forEach((f) => tb.appendChild(findingRow(f, true)));
}
$('rescanBtn').onclick = async () => {
  const r = await post('/api/scan/start', { mode: 'full' });
  toast(r && r.ok ? '已开始全盘重新扫描' : '操作失败：' + fail(r), r && r.ok ? 'ok' : 'err');
  loadStatus();
};
$('clearVirusBtn').onclick = () => confirmDialog('清空威胁记录', '只删除本应用的记录，不删除文件。此操作不可撤销。', '清空', async () => {
  const r = await del('/api/findings');
  toast(r && r.ok ? '已清空' : '操作失败：' + fail(r), r && r.ok ? 'ok' : 'err');
  loadFindings();
  loadStatus();
});

/* ---------- 病毒库页 ---------- */
async function loadDb() {
  const [av, yara, hist] = await Promise.all([api('/api/av/status'), api('/api/yara/status'), api('/api/history?limit=300')]);
  const c = $('dbList');
  clear(c);
  const mk = (name, ver, rows, updatingNow, onUpdate) => {
    const e = el('div', 'engine');
    const left = el('div');
    const nm = el('div', 'name');
    nm.appendChild(el('span', '', name));
    if (ver) nm.appendChild(el('span', 'mono', ver));
    left.appendChild(nm);
    const m = el('div', 'meta');
    rows.forEach((pair) => {
      const sp = el('span', '', pair[0] + ' ');
      sp.appendChild(el('b', 'num', pair[1]));
      m.appendChild(sp);
    });
    left.appendChild(m);
    const ctrl = el('div', 'ctrl');
    const ub = btn(updatingNow ? '更新中…' : '立即更新', 'refresh', 'sm');
    ub.disabled = !!updatingNow;
    ub.onclick = onUpdate;
    ctrl.appendChild(ub);
    e.appendChild(left);
    e.appendChild(ctrl);
    return e;
  };
  if (av && !av.error) {
    c.appendChild(mk('ClamAV 病毒库', av.db && av.db.version, [
      ['版本', av.db_ready ? fmtTs(av.db && av.db.updated) : '未就绪'],
      ['签名', av.db && av.db.sigs ? av.db.sigs.toLocaleString() : '—'],
      ['大小', ((av.db && av.db.size_mb) || 0) + ' MB'],
      ['状态', av.running ? '引擎运行中' : '空闲'],
    ], updating.clamav, () => updateEngine('clamav')));
  }
  if (yara && !yara.error) {
    c.appendChild(mk('YARA-X 规则集', yara.db && yara.db.version, [
      ['版本', yara.db_ready ? fmtTs(yara.db && yara.db.created) : '未就绪'],
      ['规则', yara.db && yara.db.rules ? yara.db.rules.toLocaleString() : '—'],
      ['大小', ((yara.db && yara.db.size_mb) || 0) + ' MB'],
      ['来源', seedLabel(yara.db && yara.db.source)],
    ], updating.yara, () => updateEngine('yara')));
  }
  const hb = $('dbHistBody');
  clear(hb);
  const h = ((hist && hist.items) || []).filter((x) => /update/.test(x.kind || '')).reverse();
  h.slice(0, 20).forEach((x) => {
    const tr = el('tr');
    tr.appendChild(el('td', 'num', fmtTs(x.ts)));
    tr.appendChild(el('td', '', x.engine || (/yara/.test(x.kind) ? 'YARA-X' : 'ClamAV')));
    const ok = x.ok !== false && !x.error;
    const td = el('td');
    td.appendChild(el('span', 'tag ' + (ok ? 'ok' : 'danger'), ok ? '成功' : '失败'));
    const note = x.error || x.message;
    if (note) td.appendChild(el('span', 'hint', ' ' + note));
    tr.appendChild(td);
    tr.appendChild(el('td', 'num', x.count != null ? String(x.count) : (x.rules != null ? String(x.rules) : '—')));
    hb.appendChild(tr);
  });
  if (!h.length) {
    const tr = el('tr');
    const td = el('td', 'empty', '暂无更新记录');
    td.colSpan = 4;
    tr.appendChild(td);
    hb.appendChild(tr);
  }
}
$('dbRefreshBtn').onclick = loadDb;

/* ---------- 定时页（多 job） ---------- */
function cronLabel(c) {
  if (!c) return '—';
  const parts = c.trim().split(/\s+/);
  if (parts.length < 5) return c;
  const mi = parts[0];
  const hh = parts[1];
  const dw = parts[4];
  const hm = p2(hh) + ':' + p2(mi);
  if (dw === '*') return '每天 ' + hm;
  if (/^\d$/.test(dw)) return '每' + (DOW[Number(dw)] || ('周' + dw)) + ' ' + hm;
  return c;
}
async function loadSchedule() {
  const r = await api('/api/schedule');
  if (!r) return;
  const jobs = r.jobs || [];
  const tb = $('schedBody');
  clear(tb);
  $('schedEmpty').style.display = jobs.length ? 'none' : '';
  jobs.forEach((j) => {
    const tr = el('tr');
    const td1 = el('td');
    td1.style.width = '40px';
    const on = j.enabled !== false;
    td1.appendChild(toggle(on, async () => {
      const res = await post('/api/schedule', { job: Object.assign({}, j, { enabled: !on }) });
      if (res && res.ok) { toast(on ? '已暂停' : '已启用', 'ok'); loadSchedule(); }
      else toast('操作失败：' + fail(res), 'err');
    }));
    tr.appendChild(td1);
    tr.appendChild(el('td', '', cronLabel(j.cron)));
    tr.appendChild(el('td', '', MODE_LABEL[j.mode] || j.mode || '—'));
    const rootsDesc = j.mode === 'full' ? '所有授权目录' : ((j.roots && j.roots.length) ? j.roots.length + ' 个目录' : '—');
    const td4 = el('td', '', rootsDesc);
    if (j.roots && j.roots.length && j.mode !== 'full') td4.title = j.roots.join('\n');
    tr.appendChild(td4);
    tr.appendChild(el('td', 'num', j.enabled !== false && j.next ? fmtTs(j.next) : '—'));
    const td6 = el('td');
    td6.style.textAlign = 'right';
    const delBtn = btn('删除', 'trash', 'sm danger');
    delBtn.onclick = () => confirmDialog('删除定时任务', '删除「' + cronLabel(j.cron) + ' · ' + (MODE_LABEL[j.mode] || j.mode) + '」？', '删除', async () => {
      const res = await del('/api/schedule?id=' + encodeURIComponent(j.id));
      toast(res && res.ok ? '已删除' : '操作失败：' + fail(res), res && res.ok ? 'ok' : 'err');
      loadSchedule();
    });
    td6.appendChild(delBtn);
    tr.appendChild(td6);
    tb.appendChild(tr);
  });
}
function openAddSchedule() {
  const mask = el('div', 'mask');
  const d = el('div', 'dialog');
  d.style.width = '480px';
  const h = el('header', '', '新建定时扫描');
  const x = el('button', 'iconbtn');
  x.appendChild(icon('x'));
  x.onclick = () => mask.remove();
  h.appendChild(x);
  const b = el('div', 'body');
  const f1 = el('div', 'field');
  f1.style.borderTop = '0';
  f1.appendChild(el('label', '', '频率'));
  const selFreq = el('select');
  [['daily', '每天'], ['weekly', '每周']].forEach((pair) => {
    const o = el('option', '', pair[1]);
    o.value = pair[0];
    selFreq.appendChild(o);
  });
  const selDow = el('select');
  for (let i = 1; i <= 6; i++) {
    const o = el('option', '', DOW[i]);
    o.value = String(i);
    selDow.appendChild(o);
  }
  const oSun = el('option', '', '周日');
  oSun.value = '0';
  selDow.appendChild(oSun);
  selDow.value = '1';
  selDow.style.display = 'none';
  const inpTime = el('input');
  inpTime.type = 'time';
  inpTime.value = '03:00';
  const c1 = el('div', 'ctl');
  c1.appendChild(selFreq);
  c1.appendChild(selDow);
  c1.appendChild(inpTime);
  f1.appendChild(c1);
  selFreq.onchange = () => { selDow.style.display = selFreq.value === 'weekly' ? '' : 'none'; };

  const f2 = el('div', 'field');
  f2.appendChild(el('label', '', '范围'));
  const selMode = el('select');
  const oCustom = el('option', '', '指定目录');
  oCustom.value = 'custom';
  const oFull = el('option', '', '全盘（所有授权目录）');
  oFull.value = 'full';
  selMode.appendChild(oCustom);
  selMode.appendChild(oFull);
  const c2 = el('div', 'ctl');
  c2.appendChild(selMode);
  const pick = btn('选择目录…', 'folder', 'sm');
  c2.appendChild(pick);
  const picked = el('span', 'hint', '未选择');
  c2.appendChild(picked);
  f2.appendChild(c2);
  selMode.onchange = () => { pick.style.display = selMode.value === 'custom' ? '' : 'none'; picked.style.display = pick.style.display; };

  b.appendChild(f1);
  b.appendChild(f2);
  const f = el('footer');
  const cancel = btn('取消');
  cancel.onclick = () => mask.remove();
  const ok = btn('创建', null, 'primary');
  f.appendChild(cancel);
  f.appendChild(ok);
  d.appendChild(h);
  d.appendChild(b);
  d.appendChild(f);
  mask.appendChild(d);
  document.body.appendChild(mask);
  mask.onclick = (e) => { if (e.target === mask) mask.remove(); };

  let roots = [];
  pick.onclick = () => openTreeDialog('选择定时扫描的目录', '确定', roots, (paths) => {
    roots = paths;
    picked.textContent = roots.length ? '已选 ' + roots.length + ' 个目录' : '未选择';
  });
  ok.onclick = async () => {
    const hm = (inpTime.value || '03:00').split(':');
    const cron = (hm[1] || '00') + ' ' + (hm[0] || '03') + ' * * ' + (selFreq.value === 'weekly' ? selDow.value : '*');
    const mode = selMode.value;
    if (mode === 'custom' && !roots.length) { toast('请选择要扫描的目录', 'warn'); return; }
    const res = await post('/api/schedule', { job: { cron: cron, mode: mode, roots: mode === 'custom' ? roots : [] } });
    if (res && res.ok) { toast('定时任务已创建', 'ok'); mask.remove(); loadSchedule(); }
    else toast('创建失败：' + fail(res), 'err');
  };
}
$('schedAddBtn').onclick = openAddSchedule;

/* ---------- 日志页（history 全量，倒序） ---------- */
const KIND_TAG = { scan_start: 'info', scan_done: 'ok', scan_finish: 'ok', finding: 'danger', threat: 'danger', update: 'info', av_update: 'info', yara_update: 'info', error: 'danger' };
async function loadLogs() {
  const r = await api('/api/history?limit=300');
  if (!r) return;
  const items = (r.items || []).slice().reverse();
  const tb = $('logBody');
  clear(tb);
  $('logEmpty').style.display = items.length ? 'none' : '';
  $('logHint').textContent = items.length ? '最近 ' + items.length + ' 条' : '';
  items.forEach((x) => {
    const tr = el('tr');
    tr.appendChild(el('td', 'num', fmtTs(x.ts)));
    const k = x.kind || 'info';
    let tagCls = KIND_TAG[k] || 'gray';
    if (x.ok === false || x.error) tagCls = 'danger';
    const td = el('td');
    td.appendChild(el('span', 'tag ' + tagCls, k.replace(/_/g, ' ')));
    tr.appendChild(td);
    const td2 = el('td');
    td2.style.whiteSpace = 'pre-wrap';
    td2.textContent = describeEvent(x);
    tr.appendChild(td2);
    tb.appendChild(tr);
  });
}
function describeEvent(x) {
  switch (x.kind) {
    case 'scan_start': return (MODE_LABEL[x.mode] || x.mode) + ' 开始' + (x.source === 'schedule' ? '（定时）' : '') + (x.roots && x.roots.length ? ' · ' + x.roots.length + ' 个目录' : '');
    case 'scan_done': case 'scan_finish': case 'scan_end': return (MODE_LABEL[x.mode] || x.mode || '扫描') + ' 完成 · ' + (x.files || 0).toLocaleString() + ' 个文件' + (x.findings ? ' · 发现 ' + (Array.isArray(x.findings) ? x.findings.length : x.findings) + ' 个威胁' : ' · 未发现威胁') + (x.duration != null ? ' · 用时 ' + fmtDur(x.duration) : '');
    case 'finding': case 'threat': { const f = x.finding || x; return (f.path || f.file || '') + ' → ' + (f.name || f.signature || f.rule || '') + '（' + (f.engine || '') + '）'; }
    default: return x.message || x.msg || (x.error ? String(x.error) : JSON.stringify(x).slice(0, 200));
  }
}
$('logRefreshBtn').onclick = loadLogs;
$('logClearBtn').onclick = () => toast('日志由系统保留，暂不支持在界面清空', 'info');

/* ---------- 设置页 ---------- */
async function loadSettings() {
  const [st, av, yara] = await Promise.all([api('/api/status'), api('/api/av/status'), api('/api/yara/status')]);
  if (!st) return;
  const s = st.settings || {};
  $('setAvAuto').classList.toggle('on', s.av_auto_update !== false);
  $('setAvTime').value = s.av_update_time || '03:30';
  $('setYaraAuto').classList.toggle('on', s.yara_auto_update !== false);
  $('setYaraTime').value = s.yara_update_time || '03:45';
  $('setMaxSize').value = s.max_file_size ? Math.round(s.max_file_size / 1048576) : '';
  $('setIdle').value = s.av_idle_stop_min != null ? s.av_idle_stop_min : '';
  const kv = $('aboutKv');
  clear(kv);
  const pairs = [
    ['版本', 'v' + (st.version || '')],
    ['运行身份', st.euid != null ? 'UID ' + st.euid + (st.euid === 0 ? '（root！）' : '（非 root）') : '—'],
    ['数据目录', st.data_dir || '—'],
    ['ClamAV', av && av.db ? (av.db.sigs || 0).toLocaleString() + ' 条签名' : '—'],
    ['YARA-X', yara && yara.db ? (yara.db.rules || 0).toLocaleString() + ' 条规则' : '—'],
    ['网络', '仅病毒库 / 规则更新时联网，不监听任何端口'],
  ];
  pairs.forEach((pair) => { kv.appendChild(el('dt', '', pair[0])); kv.appendChild(el('dd', '', pair[1])); });
}
function bindToggle(id, key, onLabel, offLabel) {
  const t = $(id);
  t.onclick = async () => {
    const target = !t.classList.contains('on');
    const res = await post('/api/settings', { [key]: target });
    if (res && !res.error) { t.classList.toggle('on', target); toast(target ? onLabel : offLabel, 'ok'); }
    else toast('设置失败：' + fail(res), 'err');
  };
}
bindToggle('setAvAuto', 'av_auto_update', 'ClamAV 自动更新已开启', 'ClamAV 自动更新已关闭');
bindToggle('setYaraAuto', 'yara_auto_update', 'YARA 自动更新已开启', 'YARA 自动更新已关闭');
$('saveSettingsBtn').onclick = async () => {
  const body = {};
  if ($('setAvTime').value) body.av_update_time = $('setAvTime').value;
  if ($('setYaraTime').value) body.yara_update_time = $('setYaraTime').value;
  const ms = Number($('setMaxSize').value);
  body.max_file_size = ms > 0 ? ms * 1048576 : 0;
  const idle = Number($('setIdle').value);
  if ($('setIdle').value !== '') body.av_idle_stop_min = idle;
  const res = await post('/api/settings', body);
  toast(res && !res.error ? '设置已保存' : '保存失败：' + fail(res), res && !res.error ? 'ok' : 'err');
};

/* ---------- 启动 ---------- */
loadStatus();
setInterval(() => { if (!pollTimer) loadStatus(); }, 15000);
document.addEventListener('visibilitychange', () => { if (!document.hidden) refreshPage(currentPage()); });
