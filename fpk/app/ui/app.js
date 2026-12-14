/* 飞牛安全中心 V1.1 前端逻辑（依赖 index.html 内联的 $ / el / icon / clear / fmtTime / toast / api） */
'use strict';

const STEPS = [
  ['checkup', '硬件体检'], ['extract', '释放组件'], ['configuring', '生成配置'],
  ['starting_es', '搜索引擎'], ['starting_kibana', '管理内核'], ['fleet_setup', '防护策略'],
  ['agent_install', '防护引擎'], ['health', '验证生效'], ['done', '完成'],
];
const GRADE_TEXT = { recommended: '推荐配置', capable: '可用配置', lowspec: '低配' };
const MOD_ICON = { malware: 'i-bug', share_scan: 'i-folder' };
let scanTimer = null;

function post(path, body) {
  return api(path, { method: 'POST', headers: { 'Content-Type': 'application/json' },
                     body: JSON.stringify(body || {}) });
}
function btn(text, ico, cls, onClick) {
  const b = el('button', 'mini-btn' + (cls ? ' ' + cls : ''));
  b.appendChild(icon(ico));
  b.appendChild(document.createTextNode(text));
  b.addEventListener('click', onClick);
  return b;
}
function emptyRow(ico, text) {
  const e = el('div', 'empty');
  e.appendChild(icon(ico));
  e.appendChild(document.createTextNode(text));
  return e;
}

/* ---------- 体检卡片（首页与设置页共用） ---------- */
function renderCheckup(box, c) {
  clear(box);
  if (!c) { box.appendChild(emptyRow('i-pulse', '暂无体检结果')); return; }
  const grid = el('div', 'checkup');
  [[c.total_gb + ' GB', '总内存'], [c.avail_gb + ' GB', '可用内存'],
   [c.cpu + ' 核', 'CPU'], [c.disk_gb + ' GB', '可用磁盘']].forEach(([v, k]) => {
    const kv = el('div', 'kv');
    kv.appendChild(el('b', '', v));
    kv.appendChild(el('span', '', k));
    grid.appendChild(kv);
  });
  const low = c.level === 'lowspec';
  grid.appendChild(el('div', 'verdict-line ' + (low ? 'low' : 'ok'),
    '评级：' + (GRADE_TEXT[c.level] || c.level) + ' · ' + (c.verdict || '') +
    (low ? '。开启后常驻约占用 2–3 GB 内存，可能影响其他应用。' : '')));
  box.appendChild(grid);
}

/* ---------- 初始化面板 ---------- */
function renderInit(b, checkup) {
  const panel = $('initPanel');
  if (b.ready) { panel.style.display = 'none'; return; }
  panel.style.display = '';
  const failed = b.phase === 'failed';
  const low = b.low_spec;
  $('initTitle').textContent = failed ? '防护引擎初始化失败'
    : low ? '体检完成：硬件配置偏低，防护尚未开启'
    : '正在初始化防护引擎·' + (b.label || '');
  $('initDetail').textContent = failed ? ('原因：' + (b.fail_reason || '未知'))
    : (b.detail || '首次启动约需 3–5 分钟，请勿关闭 NAS');

  const steps = $('initSteps');
  clear(steps);
  const cur = STEPS.findIndex(s => s[0] === b.phase);
  const failIdx = failed ? Math.max(0, STEPS.findIndex(s => s[0] === b.failed_step)) : -1;
  const pct = failed ? Math.round(failIdx * 100 / (STEPS.length - 1)) : low ? 12 : b.progress;
  $('initFill').style.width = Math.max(pct || 0, 2) + '%';
  STEPS.forEach((step, i) => {
    let cls = 'st';
    if (failed) cls += i < failIdx ? ' done' : i === failIdx ? ' fail' : '';
    else if (low) cls += i === 0 ? ' done' : '';
    else cls += i < cur ? ' done' : i === cur ? ' cur' : '';
    steps.appendChild(el('span', cls, step[1]));
  });

  const box = $('checkupBox');
  if (checkup && (low || failed)) { box.style.display = ''; renderCheckup(box, checkup); }
  else box.style.display = 'none';

  const act = $('initActions');
  clear(act);
  if (low) {
    act.appendChild(btn('我已了解，开启防护', 'i-shield', 'primary', confirmEnable));
    act.appendChild(el('span', 'init-detail', '不开启也不影响 NAS 其他功能，可随时回来开启'));
  } else if (failed) {
    act.appendChild(btn('重新初始化', 'i-refresh', 'primary', retryBootstrap));
  }
  $('initLog').textContent = (b.log || []).join('\n');
}

async function confirmEnable() {
  if (!confirm('确认在当前硬件上开启防护？开启后将常驻约 2–3 GB 内存。')) return;
  const r = await post('/api/protection/confirm');
  if (r && r.ok) { toast('已确认，正在初始化防护引擎', 'ok'); setTimeout(loadStatus, 1500); }
  else toast((r && r.message) || '操作失败', 'err');
}
async function retryBootstrap() {
  const r = await post('/api/bootstrap/retry');
  if (r && r.ok) { toast('已重新开始初始化', 'ok'); setTimeout(loadStatus, 1500); }
  else toast((r && r.message) || '操作失败', 'err');
}

/* ---------- 总览 ---------- */
function renderVerdict(st) {
  const b = st.bootstrap || {};
  let key = 'safe', text = '防护中 · 整体安全';
  if (!b.ready) { key = b.phase === 'failed' ? 'danger' : 'warn';
    text = b.phase === 'failed' ? '防护未启动' : b.low_spec ? '防护未开启' : '正在初始化…'; }
  else if (!st.protection_on) { key = 'danger'; text = '实时防护已关闭'; }
  else if ((st.threats || {}).total > 0) { key = 'warn'; text = '已拦截 ' + st.threats.total + ' 个威胁'; }
  const map = {
    safe: ['i-check', 'var(--green)', 'rgba(0,176,86,.25)', 0],
    warn: ['i-alert', 'var(--amber)', 'rgba(245,158,11,.25)', 96],
    danger: ['i-x', 'var(--red)', 'rgba(239,68,68,.25)', 190],
  };
  const m = map[key];
  const v = $('verdict');
  clear(v);
  v.appendChild(icon(m[0]));
  v.appendChild(document.createTextNode(text));
  v.className = 'verdict ' + key;
  const a = st.agent;
  $('verdictSub').textContent = a ? ('引擎 v' + a.version + ' · ' + ({online:'在线',degraded:'部分异常',offline:'离线'}[a.status] || a.status) +
    (a.last_checkin ? ' · 最近通信 ' + fmtTime(a.last_checkin) : '')) : (b.detail || '');
  $('halo').style.background = 'radial-gradient(circle, ' + m[2] + ' 0%, transparent 65%)';
  $('ringArc').setAttribute('stroke', m[1]);
  $('ringArc').setAttribute('stroke-dashoffset', m[3]);
  const chip = $('modeChip');
  chip.textContent = b.ready ? (st.protection_on ? '实时防护中' : '防护已暂停') : (b.label || '初始化中');
  chip.className = 'mode-chip' + (b.ready && st.protection_on ? ' live' : '');
  $('scanBtn').disabled = !(b.ready && a && a.status === 'online');
}

function renderModules(st) {
  const grid = $('modGrid');
  clear(grid);
  const mods = st.modules || [];
  if (!mods.length) {
    grid.appendChild(emptyRow('i-shield', '防护引擎就绪后显示防护模块'));
    $('modCount').textContent = '';
    return;
  }
  let off = 0;
  mods.forEach(mo => {
    const on = mo.state === 'on';
    if (!on) off++;
    const card = el('div', 'card ' + (on ? 'on' : 'off'));
    const w = el('div', 'ico-wrap');
    w.appendChild(icon(MOD_ICON[mo.id] || 'i-shield'));
    card.appendChild(w);
    const info = el('div', 'info');
    info.appendChild(el('div', 'name', mo.name));
    info.appendChild(el('div', 'desc', mo.desc));
    card.appendChild(info);
    const sw = btn(on ? '已开启' : '已关闭', on ? 'i-check' : 'i-x', on ? 'primary sw' : 'sw', () => toggleModule(mo, !on));
    card.appendChild(sw);
    grid.appendChild(card);
  });
  $('modCount').textContent = mods.length + ' 项 · ' + (off ? off + ' 项已关闭' : '已全部开启');
}

async function toggleModule(mo, on) {
  if (!on && !confirm('关闭「' + mo.name + '」后 NAS 将不再拦截恶意文件，确定关闭？')) return;
  const r = await post('/api/modules/toggle', { id: mo.id, state: on ? 'on' : 'off' });
  if (r && r.ok) { toast((on ? '已开启' : '已关闭') + mo.name + '，约 30 秒内生效', 'ok'); setTimeout(loadStatus, 1500); }
  else toast((r && r.message) || '操作失败', 'err');
}

function renderEngine(st) {
  const list = $('engineList');
  clear(list);
  const b = st.bootstrap || {};
  const a = st.agent;
  const rows = [
    ['初始化状态', b.ready ? '已完成' : (b.label || b.phase), b.ready ? 'ok' : b.phase === 'failed' ? 'danger' : 'warn'],
    ['防护引擎', a ? ('Elastic Agent v' + a.version + ' · ' + ({online:'在线',degraded:'部分组件异常',offline:'离线'}[a.status] || a.status)) : '未就绪', a && a.status === 'online' ? 'ok' : a && a.status === 'degraded' ? 'warn' : 'danger'],
    ['实时防护', st.protection_on ? '运行中（Elastic Defend）' : '未运行', st.protection_on ? 'ok' : 'danger'],
  ];
  if (a && a.components) {
    Object.keys(a.components).forEach(k => {
      const s = a.components[k];
      rows.push(['组件 ' + k, s, String(s).toUpperCase() === 'HEALTHY' ? 'ok' : 'warn']);
    });
  }
  rows.forEach(([t, v, cls]) => {
    const row = el('div', 'list-item');
    row.appendChild(el('div', 'sev ' + (cls === 'ok' ? 'low' : cls === 'danger' ? 'high' : 'medium')));
    const main = el('div', 'main');
    main.appendChild(el('div', 't1', t));
    main.appendChild(el('div', 't2', v));
    row.appendChild(main);
    row.appendChild(el('span', 'badge ' + cls, cls === 'ok' ? '正常' : cls === 'danger' ? '异常' : '注意'));
    list.appendChild(row);
  });
  renderCheckup($('checkupPanel'), st.checkup);
}

async function loadStatus() {
  const st = await api('/api/status');
  if (!st) return;
  const b = st.bootstrap || {};
  renderInit(b, st.checkup);
  renderVerdict(st);
  renderModules(st);
  renderEngine(st);
  loadScanHistory();
  // 初始化进行中加快轮询
  clearTimeout(loadStatus._t);
  const busy = !b.ready && !b.low_spec && b.phase !== 'failed';
  loadStatus._t = setTimeout(loadStatus, busy ? 3000 : 30000);
}

/* ---------- 威胁 / 隔离 ---------- */
const SEV = (n) => (n >= 70 ? 'high' : n >= 40 ? 'medium' : 'low');
async function loadThreats() {
  const list = $('threatList');
  const items = (await api('/api/threats')) || [];
  const arr = Array.isArray(items) ? items : (items.threats || []);
  $('threatCount').textContent = arr.length + ' 条';
  clear(list);
  if (!arr.length) { list.appendChild(emptyRow('i-check', '暂无拦截记录，一切安全')); renderBlocked([]); return; }
  arr.forEach(t => {
    const row = el('div', 'list-item');
    row.appendChild(el('div', 'sev ' + SEV(Number(t.severity) || 0)));
    const main = el('div', 'main');
    main.appendChild(el('div', 't1', t.name + (t.process ? ' · 由 ' + t.process + ' 触发' : '')));
    main.appendChild(el('div', 't2', (t.path || '—') + ' · ' + fmtTime(t.time)));
    row.appendChild(main);
    const blocked = t.action === 'prevented';
    row.appendChild(el('span', 'badge ' + (blocked ? 'ok' : 'warn'), blocked ? '已拦截' : '已发现'));
    list.appendChild(row);
  });
  // 可信任的 = 已拦截且带文件指纹的记录
  renderBlocked(arr.filter(t => t.sha256 && t.action === 'prevented'));
}

/* 被拦截的文件。说明：Defend 在 Linux 上是「阻止执行 + 清除文件」，没有可供恢复的隔离区，
   所以这里不提供"恢复"，只提供真实可用的「信任此文件」（按 SHA256 加入例外列表）。 */
function renderBlocked(items) {
  const list = $('quarList');
  $('quarCount').textContent = items.length + ' 项';
  clear(list);
  if (!items.length) { list.appendChild(emptyRow('i-box', '暂无被拦截的文件')); return; }
  items.forEach(q => {
    const row = el('div', 'list-item');
    const main = el('div', 'main');
    main.appendChild(el('div', 't1', q.path));
    main.appendChild(el('div', 't2', 'SHA256 ' + q.sha256.slice(0, 16) + '… · 拦截于 ' + fmtTime(q.time)));
    row.appendChild(main);
    row.appendChild(btn('信任此文件', 'i-trust', 'primary', () => trustFile(q)));
    list.appendChild(row);
  });
}

async function trustFile(q) {
  if (!confirm('信任后，这个文件（按 SHA256 识别）将不再被拦截。只在确认它确实安全时使用。')) return;
  const r = await post('/api/trust', { sha256: q.sha256, name: q.path });
  if (r && r.ok) { toast((r && r.message) || '已加入信任列表', 'ok'); setTimeout(loadThreats, 800); }
  else toast((r && r.message) || '操作失败', 'err');
}

/* ---------- 扫描 ---------- */
function startScan(type, paths) {
  post('/api/scan/start', type === 'custom' ? { type: 'custom', paths: paths || [] } : { type: type })
    .then(r => {
      if (!r || !r.started) { toast((r && r.message) || '启动扫描失败', 'err'); return; }
      $('scanBtn').disabled = true;
      $('scanProg').classList.add('show');
      clearInterval(scanTimer);
      scanTimer = setInterval(async () => {
        const s = await api('/api/scan/status');
        if (!s) return;
        $('progFill').style.width = (s.progress || 5) + '%';
        $('progLabel').textContent = (s.phase || '扫描中…') + (s.threats ? ' · 累计威胁 ' + s.threats : '');
        if (!s.running) {
          clearInterval(scanTimer);
          $('scanBtn').disabled = false;
          toast(s.phase === '扫描失败' ? '扫描失败' : '扫描完成' + (s.threats ? '，发现 ' + s.threats + ' 项威胁（记录可能稍后才显示）' : '，未发现威胁'), s.phase === '扫描失败' ? 'err' : 'ok');
          loadThreats();
          setTimeout(() => $('scanProg').classList.remove('show'), 2500);
          loadStatus();
          loadScanHistory();
        }
      }, 3000);
    });
}
$('scanBtn').addEventListener('click', () => startScan('full'));

/* 自定义扫描弹窗：只列飞牛「应用访问权限」授权给本应用的目录（树形勾选），不提供手敲路径 */
const folderTree = { selected: new Set() };
function folderRow(node, depth, dlg) {
  const row = el('div', 'fld-row' + (node.open ? ' open' : ''));
  row.style.paddingLeft = (12 + depth * 16) + 'px';
  const tw = el('span', 'fld-tw');
  tw.appendChild(icon('i-chevron'));
  tw.addEventListener('click', async (ev) => {
    ev.stopPropagation();
    if (!node.children) {
      const r = await api('/api/folders/list?path=' + encodeURIComponent(node.path));
      node.children = (r && r.items) || [];
      node.loaded = true;
    }
    node.open = !node.open;
    renderFolderTree(dlg);
  });
  row.appendChild(tw);
  const cb = el('input');
  cb.type = 'checkbox';
  cb.checked = folderTree.selected.has(node.path);
  cb.addEventListener('change', () => {
    if (cb.checked) folderTree.selected.add(node.path); else folderTree.selected.delete(node.path);
    updateFolderHint(dlg);
  });
  row.appendChild(cb);
  const fi = icon('i-folder');
  fi.classList.add('fld-ico');
  row.appendChild(fi);
  const lb = el('span', 'fld-label');
  lb.textContent = node.label || node.path;
  lb.title = node.path;
  row.appendChild(lb);
  if (node.source === 'shared') row.appendChild(el('span', 'fld-tag', '共享授权'));
  if (node.source === 'app') row.appendChild(el('span', 'fld-tag', '应用数据'));
  row.addEventListener('click', (ev) => { if (ev.target !== cb) { cb.checked = !cb.checked; cb.dispatchEvent(new Event('change')); } });
  return row;
}
function renderFolderTree(dlg) {
  const box = dlg.querySelector('.fld-tree');
  clear(box);
  const walk = (nodes, depth) => nodes.forEach(n => {
    box.appendChild(folderRow(n, depth, dlg));
    if (n.open && n.children) walk(n.children, depth + 1);
  });
  walk(folderTree.nodes, 0);
}
function updateFolderHint(dlg) {
  const n = folderTree.selected.size;
  const hint = dlg.querySelector('.fld-hint');
  const ok = dlg.querySelector('.fld-ok');
  hint.textContent = n ? '已选 ' + n + ' 个目录，将扫描其全部子内容' : '勾选要扫描的目录';
  if (ok) ok.disabled = !n;
}
async function openCustomScanDialog() {
  const dlg = el('div', 'custom-scan-dlg fld-dlg');
  clear(dlg);
  dlg.appendChild(el('div', 't', '自定义扫描'));
  dlg.appendChild(el('div', 'd', '仅可扫描飞牛「应用访问权限」授权给本应用的目录。要添加新目录，请在文件管理中右键文件夹 → 授权应用访问 → 飞牛安全中心。'));
  const box = el('div', 'fld-tree');
  dlg.appendChild(box);
  const hint = el('div', 'fld-hint', '正在读取授权目录…');
  dlg.appendChild(hint);
  const row = el('div', 'row');
  row.appendChild(btn('取消', 'i-x', '', () => dlg.remove()));
  const ok = btn('开始扫描', 'i-scan', 'primary', () => {
    const paths = [...folderTree.selected];
    if (!paths.length) { toast('请勾选至少一个目录', 'err'); return; }
    dlg.remove();
    startScan('custom', paths);
  });
  ok.classList.add('fld-ok');
  ok.disabled = true;
  row.appendChild(ok);
  dlg.appendChild(row);
  document.body.appendChild(dlg);
  const r = await api('/api/folders');
  folderTree.nodes = ((r && r.items) || []).map(it => ({ path: it.path, label: it.label, source: it.source, open: false }));
  folderTree.selected.clear();
  if (!folderTree.nodes.length) {
    box.appendChild(emptyRow('i-folder', (r && r.available === false)
      ? '飞牛未向本应用下发开放 API 凭据（需在应用包中声明 api-scope）'
      : '还没有授权目录。请在文件管理中右键文件夹 → 授权应用访问 → 飞牛安全中心'));
    if (r && r.errors && r.errors.length) { const e = el('div', 'fld-err'); e.textContent = r.errors[0]; box.appendChild(e); }
  } else {
    renderFolderTree(dlg);
  }
  updateFolderHint(dlg);
}
$('customScanBtn').addEventListener('click', openCustomScanDialog);

/* ---------- 扫描历史 ---------- */
async function loadScanHistory() {
  const panel = $('lastScanPanel');
  const r = await api('/api/scan/history');
  const items = (r && r.items) || [];
  if (!items.length) { clear(panel); panel.appendChild(emptyRow('i-check', '暂无扫描记录')); return; }
  clear(panel);
  items.slice(0, 5).forEach(h => {
    const row = el('div', 'list-item');
    const main = el('div', 'main');
    main.appendChild(el('div', 't1', h.type + ' · ' + (h.files || 0).toLocaleString() + ' 个文件'));
    main.appendChild(el('div', 't2', fmtTime(h.time) + ' · ' + (h.result || '')));
    row.appendChild(main);
    row.appendChild(el('span', 'badge ' + (h.threats ? 'warn' : 'ok'), h.threats ? h.threats + ' 威胁' : '安全'));
    panel.appendChild(row);
  });
}

$('retryBtn').addEventListener('click', () => {
  if (confirm('重新执行初始化？已完成的步骤会自动跳过。')) retryBootstrap();
});

loadStatus();
loadThreats();
