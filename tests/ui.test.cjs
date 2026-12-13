/* 飞牛安全中心 UI 无头测试（jsdom）。
   运行：cd tests && node ui.test.cjs
   覆盖：首页四种状态（就绪/低配待确认/初始化中/失败）、模块开关渲染、威胁列表与「信任此文件」、id 完整性。
   注意：eval 内的 const/function 是局部作用域，必须把入口函数通过参数传出（否则测的是空壳）。
   任何一处断言不符 → 退出码 1。 */
'use strict';
const fs = require('fs');
const path = require('path');
const { JSDOM } = require('jsdom');

const UI = path.join(__dirname, '..', 'fpk', 'app', 'ui');
const html = fs.readFileSync(path.join(UI, 'index.html'), 'utf8');
const appJs = fs.readFileSync(path.join(UI, 'app.js'), 'utf8');
const inline = (html.match(/<script>([\s\S]*?)<\/script>/) || [])[1] || '';

let failed = 0;
function check(name, cond, detail) {
  if (!cond) { failed++; console.log(`   ✗ ${name}${detail !== undefined ? ' — got: ' + detail : ''}`); }
}

function boot(fetchImpl) {
  const dom = new JSDOM(html, { runScripts: 'outside-only' });
  const w = dom.window;
  w.confirm = () => true;
  w.setTimeout = () => 0; w.setInterval = () => 0;   // 轮询不自动续跑，由测试显式驱动
  w.clearInterval = () => {}; w.clearTimeout = () => {};
  w.fetch = fetchImpl;
  w.eval(inline + '\n' + appJs + '\n;__t = { loadStatus, loadThreats, renderBlocked };');
  return { w, t: w.__t };
}
const text = (w, id) => w.document.getElementById(id).textContent.trim();
const flush = () => new Promise(r => setImmediate(r));

/* ---------- 0. 静态完整性：app.js 引用的 id 必须都在 index.html ---------- */
(function () {
  console.log('[static] id 完整性');
  const ids = [...appJs.matchAll(/\$\('([A-Za-z0-9_]+)'\)/g)].map(m => m[1]);
  for (const id of new Set(ids)) check('index.html 有 #' + id, new RegExp('id="' + id + '"').test(html));
})();

const A = { id: 'a', version: '8.19.3', status: 'online', last_checkin: '2026-12-13T02:00:00Z', components: { endpoint: 'HEALTHY', 'fleet-server': 'HEALTHY' } };
const T = [
  { name: 'EICAR-Test-File', path: '/tmp/eicar.com', action: 'prevented', severity: 70, sha256: 'a'.repeat(64), process: 'bash', time: '2026-12-13T02:00:00Z' },
  { name: 'Adware.X', path: '/vol1/x.bin', action: 'detected', severity: 40, sha256: '', process: '', time: '2026-12-13T01:00:00Z' },
];
const MODS = [
  { id: 'malware', name: '恶意软件防护', desc: 'd', state: 'on' },
  { id: 'ransomware', name: '勒索软件防护', desc: 'd', state: 'premium' },
];
const BOOT = (o) => Object.assign({ ready: true, phase: 'done', progress: 100, log: [] }, o);
const STATUS = (o) => Object.assign({ agent: A, protection_on: true, bootstrap: BOOT({}), threats: { total: 1 }, modules: MODS,
  checkup: { total_gb: 32, avail_gb: 20, cpu: 8, disk_gb: 900, level: 'recommended', verdict: 'v' } }, o);
function mock(status, threats) {
  const calls = [];
  const f = (u, o) => {
    calls.push((o && o.method || 'GET') + ' ' + u);
    const d = u.endsWith('/api/threats') ? threats : u.endsWith('/api/status') ? status : { ok: true, message: '已加入信任列表' };
    return Promise.resolve({ ok: true, status: 200, text: () => Promise.resolve(JSON.stringify(d)) });
  };
  return { f, calls };
}

(async () => {
  /* ---------- 1. 就绪 + 防护中 ---------- */
  {
    console.log('\n[ready+protected]');
    const m = mock(STATUS({ threats: { total: 0 } }), T); const { w, t } = boot(m.f);
    await t.loadStatus(); await t.loadThreats(); await flush();
    check('判定文案=防护中', text(w, 'verdict').includes('防护中'), text(w, 'verdict'));
    {
      const m2 = mock(STATUS({}), T); const b2 = boot(m2.f);
      await b2.t.loadStatus(); await flush();
      check('有威胁时=已拦截 N 个威胁', text(b2.w, 'verdict').includes('已拦截 1 个威胁'), text(b2.w, 'verdict'));
    }
    check('徽章=实时防护中', text(w, 'modeChip') === '实时防护中', text(w, 'modeChip'));
    check('扫描按钮可用', w.document.getElementById('scanBtn').disabled === false);
    check('初始化面板隐藏', w.document.getElementById('initPanel').style.display === 'none');
    const cards = [...w.document.querySelectorAll('#modGrid .card')];
    check('模块数=2', cards.length === 2, cards.length);
    check('恶意软件防护=已开启', /已开启/.test(cards[0].textContent) && cards[0].className.includes(' on'), cards[0].textContent.trim().replace(/\s+/g, ' '));
    check('勒索=高级未授权(无开关)', /未授权/.test(cards[1].textContent) && !cards[1].querySelector('.mini-btn'), cards[1].textContent.trim().replace(/\s+/g, ' '));
    const rows = [...w.document.querySelectorAll('#threatList .list-item')];
    check('威胁行数=2', rows.length === 2, rows.length);
    check('EICAR 标=已拦截', /已拦截/.test(rows[0].textContent), rows[0].textContent.replace(/\s+/g, ' '));
    check('EICAR 显示触发进程', /由 bash 触发/.test(rows[0].textContent));
    check('Adware 标=已发现', /已发现/.test(rows[1].textContent));
    check('引擎列表含组件健康', /组件/.test(text(w, 'engineList')), text(w, 'engineList').slice(0, 80));
    check('体检评级显示', /推荐配置/.test(text(w, 'checkupPanel')), text(w, 'checkupPanel'));
  }

  /* ---------- 2. 低配：停在体检，待用户确认 ---------- */
  {
    console.log('\n[low-spec pending]');
    const low = { ready: false, phase: 'checkup', low_spec: true, progress: 12, log: [] };
    const m = mock(STATUS({ agent: null, protection_on: false, bootstrap: low, modules: [],
      checkup: { total_gb: 4, avail_gb: 2.1, cpu: 4, disk_gb: 20, level: 'lowspec', verdict: '内存余量不足' } }), []);
    const { w, t } = boot(m.f);
    await t.loadStatus(); await flush();
    check('标题=硬件配置偏低', text(w, 'initTitle').includes('硬件配置偏低'), text(w, 'initTitle'));
    check('判定=防护未开启', text(w, 'verdict').includes('防护未开启'), text(w, 'verdict'));
    check('体检卡片可见', w.document.getElementById('checkupBox').style.display !== 'none');
    check('体检显示 4GB/低配', /4(\.0)? GB/.test(text(w, 'checkupBox')) && /低配/.test(text(w, 'checkupBox')), text(w, 'checkupBox').replace(/\s+/g, ' '));
    const steps = [...w.document.querySelectorAll('#initSteps .st')];
    check('仅第1步 done', steps[0].classList.contains('done') && steps.slice(1).every(s => !s.classList.contains('done') && !s.classList.contains('cur')),
      steps.map(s => s.className.replace('st', '').trim() || '-').join(','));
    check('扫描按钮禁用', w.document.getElementById('scanBtn').disabled === true);
    const b = [...w.document.querySelectorAll('#initActions button')].find(x => x.textContent.includes('开启防护'));
    check('有「开启防护」按钮', !!b);
    if (b) {
      b.click(); await flush(); await flush();
      check('点击后调用 /api/protection/confirm', m.calls.some(c => c.startsWith('POST ') && c.endsWith('/api/protection/confirm')), m.calls.join(' | '));
    }
  }

  /* ---------- 3. 初始化进行中 ---------- */
  {
    console.log('\n[booting]');
    const b = { ready: false, phase: 'starting_kibana', progress: 44, label: '管理内核', detail: '等待 Kibana 就绪', log: ['[es] green', '[kibana] waiting'] };
    const { w, t } = boot(mock(STATUS({ agent: null, protection_on: false, bootstrap: b, modules: [] }), []).f);
    await t.loadStatus(); await flush();
    check('标题含步骤名', text(w, 'initTitle').includes('管理内核'), text(w, 'initTitle'));
    check('进度条宽度=44%', w.document.getElementById('initFill').style.width === '44%', w.document.getElementById('initFill').style.width);
    const steps = [...w.document.querySelectorAll('#initSteps .st')];
    check('第5步 cur，前4步 done', steps[4].classList.contains('cur') && steps.slice(0, 4).every(s => s.classList.contains('done')),
      steps.map(s => s.className.replace('st', '').trim() || '-').join(','));
    check('日志可见', /waiting/.test(text(w, 'initLog')), text(w, 'initLog'));
    check('无操作按钮', w.document.querySelectorAll('#initActions button').length === 0);
  }

  /* ---------- 4. 失败 → 标出失败步骤 + 重新初始化 ---------- */
  {
    console.log('\n[failed @ fleet_setup]');
    // 先处于 fleet_setup，再失败；失败步骤由后端 failed_step 字段给出
    const booting = { ready: false, phase: 'fleet_setup', progress: 61, label: '防护策略', log: [] };
    const m = mock(STATUS({ agent: null, protection_on: false, bootstrap: booting, modules: [] }), []);
    const { w, t } = boot(m.f);
    await t.loadStatus(); await flush();                       // 记录 lastPhase=fleet_setup
    m.calls.length = 0;
    Object.assign(booting, { phase: 'failed', failed_step: 'fleet_setup', fail_reason: 'Fleet 注册超时', label: '失败' });   // 后端从 bootstrap.log 的 'FAILED step=' 解析
    await t.loadStatus(); await flush();
    check('失败原因可见', text(w, 'initDetail').includes('Fleet 注册超时'), text(w, 'initDetail'));
    check('失败标题', text(w, 'initTitle').includes('初始化失败'), text(w, 'initTitle'));
    const steps = [...w.document.querySelectorAll('#initSteps .st')];
    check('第6步 fail，前5步 done', steps[5].classList.contains('fail') && steps.slice(0, 5).every(s => s.classList.contains('done')),
      steps.map(s => s.className.replace('st', '').trim() || '-').join(','));
    check('判定=防护未启动', text(w, 'verdict').includes('防护未启动'), text(w, 'verdict'));
    const b = [...w.document.querySelectorAll('#initActions button')].find(x => x.textContent.includes('重新初始化'));
    check('有「重新初始化」按钮', !!b);
    if (b) { b.click(); await flush(); await flush(); check('点击后调用 /api/bootstrap/retry', m.calls.some(c => c.startsWith('POST ') && c.endsWith('/api/bootstrap/retry')), m.calls.join(' | ')); }
  }

  /* ---------- 5. 防护被用户关闭 ---------- */
  {
    console.log('\n[protection off]');
    const { w, t } = boot(mock(STATUS({ protection_on: false, modules: [{ id: 'malware', name: '恶意软件防护', desc: 'd', state: 'off' }] }), []).f);
    await t.loadStatus(); await flush();
    check('判定=实时防护已关闭', text(w, 'verdict').includes('实时防护已关闭'), text(w, 'verdict'));
    check('徽章=防护已暂停', text(w, 'modeChip') === '防护已暂停', text(w, 'modeChip'));
    check('模块计数=1 项已关闭', /1 项已关闭/.test(text(w, 'modCount')), text(w, 'modCount'));
    check('威胁为空文案', /一切安全/.test(text(w, 'threatList')), text(w, 'threatList'));
  }

  /* ---------- 6. 信任此文件 ---------- */
  {
    console.log('\n[trust]');
    const m = mock(STATUS({}), T); const { w, t } = boot(m.f);
    await t.loadThreats(); await flush();
    const blocked = [...w.document.querySelectorAll('#quarList .list-item')];
    check('仅已拦截且有指纹的进列表(=1)', blocked.length === 1, blocked.length);
    check('计数文案', text(w, 'quarCount') === '1 项', text(w, 'quarCount'));
    const b = blocked[0] && blocked[0].querySelector('.mini-btn');
    check('有信任按钮', !!b && /信任此文件/.test(b.textContent));
    m.calls.length = 0;
    b.click(); await flush(); await flush();
    check('POST /api/trust', m.calls.some(c => c.startsWith('POST ') && c.endsWith('/api/trust')), m.calls.join(' | '));
    check('toast 成功', /已加入信任列表/.test(text(w, 'toast')) && w.document.getElementById('toast').className.includes('show'), text(w, 'toast'));
  }

  console.log(failed ? `\n✗ ${failed} 项断言失败` : '\n✓ 全部通过');
  process.exit(failed ? 1 : 0);
})().catch(e => { console.log('THREW:', e.stack.split('\n').slice(0, 5).join('\n')); process.exit(2); });
