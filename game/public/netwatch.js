/* NetWatch (X2): a small monitoring layer over the simulator.
   Loaded on demand (HUD button, or a ticket that is graded on an alert). One sample = one sim-minute.
   Metrics are derived from the live sim state on every sample; nothing is scripted:
   - router/switch/firewall port (connected only): input errors %, utilisation %
   - Linux server: disk use % of /
   - server: services that should run (enabled / Automatic) but are stopped
   Alert rules fire after FOR consecutive breaching samples and count as clear once STABLE samples pass without a breach.
   Light on mobile: 30 points per series, at most 8 sparklines drawn, no timer while the tab is hidden or nothing needs it. */
(function () {
'use strict';
const A = window.NWAPI, CAP = 30, FOR = 2, STABLE = 3, TICK = 2000, MAXDRAW = 8;
const RULES = [
  { id: 'err', m: 'err', op: '>', v: 1, u: '%', n: ['Port xətaları > 1%', 'Port input errors > 1%', 'Ошибки порта > 1%'] },
  { id: 'util', m: 'util', op: '>', v: 90, u: '%', n: ['Port yüklənməsi > 90%', 'Port utilisation > 90%', 'Загрузка порта > 90%'] },
  { id: 'disk', m: 'disk', op: '>=', v: 90, u: '%', n: ['Disk ≥ 90%', 'Disk ≥ 90%', 'Диск ≥ 90%'] },
  { id: 'svc', m: 'svc', op: '>', v: 0, u: '', n: ['Dayanmış xidmət', 'Service stopped', 'Служба остановлена'] },
  { id: 'inode', m: 'inode', op: '>=', v: 90, u: '%', n: ['Inode ≥ 90%', 'Inodes ≥ 90%', 'Inode ≥ 90%'] },
  { id: 'mem', m: 'mem', op: '>=', v: 90, u: '%', n: ['Yaddaş ≥ 90%', 'Memory ≥ 90%', 'Память ≥ 90%'] },
  { id: 'cert', m: 'cert', op: '<=', v: 14, u: 'd', n: ['TLS sertifikatı ≤ 14 gün', 'TLS certificate ≤ 14 days left', 'TLS-сертификат ≤ 14 дней'] },
  { id: 'ntp', m: 'ntp', op: '>', v: 500, u: 'ms', n: ['Saat sürüşməsi > 500 ms', 'Clock offset > 500 ms', 'Смещение часов > 500 мс'] },
  { id: 'cron', m: 'cron', op: '>', v: 0, u: '', n: ['Cron tapşırığı uğursuz', 'Cron job failed', 'Задача cron упала'] }
];
const MNAME = { err: ['xəta %', 'errors %', 'ошибки %'], util: ['yük %', 'util %', 'загрузка %'], disk: ['disk %', 'disk %', 'диск %'], svc: ['dayanmış xidmət', 'stopped services', 'остановлено служб'], inode: ['inode %', 'inodes %', 'inode %'], mem: ['yaddaş %', 'memory %', 'память %'], cert: ['sertifikat, gün', 'certificate, days', 'сертификат, дней'], ntp: ['sürüşmə, ms', 'offset, ms', 'смещение, мс'], cron: ['uğursuz cron', 'failed cron runs', 'сбои cron'] };
const li = () => { const i = ['az', 'en', 'ru'].indexOf(window.LANG); return i < 0 ? 0 : i; };
let S = {}, n = 0, owner = null, iv = null, isOpen = false, box = null, fired = {};
const hsh = s => { let h = 2166136261; for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 16777619); return h >>> 0; };
const jit = (k, lo, hi) => lo + (hsh(k + ':' + n) % 1000) / 1000 * (hi - lo);
const brk = (r, x) => r.op === '>' ? x > r.v : r.op === '<=' ? x <= r.v : x >= r.v;
function reset() { S = {}; n = 0; fired = {}; owner = A.mid(); }
function put(d, obj, m, x) {
  const k = d.id + '|' + obj + '|' + m; let s = S[k];
  if (!s) s = S[k] = { k, dev: d.id, name: d.name, obj, m, pts: [] };
  s.pts.push(Math.round(x * 100) / 100); if (s.pts.length > CAP) s.pts.shift(); s.at = n;
}
function sample() {
  const devs = A.devs(); if (!devs.length) return;
  if (owner !== A.mid()) reset();
  n++;
  devs.forEach(d => {
    if (d.ports) {
      d.ports.forEach(({ n: nm, b }) => {
        put(d, nm, 'err', b === 'half' ? jit(d.id + nm, 3, 6) : jit(d.id + nm, 0, 0.05));
        put(d, nm, 'util', b === 'speed' ? jit(d.id + nm + 'u', 94, 99) : jit(d.id + nm + 'u', 4, 28));
      });
    } else if (d.ext) {
      /* a task pack publishes its own host metrics (providers are read by app.js); they replace the generic ones */
      d.ext.forEach(([o, m, x]) => put(d, o, m, x));
    } else if (d.type === 'server') {
      if (!d.win) { const Z = d.dsz, av = Math.round(Z - 8.1 - Z * .05); put(d, '/', 'disk', d.full ? 100 : Math.ceil(8.1 / (8.1 + av) * 100)); }
      put(d, 'svc', 'svc', d.down);
    }
  });
  /* alert state: fire after FOR breaching samples in a row; remember the sim-minute it fired and cleared */
  Object.values(S).forEach(s => {
    if (s.at !== n) return;
    RULES.filter(r => r.m === s.m).forEach(r => {
      const k = r.id + '|' + s.k, last = s.pts.slice(-FOR), on = last.length === FOR && last.every(x => brk(r, x)), a = fired[k];
      if (on && (!a || a.clr != null)) fired[k] = { r, s, t: n, clr: null };
      else if (a && a.clr == null && !brk(r, s.pts[s.pts.length - 1])) a.clr = n;
    });
  });
  if (isOpen) render();
  document.dispatchEvent(new Event('nw:sample'));
}
/* a rule is "clear and stable" on a device when the last STABLE samples of every matching series are clean */
function stable(list) {
  if (owner !== A.mid() || n < STABLE) return false;
  return list.every(([rid, dev]) => {
    const r = RULES.find(x => x.id === rid); if (!r) return false;
    /* a series that stopped reporting (port shut, host gone) keeps its last values: missing data is not healthy */
    const ss = Object.values(S).filter(s => s.m === r.m && (!dev || s.dev === dev));
    return ss.some(s => s.at === n) && ss.every(s => s.pts.length >= STABLE && s.pts.slice(-STABLE).every(x => !brk(r, x)));
  });
}
const firing = () => Object.values(fired).filter(a => a.clr == null);
function spark(p, r) {
  const w = 120, h = 24, mx = Math.max(r ? r.v * 1.5 : 1, ...p, 1), dx = w / (CAP - 1), off = CAP - p.length;
  const pts = p.map((x, i) => ((off + i) * dx).toFixed(1) + ',' + (h - 1 - x / mx * (h - 2)).toFixed(1)).join(' ');
  const th = r ? (h - 1 - r.v / mx * (h - 2)).toFixed(1) : null, bad = r && brk(r, p[p.length - 1]);
  return '<svg width="' + w + '" height="' + h + '" viewBox="0 0 ' + w + ' ' + h + '" aria-hidden="true">' +
    (th != null ? '<line x1="0" x2="' + w + '" y1="' + th + '" y2="' + th + '" stroke="#ff6b4a" stroke-dasharray="3 3" stroke-width="1" opacity=".6"/>' : '') +
    '<polyline fill="none" stroke="' + (bad ? '#ff6b4a' : '#4fd1a5') + '" stroke-width="1.5" points="' + pts + '"/></svg>';
}
function render() {
  if (!box) return;
  const L = li(), e = A.esc;
  const fa = firing();
  const rows = Object.values(S).filter(s => s.at === n).map(s => { const r = RULES.find(x => x.m === s.m); return { s, r, bad: r && brk(r, s.pts[s.pts.length - 1]), v: s.pts[s.pts.length - 1] }; })
    .sort((a, b) => (b.bad - a.bad) || (b.r && a.r ? b.v / b.r.v - a.v / a.r.v : 0)).slice(0, MAXDRAW);
  const T = ['Sim-dəqiqə', 'Sim minute', 'Сим-минута'][L], AL = ['Aktiv alertlər', 'Firing alerts', 'Активные алерты'][L], NO = ['Aktiv alert yoxdur', 'No firing alerts', 'Нет активных алертов'][L];
  box.querySelector('.nwb').innerHTML =
    '<p style="margin:2px 0 8px;color:var(--mut);font-size:12px">' + T + ' ' + n + ' · ' + ['alert ' + FOR + ' ardıcıl nümunədən sonra yanır, ' + STABLE + ' təmiz dəqiqədən sonra sabit sayılır', 'an alert fires after ' + FOR + ' breaching samples and is stable after ' + STABLE + ' clean minutes', 'алерт срабатывает после ' + FOR + ' нарушений подряд и стабилен после ' + STABLE + ' чистых минут'][L] + '</p>' +
    '<h4 style="margin:6px 0">' + AL + ' (' + fa.length + ')</h4>' +
    (fa.length ? '<ul style="margin:0 0 8px 16px;padding:0">' + fa.map(a => '<li style="color:#ff8a70">' + e(a.r.n[L]) + ' — ' + e(a.s.name) + ' ' + e(a.s.obj) + ' (' + T.toLowerCase() + ' ' + a.t + ')</li>').join('') + '</ul>' : '<p style="margin:0 0 8px">' + NO + '</p>') +
    '<table style="width:100%;border-collapse:collapse;font-size:12px">' + rows.map(({ s, r, bad, v }) => '<tr><td style="padding:2px 4px">' + e(s.name) + ' ' + e(s.obj) + '<br><span style="color:var(--mut)">' + e(MNAME[s.m][L]) + '</span></td><td style="padding:2px 4px;text-align:right;color:' + (bad ? '#ff8a70' : 'inherit') + '">' + v + '</td><td style="padding:2px 4px">' + spark(s.pts, r) + '</td></tr>').join('') + '</table>';
}
function need() { return isOpen || A.act(); }
function timer() {
  const want = need() && !document.hidden;
  if (want && !iv) iv = setInterval(() => { if (!need() || document.hidden) { clearInterval(iv); iv = null; return; } sample(); }, TICK);
  else if (!want && iv) { clearInterval(iv); iv = null; }
}
document.addEventListener('visibilitychange', timer);
/* below the HUD, so the NetWatch button stays reachable on mobile */
const top = () => { const h = document.querySelector('header.hud'); return Math.max(8, Math.round(h ? h.getBoundingClientRect().bottom + 6 : 60)); };
function open() {
  if (!box) {
    box = document.createElement('aside'); box.id = 'nwPanel'; box.setAttribute('role', 'dialog'); box.setAttribute('aria-label', 'NetWatch');
    box.style.cssText = 'position:fixed;top:' + top() + 'px;right:8px;z-index:60;width:min(440px,calc(100vw - 16px));max-height:calc(100vh - 80px);overflow:auto;background:var(--bg2,#0f2a35);border:1px solid #2c5564;border-radius:10px;padding:10px 12px;box-shadow:0 8px 30px rgba(0,0,0,.45)';
    box.innerHTML = '<div style="display:flex;justify-content:space-between;align-items:center"><b>NetWatch</b><button class="ib" data-nw="x" aria-label="close">✕</button></div><div class="nwb"></div>';
    box.addEventListener('click', ev => { if (ev.target.closest('[data-nw="x"]')) close(); });
    document.body.appendChild(box);
  }
  box.style.top = top() + 'px'; box.hidden = false; isOpen = true; if (!n) sample(); render(); timer();
}
function close() { isOpen = false; if (box) box.hidden = true; timer(); }
window.NW = {
  open, close, stable, timer,
  /* backlog (M4-7, with F4 server-side grading): tick is callable from the console and fast-forwards the stable wait */
  tick: k => { for (let i = 0; i < (k || 1); i++) sample(); },
  firing: () => firing().map(a => a.r.id + '@' + a.s.dev + ':' + a.s.obj),
  series: () => Object.values(S).map(s => ({ k: s.k, last: s.pts[s.pts.length - 1], n: s.pts.length })),
  rules: RULES, STABLE
};
Object.freeze(window.NW);
A.reg(window.NW);
timer();
})();
