'use strict';
/* NetOps admin panel. All data comes from /api on this site; every value is escaped before it is shown. */
const $ = (s, r = document) => r.querySelector(s);
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const main = $('#main');
const DOM = { net: 'Şəbəkə', soc: 'SIEM / SOC', fw: 'Firewall', sys: 'Linux', sec: 'Hardening', waf: 'WAF', nac: 'NAC' };
const KIND = { incident: 'İnsident', build: 'Quraşdırma', shift: 'SOC növbəsi' };
const DIFN = ['', 'Asan', 'Orta', 'Çətin', 'Çox çətin', 'Ekspert'];
const dif = n => '<span class="dif">' + '●'.repeat(n) + '<span class="mut">' + '●'.repeat(5 - n) + '</span></span> ' + esc(DIFN[n]);
const ago = t => { if (!t) return '—'; const s = Date.now() / 1000 - t; return s < 60 ? 'indi' : s < 3600 ? Math.floor(s / 60) + ' dəq əvvəl' : s < 86400 ? Math.floor(s / 3600) + ' saat əvvəl' : Math.floor(s / 86400) + ' gün əvvəl'; };
const dt = t => t ? new Date(t * 1000).toLocaleString('az-AZ', { dateStyle: 'short', timeStyle: 'short' }) : '—';
const num = (v, d = 1) => v == null ? '—' : (+v).toFixed(d);

async function api(path, method = 'GET', body) {
  const o = { method, headers: { 'X-Ops': '1' }, credentials: 'same-origin' };
  if (body !== undefined) { o.headers['Content-Type'] = 'application/json'; o.body = JSON.stringify(body); }
  const r = await fetch('api/' + path, o);
  let j = {}; try { j = await r.json(); } catch (e) { /* 403 page */ }
  if (!r.ok) throw new Error(j.error || ('HTTP ' + r.status));
  return j;
}
let TT;
function toast(msg, bad) { const t = $('#toast'); t.textContent = msg; t.className = bad ? 'bad' : ''; t.hidden = false; clearTimeout(TT); TT = setTimeout(() => t.hidden = true, 3500); }
const fail = e => toast('Xəta: ' + e.message, true);

/* ---------- overview ---------- */
function bars(rows, key, label) {
  if (!rows.length) return '<p class="mut">Hələ məlumat yoxdur.</p>';
  const mx = Math.max(1, ...rows.map(r => r[key] || 0));
  return '<div class="chart" role="img" aria-label="' + esc(label) + '">' + rows.map(r => '<div title="' + esc(r.d + ': ' + (r[key] || 0)) + '"><small>' + (r[key] || 0) +
    '</small><i style="height:' + Math.round((r[key] || 0) / mx * 100) + '%"></i><small>' + esc(String(r.d).slice(5)) + '</small></div>').join('') + '</div>';
}
async function ov() {
  const o = await api('overview');
  const ai = !o.hasKey ? '<span class="bad">açar qoyulmayıb</span>' : o.aiOn ? '<span class="ok">aktiv</span>' : '<span class="mut">söndürülüb</span>';
  main.innerHTML = '<h2>İcmal</h2><p class="mut">Son məlumat: ' + esc(new Date().toLocaleTimeString('az-AZ')) + '</p><div class="kpis">' +
    [[o.users, 'Qeydiyyatlı hesab'], [o.users7, 'Yeni hesab · 7 gün'], [o.players, 'Oyunçu (cəmi)'], [o.active1, 'Aktiv · 24 saat'], [o.active7, 'Aktiv · 7 gün'], [o.solves, 'Həll edilmiş tapşırıq'], [o.solves1, 'Həll · 24 saat'],
     [num(o.avgStars), 'Orta ulduz'], [o.aiOk + ' / ' + o.dayCap, 'AI sorğusu bu gün'], [o.aiFail, 'AI xətası bu gün']]
      .map(([v, l]) => '<div class="kpi"><b>' + esc(v) + '</b><span>' + esc(l) + '</span></div>').join('') + '</div>' +
    '<div class="card"><div class="row"><b>AI:</b> ' + ai + '</div></div>' +
    '<div class="card"><h3>Həll edilən tapşırıqlar · 14 gün</h3>' + bars(o.days, 'solves', 'Gündəlik həll') + '</div>' +
    '<div class="card"><h3>Aktiv oyunçular · 14 gün</h3>' + bars(o.days, 'players', 'Gündəlik aktiv oyunçu') + '</div>' +
    '<div class="card"><h3>Yeni oyunçular · 14 gün</h3>' + bars(o.newp, 'n', 'Gündəlik yeni oyunçu') + '</div>' +
    '<div class="card"><h3>AI sorğuları · 14 gün</h3>' + bars(o.aid, 'ok', 'Gündəlik AI sorğusu') + '</div>';
}

/* ---------- AI ---------- */
async function ai() {
  const s = await api('settings');
  main.innerHTML = '<h2>AI ayarları</h2><p class="mut">AI hər oyunçu üçün tapşırıqları seçir və tiket mətnini yazır. Gemini açarı yalnız Cloudflare-də gizli dəyər (secret) kimi saxlanılır, bu səhifəyə də gəlmir.</p>' +
    '<div class="card">' +
    (s.hasKey ? '<p class="ok">✔ GEMINI_KEY qoyulub</p>' : '<p class="bad">✘ GEMINI_KEY qoyulmayıb: Cloudflare → Pages → layihə → Settings → Variables and Secrets.</p>') +
    '<div class="row"><button class="sw' + (s.ai_enabled === '1' ? ' on' : '') + '" id="aiOn" aria-label="AI aktiv" aria-pressed="' + (s.ai_enabled === '1') + '"></button><b>AI aktivdir</b></div>' +
    '<p class="mut">Söndürsən, oyun dayanmır: tapşırıqları yerli seçici verir, mətnlər şablondan olur.</p>' +
    '<label for="aiModel">Model</label><div class="row"><select id="aiModel"><option>' + esc(s.model) + '</option></select><button class="btn" id="aiLoad">Modelləri yüklə</button></div>' +
    '<label for="ipHour">Bir IP-dən saatda maksimum AI sorğusu</label><input id="ipHour" type="number" min="1" max="10000" value="' + esc(s.ip_hour) + '">' +
    '<label for="dayCap">Gündəlik ümumi limit (pulsuz kvotanı qoruyur)</label><input id="dayCap" type="number" min="1" max="1000000" value="' + esc(s.day_cap) + '">' +
    '<div class="row" style="margin-top:18px"><button class="btn pri" id="aiSave">Saxla</button><button class="btn" id="aiTest">Bağlantını yoxla</button><span id="aiSt" class="mut"></span></div></div>';
  $('#aiOn').onclick = e => { const b = e.currentTarget; b.classList.toggle('on'); b.setAttribute('aria-pressed', b.classList.contains('on')); };
  $('#aiLoad').onclick = async () => { $('#aiSt').textContent = 'Yüklənir…'; try { const { models } = await api('models'); const cur = $('#aiModel').value;
    $('#aiModel').innerHTML = models.map(m => '<option' + (m === cur ? ' selected' : '') + '>' + esc(m) + '</option>').join(''); $('#aiSt').textContent = models.length + ' model tapıldı'; } catch (e) { $('#aiSt').textContent = ''; fail(e); } };
  $('#aiSave').onclick = async () => { try { await api('settings', 'PUT', { ai_enabled: $('#aiOn').classList.contains('on'), model: $('#aiModel').value, ip_hour: +$('#ipHour').value, day_cap: +$('#dayCap').value }); toast('Saxlanıldı. Oyunçulara 1 dəqiqə ərzində çatır.'); } catch (e) { fail(e); } };
  $('#aiTest').onclick = async () => { $('#aiSt').textContent = 'Yoxlanılır…'; try { const r = await api('ai-test', 'POST', {}); $('#aiSt').innerHTML = '<span class="ok">✔ ' + esc(r.model) + ' cavab verdi (' + esc(r.ms) + ' ms)</span>'; } catch (e) { $('#aiSt').innerHTML = '<span class="bad">✘ ' + esc(e.message) + '</span>'; } };
}

/* ---------- task catalog ---------- */
async function cat() {
  const { rows } = await api('catalog');
  const opt = (n, v, lab) => Array.from({ length: n }, (_, i) => '<option value="' + (i + 1) + '"' + (i + 1 === v ? ' selected' : '') + '>' + esc(lab(i + 1)) + '</option>').join('');
  main.innerHTML = '<h2>Tapşırıq kataloqu</h2><p class="mut">' + rows.length + ' tapşırıq növü. Söndürülən növ yeni növbələrə düşmür. Çətinlik oyunçuya göstərilən dərəcədir; "Səviyyə" isə tapşırığın hansı növbədə (L1–L4) açıldığını təyin edir. Dəyişikliklər oyunçulara 1 dəqiqə ərzində çatır.</p>' +
    '<div class="card" style="padding:0;overflow:auto"><table><thead><tr><th>Aktiv</th><th>ID</th><th>Sahə</th><th>Növ</th><th>Mövzu</th><th>Çətinlik</th><th>Səviyyə</th><th>Həll</th><th>Ort. ★</th><th>Ort. ipucu</th><th>Ort. vaxt</th><th></th></tr></thead><tbody>' +
    rows.map(r => '<tr data-f="' + esc(r.fam) + '"' + (r.enabled ? '' : ' class="off"') + '><td><button class="sw' + (r.enabled ? ' on' : '') + '" data-a="en" aria-label="' + esc(r.fam) + ' aktiv" aria-pressed="' + !!r.enabled + '"></button></td>' +
      '<td><code>' + esc(r.fam) + '</code></td><td><span class="tag">' + esc(DOM[r.dom] || r.dom) + '</span></td><td>' + esc(KIND[r.kind] || r.kind) + '</td><td>' + esc(r.topic) + '</td>' +
      '<td><select data-a="dif" aria-label="Çətinlik">' + opt(5, r.dif, n => n + ' · ' + DIFN[n]) + '</select></td>' +
      '<td><select data-a="lv" aria-label="Səviyyə">' + opt(4, r.lv, n => 'L' + n) + '</select></td>' +
      '<td>' + esc(r.n) + '</td><td>' + num(r.st) + '</td><td>' + num(r.h) + '</td><td>' + (r.secs ? Math.round(r.secs / 60) + ' dəq' : '—') + '</td>' +
      '<td>' + (r.dif !== r.dif0 || r.lv !== r.lv0 ? '<button class="btn" data-a="reset" title="Standart: ' + esc(DIFN[r.dif0]) + ', L' + esc(r.lv0) + '">Standart</button>' : '') + '</td></tr>').join('') +
    '</tbody></table></div>';
  main.querySelector('tbody').addEventListener('click', async e => {
    const b = e.target.closest('[data-a]'); if (!b || b.tagName === 'SELECT') return; const fam = b.closest('tr').dataset.f;
    try { if (b.dataset.a === 'en') await api('catalog', 'PUT', { fam, enabled: !b.classList.contains('on') }); else await api('catalog', 'PUT', { fam, reset: true }); toast('Saxlanıldı: ' + fam); cat(); } catch (x) { fail(x); }
  });
  main.querySelector('tbody').addEventListener('change', async e => {
    const s = e.target.closest('select[data-a]'); if (!s) return; const fam = s.closest('tr').dataset.f;
    try { await api('catalog', 'PUT', { fam, [s.dataset.a]: +s.value }); toast('Saxlanıldı: ' + fam); cat(); } catch (x) { fail(x); }
  });
}

/* ---------- players ---------- */
let PQ = '', PS = 'seen';
async function pl() {
  const { rows } = await api('players?sort=' + PS + (PQ ? '&q=' + encodeURIComponent(PQ) : ''));
  const so = (v, l) => '<option value="' + v + '"' + (PS === v ? ' selected' : '') + '>' + l + '</option>';
  main.innerHTML = '<h2>Oyunçular</h2><p class="mut">Oyun statistikası. Qeydiyyatlı oyunçuların ID-si <code>u</code> + hesab nömrəsidir (köhnə anonim oyunçular təsadüfi ID ilə qalır). Ölkə Cloudflare-dən gəlir.</p>' +
    '<div class="row"><input id="pq" placeholder="ID və ya ad axtar" value="' + esc(PQ) + '" aria-label="Axtarış"><label for="ps" style="margin:0">Sırala</label><select id="ps">' + so('seen', 'Son aktivlik') + so('xp', 'XP') + so('solves', 'Həll sayı') + so('first', 'Qeydiyyat') + '</select><span class="mut">' + rows.length + ' oyunçu</span></div>' +
    '<div class="card" style="padding:0;overflow:auto"><table><thead><tr><th>Oyunçu</th><th>Səviyyə</th><th>XP</th><th>Həll</th><th>Sessiya</th><th>Dil</th><th>Ölkə</th><th>İlk giriş</th><th>Son aktivlik</th></tr></thead><tbody>' +
    (rows.length ? rows.map(r => '<tr class="click" tabindex="0" data-p="' + esc(r.pid) + '"><td>' + (r.nick ? '<b>' + esc(r.nick) + '</b> ' : '') + '<code>' + esc(r.pid.slice(0, 8)) + '</code></td><td>' + esc(r.level) + '</td><td>' + esc(r.xp) +
      '</td><td>' + esc(r.solves) + '</td><td>' + esc(r.sessions) + '</td><td>' + esc((r.lang || '').toUpperCase()) + '</td><td>' + esc(r.country || '—') + '</td><td>' + esc(dt(r.first_seen)) + '</td><td>' + esc(ago(r.last_seen)) + '</td></tr>').join('')
      : '<tr><td colspan="9" class="mut">Hələ oyunçu yoxdur.</td></tr>') + '</tbody></table></div>';
  let tq; $('#pq').oninput = e => { clearTimeout(tq); tq = setTimeout(() => { PQ = e.target.value.trim(); pl().then(() => { const i = $('#pq'); i.focus(); i.setSelectionRange(i.value.length, i.value.length); }).catch(fail); }, 300); };
  $('#ps').onchange = e => { PS = e.target.value; pl().catch(fail); };
  const open = tr => tr && player(tr.dataset.p).catch(fail);
  main.querySelector('tbody').addEventListener('click', e => open(e.target.closest('tr[data-p]')));
  main.querySelector('tbody').addEventListener('keydown', e => { if (e.key === 'Enter') open(e.target.closest('tr[data-p]')); });
}
async function player(pid) {
  const { player: p, solves } = await api('player?pid=' + encodeURIComponent(pid));
  closeDrawer();
  const d = document.createElement('aside'); d.className = 'drawer'; d.setAttribute('aria-label', 'Oyunçu');
  d.innerHTML = '<div class="row" style="justify-content:space-between"><h2>' + esc(p.nick || 'Oyunçu ' + p.pid.slice(0, 8)) + '</h2><button class="btn" id="dx" aria-label="Bağla">✕</button></div>' +
    '<p class="mut"><code>' + esc(p.pid) + '</code></p><div class="kpis"><div class="kpi"><b>' + esc(p.level) + '</b><span>Səviyyə</span></div><div class="kpi"><b>' + esc(p.xp) + '</b><span>XP</span></div><div class="kpi"><b>' + esc(p.solves) + '</b><span>Həll</span></div></div>' +
    '<label for="nick">Ad (yalnız sənin üçün)</label><div class="row"><input id="nick" maxlength="40" value="' + esc(p.nick || '') + '"><button class="btn" id="nsave">Saxla</button></div>' +
    '<h3>Həll etdikləri</h3><table><thead><tr><th>Vaxt</th><th>Tapşırıq</th><th>★</th><th>İpucu</th><th>Müddət</th></tr></thead><tbody>' +
    (solves.length ? solves.map(s => '<tr><td>' + esc(dt(s.ts)) + '</td><td><code>' + esc(s.fam || s.mid) + '</code></td><td>' + '★'.repeat(s.stars) + '</td><td>' + esc(s.hints) + '</td><td>' + Math.round(s.secs / 60) + ' dəq</td></tr>').join('') : '<tr><td colspan="5" class="mut">Hələ yoxdur.</td></tr>') +
    '</tbody></table><h3>Təhlükəli zona</h3><button class="btn dng" id="pdel">Oyunçunun məlumatlarını sil</button>';
  document.body.appendChild(d); $('#dx').focus();
  $('#dx').onclick = closeDrawer;
  $('#nsave').onclick = async () => { try { await api('player', 'PUT', { pid: p.pid, nick: $('#nick').value }); toast('Saxlanıldı'); pl().catch(fail); } catch (e) { fail(e); } };
  $('#pdel').onclick = async () => { if (!confirm('Bu oyunçunun bütün statistikası silinsin? Bunu geri qaytarmaq olmur.')) return; try { await api('player?pid=' + encodeURIComponent(p.pid), 'DELETE'); closeDrawer(); toast('Silindi'); pl().catch(fail); } catch (e) { fail(e); } };
}
function closeDrawer() { const d = $('.drawer'); if (d) d.remove(); }
document.addEventListener('keydown', e => { if (e.key === 'Escape') closeDrawer(); });

/* ---------- registered users ---------- */
const PROF = { netops: 'NetOps', secops: 'SecOps', sysadmin: 'SysAdmin', developer: 'Developer' };
let UQ = '';
async function us() {
  const r = await api('users' + (UQ ? '?q=' + encodeURIComponent(UQ) : ''));
  const t = Date.now() / 1000;
  const state = u => u.status === 'disabled' ? '<span class="bad">bloklanıb</span>' : u.lock_until > t ? '<span class="bad">kilidli</span>' : !u.verified ? '<span class="mut">təsdiqlənməyib</span>' : !u.mfa_on ? '<span class="mut">MFA yoxdur</span>' : '<span class="ok">aktiv</span>';
  main.innerHTML = '<h2>İstifadəçilər</h2><p class="mut">Qeydiyyatdan keçmiş hesablar. Şifrə və MFA açarı serverdə şifrələnmiş saxlanılır, burada görünmür.</p><div class="kpis">' +
    [[r.total, 'Hesab'], [r.verified, 'E-poçt təsdiqli'], [r.mfa, 'MFA aktiv'], [r.disabled, 'Bloklanıb']].map(([v, l]) => '<div class="kpi"><b>' + esc(v) + '</b><span>' + esc(l) + '</span></div>').join('') + '</div>' +
    '<div class="row"><input id="uq" placeholder="E-poçt və ya ad axtar" value="' + esc(UQ) + '" aria-label="Axtarış"><span class="mut">' + r.rows.length + ' nəticə</span></div>' +
    '<div class="card" style="padding:0;overflow:auto"><table><thead><tr><th>Ad Soyad</th><th>E-poçt</th><th>Peşə</th><th>Rol</th><th>Vəziyyət</th><th>Səviyyə / XP</th><th>Sessiya</th><th>Qeydiyyat</th><th>Son giriş</th></tr></thead><tbody>' +
    (r.rows.length ? r.rows.map(u => '<tr class="click" tabindex="0" data-u="' + esc(u.id) + '"><td><b>' + esc(u.first + ' ' + u.last) + '</b></td><td>' + esc(u.email) + '</td><td>' + esc(PROF[u.prof] || u.prof) +
      '</td><td>' + (u.role === 'admin' ? '<span class="tag">admin</span>' : 'oyunçu') + '</td><td>' + state(u) + '</td><td>' + esc(u.level == null ? '—' : u.level + ' / ' + u.xp) + '</td><td>' + esc(u.sessions) +
      '</td><td>' + esc(dt(u.created)) + '</td><td>' + esc(ago(u.last_login)) + '</td></tr>').join('') : '<tr><td colspan="9" class="mut">Hələ hesab yoxdur.</td></tr>') + '</tbody></table></div>';
  let tq; $('#uq').oninput = e => { clearTimeout(tq); tq = setTimeout(() => { UQ = e.target.value.trim(); us().then(() => { const i = $('#uq'); i.focus(); i.setSelectionRange(i.value.length, i.value.length); }).catch(fail); }, 300); };
  const open = tr => tr && user(r.rows.find(u => String(u.id) === tr.dataset.u));
  main.querySelector('tbody').addEventListener('click', e => open(e.target.closest('tr[data-u]')));
  main.querySelector('tbody').addEventListener('keydown', e => { if (e.key === 'Enter') open(e.target.closest('tr[data-u]')); });
}
function user(u) {
  if (!u) return; closeDrawer();
  const d = document.createElement('aside'); d.className = 'drawer'; d.setAttribute('aria-label', 'İstifadəçi');
  const b = (a, l, c) => '<button class="btn' + (c ? ' ' + c : '') + '" data-a="' + a + '">' + l + '</button>';
  d.innerHTML = '<div class="row" style="justify-content:space-between"><h2>' + esc(u.first + ' ' + u.last) + '</h2><button class="btn" id="dx" aria-label="Bağla">✕</button></div>' +
    '<p class="mut">' + esc(u.email) + ' · ' + esc(PROF[u.prof] || u.prof) + ' · ID ' + esc(u.id) + '</p>' +
    '<div class="kpis"><div class="kpi"><b>' + esc(u.level == null ? '—' : u.level) + '</b><span>Səviyyə</span></div><div class="kpi"><b>' + esc(u.xp == null ? 0 : u.xp) + '</b><span>XP</span></div><div class="kpi"><b>' + esc(u.solves == null ? 0 : u.solves) + '</b><span>Həll</span></div><div class="kpi"><b>' + esc(u.sessions) + '</b><span>Aktiv sessiya</span></div></div>' +
    '<table><tbody><tr><td>E-poçt təsdiqi</td><td>' + (u.verified ? 'bəli' : 'xeyr') + '</td></tr><tr><td>MFA</td><td>' + (u.mfa_on ? 'aktiv' : 'qurulmayıb') + '</td></tr><tr><td>Uğursuz giriş</td><td>' + esc(u.fails) +
    '</td></tr><tr><td>Dil</td><td>' + esc((u.lang || '').toUpperCase()) + '</td></tr><tr><td>Qeydiyyat</td><td>' + esc(dt(u.created)) + '</td></tr><tr><td>Son giriş</td><td>' + esc(dt(u.last_login)) + '</td></tr></tbody></table>' +
    '<h3>Rol</h3><p class="mut">Admin rolu oyunda bütün səviyyələri və tapşırıqları açır.</p><div class="row">' + (u.role === 'admin' ? b('role-player', 'Oyunçu et') : b('role-admin', 'Admin et')) + '</div>' +
    '<h3>Təhlükəsizlik</h3><div class="row">' + (u.verified ? '' : b('verify', 'E-poçtu təsdiqlə')) + b('unlock', 'Kilidi aç') + b('revoke', 'Sessiyaları bağla') + b('reset-mfa', 'MFA-nı sıfırla') +
    (u.status === 'disabled' ? b('enable', 'Blokdan çıxar') : b('disable', 'Blokla', 'dng')) + '</div>' +
    '<h3>Təhlükəli zona</h3><button class="btn dng" data-a="delete">Hesabı və bütün məlumatlarını sil</button>';
  document.body.appendChild(d); $('#dx').focus(); $('#dx').onclick = closeDrawer;
  const Q = { 'reset-mfa': 'MFA sıfırlansın? İstifadəçi növbəti girişdə Authenticator-u yenidən quracaq.', disable: 'Hesab bloklansın? Bütün sessiyaları bağlanacaq.', delete: 'Hesab, irəliləyiş və statistika birdəfəlik silinsin? Bunu geri qaytarmaq olmur.', 'role-admin': 'Bu istifadəçiyə oyunda admin rolu verilsin?' };
  d.addEventListener('click', async e => {
    const a = e.target.closest('[data-a]'); if (!a) return; const act = a.dataset.a;
    if (Q[act] && !confirm(Q[act])) return;
    try {
      if (act === 'delete') await api('user?id=' + u.id, 'DELETE');
      else if (act.startsWith('role-')) await api('user', 'PUT', { id: u.id, action: 'role', role: act.slice(5) });
      else await api('user', 'PUT', { id: u.id, action: act });
      toast('Edildi'); closeDrawer(); us().catch(fail);
    } catch (x) { fail(x); }
  });
}

/* ---------- audit ---------- */
async function au() {
  const { rows } = await api('audit');
  main.innerHTML = '<h2>Audit jurnalı</h2><p class="mut">Admin panelində edilən hər dəyişiklik: kim, nə vaxt, nə.</p><div class="card" style="padding:0;overflow:auto"><table><thead><tr><th>Vaxt</th><th>Kim</th><th>Əməliyyat</th><th>Təfərrüat</th></tr></thead><tbody>' +
    (rows.length ? rows.map(r => '<tr><td>' + esc(dt(r.ts)) + '</td><td>' + esc(r.who) + '</td><td><span class="tag">' + esc(r.action) + '</span></td><td><code>' + esc(r.detail) + '</code></td></tr>').join('') : '<tr><td colspan="4" class="mut">Hələ dəyişiklik yoxdur.</td></tr>') +
    '</tbody></table></div>';
}

const VIEWS = { ov, ai, cat, us, pl, au };
function show(t) {
  closeDrawer();
  document.querySelectorAll('#tabs button').forEach(b => b.classList.toggle('on', b.dataset.tab === t));
  main.innerHTML = '<p class="mut">Yüklənir…</p>';
  VIEWS[t]().catch(e => { main.innerHTML = '<p class="bad">Yüklənmədi: ' + esc(e.message) + '</p>'; });
}
$('#tabs').addEventListener('click', e => { const b = e.target.closest('[data-tab]'); if (b) show(b.dataset.tab); });
api('me').then(r => { $('#who').textContent = r.who; }).catch(() => { $('#who').textContent = ''; });
show('ov');
