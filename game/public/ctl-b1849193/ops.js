'use strict';
/* NetOps admin panel. All data comes from /api on this site; every value is escaped before it is shown. */
const $ = (s, r = document) => r.querySelector(s);
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const main = $('#main');
const DOM = { net: 'Şəbəkə', soc: 'SIEM / SOC', fw: 'Firewall', sys: 'Linux', sec: 'Hardening', waf: 'WAF', nac: 'NAC', win: 'Windows Server', lx: 'Linux', dev: 'Python' };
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
function bars(rows, key, label, lab) {
  lab = lab || (d => String(d).slice(5));
  if (!rows.length) return '<p class="mut">Hələ məlumat yoxdur.</p>';
  const mx = Math.max(1, ...rows.map(r => r[key] || 0));
  return '<div class="chart" role="img" aria-label="' + esc(label) + '">' + rows.map(r => '<div title="' + esc(r.d + ': ' + (r[key] || 0)) + '"><small>' + (r[key] || 0) +
    '</small><i style="height:' + Math.round((r[key] || 0) / mx * 100) + '%"></i><small>' + esc(lab(r.d)) + '</small></div>').join('') + '</div>';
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
  main.innerHTML = '<h2>Tapşırıq kataloqu</h2><p class="mut">' + rows.length + ' tapşırıq növü. "Oyunda aç" tapşırığı yeni tabda admin hesabınla açır (adminin həlləri statistikaya yazılmır). Söndürülən növ yeni növbələrə düşmür. Çətinlik oyunçuya göstərilən dərəcədir; "Səviyyə" isə tapşırığın hansı növbədə (L1–L4) açıldığını təyin edir. Dəyişikliklər oyunçulara 1 dəqiqə ərzində çatır.</p>' +
    '<div class="card" style="padding:0;overflow:auto"><table><thead><tr><th>Aktiv</th><th>ID</th><th>Peşə</th><th>Sahə</th><th>Növ</th><th>Mövzu</th><th>Çətinlik</th><th>Səviyyə</th><th>Həll</th><th>Ort. ★</th><th>Ort. ipucu</th><th>Ort. vaxt</th><th></th></tr></thead><tbody>' +
    rows.map(r => '<tr data-f="' + esc(r.fam) + '"' + (r.enabled ? '' : ' class="off"') + '><td><button class="sw' + (r.enabled ? ' on' : '') + '" data-a="en" aria-label="' + esc(r.fam) + ' aktiv" aria-pressed="' + !!r.enabled + '"></button></td>' +
      '<td><code>' + esc(r.fam) + '</code><br><a class="btn sm" href="/#preview=' + encodeURIComponent(r.fam) + '" target="_blank" rel="noopener" title="Bu tapşırığı oyunda admin kimi aç (təsadüfi parametrlərlə)">Oyunda aç ↗</a></td><td>' + esc(TRN[r.tr] || r.tr || '—') + '</td><td><span class="tag">' + esc(DOM[r.dom] || r.dom) + '</span></td><td>' + esc(KIND[r.kind] || r.kind) + '</td><td>' + esc(r.topic) + '</td>' +
      '<td><select data-a="dif" aria-label="Çətinlik">' + opt(5, r.dif, n => n + ' · ' + DIFN[n]) + '</select></td>' +
      '<td><select data-a="lv" aria-label="Səviyyə">' + opt(4, r.lv, n => 'L' + n) + '</select></td>' +
      '<td>' + esc(r.n) + '</td><td>' + num(r.st) + '</td><td>' + num(r.h) + '</td><td>' + (r.secs ? Math.round(r.secs / 60) + ' dəq' : '—') + '</td>' +
      '<td>' + (r.dif !== r.dif0 || r.lv !== r.lv0 ? '<button class="btn" data-a="reset" title="Standart: ' + esc(DIFN[r.dif0]) + ', L' + esc(r.lv0) + '">Standart</button>' : '') + '</td></tr>').join('') +
    '</tbody></table></div>';
  main.querySelector('tbody').addEventListener('click', async e => {
    const b = e.target.closest('[data-a]'); if (!b || b.tagName === 'SELECT' || b.tagName === 'A') return; const fam = b.closest('tr').dataset.f;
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
const PROF = { netops: 'NetOps', secops: 'SecOps', sysadmin: 'SysAdmin', devops: 'DevOps', developer: 'Developer' };
let UQ = '';
async function us() {
  const r = await api('users' + (UQ ? '?q=' + encodeURIComponent(UQ) : ''));
  const t = Date.now() / 1000;
  const state = u => u.status === 'disabled' ? '<span class="bad">bloklanıb</span>' : u.lock_until > t ? '<span class="bad">kilidli</span>' : !u.verified ? '<span class="mut">təsdiqlənməyib</span>' : '<span class="ok">aktiv</span>' + (u.mfa_on ? ' <span class="tag">MFA</span>' : u.mfa_req ? ' <span class="bad">MFA qurmalıdır</span>' : ' <span class="mut">MFA yox</span>') + (u.must_pw ? ' <span class="bad">şifrə dəyişməli</span>' : '');
  main.innerHTML = '<h2>İstifadəçilər</h2><p class="mut">Qeydiyyatdan keçmiş hesablar. Şifrə və MFA açarı serverdə şifrələnmiş saxlanılır, burada görünmür.</p><div class="kpis">' +
    [[r.total, 'Hesab'], [r.verified, 'E-poçt təsdiqli'], [r.mfa, 'MFA aktiv'], [r.disabled, 'Bloklanıb']].map(([v, l]) => '<div class="kpi"><b>' + esc(v) + '</b><span>' + esc(l) + '</span></div>').join('') + '</div>' +
    '<div class="row"><input id="uq" placeholder="E-poçt və ya ad axtar" value="' + esc(UQ) + '" aria-label="Axtarış"><span class="mut">' + r.rows.length + ' nəticə</span><span style="flex:1"></span><button class="btn pri adm" id="uNew">+ Yeni istifadəçi</button></div>' +
    '<div class="card" style="padding:0;overflow:auto"><table><thead><tr><th>Ad Soyad</th><th>E-poçt</th><th>Peşə</th><th>Rol</th><th>Vəziyyət</th><th>Səviyyə / XP</th><th>Sessiya</th><th>Qeydiyyat</th><th>Son giriş</th></tr></thead><tbody>' +
    (r.rows.length ? r.rows.map(u => '<tr class="click" tabindex="0" data-u="' + esc(u.id) + '"><td><b>' + esc(u.first + ' ' + u.last) + '</b></td><td>' + esc(u.email) + '</td><td>' + esc(PROF[u.prof] || u.prof) +
      '</td><td>' + (u.role === 'admin' ? '<span class="tag">admin</span>' : 'oyunçu') + '</td><td>' + state(u) + '</td><td>' + esc(u.level == null ? '—' : u.level + ' / ' + u.xp) + '</td><td>' + esc(u.sessions) +
      '</td><td>' + esc(dt(u.created)) + '</td><td>' + esc(ago(u.last_login)) + '</td></tr>').join('') : '<tr><td colspan="9" class="mut">Hələ hesab yoxdur.</td></tr>') + '</tbody></table></div>';
  let tq; $('#uq').oninput = e => { clearTimeout(tq); tq = setTimeout(() => { UQ = e.target.value.trim(); us().then(() => { const i = $('#uq'); i.focus(); i.setSelectionRange(i.value.length, i.value.length); }).catch(fail); }, 300); };
  $('#uNew').onclick = newUser;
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
    '<h3>Aktiv sessiyalar</h3><div id="uSess" class="mut">Yüklənir…</div><h3>Son girişlər</h3><div id="uLog" class="mut">Yüklənir…</div>' +
    (ROLE === 'moderator' && u.role === 'admin' ? '<p class="bad">Bu hesab oyunda admindir: moderator ona müdaxilə edə bilməz.</p>' : '') +
    '<div class="adm"><h3>Məlumatlar</h3><form id="uEd" class="grid2">' + inp('first', 'Ad', u.first) + inp('last', 'Soyad', u.last) + inp('email', 'E-poçt', u.email, 'email') + profSel(u.prof) +
    '<div class="row" style="grid-column:1/-1"><button class="btn pri">Yadda saxla</button><span class="mut">E-poçt dəyişsə, istifadəçinin sessiyaları bağlanır.</span></div></form>' +
    '<h3>İki addımlı yoxlama (MFA)</h3><p class="mut">' + (u.mfa_on ? 'Aktivdir.' : 'Qurulmayıb.') + ' ' + (u.mfa_req ? '<b>Məcburidir</b>: qurmadan oyuna girə bilməz.' : 'İstəyə bağlıdır.') + '</p><div class="row">' +
    (u.mfa_req ? b('mfa-optional', 'İstəyə bağlı et') : b('mfa-require', 'Məcburi et')) + (u.mfa_on ? b('reset-mfa', 'MFA-nı sıfırla') : '') + '</div>' +
    '</div><h3>Şifrə</h3><p class="mut">Şifrəni heç kim (admin də) görə bilmir. Bərpa linki istifadəçinin e-poçtuna gedir, ya da birdəfəlik müvəqqəti şifrə yaradılır: ilk girişdə dəyişmək məcburidir.</p><div class="row">' +
    b('pw-link', 'Bərpa linki göndər') + b('pw-temp', 'Müvəqqəti şifrə yarat', 'adm') + '</div><div id="uTemp"></div>' +
    '<div class="adm"><h3>Rol</h3><p class="mut">Admin rolu oyunda bütün səviyyələri və tapşırıqları açır.</p><div class="row">' + (u.role === 'admin' ? b('role-player', 'Oyunçu et') : b('role-admin', 'Admin et')) + '</div></div>' +
    '<h3>Təhlükəsizlik</h3><div class="row">' + (u.verified ? '' : b('verify', 'E-poçtu təsdiqlə')) + b('unlock', 'Kilidi aç') + b('revoke', 'Sessiyaları bağla') +
    (u.status === 'disabled' ? b('enable', 'Blokdan çıxar') : b('disable', 'Blokla', 'dng')) + '</div>' +
    '<div class="adm"><h3>Təhlükəli zona</h3><button class="btn dng" data-a="delete">Hesabı və bütün məlumatlarını sil</button></div>';
  document.body.appendChild(d); $('#dx').focus(); $('#dx').onclick = closeDrawer;
  userDetail(u, d).catch(fail);
  const Q = { 'reset-mfa': 'MFA sıfırlansın? İstifadəçi növbəti girişdə Authenticator-u yenidən quracaq.', disable: 'Hesab bloklansın? Bütün sessiyaları bağlanacaq.', delete: 'Hesab, irəliləyiş və statistika birdəfəlik silinsin? Bunu geri qaytarmaq olmur.', 'role-admin': 'Bu istifadəçiyə oyunda admin rolu verilsin?', 'pw-temp': 'Müvəqqəti şifrə yaradılsın? Köhnə şifrə dərhal işləməyəcək, sessiyalar bağlanacaq.', 'mfa-require': 'MFA məcburi edilsin? İstifadəçi növbəti girişdə Authenticator qurmadan oyuna girə bilməyəcək.' };
  $('#uEd', d).onsubmit = async e => { e.preventDefault(); const f = Object.fromEntries(new FormData(e.target));
    try { await api('user', 'PUT', { id: u.id, action: 'edit', ...f }); toast('Yadda saxlanıldı'); closeDrawer(); us().catch(fail); } catch (x) { fail(x); } };
  d.addEventListener('click', async e => {
    const a = e.target.closest('[data-a]'); if (!a) return; const act = a.dataset.a;
    if (Q[act] && !confirm(Q[act])) return;
    try {
      if (act === 'delete') await api('user?id=' + u.id, 'DELETE');
      else if (act.startsWith('role-')) await api('user', 'PUT', { id: u.id, action: 'role', role: act.slice(5) });
      else if (act === 'pw-temp') { const j = await api('user', 'PUT', { id: u.id, action: act }); showTemp($('#uTemp', d), j.temp); us().catch(fail); return; }
      else if (act === 'pw-link') { const j = await api('user', 'PUT', { id: u.id, action: act }); toast(j.sent ? 'Bərpa linki göndərildi' : 'Məktub göndərilmədi (RESEND_KEY?)', !j.sent); return; }
      else await api('user', 'PUT', { id: u.id, action: act });
      toast('Edildi'); closeDrawer(); us().catch(fail);
    } catch (x) { fail(x); }
  });
}

const inp = (n, l, v, t) => '<label>' + esc(l) + '<input name="' + n + '" type="' + (t || 'text') + '" value="' + esc(v || '') + '" required maxlength="' + (n === 'email' ? 254 : 50) + '" autocomplete="off"></label>';
const profSel = v => '<label>Peşə<select name="prof">' + Object.entries(PROF).map(([k, l]) => '<option value="' + k + '"' + (k === v ? ' selected' : '') + '>' + l + '</option>').join('') + '</select></label>';
// a temporary password is shown once: the server keeps only its hash
function showTemp(box, pw) {
  box.innerHTML = '<div class="card"><p><b>Müvəqqəti şifrə</b> (yalnız indi görünür, bağlayandan sonra bir daha göstərilməyəcək):</p><div class="row"><code id="tpw" style="font-size:16px;user-select:all">' + esc(pw) +
    '</code><button class="btn sm" id="tcp">Kopyala</button></div><p class="mut">İstifadəçiyə təhlükəsiz kanalla çatdır. İlk girişdə yeni şifrə təyin etməli olacaq.</p></div>';
  $('#tcp', box).onclick = () => navigator.clipboard.writeText(pw).then(() => toast('Kopyalandı'), () => toast('Kopyalanmadı, əl ilə seç', true));
}
function newUser() {
  closeDrawer();
  const d = document.createElement('aside'); d.className = 'drawer'; d.setAttribute('aria-label', 'Yeni istifadəçi');
  d.innerHTML = '<div class="row" style="justify-content:space-between"><h2>Yeni istifadəçi</h2><button class="btn" id="dx" aria-label="Bağla">✕</button></div>' +
    '<form id="uCr" class="grid2">' + inp('first', 'Ad') + inp('last', 'Soyad') + inp('email', 'E-poçt', '', 'email') + profSel('netops') +
    '<label>Rol<select name="role"><option value="player">Oyunçu</option><option value="admin">Admin</option></select></label>' +
    '<label>Dil<select name="lang"><option value="az">Azərbaycan</option><option value="en">English</option><option value="ru">Русский</option></select></label>' +
    '<fieldset style="grid-column:1/-1"><legend>Şifrə necə təyin olunsun?</legend><label class="chk"><input type="radio" name="mode" value="invite" checked> Dəvət linki e-poçta getsin (istifadəçi şifrəni özü qoyur, 72 saat)</label>' +
    '<label class="chk"><input type="radio" name="mode" value="temp"> Müvəqqəti şifrə yarat (mənə bir dəfə göstərilsin, ilk girişdə dəyişməlidir)</label></fieldset>' +
    '<label class="chk" style="grid-column:1/-1"><input type="checkbox" name="mfaReq"> MFA məcburi olsun (ilk girişdə Authenticator qurmalıdır)</label>' +
    '<div class="row" style="grid-column:1/-1"><button class="btn pri">Yarat</button></div></form><div id="uTemp"></div>';
  document.body.appendChild(d); $('#dx').onclick = closeDrawer; $('input[name=first]', d).focus();
  $('#uCr', d).onsubmit = async e => { e.preventDefault(); const f = Object.fromEntries(new FormData(e.target)); f.mfaReq = !!f.mfaReq;
    try { const j = await api('user', 'POST', f); us().catch(fail);
      if (j.temp) { e.target.remove(); showTemp($('#uTemp', d), j.temp); } else { toast(j.sent ? 'Yaradıldı, dəvət məktubu göndərildi' : 'Yaradıldı, amma məktub getmədi', !j.sent); closeDrawer(); }
    } catch (x) { fail(x); } };
}

const EV = { login: 'Giriş', 'login-locked': 'Giriş (kilidli)', 'login-disabled': 'Giriş (bloklanmış hesab)', mfa: 'MFA kodu', register: 'Qeydiyyat', reset: 'Şifrə bərpası',
  password: 'Şifrə dəyişdi', 'login-blocked': 'Giriş (ACL)', 'mfa-on': 'MFA aktiv', 'mfa-off': 'MFA söndü', 'email-change': 'E-poçt dəyişdi' };
const evName = e => EV[e] || (e.endsWith('-blocked') ? 'ACL bloku: ' + (EV[e.slice(0, -8)] || e.slice(0, -8)) : e);
const okTag = ok => ok ? '<span class="ok">uğurlu</span>' : '<span class="bad">uğursuz</span>';
const uaShort = ua => { ua = ua || ''; const b = /Edg\//.test(ua) ? 'Edge' : /Chrome\//.test(ua) ? 'Chrome' : /Firefox\//.test(ua) ? 'Firefox' : /Safari\//.test(ua) ? 'Safari' : 'Brauzer';
  const o = /Windows/.test(ua) ? 'Windows' : /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS' : /Mac OS/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : ''; return b + (o ? ' · ' + o : ''); };
const ipCell = (ip, cc) => '<code>' + esc(ip || '—') + '</code>' + (cc ? ' <span class="mut">' + esc(cc) + '</span>' : '') + (ip ? ' <button class="btn sm" data-blk="' + esc(ip) + '" title="Bu IP-ni ACL-də blokla">Blokla</button>' : '');
async function blockIp(ip, note) {
  const hours = prompt('IP ' + ip + ' bloklansın. Müddət (saat). 0 = müddətsiz:', '24'); if (hours === null) return false;
  const body = { kind: 'ip', value: ip, hours: +hours || 0, note: note || '' };
  try { await api('acl', 'POST', body); }
  catch (e) { if (/öz IP/.test(e.message) && confirm(e.message)) await api('acl', 'POST', { ...body, force: true }); else throw e; }
  toast('IP bloklandı: ' + ip); return true;
}
document.addEventListener('click', e => { const b = e.target.closest('[data-blk]'); if (b) blockIp(b.dataset.blk, 'admin paneldən').then(ok => { if (ok && $('#tabs .on').dataset.tab === 'acl') acl().catch(fail); }).catch(fail); });
async function userDetail(u, d) {
  const r = await api('user-detail?id=' + u.id);
  d.querySelector('#uSess').innerHTML = r.sessions.length ? '<table><thead><tr><th>Cihaz</th><th>IP</th><th>Son aktivlik</th><th></th></tr></thead><tbody>' +
    r.sessions.map(x => '<tr><td>' + esc(uaShort(x.ua)) + '</td><td>' + ipCell(x.ip, x.country) + '</td><td>' + esc(ago(x.seen)) + '</td><td><button class="btn sm" data-sk="' + esc(x.h) + '">Bağla</button></td></tr>').join('') + '</tbody></table>'
    : '<p class="mut">Aktiv sessiya yoxdur.</p>';
  d.querySelector('#uLog').innerHTML = r.log.length ? '<table><thead><tr><th>Vaxt</th><th>Hadisə</th><th>Nəticə</th><th>IP</th><th>Cihaz</th></tr></thead><tbody>' +
    r.log.map(x => '<tr><td>' + esc(dt(x.ts)) + '</td><td>' + esc(evName(x.ev)) + '</td><td>' + okTag(x.ok) + '</td><td>' + ipCell(x.ip, x.country) + '</td><td>' + esc(uaShort(x.ua)) + '</td></tr>').join('') + '</tbody></table>'
    : '<p class="mut">Hələ qeyd yoxdur.</p>';
  d.querySelector('#uSess').onclick = async e => { const b = e.target.closest('[data-sk]'); if (!b) return; try { await api('session?h=' + b.dataset.sk, 'DELETE'); toast('Sessiya bağlandı'); userDetail(u, d).catch(fail); } catch (x) { fail(x); } };
}

/* ---------- access control (ACL) ---------- */
const KINDN = { ip: 'IP / CIDR', country: 'Ölkə', email: 'E-poçt', domain: 'E-poçt domeni' };
let AQ = '', AF = false;
async function acl() {
  const r = await api('acl?' + (AF ? 'fails=1&' : '') + (AQ ? 'q=' + encodeURIComponent(AQ) : ''));
  const exp = x => !x.exp ? 'müddətsiz' : x.exp < r.now ? '<span class="mut">bitib</span>' : dt(x.exp) + "-dək";
  main.innerHTML = '<h2>Giriş nəzarəti (ACL)</h2><p class="mut">Burada bloklanan IP, şəbəkə (CIDR), ölkə, e-poçt və ya domen oyunun serverinə çata bilmir: qeydiyyat, giriş, AI və saxlama bağlanır. Dəyişiklik 30 saniyə ərzində qüvvəyə minir. Hesabı bloklamaq üçün <b>İstifadəçilər</b> bölməsindən istifadə et. Admin panelinə ACL təsir etmir (onu Cloudflare Access qoruyur).</p>' +
    '<div class="card"><h3>Yeni qayda</h3><form id="af" class="row" novalidate>' +
    '<select id="ak" aria-label="Növ">' + Object.entries(KINDN).map(([k, v]) => '<option value="' + k + '">' + v + '</option>').join('') + '</select>' +
    '<input id="av" placeholder="203.0.113.7 və ya 203.0.113.0/24" aria-label="Dəyər" style="min-width:220px">' +
    '<select id="ah" aria-label="Müddət"><option value="1">1 saat</option><option value="24" selected>24 saat</option><option value="168">7 gün</option><option value="720">30 gün</option><option value="0">Müddətsiz</option></select>' +
    '<input id="an" placeholder="Qeyd (səbəb)" aria-label="Qeyd" maxlength="200">' +
    '<button class="btn">Blokla</button></form></div>' +
    '<div class="card" style="padding:0;overflow:auto"><table><thead><tr><th>Növ</th><th>Dəyər</th><th>Qeyd</th><th>Bitmə</th><th>Kim</th><th>Yaradılıb</th><th></th></tr></thead><tbody>' +
    (r.rules.length ? r.rules.map(x => '<tr><td>' + esc(KINDN[x.kind] || x.kind) + '</td><td><code>' + esc(x.value) + '</code></td><td>' + esc(x.note || '') + '</td><td>' + exp(x) + '</td><td>' + esc(x.who || '') + '</td><td>' + esc(dt(x.created)) +
      '</td><td><button class="btn sm" data-rd="' + x.id + '">Sil</button></td></tr>').join('') : '<tr><td colspan="7" class="mut">Hələ qayda yoxdur.</td></tr>') + '</tbody></table></div>' +
    '<h3>Ən çox uğursuz giriş edən IP-lər · 24 saat</h3><div class="card" style="padding:0;overflow:auto"><table><thead><tr><th>IP</th><th>Uğursuz cəhd</th><th>Fərqli e-poçt</th><th>Son cəhd</th></tr></thead><tbody>' +
    (r.top.length ? r.top.map(x => '<tr><td>' + ipCell(x.ip, x.country) + '</td><td><b>' + esc(x.n) + '</b></td><td>' + esc(x.emails) + '</td><td>' + esc(ago(x.last)) + '</td></tr>').join('') : '<tr><td colspan="4" class="mut">Uğursuz giriş yoxdur.</td></tr>') + '</tbody></table></div>' +
    '<h3>Giriş jurnalı</h3><div class="row"><input id="aq" placeholder="E-poçt və ya IP axtar" value="' + esc(AQ) + '" aria-label="Axtarış"><label class="row" style="margin:0"><input type="checkbox" id="afl"' + (AF ? ' checked' : '') + '> yalnız uğursuzlar</label><span class="mut">son 30 gün · ' + r.log.length + ' qeyd</span></div>' +
    '<div class="card" style="padding:0;overflow:auto"><table><thead><tr><th>Vaxt</th><th>Hadisə</th><th>Nəticə</th><th>E-poçt</th><th>IP</th><th>Cihaz</th></tr></thead><tbody>' +
    (r.log.length ? r.log.map(x => '<tr><td>' + esc(dt(x.ts)) + '</td><td>' + esc(evName(x.ev)) + '</td><td>' + okTag(x.ok) + '</td><td>' + esc(x.email || '—') + '</td><td>' + ipCell(x.ip, x.country) + '</td><td>' + esc(uaShort(x.ua)) + '</td></tr>').join('')
      : '<tr><td colspan="6" class="mut">Qeyd yoxdur.</td></tr>') + '</tbody></table></div>';
  const ph = { ip: '203.0.113.7 və ya 203.0.113.0/24', country: 'RU, CN, KP …', email: 'spam@example.com', domain: 'mailinator.com' };
  $('#ak').onchange = e => { $('#av').placeholder = ph[e.target.value]; };
  $('#af').onsubmit = async e => {
    e.preventDefault(); const body = { kind: $('#ak').value, value: $('#av').value.trim(), hours: +$('#ah').value, note: $('#an').value };
    try { await api('acl', 'POST', body); }
    catch (x) { if (/öz IP/.test(x.message) && confirm(x.message)) { try { await api('acl', 'POST', { ...body, force: true }); } catch (y) { return fail(y); } } else return fail(x); }
    toast('Qayda əlavə edildi'); acl().catch(fail);
  };
  main.querySelector('table').addEventListener('click', async e => { const b = e.target.closest('[data-rd]'); if (!b || !confirm('Qayda silinsin?')) return; try { await api('acl?id=' + b.dataset.rd, 'DELETE'); toast('Silindi'); acl().catch(fail); } catch (x) { fail(x); } });
  let tq; $('#aq').oninput = e => { clearTimeout(tq); tq = setTimeout(() => { AQ = e.target.value.trim(); acl().then(() => { const i = $('#aq'); i.focus(); i.setSelectionRange(i.value.length, i.value.length); }).catch(fail); }, 300); };
  $('#afl').onchange = e => { AF = e.target.checked; acl().catch(fail); };
}

/* ---------- audit ---------- */
async function au() {
  const { rows } = await api('audit');
  main.innerHTML = '<h2>Audit jurnalı</h2><p class="mut">Admin panelində edilən hər dəyişiklik: kim, nə vaxt, nə.</p><div class="card" style="padding:0;overflow:auto"><table><thead><tr><th>Vaxt</th><th>Kim</th><th>Əməliyyat</th><th>Təfərrüat</th></tr></thead><tbody>' +
    (rows.length ? rows.map(r => '<tr><td>' + esc(dt(r.ts)) + '</td><td>' + esc(r.who) + '</td><td><span class="tag">' + esc(r.action) + '</span></td><td><code>' + esc(r.detail) + '</code></td></tr>').join('') : '<tr><td colspan="4" class="mut">Hələ dəyişiklik yoxdur.</td></tr>') +
    '</tbody></table></div>';
}

/* ---------- analytics ---------- */
let AD = 30;
const pct = (a, b) => b ? Math.round(a / b * 100) + '%' : '—';
const mins = s => s == null ? '—' : s < 60 ? Math.round(s) + ' san' : (s / 60).toFixed(1) + ' dəq';
// every day of the period, with zeros where nothing happened (days in Baku time)
function fillDays(rows, n) {
  const m = new Map(rows.map(r => [r.d, r])), out = [];
  for (let i = n - 1; i >= 0; i--) { const d = new Date(Date.now() + 4 * 3600e3 - i * 86400e3).toISOString().slice(0, 10); out.push(m.get(d) || { d }); }
  return out;
}
// horizontal bars for categories
function hbars(rows, key, lab) {
  if (!rows.length) return '<p class="mut">Hələ məlumat yoxdur.</p>';
  const mx = Math.max(1, ...rows.map(r => r[key] || 0)), tot = rows.reduce((a, r) => a + (r[key] || 0), 0);
  return '<div class="hb">' + rows.map(r => '<div><span>' + esc(lab ? lab(r) : r.k) + '</span><i><b style="width:' + Math.round((r[key] || 0) / mx * 100) + '%"></b></i><em>' + esc(r[key] || 0) + ' · ' + pct(r[key] || 0, tot) + '</em></div>').join('') + '</div>';
}
/* ---------- website visitors ---------- */
let VD = 30, VB = false;
const PG = { '/': 'Ana səhifə (oyun)', '/login': 'Giriş', '/register': 'Qeydiyyat', '/forgot': 'Şifrəni unutdum', '/reset': 'Yeni şifrə', '/verify': 'E-poçt təsdiqi',
  '/mfa': 'MFA kodu', '/newpw': 'Müvəqqəti şifrənin dəyişməsi', '/setup': 'MFA quraşdırma', '/certlab': 'Cert Lab' };
const pgName = p => PG[p] || (p.startsWith('/certlab/') ? 'Cert Lab · ' + p.slice(9).toUpperCase() : p);
const REG = (() => { try { return new Intl.DisplayNames(['az', 'en'], { type: 'region' }); } catch (e) { return null; } })();
const cName = c => !c ? 'Naməlum' : (REG ? REG.of(c) + ' (' + c + ')' : c);
const DEVN = { desktop: 'Kompüter', mobile: 'Telefon', tablet: 'Planşet', '': 'Naməlum' };
// bot reasons (lib/traffic.js classify); 'old' = rows from before the classifier, guessed for display only
const BOTN = { ua: 'Bot User-Agent', cf: 'Cloudflare bot qiyməti', dc: 'Data-mərkəz / bulud şəbəkəsi', 'dc-big': 'Böyük bulud (AWS/Google/Azure/Oracle)', lang: 'Accept-Language yoxdur',
  wd: 'Avtomatik brauzer (webdriver)', scr: 'Ekran ölçüsü 0', noint: 'Heç bir hərəkət yoxdur', old: 'Ehtimal olunan bot (köhnə məlumat)' };
const botName = k => String(k || '?').split('+').map(x => BOTN[x] || x).join(' + ');
const chg = (a, b) => { a = a || 0; b = b || 0; if (!b) return a ? '<em class="ok">yeni</em>' : ''; const x = Math.round((a - b) / b * 100); return '<em class="' + (x >= 0 ? 'ok' : 'bad') + '">' + (x >= 0 ? '▲ ' : '▼ ') + Math.abs(x) + '%</em>'; };
async function vi() {
  const a = await api('traffic?days=' + VD + (VB ? '&bots=1' : '')), T = a.tot, Pv = a.prev, Bt = a.bots || { tot: {}, daily: [], reasons: [], countries: [] }, Su = a.suspect || { tot: {}, daily: [] };
  const hrs = Array.from({ length: 24 }, (_, h) => { const x = a.hours.find(r => r.h === h) || {}; return { d: h, n: x.n || 0, v: x.v || 0 }; });
  const kpi = (v, l, c) => '<div class="kpi"><b>' + esc(v == null ? 0 : v) + '</b><span>' + esc(l) + '</span>' + (c || '') + '</div>';
  main.innerHTML = '<div class="row" style="justify-content:space-between"><h2>Ziyarətçilər · netops.packetbaba.com</h2><div class="row">' +
    [[1, 'Bu gün'], [7, '7 gün'], [30, '30 gün'], [90, '90 gün'], [365, '1 il']].map(([d, l]) => '<button class="btn sm' + (d === VD ? ' pri' : '') + '" data-vd="' + d + '">' + l + '</button>').join('') +
    '<button class="btn sm' + (VB ? ' pri' : '') + '" id="viBots">Botlar da daxil</button><button class="btn sm" id="viCsv">CSV yüklə</button></div></div>' +
    '<p class="mut">Cookie yoxdur, IP saxlanmır: ziyarətçi gündəlik dəyişən heş ilə sayılır (eyni adam sabah yenidən "unikal" sayılır). Günlər Bakı vaxtı ilə. ' +
    (VB ? '<b class="bad">Rəqəmlərə botlar da daxildir.</b>' : 'Rəqəmlər yalnız real ziyarətçilərdir; botlar aşağıda ayrıca.') + '</p>' +
    '<div class="kpis">' + kpi(a.online, 'İndi saytda · 5 dəq') + kpi(a.today.visitors, 'Bu gün · ziyarətçi') + kpi(a.today.views, 'Bu gün · baxış') +
    kpi(T.visitors, 'Unikal ziyarətçi', chg(T.visitors, Pv.visitors)) + kpi(T.visits, 'Giriş (sessiya)', chg(T.visits, Pv.visits)) + kpi(T.views, 'Səhifə baxışı', chg(T.views, Pv.views)) +
    kpi(num((T.views || 0) / Math.max(1, T.visits || 0)), 'Baxış / sessiya') + '</div>' +
    '<p class="mut">Faiz: əvvəlki eyni uzunluqlu dövrlə müqayisə.</p>' +
    (VD > 1 ? '<div class="grid2c"><div class="card"><h3>Gündəlik unikal ziyarətçi</h3>' + bars(fillDays(a.daily, VD), 'v', 'Gündəlik ziyarətçi') + '</div>' +
      '<div class="card"><h3>Gündəlik səhifə baxışı</h3>' + bars(fillDays(a.daily, VD), 'n', 'Gündəlik baxış') + '</div></div>' : '') +
    '<div class="card"><h3>Saatlara görə ziyarətçi (Bakı vaxtı)</h3>' + bars(hrs, 'v', 'Saatlara görə', h => String(h).padStart(2, '0')) + '</div>' +
    '<div class="card" style="padding:0;overflow:auto"><table><thead><tr><th>Səhifə</th><th>Yol</th><th>Baxış</th><th>Unikal ziyarətçi</th><th>Buradan girən</th></tr></thead><tbody>' +
      (a.pages.length ? a.pages.map(x => '<tr><td><b>' + esc(pgName(x.k)) + '</b></td><td><code>' + esc(x.k) + '</code></td><td>' + esc(x.n) + '</td><td>' + esc(x.v) + '</td><td>' + esc(x.e || 0) + '</td></tr>').join('') : '<tr><td colspan="5" class="mut">Bu dövrdə baxış yoxdur.</td></tr>') + '</tbody></table></div>' +
    '<div class="grid2c"><div class="card"><h3>Haradan gəliblər</h3>' + hbars(a.refs.map(x => ({ ...x, k: x.k || 'Birbaşa / əlfəcin' })), 'v') + '</div>' +
      '<div class="card"><h3>Ölkə</h3>' + hbars(a.countries.map(x => ({ ...x, k: cName(x.k) })), 'v') + '</div>' +
      '<div class="card"><h3>Cihaz</h3>' + hbars(a.devs.map(x => ({ ...x, k: DEVN[x.k] || x.k })), 'v') + '</div>' +
      '<div class="card"><h3>Brauzer</h3>' + hbars(a.brs, 'v') + '</div>' +
      '<div class="card"><h3>Əməliyyat sistemi</h3>' + hbars(a.oss, 'v') + '</div>' +
      '<div class="card"><h3>Brauzer dili</h3>' + hbars(a.langs.map(x => ({ ...x, k: (x.k || '?').toUpperCase() })), 'v') + '</div></div>' +
    '<h2 class="sec">Botlar</h2><p class="mut">Data-mərkəz şəbəkəsi, bot User-Agent, avtomatik brauzer və ya səhifədə heç bir hərəkət olmayan ziyarətlər. Gün ərzində ən azı bir baxışı insan kimi görünən ziyarətçi real sayılır.</p>' +
    '<div class="kpis">' + kpi(Bt.tot.visitors, 'Bot ziyarətçi') + kpi(Bt.tot.views, 'Bot baxışı') + kpi(Su.tot.visitors, 'Şübhəli ziyarətçi') + '</div>' +
    '<p class="mut">Şübhəli: başqa bot əlaməti yoxdur, amma səhifədə heç bir hərəkət olmayıb (hərəkətsiz oxuyan insan da ola bilər). Real rəqəmlərə daxil deyil, bota da sayılmır.</p>' +
    '<div class="grid2c">' + (VD > 1 ? '<div class="card"><h3>Gündəlik bot ziyarətçi</h3>' + bars(fillDays(Bt.daily, VD), 'v', 'Gündəlik bot ziyarətçi') + '</div>' : '') +
      '<div class="card"><h3>Səbəb</h3>' + hbars(Bt.reasons.map(x => ({ ...x, k: botName(x.k) })), 'v') + '</div>' +
      '<div class="card"><h3>Ölkə (botlar)</h3>' + hbars(Bt.countries.map(x => ({ ...x, k: cName(x.k) })), 'v') + '</div>' +
      (VD > 1 ? '<div class="card"><h3>Gündəlik şübhəli ziyarətçi</h3>' + bars(fillDays(Su.daily, VD), 'v', 'Gündəlik şübhəli ziyarətçi') + '</div>' : '') + '</div>';
  main.querySelectorAll('.chart').forEach(c => { c.scrollLeft = c.scrollWidth; });
  main.querySelectorAll('[data-vd]').forEach(b => b.onclick = () => { VD = +b.dataset.vd; vi().catch(fail); });
  $('#viBots').onclick = () => { VB = !VB; vi().catch(fail); };
  $('#viCsv').onclick = () => {
    const q = v => '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"';
    const rows = [['bolme', 'acar', 'baxis', 'ziyaretci']].concat(a.daily.map(x => ['gun', x.d, x.n, x.v]), a.pages.map(x => ['sehife', x.k, x.n, x.v]),
      a.refs.map(x => ['menbe', x.k || 'direct', '', x.v]), a.countries.map(x => ['olke', x.k, x.n, x.v]),
      Bt.daily.map(x => ['bot_gun', x.d, x.n, x.v]), Bt.reasons.map(x => ['bot_sebeb', x.k, '', x.v]),
      Bt.countries.map(x => ['bot_olke', x.k, '', x.v]), Su.daily.map(x => ['subheli_gun', x.d, x.n, x.v]));
    const el = document.createElement('a'); el.href = URL.createObjectURL(new Blob(['\ufeff' + rows.map(r => r.map(q).join(',')).join('\r\n')], { type: 'text/csv' }));
    el.download = 'netops-visitors-' + VD + 'd' + (VB ? '-with-bots' : '') + '.csv'; el.click(); setTimeout(() => URL.revokeObjectURL(el.href), 2000);
  };
}
const TRN = { netops: 'NetOps', secops: 'SecOps', sysadmin: 'SysAdmin', devops: 'DevOps', developer: 'Developer', other: 'Digər' };
async function an() {
  const a = await api('analytics?days=' + AD), f = a.funnel, k = a.act, g = a.gs, r = a.ret;
  const step = (n, l, base) => '<div class="fn"><b>' + esc(n || 0) + '</b><span>' + esc(l) + '</span><em>' + (base == null ? '100%' : pct(n || 0, base)) + '</em></div>';
  const fams = a.fams.map(x => ({ ...x, tr: TRN[x.tr] || x.tr }));
  const hard = fams.filter(x => x.n >= 3).sort((x, y) => x.stars - y.stars).slice(0, 8);
  const hrs = Array.from({ length: 24 }, (_, h) => ({ d: h, n: (a.hours.find(x => x.h === h) || {}).n || 0 }));
  main.innerHTML = '<div class="row" style="justify-content:space-between"><h2>Analitika</h2><div class="row">' +
    [7, 30, 90].map(d => '<button class="btn sm' + (d === AD ? ' pri' : '') + '" data-ad="' + d + '">' + d + ' gün</button>').join('') + '<button class="btn sm" id="anCsv">CSV yüklə</button></div></div>' +
    '<p class="mut">Günlər Bakı vaxtı ilə sayılır. Şəxsi məlumat (şifrə, MFA açarı) bu hesablamalara daxil deyil.</p>' +
    '<h3>İstifadəçilər</h3><div class="kpis">' +
    [[f.reg, 'Qeydiyyat (cəmi)'], [f.newP, 'Yeni · ' + AD + ' gün'], [k.dau, 'DAU · 24 saat'], [k.wau, 'WAU · 7 gün'], [k.mau, 'MAU · 30 gün'], [pct(k.dau, k.mau), 'Stickiness (DAU/MAU)'],
     [pct(f.mfa, f.reg), 'MFA istifadəsi'], [pct(r.r1, r.c1), 'Retention D1'], [pct(r.r7, r.c7), 'Retention D7'], [pct(r.r30, r.c30), 'Retention D30']]
      .map(([v, l]) => '<div class="kpi"><b>' + esc(v == null ? 0 : v) + '</b><span>' + esc(l) + '</span></div>').join('') + '</div>' +
    '<div class="card"><h3>Qeydiyyat hunisi (funnel)</h3><div class="fns">' + step(f.reg, 'Qeydiyyat') + step(f.ver, 'E-poçt təsdiqi', f.reg) + step(f.login, 'İlk giriş', f.reg) + step(f.played, 'Oyuna başladı', f.reg) + step(f.solved, 'Tapşırıq həll etdi', f.reg) + '</div></div>' +
    '<div class="grid2c"><div class="card"><h3>Gündəlik qeydiyyat</h3>' + bars(fillDays(a.regDays, AD), 'n', 'Gündəlik qeydiyyat') + '</div>' +
    '<div class="card"><h3>Gündəlik girişlər (unikal istifadəçi)</h3>' + bars(fillDays(a.loginDays, AD), 'users', 'Gündəlik unikal giriş') + '</div>' +
    '<div class="card"><h3>Uğursuz giriş cəhdləri</h3>' + bars(fillDays(a.loginDays, AD), 'bad', 'Gündəlik uğursuz giriş') + '</div>' +
    '<div class="card"><h3>Yeni oyunçular</h3>' + bars(fillDays(a.newPlayers, AD), 'n', 'Gündəlik yeni oyunçu') + '</div></div>' +
    '<div class="card" style="padding:0;overflow:auto"><table><thead><tr><th>Peşə</th><th>Hesab</th><th>Təsdiqli</th><th>MFA</th><th>Aktiv · 7 gün</th><th>Orta XP</th><th>Həll (cəmi)</th></tr></thead><tbody>' +
    (a.profs.length ? a.profs.map(p => '<tr><td><b>' + esc(TRN[p.k] || p.k) + '</b></td><td>' + esc(p.n) + '</td><td>' + pct(p.ver, p.n) + '</td><td>' + pct(p.mfa, p.n) + '</td><td>' + esc(p.active7 || 0) + '</td><td>' + esc(p.xp || 0) + '</td><td>' + esc(p.solves || 0) + '</td></tr>').join('') : '<tr><td colspan="7" class="mut">Hələ hesab yoxdur.</td></tr>') + '</tbody></table></div>' +
    '<div class="grid2c"><div class="card"><h3>Dil</h3>' + hbars(a.langs, 'n', x => String(x.k).toUpperCase()) + '</div><div class="card"><h3>Ölkə (oyunçular)</h3>' + hbars(a.countries, 'n') + '</div></div>' +
    '<h3>Oyun</h3><div class="kpis">' +
    [[g.n || 0, 'Həll · ' + AD + ' gün'], [g.players || 0, 'Həll edən oyunçu'], [num(g.stars), 'Orta ulduz'], [pct(g.perfect || 0, g.n), '3 ulduz payı'], [num(g.hints), 'Orta ipucu'], [mins(g.secs), 'Orta həll vaxtı'], [num((g.n || 0) / Math.max(1, g.players || 0)), 'Həll / oyunçu']]
      .map(([v, l]) => '<div class="kpi"><b>' + esc(v) + '</b><span>' + esc(l) + '</span></div>').join('') + '</div>' +
    '<div class="grid2c"><div class="card"><h3>Gündəlik həll və aktiv oyunçu</h3>' + bars(fillDays(a.solveDays, AD), 'n', 'Gündəlik həll') + bars(fillDays(a.solveDays, AD), 'players', 'Gündəlik aktiv oyunçu') + '</div>' +
    '<div class="card"><h3>Saatlara görə aktivlik (Bakı vaxtı)</h3>' + bars(hrs, 'n', 'Saatlara görə həll', h => String(h).padStart(2, '0')) + '</div>' +
    '<div class="card"><h3>Peşə istiqamətinə görə həll</h3>' + hbars(a.tracks.map(x => ({ ...x, k: (TRN[x.k] || x.k) + ' · ★' + x.stars })), 'n') + '</div>' +
    '<div class="card"><h3>Səviyyə paylanması</h3>' + hbars(a.levels.map(x => ({ ...x, k: 'Səviyyə ' + x.k })), 'n') + '</div></div>' +
    '<div class="card"><h3>Ən çətin tapşırıqlar (ən aşağı orta ulduz, ən az 3 həll)</h3>' + (hard.length ? '<table><thead><tr><th>Tapşırıq</th><th>Peşə</th><th>Həll</th><th>Orta ulduz</th><th>Orta ipucu</th><th>Orta vaxt</th></tr></thead><tbody>' +
      hard.map(x => '<tr><td><code>' + esc(x.k) + '</code></td><td>' + esc(x.tr) + '</td><td>' + esc(x.n) + '</td><td>' + esc(x.stars) + '</td><td>' + esc(x.hints) + '</td><td>' + esc(mins(x.secs)) + '</td></tr>').join('') + '</tbody></table>' : '<p class="mut">Kifayət qədər məlumat yoxdur.</p>') + '</div>' +
    '<div class="card" style="padding:0;overflow:auto"><table><thead><tr><th>Bütün tapşırıqlar</th><th>Peşə</th><th>Həll</th><th>Oyunçu</th><th>Orta ulduz</th><th>Orta ipucu</th><th>Orta vaxt</th></tr></thead><tbody>' +
      (fams.length ? fams.map(x => '<tr><td><code>' + esc(x.k) + '</code></td><td>' + esc(x.tr) + '</td><td>' + esc(x.n) + '</td><td>' + esc(x.players) + '</td><td>' + esc(x.stars) + '</td><td>' + esc(x.hints) + '</td><td>' + esc(mins(x.secs)) + '</td></tr>').join('') : '<tr><td colspan="7" class="mut">Bu dövrdə həll yoxdur.</td></tr>') + '</tbody></table></div>' +
    '<div class="card" style="padding:0;overflow:auto"><table><thead><tr><th>Top 10 oyunçu</th><th>Peşə</th><th>XP</th><th>Səviyyə</th><th>Həll</th><th>Son aktivlik</th></tr></thead><tbody>' +
      (a.top.length ? a.top.map(x => '<tr><td>' + esc(x.name || x.pid.slice(0, 8)) + '</td><td>' + esc(TRN[x.prof] || '—') + '</td><td>' + esc(x.xp) + '</td><td>' + esc(x.level) + '</td><td>' + esc(x.solves) + '</td><td>' + esc(ago(x.last_seen)) + '</td></tr>').join('') : '<tr><td colspan="6" class="mut">Hələ oyunçu yoxdur.</td></tr>') + '</tbody></table></div>';
  main.querySelectorAll('[data-ad]').forEach(b => b.onclick = () => { AD = +b.dataset.ad; an().catch(fail); });
  $('#anCsv').onclick = () => {
    const q = v => '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"';
    const rows = [['task', 'track', 'solves', 'players', 'avg_stars', 'avg_hints', 'avg_secs'], ...fams.map(x => [x.k, x.tr, x.n, x.players, x.stars, x.hints, x.secs]), [],
      ['day', 'registrations', 'unique_logins', 'failed_logins', 'solves', 'active_players'],
      ...fillDays([], AD).map(({ d }) => { const R = a.regDays.find(x => x.d === d) || {}, L = a.loginDays.find(x => x.d === d) || {}, S = a.solveDays.find(x => x.d === d) || {}; return [d, R.n || 0, L.users || 0, L.bad || 0, S.n || 0, S.players || 0]; })];
    const el = document.createElement('a'); el.href = URL.createObjectURL(new Blob([rows.map(r => r.map(q).join(',')).join('\n')], { type: 'text/csv' }));
    el.download = 'netops-analytics-' + AD + 'd.csv'; el.click(); setTimeout(() => URL.revokeObjectURL(el.href), 2000);
  };
}

/* ---------- staff (panel permissions) ---------- */
const RN = { owner: 'Sahib', admin: 'Admin', moderator: 'Moderator' };
const rb = r => '<span class="rolebadge ' + esc(r) + '">' + esc(RN[r] || r) + '</span>';
async function st() {
  const r = await api('staff'); const owner = r.role === 'owner';
  const Y = '<span class="ok">✔</span>', N = '<span class="mut">—</span>';
  main.innerHTML = '<h2>İcazələr</h2><p class="mut">Admin panelə kim girə bilər və nə edə bilər. Hər dəyişiklik Audit jurnalına yazılır. Giriş həmişə GitHub hesabı ilə olur (Cloudflare Access): burada siyahıda olmayan e-poçt GitHub-dan keçsə belə, panel ona bağlıdır.</p>' +
    '<div class="card"><h3>İcazə ver</h3><form id="sf" class="row" novalidate>' +
    '<input id="se" type="email" placeholder="GitHub hesabının e-poçtu" aria-label="E-poçt" style="min-width:260px" maxlength="254" autocomplete="off">' +
    '<select id="sr" aria-label="Rol"><option value="moderator">Moderator</option>' + (owner ? '<option value="admin">Admin</option>' : '') + '</select>' +
    '<button class="btn pri">Əlavə et</button></form>' +
    '<p class="mut">E-poçt həmin adamın GitHub hesabındakı əsas e-poçt olmalıdır. ' + (owner ? 'Admin təyin etməyi və adminləri silməyi yalnız sahib edə bilər.' : 'Siz yalnız moderator əlavə edib silə bilərsiniz.') + '</p></div>' +
    '<div class="card" style="padding:0;overflow:auto"><table><thead><tr><th>E-poçt</th><th>Rol</th><th>Kim verib</th><th>Nə vaxt</th><th></th></tr></thead><tbody>' +
    r.owners.map(e => '<tr><td><b>' + esc(e) + '</b>' + (e === r.me ? ' <span class="mut">(siz)</span>' : '') + '</td><td>' + rb('owner') + '</td><td class="mut">wrangler.toml</td><td>—</td><td class="mut">paneldən dəyişmir</td></tr>').join('') +
    r.rows.map(x => '<tr><td>' + esc(x.email) + (x.email === r.me ? ' <span class="mut">(siz)</span>' : '') + '</td><td>' + rb(x.role) + '</td><td>' + esc(x.added_by) + '</td><td>' + esc(dt(x.added_at)) + '</td><td>' +
      (owner || x.role === 'moderator' ? '<button class="btn sm" data-sd="' + esc(x.email) + '">Sil</button>' : '') + '</td></tr>').join('') + '</tbody></table></div>' +
    '<h3>Rollar nə edə bilir</h3><div class="card" style="padding:0;overflow:auto"><table class="perm"><thead><tr><th>Əməliyyat</th><th>Moderator</th><th>Admin</th><th>Sahib</th></tr></thead><tbody>' +
    [['İcmal, analitika, oyunçular, tapşırıqlara baxmaq', 1, 1, 1], ['İstifadəçiləri görmək, bloklamaq / blokdan çıxarmaq, kilidi açmaq, sessiyaları bağlamaq', 1, 1, 1],
      ['Şifrə bərpa linki göndərmək', 1, 1, 1], ['ACL: IP, ölkə, e-poçt, domen bloklamaq', 1, 1, 1],
      ['İstifadəçi yaratmaq, redaktə, silmək, MFA, müvəqqəti şifrə, oyunda admin rolu', 0, 1, 1], ['Tapşırıq kataloqu və AI ayarları', 0, 1, 1], ['Audit jurnalı', 0, 1, 1],
      ['Moderator əlavə etmək / silmək', 0, 1, 1], ['Admin əlavə etmək / silmək', 0, 0, 1]]
      .map(([l, m, a, o]) => '<tr><td>' + esc(l) + '</td><td>' + (m ? Y : N) + '</td><td>' + (a ? Y : N) + '</td><td>' + (o ? Y : N) + '</td></tr>').join('') + '</tbody></table></div>';
  $('#sf').onsubmit = async e => {
    e.preventDefault(); const email = $('#se').value.trim().toLowerCase(), role = $('#sr').value;
    if (!confirm(email + ' — ' + RN[role] + ' icazəsi verilsin?')) return;
    try { await api('staff', 'POST', { email, role }); toast('İcazə verildi'); st().catch(fail); } catch (x) { fail(x); }
  };
  main.querySelector('tbody').addEventListener('click', async e => { const b = e.target.closest('[data-sd]'); if (!b || !confirm(b.dataset.sd + ' — icazə alınsın?')) return;
    try { await api('staff?email=' + encodeURIComponent(b.dataset.sd), 'DELETE'); toast('İcazə alındı'); st().catch(fail); } catch (x) { fail(x); } });
}

const VIEWS = { ov, an, vi, ai, cat, us, acl, pl, au, st };
let ROLE = '';
function show(t) {
  closeDrawer();
  document.querySelectorAll('#tabs button').forEach(b => b.classList.toggle('on', b.dataset.tab === t));
  main.innerHTML = '<p class="mut">Yüklənir…</p>';
  VIEWS[t]().catch(e => { main.innerHTML = '<p class="bad">Yüklənmədi: ' + esc(e.message) + '</p>'; });
}
$('#tabs').addEventListener('click', e => { const b = e.target.closest('[data-tab]'); if (b) show(b.dataset.tab); });
api('me').then(r => {
  ROLE = r.role || ''; document.body.classList.toggle('mod', ROLE === 'moderator');
  $('#meRole').textContent = (RN[ROLE] || ROLE) + ' · Cloudflare Access (GitHub)';
  show('ov');
  $('#who').textContent = r.who; $('#meMail').textContent = r.who; $('#meAv').textContent = (r.who || '?')[0].toUpperCase();
  if (r.exp) $('#meExp').textContent = 'Sessiya bitir: ' + new Date(r.exp * 1000).toLocaleString();
}).catch(e => { $('#who').textContent = ''; main.innerHTML = '<p class="bad">Yüklənmədi: ' + esc(e.message) + '</p>'; });
{
  const btn = $('#meBtn'), menu = $('#meMenu');
  const show = (on) => { menu.hidden = !on; btn.setAttribute('aria-expanded', String(on)); };
  btn.addEventListener('click', (e) => { e.stopPropagation(); show(menu.hidden); });
  document.addEventListener('click', (e) => { if (!menu.hidden && !menu.contains(e.target)) show(false); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') show(false); });
  // Cloudflare Access ends the panel session here; it does not touch the game account
  $('#meOut').addEventListener('click', (e) => { if (!confirm('Admin paneldən çıxılsın?')) e.preventDefault(); });
}
