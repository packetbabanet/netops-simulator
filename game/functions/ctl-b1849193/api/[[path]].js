// Admin API. Only reachable after functions/_middleware.js has verified the Cloudflare Access token.
// Every change is written to the audit table with the admin's email.

import { ipMatch, validIpRule, pwHash, adminSetTemp, adminSendLink, EMAIL_RE, NAME_RE, PROFS } from '../../../lib/auth.js';
import { trafficReport } from '../../../lib/traffic.js';
// profession track of each task family / static mission (kept in step with gen.js TRK and missions2.js FAM2)
const TR = { netops: ['t1','t2','t4','t5','t7','t8','t9','b1','b2','b3','b4','b5','b6','b7','b8','f1','f2','n1','nk1','nk2','nb1','nb2','nb3','nt1','nt2','nt3','m1','m2','m3','m4','m5','m6','m7','m9','m10','m11','m14','m17'],
  secops: ['t6','b9','s1','s2','s3','s4','f3','w1','w2','h1','n2','se1','se2','se3','m8','m12','m15','m16','m18'],
  sysadmin: ['t3','l1','wn1','wn2','wn3','wn4','lx2','lx3','lx4','m13','m19'], developer: ['py1','py2','py3','py4','py5','py6','py7'],
  devops: ['dv1','dv2','dv3','dv4','dv5','dv6','dv7','dv8','dv9','dv10'] };
const trOf = f => Object.keys(TR).find(k => TR[k].includes(f)) || 'other';
const GURL = 'https://generativelanguage.googleapis.com/v1beta/';
const json = (o, st = 200) => new Response(JSON.stringify(o), { status: st, headers: { 'Content-Type': 'application/json; charset=utf-8' } });
const err = (st, msg) => json({ error: msg }, st);
const now = () => Math.floor(Date.now() / 1000);
const str = (v, n) => (typeof v === 'string' ? v : '').replace(/[\u0000-\u001f]/g, '').trim().slice(0, n);
const int = (v, lo, hi) => { const x = Math.round(Number(v)); return Number.isFinite(x) ? Math.min(hi, Math.max(lo, x)) : null; };
const all = async (db, sql, ...b) => (await db.prepare(sql).bind(...b).all()).results || [];
const audit = (db, who, action, detail) => db.prepare('INSERT INTO audit (ts, who, action, detail) VALUES (?1, ?2, ?3, ?4)')
  .bind(now(), who, action, JSON.stringify(detail).slice(0, 2000)).run();

async function settings(db) {
  const s = { ai_enabled: '1', model: 'gemini-3.5-flash-lite', ip_hour: '40', day_cap: '1200' };
  for (const x of await all(db, 'SELECT k, v FROM settings')) s[x.k] = x.v;
  return s;
}

async function gget(env, path) {
  const r = await fetch(GURL + path, { headers: { 'x-goog-api-key': env.GEMINI_KEY } });
  if (!r.ok) { let d = ''; try { d = (await r.json()).error.message; } catch (e) { /* */ } throw Object.assign(new Error(d || 'HTTP ' + r.status), { status: r.status }); }
  return r.json();
}

// who may call what: 3 owner, 2 admin, 1 moderator. Routes not listed need admin.
const LV = { owner: 3, admin: 2, moderator: 1 };
const MOD_OK = new Set(['GET me', 'GET overview', 'GET analytics', 'GET traffic', 'GET catalog', 'GET players', 'GET player', 'GET users', 'GET user-detail', 'PUT user', 'DELETE session', 'GET acl', 'POST acl', 'DELETE acl']);
const MOD_USER_ACTS = ['disable', 'enable', 'unlock', 'revoke', 'verify', 'pw-link'];
const lv = data => LV[data.role] || 0;

const routes = {
  'GET me': async ({ data }) => json({ who: data.who, exp: data.exp || 0, role: data.role }),

  'GET staff': async ({ env, data }) => json({ me: data.who, role: data.role,
    owners: String(env.ADMIN_EMAILS || '').split(',').map(x => x.trim().toLowerCase()).filter(Boolean),
    rows: await all(env.DB, 'SELECT email, role, added_by, added_at FROM staff ORDER BY role, email') }),
  'POST staff': async ({ env, data }, b) => {
    const email = str(b.email, 254).toLowerCase(), role = b.role === 'admin' ? 'admin' : b.role === 'moderator' ? 'moderator' : '';
    if (!EMAIL_RE.test(email)) return err(400, 'E-poçt düzgün deyil');
    if (!role) return err(400, 'Rol: admin və ya moderator');
    if (role === 'admin' && lv(data) < 3) return err(403, 'Admin təyin etmək yalnız sahibə açıqdır');
    if (String(env.ADMIN_EMAILS || '').toLowerCase().split(',').map(x => x.trim()).includes(email)) return err(409, 'Bu e-poçt artıq sahibdir');
    const old = await env.DB.prepare('SELECT role FROM staff WHERE email = ?1').bind(email).first();
    if (old && old.role === 'admin' && lv(data) < 3) return err(403, 'Admini dəyişmək yalnız sahibə açıqdır');
    await env.DB.prepare('INSERT INTO staff (email, role, added_by, added_at) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(email) DO UPDATE SET role = ?2, added_by = ?3, added_at = ?4')
      .bind(email, role, data.who, now()).run();
    await audit(env.DB, data.who, 'staff.set', { email, role, was: old ? old.role : null });
    return json({ ok: true });
  },
  'DELETE staff': async ({ env, data }, b, url) => {
    const email = str(url.searchParams.get('email'), 254).toLowerCase();
    const old = await env.DB.prepare('SELECT role FROM staff WHERE email = ?1').bind(email).first(); if (!old) return err(404, 'Tapılmadı');
    if (old.role === 'admin' && lv(data) < 3) return err(403, 'Admini silmək yalnız sahibə açıqdır');
    await env.DB.prepare('DELETE FROM staff WHERE email = ?1').bind(email).run();
    await audit(env.DB, data.who, 'staff.remove', { email, role: old.role });
    return json({ ok: true });
  },

  'GET overview': async ({ env }) => {
    const db = env.DB, t = now(), d = new Date().toISOString().slice(0, 10);
    const one = async (sql, ...b) => (await db.prepare(sql).bind(...b).first()) || {};
    const [pl, a1, a7, sv, s1, ai, s] = await Promise.all([
      one('SELECT COUNT(*) AS n FROM players'),
      one('SELECT COUNT(*) AS n FROM players WHERE last_seen > ?1', t - 86400),
      one('SELECT COUNT(*) AS n FROM players WHERE last_seen > ?1', t - 7 * 86400),
      one('SELECT COUNT(*) AS n, AVG(stars) AS st FROM solves'),
      one('SELECT COUNT(*) AS n FROM solves WHERE ts > ?1', t - 86400),
      one('SELECT COALESCE(SUM(ok),0) AS ok, COALESCE(SUM(fail),0) AS fail FROM ai_usage WHERE day = ?1', d),
      settings(db)]);
    const us = await db.prepare(`SELECT COUNT(*) AS n, SUM(created > ?1) AS n7 FROM users`).bind(t - 7 * 86400).first().catch(() => null) || {};
    const days = await all(db, `SELECT date(ts, 'unixepoch') AS d, COUNT(*) AS solves, COUNT(DISTINCT pid) AS players
      FROM solves WHERE ts > ?1 GROUP BY d ORDER BY d`, t - 14 * 86400);
    const newp = await all(db, `SELECT date(first_seen, 'unixepoch') AS d, COUNT(*) AS n FROM players WHERE first_seen > ?1 GROUP BY d`, t - 14 * 86400);
    const aid = await all(db, 'SELECT day AS d, SUM(ok) AS ok, SUM(fail) AS fail FROM ai_usage WHERE day >= ?1 GROUP BY day', new Date((t - 14 * 86400) * 1000).toISOString().slice(0, 10));
    return json({ players: pl.n || 0, active1: a1.n || 0, active7: a7.n || 0, solves: sv.n || 0, avgStars: sv.st || 0, solves1: s1.n || 0,
      users: us.n || 0, users7: us.n7 || 0, aiOk: ai.ok || 0, aiFail: ai.fail || 0, dayCap: +s.day_cap, aiOn: s.ai_enabled === '1', hasKey: !!env.GEMINI_KEY, days, newp, aid });
  },

  // website visitors (lib/traffic.js): page views, unique visitors, pages, referrers, countries, devices; real visitors
  // only unless ?bots=1, plus a bots-only part
  'GET traffic': async ({ env }, b, url) => json(await trafficReport(env.DB, +url.searchParams.get('days') || 30, url.searchParams.get('bots') === '1')),
  // analytics over a period (7 / 30 / 90 days); days are counted in Baku time (UTC+4)
  'GET analytics': async ({ env }, b, url) => {
    const db = env.DB, t = now(), P = [7, 30, 90].includes(+url.searchParams.get('days')) ? +url.searchParams.get('days') : 30, from = t - P * 86400;
    const one = async (sql, ...v) => (await db.prepare(sql).bind(...v).first()) || {};
    const D = c => `date(${c} + 14400, 'unixepoch')`;
    const [funnel, act, ret, gs] = await Promise.all([
      one(`SELECT COUNT(*) AS reg, SUM(verified) AS ver, SUM(last_login IS NOT NULL) AS login, SUM(mfa_on) AS mfa,
        SUM(EXISTS(SELECT 1 FROM players p WHERE p.pid = 'u' || u.id)) AS played,
        SUM(EXISTS(SELECT 1 FROM solves s WHERE s.pid = 'u' || u.id)) AS solved, SUM(status = 'disabled') AS dis, SUM(created > ?1) AS newP FROM users u`, from),
      one(`SELECT SUM(last_seen > ?1) AS dau, SUM(last_seen > ?2) AS wau, SUM(last_seen > ?3) AS mau, COUNT(*) AS total FROM players`, t - 86400, t - 7 * 86400, t - 30 * 86400),
      one(`SELECT SUM(first_seen < ?1) AS c1, SUM(first_seen < ?1 AND last_seen - first_seen >= 86400) AS r1,
        SUM(first_seen < ?2) AS c7, SUM(first_seen < ?2 AND last_seen - first_seen >= 7 * 86400) AS r7,
        SUM(first_seen < ?3) AS c30, SUM(first_seen < ?3 AND last_seen - first_seen >= 30 * 86400) AS r30 FROM players`, t - 86400, t - 7 * 86400, t - 30 * 86400),
      one(`SELECT COUNT(*) AS n, COUNT(DISTINCT pid) AS players, AVG(stars) AS stars, AVG(hints) AS hints, AVG(secs) AS secs, SUM(stars = 3) AS perfect FROM solves WHERE ts > ?1`, from)]);
    const [regDays, loginDays, solveDays, newPlayers, hours, profs, langs, countries, levels, fams, top] = await Promise.all([
      all(db, `SELECT ${D('created')} AS d, COUNT(*) AS n FROM users WHERE created > ?1 GROUP BY d`, from),
      all(db, `SELECT ${D('ts')} AS d, SUM(ok = 1) AS ok, SUM(ok = 0) AS bad, COUNT(DISTINCT CASE WHEN ok = 1 THEN uid END) AS users FROM auth_log WHERE ev IN ('login', 'mfa') AND ts > ?1 GROUP BY d`, from),
      all(db, `SELECT ${D('ts')} AS d, COUNT(*) AS n, COUNT(DISTINCT pid) AS players FROM solves WHERE ts > ?1 GROUP BY d`, from),
      all(db, `SELECT ${D('first_seen')} AS d, COUNT(*) AS n FROM players WHERE first_seen > ?1 GROUP BY d`, from),
      all(db, `SELECT CAST(strftime('%H', ts + 14400, 'unixepoch') AS INTEGER) AS h, COUNT(*) AS n FROM solves WHERE ts > ?1 GROUP BY h`, from),
      all(db, `SELECT u.prof AS k, COUNT(*) AS n, SUM(u.verified) AS ver, SUM(u.mfa_on) AS mfa, ROUND(AVG(COALESCE(p.xp, 0))) AS xp, SUM(COALESCE(p.solves, 0)) AS solves, SUM(p.last_seen > ?1) AS active7
        FROM users u LEFT JOIN players p ON p.pid = 'u' || u.id GROUP BY u.prof`, t - 7 * 86400),
      all(db, `SELECT COALESCE(lang, '—') AS k, COUNT(*) AS n FROM users GROUP BY k ORDER BY n DESC`),
      all(db, `SELECT COALESCE(country, '—') AS k, COUNT(*) AS n FROM players GROUP BY k ORDER BY n DESC LIMIT 12`),
      all(db, `SELECT level AS k, COUNT(*) AS n FROM players GROUP BY level ORDER BY level`),
      all(db, `SELECT COALESCE(NULLIF(fam, ''), mid) AS k, COUNT(*) AS n, COUNT(DISTINCT pid) AS players, ROUND(AVG(stars), 2) AS stars, ROUND(AVG(hints), 2) AS hints, ROUND(AVG(secs)) AS secs
        FROM solves WHERE ts > ?1 GROUP BY k ORDER BY n DESC`, from),
      all(db, `SELECT p.pid, COALESCE(u.first || ' ' || u.last, p.nick) AS name, u.prof, p.xp, p.level, p.solves, p.last_seen FROM players p
        LEFT JOIN users u ON p.pid = 'u' || u.id ORDER BY p.xp DESC LIMIT 10`)]);
    const tracks = {};
    for (const f of fams) { f.tr = trOf(f.k); const o = tracks[f.tr] = tracks[f.tr] || { k: f.tr, n: 0, s: 0 }; o.n += f.n; o.s += f.stars * f.n; }
    return json({ days: P, funnel, act, ret, gs, regDays, loginDays, solveDays, newPlayers, hours, profs, langs, countries, levels, fams,
      tracks: Object.values(tracks).map(o => ({ k: o.k, n: o.n, stars: o.n ? +(o.s / o.n).toFixed(2) : 0 })), top });
  },

  'GET settings': async ({ env }) => json({ ...(await settings(env.DB)), hasKey: !!env.GEMINI_KEY }),
  'PUT settings': async ({ env, data }, b) => {
    const s = {};
    if ('ai_enabled' in b) s.ai_enabled = b.ai_enabled ? '1' : '0';
    if ('model' in b) { const m = str(b.model, 60); if (!/^gemini-[a-z0-9.\-]+$/.test(m)) return err(400, 'model'); s.model = m; }
    if ('ip_hour' in b) { const v = int(b.ip_hour, 1, 10000); if (v == null) return err(400, 'ip_hour'); s.ip_hour = String(v); }
    if ('day_cap' in b) { const v = int(b.day_cap, 1, 1000000); if (v == null) return err(400, 'day_cap'); s.day_cap = String(v); }
    const st = Object.entries(s).map(([k, v]) => env.DB.prepare('INSERT INTO settings (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v = ?2').bind(k, v));
    if (!st.length) return err(400, 'nothing to change');
    await env.DB.batch(st); await audit(env.DB, data.who, 'settings', s);
    return json({ ok: true });
  },

  'GET models': async ({ env }) => {
    if (!env.GEMINI_KEY) return err(400, 'GEMINI_KEY secret is not set');
    try {
      const j = await gget(env, 'models?pageSize=200');
      const l = (j.models || []).filter(m => (m.supportedGenerationMethods || []).includes('generateContent')).map(m => String(m.name).replace(/^models\//, ''))
        .filter(n => /^gemini-/.test(n) && /flash/.test(n) && !/(image|tts|live|audio|embed|thinking|exp|8b)/.test(n));
      return json({ models: l });
    } catch (e) { return err(424, 'Google: ' + e.message); }
  },
  'POST ai-test': async ({ env }) => {
    if (!env.GEMINI_KEY) return err(400, 'GEMINI_KEY secret is not set');
    const s = await settings(env.DB); const t0 = Date.now();
    try {
      const r = await fetch(GURL + 'models/' + encodeURIComponent(s.model) + ':generateContent', { method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-goog-api-key': env.GEMINI_KEY },
        body: JSON.stringify({ contents: [{ role: 'user', parts: [{ text: 'Reply with the single word OK.' }] }], generationConfig: { maxOutputTokens: 20 } }) });
      if (!r.ok) { let d = ''; try { d = (await r.json()).error.message; } catch (e) { /* */ } return err(424, 'Google ' + r.status + ': ' + d); }
      return json({ ok: true, model: s.model, ms: Date.now() - t0 });
    } catch (e) { return err(424, String(e.message)); }
  },

  'GET catalog': async ({ env }) => {
    const rows = await all(env.DB, `SELECT c.*, COUNT(s.id) AS n, AVG(s.stars) AS st, AVG(s.hints) AS h, AVG(s.secs) AS secs
      FROM catalog c LEFT JOIN solves s ON s.fam = c.fam GROUP BY c.fam ORDER BY c.lv0, c.dom, c.fam`);
    return json({ rows: rows.map(r => ({ ...r, tr: trOf(r.fam) })) });
  },
  'PUT catalog': async ({ env, data }, b) => {
    const fam = str(b.fam, 8);
    const cur = await env.DB.prepare('SELECT * FROM catalog WHERE fam = ?1').bind(fam).first();
    if (!cur) return err(404, 'no such task');
    const enabled = 'enabled' in b ? (b.enabled ? 1 : 0) : cur.enabled;
    const dif = b.reset ? cur.dif0 : 'dif' in b ? int(b.dif, 1, 5) : cur.dif;
    const lv = b.reset ? cur.lv0 : 'lv' in b ? int(b.lv, 1, 4) : cur.lv;
    if (dif == null || lv == null) return err(400, 'bad value');
    await env.DB.prepare('UPDATE catalog SET enabled = ?2, dif = ?3, lv = ?4 WHERE fam = ?1').bind(fam, enabled, dif, lv).run();
    await audit(env.DB, data.who, 'catalog', { fam, enabled, dif, lv });
    return json({ ok: true });
  },

  'GET players': async ({ env }, b, url) => {
    const q = str(url.searchParams.get('q'), 40), sort = { seen: 'last_seen', xp: 'xp', solves: 'solves', first: 'first_seen' }[url.searchParams.get('sort')] || 'last_seen';
    const rows = q ? await all(env.DB, `SELECT * FROM players WHERE pid LIKE ?1 OR nick LIKE ?1 ORDER BY ${sort} DESC LIMIT 200`, '%' + q + '%')
      : await all(env.DB, `SELECT * FROM players ORDER BY ${sort} DESC LIMIT 200`);
    return json({ rows });
  },
  'GET player': async ({ env }, b, url) => {
    const pid = str(url.searchParams.get('pid'), 40);
    const p = await env.DB.prepare('SELECT * FROM players WHERE pid = ?1').bind(pid).first();
    if (!p) return err(404, 'no such player');
    const solves = await all(env.DB, 'SELECT ts, mid, fam, stars, hints, secs FROM solves WHERE pid = ?1 ORDER BY ts DESC LIMIT 200', pid);
    return json({ player: p, solves });
  },
  'PUT player': async ({ env, data }, b) => {
    const pid = str(b.pid, 40), nick = str(b.nick, 40);
    const r = await env.DB.prepare('UPDATE players SET nick = ?2 WHERE pid = ?1').bind(pid, nick || null).run();
    if (!r.meta.changes) return err(404, 'no such player');
    await audit(env.DB, data.who, 'player.nick', { pid, nick });
    return json({ ok: true });
  },
  'DELETE player': async ({ env, data }, b, url) => {
    const pid = str(url.searchParams.get('pid'), 40);
    await env.DB.batch([env.DB.prepare('DELETE FROM solves WHERE pid = ?1').bind(pid), env.DB.prepare('DELETE FROM players WHERE pid = ?1').bind(pid)]);
    await audit(env.DB, data.who, 'player.delete', { pid });
    return json({ ok: true });
  },

  /* registered accounts (lib/auth.js). Secrets (password hash, MFA secret) never leave the server. */
  'GET users': async ({ env }, b, url) => {
    const q = str(url.searchParams.get('q'), 60).toLowerCase();
    const cols = `u.id, u.email, u.first, u.last, u.prof, u.verified, u.mfa_on, u.mfa_req, u.must_pw, u.role, u.status, u.fails, u.lock_until, u.lang, u.created, u.last_login,
      (SELECT COUNT(*) FROM sessions s WHERE s.uid = u.id AND s.exp > ${now()}) AS sessions, p.xp, p.level, p.solves`;
    const from = `FROM users u LEFT JOIN players p ON p.pid = 'u' || u.id`;
    const rows = q ? await all(env.DB, `SELECT ${cols} ${from} WHERE u.email LIKE ?1 OR lower(u.first || ' ' || u.last) LIKE ?1 ORDER BY u.id DESC LIMIT 300`, '%' + q + '%')
      : await all(env.DB, `SELECT ${cols} ${from} ORDER BY u.id DESC LIMIT 300`);
    const c = await env.DB.prepare(`SELECT COUNT(*) AS n, SUM(verified) AS v, SUM(mfa_on) AS m, SUM(status = 'disabled') AS d FROM users`).first();
    return json({ rows, total: c.n || 0, verified: c.v || 0, mfa: c.m || 0, disabled: c.d || 0 });
  },
  'POST user': async ({ env, data, request }, b) => { // create an account: invite link by e-mail, or a temporary password shown once
    const db = env.DB, email = str(b.email, 254).toLowerCase(), first = str(b.first, 50), last = str(b.last, 50), prof = str(b.prof, 20);
    if (!EMAIL_RE.test(email)) return err(400, 'email_bad');
    if (!NAME_RE.test(first) || !NAME_RE.test(last)) return err(400, 'name_bad');
    if (!PROFS.includes(prof)) return err(400, 'prof_bad');
    const role = b.role === 'admin' ? 'admin' : 'player', lang = ['az', 'en', 'ru'].includes(b.lang) ? b.lang : 'az', mode = b.mode === 'temp' ? 'temp' : 'invite';
    if (await db.prepare('SELECT 1 FROM users WHERE email = ?1').bind(email).first()) return err(409, 'email_taken');
    const r = await db.prepare(`INSERT INTO users (email, first, last, prof, pw, lang, created, verified, role, mfa_req, must_pw) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 1) RETURNING id`)
      .bind(email, first, last, prof, await pwHash(env, crypto.randomUUID() + crypto.randomUUID()), lang, now(), mode === 'temp' ? 1 : 0, role, b.mfaReq ? 1 : 0).first();
    let temp = null, sent = false;
    if (mode === 'temp') temp = await adminSetTemp(env, r.id); else sent = await adminSendLink(env, request, r.id, 'invite');
    await audit(db, data.who, 'user.create', { id: r.id, email, role, prof, mode, mfaReq: !!b.mfaReq });
    return json({ ok: true, id: r.id, temp, sent });
  },
  'PUT user': async ({ env, data, request }, b) => {
    const id = int(b.id, 1, 1e12), db = env.DB; if (!id) return err(400, 'id');
    const u = await db.prepare('SELECT id, email, role FROM users WHERE id = ?1').bind(id).first(); if (!u) return err(404, 'no such user');
    const act = str(b.action, 20), st = [];
    if (lv(data) < 2 && (!MOD_USER_ACTS.includes(act) || u.role === 'admin')) return err(403, 'Moderator bunu edə bilməz');
    if (act === 'disable') st.push(db.prepare(`UPDATE users SET status = 'disabled' WHERE id = ?1`).bind(id), db.prepare('DELETE FROM sessions WHERE uid = ?1').bind(id));
    else if (act === 'enable') st.push(db.prepare(`UPDATE users SET status = 'active', fails = 0, lock_until = 0 WHERE id = ?1`).bind(id));
    else if (act === 'unlock') st.push(db.prepare('UPDATE users SET fails = 0, lock_until = 0 WHERE id = ?1').bind(id));
    else if (act === 'reset-mfa') st.push(db.prepare('UPDATE users SET mfa_on = 0, mfa_enc = NULL, mfa_step = 0, mfa_want = 0 WHERE id = ?1').bind(id),
      db.prepare('DELETE FROM backup_codes WHERE uid = ?1').bind(id), db.prepare('DELETE FROM sessions WHERE uid = ?1').bind(id));
    else if (act === 'revoke') st.push(db.prepare('DELETE FROM sessions WHERE uid = ?1').bind(id));
    else if (act === 'verify') st.push(db.prepare('UPDATE users SET verified = 1 WHERE id = ?1').bind(id));
    else if (act === 'edit') {
      const email = str(b.email, 254).toLowerCase(), first = str(b.first, 50), last = str(b.last, 50), prof = str(b.prof, 20);
      if (!EMAIL_RE.test(email)) return err(400, 'email_bad');
      if (!NAME_RE.test(first) || !NAME_RE.test(last)) return err(400, 'name_bad');
      if (!PROFS.includes(prof)) return err(400, 'prof_bad');
      if (email !== u.email && await db.prepare('SELECT 1 FROM users WHERE email = ?1').bind(email).first()) return err(409, 'email_taken');
      st.push(db.prepare('UPDATE users SET email = ?2, first = ?3, last = ?4, prof = ?5 WHERE id = ?1').bind(id, email, first, last, prof),
        db.prepare('UPDATE players SET nick = ?2 WHERE pid = ?1').bind('u' + id, (first + ' ' + last).slice(0, 40)));
      if (email !== u.email) st.push(db.prepare('DELETE FROM sessions WHERE uid = ?1').bind(id), db.prepare('DELETE FROM tokens WHERE uid = ?1').bind(id));
    }
    else if (act === 'mfa-require') st.push(db.prepare('UPDATE users SET mfa_req = 1 WHERE id = ?1').bind(id));
    else if (act === 'mfa-optional') st.push(db.prepare('UPDATE users SET mfa_req = 0 WHERE id = ?1').bind(id));
    else if (act === 'pw-link') { const ok = await adminSendLink(env, request, id, 'reset'); await audit(db, data.who, 'user.pw-link', { id, email: u.email }); return json({ ok, sent: ok }); }
    else if (act === 'pw-temp') { const temp = await adminSetTemp(env, id); await audit(db, data.who, 'user.pw-temp', { id, email: u.email }); return json({ ok: true, temp }); }
    else if (act === 'role') { const r = b.role === 'admin' ? 'admin' : 'player'; st.push(db.prepare('UPDATE users SET role = ?2 WHERE id = ?1').bind(id, r)); }
    else return err(400, 'action');
    await db.batch(st); await audit(db, data.who, 'user.' + act, act === 'edit' ? { id, from: u.email, email: str(b.email, 254).toLowerCase(), prof: str(b.prof, 20) } : { id, email: u.email, role: b.role });
    return json({ ok: true });
  },
  'DELETE user': async ({ env, data }, b, url) => {
    const id = int(url.searchParams.get('id'), 1, 1e12), db = env.DB; if (!id) return err(400, 'id');
    const u = await db.prepare('SELECT email FROM users WHERE id = ?1').bind(id).first(); if (!u) return err(404, 'no such user');
    const pid = 'u' + id;
    await db.batch(['sessions', 'tokens', 'backup_codes', 'progress', 'auth_log'].map(t => db.prepare(`DELETE FROM ${t} WHERE uid = ?1`).bind(id))
      .concat([db.prepare('DELETE FROM solves WHERE pid = ?1').bind(pid), db.prepare('DELETE FROM players WHERE pid = ?1').bind(pid), db.prepare('DELETE FROM users WHERE id = ?1').bind(id)]));
    await audit(db, data.who, 'user.delete', { id, email: u.email });
    return json({ ok: true });
  },

  /* user detail: active sessions (IP, country, device) and recent sign-in events */
  'GET user-detail': async ({ env }, b, url) => {
    const id = int(url.searchParams.get('id'), 1, 1e12); if (!id) return err(400, 'id');
    const sessions = await all(env.DB, 'SELECT h, created, seen, exp, ip, country, ua FROM sessions WHERE uid = ?1 AND exp > ?2 ORDER BY seen DESC LIMIT 50', id, now());
    const log = await all(env.DB, 'SELECT ts, ev, ok, ip, country, ua FROM auth_log WHERE uid = ?1 ORDER BY id DESC LIMIT 60', id);
    return json({ sessions, log });
  },
  'DELETE session': async ({ env, data }, b, url) => {
    const h = str(url.searchParams.get('h'), 80); if (!/^[a-f0-9]{64}$/.test(h)) return err(400, 'h');
    const r = await env.DB.prepare('DELETE FROM sessions WHERE h = ?1 RETURNING uid').bind(h).first();
    if (!r) return err(404, 'no such session');
    await audit(env.DB, data.who, 'session.revoke', { uid: r.uid });
    return json({ ok: true });
  },

  /* access control: block by IP / CIDR, country, e-mail or e-mail domain (checked by the game API on every request) */
  'GET acl': async ({ env }, b, url) => {
    const rules = await all(env.DB, 'SELECT * FROM acl ORDER BY id DESC LIMIT 500');
    const fails = url.searchParams.get('fails') === '1', q = str(url.searchParams.get('q'), 60).toLowerCase();
    const where = [], args = [];
    if (fails) where.push('ok = 0');
    if (q) { args.push('%' + q + '%'); where.push('(lower(email) LIKE ?' + args.length + ' OR ip LIKE ?' + args.length + ')'); }
    const log = await all(env.DB, 'SELECT * FROM auth_log' + (where.length ? ' WHERE ' + where.join(' AND ') : '') + ' ORDER BY id DESC LIMIT 300', ...args);
    const t = now();
    const top = await all(env.DB, `SELECT ip, country, COUNT(*) AS n, COUNT(DISTINCT email) AS emails, MAX(ts) AS last FROM auth_log
      WHERE ok = 0 AND ts > ?1 GROUP BY ip ORDER BY n DESC LIMIT 15`, t - 86400);
    return json({ rules, log, top, now: t });
  },
  'POST acl': async ({ env, data, request }, b) => {
    const kind = str(b.kind, 10), note = str(b.note, 200), hours = int(b.hours, 0, 24 * 365) || 0;
    let value = str(b.value, 120).toLowerCase();
    if (kind === 'ip') { value = value.replace(/\s/g, ''); if (!validIpRule(value)) return err(400, 'IP və ya CIDR düzgün deyil (məs. 203.0.113.7, 203.0.113.0/24, 2001:db8::/32)'); }
    else if (kind === 'country') { value = value.toUpperCase(); if (!/^[A-Z]{2}$/.test(value)) return err(400, 'Ölkə kodu 2 hərf olmalıdır (məs. RU, CN)'); }
    else if (kind === 'email') { if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(value)) return err(400, 'E-poçt düzgün deyil'); }
    else if (kind === 'domain') { value = value.replace(/^@/, ''); if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(value)) return err(400, 'Domen düzgün deyil (məs. mailinator.com)'); }
    else return err(400, 'kind');
    const me = request.headers.get('CF-Connecting-IP') || '';
    if (kind === 'ip' && me && ipMatch(value, me) && b.force !== true) return err(409, 'Bu qayda sənin öz IP-ni (' + me + ') bloklayır. Əminsənsə, yenidən təsdiqlə.');
    await env.DB.prepare('INSERT INTO acl (kind, value, note, created, who, exp) VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(kind, value) DO UPDATE SET note = ?3, exp = ?6, who = ?5')
      .bind(kind, value, note || null, now(), data.who, hours ? now() + hours * 3600 : 0).run();
    await audit(env.DB, data.who, 'acl.add', { kind, value, hours, note });
    return json({ ok: true });
  },
  'DELETE acl': async ({ env, data }, b, url) => {
    const id = int(url.searchParams.get('id'), 1, 1e12); if (!id) return err(400, 'id');
    const r = await env.DB.prepare('DELETE FROM acl WHERE id = ?1 RETURNING kind, value').bind(id).first(); if (!r) return err(404, 'no such rule');
    await audit(env.DB, data.who, 'acl.remove', r);
    return json({ ok: true });
  },

  'GET audit': async ({ env }) => json({ rows: await all(env.DB, 'SELECT * FROM audit ORDER BY id DESC LIMIT 200') }),
};

export async function onRequest(ctx) {
  const { request, env, params } = ctx;
  if (!env.DB) return err(503, 'no database binding');
  const url = new URL(request.url);
  const key = request.method + ' ' + (params.path || []).join('/');
  const fn = routes[key];
  if (!fn) return err(404, 'not found');
  const need = MOD_OK.has(key) ? 1 : 2;
  if (lv(ctx.data) < need) return err(403, 'Bu əməliyyat üçün icazəniz yoxdur');
  let body = {};
  if (request.method === 'POST' || request.method === 'PUT') {
    const raw = await request.text(); if (raw.length > 8000) return err(413, 'too big');
    if (raw) { try { body = JSON.parse(raw); } catch (e) { return err(400, 'json'); } }
    if (!body || typeof body !== 'object') return err(400, 'json');
  }
  try { return await fn(ctx, body, url); } catch (e) { return err(500, 'server error'); }
}
