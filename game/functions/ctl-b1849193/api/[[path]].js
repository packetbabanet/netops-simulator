// Admin API. Only reachable after functions/_middleware.js has verified the Cloudflare Access token.
// Every change is written to the audit table with the admin's email.

import { ipMatch, validIpRule } from '../../../lib/auth.js';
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
  const s = { ai_enabled: '1', model: 'gemini-2.5-flash', ip_hour: '40', day_cap: '1200' };
  for (const x of await all(db, 'SELECT k, v FROM settings')) s[x.k] = x.v;
  return s;
}

async function gget(env, path) {
  const r = await fetch(GURL + path, { headers: { 'x-goog-api-key': env.GEMINI_KEY } });
  if (!r.ok) { let d = ''; try { d = (await r.json()).error.message; } catch (e) { /* */ } throw Object.assign(new Error(d || 'HTTP ' + r.status), { status: r.status }); }
  return r.json();
}

const routes = {
  'GET me': async ({ data }) => json({ who: data.who }),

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
    } catch (e) { return err(502, 'Google: ' + e.message); }
  },
  'POST ai-test': async ({ env }) => {
    if (!env.GEMINI_KEY) return err(400, 'GEMINI_KEY secret is not set');
    const s = await settings(env.DB); const t0 = Date.now();
    try {
      const r = await fetch(GURL + 'models/' + encodeURIComponent(s.model) + ':generateContent', { method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-goog-api-key': env.GEMINI_KEY },
        body: JSON.stringify({ contents: [{ role: 'user', parts: [{ text: 'Reply with the single word OK.' }] }], generationConfig: { maxOutputTokens: 20 } }) });
      if (!r.ok) { let d = ''; try { d = (await r.json()).error.message; } catch (e) { /* */ } return err(502, 'Google ' + r.status + ': ' + d); }
      return json({ ok: true, model: s.model, ms: Date.now() - t0 });
    } catch (e) { return err(502, String(e.message)); }
  },

  'GET catalog': async ({ env }) => {
    const rows = await all(env.DB, `SELECT c.*, COUNT(s.id) AS n, AVG(s.stars) AS st, AVG(s.hints) AS h, AVG(s.secs) AS secs
      FROM catalog c LEFT JOIN solves s ON s.fam = c.fam GROUP BY c.fam ORDER BY c.lv0, c.dom, c.fam`);
    return json({ rows });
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
    const cols = `u.id, u.email, u.first, u.last, u.prof, u.verified, u.mfa_on, u.role, u.status, u.fails, u.lock_until, u.lang, u.created, u.last_login,
      (SELECT COUNT(*) FROM sessions s WHERE s.uid = u.id AND s.exp > ${now()}) AS sessions, p.xp, p.level, p.solves`;
    const from = `FROM users u LEFT JOIN players p ON p.pid = 'u' || u.id`;
    const rows = q ? await all(env.DB, `SELECT ${cols} ${from} WHERE u.email LIKE ?1 OR lower(u.first || ' ' || u.last) LIKE ?1 ORDER BY u.id DESC LIMIT 300`, '%' + q + '%')
      : await all(env.DB, `SELECT ${cols} ${from} ORDER BY u.id DESC LIMIT 300`);
    const c = await env.DB.prepare(`SELECT COUNT(*) AS n, SUM(verified) AS v, SUM(mfa_on) AS m, SUM(status = 'disabled') AS d FROM users`).first();
    return json({ rows, total: c.n || 0, verified: c.v || 0, mfa: c.m || 0, disabled: c.d || 0 });
  },
  'PUT user': async ({ env, data }, b) => {
    const id = int(b.id, 1, 1e12), db = env.DB; if (!id) return err(400, 'id');
    const u = await db.prepare('SELECT id, email FROM users WHERE id = ?1').bind(id).first(); if (!u) return err(404, 'no such user');
    const act = str(b.action, 20), st = [];
    if (act === 'disable') st.push(db.prepare(`UPDATE users SET status = 'disabled' WHERE id = ?1`).bind(id), db.prepare('DELETE FROM sessions WHERE uid = ?1').bind(id));
    else if (act === 'enable') st.push(db.prepare(`UPDATE users SET status = 'active', fails = 0, lock_until = 0 WHERE id = ?1`).bind(id));
    else if (act === 'unlock') st.push(db.prepare('UPDATE users SET fails = 0, lock_until = 0 WHERE id = ?1').bind(id));
    else if (act === 'reset-mfa') st.push(db.prepare('UPDATE users SET mfa_on = 0, mfa_enc = NULL, mfa_step = 0, mfa_want = 0 WHERE id = ?1').bind(id),
      db.prepare('DELETE FROM backup_codes WHERE uid = ?1').bind(id), db.prepare('DELETE FROM sessions WHERE uid = ?1').bind(id));
    else if (act === 'revoke') st.push(db.prepare('DELETE FROM sessions WHERE uid = ?1').bind(id));
    else if (act === 'verify') st.push(db.prepare('UPDATE users SET verified = 1 WHERE id = ?1').bind(id));
    else if (act === 'role') { const r = b.role === 'admin' ? 'admin' : 'player'; st.push(db.prepare('UPDATE users SET role = ?2 WHERE id = ?1').bind(id, r)); }
    else return err(400, 'action');
    await db.batch(st); await audit(db, data.who, 'user.' + act, { id, email: u.email, role: b.role });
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
  const fn = routes[request.method + ' ' + (params.path || []).join('/')];
  if (!fn) return err(404, 'not found');
  let body = {};
  if (request.method === 'POST' || request.method === 'PUT') {
    const raw = await request.text(); if (raw.length > 8000) return err(413, 'too big');
    if (raw) { try { body = JSON.parse(raw); } catch (e) { return err(400, 'json'); } }
    if (!body || typeof body !== 'object') return err(400, 'json');
  }
  try { return await fn(ctx, body, url); } catch (e) { return err(500, 'server error'); }
}
