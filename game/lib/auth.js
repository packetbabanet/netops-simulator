// NetOps accounts: registration, e-mail verification, password + optional TOTP MFA, sessions, ACL.
// Used by functions/api/[[path]].js. Secrets: env.AUTH_KEY (required, long random string),
// env.RESEND_KEY (e-mail), env.MAIL_FROM (e.g. "NetOps <no-reply@packetbaba.com>").
//
// Design notes
// - Passwords: PBKDF2-SHA256 (iterations stored per hash) with a random salt plus a server pepper derived
//   from AUTH_KEY, so a leaked database alone cannot be cracked offline.
// - Every one-time token (verify, reset, pending login) and session token is random 256-bit; the database
//   only keeps its SHA-256, so a database leak gives no usable tokens.
// - TOTP secrets are encrypted with AES-GCM (key derived from AUTH_KEY); codes are single-use (last step kept).
// - Session cookie: __Host- prefix, HttpOnly, Secure, SameSite=Strict; idle 24 h, absolute 7 days.
// - No account enumeration: register / forgot / resend always answer the same way.
// - Brute force: per-IP and per-account limits, temporary account lock, limited MFA attempts per login.
// - ACL (table acl): admin rules that block an IP / CIDR / country / e-mail / e-mail domain.
// - auth_log keeps sign-in events (30 days) for the admin panel.

export const PROFS = ['netops', 'secops', 'sysadmin', 'devops', 'developer'];
const TE = new TextEncoder();
const now = () => Math.floor(Date.now() / 1000);
const SESS = '__Host-nops', PEND = '__Host-nopsp';
const IDLE = 24 * 3600, ABS = 7 * 24 * 3600;
const PW_ITER_DEFAULT = 100000;

/* ---------- small helpers ---------- */
const b64 = u => btoa(String.fromCharCode(...new Uint8Array(u)));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const hex = u => [...new Uint8Array(u)].map(x => x.toString(16).padStart(2, '0')).join('');
const rand = n => crypto.getRandomValues(new Uint8Array(n));
const tok = () => b64(rand(32)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
export const sha256 = async s => hex(await crypto.subtle.digest('SHA-256', typeof s === 'string' ? TE.encode(s) : s));
function same(a, b) { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; }
const keyCache = {};
async function hkey(env, label) { // per-purpose HMAC key derived from AUTH_KEY
  const id = 'h' + label; if (keyCache[id]) return keyCache[id];
  const k = await crypto.subtle.importKey('raw', TE.encode(env.AUTH_KEY), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const raw = await crypto.subtle.sign('HMAC', k, TE.encode('netops:' + label));
  return (keyCache[id] = { raw: new Uint8Array(raw), k: await crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']) });
}
async function mac(env, label, s) { const { k } = await hkey(env, label); return hex(await crypto.subtle.sign('HMAC', k, TE.encode(s))); }
async function aesKey(env) {
  if (keyCache.aes) return keyCache.aes;
  const { raw } = await hkey(env, 'aes');
  return (keyCache.aes = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']));
}
async function enc(env, bytes) { const iv = rand(12); const c = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await aesKey(env), bytes); return b64(iv) + '.' + b64(c); }
async function dec(env, s) { const [iv, c] = s.split('.'); return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(iv) }, await aesKey(env), unb64(c))); }

/* ---------- passwords ---------- */
export async function pwHash(env, pw, iter) {
  iter = iter || +env.PW_ITER || PW_ITER_DEFAULT;
  const salt = rand(16), { raw: pep } = await hkey(env, 'pepper');
  const m = await crypto.subtle.importKey('raw', TE.encode(pw), 'PBKDF2', false, ['deriveBits']);
  const s2 = new Uint8Array(salt.length + pep.length); s2.set(salt); s2.set(pep, salt.length);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: s2, iterations: iter }, m, 256);
  return 'pbkdf2$' + iter + '$' + b64(salt) + '$' + b64(bits);
}
export async function pwCheck(env, pw, stored) {
  const [alg, it, salt, h] = String(stored).split('$'); if (alg !== 'pbkdf2') return false;
  const { raw: pep } = await hkey(env, 'pepper'), s = unb64(salt);
  const m = await crypto.subtle.importKey('raw', TE.encode(pw), 'PBKDF2', false, ['deriveBits']);
  const s2 = new Uint8Array(s.length + pep.length); s2.set(s); s2.set(pep, s.length);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: s2, iterations: +it }, m, 256);
  return same(b64(bits), h);
}
// a dummy hash so a login for an unknown e-mail costs the same time as a real one
let DUMMY = null;
async function dummyCheck(env, pw) { DUMMY = DUMMY || await pwHash(env, 'x'.repeat(16)); await pwCheck(env, pw, DUMMY); return false; }

// returns an error code or '' when the password is acceptable
export async function pwPolicy(pw, email, first, last, breachCheck = true) {
  if (typeof pw !== 'string' || pw.length < 12) return 'pw_short';
  if (pw.length > 128) return 'pw_long';
  if (!/[A-Za-zА-Яа-яƏəÖöÜüĞğİıŞşÇç]/.test(pw) || !/\d/.test(pw)) return 'pw_mix';
  if (new Set(pw).size < 6) return 'pw_weak';
  const low = pw.toLowerCase();
  for (const w of [String(email).split('@')[0], first, last, 'netops', 'packetbaba', 'password', 'qwerty', '123456'])
    if (w && w.length >= 4 && low.includes(String(w).toLowerCase())) return 'pw_personal';
  if (breachCheck) { // Have I Been Pwned, k-anonymity: only 5 hex chars of the SHA-1 leave the server
    try {
      const h = hex(await crypto.subtle.digest('SHA-1', TE.encode(pw))).toUpperCase();
      const r = await fetch('https://api.pwnedpasswords.com/range/' + h.slice(0, 5), { headers: { 'Add-Padding': 'true' }, cf: { cacheTtl: 3600 } });
      if (r.ok) { const t = await r.text(); const line = t.split('\n').find(l => l.startsWith(h.slice(5))); if (line && +line.split(':')[1] > 0) return 'pw_breached'; }
    } catch (e) { /* service unreachable: the local rules still apply */ }
  }
  return '';
}

/* ---------- TOTP (RFC 6238, SHA-1, 30 s, 6 digits) ---------- */
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function b32enc(bytes) { let bits = 0, val = 0, out = ''; for (const b of bytes) { val = (val << 8) | b; bits += 8; while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; } } if (bits > 0) out += B32[(val << (5 - bits)) & 31]; return out; }
export async function hotp(key, counter) {
  const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const buf = new ArrayBuffer(8), dv = new DataView(buf); dv.setUint32(0, Math.floor(counter / 4294967296)); dv.setUint32(4, counter >>> 0);
  const h = new Uint8Array(await crypto.subtle.sign('HMAC', k, buf)), o = h[h.length - 1] & 15;
  const n = ((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 1000000).padStart(6, '0');
}
// returns the accepted time step, or 0
export async function totpCheck(key, code, lastStep, t = Date.now()) {
  if (!/^\d{6}$/.test(code)) return 0;
  const s = Math.floor(t / 30000);
  for (const d of [0, -1, 1]) { const st = s + d; if (st <= lastStep) continue; if (same(await hotp(key, st), code)) return st; }
  return 0;
}

/* ---------- cookies / request info ---------- */
function cookie(req, name) { const c = req.headers.get('Cookie') || ''; const m = c.match(new RegExp('(?:^|;\\s*)' + name.replace(/[-]/g, '\\-') + '=([^;]+)')); return m ? m[1] : null; }
const setC = (name, val, age) => name + '=' + val + '; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=' + age;
const ipOf = req => req.headers.get('CF-Connecting-IP') || '0';
const json = (o, st = 200, cookies = []) => {
  const h = new Headers({ 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  cookies.forEach(c => h.append('Set-Cookie', c));
  return new Response(JSON.stringify(o), { status: st, headers: h });
};
const fail = (st, code, extra) => json({ error: code, ...(extra || {}) }, st);
const s = (v, n) => (typeof v === 'string' ? v : '').normalize('NFC').replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, n);
export const EMAIL_RE = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
export const NAME_RE = /^\p{L}[\p{L}\p{M}' .-]{0,49}$/u;

async function bump(db, key, ttl) {
  const r = await db.prepare('INSERT INTO rate (key, n, exp) VALUES (?1, 1, ?2) ON CONFLICT(key) DO UPDATE SET n = n + 1 RETURNING n').bind(key, now() + ttl).first();
  return r ? r.n : 1;
}
async function limited(env, req, kind, max, win = 3600) {
  const ih = await mac(env, 'ip', ipOf(req));
  return (await bump(env.DB, 'a:' + kind + ':' + ih.slice(0, 24) + ':' + Math.floor(now() / win), win + 60)) > max;
}

/* ---------- bot check (Cloudflare Turnstile) ----------
   On only when the TS_SECRET secret is set, so a deploy before the secret exists keeps working. */
async function human(env, req, token) {
  if (!env.TS_SECRET) return true;
  token = typeof token === 'string' ? token.slice(0, 2048) : '';
  if (!token) return false;
  try {
    const f = new FormData(); f.append('secret', env.TS_SECRET); f.append('response', token); f.append('remoteip', ipOf(req));
    const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: f });
    const j = await r.json();
    if (j.success === true) return true;
    const codes = Array.isArray(j['error-codes']) ? j['error-codes'] : [];
    // visible in Pages > Functions > Real-time logs; says why Cloudflare rejected the token
    console.log('turnstile rejected', JSON.stringify({ codes, host: j.hostname || '', action: j.action || '' }));
    // a wrong TS_SECRET is our config error: shout in the logs, but stay closed (QA 2026-12-21: fail-open would hide it)
    if (codes.includes('invalid-input-secret') || codes.includes('missing-input-secret')) console.error('TURNSTILE_MISCONFIG: TS_SECRET does not match the widget');
    return false;
  } catch (e) { console.log('turnstile check failed', String(e)); return false; }
}

/* ---------- e-mail ---------- */
const T = {
  verify: {
    az: ['NetOps: e-poçtunu təsdiqlə', 'Salam {n},\n\nNetOps hesabını aktivləşdirmək üçün bu linki aç (24 saat etibarlıdır):\n{u}\n\nQeydiyyatı sən etməmisənsə, bu məktubu nəzərə alma.'],
    en: ['NetOps: confirm your e-mail', 'Hi {n},\n\nOpen this link to activate your NetOps account (valid for 24 hours):\n{u}\n\nIf you did not sign up, ignore this e-mail.'],
    ru: ['NetOps: подтвердите e-mail', 'Здравствуйте, {n}!\n\nОткройте ссылку, чтобы активировать аккаунт NetOps (действует 24 часа):\n{u}\n\nЕсли вы не регистрировались, проигнорируйте это письмо.'] },
  exists: {
    az: ['NetOps: hesab artıq var', 'Salam,\n\nBu e-poçtla yenidən qeydiyyat cəhdi oldu, amma hesab artıq mövcuddur. Şifrəni unutmusansa, giriş səhifəsində "Şifrəni unutdum" seç:\n{u}\n\nBunu sən etməmisənsə, heç nə etmə.'],
    en: ['NetOps: account already exists', 'Hi,\n\nSomeone tried to sign up again with this e-mail, but the account already exists. If you forgot your password, use "Forgot password" on the sign-in page:\n{u}\n\nIf this was not you, do nothing.'],
    ru: ['NetOps: аккаунт уже существует', 'Здравствуйте!\n\nБыла попытка повторной регистрации с этим e-mail, но аккаунт уже есть. Если забыли пароль, выберите «Забыли пароль» на странице входа:\n{u}\n\nЕсли это были не вы, ничего не делайте.'] },
  reset: {
    az: ['NetOps: şifrəni yenilə', 'Salam {n},\n\nŞifrəni yeniləmək üçün bu linki aç (1 saat etibarlıdır). İki addımlı yoxlama aktivdirsə, Authenticator kodu da tələb olunacaq:\n{u}\n\nBunu sən istəməmisənsə, bu məktubu nəzərə alma: şifrən dəyişməyəcək.'],
    en: ['NetOps: reset your password', 'Hi {n},\n\nOpen this link to set a new password (valid for 1 hour). If two-step verification is on, your authenticator code will be required too:\n{u}\n\nIf you did not ask for this, ignore this e-mail: your password stays the same.'],
    ru: ['NetOps: сброс пароля', 'Здравствуйте, {n}!\n\nОткройте ссылку, чтобы задать новый пароль (действует 1 час). Если включена двухэтапная проверка, потребуется и код из приложения:\n{u}\n\nЕсли вы этого не запрашивали, проигнорируйте письмо: пароль не изменится.'] },
  email: {
    az: ['NetOps: yeni e-poçtu təsdiqlə', 'Salam {n},\n\nNetOps hesabının e-poçtunu bu ünvana dəyişmək üçün linki aç (1 saat etibarlıdır):\n{u}\n\nBunu sən istəməmisənsə, bu məktubu nəzərə alma.'],
    en: ['NetOps: confirm your new e-mail', 'Hi {n},\n\nOpen this link to change your NetOps e-mail to this address (valid for 1 hour):\n{u}\n\nIf you did not ask for this, ignore this e-mail.'],
    ru: ['NetOps: подтвердите новый e-mail', 'Здравствуйте, {n}!\n\nОткройте ссылку, чтобы сменить e-mail аккаунта NetOps на этот адрес (действует 1 час):\n{u}\n\nЕсли вы этого не запрашивали, проигнорируйте письмо.'] },
  invite: {
    az: ['NetOps: hesabın yaradıldı', 'Salam {n},\n\nSənin üçün NetOps hesabı yaradıldı. Şifrəni təyin etmək üçün bu linki aç (72 saat etibarlıdır):\n{u}\n\nBunu gözləmirdinsə, bu məktubu nəzərə alma.'],
    en: ['NetOps: your account was created', 'Hi {n},\n\nA NetOps account was created for you. Open this link to set your password (valid for 72 hours):\n{u}\n\nIf you did not expect this, ignore this e-mail.'],
    ru: ['NetOps: для вас создан аккаунт', 'Здравствуйте, {n}!\n\nДля вас создан аккаунт NetOps. Откройте ссылку, чтобы задать пароль (действует 72 часа):\n{u}\n\nЕсли вы этого не ожидали, проигнорируйте письмо.'] },
  changed: {
    az: ['NetOps: hesab təhlükəsizliyi dəyişdi', 'Salam {n},\n\nHesabında dəyişiklik oldu: {w}.\nBunu sən etməmisənsə, dərhal şifrəni yenilə: {u}'],
    en: ['NetOps: account security changed', 'Hi {n},\n\nYour account changed: {w}.\nIf this was not you, reset your password now: {u}'],
    ru: ['NetOps: изменение безопасности аккаунта', 'Здравствуйте, {n}!\n\nВ аккаунте произошло изменение: {w}.\nЕсли это были не вы, срочно смените пароль: {u}'] }
};
const L3 = l => (l === 'en' || l === 'ru' ? l : 'az');
async function mail(env, to, kind, lang, vars) {
  const [subj, body] = T[kind][L3(lang)];
  const text = body.replace(/\{(\w)\}/g, (m, k) => vars[k] || '');
  const html = '<div style="font:15px/1.5 Arial,sans-serif;color:#0b2630;max-width:560px">' +
    text.split('\n').map(l => l.startsWith('http') ? '<p><a href="' + l + '" style="display:inline-block;background:#ff6b4a;color:#fff;padding:10px 16px;border-radius:8px;text-decoration:none">' +
      ({ az: 'Davam et', en: 'Continue', ru: 'Продолжить' })[L3(lang)] + '</a></p><p style="font-size:12px;color:#557">' + l + '</p>' : '<p>' + l.replace(/[<>&]/g, '') + '</p>').join('') + '</div>';
  if (env.MAIL_DEV) { (globalThis.__mails = globalThis.__mails || []).push({ to, kind, subj, text }); return true; }
  if (!env.RESEND_KEY) { console.log('mail not sent: RESEND_KEY missing'); return false; }
  const r = await fetch('https://api.resend.com/emails', { method: 'POST',
    headers: { Authorization: 'Bearer ' + env.RESEND_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({ from: env.MAIL_FROM || 'NetOps <no-reply@packetbaba.com>', to: [to], subject: subj, text, html }) });
  if (!r.ok) console.log('mail failed', r.status);
  return r.ok;
}
// links point to the host the request came to, but only to our own hosts
function base(req) {
  const u = new URL(req.url);
  return /(^|\.)packetbaba\.com$|\.pages\.dev$|^localhost$|^127\.0\.0\.1$/.test(u.hostname) ? u.origin : 'https://netops.packetbaba.com';
}

/* ---------- tokens ---------- */
async function newToken(db, uid, kind, ttl, data) {
  const t = tok();
  await db.prepare('DELETE FROM tokens WHERE uid = ?1 AND kind = ?2').bind(uid, kind).run();
  await db.prepare('INSERT INTO tokens (h, uid, kind, exp, data) VALUES (?1, ?2, ?3, ?4, ?5)').bind(await sha256(t), uid, kind, now() + ttl, data || null).run();
  return t;
}
async function readToken(db, t, kind) {
  if (!t || t.length < 20 || t.length > 100) return null;
  const r = await db.prepare('SELECT * FROM tokens WHERE h = ?1 AND kind = ?2').bind(await sha256(t), kind).first();
  if (!r || r.exp < now()) return null;
  return r;
}

/* ---------- ACL and sign-in log ---------- */
// IPv4 / IPv6 address -> BigInt (null when not an address)
function ipNum(ip) {
  ip = String(ip || '').trim();
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) { const p = ip.split('.').map(Number); if (p.some(x => x > 255)) return null; return { v: 4, n: p.reduce((a, x) => (a << 8n) + BigInt(x), 0n) }; }
  if (!/^[0-9a-f:]+$/i.test(ip) || !ip.includes(':')) return null;
  const parts = ip.split('::'); if (parts.length > 2) return null;
  const h = parts[0] ? parts[0].split(':') : [], t = parts.length === 2 && parts[1] ? parts[1].split(':') : [];
  const fill = parts.length === 2 ? 8 - h.length - t.length : 0; if (fill < 0 || (parts.length === 1 && h.length !== 8)) return null;
  const all = [...h, ...Array(fill).fill('0'), ...t]; if (all.some(x => !/^[0-9a-f]{1,4}$/i.test(x))) return null;
  return { v: 6, n: all.reduce((a, x) => (a << 16n) + BigInt(parseInt(x, 16)), 0n) };
}
// rule "1.2.3.4", "1.2.3.0/24" or "2001:db8::/32" against an address
export function ipMatch(rule, ip) {
  const [b, bits] = String(rule).split('/'); const a = ipNum(b), c = ipNum(ip); if (!a || !c || a.v !== c.v) return false;
  const w = a.v === 4 ? 32 : 128, n = bits === undefined ? w : Number(bits); if (!(n >= 0 && n <= w)) return false;
  const sh = BigInt(w - n); return (a.n >> sh) === (c.n >> sh);
}
export const validIpRule = r => { const [b, n] = String(r).split('/'); const a = ipNum(b); if (!a) return false; if (n === undefined) return true; return /^\d{1,3}$/.test(n) && +n <= (a.v === 4 ? 32 : 128); };
let ACL = null, ACLT = 0;
export function aclReset() { ACL = null; }
async function aclRules(db) {
  if (ACL && Date.now() - ACLT < 30000) return ACL;
  try { ACL = (await db.prepare('SELECT kind, value FROM acl WHERE exp = 0 OR exp > ?1').bind(now()).all()).results || []; } catch (e) { ACL = []; }
  ACLT = Date.now(); return ACL;
}
// true when the request (and optionally an e-mail) is blocked by an admin rule
export async function blocked(env, req, email) {
  const rules = await aclRules(env.DB); if (!rules.length) return false;
  const ip = ipOf(req), cc = (req.headers.get('CF-IPCountry') || '').toUpperCase(), em = String(email || '').toLowerCase(), dom = em.split('@')[1] || '';
  return rules.some(r => (r.kind === 'ip' && ipMatch(r.value, ip)) || (r.kind === 'country' && r.value === cc) ||
    (em && r.kind === 'email' && r.value === em) || (dom && r.kind === 'domain' && (dom === r.value || dom.endsWith('.' + r.value))));
}
export async function logEv(env, req, ev, ok, uid, email) {
  try {
    await env.DB.prepare('INSERT INTO auth_log (ts, uid, email, ip, country, ua, ev, ok) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)')
      .bind(now(), uid || null, email ? String(email).slice(0, 254) : null, ipOf(req).slice(0, 45), (req.headers.get('CF-IPCountry') || '').slice(0, 2) || null, s(req.headers.get('User-Agent'), 160), ev, ok ? 1 : 0).run();
    if (Math.random() < 0.02) await env.DB.prepare('DELETE FROM auth_log WHERE ts < ?1').bind(now() - 30 * 86400).run();
  } catch (e) { /* logging must never break sign-in */ }
}

/* ---------- sessions ---------- */
async function startSession(env, req, uid) {
  const t = tok(), at = now();
  await env.DB.prepare('INSERT INTO sessions (h, uid, created, seen, exp, ip, ua, country) VALUES (?1, ?2, ?3, ?3, ?4, ?5, ?6, ?7)')
    .bind(await sha256(t), uid, at, at + ABS, ipOf(req).slice(0, 45), s(req.headers.get('User-Agent'), 160), (req.headers.get('CF-IPCountry') || '').slice(0, 2) || null).run();
  await env.DB.prepare('UPDATE users SET last_login = ?1, fails = 0, lock_until = 0 WHERE id = ?2').bind(at, uid).run();
  if (Math.random() < 0.05) await env.DB.prepare('DELETE FROM sessions WHERE exp < ?1 OR seen < ?2').bind(at, at - IDLE).run();
  return setC(SESS, t, ABS);
}
// the signed-in user for this request, or null
export async function currentUser(env, req) {
  const t = cookie(req, SESS); if (!t || t.length > 100) return null;
  const h = await sha256(t), at = now();
  const r = await env.DB.prepare(`SELECT s.h, s.seen, u.id, u.email, u.first, u.last, u.prof, u.role, u.status, u.lang, u.mfa_on, u.must_pw, u.mfa_req
    FROM sessions s JOIN users u ON u.id = s.uid WHERE s.h = ?1 AND s.exp > ?2 AND s.seen > ?3`).bind(h, at, at - IDLE).first();
  if (!r || r.status !== 'active') return null;
  if (at - r.seen > 300) await env.DB.prepare('UPDATE sessions SET seen = ?1 WHERE h = ?2').bind(at, h).run();
  return { id: r.id, email: r.email, first: r.first, last: r.last, prof: r.prof, role: r.role, lang: r.lang, mfa_on: r.mfa_on, must_pw: r.must_pw, mfa_req: r.mfa_req, sh: h };
}
const pub = u => ({ id: u.id, email: u.email, first: u.first, last: u.last, prof: u.prof, role: u.role, lang: u.lang, mfa: !!u.mfa_on, mustPw: !!u.must_pw, mfaReq: !!u.mfa_req });
const otpUri = (email, b) => 'otpauth://totp/NetOps:' + encodeURIComponent(email) + '?secret=' + b + '&issuer=NetOps&algorithm=SHA1&digits=6&period=30';
const W = { pw_reset: ['şifrə yeniləndi', 'password was reset', 'пароль изменён'], pw: ['şifrə dəyişdirildi', 'password was changed', 'пароль изменён'],
  mfa_on: ['iki addımlı yoxlama aktivləşdirildi', 'two-step verification was turned on', 'двухэтапная проверка включена'],
  mfa_off: ['iki addımlı yoxlama söndürüldü', 'two-step verification was turned off', 'двухэтапная проверка выключена'],
  email: ['e-poçt ünvanı dəyişdirildi', 'e-mail address was changed', 'e-mail изменён'] };
const what = (k, l) => W[k][{ az: 0, en: 1, ru: 2 }[L3(l)]];
async function killSessions(db, uid) { await db.prepare('DELETE FROM sessions WHERE uid = ?1').bind(uid).run(); }

/* ---------- backup codes ---------- */
async function newBackup(env, uid) {
  const codes = Array.from({ length: 10 }, () => { const c = b32enc(rand(7)).slice(0, 10).toLowerCase(); return c.slice(0, 5) + '-' + c.slice(5); });
  await env.DB.prepare('DELETE FROM backup_codes WHERE uid = ?1').bind(uid).run();
  await env.DB.batch(await Promise.all(codes.map(async c => env.DB.prepare('INSERT INTO backup_codes (uid, h) VALUES (?1, ?2)').bind(uid, await mac(env, 'bk', uid + ':' + c)))));
  return codes;
}
async function useBackup(env, uid, code) {
  const c = String(code || '').toLowerCase().replace(/[^a-z0-9]/g, ''); if (c.length !== 10) return false;
  const h = await mac(env, 'bk', uid + ':' + c.slice(0, 5) + '-' + c.slice(5));
  const r = await env.DB.prepare('UPDATE backup_codes SET used = ?3 WHERE uid = ?1 AND h = ?2 AND used = 0').bind(uid, h, now()).run();
  return !!(r.meta && r.meta.changes);
}
// a 6-digit authenticator code or a backup code; returns true when accepted (and burns it)
async function secondFactor(env, u, code) {
  code = String(code || '').trim();
  if (/^\d{6}$/.test(code)) {
    if (!u.mfa_enc) return false;
    const st = await totpCheck(await dec(env, u.mfa_enc), code, u.mfa_step || 0); if (!st) return false;
    const r = await env.DB.prepare('UPDATE users SET mfa_step = ?1 WHERE id = ?2 AND mfa_step < ?1').bind(st, u.id).run();
    return !!(r.meta && r.meta.changes);
  }
  return u.mfa_on ? useBackup(env, u.id, code) : false;
}
async function lockFail(db, u) {
  const n = (u.fails || 0) + 1;
  await db.prepare('UPDATE users SET fails = ?1, lock_until = ?2 WHERE id = ?3').bind(n, n >= 8 ? now() + 15 * 60 * Math.min(8, 2 ** (n - 8)) : 0, u.id).run();
}

/* ---------- routes ---------- */
export async function handleAuth(ctx, action, body) {
  const { env, request: req } = ctx, db = env.DB;
  if (!env.AUTH_KEY || env.AUTH_KEY.length < 32) return fail(503, 'auth_not_configured');
  const lang = L3(body.lang);
  const em0 = action === 'register' || action === 'login' || action === 'forgot' ? s(body.email, 254) : '';
  if (action !== 'logout' && await blocked(env, req, em0)) { await logEv(env, req, action + '-blocked', false, null, em0); return fail(403, 'blocked'); }

  if (action === 'register') {
    // Colleagues in one office share one public IP (NAT): a typo or a leaked password must not lock the whole office out.
    // So a loose per-IP cap on every try, then the real caps (per IP and per e-mail) only on forms that passed the checks.
    if (await limited(env, req, 'reg0', 120)) return fail(429, 'rate');
    if (!(await human(env, req, body.ts))) return fail(400, 'captcha');
    const email = s(body.email, 254).toLowerCase(), first = s(body.first, 50), last = s(body.last, 50), prof = s(body.prof, 20), pw = typeof body.password === 'string' ? body.password : '';
    if (!EMAIL_RE.test(email)) return fail(400, 'email_bad');
    if (!NAME_RE.test(first) || !NAME_RE.test(last)) return fail(400, 'name_bad');
    if (!PROFS.includes(prof)) return fail(400, 'prof_bad');
    if (body.agree !== true) return fail(400, 'agree');
    const pe = await pwPolicy(pw, email, first, last, !env.NO_BREACH_CHECK); if (pe) return fail(400, pe);
    if (await limited(env, req, 'reg', 40) || await limited(env, { headers: new Headers({ 'CF-Connecting-IP': 'reg:' + email }) }, 'rege', 5)) return fail(429, 'rate');
    const ex = await db.prepare('SELECT id, verified, first FROM users WHERE email = ?1').bind(email).first();
    const mailOk = !(await limited(env, { headers: new Headers({ 'CF-Connecting-IP': 'mail:' + email }) }, 'mail', 3));
    if (ex) {
      await pwHash(env, pw); // same cost as a new sign-up, so the response time does not tell that the e-mail is registered
      if (mailOk) await mail(env, email, ex.verified ? 'exists' : 'verify', lang, { n: ex.first, u: ex.verified ? base(req) + '/#login' : base(req) + '/#verify=' + await newToken(db, ex.id, 'verify', 86400) });
    } else {
      const r = await db.prepare('INSERT INTO users (email, first, last, prof, pw, lang, created, mfa_want) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) RETURNING id')
        .bind(email, first, last, prof, await pwHash(env, pw), lang, now(), body.mfa === true ? 1 : 0).first();
      await logEv(env, req, 'register', true, r.id, email);
      if (mailOk) await mail(env, email, 'verify', lang, { n: first, u: base(req) + '/#verify=' + await newToken(db, r.id, 'verify', 86400) });
    }
    return json({ ok: true });
  }

  if (action === 'resend') {
    if (await limited(env, req, 'resend', 20)) return fail(429, 'rate');
    const email = s(body.email, 254).toLowerCase();
    const u = EMAIL_RE.test(email) && await db.prepare('SELECT id, first, verified FROM users WHERE email = ?1').bind(email).first();
    if (u && !u.verified && !(await limited(env, { headers: new Headers({ 'CF-Connecting-IP': 'mail:' + email }) }, 'mail', 3)))
      await mail(env, email, 'verify', lang, { n: u.first, u: base(req) + '/#verify=' + await newToken(db, u.id, 'verify', 86400) });
    return json({ ok: true });
  }

  if (action === 'verify') {
    if (await limited(env, req, 'verify', 60)) return fail(429, 'rate');
    const t = await readToken(db, s(body.token, 100), 'verify'); if (!t) return fail(400, 'token_bad');
    await db.batch([db.prepare('UPDATE users SET verified = 1 WHERE id = ?1').bind(t.uid), db.prepare('DELETE FROM tokens WHERE uid = ?1 AND kind = ?2').bind(t.uid, 'verify')]);
    return json({ ok: true });
  }

  if (action === 'login') {
    if (await limited(env, req, 'login', 100)) return fail(429, 'rate');
    if (!(await human(env, req, body.ts))) return fail(400, 'captcha');
    const email = s(body.email, 254).toLowerCase(), pw = typeof body.password === 'string' ? body.password.slice(0, 200) : '';
    const u = EMAIL_RE.test(email) && await db.prepare('SELECT * FROM users WHERE email = ?1').bind(email).first();
    if (!u) { await dummyCheck(env, pw); await logEv(env, req, 'login', false, null, email); return fail(401, 'cred_bad'); }
    if (u.lock_until > now()) { await dummyCheck(env, pw); await logEv(env, req, 'login-locked', false, u.id, email); return fail(429, 'rate'); } // same answer as the IP limit: no account probing
    if (!(await pwCheck(env, pw, u.pw))) { await lockFail(db, u); await logEv(env, req, 'login', false, u.id, email); return fail(401, 'cred_bad'); }
    if (u.status !== 'active') { await logEv(env, req, 'login-disabled', false, u.id, email); return fail(403, 'disabled'); }
    if (!u.verified) return fail(403, 'unverified');
    // two-step verification on: every sign-in needs the code
    if (u.mfa_on) return json({ step: 'mfa' }, 200, [setC(PEND, await newToken(db, u.id, 'pend', 600), 600)]);
    // off: signed in now; when the user asked for it at sign-up, the page opens the MFA setup next
    await logEv(env, req, 'login', true, u.id, email);
    return json({ ok: true, user: pub(u), offerMfa: !!u.mfa_want || (!!u.mfa_req && !u.mfa_on) }, 200, [await startSession(env, req, u.id)]);
  }

  if (action === 'mfa') {
    if (await limited(env, req, 'mfa', 100)) return fail(429, 'rate');
    const pt = await readToken(db, cookie(req, PEND), 'pend'); if (!pt) return fail(401, 'pending_bad');
    if (pt.n >= 5) { await db.prepare('DELETE FROM tokens WHERE h = ?1').bind(pt.h).run(); return fail(401, 'pending_bad'); }
    const u = await db.prepare('SELECT * FROM users WHERE id = ?1').bind(pt.uid).first();
    if (!u || u.status !== 'active' || !u.verified) return fail(401, 'pending_bad');
    if (!u.mfa_on) return fail(400, 'mfa_missing');
    if (!(await secondFactor(env, u, s(body.code, 20)))) { await db.prepare('UPDATE tokens SET n = n + 1 WHERE h = ?1').bind(pt.h).run(); await lockFail(db, u); await logEv(env, req, 'mfa', false, u.id, u.email); return fail(401, 'code_bad'); }
    await db.prepare('DELETE FROM tokens WHERE h = ?1').bind(pt.h).run();
    const sc = await startSession(env, req, u.id);
    await logEv(env, req, 'login', true, u.id, u.email);
    return json({ ok: true, user: pub(u) }, 200, [sc, setC(PEND, '', 0)]);
  }

  if (action === 'forgot') {
    if (await limited(env, req, 'forgot', 20)) return fail(429, 'rate');
    if (!(await human(env, req, body.ts))) return fail(400, 'captcha');
    const email = s(body.email, 254).toLowerCase();
    const u = EMAIL_RE.test(email) && await db.prepare('SELECT id, first, verified FROM users WHERE email = ?1').bind(email).first();
    if (u && u.verified && !(await limited(env, { headers: new Headers({ 'CF-Connecting-IP': 'mail:' + email }) }, 'mail', 3)))
      await mail(env, email, 'reset', lang, { n: u.first, u: base(req) + '/#reset=' + await newToken(db, u.id, 'reset', 3600) });
    return json({ ok: true });
  }

  if (action === 'reset') {
    if (await limited(env, req, 'reset', 20)) return fail(429, 'rate');
    const t = await readToken(db, s(body.token, 100), 'reset'); if (!t) return fail(400, 'token_bad');
    if (t.n >= 5) return fail(400, 'token_bad');
    const u = await db.prepare('SELECT * FROM users WHERE id = ?1').bind(t.uid).first(); if (!u) return fail(400, 'token_bad');
    const pw = typeof body.password === 'string' ? body.password : '';
    const pe = await pwPolicy(pw, u.email, u.first, u.last, !env.NO_BREACH_CHECK); if (pe) return fail(400, pe);
    if (u.mfa_on && !s(body.code, 20)) return fail(401, 'code_needed'); // the page then asks for the authenticator code
    if (u.mfa_on && !(await secondFactor(env, u, s(body.code, 20)))) { await db.prepare('UPDATE tokens SET n = n + 1 WHERE h = ?1').bind(t.h).run(); return fail(401, 'code_bad'); }
    await db.batch([db.prepare('UPDATE users SET pw = ?1, fails = 0, lock_until = 0, must_pw = 0, verified = 1 WHERE id = ?2').bind(await pwHash(env, pw), u.id),
      db.prepare('DELETE FROM tokens WHERE uid = ?1').bind(u.id), db.prepare('DELETE FROM sessions WHERE uid = ?1').bind(u.id)]);
    await mail(env, u.email, 'changed', u.lang, { n: u.first, w: what('pw_reset', u.lang), u: base(req) + '/#forgot' });
    await logEv(env, req, 'reset', true, u.id, u.email);
    return json({ ok: true });
  }

  if (action === 'email-confirm') { // link from the "change e-mail" message
    if (await limited(env, req, 'verify', 60)) return fail(429, 'rate');
    const t = await readToken(db, s(body.token, 100), 'email'); if (!t || !EMAIL_RE.test(t.data || '')) return fail(400, 'token_bad');
    const u = await db.prepare('SELECT * FROM users WHERE id = ?1').bind(t.uid).first(); if (!u) return fail(400, 'token_bad');
    if (await db.prepare('SELECT id FROM users WHERE email = ?1').bind(t.data).first()) return fail(409, 'email_taken');
    await db.batch([db.prepare('UPDATE users SET email = ?1, verified = 1 WHERE id = ?2').bind(t.data, u.id), db.prepare('DELETE FROM tokens WHERE uid = ?1 AND kind = ?2').bind(u.id, 'email')]);
    await mail(env, u.email, 'changed', u.lang, { n: u.first, w: what('email', u.lang) + ' (' + t.data + ')', u: base(req) + '/#forgot' });
    await logEv(env, req, 'email-change', true, u.id, t.data);
    return json({ ok: true });
  }

  if (action === 'logout') {
    const t = cookie(req, SESS); if (t) await db.prepare('DELETE FROM sessions WHERE h = ?1').bind(await sha256(t)).run();
    return json({ ok: true }, 200, [setC(SESS, '', 0), setC(PEND, '', 0)]);
  }

  // everything below needs a signed-in user
  const me = await currentUser(env, req); if (!me) return fail(401, 'signed_out');

  const full = () => db.prepare('SELECT * FROM users WHERE id = ?1').bind(me.id).first();
  const left = async () => (await db.prepare('SELECT COUNT(*) AS n FROM backup_codes WHERE uid = ?1 AND used = 0').bind(me.id).first()).n;
  // current password (and the second factor when it is on) before a security change
  const recheck = async u => {
    if (await limited(env, req, 'recheck', 20)) return fail(429, 'rate');
    if (!(await pwCheck(env, typeof body.old === 'string' ? body.old.slice(0, 200) : '', u.pw))) { await lockFail(db, u); return fail(401, 'cred_bad'); }
    if (u.mfa_on && !(await secondFactor(env, u, s(body.code, 20)))) return fail(401, 'code_bad');
    return null;
  };

  if (action === 'me') {
    const p = await db.prepare('SELECT data FROM progress WHERE uid = ?1').bind(me.id).first();
    let data = null; try { data = p ? JSON.parse(p.data) : null; } catch (e) { data = null; }
    return json({ user: pub(me), progress: data, backupLeft: me.mfa_on ? await left() : null });
  }
  if (action === 'profile') {
    const first = s(body.first, 50), last = s(body.last, 50), prof = s(body.prof, 20), l = L3(body.lang);
    if (!NAME_RE.test(first) || !NAME_RE.test(last)) return fail(400, 'name_bad');
    if (!PROFS.includes(prof)) return fail(400, 'prof_bad');
    await db.prepare('UPDATE users SET first = ?1, last = ?2, prof = ?3, lang = ?4 WHERE id = ?5').bind(first, last, prof, l, me.id).run();
    await db.prepare("UPDATE players SET nick = ?1 WHERE pid = ?2").bind((first + ' ' + last).slice(0, 60), 'u' + me.id).run();
    return json({ ok: true, user: pub({ ...me, first, last, prof, lang: l }) });
  }
  if (action === 'email') { // sends a link to the new address; nothing changes until it is opened
    const u = await full(); const e = await recheck(u); if (e) return e;
    const email = s(body.email, 254).toLowerCase(); if (!EMAIL_RE.test(email) || email === u.email) return fail(400, 'email_bad');
    if (await blocked(env, req, email)) return fail(403, 'blocked');
    if (!(await limited(env, { headers: new Headers({ 'CF-Connecting-IP': 'mail:' + email }) }, 'mail', 3)) && !(await db.prepare('SELECT id FROM users WHERE email = ?1').bind(email).first()))
      await mail(env, email, 'email', u.lang, { n: u.first, u: base(req) + '/#email=' + await newToken(db, u.id, 'email', 3600, email) });
    return json({ ok: true }); // the same answer when the address is taken: no enumeration
  }
  if (action === 'mfa-begin') { // a new secret for the authenticator app; inactive until mfa-enable
    if (await limited(env, req, 'mfab', 20)) return fail(429, 'rate');
    const u = await full(); if (u.mfa_on) return fail(400, 'mfa_already');
    const secret = rand(20);
    await db.prepare('UPDATE users SET mfa_enc = ?1, mfa_step = 0 WHERE id = ?2').bind(await enc(env, secret), u.id).run();
    const b = b32enc(secret);
    return json({ secret: b, uri: otpUri(u.email, b) });
  }
  if (action === 'mfa-enable') {
    if (await limited(env, req, 'mfa', 100)) return fail(429, 'rate');
    const u = await full(); if (u.mfa_on) return fail(400, 'mfa_already'); if (!u.mfa_enc) return fail(400, 'mfa_missing');
    const code = s(body.code, 20); if (!/^\d{6}$/.test(code) || !(await secondFactor(env, u, code))) return fail(401, 'code_bad');
    await db.prepare('UPDATE users SET mfa_on = 1, mfa_want = 0 WHERE id = ?1').bind(u.id).run();
    const backup = await newBackup(env, u.id);
    await db.prepare('DELETE FROM sessions WHERE uid = ?1 AND h != ?2').bind(u.id, me.sh).run();
    await mail(env, u.email, 'changed', u.lang, { n: u.first, w: what('mfa_on', u.lang), u: base(req) + '/#forgot' });
    await logEv(env, req, 'mfa-on', true, u.id, u.email);
    return json({ ok: true, backup, user: pub({ ...u, mfa_on: 1 }) });
  }
  if (action === 'mfa-skip') { if (me.mfa_req) return fail(403, 'mfa_required'); await db.prepare('UPDATE users SET mfa_want = 0 WHERE id = ?1').bind(me.id).run(); return json({ ok: true }); }
  if (action === 'mfa-disable') {
    const u = await full(); if (!u.mfa_on) return fail(400, 'mfa_missing');
    if (u.mfa_req) return fail(403, 'mfa_required');
    const e = await recheck(u); if (e) return e;
    await db.batch([db.prepare('UPDATE users SET mfa_on = 0, mfa_enc = NULL, mfa_step = 0 WHERE id = ?1').bind(u.id), db.prepare('DELETE FROM backup_codes WHERE uid = ?1').bind(u.id)]);
    await mail(env, u.email, 'changed', u.lang, { n: u.first, w: what('mfa_off', u.lang), u: base(req) + '/#forgot' });
    await logEv(env, req, 'mfa-off', true, u.id, u.email);
    return json({ ok: true, user: pub({ ...u, mfa_on: 0 }) });
  }
  if (action === 'logout-all') { await killSessions(db, me.id); return json({ ok: true }, 200, [setC(SESS, '', 0)]); }
  if (action === 'password') {
    const u = await full(); const e = await recheck(u); if (e) return e;
    const pe = await pwPolicy(body.password, u.email, u.first, u.last, !env.NO_BREACH_CHECK); if (pe) return fail(400, pe);
    await db.prepare('UPDATE users SET pw = ?1, must_pw = 0 WHERE id = ?2').bind(await pwHash(env, body.password), u.id).run();
    await killSessions(db, u.id);
    await mail(env, u.email, 'changed', u.lang, { n: u.first, w: what('pw', u.lang), u: base(req) + '/#forgot' });
    await logEv(env, req, 'password', true, u.id, u.email);
    return json({ ok: true }, 200, [await startSession(env, req, u.id)]);
  }
  if (action === 'backup') { // new backup codes, needs a fresh authenticator code
    const u = await full(); if (!u.mfa_on) return fail(400, 'mfa_missing');
    if (!/^\d{6}$/.test(s(body.code, 20)) || !(await secondFactor(env, u, s(body.code, 20)))) return fail(401, 'code_bad');
    return json({ backup: await newBackup(env, u.id) });
  }
  return fail(404, 'not_found');
}

export { json, fail, cookie };

/* ---------- admin helpers (used by the admin API behind Cloudflare Access) ---------- */
// a temporary password: shown to the admin once, stored only as a hash, must be changed at the next sign-in
export function tempPassword() {
  const A = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ', D = '23456789', r = rand(20);
  const g = i => A[r[i] % A.length] + A[r[i + 1] % A.length] + D[r[i + 2] % D.length] + A[r[i + 3] % A.length] + D[r[i + 4] % D.length];
  return g(0) + '-' + g(5) + '-' + g(10) + '-' + g(15);
}
export async function adminSetTemp(env, uid) {
  const t = tempPassword(), db = env.DB;
  await db.batch([db.prepare('UPDATE users SET pw = ?1, must_pw = 1, fails = 0, lock_until = 0 WHERE id = ?2').bind(await pwHash(env, t), uid),
    db.prepare('DELETE FROM sessions WHERE uid = ?1').bind(uid), db.prepare("DELETE FROM tokens WHERE uid = ?1 AND kind = 'reset'").bind(uid)]);
  return t;
}
// e-mails a link to set a password: 'invite' for new accounts (72 h), 'reset' otherwise (1 h)
export async function adminSendLink(env, req, uid, kind) {
  const u = await env.DB.prepare('SELECT * FROM users WHERE id = ?1').bind(uid).first(); if (!u) return false;
  const t = await newToken(env.DB, uid, 'reset', kind === 'invite' ? 72 * 3600 : 3600);
  return mail(env, u.email, kind === 'invite' ? 'invite' : 'reset', u.lang, { n: u.first, u: base(req) + '/#reset=' + t });
}
