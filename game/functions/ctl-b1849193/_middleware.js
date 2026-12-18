// Every request under /ctl-b1849193 (admin page, its scripts and its /api) passes through here.
// Cloudflare Access does the GitHub login + 2FA in front of the site; this check verifies Access's signed token
// again, so the panel stays closed even if the Access application is removed or misconfigured.
const BASE = '/ctl-b1849193';
// Needed: env.CF_ACCESS_TEAM (team name), env.CF_ACCESS_AUD (Application Audience tag(s), comma list, secret), env.ADMIN_EMAILS (comma list, secret).
// Local development only: env.DEV_NO_AUTH = "1" works on localhost / 127.0.0.1 and nowhere else.
// Roles: owner = ADMIN_EMAILS (cannot be changed from the panel); admin / moderator = rows of the staff table, managed in the panel.

let CERTS = null, CERTS_AT = 0;

const deny = (why) => new Response('403 Forbidden', { status: 403, headers: { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store', 'X-Deny': why } });
const b64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), c => c.charCodeAt(0));

async function certs(team) {
  if (CERTS && Date.now() - CERTS_AT < 3600e3) return CERTS;
  const r = await fetch(`https://${team}.cloudflareaccess.com/cdn-cgi/access/certs`);
  if (!r.ok) throw new Error('certs ' + r.status);
  CERTS = (await r.json()).keys || []; CERTS_AT = Date.now();
  return CERTS;
}

async function verify(token, env) {
  const [h, p, s] = token.split('.');
  if (!h || !p || !s) return null;
  const head = JSON.parse(new TextDecoder().decode(b64u(h)));
  if (head.alg !== 'RS256') return null;
  let jwk = (await certs(env.CF_ACCESS_TEAM)).find(k => k.kid === head.kid);
  if (!jwk) { CERTS = null; jwk = (await certs(env.CF_ACCESS_TEAM)).find(k => k.kid === head.kid); }
  if (!jwk) return null;
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64u(s), new TextEncoder().encode(h + '.' + p));
  if (!ok) return null;
  const c = JSON.parse(new TextDecoder().decode(b64u(p)));
  const t = Date.now() / 1000;
  const aud = Array.isArray(c.aud) ? c.aud : [c.aud];
  const want = String(env.CF_ACCESS_AUD).split(',').map(x => x.trim()).filter(Boolean);
  if (!aud.some(a => want.includes(a))) return null;
  if (c.iss !== `https://${env.CF_ACCESS_TEAM}.cloudflareaccess.com`) return null;
  if (!(c.exp > t) || (c.nbf && c.nbf > t + 60)) return null;
  return c;
}

export async function onRequest(ctx) {
  const { request, env } = ctx;
  const url = new URL(request.url);
  let who = null, exp = 0, role = null;
  const local = env.DEV_NO_AUTH === '1' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1');
  if (local) { who = (request.headers.get('X-Dev-As') || 'dev@localhost').toLowerCase(); role = who === 'dev@localhost' ? 'owner' : null; }
  else {
    if (!env.CF_ACCESS_TEAM || !env.CF_ACCESS_AUD || !env.ADMIN_EMAILS) return deny('not configured');
    const cookie = (request.headers.get('Cookie') || '').match(/(?:^|;\s*)CF_Authorization=([^;]+)/);
    const token = request.headers.get('Cf-Access-Jwt-Assertion') || (cookie && cookie[1]);
    if (!token) return deny('no token');
    let c = null; try { c = await verify(token, env); } catch (e) { return deny('verify error'); }
    const allow = env.ADMIN_EMAILS.split(',').map(x => x.trim().toLowerCase()).filter(Boolean);
    const email = c && String(c.email || '').toLowerCase();
    if (!c || !email) return deny('not allowed');
    who = email; exp = Number(c.exp) || 0;
    if (allow.includes(email)) role = 'owner';
  }
  if (!role && env.DB) {
    try { const r = await env.DB.prepare('SELECT role FROM staff WHERE email = ?1').bind(who).first(); if (r && (r.role === 'admin' || r.role === 'moderator')) role = r.role; }
    catch (e) { /* no staff table yet: only the owner gets in */ }
  }
  if (!role) return deny('not allowed');
  // state-changing API calls must come from the panel itself
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    const o = request.headers.get('Origin');
    let oh = ''; try { oh = new URL(o).host; } catch (e) { /* "null" or missing */ }
    if (request.headers.get('X-Ops') !== '1' || oh !== url.host) return deny('csrf');
  }
  if (url.pathname === BASE) return Response.redirect(url.origin + BASE + '/', 302);
  ctx.data.who = who; ctx.data.exp = exp; ctx.data.role = role;
  const res = await ctx.next();
  const r = new Response(res.body, res);
  r.headers.set('Cache-Control', 'no-store');
  r.headers.set('X-Robots-Tag', 'noindex, nofollow');
  return r;
}
