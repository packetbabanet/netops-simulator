// Cookieless visitor analytics on D1 (the same file is used by netops and packetbaba.com).
// A page sends {p: path, r: referrer, l: language} to the site's hit endpoint; recordHit stores one row.
// Privacy: no cookie, no IP stored. A visitor is a daily hash sha256(salt|day|ip|user-agent), so it cannot be
// reversed, and the same person gets a new id every day. Rows older than 400 days are deleted.
// Bots are stored too, but flagged (bot = 1 bot, 2 suspect, 0 real; bot_reason; the network's ASN number only), so the
// panels can show real visitors, bots and suspects separately. See classify() for the signals.
const TZ = 14400; // days and hours are counted in Baku time (UTC+4)
const BOT = /bot\b|bot\/|crawl|spider|slurp|preview|fetch|monitor|curl|wget|python|java\/|httpclient|okhttp|go-http|axios|node-fetch|headless|phantom|selenium|puppeteer|playwright|lighthouse|pagespeed|facebookexternalhit|embedly|whatsapp|telegram|discord|skype|slack|vkshare|yandex|baidu|semrush|ahrefs|mj12|dotbot|petal|bytespider|gptbot|claudebot|claude-user|claude-searchbot|perplexity|uptime|pingdom|statuscake/i;
let READY = false;
const NEW_COLS = [['bot', 'INTEGER'], ['bot_reason', 'TEXT'], ['asn', 'INTEGER']];

// -> true when the table has the bot columns. Tried again on the next request until it does.
export async function ensureHits(db) {
  if (READY) return true;
  await db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS hits (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, path TEXT NOT NULL, vid TEXT NOT NULL,
      first INTEGER NOT NULL DEFAULT 0, ref TEXT, country TEXT, dev TEXT, br TEXT, os TEXT, lang TEXT, bot INTEGER, bot_reason TEXT, asn INTEGER)`),
    db.prepare('CREATE INDEX IF NOT EXISTS hits_ts ON hits(ts)'),
    db.prepare('CREATE INDEX IF NOT EXISTS hits_vid ON hits(vid, ts)')]);
  // tables made before the bot columns: add them once (rows from before stay NULL = "old data")
  const names = async () => ((await db.prepare('PRAGMA table_info(hits)').all()).results || []).map(c => c.name);
  let cols = await names();
  const miss = NEW_COLS.filter(([c]) => !cols.includes(c));
  for (const [c, t] of miss) {
    try { await db.prepare(`ALTER TABLE hits ADD COLUMN ${c} ${t}`).run(); } catch (e) { /* a parallel request added it, or D1 failed: checked below */ }
  }
  if (miss.length) cols = await names();
  READY = NEW_COLS.every(([c]) => cols.includes(c));
  return READY;
}

// Data-centre / cloud networks: a person browsing from these is rare, scripts and scrapers are common.
// Not on the list on purpose: Cloudflare, Akamai, Fastly (iCloud Private Relay, WARP) and VPN hosts such as M247.
// DC_BIG: the hyperscalers also carry real people (Prisma Access, Azure Virtual Desktop / Windows 365, corporate VPNs),
// so they count only together with another signal ('dc-big').
const DC_BIG = new Set([
  16509, 14618, // Amazon AWS
  396982, 15169, // Google Cloud
  8075, // Microsoft Azure
  31898, // Oracle Cloud
]);
const DC_ASN = new Set([
  45090, 132203, 132591, // Tencent
  37963, 45102, // Alibaba / Aliyun
  136907, 55990, // Huawei Cloud
  38365, 55967, // Baidu
  135377, // UCloud
  14061, // DigitalOcean
  16276, // OVH
  24940, 213230, // Hetzner
  63949, // Linode (Akamai Cloud)
  20473, // Vultr
  51167, // Contabo
  12876, // Scaleway
  60781, // Leaseweb
]);
const DC_ORG = /alibaba|aliyun|tencent|huawei cloud|digitalocean|\bovh|hetzner|vultr|choopa|contabo|scaleway|leaseweb|ucloud/i;
const DC_BIG_ORG = /amazon|google cloud|microsoft|oracle/i;
const STRONG = new Set(['ua', 'cf', 'dc', 'lang', 'wd', 'scr']); // any one of these = bot

// -> { bot: 0 | 1 | 2, why: 'ua+dc' | null, asn }. 1 = bot: one strong signal, or both weak ones (dc-big + noint).
// 2 = suspect: only 'noint' (could be a reader who did not move; shown apart, not in real totals). 0 = real
// ('dc-big' alone stays real, the reason is kept for tuning). Server signals: user agent, Cloudflare's bot score (if the plan has it),
// the network (ASN), Accept-Language. Client signals from the beacon (only when present: older pages do not send them):
// w = navigator.webdriver, z = screen size is 0, i = 0 when no scroll / pointer / key / touch happened before it was sent.
export function classify(request, body) {
  const ua = request.headers.get('User-Agent') || '', cf = request.cf || {}, why = [];
  const asn = Number.isInteger(cf.asn) && cf.asn > 0 ? cf.asn : null;
  const bm = cf.botManagement;
  if (BOT.test(ua) || (bm && bm.verifiedBot)) why.push('ua');
  else if (bm && typeof bm.score === 'number' && bm.score >= 1 && bm.score < 30) why.push('cf');
  const org = typeof cf.asOrganization === 'string' ? cf.asOrganization : '';
  if (asn ? DC_ASN.has(asn) || (!DC_BIG.has(asn) && DC_ORG.test(org)) : DC_ORG.test(org)) why.push('dc');
  else if (asn ? DC_BIG.has(asn) || DC_BIG_ORG.test(org) : DC_BIG_ORG.test(org)) why.push('dc-big');
  if (!/^\s*[a-z]{2}/i.test(request.headers.get('Accept-Language') || '')) why.push('lang');
  if (body && body.w === 1) why.push('wd');
  if (body && body.z === 1) why.push('scr');
  if (body && body.i === 0) why.push('noint');
  const strong = why.some(x => STRONG.has(x)), weak = why.length - why.filter(x => STRONG.has(x)).length;
  return { bot: strong || weak >= 2 ? 1 : why.includes('noint') ? 2 : 0, why: why.length ? why.join('+') : null, asn };
}

async function hash(s) {
  const b = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(b)].slice(0, 10).map(x => x.toString(16).padStart(2, '0')).join('');
}
const dev = ua => /iPad|Tablet|PlayBook|Silk|(Android(?!.*Mobile))/i.test(ua) ? 'tablet' : /Mobi|iPhone|iPod|Android|IEMobile|Opera Mini/i.test(ua) ? 'mobile' : 'desktop';
const br = ua => /Edg\//.test(ua) ? 'Edge' : /OPR\/|Opera/.test(ua) ? 'Opera' : /SamsungBrowser/.test(ua) ? 'Samsung' : /YaBrowser/.test(ua) ? 'Yandex'
  : /Firefox\/|FxiOS/.test(ua) ? 'Firefox' : /Chrome\/|CriOS/.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'Other';
const os = ua => /Windows/.test(ua) ? 'Windows' : /iPhone|iPad|iPod/.test(ua) ? 'iOS' : /Android/.test(ua) ? 'Android' : /Mac OS X|Macintosh/.test(ua) ? 'macOS'
  : /CrOS/.test(ua) ? 'ChromeOS' : /Linux/.test(ua) ? 'Linux' : 'Other';

// path: what the page reports (no query string, no fragment); site: the site's own host (its referrers are not counted)
export async function recordHit(db, request, body, salt) {
  const ua = request.headers.get('User-Agent') || '';
  if (!ua || ua.length < 20) return false;
  let path = typeof body.p === 'string' ? body.p : '';
  path = path.split(/[?#]/)[0].slice(0, 120);
  if (!/^\/[\w\-./~%@:+]*$/.test(path)) return false;
  const host = new URL(request.url).hostname;
  let ref = null;
  if (typeof body.r === 'string' && body.r) {
    try { const u = new URL(body.r); if (/^https?:$/.test(u.protocol) && u.hostname !== host) ref = u.hostname.replace(/^www\./, '').slice(0, 80); } catch (e) { /* not a URL */ }
  }
  const lang = typeof body.l === 'string' && /^[a-z]{2}/i.test(body.l) ? body.l.slice(0, 2).toLowerCase() : null;
  const ip = request.headers.get('CF-Connecting-IP') || '';
  const t = Math.floor(Date.now() / 1000), day = new Date((t + TZ) * 1000).toISOString().slice(0, 10);
  const vid = await hash((salt || 'hits') + '|' + day + '|' + ip + '|' + ua);
  const full = await ensureHits(db);
  const seen = await db.prepare('SELECT COUNT(*) AS n, SUM(ts > ?2) AS h FROM hits WHERE vid = ?1').bind(vid, t - 3600).first();
  if (seen && seen.h > 300) return false; // one visitor cannot flood the table
  const country = (request.cf && request.cf.country) || request.headers.get('CF-IPCountry') || null;
  const c = classify(request, body);
  const v = [t, path, vid, seen && seen.n ? 0 : 1, seen && seen.n ? null : ref, country && country !== 'XX' ? String(country).slice(0, 2) : null, dev(ua), br(ua), os(ua), lang];
  if (full) await db.prepare('INSERT INTO hits (ts, path, vid, first, ref, country, dev, br, os, lang, bot, bot_reason, asn) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)')
    .bind(...v, c.bot, c.why, c.asn).run();
  else await db.prepare('INSERT INTO hits (ts, path, vid, first, ref, country, dev, br, os, lang) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)').bind(...v).run(); // columns not there yet
  if (Math.random() < 0.01) await db.prepare('DELETE FROM hits WHERE ts < ?1').bind(t - 400 * 86400).run();
  return true;
}

// Bot and suspect visitors (daily ids) in the window, for the report. cls 'bot': no view looked human and at least one
// is bot = 1; cls 'sus': only suspect views (bot = 2). A visitor with any old row (bot IS NULL) next to new ones is
// unknown, so real. Old-only visitors are *guessed*, for display, never rewritten: one direct view from CN/HK/SG with
// Chrome on Windows -> bot, reason 'old' ("probable bot, old data").
const botVids = lo => `bv AS (SELECT vid, CASE WHEN SUM(bot IS NULL) > 0 OR SUM(bot = 1) > 0 THEN 'bot' ELSE 'sus' END AS cls,
  CASE WHEN SUM(bot IS NULL) > 0 THEN 'old' ELSE COALESCE(MAX(CASE WHEN bot = 1 THEN bot_reason END), MAX(bot_reason)) END AS why, MAX(country) AS country
  FROM hits WHERE ts > ${lo} GROUP BY vid HAVING (SUM(bot IS NULL) = 0 AND SUM(bot = 0) = 0)
  OR (SUM(bot IS NOT NULL) = 0 AND COUNT(*) = 1 AND MAX(country) IN ('CN', 'HK', 'SG') AND MAX(br) = 'Chrome' AND MAX(os) = 'Windows' AND MAX(ref) IS NULL))`;

// report for the last `days` days (and the same span before it, for the change figures).
// Headline figures count real visitors only; withBots = true counts everyone. `bots` is always the bots-only part and
// `suspect` the suspects-only part.
export async function trafficReport(db, days, withBots) {
  await ensureHits(db);
  const P = [1, 7, 30, 90, 365].includes(days) ? days : 30, t = Math.floor(Date.now() / 1000), from = t - P * 86400;
  const W = `WITH ${botVids(Math.min(from - P * 86400, t - 2 * 86400))} `; // covers the previous span and "today"
  const F = withBots ? '' : ' AND vid NOT IN (SELECT vid FROM bv)', B = " AND vid IN (SELECT vid FROM bv WHERE cls = 'bot')", S = " AND vid IN (SELECT vid FROM bv WHERE cls = 'sus')";
  const all = async (sql, ...v) => (await db.prepare(W + sql).bind(...v).all()).results || [];
  const one = async (sql, ...v) => (await db.prepare(W + sql).bind(...v).first()) || {};
  const D = `date(ts + ${TZ}, 'unixepoch')`;
  const grp = (col, lim) => all(`SELECT COALESCE(${col}, '') AS k, COUNT(DISTINCT vid) AS v, COUNT(*) AS n FROM hits WHERE ts > ?1${F} GROUP BY k ORDER BY v DESC, n DESC LIMIT ${lim}`, from);
  const [tot, prev, now, today, days_, pages, refs, countries, devs, brs, oss, langs, hours, btot, bdaily, breasons, bcountries, stot, sdaily] = await Promise.all([
    one(`SELECT COUNT(*) AS views, COUNT(DISTINCT vid) AS visitors, SUM(first) AS visits FROM hits WHERE ts > ?1${F}`, from),
    one(`SELECT COUNT(*) AS views, COUNT(DISTINCT vid) AS visitors, SUM(first) AS visits FROM hits WHERE ts > ?1 AND ts <= ?2${F}`, from - P * 86400, from),
    one(`SELECT COUNT(DISTINCT vid) AS v FROM hits WHERE ts > ?1${F}`, t - 300),
    one(`SELECT COUNT(*) AS views, COUNT(DISTINCT vid) AS visitors FROM hits WHERE ${D} = date(?1 + ${TZ}, 'unixepoch')${F}`, t),
    all(`SELECT ${D} AS d, COUNT(*) AS n, COUNT(DISTINCT vid) AS v FROM hits WHERE ts > ?1${F} GROUP BY d ORDER BY d`, from),
    all(`SELECT path AS k, COUNT(*) AS n, COUNT(DISTINCT vid) AS v, SUM(first) AS e FROM hits WHERE ts > ?1${F} GROUP BY path ORDER BY n DESC LIMIT 200`, from),
    all(`SELECT COALESCE(ref, '') AS k, COUNT(*) AS v FROM hits WHERE ts > ?1 AND first = 1${F} GROUP BY k ORDER BY v DESC LIMIT 30`, from),
    grp('country', 40), grp('dev', 5), grp('br', 10), grp('os', 10), grp('lang', 20),
    all(`SELECT CAST(strftime('%H', ts + ${TZ}, 'unixepoch') AS INTEGER) AS h, COUNT(*) AS n, COUNT(DISTINCT vid) AS v FROM hits WHERE ts > ?1${F} GROUP BY h`, from),
    one(`SELECT COUNT(*) AS views, COUNT(DISTINCT vid) AS visitors FROM hits WHERE ts > ?1${B}`, from),
    all(`SELECT ${D} AS d, COUNT(*) AS n, COUNT(DISTINCT vid) AS v FROM hits WHERE ts > ?1${B} GROUP BY d ORDER BY d`, from),
    all(`SELECT COALESCE(why, '') AS k, COUNT(*) AS v FROM bv WHERE cls = 'bot' AND vid IN (SELECT vid FROM hits WHERE ts > ?1) GROUP BY k ORDER BY v DESC LIMIT 20`, from),
    all(`SELECT COALESCE(country, '') AS k, COUNT(*) AS v FROM bv WHERE cls = 'bot' AND vid IN (SELECT vid FROM hits WHERE ts > ?1) GROUP BY k ORDER BY v DESC LIMIT 20`, from),
    one(`SELECT COUNT(*) AS views, COUNT(DISTINCT vid) AS visitors FROM hits WHERE ts > ?1${S}`, from),
    all(`SELECT ${D} AS d, COUNT(*) AS n, COUNT(DISTINCT vid) AS v FROM hits WHERE ts > ?1${S} GROUP BY d ORDER BY d`, from)]);
  return { days: P, withBots: !!withBots, tot, prev, online: now.v || 0, today, daily: days_, pages, refs, countries, devs, brs, oss, langs, hours,
    bots: { tot: btot, daily: bdaily, reasons: breasons, countries: bcountries }, suspect: { tot: stot, daily: sdaily } };
}
