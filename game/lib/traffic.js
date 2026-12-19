// Cookieless visitor analytics on D1 (the same file is used by netops and packetbaba.com).
// A page sends {p: path, r: referrer, l: language} to the site's hit endpoint; recordHit stores one row.
// Privacy: no cookie, no IP stored. A visitor is a daily hash sha256(salt|day|ip|user-agent), so it cannot be
// reversed, and the same person gets a new id every day. Rows older than 400 days are deleted.
const TZ = 14400; // days and hours are counted in Baku time (UTC+4)
const BOT = /bot\b|bot\/|crawl|spider|slurp|preview|fetch|monitor|curl|wget|python|java\/|httpclient|okhttp|go-http|axios|node-fetch|headless|phantom|selenium|puppeteer|playwright|lighthouse|pagespeed|facebookexternalhit|embedly|whatsapp|telegram|discord|skype|slack|vkshare|yandex|baidu|semrush|ahrefs|mj12|dotbot|petal|bytespider|gptbot|claudebot|claude-user|claude-searchbot|perplexity|uptime|pingdom|statuscake/i;
let READY = false;

export async function ensureHits(db) {
  if (READY) return;
  await db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS hits (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, path TEXT NOT NULL, vid TEXT NOT NULL,
      first INTEGER NOT NULL DEFAULT 0, ref TEXT, country TEXT, dev TEXT, br TEXT, os TEXT, lang TEXT)`),
    db.prepare('CREATE INDEX IF NOT EXISTS hits_ts ON hits(ts)'),
    db.prepare('CREATE INDEX IF NOT EXISTS hits_vid ON hits(vid, ts)')]);
  READY = true;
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
  if (!ua || ua.length < 20 || BOT.test(ua)) return false;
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
  await ensureHits(db);
  const seen = await db.prepare('SELECT COUNT(*) AS n, SUM(ts > ?2) AS h FROM hits WHERE vid = ?1').bind(vid, t - 3600).first();
  if (seen && seen.h > 300) return false; // one visitor cannot flood the table
  const country = (request.cf && request.cf.country) || request.headers.get('CF-IPCountry') || null;
  await db.prepare('INSERT INTO hits (ts, path, vid, first, ref, country, dev, br, os, lang) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)')
    .bind(t, path, vid, seen && seen.n ? 0 : 1, seen && seen.n ? null : ref, country && country !== 'XX' ? String(country).slice(0, 2) : null, dev(ua), br(ua), os(ua), lang).run();
  if (Math.random() < 0.01) await db.prepare('DELETE FROM hits WHERE ts < ?1').bind(t - 400 * 86400).run();
  return true;
}

// report for the last `days` days (and the same span before it, for the change figures)
export async function trafficReport(db, days) {
  await ensureHits(db);
  const P = [1, 7, 30, 90, 365].includes(days) ? days : 30, t = Math.floor(Date.now() / 1000), from = t - P * 86400;
  const all = async (sql, ...v) => (await db.prepare(sql).bind(...v).all()).results || [];
  const one = async (sql, ...v) => (await db.prepare(sql).bind(...v).first()) || {};
  const D = `date(ts + ${TZ}, 'unixepoch')`;
  const grp = (col, lim) => all(`SELECT COALESCE(${col}, '') AS k, COUNT(DISTINCT vid) AS v, COUNT(*) AS n FROM hits WHERE ts > ?1 GROUP BY k ORDER BY v DESC, n DESC LIMIT ${lim}`, from);
  const [tot, prev, now, today, days_, pages, refs, countries, devs, brs, oss, langs, hours] = await Promise.all([
    one('SELECT COUNT(*) AS views, COUNT(DISTINCT vid) AS visitors, SUM(first) AS visits FROM hits WHERE ts > ?1', from),
    one('SELECT COUNT(*) AS views, COUNT(DISTINCT vid) AS visitors, SUM(first) AS visits FROM hits WHERE ts > ?1 AND ts <= ?2', from - P * 86400, from),
    one('SELECT COUNT(DISTINCT vid) AS v FROM hits WHERE ts > ?1', t - 300),
    one(`SELECT COUNT(*) AS views, COUNT(DISTINCT vid) AS visitors FROM hits WHERE ${D} = date(?1 + ${TZ}, 'unixepoch')`, t),
    all(`SELECT ${D} AS d, COUNT(*) AS n, COUNT(DISTINCT vid) AS v FROM hits WHERE ts > ?1 GROUP BY d ORDER BY d`, from),
    all(`SELECT path AS k, COUNT(*) AS n, COUNT(DISTINCT vid) AS v, SUM(first) AS e FROM hits WHERE ts > ?1 GROUP BY path ORDER BY n DESC LIMIT 200`, from),
    all(`SELECT COALESCE(ref, '') AS k, COUNT(*) AS v FROM hits WHERE ts > ?1 AND first = 1 GROUP BY k ORDER BY v DESC LIMIT 30`, from),
    grp('country', 40), grp('dev', 5), grp('br', 10), grp('os', 10), grp('lang', 20),
    all(`SELECT CAST(strftime('%H', ts + ${TZ}, 'unixepoch') AS INTEGER) AS h, COUNT(*) AS n, COUNT(DISTINCT vid) AS v FROM hits WHERE ts > ?1 GROUP BY h`, from)]);
  return { days: P, tot, prev, online: now.v || 0, today, daily: days_, pages, refs, countries, devs, brs, oss, langs, hours };
}
