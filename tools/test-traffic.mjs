// Checks the visitor/bot classifier and the bot-aware report in game/lib/traffic.js.
// Runs on Node's built-in SQLite behind a tiny D1-like shim (no network, no Cloudflare).
// Usage: node tools/test-traffic.mjs [path/to/traffic.js]   (default: game/lib/traffic.js; same test as packetbaba.com scripts/test-traffic.mjs)
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';
import assert from 'node:assert/strict';
import path from 'node:path';

const file = path.resolve(process.argv[2] || new URL('../game/lib/traffic.js', import.meta.url).pathname.replace(/^\/(\w:)/, '$1'));
const { classify, recordHit, trafficReport } = await import(pathToFileURL(file).href);
const fresh = () => import(pathToFileURL(file).href + '?fresh=' + Math.random()); // a new module = a new isolate (READY = false)

// --- D1 shim ---
function d1() {
  const s = new DatabaseSync(':memory:');
  const stmt = (sql, v = []) => ({
    bind: (...x) => stmt(sql, x),
    first: async () => s.prepare(sql).get(...v) ?? null,
    all: async () => ({ results: s.prepare(sql).all(...v) }),
    run: async () => s.prepare(sql).run(...v),
  });
  return { raw: s, prepare: (sql) => stmt(sql), batch: async (a) => { for (const x of a) await x.run(); } };
}
const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const req = ({ ua = CHROME, al = 'en-US,en;q=0.9', cf = {}, ip = '203.0.113.5' } = {}) => ({
  url: 'https://packetbaba.com/api/hit',
  headers: new Map(Object.entries({ 'User-Agent': ua, 'Accept-Language': al, 'CF-Connecting-IP': ip }).filter(([, x]) => x != null)),
  cf,
});

let n = 0;
const check = (name, r, body, bot, why) => { const c = classify(r, body); assert.equal(c.bot, bot, name); if (why !== undefined) assert.equal(c.why, why, name); n++; };

// --- classifier ---
check('human, residential, interacted', req({ cf: { asn: 29049, asOrganization: 'Delta Telecom' } }), { i: 1, w: 0, z: 0 }, 0, null);
check('old page without client signals', req({ cf: { asn: 29049 } }), {}, 0, null);
check('Tencent cloud by ASN', req({ cf: { asn: 45090, country: 'CN' } }), { i: 1 }, 1, 'dc');
check('Alibaba by org name only', req({ cf: { asn: 99999, asOrganization: 'Hangzhou Alibaba Advertising Co.,Ltd.' } }), { i: 1 }, 1, 'dc');
check('AWS alone is real (Prisma Access, corporate egress)', req({ cf: { asn: 16509 } }), { i: 1 }, 0, 'dc-big');
check('Azure alone is real (AVD / Windows 365)', req({ cf: { asn: 8075 } }), { i: 1 }, 0, 'dc-big');
check('Google Cloud by org name only', req({ cf: { asn: 99998, asOrganization: 'Google Cloud' } }), { i: 1 }, 0, 'dc-big');
check('big cloud + no interaction = bot', req({ cf: { asn: 396982 } }), { i: 0 }, 1, 'dc-big+noint');
check('big cloud + no Accept-Language = bot', req({ cf: { asn: 14618 }, al: null }), { i: 1 }, 1, 'dc-big+lang');
check('Hetzner', req({ cf: { asn: 24940 } }), { i: 1 }, 1, 'dc');
check('Cloudflare WARP / Private Relay is not a data centre', req({ cf: { asn: 13335, asOrganization: 'Cloudflare, Inc.' } }), { i: 1 }, 0);
check('Googlebot UA', req({ ua: 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)' }), {}, 1, 'ua');
check('HeadlessChrome UA', req({ ua: CHROME.replace('Chrome/', 'HeadlessChrome/') }), { i: 1 }, 1, 'ua');
check('no Accept-Language', req({ al: null }), { i: 1 }, 1, 'lang');
check('odd Accept-Language', req({ al: '*' }), { i: 1 }, 1, 'lang');
check('webdriver', req(), { i: 1, w: 1 }, 1, 'wd');
check('zero screen', req(), { i: 1, z: 1 }, 1, 'scr');
check('no interaction alone = suspect', req(), { i: 0 }, 2, 'noint');
check('several reasons', req({ cf: { asn: 37963 }, al: null }), { i: 0 }, 1, 'dc+lang+noint');
check('CF bot score low', req({ cf: { botManagement: { score: 5 } } }), { i: 1 }, 1, 'cf');
check('CF bot score 0 = not scored', req({ cf: { botManagement: { score: 0 } } }), { i: 1 }, 0);
check('CF verified bot', req({ cf: { botManagement: { score: 90, verifiedBot: true } } }), { i: 1 }, 1, 'ua');
check('strings are not flags', req(), { i: '0', w: 'true' }, 0);

// --- ALTER fails (transient D1 error): the hit is still stored, without the new columns, and it is tried again ---
{
  const m = await fresh(), db = d1(), real = db.prepare;
  db.raw.exec(`CREATE TABLE hits (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, path TEXT NOT NULL, vid TEXT NOT NULL,
    first INTEGER NOT NULL DEFAULT 0, ref TEXT, country TEXT, dev TEXT, br TEXT, os TEXT, lang TEXT)`);
  db.prepare = (sql) => (/^ALTER/.test(sql) ? { run: async () => { throw new Error('D1_ERROR: transient'); } } : real(sql));
  assert.equal(await m.ensureHits(db), false, 'not ready while columns are missing'); n++;
  assert.equal(await m.recordHit(db, req(), { p: '/en/', i: 1 }, 'salt'), true, 'hit stored without the new columns'); n++;
  assert.equal(db.raw.prepare('SELECT COUNT(*) AS c FROM hits').get().c, 1); n++;
  db.prepare = real;
  assert.equal(await m.recordHit(db, req({ ip: '192.0.2.9' }), { p: '/en/', i: 1 }, 'salt'), true); n++;
  assert.equal(db.raw.prepare('SELECT COUNT(*) AS c FROM hits WHERE bot = 0').get().c, 1, 'columns added on the next request'); n++;
  assert.equal(await m.ensureHits(db), true); n++;
}

// --- storage + report ---
const db = d1();
// a table from before the bot columns, with old rows: CN single view (guessed bot), AZ, CN with 2 pages, and a
// deploy-day visitor with an old human-looking row followed by a new bot row (must stay real: old = unknown)
db.raw.exec(`CREATE TABLE hits (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, path TEXT NOT NULL, vid TEXT NOT NULL,
  first INTEGER NOT NULL DEFAULT 0, ref TEXT, country TEXT, dev TEXT, br TEXT, os TEXT, lang TEXT)`);
const t0 = Math.floor(Date.now() / 1000) - 3600;
const old = db.raw.prepare('INSERT INTO hits (ts, path, vid, first, ref, country, dev, br, os, lang) VALUES (?,?,?,?,?,?,?,?,?,?)');
old.run(t0, '/en/', 'oldcn', 1, null, 'CN', 'desktop', 'Chrome', 'Windows', 'zh');
old.run(t0, '/en/', 'oldaz', 1, null, 'AZ', 'desktop', 'Chrome', 'Windows', 'az');
old.run(t0, '/en/', 'oldcn2', 1, null, 'CN', 'desktop', 'Chrome', 'Windows', 'zh');
old.run(t0 + 5, '/en/labs/', 'oldcn2', 0, null, 'CN', 'desktop', 'Chrome', 'Windows', 'zh');

const hit = (r, body) => recordHit(db, r, { p: '/en/', l: 'en', ...body }, 'salt');
assert.equal(await hit(req({ ua: 'curl' }), {}), false, 'too-short UA still dropped'); n++;
await hit(req({ ip: '198.51.100.1', cf: { asn: 29049, country: 'AZ' } }), { i: 1 });                  // real
await hit(req({ ip: '198.51.100.2', cf: { asn: 45090, country: 'CN' } }), { i: 1 });                  // dc bot
await hit(req({ ip: '198.51.100.3', ua: 'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)', cf: { country: 'US' } }), {}); // ua bot
await hit(req({ ip: '198.51.100.4', cf: { country: 'DE' } }), { i: 0 });                              // suspect ...
await hit(req({ ip: '198.51.100.4', cf: { country: 'DE' } }), { i: 1, p: '/en/labs/' });              // ... then interacted: real
await hit(req({ ip: '198.51.100.5', cf: { asn: 16509, country: 'US' } }), { i: 1 });                  // Prisma Access user: real
await hit(req({ ip: '198.51.100.6', cf: { country: 'GB' } }), { i: 0 });                              // idle reader: suspect
// deploy day: the same visitor id as an old human-looking row, then a new bot row
const dv = (await db.prepare("SELECT vid FROM hits WHERE asn = 45090").first()).vid;
old.run(t0, '/en/', dv, 1, 'google.com', 'CN', 'desktop', 'Chrome', 'Windows', 'zh');

const cols = db.raw.prepare('PRAGMA table_info(hits)').all().map((c) => c.name);
assert.ok(['bot', 'bot_reason', 'asn'].every((c) => cols.includes(c)), 'columns added at runtime'); n++;
assert.equal(db.raw.prepare("SELECT COUNT(*) AS c FROM hits WHERE asn = 45090").get().c, 1, 'ASN number stored'); n++;
assert.equal(db.raw.prepare("SELECT COUNT(*) AS c FROM hits WHERE bot IS NULL").get().c, 5, 'old rows not rewritten'); n++;

const real = await trafficReport(db, 30, false), every = await trafficReport(db, 30, true);
// real: oldaz, oldcn2 (2 pages), AZ new, DE (interacted once), AWS user, deploy-day Tencent visitor (old row = unknown)
assert.equal(real.tot.visitors, 6, 'real visitors'); n++;
assert.equal(every.tot.visitors, 9, 'everyone with bots and suspects'); n++;
assert.equal(real.bots.tot.visitors, 2, 'bot visitors: old CN guess, bingbot'); n++;
assert.deepEqual(Object.fromEntries(real.bots.reasons.map((x) => [x.k, x.v])), { old: 1, ua: 1 }, 'bot reasons'); n++;
assert.equal(real.suspect.tot.visitors, 1, 'suspects: the idle GB reader only'); n++;
assert.ok(!real.countries.some((x) => x.k === 'GB'), 'suspect kept out of headline'); n++;
assert.ok(real.countries.some((x) => x.k === 'US'), 'big-cloud user counted as real'); n++;
assert.equal(real.withBots, false); assert.equal(every.withBots, true); n++;

console.log('traffic.js OK:', n, 'checks,', path.relative(process.cwd(), file));
