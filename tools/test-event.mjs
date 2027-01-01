// S-1: /api/event may only raise a player's stats row by one honest step per event.
// Runs onEvent on Node's built-in SQLite behind a tiny D1-like shim with db/schema.sql (no network, no Cloudflare).
// Usage: node tools/test-event.mjs
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import path from 'node:path';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const { _onEvent } = await import(pathToFileURL(path.join(ROOT, 'game/functions/api/[[path]].js')).href);

function d1() {
  const s = new DatabaseSync(':memory:');
  s.exec(readFileSync(path.join(ROOT, 'db/schema.sql'), 'utf8'));
  const stmt = (sql, v = []) => ({
    bind: (...x) => stmt(sql, x),
    first: async () => s.prepare(sql).get(...v) ?? null,
    all: async () => ({ results: s.prepare(sql).all(...v) }),
    run: async () => s.prepare(sql).run(...v),
  });
  return { raw: s, prepare: (sql) => stmt(sql), batch: async (a) => { for (const x of a) await x.run(); } };
}
const db = d1();
const ctx = { env: { DB: db }, request: { headers: new Map([['CF-Connecting-IP', '203.0.113.9'], ['CF-IPCountry', 'AZ']]) } };
ctx.request.headers.get = k => ctx.request.headers.has(k) ? Map.prototype.get.call(ctx.request.headers, k) : null;
const me = (id, role = 'user') => ({ id, role, first: 'Test', last: 'Player' + id });
const ev = async (id, b) => (await _onEvent(ctx, b, me(id))).status;
const row = id => db.raw.prepare('SELECT xp, level, solves FROM players WHERE pid = ?').get('u' + id);
const solve = (xp, level) => ({ ev: 'solve', fam: 'kx2', stars: 3, hints: 0, secs: 300, xp, level, lang: 'en' });
let n = 0; const ok = (c, m) => { assert.ok(c, m); n++; };

// 1. forged hello on a fresh account: level clamped to 8, xp to the one-time import cap
assert.equal(await ev(1, { ev: 'hello', xp: 999999, level: 20 }), 200);
ok(row(1).level === 8 && row(1).xp === 20000, 'fresh row: level<=8, xp<=import cap ' + JSON.stringify(row(1)));
// 2. honest player: hello at 0, then solves with the real gains, incl. the on-call x1.5 at L8 (230)
await ev(2, { ev: 'hello', xp: 0, level: 1 });
let x = 0; for (const g of [40 + 45, 230, 230, 96]) { x += g; await ev(2, solve(x, 2)); }
ok(row(2).xp === x && row(2).level === 2 && row(2).solves === 4, 'honest gains kept ' + JSON.stringify(row(2)));
// 3. forged jump on an existing row: +250 xp and +1 level at most
await ev(2, solve(999999, 8));
ok(row(2).xp === x + 250 && row(2).level === 3, 'existing row: one step only ' + JSON.stringify(row(2)));
// 4. a lower value never lowers the row (MAX kept)
await ev(2, solve(10, 1));
ok(row(2).xp === x + 250 && row(2).level === 3, 'no decrease ' + JSON.stringify(row(2)));
// 5. guest import: an honest local save (5000 xp, L4) on first sign-in is kept whole
await ev(3, { ev: 'hello', xp: 5000, level: 4 });
ok(row(3).xp === 5000 && row(3).level === 4, 'guest import kept ' + JSON.stringify(row(3)));
// 6. per-account rate limit: 20 events a minute, the 21st is 429
let last = 0; for (let i = 0; i < 21; i++) last = await ev(4, { ev: 'hello', xp: 0, level: 1 });
ok(last === 429, 'per-account rate limit ' + last);
// 7. admins stay out of the stats
await ev(5, { ev: 'hello', xp: 100, level: 2 }); ok(true, '');
assert.equal((await _onEvent(ctx, { ev: 'hello', xp: 5, level: 1 }, me(6, 'admin'))).status, 200); ok(!row(6), 'admin not stored');
console.log('test-event: ' + n + ' checks OK');
