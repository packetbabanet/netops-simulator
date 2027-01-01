// NetOps self-test: runs x1.js over every family/variant in headless Chrome/Edge. No npm dependencies.
// Usage: node game/tests/selftest.mjs [--seeds 1,2] [--lang az,en,ru] [--fam t6,f1] [--chrome PATH] [--json out.json]
// Debug: --inject FILE.js --expr 'probe()' loads one more script after x1.js and prints the value of the expression instead of running __X1.
// Exit code 0 = no failures, no warnings and no family/variant without a reference fix.
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PUB = path.join(HERE, '..', 'public');
const arg = (k, d) => { const i = process.argv.indexOf('--' + k); return i > 0 ? process.argv[i + 1] : d; };
const seeds = arg('seeds', '1,2').split(',').map(Number);
const langs = arg('lang', 'az,en,ru').split(',');
const fams = arg('fam', '') ? arg('fam').split(',') : null;
const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.mjs': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.wasm': 'application/wasm', '.zip': 'application/zip', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.txt': 'text/plain' };

const server = http.createServer((q, r) => {
  const u = decodeURIComponent(new URL(q.url, 'http://x').pathname);
  if (u.startsWith('/api/')) { r.writeHead(401, { 'content-type': 'application/json' }); return r.end('{}'); }
  let f = u === '/__inject.js' && arg('inject') ? path.resolve(arg('inject')) : u.startsWith('/__selftest/') ? path.join(HERE, path.basename(u)) : path.join(PUB, u === '/' ? 'index.html' : u);
  if (!f.startsWith(PUB) && !f.startsWith(HERE) && u !== '/__inject.js') { r.writeHead(403); return r.end(); }
  fs.readFile(f, (e, b) => { if (e) { r.writeHead(404); return r.end(); } r.writeHead(200, { 'content-type': MIME[path.extname(f)] || 'application/octet-stream' }); r.end(b); });
});
await new Promise(ok => server.listen(0, '127.0.0.1', ok));
const SP = server.address().port;

const cand = [arg('chrome'), process.env.CHROME, 'C:/Program Files/Google/Chrome/Application/chrome.exe', 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  '/usr/bin/google-chrome', '/usr/bin/chromium', '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'].filter(Boolean);
const exe = cand.find(x => fs.existsSync(x));
if (!exe) { console.error('No Chrome/Edge found; pass --chrome PATH'); process.exit(2); }
const prof = fs.mkdtempSync(path.join(os.tmpdir(), 'netops-x1-'));
const br = spawn(exe, ['--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--remote-debugging-port=0', '--user-data-dir=' + prof, 'about:blank'], { stdio: 'ignore' });
const sleep = ms => new Promise(r => setTimeout(r, ms));
let dport = null;
for (let t = 0; t < 100 && !dport; t++) { await sleep(150); try { dport = fs.readFileSync(path.join(prof, 'DevToolsActivePort'), 'utf8').split('\n')[0]; } catch (e) { } }
if (!dport) { console.error('browser did not start'); br.kill(); process.exit(2); }
const pages = await (await fetch(`http://127.0.0.1:${dport}/json/list`)).json();
const ws = new WebSocket(pages.find(p => p.type === 'page').webSocketDebuggerUrl);
await new Promise((ok, bad) => { ws.onopen = ok; ws.onerror = bad; });
let seq = 0; const wait = new Map();
ws.onmessage = e => { const m = JSON.parse(e.data); if (m.id && wait.has(m.id)) { wait.get(m.id)(m); wait.delete(m.id); } };
const cdp = (method, params = {}) => new Promise(ok => { const id = ++seq; wait.set(id, ok); ws.send(JSON.stringify({ id, method, params })); });
const js = async (expr, await_ = true) => { const r = await cdp('Runtime.evaluate', { expression: expr, awaitPromise: await_, returnByValue: true }); if (r.result && r.result.exceptionDetails) throw new Error(JSON.stringify(r.result.exceptionDetails).slice(0, 500)); return r.result && r.result.result ? r.result.result.value : undefined; };

const all = { fail: [], warn: [], missing: new Set(), n: 0, pass: 0 };
let report = {};
try {
  for (const lang of langs) {
    await cdp('Page.navigate', { url: `http://127.0.0.1:${SP}/?lang=${lang}` });
    let ready = false;
    for (let t = 0; t < 200 && !ready; t++) { await sleep(150); ready = await js('!!(window.__nx&&window.GEN&&window.PYUI&&document.readyState==="complete")', false).catch(() => false); }
    if (!ready) throw new Error('game did not load for ' + lang);
    await js(`window.confirm=()=>true;window.alert=()=>{};(async()=>{for(const f of ['cases.js','cases2.js','x1.js'].concat(${JSON.stringify(arg('inject') ? ['__inject'] : [])}))await new Promise((ok,bad)=>{const s=document.createElement('script');s.src=(f==='__inject'?'/__inject.js':'/__selftest/'+f)+'?'+Date.now();s.onload=ok;s.onerror=()=>bad(f);document.head.appendChild(s)});return true})()`);
    if (arg('expr')) { console.log(JSON.stringify(await js(arg('expr')), null, 1)); continue; }
    const t0 = Date.now();
    const r = await js(`__X1(${JSON.stringify({ seeds, fams })})`);
    report[lang] = r;
    console.log(`[${lang}] families ${r.fams}  checks ${r.pass}/${r.n}  fail ${r.fail.length}  warn ${r.warn.length}  no-reference ${r.missing.length}  (${((Date.now() - t0) / 1000).toFixed(1)} s)`);
    all.n += r.n; all.pass += r.pass; r.fail.forEach(x => all.fail.push(lang + ' ' + x)); r.warn.forEach(x => all.warn.push(lang + ' ' + x)); r.missing.forEach(x => all.missing.add(x));
  }
} finally { ws.close(); br.kill(); server.close(); setTimeout(() => { try { fs.rmSync(prof, { recursive: true, force: true }); } catch (e) { } }, 500); }
if (all.fail.length) console.log('\nFAIL\n  ' + all.fail.join('\n  '));
if (all.warn.length) console.log('\nWARN (insecure extra still accepted)\n  ' + [...new Set(all.warn.map(x => x.replace(/^\w+ /, '')))].join('\n  '));
if (all.missing.size) console.log('\nNO REFERENCE FIX\n  ' + [...all.missing].join(', '));
if (arg('json')) fs.writeFileSync(arg('json'), JSON.stringify(report, null, 1));
console.log(`\nTOTAL ${all.pass}/${all.n} checks, ${all.fail.length} failures`);
process.exit(all.fail.length || all.warn.length || all.missing.size ? 1 : 0);
