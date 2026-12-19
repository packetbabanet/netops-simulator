/* NetOps Cert Lab: RHEL 9 node simulator, part 1 (node model, file system, users, shell).
   The state is a model of what an exam grader inspects: files, owners and modes, users, disks,
   LVM, mounts, services, SELinux, firewalld, NetworkManager. Runtime state is rebuilt from the
   persistent configuration on reboot, so "it works now but not after a reboot" fails like in the exam. */
(function () {
'use strict';
const R = window.RHEL = window.RHEL || {};
const clone = o => JSON.parse(JSON.stringify(o));
const pad = (s, n) => String(s).padEnd(n);
const lpad = (s, n) => String(s).padStart(n);
R.clone = clone; R.pad = pad; R.lpad = lpad;

/* ---------- random helpers ---------- */
R.uuid = () => 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => { const r = Math.random() * 16 | 0; return (c === 'x' ? r : (r & 3 | 8)).toString(16); });

/* ---------- node ---------- */
R.make = function (spec) {
  const n = {
    name: spec.name, fqdn: spec.fqdn, rootPw: spec.rootPw, user: 'root', cwd: '/root', stack: [],
    users: {}, groups: {}, fs: {}, disks: {}, parts: {}, blk: {}, pvs: {}, vgs: {}, lvs: {},
    mounts: [], swaps: [], units: {}, pkgs: {}, fw: { rt: { services: ['ssh', 'cockpit', 'dhcpv6-client'], ports: [] }, perm: { services: ['ssh', 'cockpit', 'dhcpv6-client'], ports: [] }, on: true },
    se: { mode: 'enforcing', bools: {}, ports: { http_port_t: ['80/tcp', '81/tcp', '443/tcp', '488/tcp', '8008/tcp', '8009/tcp', '8443/tcp', '9000/tcp'], ssh_port_t: ['22/tcp'] }, fctx: [] },
    con: {}, ip: null, tuned: { active: 'balanced', rec: 'virtual-guest' }, linger: {}, pod: {},
    journal: [], audit: [], keys: [], hist: [], pending: null, boot: 'up', tz: 'America/New_York', fstabSeen: null,
    world: spec.world, spec
  };
  n.H = () => n.fs['/etc/hostname'] ? n.fs['/etc/hostname'].c.trim() || 'localhost' : 'localhost';
  return n;
};

/* ---------- users and groups ---------- */
R.addGroup = (n, name, gid, sys) => { if (gid == null) { gid = sys ? 900 : 1000; while (Object.values(n.groups).some(g => g.gid === gid)) gid++; } n.groups[name] = { gid, mem: [] }; return n.groups[name]; };
R.addUser = (n, name, o = {}) => {
  let uid = o.uid; if (uid == null) { uid = 1000; while (Object.values(n.users).some(u => u.uid === uid)) uid++; }
  let g = o.gid;
  if (g == null) { if (!n.groups[name]) R.addGroup(n, name, Object.values(n.groups).some(x => x.gid === uid) ? null : uid); g = n.groups[name].gid; }
  n.users[name] = { uid, gid: g, home: o.home || '/home/' + name, shell: o.shell || '/bin/bash', gecos: o.gecos || '', pw: o.pw === undefined ? null : o.pw, max: o.max == null ? 99999 : o.max, last: 19700 };
  return n.users[name];
};
R.gname = (n, gid) => { const e = Object.entries(n.groups).find(([, g]) => g.gid === gid); return e ? e[0] : String(gid); };
R.uname = (n, uid) => { const e = Object.entries(n.users).find(([, u]) => u.uid === uid); return e ? e[0] : String(uid); };
R.ugroups = (n, u) => { const U = n.users[u]; if (!U) return []; const p = R.gname(n, U.gid); return [p].concat(Object.entries(n.groups).filter(([k, g]) => g.mem.includes(u) && k !== p).map(([k]) => k)); };
R.uidOf = (n, u) => n.users[u] ? n.users[u].uid : -1;

/* ---------- file system ---------- */
const norm = p => { const o = []; p.split('/').forEach(x => { if (!x || x === '.') return; if (x === '..') o.pop(); else o.push(x); }); return '/' + o.join('/'); };
R.norm = norm;
R.abs = (n, p) => {
  if (p == null || p === '') return n.cwd;
  const home = n.users[n.user] ? n.users[n.user].home : '/';
  if (p === '~') return home; if (p.startsWith('~/')) p = home + p.slice(1);
  else if (/^~\w/.test(p)) { const u = p.slice(1).split('/')[0]; p = (n.users[u] ? n.users[u].home : '/home/' + u) + p.slice(1 + u.length); }
  return norm(p.startsWith('/') ? p : n.cwd + '/' + p);
};
R.dir = p => p === '/' ? '/' : p.replace(/\/[^/]*$/, '') || '/';
R.base = p => p.split('/').pop() || '/';
// SELinux default labels (subset of the real file_contexts)
const FC = [[/^\/var\/www(\/.*)?$/, 'httpd_sys_content_t'], [/^\/var\/www\/cgi-bin(\/.*)?$/, 'httpd_sys_script_exec_t'], [/^\/home\/[^/]+(\/.*)?$/, 'user_home_t'], [/^\/home$/, 'home_root_t'],
  [/^\/root(\/.*)?$/, 'admin_home_t'], [/^\/tmp(\/.*)?$/, 'tmp_t'], [/^\/etc\/shadow$/, 'shadow_t'], [/^\/etc(\/.*)?$/, 'etc_t'], [/^\/var\/log(\/.*)?$/, 'var_log_t'],
  [/^\/usr\/bin(\/.*)?$/, 'bin_t'], [/^\/usr\/local\/bin(\/.*)?$/, 'bin_t'], [/^\/usr(\/.*)?$/, 'usr_t'], [/^\/srv(\/.*)?$/, 'var_t'], [/^\/var(\/.*)?$/, 'var_t'], [/^\/rhome(\/.*)?$/, 'autofs_t'], [/.*/, 'default_t']];
R.defCtx = (n, p) => { for (let i = n.se.fctx.length - 1; i >= 0; i--) { try { if (new RegExp('^' + n.se.fctx[i].re + '$').test(p)) return n.se.fctx[i].t; } catch (e) {} } for (const [re, t] of FC) if (re.test(p)) return t; return 'default_t'; };
R.mk = (n, p, t, o = {}) => {
  p = norm(p); const par = n.fs[R.dir(p)];
  const dc = R.defCtx(n, p);
  const e = { t, mode: o.mode != null ? o.mode : (t === 'd' ? 0o755 : 0o644), uid: o.uid != null ? o.uid : 0, gid: o.gid != null ? o.gid : 0, c: o.c || '', ctx: o.ctx || (dc !== 'default_t' ? dc : (par && par.ctx) || 'default_t'), acl: o.acl || null, size: o.size, tgt: o.tgt, meta: o.meta };
  n.fs[p] = e; return e;
};
R.mkdirp = (n, p, o = {}) => { p = norm(p); const parts = p.split('/').filter(Boolean); let c = ''; for (const x of parts) { c += '/' + x; if (!n.fs[c]) R.mk(n, c, 'd', o); } if (!n.fs['/']) n.fs['/'] = { t: 'd', mode: 0o555, uid: 0, gid: 0, ctx: 'root_t' }; return n.fs[p]; };
R.write = (n, p, c, o = {}) => { p = norm(p); R.mkdirp(n, R.dir(p)); const e = n.fs[p]; if (e && e.t === 'f') { e.c = c; e.size = undefined; return e; } return R.mk(n, p, 'f', Object.assign({ c }, o)); };
R.read = (n, p) => { const e = n.fs[norm(p)]; return e && e.t === 'f' ? R.content(n, norm(p), e) : null; };
R.realpath = (n, p) => { let parts = norm(p).split('/').filter(Boolean), cur = '', k = 0; for (let i = 0; i < parts.length; i++) { const nx = cur + '/' + parts[i]; const e = n.fs[nx]; if (e && e.t === 'l' && e.tgt && k < 40) { k++; const tg = e.tgt.startsWith('/') ? e.tgt : (cur || '') + '/' + e.tgt; parts = norm(tg).split('/').filter(Boolean).concat(parts.slice(i + 1)); cur = ''; i = -1; continue; } cur = nx; } return cur || '/'; };
R.kids = (n, p) => { p = norm(p); const pre = p === '/' ? '/' : p + '/'; const o = []; for (const k in n.fs) if (k !== p && k.startsWith(pre) && !k.slice(pre.length).includes('/')) o.push(k.slice(pre.length)); return o.sort(); };
R.under = (n, p) => { p = norm(p); const pre = p === '/' ? '/' : p + '/'; return Object.keys(n.fs).filter(k => k === p || k.startsWith(pre)).sort(); };
R.sizeOf = (n, p, e) => e.size != null ? e.size : e.t === 'd' ? 4096 : new TextEncoder().encode(R.content(n, p, e) || '').length;
// generated files
R.content = (n, p, e) => {
  if (p === '/etc/passwd') return Object.entries(n.users).map(([k, u]) => [k, 'x', u.uid, u.gid, u.gecos, u.home, u.shell].join(':')).join('\n') + '\n';
  if (p === '/etc/group') return Object.entries(n.groups).map(([k, g]) => [k, 'x', g.gid, g.mem.join(',')].join(':')).join('\n') + '\n';
  if (p === '/etc/shadow') return Object.entries(n.users).map(([k, u]) => [k, u.pw ? '$6$' + btoa(k).slice(0, 8) + '$' + btoa(u.pw + k).replace(/=/g, '').slice(0, 30) : '!!', u.last, 0, u.max, 7, '', '', ''].join(':')).join('\n') + '\n';
  if (p === '/proc/swaps') return 'Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n' + n.swaps.map(s => pad(s, 40) + 'partition\t' + (R.devSize(n, s) * 1024) + '\t\t0\t\t-2').join('\n') + '\n';
  if (p === '/proc/mounts') return n.mounts.map(m => [m.dev, m.dir, m.type, m.opts || 'rw', 0, 0].join(' ')).join('\n') + '\n';
  if (p === '/etc/mtab') return R.content(n, '/proc/mounts', e);
  return e.c;
};

/* ---------- permissions ---------- */
R.can = (n, p, what, user) => {
  user = user || n.user; const U = n.users[user]; if (!U) return false; if (U.uid === 0) return what !== 'x' || n.fs[norm(p)] && (n.fs[norm(p)].t === 'd' || (n.fs[norm(p)].mode & 0o111));
  const e = n.fs[norm(p)]; if (!e) return false; const bit = { r: 4, w: 2, x: 1 }[what];
  if (e.uid === U.uid) return !!((e.mode >> 6) & bit);
  if (e.acl && e.acl['u:' + user] != null) return !!(e.acl['u:' + user] & bit) && (e.acl.mask == null || !!(e.acl.mask & bit));
  const gs = R.ugroups(n, user);
  if (gs.includes(R.gname(n, e.gid)) && ((e.mode >> 3) & bit)) return true;
  if (e.acl) for (const g of gs) if (e.acl['g:' + g] != null && (e.acl['g:' + g] & bit)) return true;
  if (gs.includes(R.gname(n, e.gid))) return false;
  return !!(e.mode & bit);
};
R.canPath = (n, p, user) => { const parts = norm(p).split('/').filter(Boolean); let c = ''; for (let i = 0; i < parts.length - 1; i++) { c += '/' + parts[i]; if (n.fs[c] && !R.can(n, c, 'x', user)) return false; } return true; };
R.modeStr = e => { const t = e.t === 'd' ? 'd' : e.t === 'l' ? 'l' : e.t === 'b' ? 'b' : '-'; let s = ''; const m = e.mode; for (let i = 2; i >= 0; i--) { const b = (m >> (i * 3)) & 7; s += (b & 4 ? 'r' : '-') + (b & 2 ? 'w' : '-') + (b & 1 ? 'x' : '-'); }
  s = s.split(''); if (m & 0o4000) s[2] = s[2] === 'x' ? 's' : 'S'; if (m & 0o2000) s[5] = s[5] === 'x' ? 's' : 'S'; if (m & 0o1000) s[8] = s[8] === 'x' ? 't' : 'T'; return t + s.join('') + (e.acl && Object.keys(e.acl).some(k => /^[ug]:./.test(k)) ? '+' : '.'); };

/* ---------- shell: tokenizer and parser ---------- */
R.lex = line => {
  const out = []; let cur = '', q = null, has = false, glob = false;
  const push = () => { if (has) out.push({ w: cur, g: glob }); cur = ''; has = false; glob = false; };
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (q) { if (c === q) q = null; else if (c === '\\' && q === '"' && /["\\$]/.test(line[i + 1] || '')) cur += line[++i]; else cur += c; continue; }
    if (c === "'" || c === '"') { q = c; has = true; continue; }
    if (c === '\\') { cur += line[++i] || ''; has = true; continue; }
    if (c === '#' && !has) break;
    if (/\s/.test(c)) { push(); continue; }
    const two = line.slice(i, i + 2);
    if (two === '&&' || two === '||' || two === '>>' || two === '2>' || two === '&>') { push(); out.push({ op: two === '2>' && line[i + 2] === '&' && line[i + 3] === '1' ? '2>&1' : two }); i += out[out.length - 1].op === '2>&1' ? 3 : 1; continue; }
    if (c === '|' || c === ';' || c === '>' || c === '<') { push(); out.push({ op: c }); continue; }
    if (c === '*' || c === '?' || c === '[') glob = true;
    cur += c; has = true;
  }
  if (q) return { err: 'unexpected EOF while looking for matching `' + q + "'" };
  push(); return out;
};
R.expand = (n, w, env) => w.replace(/\$\{?(\w+)\}?/g, (m, k) => env[k] != null ? env[k] : '');
R.glob = (n, pat) => {
  const a = R.abs(n, pat); const re = new RegExp('^' + a.split('/').map(s => s.replace(/[.+^$(){}|\\]/g, '\\$&').replace(/\*/g, '[^/]*').replace(/\?/g, '[^/]')).join('/') + '$');
  const hits = Object.keys(n.fs).filter(k => re.test(k) && !R.base(k).startsWith('.')).sort();
  if (!hits.length) return [pat];
  return pat.startsWith('/') ? hits : hits.map(h => h.startsWith(n.cwd === '/' ? '/' : n.cwd + '/') ? h.slice(n.cwd === '/' ? 1 : n.cwd.length + 1) : h);
};

/* run one line: ; && || sequences of pipelines with redirections */
R.run = function (n, line, io) {
  const toks = R.lex(line); if (toks.err) return '-bash: ' + toks.err;
  const env = { HOME: n.users[n.user] ? n.users[n.user].home : '/', USER: n.user, PWD: n.cwd, HOSTNAME: n.H(), SHELL: '/bin/bash', PATH: '/usr/local/bin:/usr/bin:/usr/sbin' };
  let out = '', last = 0, i = 0;
  while (i < toks.length) {
    let j = i; while (j < toks.length && !(toks[j].op && /^(;|&&|\|\|)$/.test(toks[j].op))) j++;
    const seg = toks.slice(i, j), sep = toks[j] && toks[j].op; i = j + 1;
    if (!seg.length) continue;
    const r = R.pipeline(n, seg, env, io); out += r.out; last = r.code;
    if (n.pending) break;
    if (sep === '&&' && last !== 0) { while (i < toks.length && !(toks[i - 1] && toks[i - 1].op === ';')) i++; }
    if (sep === '||' && last === 0) { while (i < toks.length && !(toks[i - 1] && toks[i - 1].op === ';')) i++; }
  }
  return out.replace(/\n$/, '');
};
R.pipeline = function (n, seg, env, io) {
  const cmds = [[]]; for (const t of seg) { if (t.op === '|') cmds.push([]); else cmds[cmds.length - 1].push(t); }
  let stdin = null, res = { out: '', code: 0 };
  for (let k = 0; k < cmds.length; k++) {
    const toks = cmds[k], args = [], redir = [];
    for (let m = 0; m < toks.length; m++) {
      const t = toks[m];
      if (t.op === '>' || t.op === '>>' || t.op === '2>' || t.op === '&>' || t.op === '<') { const f = toks[++m]; if (!f || f.op) return { out: '-bash: syntax error near unexpected token `newline\'\n', code: 2 }; redir.push([t.op, R.expand(n, f.w, env)]); }
      else if (t.op === '2>&1') redir.push(['2>&1']);
      else if (t.w != null) { const w = R.expand(n, t.w, env); if (t.g) args.push(...R.glob(n, w)); else args.push(w); }
    }
    for (const [op, f] of redir) if (op === '<') { const c = R.read(n, R.abs(n, f)); if (c == null) return { out: '-bash: ' + f + ': No such file or directory\n', code: 1 }; stdin = c; }
    let r = args.length ? R.exec(n, args, stdin, io) : { out: '', err: '', code: 0 };
    if (typeof r === 'string') r = { out: r, err: '', code: 0 };
    r.out = r.out || ''; r.err = r.err || '';
    let shown = r.err;
    for (const [op, f] of redir) {
      if (op === '2>&1') { r.out += r.err; shown = ''; continue; }
      if (op === '<') continue;
      const p = R.abs(n, f), data = op === '2>' ? r.err : op === '&>' ? r.out + r.err : r.out;
      if (op === '2>' || op === '&>') shown = '';
      if (p === '/dev/null') { if (op !== '2>') r.out = ''; continue; }
      const ex = n.fs[p];
      if (ex && ex.t === 'd') { shown += '-bash: ' + f + ': Is a directory\n'; r.code = 1; continue; }
      if (ex ? !R.can(n, p, 'w') : !(n.fs[R.dir(p)] && R.can(n, R.dir(p), 'w'))) { shown += '-bash: ' + f + ': ' + (n.fs[R.dir(p)] ? 'Permission denied' : 'No such file or directory') + '\n'; r.code = 1; continue; }
      if (!ex) R.mk(n, p, 'f', { uid: R.uidOf(n, n.user), gid: n.users[n.user].gid, c: '', mode: 0o644 });
      const e = n.fs[p]; e.c = (op === '>>' ? R.content(n, p, e) : '') + data; e.size = undefined; R.touched(n, p);
      if (op !== '2>') r.out = '';
    }
    stdin = r.out; res = { out: k === cmds.length - 1 ? r.out + shown : shown, code: r.code };
    if (k < cmds.length - 1 && shown) io && io.print && io.print(shown.replace(/\n$/, ''));
  }
  return res;
};
R.touched = (n, p) => { if (p === '/etc/fstab') n.fstabDirty = true; };

/* command table, filled by the other parts */
R.C = {};
R.exec = function (n, args, stdin, io) {
  let [c, ...a] = args;
  if (n.boot === 'grub' || n.boot === 'rdbreak' || n.boot === 'emergency') { const b = R.bootCmd && R.bootCmd(n, args, stdin, io); if (b != null) return b; }
  if (c.includes('/') && n.fs[R.abs(n, c)] && n.fs[R.abs(n, c)].t === 'f') return R.script(n, R.abs(n, c), a, io);
  const f = R.C[c];
  if (!f) return { out: '', err: 'bash: ' + c + ': command not found\n', code: 127 };
  try { return f(n, a, stdin, io) || ''; } catch (e) { return { out: '', err: c + ': ' + (e.msg || e.message) + '\n', code: 1 }; }
};
R.script = function (n, p, args, io) {
  const e = n.fs[p];
  if (!R.can(n, p, 'x')) return { out: '', err: '-bash: ' + p + ': Permission denied\n', code: 126 };
  const lines = R.content(n, p, e).split('\n'); let out = '';
  for (const l of lines) { if (/^#!|^\s*$/.test(l)) continue; const r = R.run(n, l.replace(/\$(\d)/g, (m, k) => args[k - 1] || ''), io); if (r) out += r + '\n'; }
  return out;
};
const E = (msg, code = 1) => ({ out: '', err: msg + '\n', code });
R.E = E;
const opts = (a, withVal = '') => { const o = {}, rest = []; for (let i = 0; i < a.length; i++) { const x = a[i];
  if (x === '--') { rest.push(...a.slice(i + 1)); break; }
  if (/^--[\w-]+=/.test(x)) { const [k, v] = x.slice(2).split(/=(.*)/); o[k] = v; }
  else if (x.startsWith('--')) { const k = x.slice(2); if (withVal.split(',').includes(k)) o[k] = a[++i]; else o[k] = true; }
  else if (/^-\w/.test(x) && !/^-\d/.test(x)) { const fl = x.slice(1); for (let j = 0; j < fl.length; j++) { const k = fl[j]; if (withVal.split(',').includes(k)) { o[k] = fl.slice(j + 1) || a[++i]; break; } o[k] = true; } }
  else rest.push(x); } return [o, rest]; };
R.opts = opts;
R.isRoot = n => n.users[n.user] && n.users[n.user].uid === 0;
const needRoot = (n, c) => R.isRoot(n) ? null : E(c);
R.needRoot = needRoot;

/* ---------- basic commands ---------- */
const C = R.C;
C.pwd = n => n.cwd + '\n';
C.cd = (n, a) => { const p = R.abs(n, a[0] || '~'); if (R.autofsHit) R.autofsHit(n, p); const e = n.fs[p]; if (!e) return E('-bash: cd: ' + a[0] + ': No such file or directory'); if (e.t !== 'd') return E('-bash: cd: ' + a[0] + ': Not a directory'); if (!R.can(n, p, 'x') || !R.canPath(n, p)) return E('-bash: cd: ' + a[0] + ': Permission denied'); n.cwd = p; return ''; };
C.echo = (n, a) => { let nl = true; if (a[0] === '-n') { nl = false; a = a.slice(1); } if (a[0] === '-e') a = a.slice(1); return a.join(' ').replace(/\\n/g, '\n').replace(/\\t/g, '\t') + (nl ? '\n' : ''); };
C.whoami = n => n.user + '\n';
C.hostname = (n, a) => { if (a[0] && !a[0].startsWith('-')) { if (!R.isRoot(n)) return E('hostname: you must be root to change the host name'); n.rtHost = a[0]; return ''; } return (n.rtHost || n.H()) + '\n'; };
C.date = () => new Date().toString().replace(/ GMT.*/, '') + '\n';
C.clear = (n, a, s, io) => { io && io.clear && io.clear(); return ''; };
C.true = () => ''; C.false = () => ({ out: '', code: 1 });
C.history = n => n.hist.map((h, i) => lpad(i + 1, 5) + '  ' + h).join('\n') + '\n';
C.uname = (n, a) => a.includes('-r') ? '5.14.0-427.13.1.el9_4.x86_64\n' : a.includes('-a') ? 'Linux ' + n.H() + ' 5.14.0-427.13.1.el9_4.x86_64 #1 SMP PREEMPT_DYNAMIC x86_64 x86_64 x86_64 GNU/Linux\n' : 'Linux\n';
C.id = (n, a) => { const u = a.find(x => !x.startsWith('-')) || n.user; const U = n.users[u]; if (!U) return E('id: ‘' + u + '’: no such user');
  const gs = R.ugroups(n, u); if (a.includes('-u')) return U.uid + '\n'; if (a.includes('-G')) return gs.map(g => n.groups[g].gid).join(' ') + '\n'; if (a.includes('-Gn') || (a.includes('-G') && a.includes('-n'))) return gs.join(' ') + '\n';
  return 'uid=' + U.uid + '(' + u + ') gid=' + U.gid + '(' + R.gname(n, U.gid) + ') groups=' + gs.map(g => n.groups[g].gid + '(' + g + ')').join(',') + (u === n.user && R.isRoot(n) ? ' context=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023' : '') + '\n'; };
C.groups = (n, a) => { const u = a[0] || n.user; return (a[0] ? u + ' : ' : '') + R.ugroups(n, u).join(' ') + '\n'; };
C.cat = (n, a, stdin) => { const [o, f] = opts(a); if (!f.length) return stdin || ''; let out = '', err = '';
  for (const x of f) { const p = R.abs(n, x); const e = n.fs[p]; if (!e) { err += 'cat: ' + x + ': No such file or directory\n'; continue; } if (e.t === 'd') { err += 'cat: ' + x + ': Is a directory\n'; continue; }
    if (!R.can(n, p, 'r') || !R.canPath(n, p)) { err += 'cat: ' + x + ': Permission denied\n'; continue; } let c = R.content(n, p, e); if (o.n) c = c.replace(/\n$/, '').split('\n').map((l, i) => lpad(i + 1, 6) + '\t' + l).join('\n') + '\n'; out += c; }
  return { out, err, code: err ? 1 : 0 }; };
C.tac = (n, a, s) => { const r = C.cat(n, a, s); r.out = r.out.replace(/\n$/, '').split('\n').reverse().join('\n') + '\n'; return r; };
const textOf = (n, f, stdin) => { if (!f) return stdin || ''; const p = R.abs(n, f); const e = n.fs[p]; if (!e || e.t !== 'f') throw { msg: f + ': No such file or directory' }; if (!R.can(n, p, 'r')) throw { msg: f + ': Permission denied' }; return R.content(n, p, e); };
R.textOf = textOf;
C.head = (n, a, s) => { const [o, f] = opts(a, 'n'); let k = +(o.n || 10); const m = a.find(x => /^-\d+$/.test(x)); if (m) k = -m; return textOf(n, f.find(x => !/^-?\d+$/.test(x)), s).split('\n').slice(0, k).join('\n') + '\n'; };
C.tail = (n, a, s) => { const [o, f] = opts(a, 'n'); let k = +(o.n || 10); const m = a.find(x => /^-\d+$/.test(x)); if (m) k = -m; const l = textOf(n, f.find(x => !/^-?\d+$/.test(x)), s).replace(/\n$/, '').split('\n'); return l.slice(Math.max(0, l.length - k)).join('\n') + '\n'; };
C.wc = (n, a, s) => { const [o, f] = opts(a); const t = textOf(n, f[0], s); const l = (t.match(/\n/g) || []).length; if (o.l) return l + (f[0] ? ' ' + f[0] : '') + '\n'; return lpad(l, 3) + ' ' + lpad(t.split(/\s+/).filter(Boolean).length, 4) + ' ' + lpad(t.length, 5) + (f[0] ? ' ' + f[0] : '') + '\n'; };
C.sort = (n, a, s) => { const [o, f] = opts(a); let l = textOf(n, f[0], s).replace(/\n$/, '').split('\n'); l = o.n ? l.sort((x, y) => parseFloat(x) - parseFloat(y)) : l.sort(); if (o.r) l.reverse(); if (o.u) l = [...new Set(l)]; return l.join('\n') + '\n'; };
C.uniq = (n, a, s) => textOf(n, a.find(x => !x.startsWith('-')), s).replace(/\n$/, '').split('\n').filter((x, i, l) => i === 0 || x !== l[i - 1]).join('\n') + '\n';
C.cut = (n, a, s) => { const [o, f] = opts(a, 'd,f'); const d = o.d || '\t'; const fl = String(o.f || '1').split(',').map(x => +x - 1); return textOf(n, f[0], s).replace(/\n$/, '').split('\n').map(l => fl.map(i => l.split(d)[i] || '').join(d)).join('\n') + '\n'; };
C.grep = (n, a, s) => {
  const [o, rest] = opts(a, 'e,m,A,B'); let pat = o.e != null ? o.e : rest.shift(); if (pat == null) return E('Usage: grep [OPTION]... PATTERNS [FILE]...', 2);
  let re; try { re = new RegExp(o.F ? pat.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') : o.E || o.P ? pat : pat.replace(/\\\|/g, '|').replace(/\\\(/g, '(').replace(/\\\)/g, ')'), o.i ? 'i' : ''); } catch (e) { return E('grep: Invalid regular expression', 2); }
  const files = rest.length ? rest : [null]; let out = '', hit = false, err = '';
  const one = (f, label) => { let t; try { t = textOf(n, f, s); } catch (e) { err += 'grep: ' + e.msg + '\n'; return; } let cnt = 0;
    t.replace(/\n$/, '').split('\n').forEach((l, i) => { const m = re.test(l); if (m !== !!o.v) { cnt++; hit = true; if (!o.c && !o.l && !o.q) out += (label ? f + ':' : '') + (o.n ? (i + 1) + ':' : '') + l + '\n'; } });
    if (o.c) out += (label ? f + ':' : '') + cnt + '\n'; if (o.l && cnt) out += f + '\n'; };
  if (o.r || o.R) { for (const f of files) { for (const p of R.under(n, R.abs(n, f || '.'))) if (n.fs[p].t === 'f') one(p, true); } }
  else files.forEach(f => one(f, files.length > 1));
  return { out: o.q ? '' : out, err, code: hit ? 0 : 1 };
};
C.egrep = (n, a, s) => C.grep(n, ['-E'].concat(a), s);
C.ls = (n, a) => {
  const [o, f] = opts(a); const targets = f.length ? f : ['.']; let out = '', err = '';
  const line = (p, name) => { const e = n.fs[p]; const sz = e.t === 'b' ? '253, 0' : R.sizeOf(n, p, e); return R.modeStr(e) + ' ' + lpad(e.t === 'd' ? 2 : 1, 2) + ' ' + pad(R.uname(n, e.uid), 8) + ' ' + pad(R.gname(n, e.gid), 8) + ' ' + (o.Z ? 'unconfined_u:object_r:' + e.ctx + ':s0 ' : '') + lpad(o.h ? R.human(sz) : sz, o.h ? 5 : 6) + ' Dec 18 09:' + lpad(String(Math.abs(hash(p)) % 60).padStart(2, '0'), 2) + ' ' + name + (e.t === 'l' ? ' -> ' + e.tgt : ''); };
  for (const t of targets) {
    const p = R.abs(n, t); if (R.autofsHit) R.autofsHit(n, p); const e = n.fs[p];
    if (!e) { err += "ls: cannot access '" + t + "': No such file or directory\n"; continue; }
    if (e.t === 'd' && !o.d) { if (!R.can(n, p, 'r')) { err += "ls: cannot open directory '" + t + "': Permission denied\n"; continue; }
      let ks = R.kids(n, p); if (!o.a && !o.A) ks = ks.filter(k => !k.startsWith('.')); if (o.a) ks = ['.', '..'].concat(ks);
      if (targets.length > 1) out += t + ':\n';
      if (o.l) out += 'total ' + ks.length * 4 + '\n' + ks.map(k => line(k === '.' ? p : k === '..' ? R.dir(p) : norm(p + '/' + k), k)).join('\n') + (ks.length ? '\n' : '');
      else if (o.Z) out += ks.map(k => 'unconfined_u:object_r:' + n.fs[norm(p + '/' + k)].ctx + ':s0 ' + k).join('\n') + (ks.length ? '\n' : '');
      else out += ks.join('  ') + (ks.length ? '\n' : '');
    } else out += o.l ? line(p, t) + '\n' : o.Z ? 'unconfined_u:object_r:' + e.ctx + ':s0 ' + t + '\n' : t + '\n';
  }
  return { out, err, code: err ? 2 : 0 };
};
C.ll = (n, a) => C.ls(n, ['-l'].concat(a));
const hash = s => { let h = 0; for (const c of s) h = (h * 31 + c.charCodeAt(0)) | 0; return h; };
R.human = b => { b = +b; if (b < 1024) return b + ''; const u = ['K', 'M', 'G', 'T']; let i = -1; do { b /= 1024; i++; } while (b >= 1024 && i < 3); return (b < 10 ? b.toFixed(1) : Math.round(b)) + u[i]; };
C.mkdir = (n, a) => { const [o, f] = opts(a, 'm'); let err = '';
  for (const x of f) { const p = R.abs(n, x); if (n.fs[p]) { if (!o.p) err += "mkdir: cannot create directory '" + x + "': File exists\n"; continue; }
    if (!n.fs[R.dir(p)] && !o.p) { err += "mkdir: cannot create directory '" + x + "': No such file or directory\n"; continue; }
    const par = o.p ? null : R.dir(p); if (par && !R.can(n, par, 'w')) { err += "mkdir: cannot create directory '" + x + "': Permission denied\n"; continue; }
    const own = { uid: R.uidOf(n, n.user), gid: n.users[n.user].gid };
    if (o.p) { const parts = p.split('/').filter(Boolean); let c = ''; for (const s of parts) { c += '/' + s; if (!n.fs[c]) { if (!R.can(n, R.dir(c), 'w')) { err += "mkdir: cannot create directory '" + x + "': Permission denied\n"; break; } R.newEntry(n, c, 'd', own); } } }
    else R.newEntry(n, p, 'd', own);
    if (o.m && n.fs[p]) n.fs[p].mode = parseInt(o.m, 8); }
  return { out: '', err, code: err ? 1 : 0 }; };
// new file or dir created by the current user: umask, setgid inheritance, default ACLs, SELinux label from parent rules
R.newEntry = (n, p, t, own) => { const par = n.fs[R.dir(p)] || {}; const e = R.mk(n, p, t, { uid: own.uid, gid: (par.mode & 0o2000) ? par.gid : own.gid, mode: (t === 'd' ? 0o777 : 0o666) & ~(R.isRoot(n) ? 0o022 : 0o002) });
  if (t === 'd' && (par.mode & 0o2000)) e.mode |= 0o2000;
  if (par.dacl) { e.acl = Object.assign({}, par.dacl); if (t === 'd') e.dacl = Object.assign({}, par.dacl); }
  return e; };
C.touch = (n, a) => { let err = ''; for (const x of a.filter(y => !y.startsWith('-'))) { const p = R.abs(n, x); if (n.fs[p]) continue;
  if (!n.fs[R.dir(p)]) { err += "touch: cannot touch '" + x + "': No such file or directory\n"; continue; }
  if (!R.can(n, R.dir(p), 'w') || !R.canPath(n, p)) { err += "touch: cannot touch '" + x + "': Permission denied\n"; continue; }
  R.newEntry(n, p, 'f', { uid: R.uidOf(n, n.user), gid: n.users[n.user].gid }); R.touched(n, p); }
  return { out: '', err, code: err ? 1 : 0 }; };
C.rm = (n, a) => { const [o, f] = opts(a); let err = ''; for (const x of f) { const p = R.abs(n, x); const e = n.fs[p];
  if (!e) { if (!o.f) err += "rm: cannot remove '" + x + "': No such file or directory\n"; continue; }
  if (e.t === 'd' && !o.r && !o.R) { err += "rm: cannot remove '" + x + "': Is a directory\n"; continue; }
  if (!R.can(n, R.dir(p), 'w')) { err += "rm: cannot remove '" + x + "': Permission denied\n"; continue; }
  if (n.mounts.some(m => m.dir === p)) { err += "rm: cannot remove '" + x + "': Device or resource busy\n"; continue; }
  for (const k of R.under(n, p)) delete n.fs[k]; }
  return { out: '', err, code: err ? 1 : 0 }; };
C.rmdir = (n, a) => { for (const x of a) { const p = R.abs(n, x); if (!n.fs[p]) return E("rmdir: failed to remove '" + x + "': No such file or directory"); if (R.kids(n, p).length) return E("rmdir: failed to remove '" + x + "': Directory not empty"); delete n.fs[p]; } return ''; };
const copy = (n, src, dst, keep, move) => {
  for (const k of R.under(n, src)) { const e = n.fs[k]; const np = dst + k.slice(src.length);
    const ne = clone(e); if (!keep && !move) { ne.uid = R.uidOf(n, n.user); ne.gid = n.users[n.user].gid; const par = n.fs[R.dir(np)]; ne.ctx = par && n.fs[R.dir(np)] ? R.mkCtxFor(n, np) : ne.ctx; }
    if (move) ne.ctx = e.ctx; // mv keeps the SELinux label: the classic exam trap
    n.fs[np] = ne; if (move) delete n.fs[k]; }
};
R.mkCtxFor = (n, p) => { const par = n.fs[R.dir(p)]; const d = R.defCtx(n, p); return d === 'default_t' && par ? par.ctx : d; };
const cpmv = move => (n, a) => {
  const [o, f] = opts(a); if (f.length < 2) return E((move ? 'mv' : 'cp') + ': missing destination file operand');
  const dst = f.pop(); const dp = R.abs(n, dst); const isDir = n.fs[dp] && n.fs[dp].t === 'd'; let err = '';
  if (f.length > 1 && !isDir) return E((move ? 'mv' : 'cp') + ": target '" + dst + "' is not a directory");
  for (const x of f) { const sp = R.abs(n, x); const e = n.fs[sp];
    if (!e) { err += (move ? 'mv' : 'cp') + ": cannot stat '" + x + "': No such file or directory\n"; continue; }
    if (e.t === 'd' && !move && !o.r && !o.R && !o.a) { err += "cp: -r not specified; omitting directory '" + x + "'\n"; continue; }
    if (!R.can(n, sp, 'r')) { err += (move ? 'mv' : 'cp') + ": cannot open '" + x + "' for reading: Permission denied\n"; continue; }
    const target = isDir ? norm(dp + '/' + R.base(sp)) : dp;
    if (!n.fs[R.dir(target)]) { err += (move ? 'mv' : 'cp') + ": cannot create regular file '" + dst + "': No such file or directory\n"; continue; }
    if (!R.can(n, R.dir(target), 'w')) { err += (move ? 'mv' : 'cp') + ": cannot create regular file '" + dst + "': Permission denied\n"; continue; }
    copy(n, sp, target, !!(o.a || o.p || (o.preserve)), move); R.touched(n, target); }
  return { out: '', err, code: err ? 1 : 0 };
};
C.cp = cpmv(false); C.mv = cpmv(true);
C.ln = (n, a) => { const [o, f] = opts(a); const p = R.abs(n, f[1] || R.base(f[0])); R.mk(n, p, 'l', { tgt: f[0], mode: 0o777 }); return ''; };
C.chmod = (n, a) => { const [o, f] = opts(a.map(x => /^[ugoa]*[-+=][rwxXst]+$/.test(x) || /^\d+$/.test(x) ? '@' + x : x)); const ms = f.shift().replace(/^@/, '');
  let err = ''; for (const x of f) { const p = R.abs(n, x); const e = n.fs[p]; if (!e) { err += "chmod: cannot access '" + x + "': No such file or directory\n"; continue; }
    if (!R.isRoot(n) && e.uid !== R.uidOf(n, n.user)) { err += "chmod: changing permissions of '" + x + "': Operation not permitted\n"; continue; }
    for (const k of o.R ? R.under(n, p) : [p]) n.fs[k].mode = R.applyMode(n.fs[k].mode, ms, n.fs[k].t === 'd'); }
  return { out: '', err, code: err ? 1 : 0 }; };
R.applyMode = (m, s, isDir) => { if (/^\d+$/.test(s)) return parseInt(s, 8);
  for (const part of s.split(',')) { const mm = part.match(/^([ugoa]*)([-+=])([rwxXst]*)$/); if (!mm) throw { msg: "invalid mode: '" + s + "'" }; let who = mm[1] || 'a'; if (who.includes('a')) who = 'ugo';
    let bits = 0; for (const c of mm[3]) { for (const w of who) { const sh = { u: 6, g: 3, o: 0 }[w]; if (c === 'r') bits |= 4 << sh; if (c === 'w') bits |= 2 << sh; if (c === 'x' || (c === 'X' && (isDir || (m & 0o111)))) bits |= 1 << sh; if (c === 's') bits |= w === 'u' ? 0o4000 : w === 'g' ? 0o2000 : 0; if (c === 't') bits |= 0o1000; } }
    if (mm[2] === '+') m |= bits; else if (mm[2] === '-') m &= ~bits; else { let clear = 0; for (const w of who) clear |= 7 << { u: 6, g: 3, o: 0 }[w]; m = (m & ~clear) | bits; } }
  return m; };
C.chown = (n, a) => { const [o, f] = opts(a); const spec = f.shift(); if (!R.isRoot(n)) return E("chown: changing ownership of '" + f[0] + "': Operation not permitted");
  const [u, g] = spec.split(/[:.]/); if (u && !n.users[u]) return E("chown: invalid user: '" + spec + "'"); if (g && !n.groups[g]) return E("chown: invalid group: '" + spec + "'");
  for (const x of f) { const p = R.abs(n, x); if (!n.fs[p]) return E("chown: cannot access '" + x + "': No such file or directory"); for (const k of o.R ? R.under(n, p) : [p]) { if (u) n.fs[k].uid = n.users[u].uid; if (g) n.fs[k].gid = n.groups[g].gid; else if (spec.endsWith(':') && u) n.fs[k].gid = n.users[u].gid; } }
  return ''; };
C.chgrp = (n, a) => { const [o, f] = opts(a); const g = f.shift(); if (!n.groups[g]) return E("chgrp: invalid group: '" + g + "'"); return C.chown(n, (o.R ? ['-R'] : []).concat([':' + g], f)); };
C.stat = (n, a) => { const p = R.abs(n, a.filter(x => !x.startsWith('-'))[0]); const e = n.fs[p]; if (!e) return E("stat: cannot statx '" + a[0] + "': No such file or directory");
  return '  File: ' + p + '\n  Size: ' + R.sizeOf(n, p, e) + '\tBlocks: 8\tIO Block: 4096   ' + (e.t === 'd' ? 'directory' : 'regular file') + '\nAccess: (' + (e.mode & 0o7777).toString(8).padStart(4, '0') + '/' + R.modeStr(e).slice(0, 10) + ')  Uid: (' + lpad(e.uid, 5) + '/' + pad(R.uname(n, e.uid), 8) + ')   Gid: (' + lpad(e.gid, 5) + '/' + pad(R.gname(n, e.gid), 8) + ')\nContext: unconfined_u:object_r:' + e.ctx + ':s0\n'; };
C.umask = n => (R.isRoot(n) ? '0022' : '0002') + '\n';
C.which = (n, a) => a.map(x => R.C[x] ? (/^(useradd|usermod|groupadd|fdisk|mkfs\.\w+|lvcreate|vgcreate|pvcreate|semanage|restorecon|firewall-cmd|nmcli|tuned-adm|setsebool|swapon|mkswap)$/.test(x) ? '/usr/sbin/' : '/usr/bin/') + x : '/usr/bin/which: no ' + x + ' in (/usr/local/bin:/usr/bin:/usr/sbin)').join('\n') + '\n';
C.man = (n, a) => 'No manual entry in the lab console for ' + (a[0] || '') + '. Use "' + (a[0] || 'cmd') + ' --help".\n';
C.sleep = () => '';
C.sync = () => '';
C.exit = (n, a, s, io) => { if (n.stack.length) { const p = n.stack.pop(); if (p.remote) { io && io.leave && io.leave(p); return 'logout\nConnection to ' + p.remote + ' closed.\n'; } n.user = p.user; n.cwd = p.cwd; return 'logout\n'; } return 'logout\n'; };
C.logout = C.exit;
C.find = (n, a, stdin, io) => {
  const start = []; let i = 0; while (i < a.length && !a[i].startsWith('-') && a[i] !== '!' && a[i] !== '(') start.push(a[i++]);
  if (!start.length) start.push('.');
  const tests = []; let execCmd = null, neg = false, print0 = false;
  while (i < a.length) { const x = a[i++];
    if (x === '!' || x === '-not') { neg = true; continue; }
    const add = f => { const ng = neg; neg = false; tests.push(p => ng ? !f(p) : f(p)); };
    if (x === '-name' || x === '-iname') { const g = a[i++]; const re = new RegExp('^' + g.replace(/[.+^$(){}|\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$', x === '-iname' ? 'i' : ''); add(p => re.test(R.base(p))); }
    else if (x === '-path' || x === '-wholename' || x === '-ipath') { const g = a[i++]; const re = new RegExp('^' + g.replace(/[.+^$(){}|\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$', x === '-ipath' ? 'i' : ''); add(p => re.test(p)); }
    else if (x === '-type') { const t = a[i++]; add(p => n.fs[p].t === t); }
    else if (x === '-user') { const u = a[i++]; const id = n.users[u] ? n.users[u].uid : +u; add(p => n.fs[p].uid === id); }
    else if (x === '-group') { const g = a[i++]; const id = n.groups[g] ? n.groups[g].gid : +g; add(p => n.fs[p].gid === id); }
    else if (x === '-uid') { const u = +a[i++]; add(p => n.fs[p].uid === u); }
    else if (x === '-perm') { const s = a[i++]; const m = parseInt(s.replace(/^[-/]/, ''), 8); add(p => s[0] === '-' ? (n.fs[p].mode & m) === m : s[0] === '/' ? !!(n.fs[p].mode & m) : (n.fs[p].mode & 0o7777) === m); }
    else if (x === '-size') { const s = a[i++]; const mm = s.match(/^([+-]?)(\d+)([ckMG]?)$/); if (!mm) return E("find: invalid -size argument `" + s + "'"); const unit = { c: 1, k: 1024, M: 1048576, G: 1073741824, '': 512 }[mm[3]]; const v = +mm[2];
      add(p => { if (n.fs[p].t !== 'f') return false; const sz = Math.ceil(R.sizeOf(n, p, n.fs[p]) / unit); return mm[1] === '+' ? sz > v : mm[1] === '-' ? sz < v : sz === v; }); }
    else if (x === '-maxdepth' || x === '-mindepth') { const d = +a[i++]; const mx = x === '-maxdepth'; add(p => true); tests.depth = tests.depth || {}; tests.depth[mx ? 'max' : 'min'] = d; }
    else if (x === '-exec') { const cmd = []; while (i < a.length && a[i] !== ';' && a[i] !== '+' && a[i] !== '\\;') cmd.push(a[i++]); i++; execCmd = cmd; }
    else if (x === '-print' || x === '-ls' || x === '-o' || x === '(' || x === ')' || x === '-a') { if (x === '-print0') print0 = true; }
    else if (x === '-newer' || x === '-mtime' || x === '-mmin') i++;
    else return E("find: unknown predicate `" + x + "'");
  }
  let out = '', err = '';
  for (const s of start) { const sp = R.abs(n, s); if (!n.fs[sp]) { err += "find: '" + s + "': No such file or directory\n"; continue; }
    for (const p of R.under(n, sp)) {
      if (/^\/proc(\/|$)/.test(p) && sp === '/') continue;
      const depth = p === sp ? 0 : p.slice(sp.length).split('/').filter(Boolean).length;
      if (tests.depth && ((tests.depth.max != null && depth > tests.depth.max) || (tests.depth.min != null && depth < tests.depth.min))) continue;
      if (!R.isRoot(n) && !R.canPath(n, p)) { if (n.fs[R.dir(p)] && R.dir(p) !== sp && !R.can(n, R.dir(p), 'r')) continue; }
      if (!tests.every(t => t(p))) continue;
      const shown = s.startsWith('/') ? p : (p === sp ? s : s.replace(/\/$/, '') + p.slice(sp.length));
      if (execCmd) { const r = R.exec(n, execCmd.map(x => x === '{}' ? shown : x), null, io); if (typeof r === 'string') out += r; else { out += r.out || ''; err += r.err || ''; } }
      else out += shown + '\n'; } }
  return { out, err, code: err ? 1 : 0 };
};
C.tee = (n, a, stdin) => { const [o, f] = opts(a); for (const x of f) { const p = R.abs(n, x); if (n.fs[p] ? !R.can(n, p, 'w') : !(n.fs[R.dir(p)] && R.can(n, R.dir(p), 'w'))) return E('tee: ' + x + ': Permission denied');
  if (!n.fs[p]) R.newEntry(n, p, 'f', { uid: R.uidOf(n, n.user), gid: n.users[n.user].gid }); const e = n.fs[p]; e.c = (o.a ? R.content(n, p, e) : '') + (stdin || ''); e.size = undefined; R.touched(n, p); } return stdin || ''; };
C.sed = (n, a, stdin) => { const [o, f] = opts(a, 'e'); const expr = o.e || f.shift(); const file = f[0];
  const m = expr.match(/^s(.)(.*?)\1(.*?)\1(g?)$/) || expr.match(/^\/(.*)\/d$/);
  let t = textOf(n, file, stdin); let res;
  const rep = m && expr.startsWith('s') ? m[3].replace(/\$/g, '$$$$').replace(/\\t/g, '\t').replace(/\\n/g, '\n').replace(/\\(\d)/g, '$$$1').replace(/(^|[^\\])&/g, '$1$$&').replace(/\\&/g, '&').replace(/\\\//g, '/') : '';
  const pat = m ? (expr.startsWith('s') ? m[2] : m[1]).replace(/\\\(/g, '\u0001').replace(/\(/g, '\\(').replace(/\u0001/g, '(').replace(/\\\)/g, '\u0002').replace(/([^\\])\)/g, '$1\\)').replace(/\u0002/g, ')').replace(/\\\//g, '/') : '';
  if (expr.startsWith('s') && m) res = t.split('\n').map(l => l.replace(new RegExp(pat, m[4] ? 'g' : ''), rep)).join('\n');
  else if (m) res = t.split('\n').filter(l => !new RegExp(pat).test(l)).join('\n');
  else return E("sed: -e expression #1, char 1: unknown command: `" + expr[0] + "'");
  if (o.i && file) { const p = R.abs(n, file); if (!R.can(n, p, 'w')) return E('sed: couldn\'t open ' + file + ': Permission denied'); n.fs[p].c = res; n.fs[p].size = undefined; R.touched(n, p); return ''; }
  return res; };
C.awk = (n, a, stdin) => { const [o, f] = opts(a, 'F'); const prog = f.shift(); const m = prog.match(/\{\s*print\s+([^}]*)\}/); const sep = o.F ? new RegExp(o.F.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')) : /\s+/;
  const filt = (prog.match(/^\/(.*)\//) || [])[1]; return textOf(n, f[0], stdin).replace(/\n$/, '').split('\n').filter(l => !filt || new RegExp(filt).test(l)).map(l => { const F = l.trim().split(sep); return m ? m[1].split(',').map(x => x.trim()).map(x => x === '$0' ? l : x.startsWith('$') ? F[+x.slice(1) - 1] || '' : x.replace(/"/g, '')).join(' ') : l; }).join('\n') + '\n'; };
C.tr = (n, a, s) => { const [x, y] = a; let t = s || ''; if (a[0] === '-d') return t.split(a[1]).join(''); const ex = v => v.replace(/(\w)-(\w)/g, (m, p, q) => { let r = ''; for (let c = p.charCodeAt(0); c <= q.charCodeAt(0); c++) r += String.fromCharCode(c); return r; }); const X = ex(x), Y = ex(y); return t.split('').map(c => { const i = X.indexOf(c); return i >= 0 ? Y[Math.min(i, Y.length - 1)] : c; }).join(''); };
C.du = (n, a) => { const [o, f] = opts(a); const p = R.abs(n, f[0] || '.'); let s = 0; for (const k of R.under(n, p)) if (n.fs[k].t === 'f') s += R.sizeOf(n, k, n.fs[k]); return (o.h ? R.human(s) : Math.ceil(s / 1024)) + '\t' + (f[0] || '.') + '\n'; };
C.file = (n, a) => a.map(x => { const e = n.fs[R.abs(n, x)]; return x + ': ' + (!e ? 'cannot open' : e.t === 'd' ? 'directory' : e.meta && e.meta.tar ? (e.meta.tar.z === 'gzip' ? 'gzip compressed data' : e.meta.tar.z === 'bzip2' ? 'bzip2 compressed data, block size = 900k' : e.meta.tar.z === 'xz' ? 'XZ compressed data, checksum CRC64' : 'POSIX tar archive (GNU)') : /^#!/.test(e.c) ? 'Bourne-Again shell script, ASCII text executable' : 'ASCII text'); }).join('\n') + '\n';
C.vim = C.vi = C.nano = C.vimtutor = (n, a, s, io) => {
  const f = a.filter(x => !x.startsWith('-') && !x.startsWith('+'))[0]; if (!f) return E('Usage: vim <file> (the lab editor needs a file name)');
  const p = R.abs(n, f); const e = n.fs[p];
  if (e && e.t === 'd') return E('"' + f + '" is a directory');
  if (e ? !R.can(n, p, 'r') : !n.fs[R.dir(p)]) return E('"' + f + '" [Permission Denied]');
  const ro = e ? !R.can(n, p, 'w') : !R.can(n, R.dir(p), 'w');
  if (p === '/etc/passwd' || p === '/etc/shadow' || p === '/etc/group') return E('Lab rule: use useradd/usermod/groupadd/passwd instead of editing ' + p + ' directly.');
  io.edit({ path: p, text: e ? R.content(n, p, e) : '', ro, save: t => { if (!n.fs[p]) R.newEntry(n, p, 'f', { uid: R.uidOf(n, n.user), gid: n.users[n.user].gid }); n.fs[p].c = t; n.fs[p].size = undefined; R.touched(n, p); if (R.onSave) R.onSave(n, p); } });
  return '';
};
C.less = C.more = C.cat;
})();
