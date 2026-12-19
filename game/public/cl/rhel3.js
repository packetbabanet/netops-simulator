/* NetOps Cert Lab: RHEL 9 simulator, part 3 (accounts, sudo, ACL, archives, cron, packages, services,
   SELinux, firewalld, NetworkManager, time, tuned, autofs/NFS, web, ssh). */
(function () {
'use strict';
const R = window.RHEL, C = R.C, E = R.E, opts = R.opts, pad = R.pad, lpad = R.lpad;

/* ---------- accounts ---------- */
const SKEL = { '.bash_logout': '# ~/.bash_logout\n', '.bash_profile': '# .bash_profile\nif [ -f ~/.bashrc ]; then\n\t. ~/.bashrc\nfi\n', '.bashrc': '# .bashrc\nif [ -f /etc/bashrc ]; then\n\t. /etc/bashrc\nfi\n' };
R.mkHome = (n, u) => { const U = n.users[u]; if (n.fs[U.home]) return; R.mkdirp(n, R.dir(U.home)); R.mk(n, U.home, 'd', { uid: U.uid, gid: U.gid, mode: 0o700 }); for (const [f, c] of Object.entries(SKEL)) R.mk(n, U.home + '/' + f, 'f', { uid: U.uid, gid: U.gid, c, mode: 0o644 }); };
C.useradd = (n, a) => {
  const r = R.needRoot(n, 'useradd: Permission denied.\nuseradd: cannot lock /etc/passwd; try again later.'); if (r) return r;
  const [o, f] = opts(a, 'u,g,G,s,d,c,e,k,p'); const name = f[0]; if (!name) return E('Usage: useradd [options] LOGIN', 2);
  if (!/^[a-z_][a-z0-9_.-]{0,31}$/.test(name)) return E("useradd: invalid user name '" + name + "'", 3);
  if (n.users[name]) return E("useradd: user '" + name + "' already exists", 9);
  if (o.u != null && Object.values(n.users).some(u => u.uid === +o.u) && !o.o) return E('useradd: UID ' + o.u + ' is not unique', 4);
  let gid = null; if (o.g) { const g = n.groups[o.g] || Object.entries(n.groups).find(([, x]) => x.gid === +o.g); if (!g) return E("useradd: group '" + o.g + "' does not exist", 6); gid = (n.groups[o.g] || g[1]).gid; }
  else if (n.groups[name]) return E('useradd: group ' + name + ' exists - if you want to add this user to that group, use -g.', 9);
  const sup = o.G ? String(o.G).split(',') : []; for (const g of sup) if (!n.groups[g]) return E("useradd: group '" + g + "' does not exist", 6);
  if (o.s && !/^\/(usr\/)?s?bin\/\w+$/.test(o.s)) return E('useradd: invalid shell \'' + o.s + '\'', 3);
  R.addUser(n, name, { uid: o.u != null ? +o.u : null, gid, shell: o.s, home: o.d, gecos: o.c, pw: null });
  sup.forEach(g => n.groups[g].mem.push(name));
  if (!o.M) R.mkHome(n, name);
  const max = (R.read(n, '/etc/login.defs') || '').match(/^\s*PASS_MAX_DAYS\s+(\d+)/m); if (max) n.users[name].max = +max[1];
  return '';
};
C.adduser = C.useradd;
C.groupadd = (n, a) => { const r = R.needRoot(n, 'groupadd: Permission denied.'); if (r) return r; const [o, f] = opts(a, 'g'); const g = f[0];
  if (!g) return E('Usage: groupadd [options] GROUP', 2); if (n.groups[g]) return E("groupadd: group '" + g + "' already exists", 9);
  if (o.g != null && Object.values(n.groups).some(x => x.gid === +o.g)) return E("groupadd: GID '" + o.g + "' already exists", 4);
  R.addGroup(n, g, o.g != null ? +o.g : null, o.r); return ''; };
C.groupmod = (n, a) => { const [o, f] = opts(a, 'g,n'); const g = n.groups[f[0]]; if (!g) return E("groupmod: group '" + f[0] + "' does not exist", 6); if (o.g) g.gid = +o.g; if (o.n) { n.groups[o.n] = g; delete n.groups[f[0]]; } return ''; };
C.groupdel = (n, a) => { if (!n.groups[a[0]]) return E("groupdel: group '" + a[0] + "' does not exist", 6); delete n.groups[a[0]]; return ''; };
C.usermod = (n, a) => {
  const r = R.needRoot(n, 'usermod: Permission denied.'); if (r) return r;
  const [o, f] = opts(a, 'u,g,G,s,d,c,e,l'); const name = f[0]; const U = n.users[name]; if (!U) return E("usermod: user '" + (name || '') + "' does not exist", 6);
  if (o.G != null) { const gs = String(o.G).split(',').filter(Boolean); for (const g of gs) if (!n.groups[g]) return E("usermod: group '" + g + "' does not exist", 6);
    if (!o.a) Object.values(n.groups).forEach(g => g.mem = g.mem.filter(x => x !== name)); gs.forEach(g => { if (!n.groups[g].mem.includes(name)) n.groups[g].mem.push(name); }); }
  if (o.g) { if (!n.groups[o.g]) return E("usermod: group '" + o.g + "' does not exist", 6); U.gid = n.groups[o.g].gid; }
  if (o.s) U.shell = o.s; if (o.c != null) U.gecos = o.c;
  if (o.u != null) { if (Object.entries(n.users).some(([k, x]) => k !== name && x.uid === +o.u)) return E('usermod: UID \'' + o.u + '\' already exists', 4); const old = U.uid; U.uid = +o.u; for (const k of R.under(n, U.home)) if (n.fs[k].uid === old) n.fs[k].uid = U.uid; }
  if (o.d) { const old = U.home; U.home = o.d; if (o.m && n.fs[old]) { for (const k of R.under(n, old)) { n.fs[o.d + k.slice(old.length)] = n.fs[k]; delete n.fs[k]; } } }
  if (o.L && U.pw) U.locked = true; if (o.U) U.locked = false;
  return '';
};
C.userdel = (n, a) => { const r = R.needRoot(n, 'userdel: Permission denied.'); if (r) return r; const [o, f] = opts(a); const U = n.users[f[0]]; if (!U) return E("userdel: user '" + f[0] + "' does not exist", 6);
  if (o.r) for (const k of R.under(n, U.home)) delete n.fs[k]; Object.values(n.groups).forEach(g => g.mem = g.mem.filter(x => x !== f[0])); if (n.groups[f[0]] && n.groups[f[0]].gid === U.gid) delete n.groups[f[0]]; delete n.users[f[0]]; return ''; };
C.gpasswd = (n, a) => { const [o, f] = opts(a, 'a,d'); const g = f[0]; if (!n.groups[g]) return E("gpasswd: group '" + g + "' does not exist in /etc/group", 3);
  if (o.a) { if (!n.users[o.a]) return E("gpasswd: user '" + o.a + "' does not exist", 3); if (!n.groups[g].mem.includes(o.a)) n.groups[g].mem.push(o.a); return 'Adding user ' + o.a + ' to group ' + g + '\n'; }
  if (o.d) { n.groups[g].mem = n.groups[g].mem.filter(x => x !== o.d); return 'Removing user ' + o.d + ' from group ' + g + '\n'; } return ''; };
const pwCheck = p => !p ? 'BAD PASSWORD: The password is shorter than 8 characters' : p.length < 8 ? 'BAD PASSWORD: The password is shorter than 8 characters' : /^[a-z]+$/.test(p) ? 'BAD PASSWORD: The password fails the dictionary check - it is based on a dictionary word' : null;
R.setPw = (n, u, p) => { n.users[u].pw = p; n.users[u].locked = false; if (n.boot === 'chroot' && !n.policyLoaded) n.fs['/etc/shadow'].ctx = 'unlabeled_t'; };
C.passwd = (n, a, stdin) => {
  const [o, f] = opts(a, 'x,n,w'); const u = f[0] || n.user;
  if (!n.users[u]) return E('passwd: user \'' + u + '\' does not exist', 1);
  if (u !== n.user && !R.isRoot(n)) return E('passwd: Only root can specify a user name.');
  if (n.boot === 'chroot' && n.sysrootRo) return E('passwd: Authentication token manipulation error\npasswd: password unchanged');
  if (o.l) { n.users[u].locked = true; return 'Locking password for user ' + u + '.\npasswd: Success\n'; }
  if (o.u) { n.users[u].locked = false; return 'Unlocking password for user ' + u + '.\npasswd: Success\n'; }
  if (o.e) { n.users[u].expired = true; return 'Expiring password for user ' + u + '.\npasswd: Success\n'; }
  if (o.x) { n.users[u].max = +o.x; return 'Adjusting aging data for user ' + u + '.\npasswd: Success\n'; }
  if (o.stdin) { if (!R.isRoot(n)) return E('passwd: Only root can use the --stdin option.'); const p = (stdin || '').split('\n')[0]; R.setPw(n, u, p); return 'Changing password for user ' + u + '.\npasswd: all authentication tokens updated successfully.\n'; }
  n.pending = { prompt: 'New password: ', secret: true, cb: p1 => { n.pending = { prompt: 'Retype new password: ', secret: true, cb: p2 => { if (p1 !== p2) return 'Sorry, passwords do not match.\npasswd: Authentication token manipulation error\n'; R.setPw(n, u, p1); return (pwCheck(p1) ? pwCheck(p1) + '\n' : '') + 'passwd: all authentication tokens updated successfully.\n'; } }; return (pwCheck(p1) ? pwCheck(p1) + '\n' : ''); } };
  return 'Changing password for user ' + u + '.\n';
};
C.chpasswd = (n, a, stdin) => { const r = R.needRoot(n, 'chpasswd: Permission denied.'); if (r) return r; for (const l of (stdin || '').split('\n')) { const [u, p] = l.split(/:(.*)/); if (!u) continue; if (!n.users[u]) return E('chpasswd: (user ' + u + ') pam_chauthtok() failed, error:\nAuthentication token manipulation error'); R.setPw(n, u, p || ''); } return ''; };
C.chage = (n, a) => { const [o, f] = opts(a, 'M,m,W,E,d,I'); const U = n.users[f[0]]; if (!U) return E('chage: user \'' + f[0] + '\' does not exist in /etc/passwd');
  if (o.l) return 'Last password change\t\t\t\t\t: Dec 18, 2026\nPassword expires\t\t\t\t\t: ' + (U.max >= 99999 ? 'never' : 'in ' + U.max + ' days') + '\nMinimum number of days between password change\t\t: 0\nMaximum number of days between password change\t\t: ' + U.max + '\nNumber of days of warning before password expires\t: 7\n';
  const r = R.needRoot(n, 'chage: Permission denied.'); if (r) return r; if (o.M != null) U.max = +o.M; if (o.d != null) U.last = +o.d; return ''; };
C.getent = (n, a) => { const db = a[0], key = a[1]; const t = R.content(n, '/etc/' + db, {}) || ''; const l = t.split('\n').filter(x => x && (!key || x.split(':')[0] === key)); return l.length ? l.join('\n') + '\n' : { out: '', code: 2 }; };

/* login shells: su, sudo, ssh */
const pushSess = (n, user) => { n.stack.push({ user: n.user, cwd: n.cwd }); n.user = user; n.cwd = n.users[user].home && n.fs[n.users[user].home] ? n.users[user].home : '/'; };
R.pushSess = pushSess;
const shellOk = (n, u) => !/nologin|false/.test(n.users[u].shell);
C.su = (n, a) => {
  const args = a.filter(x => x !== '-' && x !== '-l' && x !== '--login'); const [o, f] = opts(args, 'c'); const u = f[0] || 'root';
  if (!n.users[u]) return E('su: user ' + u + ' does not exist or the user entry does not contain all the required fields');
  const go = () => { if (!shellOk(n, u)) return 'This account is currently not available.\n'; if (o.c) { const keep = n.user; n.user = u; const out = R.run(n, o.c); n.user = keep; return out ? out + '\n' : ''; } pushSess(n, u); n.suSess = true; return ''; };
  if (R.isRoot(n)) return go();
  n.pending = { prompt: 'Password: ', secret: true, cb: p => { if (!n.users[u].pw || p !== n.users[u].pw || n.users[u].locked) return 'su: Authentication failure\n'; return go(); } }; return '';
};
const sudoRules = n => { const files = ['/etc/sudoers'].concat(R.kids(n, '/etc/sudoers.d').map(k => '/etc/sudoers.d/' + k)); const rules = [];
  for (const f of files) for (const l of (R.read(n, f) || '').split('\n')) { const m = l.trim().match(/^(%?[\w.-]+)\s+ALL\s*=\s*\(\s*ALL(?:\s*:\s*ALL)?\s*\)\s*(NOPASSWD:\s*)?ALL\s*$/); if (m) rules.push({ who: m[1], nopw: !!m[2], file: f }); }
  return rules; };
R.sudoRules = sudoRules;
R.sudoOk = (n, u) => { const gs = R.ugroups(n, u); return sudoRules(n).filter(r => r.who === u || (r.who.startsWith('%') && gs.includes(r.who.slice(1)))); };
C.sudo = (n, a, stdin, io) => {
  let k = 0; const pre = []; while (k < a.length && /^-/.test(a[k])) { pre.push(a[k]); if (a[k] === '-u') pre.push(a[++k]); k++; } const [o] = opts(pre.filter(x => x !== '-E'), 'u'); const f = a.slice(k);
  if (R.isRoot(n)) { if (o.i || o.s) return ''; return R.exec(n, f, stdin, io); }
  const rs = R.sudoOk(n, n.user);
  const run = () => { if (o.i || o.s || (f[0] === 'su' && (f[1] === '-' || !f[1]))) { pushSess(n, 'root'); return ''; } const keep = n.user; n.user = 'root'; const r = R.exec(n, f, stdin, io); n.user = keep; return r; };
  if (!rs.length) { n.pending = { prompt: '[sudo] password for ' + n.user + ': ', secret: true, cb: p => p === n.users[n.user].pw ? n.user + ' is not in the sudoers file.  This incident will be reported.\n' : 'Sorry, try again.\n' }; return ''; }
  if (rs.some(r => r.nopw) || n.sudoTs) return run();
  n.pending = { prompt: '[sudo] password for ' + n.user + ': ', secret: true, cb: p => { if (p !== n.users[n.user].pw) return 'Sorry, try again.\nsudo: 1 incorrect password attempt\n'; n.sudoTs = true; const r = run(); return typeof r === 'string' ? r : (r.out || '') + (r.err || ''); } }; return '';
};
C.visudo = (n, a, s, io) => { const r = R.needRoot(n, 'visudo: /etc/sudoers: Permission denied'); if (r) return r; const [o, f] = opts(a, 'f');
  if (o.c) { const bad = ['/etc/sudoers'].concat(R.kids(n, '/etc/sudoers.d').map(k => '/etc/sudoers.d/' + k)).filter(p => (R.read(n, p) || '').split('\n').some(l => l.trim() && !l.trim().startsWith('#') && !/^(Defaults|%?[\w.-]+\s+ALL\s*=|@includedir|root\s+ALL)/.test(l.trim())));
    return bad.length ? E(bad[0] + ': syntax error') : '/etc/sudoers: parsed OK\n'; }
  return C.vim(n, [o.f || '/etc/sudoers'], s, io); };
C.ssh = (n, a, stdin, io) => {
  const [o, f] = opts(a, 'l,p,i,o'); let [t, ...cmd] = f; if (!t) return E('usage: ssh [-l login] destination [command]', 255);
  let u = o.l || n.user; if (t.includes('@')) [u, t] = t.split('@');
  const tn = /^(localhost|127\.0\.0\.1)$/.test(t) ? { node: n, ip: '127.0.0.1' } : R.resolve(n.world, t); if (!tn || !tn.node) return E('ssh: Could not resolve hostname ' + t + ': Name or service not known', 255);
  if (!R.reach(n, tn.ip)) return E('ssh: connect to host ' + t + ' port 22: No route to host', 255);
  const T = tn.node; if (T.boot !== 'up') return E('ssh: connect to host ' + t + ' port 22: Connection refused', 255);
  if (!T.users[u]) { n.pending = { prompt: u + '@' + t + "'s password: ", secret: true, cb: () => 'Permission denied, please try again.\n' }; return ''; }
  const login = () => { if (T.loginBroken) return 'Connection closed by ' + tn.ip + ' port 22\n'; if (!shellOk(T, u)) return 'This account is currently not available.\nConnection to ' + t + ' closed.\n';
    if (cmd.length) { const keep = [T.user, T.cwd]; T.user = u; T.cwd = T.users[u].home; const out = R.run(T, cmd.join(' ')); [T.user, T.cwd] = keep; return out ? out + '\n' : ''; }
    io && io.ssh && io.ssh(T, u, t); return 'Activate the web console with: systemctl enable --now cockpit.socket\n\nRegister this system with Red Hat Insights: insights-client --register\nLast login: Fri Dec 18 09:12:44 2026\n'; };
  const known = n.known = n.known || {}; let pre = '';
  if (!known[t]) { known[t] = 1; pre = "The authenticity of host '" + t + ' (' + tn.ip + ")' can't be established.\nED25519 key fingerprint is SHA256:" + btoa(t).slice(0, 20) + ".\nWarning: Permanently added '" + t + "' (ED25519) to the list of known hosts.\n"; }
  if (T.authKeys && T.authKeys[u] && T.authKeys[u].includes(n.user + '@' + n.name)) return pre + login();
  n.pending = { prompt: u + '@' + t + "'s password: ", secret: true, cb: p => (!T.users[u].pw || p !== T.users[u].pw || T.users[u].locked) ? (n.pending = null, 'Permission denied, please try again.\n') : login() };
  return pre;
};
C['ssh-keygen'] = (n) => { const h = n.users[n.user].home; R.write(n, h + '/.ssh/id_ed25519', 'PRIVATE KEY', { uid: R.uidOf(n, n.user), mode: 0o600 }); R.write(n, h + '/.ssh/id_ed25519.pub', 'ssh-ed25519 AAAA ' + n.user + '@' + n.name + '\n', { uid: R.uidOf(n, n.user) }); return 'Generating public/private ed25519 key pair.\nYour identification has been saved in ' + h + '/.ssh/id_ed25519\n'; };
C['ssh-copy-id'] = (n, a, s, io) => { let t = a.filter(x => !x.startsWith('-')).pop(); let u = n.user; if (t.includes('@')) [u, t] = t.split('@'); const tn = R.resolve(n.world, t); if (!tn || !tn.node) return E('ssh: Could not resolve hostname ' + t);
  const T = tn.node; n.pending = { prompt: u + '@' + t + "'s password: ", secret: true, cb: p => { if (p !== T.users[u].pw) return 'Permission denied, please try again.\n'; T.authKeys = T.authKeys || {}; (T.authKeys[u] = T.authKeys[u] || []).push(n.user + '@' + n.name); return '\nNumber of key(s) added: 1\n'; } }; return ''; };

/* ---------- ACL ---------- */
const bits = s => (s.includes('r') ? 4 : 0) | (s.includes('w') ? 2 : 0) | (s.includes('x') || s.includes('X') ? 1 : 0);
const bstr = b => (b & 4 ? 'r' : '-') + (b & 2 ? 'w' : '-') + (b & 1 ? 'x' : '-');
C.setfacl = (n, a) => {
  const [o, f] = opts(a, 'm,x,M'); const R_ = o.R; let err = '';
  const files = f; if (!files.length) return E('Usage: setfacl [-bkndRLP] { -m|-M|-x|-X ... } file ...', 2);
  for (const file of files) { const p = R.abs(n, file); if (!n.fs[p]) { err += 'setfacl: ' + file + ': No such file or directory\n'; continue; }
    if (!R.isRoot(n) && n.fs[p].uid !== R.uidOf(n, n.user)) { err += 'setfacl: ' + file + ': Operation not permitted\n'; continue; }
    for (const k of R_ ? R.under(n, p) : [p]) { const e = n.fs[k];
      if (o.b) { e.acl = null; e.dacl = null; continue; } if (o.k) { e.dacl = null; continue; }
      const specs = String(o.m || o.x || '').split(',').filter(Boolean);
      for (let sp of specs) { let def = false; if (/^d(efault)?:/.test(sp)) { def = true; sp = sp.replace(/^d(efault)?:/, ''); }
        const m = sp.match(/^(u|user|g|group|m|mask|o|other):([\w.-]*):?([rwxX-]*)$/); if (!m) { err += 'setfacl: Option -m: Invalid argument near character 1\n'; break; }
        const t = m[1][0], who = m[2], perm = bits(m[3]);
        if (who && t === 'u' && !n.users[who]) { err += 'setfacl: Option -m: Invalid argument near character 3\n'; break; }
        if (who && t === 'g' && !n.groups[who]) { err += 'setfacl: Option -m: Invalid argument near character 3\n'; break; }
        if (def && e.t !== 'd') continue;
        const tgt = def ? (e.dacl = e.dacl || {}) : (e.acl = e.acl || {});
        if (!who && (t === 'u' || t === 'g' || t === 'o')) { const sh = { u: 6, g: 3, o: 0 }[t]; if (!def) e.mode = (e.mode & ~(7 << sh)) | ((o.x ? 0 : perm) << sh); else tgt[t + ':'] = perm; continue; }
        if (t === 'm') { tgt.mask = perm; continue; }
        if (o.x) delete tgt[t + ':' + who]; else tgt[t + ':' + who] = perm;
        if (!def) tgt.mask = Object.entries(tgt).filter(([kk]) => /^[ug]:./.test(kk)).reduce((s, [, v]) => s | v, (e.mode >> 3) & 7);
      } } }
  return { out: '', err, code: err ? 1 : 0 };
};
C.getfacl = (n, a) => { let out = ''; for (const file of a.filter(x => !x.startsWith('-'))) { const p = R.abs(n, file); const e = n.fs[p]; if (!e) return E('getfacl: ' + file + ': No such file or directory');
  out += '# file: ' + p.slice(1) + '\n# owner: ' + R.uname(n, e.uid) + '\n# group: ' + R.gname(n, e.gid) + '\n' + (e.mode & 0o7000 ? '# flags: ' + (e.mode & 0o4000 ? 's' : '-') + (e.mode & 0o2000 ? 's' : '-') + (e.mode & 0o1000 ? 't' : '-') + '\n' : '') + 'user::' + bstr(e.mode >> 6 & 7) + '\n';
  const A = e.acl || {}; for (const [k, v] of Object.entries(A)) if (k.startsWith('u:') && k.length > 2) out += 'user:' + k.slice(2) + ':' + bstr(v) + '\n';
  out += 'group::' + bstr(e.mode >> 3 & 7) + '\n'; for (const [k, v] of Object.entries(A)) if (k.startsWith('g:') && k.length > 2) out += 'group:' + k.slice(2) + ':' + bstr(v) + '\n';
  if (A.mask != null) out += 'mask::' + bstr(A.mask) + '\n'; out += 'other::' + bstr(e.mode & 7) + '\n';
  if (e.dacl) { for (const [k, v] of Object.entries(e.dacl)) out += 'default:' + (k[0] === 'u' ? 'user' : k[0] === 'g' ? 'group' : k === 'mask' ? 'mask' : 'other') + ':' + (k.length > 2 ? k.slice(2) : '') + ':' + bstr(v) + '\n'; }
  out += '\n'; } return out; };

/* ---------- archives ---------- */
C.tar = (n, a) => {
  let flags = '', rest = []; const arr = a.slice(); if (arr[0] && !arr[0].startsWith('-') && /^[cxtvzjJfp]+$/.test(arr[0])) flags = arr.shift();
  for (let i = 0; i < arr.length; i++) { const x = arr[i]; if (/^-[cxtvzjJfpC]+$/.test(x)) flags += x.slice(1); else if (x === '--gzip') flags += 'z'; else if (x === '--bzip2') flags += 'j'; else if (x === '--xz') flags += 'J'; else if (x === '--create') flags += 'c'; else if (x === '--extract') flags += 'x'; else if (/^--file=/.test(x)) { flags += 'f'; rest.unshift(x.slice(7)); } else rest.push(x); }
  if (!/f/.test(flags)) return E('tar: Refusing to write archive contents to terminal (missing -f option?)', 2);
  let cdir = null; const ci = rest.indexOf('-C'); if (ci >= 0) { cdir = rest[ci + 1]; rest.splice(ci, 2); }
  const file = rest.shift(); const p = R.abs(n, file);
  if (/c/.test(flags)) {
    const z = /z/.test(flags) ? 'gzip' : /j/.test(flags) ? 'bzip2' : /J/.test(flags) ? 'xz' : /\.tar\.(gz|bz2|xz)$|\.tgz$/.test(file) && /a/.test(flags) ? ({ gz: 'gzip', bz2: 'bzip2', xz: 'xz' })[file.split('.').pop()] : null;
    if (!rest.length) return E("tar: Cowardly refusing to create an empty archive", 2);
    const snap = {}, srcs = []; let out = '';
    for (const s of rest) { const sp = R.abs(n, s); if (!n.fs[sp]) return E('tar: ' + s + ': Cannot stat: No such file or directory\ntar: Exiting with failure status due to previous errors', 2); srcs.push(sp);
      for (const k of R.under(n, sp)) { if (!R.can(n, k, 'r')) continue; snap[k] = R.clone(n.fs[k]); snap[k].c = n.fs[k].t === 'f' ? R.content(n, k, n.fs[k]) : ''; if (/v/.test(flags)) out += k.slice(1) + '\n'; } }
    if (!n.fs[R.dir(p)] || !R.can(n, R.dir(p), 'w')) return E('tar: ' + file + ': Cannot open: ' + (n.fs[R.dir(p)] ? 'Permission denied' : 'No such file or directory'), 2);
    const size = Math.max(512, Object.values(snap).reduce((s, e) => s + (e.c || '').length, 0) / (z ? 3 : 1) | 0);
    R.newEntry(n, p, 'f', { uid: R.uidOf(n, n.user), gid: n.users[n.user].gid }); Object.assign(n.fs[p], { c: '', size, meta: { tar: { z, srcs, files: snap } } });
    return (srcs.some(x => x.startsWith('/')) ? 'tar: Removing leading `/\' from member names\n' : '') + out;
  }
  const e = n.fs[p]; if (!e || !e.meta || !e.meta.tar) return E('tar: ' + file + ': Cannot open: No such file or directory\ntar: Error is not recoverable: exiting now', 2);
  if (/t/.test(flags)) return Object.keys(e.meta.tar.files).map(k => k.slice(1)).join('\n') + '\n';
  if (/x/.test(flags)) { const base = cdir ? R.abs(n, cdir) : n.cwd; for (const [k, v] of Object.entries(e.meta.tar.files)) n.fs[R.norm(base + k)] = R.clone(v); return ''; }
  return E('tar: You must specify one of the \'-Acdtrux\' options', 2);
};
['gzip', 'bzip2', 'xz'].forEach(z => { C[z] = (n, a) => { const f = a.find(x => !x.startsWith('-')); const p = R.abs(n, f); const e = n.fs[p]; if (!e) return E(z + ': ' + f + ': No such file or directory'); const ext = { gzip: '.gz', bzip2: '.bz2', xz: '.xz' }[z]; const np = p + ext; n.fs[np] = e; delete n.fs[p]; if (e.meta && e.meta.tar) e.meta.tar.z = z; return ''; }; });
C.zip = C.unzip = () => E('Lab: use tar with -z, -j or -J.');

/* ---------- cron ---------- */
C.crontab = (n, a, stdin, io) => {
  const [o, f] = opts(a, 'u'); const u = o.u || n.user; if (o.u && !R.isRoot(n)) return E('must be privileged to use -u');
  if (!n.users[u]) return E('crontab: user `' + u + "' unknown");
  const sp = '/var/spool/cron/' + u;
  if (o.l) { const c = R.read(n, sp); return c ? c : E('no crontab for ' + u); }
  if (o.r) { delete n.fs[sp]; return ''; }
  const install = t => { const bad = t.split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#') && !/^\w+=/.test(l)).find(l => !R.cronParse(l)); if (bad) return '"/tmp/crontab.Xq3s":1: bad minute\nerrors in crontab file, can\'t install.\n';
    R.mkdirp(n, '/var/spool/cron'); R.write(n, sp, t.endsWith('\n') ? t : t + '\n', { uid: n.users[u].uid, gid: n.users[u].gid, mode: 0o600, ctx: 'user_cron_spool_t' }); return 'crontab: installing new crontab\n'; };
  if (o.e) { io.edit({ path: '(crontab for ' + u + ')', text: R.read(n, sp) || '', save: t => { const m = install(t); if (/errors/.test(m)) throw { msg: m }; io.print && io.print(m.trim()); } }); return ''; }
  if (f[0] === '-' || (!f[0] && stdin)) return install(stdin || '');
  if (f[0]) { const t = R.read(n, R.abs(n, f[0])); if (t == null) return E(f[0] + ': No such file or directory'); return install(t); }
  return E('crontab: usage error: file name or - (for stdin) must be specified');
};
// cron field -> Set of values
R.cronField = (s, lo, hi) => { const out = new Set(); for (const part of s.split(',')) { const m = part.match(/^(\*|\d+(?:-\d+)?)(?:\/(\d+))?$/); if (!m) return null; let a = lo, b = hi; if (m[1] !== '*') { const [x, y] = m[1].split('-').map(Number); a = x; b = y != null ? y : (m[2] ? hi : x); } const st = +(m[2] || 1); if (a < lo || b > hi || a > b) return null; for (let v = a; v <= b; v += st) out.add(v); } return out; };
const DOW = { sun: 0, mon: 1, tue: 2, wed: 3, thu: 4, fri: 5, sat: 6 }, MON = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12 };
R.cronParse = l => { const f = l.trim().split(/\s+/); if (f.length < 6) return null; const fix = (s, map) => s.toLowerCase().replace(/[a-z]{3}/g, x => map[x] != null ? map[x] : x);
  const mi = R.cronField(f[0], 0, 59), h = R.cronField(f[1], 0, 23), d = R.cronField(f[2], 1, 31), mo = R.cronField(fix(f[3], MON), 1, 12); let w = R.cronField(fix(f[4], DOW).replace(/7/g, '0'), 0, 6);
  if (!mi || !h || !d || !mo || !w) return null; return { mi, h, d, mo, w, cmd: f.slice(5).join(' ') }; };

/* ---------- packages ---------- */
const PK = { httpd: 'AppStream', 'mod_ssl': 'AppStream', autofs: 'BaseOS', 'nfs-utils': 'BaseOS', 'container-tools': 'AppStream', podman: 'AppStream', 'mariadb-server': 'AppStream', php: 'AppStream', vsftpd: 'AppStream', bzip2: 'BaseOS', xz: 'BaseOS', 'policycoreutils-python-utils': 'AppStream', 'setroubleshoot-server': 'AppStream', 'vim-enhanced': 'AppStream', wget: 'AppStream', tmux: 'BaseOS', 'bash-completion': 'BaseOS', nginx: 'AppStream', 'cockpit': 'BaseOS', 'chrony': 'BaseOS', 'tuned': 'BaseOS', 'cronie': 'BaseOS', 'firewalld': 'BaseOS', 'lvm2': 'BaseOS', 'tar': 'BaseOS', 'git': 'AppStream' };
R.PK = PK; // the Ansible engine adds its packages here
const PKCMD = { podman: 'container-tools', httpd: 'httpd', automount: 'autofs', showmount: 'nfs-utils', sealert: 'setroubleshoot-server', wget: 'wget', bzip2: 'bzip2' };
R.repos = n => { const out = []; for (const k of R.kids(n, '/etc/yum.repos.d')) { if (!k.endsWith('.repo')) continue; let cur = null;
  for (const l of (R.read(n, '/etc/yum.repos.d/' + k) || '').split('\n')) { const t = l.trim(); let m;
    if ((m = t.match(/^\[([^\]]+)\]$/))) { cur = { id: m[1], file: k, enabled: true, gpg: null }; out.push(cur); }
    else if (cur && (m = t.match(/^(\w+)\s*=\s*(.*)$/))) { const key = m[1].toLowerCase(), v = m[2].trim(); if (key === 'baseurl') cur.url = v.split(/\s+/)[0]; if (key === 'enabled') cur.enabled = v !== '0'; if (key === 'gpgcheck') cur.gpg = v !== '0'; if (key === 'gpgkey') cur.key = v; if (key === 'name') cur.name = v; } } }
  return out; };
R.repoState = n => { const net = R.reach(n, n.world.classroomIp, true); const W = n.world.repo; const gGlobal = !/^\s*gpgcheck\s*=\s*0/m.test(R.read(n, '/etc/dnf/dnf.conf') || 'gpgcheck=1');
  return R.repos(n).filter(r => r.enabled).map(r => { const u = (r.url || '').replace(/\/+$/, ''); const which = u === W.BaseOS ? 'BaseOS' : u === W.AppStream ? 'AppStream' : null; return Object.assign(r, { ok: net && !!which, which, gpgOn: r.gpg == null ? gGlobal : r.gpg, keyOk: !!r.key || !!n.rpmKey, err: !r.url ? 'no baseurl' : !net ? "Curl error (6): Couldn't resolve host name for " + u + '/repodata/repomd.xml [Could not resolve host: content.example.com]' : !which ? 'Status code: 404 for ' + u + '/repodata/repomd.xml' : null }); }); };
C.dnf = C.yum = (n, a, stdin, io) => {
  const [o, f] = opts(a); const cmd = f[0];
  if (cmd === 'repolist' || cmd === 'rl') { const rs = R.repoState(n); if (!rs.length) return 'This system is not registered with an entitlement server. You can use subscription-manager to register.\n\nNo repositories available\n'; let out = 'repo id' + ' '.repeat(28) + 'repo name\n'; let err = ''; for (const r of rs) { if (r.err) err += "Errors during downloading metadata for repository '" + r.id + "':\n  - " + r.err + "\nError: Failed to download metadata for repo '" + r.id + "'\n"; out += pad(r.id, 35) + (r.name || r.id) + '\n'; } return { out, err, code: err ? 1 : 0 }; }
  if (cmd === 'config-manager') { const r = R.needRoot(n, 'Error: This command has to be run with superuser privileges (under the root user on most systems).'); if (r) return r; const url = o['add-repo'] || f[1]; if (!url) return E('Error: no repo given'); const id = url.replace(/^\w+:\/\//, '').replace(/[/:]/g, '_'); R.write(n, '/etc/yum.repos.d/' + id + '.repo', '[' + id + ']\nname=created by dnf config-manager from ' + url + '\nbaseurl=' + url + '\nenabled=1\n'); return 'Adding repo from: ' + url + '\n'; }
  if (cmd === 'list' && f[1] === 'installed') return 'Installed Packages\n' + Object.keys(n.pkgs).sort().map(p => pad(p + '.x86_64', 40) + pad('1.0-1.el9', 20) + '@anaconda').join('\n') + '\n';
  if (cmd === 'clean' || cmd === 'makecache') return cmd === 'clean' ? '0 files removed\n' : 'Metadata cache created.\n';
  if (cmd === 'install' || cmd === 'in' || cmd === 'remove' || cmd === 'erase' || cmd === 'update' || cmd === 'upgrade') {
    const r = R.needRoot(n, 'Error: This command has to be run with superuser privileges (under the root user on most systems).'); if (r) return r;
    const want = f.slice(1).map(p => p.replace(/^@/, '')); if (cmd === 'remove' || cmd === 'erase') { want.forEach(p => delete n.pkgs[p]); return 'Removed:\n  ' + want.join('\n  ') + '\n\nComplete!\n'; }
    const rs = R.repoState(n); if (!rs.length) return E('Error: There are no enabled repositories in "/etc/yum.repos.d", "/etc/yum/repos.d", "/etc/distro.repos.d".');
    let err = rs.filter(x => x.err).map(x => "Errors during downloading metadata for repository '" + x.id + "':\n  - " + x.err).join('\n'); if (err) return E(err + "\nError: Failed to download metadata for repo '" + rs.find(x => x.err).id + "': Cannot download repomd.xml: Cannot download repodata/repomd.xml: All mirrors were tried", 1);
    const have = new Set(rs.filter(x => x.ok).map(x => x.which)); const todo = [];
    for (const p of want) { if (!PK[p]) return E('No match for argument: ' + p + '\nError: Unable to find a match: ' + p); if (n.pkgs[p]) continue; if (!have.has(PK[p])) return E('No match for argument: ' + p + '\nError: Unable to find a match: ' + p); todo.push(p); }
    if (!todo.length) return 'Package ' + want.join(' ') + ' is already installed.\nDependencies resolved.\nNothing to do.\nComplete!\n';
    const g = rs.find(x => x.ok && todo.some(p => PK[p] === x.which) && x.gpgOn && !x.keyOk); if (g) return E('warning: /var/cache/dnf/' + g.id + '/packages/' + todo[0] + '-1.0-1.el9.x86_64.rpm: Header V3 RSA/SHA256 Signature, key ID fd431d51: NOKEY\nPublic key for ' + todo[0] + '-1.0-1.el9.x86_64.rpm is not installed\nThe downloaded packages were saved in cache until the next successful transaction.\nError: GPG check FAILED');
    if (!o.y && !o.assumeyes) { n.pending = { prompt: 'Is this ok [y/N]: ', cb: x => /^y/i.test(x.trim()) ? R.pkgInstall(n, todo) : 'Operation aborted.\n' }; return 'Dependencies resolved.\n' + todo.map(p => ' ' + pad(p, 30) + pad('x86_64', 10) + pad('1.0-1.el9', 14) + PK[p]).join('\n') + '\n\nTransaction Summary\nInstall  ' + todo.length + ' Package(s)\n\n'; }
    return R.pkgInstall(n, todo);
  }
  if (cmd === 'search' || cmd === 'info' || cmd === 'provides') return Object.keys(PK).filter(p => !f[1] || p.includes(f[1].replace(/\*/g, ''))).map(p => p + '.x86_64 : ' + p + ' package').join('\n') + '\n';
  return E('Lab dnf supports: repolist, install, remove, list installed, config-manager --add-repo, search, clean all');
};
R.pkgInstall = (n, todo) => { for (const p of todo) { n.pkgs[p] = true; const h = R.PKHOOK[p]; if (h) h(n); if (p === 'container-tools') n.pkgs.podman = true; } return 'Installing:\n' + todo.map(p => '  ' + p).join('\n') + '\n\nInstalled:\n  ' + todo.map(p => p + '-1.0-1.el9.x86_64').join('  ') + '\n\nComplete!\n'; };
R.PKHOOK = {
  httpd: n => { R.unit(n, 'httpd', 'The Apache HTTP Server'); R.mkdirp(n, '/var/www/html'); R.mkdirp(n, '/etc/httpd/conf.d'); if (!n.fs['/etc/httpd/conf/httpd.conf']) R.write(n, '/etc/httpd/conf/httpd.conf', 'ServerRoot "/etc/httpd"\nListen 80\nUser apache\nGroup apache\nDocumentRoot "/var/www/html"\nIncludeOptional conf.d/*.conf\n'); if (!n.users.apache) R.addUser(n, 'apache', { uid: 48, home: '/usr/share/httpd', shell: '/sbin/nologin' }); },
  autofs: n => { R.unit(n, 'autofs', 'Automounts filesystems on demand'); if (!n.fs['/etc/auto.master']) R.write(n, '/etc/auto.master', '#\n# Sample auto.master file\n#\n/misc\t/etc/auto.misc\n/net\t-hosts\n+dir:/etc/auto.master.d\n+auto.master\n'); R.mkdirp(n, '/etc/auto.master.d'); if (!n.fs['/etc/auto.misc']) R.write(n, '/etc/auto.misc', '#\n# This is an automounter map\n#cd\t\t-fstype=iso9660,ro,nosuid,nodev\t:/dev/cdrom\n'); },
  'nfs-utils': n => { R.unit(n, 'nfs-server', 'NFS server and services'); },
  'container-tools': n => { n.pkgs.podman = true; }, podman: n => { n.pkgs['container-tools'] = true; },
  vsftpd: n => R.unit(n, 'vsftpd', 'Vsftpd ftp daemon'), 'mariadb-server': n => R.unit(n, 'mariadb', 'MariaDB 10.5 database server'), nginx: n => R.unit(n, 'nginx', 'The nginx HTTP and reverse proxy server')
};
C.rpm = (n, a) => { const [o, f] = opts(a); if (o.import || a.includes('--import')) { n.rpmKey = true; return ''; } if (o.q && o.a) return Object.keys(n.pkgs).map(p => p + '-1.0-1.el9.x86_64').join('\n') + '\n'; if (o.q) { const p = f[0]; return n.pkgs[p] ? p + '-1.0-1.el9.x86_64\n' : { out: 'package ' + p + ' is not installed\n', code: 1 }; } return E('Lab rpm supports: -q, -qa, --import'); };

/* ---------- systemd units ---------- */
R.unit = (n, name, desc, o = {}) => { if (!n.units[name]) n.units[name] = Object.assign({ desc, active: false, enabled: false, failed: false }, o); return n.units[name]; };
R.unitStart = {}; // name -> fn(n) returning an error line or null
const unitName = s => s.replace(/\.service$/, '').replace(/\.socket$/, '');
C.systemctl = (n, a, stdin, io) => {
  const [o, f] = opts(a); if (o.user) return R.userctl(n, f, io);
  const cmd = f[0] || 'list-units';
  if (cmd === 'reboot' || cmd === 'poweroff') return C.reboot(n, [], stdin, io);
  if (cmd === 'daemon-reload') { n.fstabDirty = false; return ''; }
  if (cmd === 'list-units' || cmd === 'list-unit-files') return '  UNIT' + ' '.repeat(32) + 'LOAD   ACTIVE SUB     DESCRIPTION\n' + Object.entries(n.units).filter(([, u]) => cmd === 'list-unit-files' || u.active || o.all).map(([k, u]) => '  ' + pad(k + '.service', 36) + 'loaded ' + pad(u.active ? 'active' : u.failed ? 'failed' : 'inactive', 7) + pad(u.active ? 'running' : 'dead', 8) + (cmd === 'list-unit-files' ? (u.enabled ? 'enabled' : 'disabled') : u.desc)).join('\n') + '\n';
  if (cmd === 'get-default') return 'multi-user.target\n';
  if (cmd === 'set-default') { n.defTarget = f[1]; return 'Removed "/etc/systemd/system/default.target".\nCreated symlink /etc/systemd/system/default.target → /usr/lib/systemd/system/' + f[1] + '.\n'; }
  const names = f.slice(1).map(unitName); if (!names.length) return E('Too few arguments.');
  let out = '', err = '';
  for (const s of names) {
    const u = n.units[s]; if (!u) { err += (cmd === 'status' ? 'Unit ' + s + '.service could not be found.' : 'Failed to ' + cmd + ' ' + s + '.service: Unit ' + s + '.service not found.') + '\n'; continue; }
    if (cmd === 'status') { out += (u.active ? '● ' : u.failed ? '× ' : '○ ') + s + '.service - ' + u.desc + '\n     Loaded: loaded (/usr/lib/systemd/system/' + s + '.service; ' + (u.enabled ? 'enabled' : 'disabled') + '; preset: disabled)\n     Active: ' + (u.active ? 'active (running) since Fri 2026-12-18 09:30:12 EST' : u.failed ? 'failed (Result: exit-code)' : 'inactive (dead)') + '\n' + (u.failed && u.why ? '\nDec 18 09:31:02 ' + n.H() + ' ' + s + '[2211]: ' + u.why + '\nDec 18 09:31:02 ' + n.H() + ' systemd[1]: ' + s + '.service: Main process exited, code=exited, status=1/FAILURE\n' : '') + '\n'; continue; }
    if (cmd === 'is-active') { out += (u.active ? 'active' : u.failed ? 'failed' : 'inactive') + '\n'; if (!u.active) return { out, code: 3 }; continue; }
    if (cmd === 'is-enabled') { out += (u.enabled ? 'enabled' : 'disabled') + '\n'; if (!u.enabled) return { out, code: 1 }; continue; }
    const r = R.needRoot(n, '==== AUTHENTICATING FOR org.freedesktop.systemd1.manage-units ====\nAuthentication is required to ' + cmd + " '" + s + ".service'.\nFailed to " + cmd + ' ' + s + '.service: Access denied'); if (r) return r;
    if (cmd === 'enable' || cmd === 'disable') { u.enabled = cmd === 'enable'; out += cmd === 'enable' ? 'Created symlink /etc/systemd/system/multi-user.target.wants/' + s + '.service → /usr/lib/systemd/system/' + s + '.service.\n' : 'Removed "/etc/systemd/system/multi-user.target.wants/' + s + '.service".\n'; if (!o.now) continue; }
    if (cmd === 'mask') { u.masked = true; u.enabled = false; continue; } if (cmd === 'unmask') { u.masked = false; continue; }
    if (cmd === 'stop' || (cmd === 'disable' && o.now)) { u.active = false; u.failed = false; if (R.onStop[s]) R.onStop[s](n); continue; }
    if (cmd === 'start' || cmd === 'restart' || cmd === 'reload' || cmd === 'try-restart' || cmd === 'reload-or-restart' || (cmd === 'enable' && o.now)) {
      if (u.masked) { err += 'Failed to start ' + s + '.service: Unit ' + s + '.service is masked.\n'; continue; }
      const why = R.unitStart[s] ? R.unitStart[s](n) : null;
      if (why) { u.active = false; u.failed = true; u.why = why; n.journal.push([s, why]); err += 'Job for ' + s + '.service failed because the control process exited with error code.\nSee "systemctl status ' + s + '.service" and "journalctl -xeu ' + s + '.service" for details.\n'; continue; }
      u.active = true; u.failed = false; u.why = null; if (R.onStart[s]) R.onStart[s](n); continue; }
    err += 'Unknown command verb ' + cmd + '.\n';
  }
  return { out, err, code: err ? 1 : 0 };
};
R.onStart = {}; R.onStop = {};
C.service = (n, a) => C.systemctl(n, [a[1], a[0]]);
C.journalctl = (n, a) => { const [o, f] = opts(a, 'u'); const u = o.u ? unitName(o.u) : null; const l = n.journal.filter(j => !u || j[0] === u); return l.length ? l.map(j => 'Dec 18 09:31:02 ' + n.H() + ' ' + j[0] + '[2211]: ' + j[1]).join('\n') + '\n' : '-- No entries --\n'; };
C.ps = n => '    PID TTY          TIME CMD\n' + Object.entries(n.units).filter(([, u]) => u.active).map(([k], i) => lpad(800 + i * 7, 7) + ' ?        00:00:00 ' + k).join('\n') + '\n';
C.ss = C.netstat = n => { let o = 'State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process\n'; o += 'LISTEN 0      128          0.0.0.0:22         0.0.0.0:*     users:(("sshd"))\n'; if (n.units.httpd && n.units.httpd.active) for (const p of R.httpdPorts(n)) o += 'LISTEN 0      511                *:' + p + '            *:*     users:(("httpd"))\n'; if (n.units.chronyd && n.units.chronyd.active) o += 'UNCONN 0      0          127.0.0.1:323        0.0.0.0:*     users:(("chronyd"))\n'; return o; };

/* ---------- SELinux ---------- */
C.getenforce = n => (n.se.mode === 'enforcing' ? 'Enforcing' : n.se.mode === 'permissive' ? 'Permissive' : 'Disabled') + '\n';
C.setenforce = (n, a) => { const r = R.needRoot(n, 'setenforce: setenforce() failed'); if (r) return r; if (n.se.mode === 'disabled') return E('setenforce: SELinux is disabled'); const v = String(a[0]).toLowerCase(); if (v === '0' || v === 'permissive') n.se.mode = 'permissive'; else if (v === '1' || v === 'enforcing') n.se.mode = 'enforcing'; else return E('usage:  setenforce [ Enforcing | Permissive | 1 | 0 ]'); return ''; };
C.sestatus = n => { const cfg = ((R.read(n, '/etc/selinux/config') || '').match(/^SELINUX=(\w+)/m) || [])[1] || 'enforcing'; return 'SELinux status:                 enabled\nSELinuxfs mount:                /sys/fs/selinux\nLoaded policy name:             targeted\nCurrent mode:                   ' + n.se.mode + '\nMode from config file:          ' + cfg + '\nPolicy MLS status:              enabled\n'; };
C.getsebool = (n, a) => { const ks = a.includes('-a') ? Object.keys(n.se.bools) : a; let out = ''; for (const k of ks) { const b = n.se.bools[k]; if (!b) return E('Error getting active value for ' + k); out += k + ' --> ' + (b.rt ? 'on' : 'off') + '\n'; } return out; };
C.setsebool = (n, a) => { const r = R.needRoot(n, 'Could not change active booleans: Permission denied'); if (r) return r; const [o, f] = opts(a); for (let i = 0; i < f.length; i += 2) { const b = n.se.bools[f[i]]; if (!b) return E('Boolean ' + f[i] + ' is not defined'); const v = /^(1|on|true)$/i.test(f[i + 1]); b.rt = v; if (o.P) b.perm = v; } return ''; };
C.restorecon = (n, a) => { const r = R.needRoot(n, 'restorecon: Permission denied'); if (r) return r; const [o, f] = opts(a); let out = '';
  for (const x of f) { const p = R.abs(n, x); if (!n.fs[p]) return E('restorecon: lstat(' + x + ') failed: No such file or directory'); for (const k of (o.R || o.r) ? R.under(n, p) : [p]) { const t = R.defCtx(n, k); if (n.fs[k].ctx !== t) { if (o.v) out += 'Relabeled ' + k + ' from unconfined_u:object_r:' + n.fs[k].ctx + ':s0 to unconfined_u:object_r:' + t + ':s0\n'; n.fs[k].ctx = t; } } }
  return out; };
C.chcon = (n, a) => { const [o, f] = opts(a, 't'); for (const x of f) { const p = R.abs(n, x); if (!n.fs[p]) return E("chcon: cannot access '" + x + "': No such file or directory"); for (const k of o.R ? R.under(n, p) : [p]) n.fs[k].ctx = o.t; } return ''; };
C.semanage = (n, a) => {
  const sub = a[0]; const [o, f] = opts(a.slice(1).map(x => x === '--add' ? '-a' : x === '--delete' ? '-d' : x === '--type' ? '-t' : x === '--proto' ? '-p' : x === '--list' ? '-l' : x === '--modify' ? '-m' : x), 't,p');
  if (sub === 'port') {
    if (o.l) { let out = 'SELinux Port Type              Proto    Port Number\n\n'; for (const [t, ps] of Object.entries(n.se.ports)) { for (const pr of ['tcp', 'udp']) { const l = ps.filter(x => x.endsWith('/' + pr)).map(x => x.split('/')[0]); if (l.length) out += pad(t, 31) + pad(pr, 9) + l.join(', ') + '\n'; } } return out; }
    const r = R.needRoot(n, 'ValueError: SELinux policy is not managed or store cannot be accessed.'); if (r) return r;
    const port = f[0]; if (!o.p || !port) return E('usage: semanage port [-h] [-n] [-N] [-S STORE] [ --add -t TYPE -p PROTOCOL -r RANGE port_name | port_range\nsemanage port: error: the following arguments are required: -p/--proto');
    const k = port + '/' + o.p;
    if (o.a || o.m) { if (!o.t) return E('ValueError: Type is required'); const exists = Object.values(n.se.ports).some(l => l.includes(k)); if (exists && o.a && !(n.se.ports[o.t] || []).includes(k)) return E('ValueError: Port ' + o.p + '/' + port + ' already defined'); Object.values(n.se.ports).forEach(l => { const i = l.indexOf(k); if (i >= 0 && o.m) l.splice(i, 1); }); (n.se.ports[o.t] = n.se.ports[o.t] || []).push(k); return ''; }
    if (o.d) { for (const l of Object.values(n.se.ports)) { const i = l.indexOf(k); if (i >= 0) l.splice(i, 1); } return ''; }
  }
  if (sub === 'fcontext') {
    if (o.l) return n.se.fctx.map(x => pad(x.re, 50) + 'all files          system_u:object_r:' + x.t + ':s0').join('\n') + '\n/var/www(/.*)?                                     all files          system_u:object_r:httpd_sys_content_t:s0\n';
    const r = R.needRoot(n, 'ValueError: SELinux policy is not managed or store cannot be accessed.'); if (r) return r;
    const re = f[0]; if (!re) return E('semanage fcontext: error: path is required');
    if (o.a || o.m) { if (!o.t) return E('ValueError: Type is required'); n.se.fctx = n.se.fctx.filter(x => x.re !== re); n.se.fctx.push({ re, t: o.t }); return ''; }
    if (o.d) { n.se.fctx = n.se.fctx.filter(x => x.re !== re); return ''; }
  }
  if (sub === 'boolean') { if (o.l) return Object.entries(n.se.bools).map(([k, b]) => pad(k, 40) + '(' + (b.rt ? 'on ' : 'off') + '  ,  ' + (b.perm ? 'on' : 'off') + ')').join('\n') + '\n'; const on = a.includes('--on') || a.includes('-1'); const name = f[0]; const b = n.se.bools[name]; if (!b) return E('ValueError: Boolean ' + name + ' is not defined'); b.rt = b.perm = on; return ''; }
  return E('usage: semanage {import,export,login,user,port,ibpkey,ibendport,interface,module,node,fcontext,boolean,permissive,dontaudit} ...');
};
C.ausearch = (n, a) => { const l = n.audit; return l.length ? l.map(x => '----\ntime->Fri Dec 18 09:31:02 2026\ntype=AVC msg=audit(1797599462.211:512): avc:  denied  { ' + x + ' } for  pid=2211 comm="httpd" scontext=system_u:system_r:httpd_t:s0 tclass=tcp_socket permissive=0').join('\n') + '\n' : '<no matches>\n'; };
C.sealert = (n, a) => n.audit.length ? n.audit.map(x => 'SELinux is preventing /usr/sbin/httpd from ' + x + '\n\n*****  Plugin bind_ports (99.5 confidence) suggests   ************************\n\nIf you want to allow /usr/sbin/httpd to bind to network port <PORT>\nThen you need to modify the port type.\nDo\n# semanage port -a -t PORT_TYPE -p tcp <PORT>\n    where PORT_TYPE is one of the following: http_cache_port_t, http_port_t, ...\n').join('\n') : 'No alerts\n';
R.httpdPorts = n => { const conf = (R.read(n, '/etc/httpd/conf/httpd.conf') || '') + R.kids(n, '/etc/httpd/conf.d').map(k => R.read(n, '/etc/httpd/conf.d/' + k) || '').join('\n'); return [...new Set([...conf.matchAll(/^\s*Listen\s+(?:[\d.]+:)?(\d+)/gm)].map(m => +m[1]))]; };
R.unitStart.httpd = n => { for (const p of R.httpdPorts(n)) { const ok = (n.se.ports.http_port_t || []).includes(p + '/tcp'); if (!ok && n.se.mode === 'enforcing') { n.audit.push('name_bind } for  src=' + p); return '(13)Permission denied: AH00072: make_sock: could not bind to address [::]:' + p; } } return null; };

/* ---------- firewalld ---------- */
const SVCPORT = { http: '80/tcp', https: '443/tcp', ssh: '22/tcp', nfs: '2049/tcp', ftp: '21/tcp', mysql: '3306/tcp', dns: '53/udp', ntp: '123/udp', cockpit: '9090/tcp', 'dhcpv6-client': '546/udp' };
C['firewall-cmd'] = (n, a) => {
  if (!n.units.firewalld || !n.units.firewalld.active) return E('FirewallD is not running', 252);
  if (a.includes('--state')) return 'running\n';
  const r = R.needRoot(n, 'Authorization failed.\n    Make sure polkit agent is running or run the application as superuser.'); if (r) return r;
  const perm = a.includes('--permanent'); const T = perm ? n.fw.perm : n.fw.rt; let out = '';
  for (const x of a) { const m = x.match(/^--(add|remove)-(service|port)=(.+)$/); if (m) { const list = m[2] === 'service' ? T.services : T.ports; const v = m[3];
      if (m[2] === 'service' && !SVCPORT[v]) return E('Error: INVALID_SERVICE: ' + v, 101); if (m[2] === 'port' && !/^\d+(-\d+)?\/(tcp|udp)$/.test(v)) return E('Error: INVALID_PORT: ' + v, 102);
      if (m[1] === 'add') { if (list.includes(v)) out += 'Warning: ALREADY_ENABLED: ' + v + '\n'; else list.push(v); } else { const i = list.indexOf(v); if (i >= 0) list.splice(i, 1); else out += 'Warning: NOT_ENABLED: ' + v + '\n'; } }
    if (x === '--reload') { n.fw.rt = R.clone(n.fw.perm); }
    if (x === '--runtime-to-permanent') n.fw.perm = R.clone(n.fw.rt); }
  if (a.includes('--list-all')) return 'public (active)\n  target: default\n  interfaces: eth0\n  services: ' + T.services.join(' ') + '\n  ports: ' + T.ports.join(' ') + '\n  protocols: \n  forward: yes\n  masquerade: no\n  rich rules: \n';
  if (a.includes('--list-services')) return T.services.join(' ') + '\n'; if (a.includes('--list-ports')) return T.ports.join(' ') + '\n';
  if (a.includes('--get-default-zone')) return 'public\n'; if (a.includes('--get-services')) return Object.keys(SVCPORT).join(' ') + '\n';
  return out + 'success\n';
};
R.fwOpen = (n, port, proto = 'tcp') => { if (!n.units.firewalld || !n.units.firewalld.active) return true; const T = n.fw.rt; return T.ports.includes(port + '/' + proto) || T.services.some(s => SVCPORT[s] === port + '/' + proto); };

/* ---------- network ---------- */
const ipn = s => s.split('.').reduce((x, o) => x * 256 + +o, 0);
R.sameNet = (a, b, len) => { const m = len === 0 ? 0 : 2 ** 32 - 2 ** (32 - len); return Math.floor(ipn(a) / 2 ** (32 - len)) === Math.floor(ipn(b) / 2 ** (32 - len)) && m >= 0; };
// reachability from node n to an IP; far=true means through the gateway
R.reach = (n, ip, needDns) => { const me = n.ip; if (!me || !me.addr) return false; const [a, len] = me.addr.split('/'); const W = n.world;
  if (needDns && !(me.dns || []).includes(W.dns)) return false;
  if (ip === a || ip === '127.0.0.1') return true;
  if (R.sameNet(a, ip, +len)) { const t = Object.values(W.nodes).find(x => x.ip && x.ip.addr && x.ip.addr.split('/')[0] === ip); return !!t || ip === W.gw || ip === W.registryIp; }
  return me.gw === W.gw && R.sameNet(a, W.gw, +len) && (ip === W.classroomIp || ip === W.registryIp); };
R.resolve = (W, h) => { h = h.toLowerCase(); for (const [k, nd] of Object.entries(W.nodes)) { const names = [k, nd.fqdn, nd.fqdn.split('.')[0]]; if (names.includes(h) || (nd.ip && nd.ip.addr && nd.ip.addr.split('/')[0] === h) || h === nd.spec.ipGiven) return { node: nd, ip: nd.spec.ipGiven }; }
  if (/^(classroom|content)\.example\.com$/.test(h) || h === W.classroomIp) return { ip: W.classroomIp, host: 'classroom' };
  if (h === W.registry || h === W.registryIp) return { ip: W.registryIp, host: 'registry' };
  if (/^\d+\.\d+\.\d+\.\d+$/.test(h)) return { ip: h };
  return null; };
R.conApply = (n, name) => { const c = n.con[name]; if (!c) return false; if (c.method === 'manual' && c.addr) n.ip = { addr: c.addr, gw: c.gw || null, dns: (c.dns || '').split(/[ ,]+/).filter(Boolean) }; else if (c.method === 'auto') n.ip = n.spec.dhcp ? R.clone(n.spec.dhcp) : null; else n.ip = null; c.up = true; return true; };
C.nmcli = (n, a) => {
  const args = a.filter(x => !/^-[tp]$/.test(x)); const obj = (args[0] || 'g').toLowerCase(); const verb = (args[1] || 'show').toLowerCase();
  if (/^g/.test(obj)) return 'STATE      CONNECTIVITY  WIFI-HW  WIFI     WWAN-HW  WWAN\n' + (n.ip ? 'connected  full' : 'disconnected  none') + '          enabled  enabled  enabled  enabled\n';
  if (/^d/.test(obj)) return 'DEVICE  TYPE      STATE      CONNECTION\neth0    ethernet  ' + (n.ip ? 'connected  ' : 'disconnected ') + Object.keys(n.con).find(k => n.con[k].up) + '\nlo      loopback  connected (externally)  lo\n';
  if (!/^c/.test(obj)) return E('Error: argument \'' + obj + "' not understood. Try passing --help instead.");
  if (/^s/.test(verb)) { const name = args.slice(2).join(' '); if (name) { const c = n.con[name]; if (!c) return E('Error: ' + name + ' - no such connection profile.', 10);
      return 'connection.id:                          ' + name + '\nconnection.interface-name:              ' + c.dev + '\nconnection.autoconnect:                 ' + (c.auto ? 'yes' : 'no') + '\nipv4.method:                            ' + c.method + '\nipv4.dns:                               ' + (c.dns || '--') + '\nipv4.addresses:                         ' + (c.addr || '--') + '\nipv4.gateway:                           ' + (c.gw || '--') + '\n' + (n.ip && c.up ? 'IP4.ADDRESS[1]:                         ' + n.ip.addr + '\nIP4.GATEWAY:                            ' + (n.ip.gw || '--') + '\nIP4.DNS[1]:                             ' + ((n.ip.dns || [])[0] || '--') + '\n' : ''); }
    return 'NAME                UUID                                  TYPE      DEVICE\n' + Object.entries(n.con).map(([k, c]) => pad(k, 20) + pad(c.uuid, 38) + 'ethernet  ' + (c.up ? c.dev : '--')).join('\n') + '\nlo                  ' + pad('6f1e1b3d-0001-4c3a-9e7f-5d8a2b1c0d9e', 38) + 'loopback  lo\n'; }
  const r = R.needRoot(n, 'Error: Failed to modify connection: Insufficient privileges'); if (r) return r;
  if (/^(mod|modify)$/.test(verb)) { const name = args[2]; const c = n.con[name]; if (!c) return E('Error: unknown connection \'' + name + "'.", 10);
    for (let i = 3; i < args.length; i += 2) { const k = args[i].replace(/^\+/, ''), v = args[i + 1] || '', plus = args[i].startsWith('+');
      if (k === 'ipv4.addresses' || k === 'ip4') { if (!/^\d+\.\d+\.\d+\.\d+\/\d+$/.test(v.split(',')[0].trim())) return E("Error: failed to modify ipv4.addresses: invalid IP address: Invalid IPv4 address '" + v + "'.", 2); c.addr = v.split(',')[0].trim(); }
      else if (k === 'ipv4.gateway' || k === 'gw4') c.gw = v; else if (k === 'ipv4.dns') c.dns = plus && c.dns ? c.dns + ' ' + v : v; else if (k === 'ipv4.method') { if (!/^(auto|manual|disabled|link-local)$/.test(v)) return E("Error: failed to modify ipv4.method: '" + v + "' not among [auto, link-local, manual, shared, disabled]."); c.method = v; }
      else if (k === 'connection.autoconnect' || k === 'autoconnect') c.auto = /^(yes|true|1)$/.test(v); else if (k === 'ipv4.dns-search') c.search = v; else if (k === 'connection.interface-name' || k === 'ipv6.method' || k === 'ipv6.addresses') { }
      else return E("Error: invalid property '" + k + "'.", 2); }
    if (c.method === 'manual' && !c.addr) return E("Error: Failed to modify connection '" + name + "': ipv4.addresses: this property cannot be empty for 'method=manual'", 4);
    if (c.addr && c.method === 'auto') c.method = 'manual';
    return ''; }
  if (verb === 'up') { const name = args[2]; if (!n.con[name]) return E('Error: unknown connection \'' + name + "'.", 10); Object.values(n.con).forEach(c => c.up = false); R.conApply(n, name); return 'Connection successfully activated (D-Bus active path: /org/freedesktop/NetworkManager/ActiveConnection/' + (2 + Math.floor(Math.random() * 6)) + ')\n'; }
  if (verb === 'down') { const c = n.con[args[2]]; if (c) { c.up = false; n.ip = null; } return "Connection '" + args[2] + "' successfully deactivated.\n"; }
  if (verb === 'reload') return '';
  if (verb === 'add') { const kv = {}; for (let i = 2; i < args.length; i += 2) kv[args[i]] = args[i + 1]; const name = kv['con-name'] || kv['connection.id'] || 'ethernet-' + (kv.ifname || 'eth0'); n.con[name] = { dev: kv.ifname || 'eth0', uuid: R.uuid(), method: kv['ipv4.method'] || (kv.ip4 || kv['ipv4.addresses'] ? 'manual' : 'auto'), addr: kv.ip4 || kv['ipv4.addresses'] || null, gw: kv.gw4 || kv['ipv4.gateway'] || null, dns: kv['ipv4.dns'] || '', auto: true, up: false }; return "Connection '" + name + "' (" + n.con[name].uuid + ') successfully added.\n'; }
  if (/^(del|delete)$/.test(verb)) { delete n.con[args[2]]; return "Connection '" + args[2] + "' successfully deleted.\n"; }
  return E('Error: argument \'' + verb + "' not understood.");
};
C.ip = (n, a) => { const o = (a[0] || 'a')[0];
  if (o === 'a') return '1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n    inet 127.0.0.1/8 scope host lo\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP\n    link/ether 52:54:00:' + (n.name === 'node1' ? '00:fa:0a' : '01:fa:0b') + ' brd ff:ff:ff:ff:ff:ff\n' + (n.ip ? '    inet ' + n.ip.addr + ' brd ' + n.ip.addr.replace(/\d+\/\d+$/, '255') + ' scope global noprefixroute eth0\n' : '');
  if (o === 'r') return n.ip ? (n.ip.gw ? 'default via ' + n.ip.gw + ' dev eth0 proto static metric 100\n' : '') + n.ip.addr.replace(/\d+\/(\d+)$/, '0/$1') + ' dev eth0 proto kernel scope link src ' + n.ip.addr.split('/')[0] + ' metric 100\n' : '';
  return E('Lab ip supports: ip a, ip r'); };
C.ifconfig = (n) => C.ip(n, ['a']);
C.ping = (n, a) => { const t = a.filter(x => !x.startsWith('-') && !/^\d+$/.test(x)).pop(); const r = R.resolve(n.world, t || ''); if (!r) return E('ping: ' + t + ': Name or service not known', 2);
  if (!/^\d/.test(t) && !(n.ip && (n.ip.dns || []).includes(n.world.dns)) && !r.node) return E('ping: ' + t + ': Temporary failure in name resolution', 2);
  if (!R.reach(n, r.ip)) return { out: 'PING ' + t + ' (' + r.ip + ') 56(84) bytes of data.\n' + (n.ip ? 'From ' + n.ip.addr.split('/')[0] + ' icmp_seq=1 Destination Host Unreachable\n' : 'ping: connect: Network is unreachable\n') + '\n--- ' + t + ' ping statistics ---\n3 packets transmitted, 0 received, +3 errors, 100% packet loss\n', code: 1 };
  return 'PING ' + t + ' (' + r.ip + ') 56(84) bytes of data.\n' + [1, 2, 3].map(i => '64 bytes from ' + r.ip + ': icmp_seq=' + i + ' ttl=64 time=0.' + (300 + i * 41) + ' ms').join('\n') + '\n\n--- ' + t + ' ping statistics ---\n3 packets transmitted, 3 received, 0% packet loss, time 2003ms\n'; };
C.hostnamectl = (n, a) => { if (a[0] === 'set-hostname' || a[0] === 'hostname') { const r = R.needRoot(n, 'Could not set static hostname: Access denied'); if (r) return r; R.write(n, '/etc/hostname', a[1] + '\n'); n.rtHost = null; return ''; }
  return '     Static hostname: ' + n.H() + '\n           Icon name: computer-vm\n             Chassis: vm\n    Operating System: Red Hat Enterprise Linux 9.4 (Plow)\n              Kernel: Linux 5.14.0-427.13.1.el9_4.x86_64\n'; };
C.nmtui = () => E('Lab: nmtui needs a full terminal; use nmcli.');

/* ---------- time, tuned ---------- */
C.timedatectl = (n, a) => { if (a[0] === 'set-timezone') { const r = R.needRoot(n, 'Failed to set time zone: Access denied'); if (r) return r; if (!/^[A-Z][\w]+\/[\w_+-]+$|^UTC$/.test(a[1] || '')) return E('Failed to set time zone: Invalid or not installed time zone \'' + a[1] + "'"); n.tz = a[1]; return ''; }
  if (a[0] === 'set-ntp') { if (n.units.chronyd) { n.units.chronyd.enabled = n.units.chronyd.active = /^(true|yes|1)$/.test(a[1]); } return ''; } if (a[0] === 'list-timezones') return 'America/New_York\nAsia/Baku\nAsia/Kolkata\nEurope/London\nUTC\n';
  return '               Local time: Fri 2026-12-18 09:40:01 EST\n                Time zone: ' + n.tz + '\nSystem clock synchronized: ' + (n.units.chronyd && n.units.chronyd.active && R.chronySrv(n).length ? 'yes' : 'no') + '\n              NTP service: ' + (n.units.chronyd && n.units.chronyd.active ? 'active' : 'inactive') + '\n'; };
R.chronySrv = n => ((n.units.chronyd && n.units.chronyd.conf) || '').split('\n').map(l => l.trim().match(/^(server|pool)\s+(\S+)/)).filter(Boolean).map(m => m[2]);
R.onStart.chronyd = n => { n.units.chronyd.conf = R.read(n, '/etc/chrony.conf') || ''; };
C.chronyc = (n, a) => { if (!n.units.chronyd || !n.units.chronyd.active) return E('506 Cannot talk to daemon'); const s = R.chronySrv(n);
  return 'MS Name/IP address         Stratum Poll Reach LastRx Last sample\n===============================================================================\n' + s.map(h => { const r = R.resolve(n.world, h); const ok = r && R.reach(n, r.ip, true) && r.host === 'classroom'; return (ok ? '^* ' : '^? ') + pad(h, 27) + (ok ? '8   6   377    23   +12us[ +15us] +/-  412us' : '0   7     0     -     +0ns[   +0ns] +/-    0ns'); }).join('\n') + '\n'; };
C['tuned-adm'] = (n, a) => { if (!n.units.tuned || !n.units.tuned.active) return E('Cannot talk to TuneD daemon via DBus. Is TuneD daemon running?');
  if (a[0] === 'active') return 'Current active profile: ' + n.tuned.active + '\n'; if (a[0] === 'recommend') return n.tuned.rec + '\n';
  if (a[0] === 'list') return 'Available profiles:\n' + ['accelerator-performance', 'balanced', 'desktop', 'hpc-compute', 'latency-performance', 'network-latency', 'network-throughput', 'powersave', 'throughput-performance', 'virtual-guest', 'virtual-host'].map(p => '- ' + pad(p, 26) + '- profile').join('\n') + '\nCurrent active profile: ' + n.tuned.active + '\n';
  if (a[0] === 'profile') { const r = R.needRoot(n, 'Cannot set profile: Access denied'); if (r) return r; if (!/^(accelerator-performance|balanced|desktop|hpc-compute|latency-performance|network-latency|network-throughput|powersave|throughput-performance|virtual-guest|virtual-host)$/.test(a[1] || '')) return E('Requested profile \'' + a[1] + "' doesn't exist."); n.tuned.active = a[1]; return ''; }
  if (a[0] === 'verify') return 'Verification succeeded, current system settings match the preset profile.\n'; if (a[0] === 'off') { n.tuned.active = 'none'; return ''; } return E('usage: tuned-adm [-h] {list,active,off,profile,recommend,verify,auto_profile,profile_mode}'); };

/* ---------- autofs and NFS ---------- */
R.nfsOk = (n, spec) => { const m = spec.match(/^([\w.-]+):(\/\S*)$/); if (!m) return false; const r = R.resolve(n.world, m[1]); if (!r || r.host !== 'classroom' || !R.reach(n, r.ip, !/^\d/.test(m[1]))) return false; return Object.keys(n.world.nfs).some(e => m[2] === e || m[2].startsWith(e + '/')) && !!n.world.nfsDirs[m[2].replace(/\/$/, '')]; };
C.showmount = (n, a) => { const h = a.filter(x => !x.startsWith('-'))[0]; const r = R.resolve(n.world, h || ''); if (!r || r.host !== 'classroom' || !R.reach(n, r.ip, true)) return E('clnt_create: RPC: Unable to receive'); return 'Export list for ' + h + ':\n' + Object.keys(n.world.nfs).map(e => pad(e, 20) + '*').join('\n') + '\n'; };
R.autoMaps = n => { const out = []; const master = (R.read(n, '/etc/auto.master') || '') + '\n' + R.kids(n, '/etc/auto.master.d').filter(k => k.endsWith('.autofs')).map(k => R.read(n, '/etc/auto.master.d/' + k) || '').join('\n');
  for (const l of master.split('\n')) { const t = l.trim(); if (!t || t.startsWith('#') || t.startsWith('+')) continue; const [mp, map, ...op] = t.split(/\s+/); if (!map || map === '-hosts') continue; const mt = R.read(n, map.startsWith('/') ? map : '/etc/' + map); if (mt == null) continue;
    for (const ml of mt.split('\n')) { const mtt = ml.trim(); if (!mtt || mtt.startsWith('#')) continue; const parts = mtt.split(/\s+/); const key = parts[0]; let opt = '', loc = parts[1]; if (parts[1] && parts[1].startsWith('-')) { opt = parts[1]; loc = parts[2]; } if (loc) out.push({ mp: R.norm(mp), key, opt, loc, mopt: op.join(' ') }); } }
  return out; };
R.autofsHit = (n, p) => { if (!n.units.autofs || !n.units.autofs.active) return; for (const m of n.autoLive || []) { if (!p.startsWith(m.mp + '/')) continue; const key = p.slice(m.mp.length + 1).split('/')[0]; const mpath = m.mp + '/' + key; if (n.mounts.some(x => x.dir === mpath)) return;
    const ent = m.ents.find(e => e.key === key) || m.ents.find(e => e.key === '*'); if (!ent) return; const loc = ent.loc.replace(/&/g, key);
    if (!R.nfsOk(n, loc)) return; const ex = n.world.nfsDirs[loc.split(':')[1].replace(/\/$/, '')]; R.mkdirp(n, mpath); n.fs[mpath].ctx = 'nfs_t';
    for (const [f, o] of Object.entries(ex.files || {})) R.mk(n, mpath + '/' + f, o.t || 'f', { uid: o.uid, gid: o.gid, mode: o.mode, c: o.c || '', ctx: 'nfs_t' });
    n.fs[mpath].uid = ex.uid; n.fs[mpath].gid = ex.gid; n.fs[mpath].mode = ex.mode || 0o700; n.mounts.push({ dev: loc, dir: mpath, type: 'nfs4', opts: (ent.opt || '-rw').replace(/^-/, '').replace(/fstype=\w+,?/, '') || 'rw', auto: true }); } };
R.onStart.autofs = n => { const maps = R.autoMaps(n); const by = {}; for (const m of maps) (by[m.mp] = by[m.mp] || { mp: m.mp, ents: [] }).ents.push(m); n.autoLive = Object.values(by); for (const m of n.autoLive) { R.mkdirp(n, m.mp); n.fs[m.mp].ctx = 'autofs_t'; } };
R.onStop.autofs = n => { n.mounts = n.mounts.filter(m => !m.auto); n.autoLive = []; };
R.unitStart.autofs = n => { if (!n.pkgs.autofs) return 'autofs not installed'; return null; };

/* ---------- web client ---------- */
const httpGet = (n, url) => { const m = url.match(/^(https?):\/\/([^/:]+)(?::(\d+))?(\/[^\s]*)?$/); if (!m) return { err: 'curl: (3) URL using bad/illegal format or missing URL' };
  const host = m[2], port = +(m[3] || (m[1] === 'https' ? 443 : 80)), path = m[4] || '/'; const r = R.resolve(n.world, host); if (!r) return { err: 'curl: (6) Could not resolve host: ' + host };
  if (!/^\d/.test(host) && !r.node && !(n.ip && (n.ip.dns || []).includes(n.world.dns))) return { err: 'curl: (6) Could not resolve host: ' + host };
  if (r.host === 'classroom') { if (!R.reach(n, r.ip)) return { err: 'curl: (7) Failed to connect to ' + host + ' port ' + port + ': No route to host' }; const f = n.world.http[path]; return f != null ? { body: f } : { code: 404, body: '<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>\n' }; }
  const T = r.node; if (!T) return { err: 'curl: (7) Failed to connect to ' + host + ' port ' + port + ': No route to host' };
  const local = T === n; if (!local && !R.reach(n, r.ip)) return { err: 'curl: (7) Failed to connect to ' + host + ' port ' + port + ': No route to host' };
  if (!T.units.httpd || !T.units.httpd.active || !R.httpdPorts(T).includes(port)) return { err: 'curl: (7) Failed to connect to ' + host + ' port ' + port + ': Connection refused' };
  if (!local && !R.fwOpen(T, port)) return { err: 'curl: (7) Failed to connect to ' + host + ' port ' + port + ': No route to host' };
  const root = ((R.read(T, '/etc/httpd/conf/httpd.conf') || '').match(/^\s*DocumentRoot\s+"?([^"\s]+)/m) || [])[1] || '/var/www/html';
  const fp = R.realpath(T, R.norm(root + (path.endsWith('/') ? path + 'index.html' : path))); const e = T.fs[fp];
  if (!e) return { code: 404, body: '<!doctype html><html><head><title>404 Not Found</title></head><body><h1>Not Found</h1><p>The requested URL was not found on this server.</p></body></html>\n' };
  const okCtx = ['httpd_sys_content_t', 'httpd_sys_rw_content_t', 'public_content_t', 'httpd_sys_script_exec_t'].includes(e.ctx);
  if ((T.se.mode === 'enforcing' && !okCtx) || !(e.mode & 0o004) || !R.canPath(T, fp, 'apache')) { if (!okCtx) T.audit.push('read } for  name="' + R.base(fp) + '" scontext=httpd_t tcontext=' + e.ctx); return { code: 403, body: '<!doctype html><html><head><title>403 Forbidden</title></head><body><h1>Forbidden</h1><p>You don\'t have permission to access this resource.</p></body></html>\n' }; }
  return { body: R.content(T, fp, e) }; };
R.httpGet = httpGet;
C.curl = (n, a) => { const [o, f] = opts(a, 'o,X,H,d,u,w'); const url = f.find(x => /^https?:/.test(x)) || (f[0] && !/^https?:/.test(f[0]) ? 'http://' + f[0] : null); if (!url) return E('curl: try \'curl --help\' for more information', 2);
  const r = R.httpGet(n, url); if (r.err) return E(r.err, 7); const body = r.body;
  if (o.o || o.O) { const p = R.abs(n, o.o || R.base(url)); if (!R.can(n, R.dir(p), 'w')) return E('curl: (23) Failure writing output to destination'); if (!n.fs[p]) R.newEntry(n, p, 'f', { uid: R.uidOf(n, n.user), gid: n.users[n.user].gid }); n.fs[p].c = body; return '  % Total    % Received % Xferd  Average Speed   Time\n100  ' + body.length + '  100  ' + body.length + '    0     0   ' + body.length + '      0 --:--:-- --:--:--\n'; }
  if (o.I) return 'HTTP/1.1 ' + (r.code || 200) + (r.code === 403 ? ' Forbidden' : r.code === 404 ? ' Not Found' : ' OK') + '\nServer: Apache/2.4.57 (Red Hat Enterprise Linux)\n';
  return body; };
C.wget = (n, a) => { const [o, f] = opts(a, 'O,P'); const url = f.find(x => /^https?:/.test(x)); if (!url) return E('wget: missing URL'); const r = R.httpGet(n, url); if (r.err) return E(r.err.replace(/^curl: \(\d+\) /, 'wget: '), 4); if (r.code && r.code >= 400) return E('ERROR ' + r.code + '.', 8);
  const p = R.abs(n, o.O || ((o.P ? o.P + '/' : '') + (R.base(url) || 'index.html'))); if (!R.can(n, R.dir(p), 'w')) return E(R.base(p) + ': Permission denied'); if (!n.fs[p]) R.newEntry(n, p, 'f', { uid: R.uidOf(n, n.user), gid: n.users[n.user].gid }); n.fs[p].c = r.body;
  return "--2026-12-18 09:44:10--  " + url + "\nHTTP request sent, awaiting response... 200 OK\nLength: " + r.body.length + "\nSaving to: '" + R.base(p) + "'\n\n" + R.base(p) + '      100%[===================>]\n'; };
})();
