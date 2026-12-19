/* NetOps Cert Lab: Ansible engine, part 2 (config, inventory, collections, facts, modules).
   Modules change the simulated RHEL nodes directly or through the node's own commands,
   report "changed" only when something changed, and support check mode. */
(function () {
'use strict';
const R = window.RHEL, A = window.ANS, AErr = A.AErr;
const sort = o => { if (Array.isArray(o)) return o.map(sort); if (o && typeof o === 'object' && !A.isU(o)) { const r = {}; for (const k of Object.keys(o).sort()) if (o[k] !== undefined) r[k] = sort(o[k]); return r; } return o; };
A.json1 = o => JSON.stringify(sort(o)).replace(/":/g, '": ').replace(/,"/g, ', "');
A.json4 = o => JSON.stringify(sort(o), null, 4);
const norm = R.norm;
A.absP = (base, p, home) => { p = String(p); if (p === '~' || p.startsWith('~/')) p = home + p.slice(1); return norm(p.startsWith('/') ? p : base + '/' + p); };

/* ---------- ansible.cfg ---------- */
A.cfg = (ctl, cwd, user) => {
  const home = ctl.users[user] ? ctl.users[user].home : '/root';
  for (const p of [cwd + '/ansible.cfg', home + '/.ansible.cfg', '/etc/ansible/ansible.cfg']) { const t = R.read(ctl, norm(p)); if (t != null) { const ini = A.ini(t); const dir = R.dir(norm(p));
    const g = (s, k) => ini[s] && ini[s][k] != null ? ini[s][k] : null;
    return { file: norm(p), dir, home, ini, d: k => g('defaults', k), pe: k => g('privilege_escalation', k), path: v => A.absP(dir, v, home) }; } }
  return { file: null, dir: cwd, home, ini: { _order: [] }, d: () => null, pe: () => null, path: v => A.absP(cwd, v, home) };
};
const boolS = v => v === true || /^(true|yes|on|1)$/i.test(String(v == null ? '' : v));
A.boolS = boolS;

/* ---------- inventory ---------- */
const expandRange = h => { const m = h.match(/^(.*)\[(\w+):(\w+)\](.*)$/); if (!m) return [h]; const out = []; const num = /^\d+$/.test(m[2]);
  if (num) { const w = m[2].length; for (let i = +m[2]; i <= +m[3]; i++) out.push(...expandRange(m[1] + (m[2].startsWith('0') ? String(i).padStart(w, '0') : i) + m[4])); }
  else for (let c = m[2].charCodeAt(0); c <= m[3].charCodeAt(0); c++) out.push(...expandRange(m[1] + String.fromCharCode(c) + m[4]));
  return out; };
const kvParse = s => { const o = {}; const re = /(\w+)=("(?:[^"\\]|\\.)*"|'[^']*'|\S+)/g; let m; while ((m = re.exec(s))) { let v = m[2]; if (/^["']/.test(v)) v = v.slice(1, -1); o[m[1]] = /^\d+$/.test(v) ? +v : /^(true|false)$/i.test(v) ? /^true$/i.test(v) : v; } return o; };
A.kvParse = kvParse;
A.inventory = (src, file) => {
  const inv = { hosts: {}, order: [], groups: { all: { hosts: [], children: [], vars: {} }, ungrouped: { hosts: [], children: [], vars: {} } }, file, warn: [] };
  const G = g => inv.groups[g] || (inv.groups[g] = { hosts: [], children: [], vars: {} });
  const H = (h, vars) => { if (!inv.hosts[h]) { inv.hosts[h] = { vars: {} }; inv.order.push(h); } Object.assign(inv.hosts[h].vars, vars || {}); };
  const t = String(src || '');
  const yamlish = /^\s*(all|[\w-]+):\s*$/m.test(t.split('\n').find(l => l.trim() && !/^\s*#/.test(l)) || '') && !/^\s*\[/m.test(t);
  if (yamlish) { let y; try { y = A.yaml(t, file); } catch (e) { throw new AErr('Unable to parse ' + file + ' as an inventory source'); }
    const walk = (g, d) => { G(g); if (!d) return; for (const [h, hv] of Object.entries(d.hosts || {})) { H(h, hv || {}); if (g !== 'all') G(g).hosts.push(h); } Object.assign(G(g).vars, d.vars || {});
      for (const [c, cd] of Object.entries(d.children || {})) { if (g !== 'all' && !G(g).children.includes(c)) G(g).children.push(c); walk(c, cd); } };
    for (const [g, d] of Object.entries(y || {})) walk(g, d);
  } else {
    let sec = null, kind = null;
    for (const raw of t.split('\n')) { const l = raw.replace(/\s[#;].*$/, '').trim(); if (!l || /^[#;]/.test(l)) continue;
      const m = l.match(/^\[([^\]:]+)(?::(\w+))?\]$/); if (m) { sec = m[1].trim(); kind = m[2] || 'hosts'; if (!/^(hosts|children|vars)$/.test(kind)) throw new AErr(file + ':' + ' Section [' + sec + ':' + kind + '] has unknown type: ' + kind); G(sec); continue; }
      if (/^\[/.test(l)) throw new AErr('Unable to parse ' + file + ' as an inventory source');
      const [name, ...rest] = l.split(/\s+/);
      if (!sec || kind === 'hosts') { for (const h of expandRange(name)) { H(h, kvParse(rest.join(' '))); if (sec && sec !== 'all' && !G(sec).hosts.includes(h)) G(sec).hosts.push(h); } }
      else if (kind === 'children') { if (!G(sec).children.includes(name)) G(sec).children.push(name); G(name); }
      else if (kind === 'vars') { const kv = l.match(/^([^=\s]+)\s*=\s*(.*)$/); if (kv) { let v = kv[2].trim(); if (/^["'].*["']$/.test(v)) v = v.slice(1, -1); G(sec).vars[kv[1]] = /^\d+$/.test(v) ? +v : v; } }
    }
  }
  // children that were never defined as groups with hosts are still groups; ungrouped hosts
  const inAny = new Set(); for (const [g, d] of Object.entries(inv.groups)) if (g !== 'all' && g !== 'ungrouped') d.hosts.forEach(h => inAny.add(h));
  inv.groups.ungrouped.hosts = inv.order.filter(h => !inAny.has(h)); inv.groups.all.hosts = inv.order.slice();
  inv.groups.all.children = ['ungrouped'].concat(Object.keys(inv.groups).filter(g => g !== 'all' && g !== 'ungrouped' && !Object.values(inv.groups).some(x => x.children.includes(g))));
  return inv;
};
// all hosts of a group, children included, in inventory order
A.groupHosts = (inv, g, seen = new Set()) => { const d = inv.groups[g]; if (!d || seen.has(g)) return []; seen.add(g); if (g === 'all') return inv.order.slice();
  const s = new Set(d.hosts); for (const c of d.children) A.groupHosts(inv, c, seen).forEach(h => s.add(h)); return inv.order.filter(h => s.has(h)); };
// groups a host is in, parents first (used for variable precedence)
A.hostGroups = (inv, h) => { const depth = {}; const dep = (g, seen = new Set()) => { if (depth[g] != null) return depth[g]; if (seen.has(g)) return 0; seen.add(g); const parents = Object.keys(inv.groups).filter(p => inv.groups[p].children.includes(g) && p !== 'all'); return depth[g] = parents.length ? 1 + Math.max(...parents.map(p => dep(p, seen))) : 1; };
  return Object.keys(inv.groups).filter(g => g !== 'all' && A.groupHosts(inv, g).includes(h)).sort((a, b) => dep(a) - dep(b) || (a < b ? -1 : 1)); };
A.groupsVar = inv => { const o = {}; for (const g of Object.keys(inv.groups)) o[g] = A.groupHosts(inv, g); return o; };
A.match = (inv, pat) => {
  if (Array.isArray(pat)) pat = pat.join(','); pat = String(pat == null ? '' : pat).trim(); const warn = [];
  const one = p => { if (p === 'all' || p === '*') return inv.order.slice(); if (inv.groups[p]) return A.groupHosts(inv, p); if (inv.hosts[p]) return [p];
    if (/[*?]/.test(p)) { const re = new RegExp('^' + p.replace(/[.+^$(){}|\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$'); const s = new Set(); inv.order.filter(h => re.test(h)).forEach(h => s.add(h)); Object.keys(inv.groups).filter(g => re.test(g)).forEach(g => A.groupHosts(inv, g).forEach(h => s.add(h))); return inv.order.filter(h => s.has(h)); }
    if (/^localhost$|^127\.0\.0\.1$/.test(p)) return ['localhost'];
    warn.push('Could not match supplied host pattern, ignoring: ' + p); return []; };
  const parts = pat.split(/[,:]/).map(x => x.trim()).filter(Boolean); let set = new Set(); const inter = [], excl = [];
  for (const p of parts) { if (p.startsWith('&')) inter.push(one(p.slice(1))); else if (p.startsWith('!')) excl.push(one(p.slice(1))); else one(p).forEach(h => set.add(h)); }
  for (const i of inter) set = new Set([...set].filter(h => i.includes(h))); for (const x of excl) x.forEach(h => set.delete(h));
  const order = inv.order.concat(set.has('localhost') && !inv.hosts.localhost ? ['localhost'] : []);
  return { hosts: order.filter(h => set.has(h)), warn };
};

/* ---------- collections and roles on disk ---------- */
A.collPaths = (cfg, pbdir) => { const v = cfg.d('collections_path') || cfg.d('collections_paths'); const base = v ? v.split(':').map(cfg.path) : [cfg.home + '/.ansible/collections', '/usr/share/ansible/collections'];
  return (pbdir ? [pbdir + '/collections'] : []).concat(base); };
A.collections = (ctl, cfg, pbdir) => { const out = {}; for (const p of A.collPaths(cfg, pbdir)) { const root = norm(p + '/ansible_collections');
  for (const k of Object.keys(ctl.fs)) { const m = k.match(/^(.*)\/ansible_collections\/(\w+)\/(\w+)\/MANIFEST\.json$/); if (m && norm(m[1] + '/ansible_collections') === root) { const fq = m[2] + '.' + m[3]; if (!out[fq]) { let ver = '*'; try { ver = JSON.parse(R.read(ctl, k)).collection_info.version; } catch (e) {} out[fq] = { path: R.dir(k), ver, root }; } } } }
  return out; };
A.rolePaths = (cfg, pbdir) => { const v = cfg.d('roles_path'); const base = v ? v.split(':').map(cfg.path) : [cfg.home + '/.ansible/roles', '/usr/share/ansible/roles', '/etc/ansible/roles'];
  return [...new Set((pbdir ? [pbdir + '/roles'] : []).concat(base).concat(pbdir ? [pbdir] : []).map(norm))]; };
A.findRole = (ctl, cfg, pbdir, name) => {
  const m = String(name).match(/^(\w+)\.(\w+)\.(\w+)$/);
  if (m) { const c = A.collections(ctl, cfg, pbdir)[m[1] + '.' + m[2]]; if (c && ctl.fs[c.path + '/roles/' + m[3]]) return { path: c.path + '/roles/' + m[3], name: m[3], fq: name, sys: m[1] === 'redhat' }; return null; }
  for (const p of A.rolePaths(cfg, pbdir)) { const d = norm(p + '/' + name); if (ctl.fs[d] && ctl.fs[d].t === 'd' && (ctl.fs[d + '/tasks'] || ctl.fs[d + '/meta'] || ctl.fs[d + '/handlers'])) return { path: d, name, sys: /^rhel-system-roles\./.test(name) }; }
  return null; };

/* ---------- connection to a managed node ---------- */
A.connect = (run, h) => {
  const W = run.ctl.world, hv = run.hostVars(h); if (h === 'localhost') return { T: run.ctl, ru: run.user };
  const addr = String(hv.ansible_host || h); const r = R.resolve(W, addr);
  if (!r || !r.node) return { err: 'Failed to connect to the host via ssh: ssh: Could not resolve hostname ' + addr + ': Name or service not known' };
  const T = r.node; const ru = String(run.opts.user || run.playUser || hv.ansible_user || hv.ansible_ssh_user || run.cfg.d('remote_user') || run.user);
  if (!R.reach(run.ctl, r.ip) || T.boot !== 'up') return { err: 'Failed to connect to the host via ssh: ssh: connect to host ' + addr + ' port 22: No route to host' };
  if (!T.users[ru]) return { err: 'Failed to connect to the host via ssh: ' + ru + '@' + addr + ': Permission denied (publickey,gssapi-keyex,gssapi-with-mic,password).' };
  const keyOk = T.authKeys && T.authKeys[ru] && T.authKeys[ru].includes(run.user + '@' + run.ctl.name);
  const pw = hv.ansible_password || hv.ansible_ssh_pass || run.opts.connPw;
  if (!keyOk && !(pw && pw === T.users[ru].pw && !T.users[ru].locked)) return { err: 'Failed to connect to the host via ssh: ' + ru + '@' + addr + ': Permission denied (publickey,gssapi-keyex,gssapi-with-mic,password).' };
  return { T, ru };
};
A.becomeOk = (T, ru, pw) => { if (T.users[ru] && T.users[ru].uid === 0) return null; const rs = R.sudoOk(T, ru); if (!rs.length) return pw ? 'Incorrect sudo password' : 'Missing sudo password';
  if (rs.some(r => r.nopw)) return null; if (pw && pw === T.users[ru].pw) return null; return pw ? 'Incorrect sudo password' : 'Missing sudo password'; };

/* ---------- facts ---------- */
const gb = mib => mib >= 1024 ? (mib / 1024).toFixed(2) + ' GB' : mib.toFixed(2) + ' MB';
A.facts = T => {
  const ip = T.ip && T.ip.addr ? T.ip.addr.split('/')[0] : T.spec.ipGiven; const hw = T.hw || { mem: 1763, bios: '1.15.0-1.el9', cpu: 2 };
  const fq = /\./.test(T.H()) ? T.H() : T.fqdn; const devices = {};
  for (const [d, D] of Object.entries(T.disks)) { const parts = {}; for (const p of D.parts || []) parts[d + p.n] = { size: gb(p.end - p.start), start: String(p.start * 2048), sectors: String((p.end - p.start) * 2048), uuid: (T.blk['/dev/' + d + p.n] || {}).uuid || null };
    devices[d] = { size: gb(D.size), partitions: parts, model: null, vendor: '0x1af4', rotational: '1', removable: '0', host: 'SCSI storage controller: Red Hat, Inc. Virtio block device', sectors: String(D.size * 2048), sectorsize: '512', holders: [], virtual: 1 }; }
  const vgs = {}, lvs = {}, pvs = {};
  for (const [vg, V] of Object.entries(T.vgs)) { const F = R.vgFree(T, vg); vgs[vg] = { size_g: (F.tot * V.pe / 1024).toFixed(2), free_g: (F.free * V.pe / 1024).toFixed(2), num_lvs: String(Object.keys(T.lvs).filter(k => k.startsWith(vg + '/')).length), num_pvs: String(V.pvs.length) }; }
  for (const [k, L] of Object.entries(T.lvs)) { const [vg, lv] = k.split('/'); lvs[lv] = { vg, size_g: (L.le * T.vgs[vg].pe / 1024).toFixed(2) }; }
  for (const [d, P] of Object.entries(T.pvs)) pvs[d] = { vg: P.vg || '', size_g: (R.devSize(T, d) / 1024).toFixed(2), free_g: '0' };
  return { hostname: fq.split('.')[0], nodename: fq, fqdn: fq, domain: fq.split('.').slice(1).join('.'),
    default_ipv4: { address: ip, interface: 'eth0', netmask: '255.255.255.0', network: ip.replace(/\.\d+$/, '.0'), gateway: (T.ip && T.ip.gw) || '172.25.250.254', macaddress: '52:54:00:' + ip.split('.').slice(1).map(x => (+x).toString(16).padStart(2, '0')).join(':'), type: 'ether' },
    all_ipv4_addresses: [ip], interfaces: ['lo', 'eth0'], eth0: { device: 'eth0', active: true, ipv4: { address: ip, netmask: '255.255.255.0' } }, dns: { nameservers: (T.ip && T.ip.dns) || [] },
    memtotal_mb: hw.mem, memfree_mb: Math.round(hw.mem * 0.62), swaptotal_mb: 1023, processor_count: hw.cpu, processor_vcpus: hw.cpu, processor_cores: 1,
    bios_version: hw.bios, bios_vendor: 'SeaBIOS', bios_date: '04/01/2014', product_name: 'KVM', system_vendor: 'Red Hat', virtualization_type: 'kvm', virtualization_role: 'guest',
    distribution: 'RedHat', distribution_major_version: '9', distribution_version: '9.4', distribution_release: 'Plow', os_family: 'RedHat', system: 'Linux', kernel: '5.14.0-427.13.1.el9_4.x86_64', architecture: 'x86_64', machine: 'x86_64',
    python: { version: { major: 3, minor: 9, micro: 18 }, executable: '/usr/bin/python3' }, python_version: '3.9.18', service_mgr: 'systemd', pkg_mgr: 'dnf', selinux: { status: 'enabled', mode: T.se.mode, config_mode: (((R.read(T, '/etc/selinux/config') || '').match(/^SELINUX=(\w+)/m) || [])[1] || 'enforcing'), type: 'targeted' },
    devices, lvm: { vgs, lvs, pvs }, mounts: T.mounts.map(m => ({ mount: m.dir, device: m.dev, fstype: m.type, options: m.opts })), date_time: { date: '2026-12-19', time: '10:14:22', tz: 'EST', year: '2026' }, env: { HOME: '/root', LANG: 'C.UTF-8' }, user_id: T.user, discovered_interpreter_python: '/usr/bin/python3' };
};

/* ---------- module helpers ---------- */
const fail = (msg, extra) => { const e = new AErr(msg, 'module'); e.res = Object.assign({ changed: false, msg }, extra || {}); throw e; };
A.fail = fail;
const lst = v => v == null ? [] : Array.isArray(v) ? v.map(String) : String(v).split(',').map(x => x.trim()).filter(Boolean);
// run a shell line on the target as the effective user: {out, rc}
A.sh = (T, line) => { const toks = R.lex(line); if (toks.err) return { out: '-bash: ' + toks.err, rc: 2 }; const env = { HOME: T.users[T.user] ? T.users[T.user].home : '/', USER: T.user, PWD: T.cwd, HOSTNAME: T.H(), SHELL: '/bin/bash', PATH: '/usr/local/bin:/usr/bin:/usr/sbin' };
  let out = '', rc = 0, i = 0; const io = { print: s => { out += s + '\n'; }, edit: () => {} };
  while (i < toks.length) { let j = i; while (j < toks.length && !(toks[j].op && /^(;|&&|\|\|)$/.test(toks[j].op))) j++; const seg = toks.slice(i, j), sep = toks[j] && toks[j].op; i = j + 1; if (!seg.length) continue;
    const r = R.pipeline(T, seg, env, io); out += r.out; rc = r.code; if (T.pending) { T.pending = null; out += '\n(command waits for interactive input; aborted)\n'; rc = 1; break; }
    if (sep === '&&' && rc !== 0) break; if (sep === '||' && rc === 0) break; }
  return { out: out.replace(/\n$/, ''), rc }; };
// literal argv (command module: no shell operators)
A.argv = (T, words) => { let r = R.exec(T, words, null, { print: () => {}, edit: () => {} }); if (typeof r === 'string') r = { out: r, err: '', code: 0 }; if (T.pending) { T.pending = null; return { out: (r.out || '') + '(command waits for interactive input; aborted)', rc: 1 }; } return { out: ((r.out || '') + (r.err || '')).replace(/\n$/, ''), rc: r.code || 0 }; };
const modeOf = (v, cur, isDir) => { if (v == null) return null; if (typeof v === 'number') return v; const s = String(v).trim(); if (/^[0-7]{3,4}$/.test(s)) return parseInt(s, 8); if (s === 'preserve') return cur; return R.applyMode(cur == null ? (isDir ? 0o755 : 0o644) : cur, s, isDir); };
// owner/group/mode/setype on a path: returns true when something changed
A.attrs = (T, p, a) => { const e = T.fs[p]; if (!e) return false; let ch = false;
  if (a.owner != null) { const u = String(a.owner); const uid = /^\d+$/.test(u) ? +u : (T.users[u] ? T.users[u].uid : null); if (uid == null) fail('chown failed: failed to look up user ' + u, { path: p }); if (e.uid !== uid) { e.uid = uid; ch = true; } }
  if (a.group != null) { const g = String(a.group); const gid = /^\d+$/.test(g) ? +g : (T.groups[g] ? T.groups[g].gid : null); if (gid == null) fail('chgrp failed: failed to look up group ' + g, { path: p }); if (e.gid !== gid) { e.gid = gid; ch = true; } }
  if (a.mode != null) { let m; try { m = modeOf(a.mode, e.mode & 0o7777, e.t === 'd'); } catch (x) { m = null; } if (m == null || Number.isNaN(m)) fail('mode must be in octal or symbolic form', { details: 'bad symbolic permission for mode: ' + a.mode }); if ((e.mode & 0o7777) !== m) { e.mode = (e.mode & ~0o7777) | m; ch = true; } }
  if (a.setype != null && a.setype !== '_default') { if (e.ctx !== a.setype) { e.ctx = String(a.setype); ch = true; } } else if (a.setype === '_default') { const d = R.defCtx(T, p); if (e.ctx !== d) { e.ctx = d; ch = true; } }
  return ch; };
const ownerIds = (m) => { const T = m.T; const U = T.users[T.user] || T.users.root; return { uid: U.uid, gid: U.gid }; };
const canWrite = (m, p) => { const T = m.T; const e = T.fs[p]; return e ? R.can(T, p, 'w') : (T.fs[R.dir(p)] && R.can(T, R.dir(p), 'w')); };
const writeFile = (m, p, text, a) => { const T = m.T; let ch = false; const e0 = T.fs[p];
  if (e0 && e0.t === 'd') fail('Destination ' + p + ' is a directory');
  if (!T.fs[R.dir(p)]) fail('Destination directory ' + R.dir(p) + ' does not exist');
  if (!canWrite(m, p)) fail('Destination ' + R.dir(p) + ' not writable', { path: p });
  if (!e0) { R.mk(T, p, 'f', Object.assign({ c: text, mode: 0o644 }, ownerIds(m))); ch = true; } else if (R.content(T, p, e0) !== text) { e0.c = text; e0.size = undefined; ch = true; }
  if (p === '/etc/fstab') T.fstabDirty = true;
  if (A.attrs(T, p, a)) ch = true; return ch; };
A.writeFile = writeFile;
const sizeStr = t => t.length;
// files on the control node: role dir first, then the playbook dir
A.ctlFind = (m, kind, src) => { const C2 = m.ctl; if (String(src).startsWith('/')) return C2.fs[src] ? src : null;
  const dirs = []; if (m.role) dirs.push(m.role.path + '/' + kind, m.role.path); dirs.push(m.pbdir + '/' + kind, m.pbdir);
  for (const d of dirs) { const p = norm(d + '/' + src); if (C2.fs[p]) return p; } return null; };

/* ---------- modules ---------- */
const M = A.MOD = {};
const P = (list) => list.split(',').map(x => x.trim()).filter(Boolean);
const def = (name, o) => { M[name] = Object.assign({ coll: 'ansible.builtin', p: [], req: [], alias: {} }, o); };

def('ping', { p: P('data'), doc: 'Try to connect to host, verify a usable python and return pong on success.', ex: '- name: Example from an Ansible Playbook\n  ansible.builtin.ping:', run: m => ({ changed: false, ping: m.a.data || 'pong' }) });
def('debug', { p: P('msg,var,verbosity'), doc: 'Print statements during execution.', ex: '- name: Print a message\n  ansible.builtin.debug:\n    msg: "System {{ inventory_hostname }} has gateway {{ ansible_facts[\'default_ipv4\'][\'gateway\'] }}"', run: m => m.a.var != null ? { changed: false, __var: String(m.a.var) } : { changed: false, msg: m.a.msg === undefined ? 'Hello world!' : m.a.msg } });
def('fail', { p: P('msg'), doc: 'Fail with custom message.', ex: '- ansible.builtin.fail:\n    msg: The system may not be provisioned according to the CMDB status.\n  when: cmdb_status != "to-be-staged"', run: m => fail(m.a.msg || 'Failed as requested from task') });
def('assert', { p: P('that,fail_msg,msg,success_msg,quiet'), req: ['that'], doc: 'Asserts given expressions are true.', ex: '- ansible.builtin.assert:\n    that:\n      - "my_param <= 100"\n      - "my_param >= 0"\n    fail_msg: "\'my_param\' must be between 0 and 100"', run: m => { for (const c of lst(Array.isArray(m.raw.that) ? m.raw.that : [m.raw.that])) { const r = A.cond(c, m.V); if (!r.v) fail(m.a.fail_msg || m.a.msg || 'Assertion failed', { assertion: c, evaluated_to: false }); } return { changed: false, msg: m.a.success_msg || 'All assertions passed' }; } });
const cmdMod = shell => m => { const raw = m.a._raw_params || m.a.cmd || (m.a.argv ? lst(m.a.argv).join(' ') : ''); if (!raw) fail('no command given', { rc: 256 });
  const T = m.T; if (m.a.creates && T.fs[A.absP(T.cwd, m.a.creates)]) return { changed: false, rc: 0, stdout: 'skipped, since ' + m.a.creates + ' exists', stdout_lines: ['skipped, since ' + m.a.creates + ' exists'], stderr: '', cmd: raw, msg: 'Did not run command since \'' + m.a.creates + '\' exists' };
  if (m.a.removes && !T.fs[A.absP(T.cwd, m.a.removes)]) return { changed: false, rc: 0, stdout: 'skipped, since ' + m.a.removes + ' does not exist', stdout_lines: [], stderr: '', cmd: raw };
  if (m.check) return { changed: false, skipped: true, msg: 'Command would have run if not in check mode' };
  const keep = T.cwd; if (m.a.chdir) { const d = A.absP(T.cwd, m.a.chdir); if (!T.fs[d]) fail('Unable to change directory before execution: [Errno 2] No such file or directory: b\'' + d + '\''); T.cwd = d; }
  let r; if (shell) r = A.sh(T, raw); else { const toks = R.lex(raw); if (toks.err) fail(toks.err); const words = toks.map(t => t.op || t.w); r = A.argv(T, words); if (r.rc === 127) fail('[Errno 2] No such file or directory: b\'' + words[0] + '\'', { rc: 2, cmd: words }); }
  T.cwd = keep; const out = r.out; const res = { changed: true, rc: r.rc, cmd: shell ? raw : R.lex(raw).map(t => t.op || t.w), stdout: out, stderr: '', stdout_lines: out ? out.split('\n') : [], stderr_lines: [], start: '2026-12-19 10:14:22.418902', end: '2026-12-19 10:14:22.431127', delta: '0:00:00.012225' };
  if (r.rc !== 0) { res.failed = true; res.msg = 'non-zero return code'; } return res; };
def('command', { p: P('_raw_params,cmd,argv,chdir,creates,removes,stdin,strip_empty_ends'), doc: 'Execute commands on targets (no shell: no pipes, redirects or && ).', ex: '- name: Return motd to registered var\n  ansible.builtin.command: cat /etc/motd\n  register: mymotd', run: cmdMod(false) });
def('shell', { p: P('_raw_params,cmd,chdir,creates,removes,executable,stdin'), doc: 'Execute shell commands on targets.', ex: '- name: Execute the command in remote shell; stdout goes to the specified file on the remote\n  ansible.builtin.shell: somescript.sh >> somelog.txt', run: cmdMod(true) });
def('raw', { p: P('_raw_params,executable'), doc: 'Executes a low-down and dirty command.', ex: '- name: Bootstrap a host without python2 installed\n  ansible.builtin.raw: dnf install -y python3', run: cmdMod(true) });
def('copy', { p: P('src,dest,content,owner,group,mode,setype,seuser,serole,selevel,backup,force,remote_src,directory_mode,validate,follow'), req: ['dest'], doc: 'Copy files to remote locations.', ex: '- name: Copy file with owner and permissions\n  ansible.builtin.copy:\n    src: /srv/myfiles/foo.conf\n    dest: /etc/foo.conf\n    owner: foo\n    group: foo\n    mode: \'0644\'',
  run: m => { const T = m.T; let dest = A.absP(T.cwd, m.a.dest); let text;
    if (m.a.content != null) { text = typeof m.a.content === 'string' ? m.a.content : A.json1(m.a.content); if (T.fs[dest] && T.fs[dest].t === 'd') fail('can not use content with a dir as dest'); }
    else if (m.a.src != null) { if (A.boolS(m.a.remote_src)) { const s = A.absP(T.cwd, m.a.src); if (!T.fs[s]) fail('Source ' + s + ' not found'); text = R.content(T, s, T.fs[s]); }
      else { const s = A.ctlFind(m, 'files', m.a.src); if (!s) fail("Could not find or access '" + m.a.src + "'\nSearched in:\n\t" + [m.role ? m.role.path + '/files/' + m.a.src : null, m.pbdir + '/files/' + m.a.src, m.pbdir + '/' + m.a.src].filter(Boolean).join('\n\t') + ' on the Ansible Controller.\nIf you are using a module and expect the file to exist on the remote, see the remote_src option');
        const e = m.ctl.fs[s]; if (e.t === 'd') { let ch = false; if (!T.fs[dest]) { R.mkdirp(T, dest); ch = true; } const base = m.a.src.endsWith('/') ? dest : dest + '/' + R.base(s); if (!T.fs[base]) { R.mkdirp(T, base); ch = true; }
          for (const k of R.under(m.ctl, s)) { if (k === s) continue; const rel = k.slice(s.length); const t = m.ctl.fs[k]; if (t.t === 'd') { if (!T.fs[base + rel]) { R.mkdirp(T, base + rel); ch = true; } } else if (writeFile(m, norm(base + rel), R.content(m.ctl, k, t), m.a)) ch = true; } return { changed: ch, dest }; }
        text = R.content(m.ctl, s, e); } }
    else fail('src (or content) is required');
    if (T.fs[dest] && T.fs[dest].t === 'd' || /\/$/.test(String(m.a.dest))) dest = norm(dest + '/' + R.base(String(m.a.src || 'content')));
    if (T.fs[dest] && m.a.force === false) return { changed: false, dest };
    const ch = writeFile(m, dest, text, m.a); return { changed: ch, dest, size: sizeStr(text), state: 'file', mode: (T.fs[dest].mode & 0o7777).toString(8).padStart(4, '0'), owner: R.uname(T, T.fs[dest].uid), group: R.gname(T, T.fs[dest].gid), secontext: 'system_u:object_r:' + T.fs[dest].ctx + ':s0' }; } });
def('template', { p: P('src,dest,owner,group,mode,setype,seuser,serole,selevel,backup,force,validate,trim_blocks,lstrip_blocks,newline_sequence,follow'), req: ['src', 'dest'], doc: 'Template a file out to a target host (Jinja2).', ex: '- name: Template a file to /etc/file.conf\n  ansible.builtin.template:\n    src: /mytemplates/foo.j2\n    dest: /etc/file.conf\n    owner: bin\n    group: wheel\n    mode: \'0644\'',
  run: m => { const s = A.ctlFind(m, 'templates', m.a.src); if (!s) fail('Could not find or access \'' + m.a.src + '\'\nSearched in:\n\t' + [m.role ? m.role.path + '/templates/' + m.a.src : null, m.pbdir + '/templates/' + m.a.src, m.pbdir + '/' + m.a.src].filter(Boolean).join('\n\t') + ' on the Ansible Controller.');
    let text; try { const V2 = Object.create(m.V); V2.template_path = s; V2.template_host = 'control.lab.example.com'; V2.ansible_managed = 'Ansible managed'; text = A.renderText(R.content(m.ctl, s, m.ctl.fs[s]), V2); } catch (e) { fail(e.kind === 'undef' ? 'AnsibleUndefinedVariable: ' + e.message : 'AnsibleError: ' + e.message); }
    let dest = A.absP(m.T.cwd, m.a.dest); if (m.T.fs[dest] && m.T.fs[dest].t === 'd') dest = norm(dest + '/' + R.base(m.a.src).replace(/\.j2$/, ''));
    const ch = writeFile(m, dest, text, m.a); return { changed: ch, dest, src: s, size: text.length }; } });
def('file', { p: P('path,state,src,owner,group,mode,setype,seuser,serole,selevel,recurse,force,follow,access_time,modification_time'), req: ['path'], alias: { dest: 'path', name: 'path' }, doc: 'Manage files and file properties (directory, link, touch, absent).', ex: '- name: Create a directory if it does not exist\n  ansible.builtin.file:\n    path: /etc/some_directory\n    state: directory\n    mode: \'0755\'',
  run: m => { const T = m.T; const p = A.absP(T.cwd, m.a.path); const e = T.fs[p]; const st = m.a.state || (e ? (e.t === 'd' ? 'directory' : e.t === 'l' ? 'link' : 'file') : 'file');
    if (!/^(file|directory|link|hard|touch|absent)$/.test(st)) fail('value of state must be one of: absent, directory, file, hard, link, touch, got: ' + st);
    if (st === 'absent') { if (!e) return { changed: false, path: p, state: 'absent' }; for (const k of R.under(T, p)) delete T.fs[k]; delete T.fs[p]; return { changed: true, path: p, state: 'absent' }; }
    if (st === 'file') { if (!e) fail('file (' + p + ') is absent, cannot continue', { path: p, state: 'absent' }); const ch = A.attrs(T, p, m.a); return { changed: ch, path: p, state: 'file' }; }
    if (st === 'touch') { let ch = false; if (!e) { if (!T.fs[R.dir(p)]) fail('Error, could not touch target: [Errno 2] No such file or directory: b\'' + p + '\''); R.mk(T, p, 'f', Object.assign({ c: '', mode: 0o644 }, ownerIds(m))); ch = true; } else ch = true; A.attrs(T, p, m.a); return { changed: ch, dest: p, state: 'file' }; }
    if (st === 'directory') { let ch = false; if (e && e.t !== 'd') fail('there was an issue creating ' + p + ' as requested: [Errno 17] File exists: b\'' + p + '\'', { path: p });
      if (!e) { const parts = p.split('/').filter(Boolean); let c = ''; for (const x of parts) { c += '/' + x; if (!T.fs[c]) R.mk(T, c, 'd', Object.assign({ mode: 0o755 }, ownerIds(m))); } ch = true; }
      if (A.attrs(T, p, m.a)) ch = true; if (A.boolS(m.a.recurse)) for (const k of R.under(T, p)) if (A.attrs(T, k, Object.assign({}, m.a, { mode: T.fs[k].t === 'd' ? m.a.mode : m.a.mode }))) ch = true;
      return { changed: ch, path: p, state: 'directory', mode: (T.fs[p].mode & 0o7777).toString(8).padStart(4, '0') }; }
    // link / hard
    if (m.a.src == null) fail('src is required for creating new symlinks'); const src = String(m.a.src);
    if (st === 'hard') { const sp = A.absP(T.cwd, src); if (!T.fs[sp]) fail('src does not exist', { dest: p, src }); if (e && e === T.fs[sp]) return { changed: false, dest: p }; T.fs[p] = T.fs[sp]; return { changed: true, dest: p, src }; }
    if (e && e.t === 'l' && e.tgt === src) { const ch = A.attrs(T, p, Object.assign({}, m.a, { mode: null })); return { changed: ch, dest: p, src, state: 'link' }; }
    if (e && e.t !== 'l' && !A.boolS(m.a.force)) fail('refusing to convert from ' + (e.t === 'd' ? 'directory' : 'file') + ' to symlink for ' + p, { dest: p, src });
    if (!T.fs[R.dir(p)]) fail('Error while linking: [Errno 2] No such file or directory: b\'' + src + '\' -> b\'' + p + '\'');
    R.mk(T, p, 'l', Object.assign({ tgt: src, mode: 0o777 }, ownerIds(m))); A.attrs(T, p, Object.assign({}, m.a, { mode: null })); return { changed: true, dest: p, src, state: 'link' }; } });
def('stat', { p: P('path,follow,get_checksum,get_mime,get_attributes,checksum_algorithm'), req: ['path'], alias: { dest: 'path', name: 'path' }, doc: 'Retrieve file or file system status.', ex: '- name: Get stats of a file\n  ansible.builtin.stat:\n    path: /etc/foo.conf\n  register: st',
  run: m => { const T = m.T; const p = A.absP(T.cwd, m.a.path); const e = T.fs[p]; if (!e) return { changed: false, stat: { exists: false } };
    return { changed: false, stat: { exists: true, path: p, isdir: e.t === 'd', isreg: e.t === 'f', islnk: e.t === 'l', lnk_target: e.tgt, mode: (e.mode & 0o7777).toString(8).padStart(4, '0'), uid: e.uid, gid: e.gid, pw_name: R.uname(T, e.uid), gr_name: R.gname(T, e.gid), size: e.t === 'f' ? R.content(T, p, e).length : 4096, isuid: !!(e.mode & 0o4000), isgid: !!(e.mode & 0o2000), secontext: 'unconfined_u:object_r:' + e.ctx + ':s0' } }; } });
const fileText = (m, p, create) => { const T = m.T; const e = T.fs[p]; if (!e) { if (!create) fail('Destination ' + p + ' does not exist !', { rc: 257 }); return null; } if (e.t === 'd') fail('Path ' + p + ' is a directory !', { rc: 256 }); return R.content(T, p, e); };
const saveText = (m, p, text, before) => { const T = m.T; let ch = false; if (before == null) { if (!T.fs[R.dir(p)]) fail('Error creating file: ' + p + ' [Errno 2] No such file or directory'); R.mk(T, p, 'f', Object.assign({ c: text, mode: 0o644 }, ownerIds(m))); ch = true; } else if (text !== before) { T.fs[p].c = text; T.fs[p].size = undefined; ch = true; } if (p === '/etc/fstab') T.fstabDirty = true; if (A.attrs(T, p, m.a)) ch = true; return ch; };
const pyRe = s => { try { return new RegExp(String(s).replace(/\(\?P</g, '(?<').replace(/\\A/g, '^').replace(/\\Z/g, '$')); } catch (e) { fail('Invalid regular expression: ' + s); } };
def('lineinfile', { p: P('path,line,regexp,search_string,state,insertafter,insertbefore,create,backrefs,backup,firstmatch,owner,group,mode,setype,validate,unsafe_writes'), req: ['path'], alias: { dest: 'path', destfile: 'path', name: 'path', value: 'line', regex: 'regexp' }, doc: 'Manage lines in text files.', ex: '- name: Ensure SELinux is set to enforcing mode\n  ansible.builtin.lineinfile:\n    path: /etc/selinux/config\n    regexp: \'^SELINUX=\'\n    line: SELINUX=enforcing',
  run: m => { const T = m.T; const p = A.absP(T.cwd, m.a.path); const st = m.a.state || 'present'; const before = fileText(m, p, A.boolS(m.a.create) && st === 'present'); const txt = before || '';
    const lines = txt === '' ? [] : txt.replace(/\n$/, '').split('\n'); const re = m.a.regexp != null ? pyRe(m.a.regexp) : null; const ss = m.a.search_string;
    const hit = l => re ? re.test(l) : ss != null ? l.includes(ss) : l === String(m.a.line);
    if (st === 'absent') { if (re == null && ss == null && m.a.line == null) fail('one of line, search_string, or regexp is required with state=absent'); const keep = lines.filter(l => !hit(l)); const out = keep.length ? keep.join('\n') + '\n' : ''; const ch = keep.length !== lines.length ? saveText(m, p, out, before) : A.attrs(T, p, m.a); return { changed: ch, found: lines.length - keep.length, msg: ch ? (lines.length - keep.length) + ' line(s) removed' : '' }; }
    if (m.a.line == null) fail('line is required with state=present'); let line = String(m.a.line);
    let idx = -1; for (let i = 0; i < lines.length; i++) if (hit(lines[i])) idx = i;
    if (idx >= 0) { if (A.boolS(m.a.backrefs) && re) line = lines[idx].replace(re, line.replace(/\\(\d)/g, '$$$1')); if (lines[idx] === line) { const ch = A.attrs(T, p, m.a); return { changed: ch, msg: '', backup: '' }; } lines[idx] = line; const ch = saveText(m, p, lines.join('\n') + '\n', before); return { changed: ch, msg: 'line replaced' }; }
    if (A.boolS(m.a.backrefs)) return { changed: A.attrs(T, p, m.a), msg: '' };
    if (re && lines.includes(line)) return { changed: A.attrs(T, p, m.a), msg: '' };
    let at = lines.length; const ia = m.a.insertafter, ib = m.a.insertbefore;
    if (ib != null) { if (ib === 'BOF') at = 0; else { const r2 = pyRe(ib); const k = lines.findIndex(l => r2.test(l)); if (k >= 0) at = k; } }
    else if (ia != null && ia !== 'EOF') { const r2 = pyRe(ia); let k = -1; lines.forEach((l, i) => { if (r2.test(l)) k = i; }); if (k >= 0) at = k + 1; }
    lines.splice(at, 0, line); const ch = saveText(m, p, lines.join('\n') + '\n', before); return { changed: ch, msg: before == null ? 'line added' : 'line added' }; } });
def('blockinfile', { p: P('path,block,marker,marker_begin,marker_end,state,insertafter,insertbefore,create,backup,owner,group,mode,setype,validate,append_newline,prepend_newline'), req: ['path'], alias: { dest: 'path', destfile: 'path', name: 'path', content: 'block' }, doc: 'Insert/update/remove a text block surrounded by marker lines.', ex: '- name: Insert/Update HTML surrounded by custom markers after <body> line\n  ansible.builtin.blockinfile:\n    path: /var/www/html/index.html\n    marker: "<!-- {mark} ANSIBLE MANAGED BLOCK -->"\n    insertafter: "<body>"\n    block: |\n      <h1>Welcome to {{ ansible_hostname }}</h1>',
  run: m => { const T = m.T; const p = A.absP(T.cwd, m.a.path); const st = m.a.state || 'present'; const before = fileText(m, p, A.boolS(m.a.create)); const txt = before || '';
    const mk = String(m.a.marker || '# {mark} ANSIBLE MANAGED BLOCK'); const b0 = mk.replace('{mark}', m.a.marker_begin || 'BEGIN'), e0 = mk.replace('{mark}', m.a.marker_end || 'END');
    let lines = txt === '' ? [] : txt.replace(/\n$/, '').split('\n'); const bi = lines.indexOf(b0), ei = lines.indexOf(e0);
    const blk = String(m.a.block == null ? '' : m.a.block).replace(/\n$/, ''); const add = st === 'present' && blk !== '' ? [b0].concat(blk.split('\n'), [e0]) : [];
    let at; if (bi >= 0 && ei > bi) { at = bi; lines.splice(bi, ei - bi + 1); } else { at = lines.length; const ia = m.a.insertafter, ib = m.a.insertbefore; if (ib != null) { if (ib === 'BOF') at = 0; else { const r2 = pyRe(ib); const k = lines.findIndex(l => r2.test(l)); if (k >= 0) at = k; } } else if (ia != null && ia !== 'EOF') { const r2 = pyRe(ia); let k = -1; lines.forEach((l, i) => { if (r2.test(l)) k = i; }); if (k >= 0) at = k + 1; } }
    lines.splice(at, 0, ...add); const out = lines.length ? lines.join('\n') + '\n' : ''; if (before == null && !add.length) return { changed: false, msg: '' }; const ch = saveText(m, p, out, before); return { changed: ch, msg: ch ? (bi >= 0 ? 'Block removed' : 'Block inserted') : '' }; } });
def('replace', { p: P('path,regexp,replace,after,before,backup,owner,group,mode,setype,validate'), req: ['path', 'regexp'], alias: { dest: 'path', destfile: 'path', name: 'path' }, doc: 'Replace all instances of a pattern within a file.', ex: '- name: Replace old hostname with new hostname\n  ansible.builtin.replace:\n    path: /etc/hosts\n    regexp: \'(\\s+)old\\.host\\.name(\\s+.*)?$\'\n    replace: \'\\1new.host.name\\2\'',
  run: m => { const p = A.absP(m.T.cwd, m.a.path); const before = fileText(m, p, false); const re = new RegExp(pyRe(m.a.regexp).source, 'gm'); let n = 0; const out = before.replace(re, (...g) => { n++; return String(m.a.replace || '').replace(/\\(\d)/g, (x, k) => g[+k] || ''); }); const ch = saveText(m, p, out, before); return { changed: ch, msg: n ? n + ' replacements made' : '' }; } });

/* packages */
A.PKGROUPS = { 'RPM Development Tools': ['rpm-build', 'redhat-rpm-config', 'rpmdevtools'], 'Development Tools': ['gcc', 'make', 'git', 'rpm-build'], 'Server with GUI': [] };
const pkgMod = m => { const T = m.T; let names = lst(m.a.name); const st = m.a.state || 'present'; if (!names.length && !A.boolS(m.a.update_cache)) fail('missing required arguments: name');
  if (!/^(present|installed|latest|absent|removed)$/.test(st)) fail('value of state must be one of: absent, installed, latest, present, removed, got: ' + st);
  if (st === 'absent' || st === 'removed') { const rm = names.filter(p => T.pkgs[p.replace(/^@/, '')]); if (!m.check) rm.forEach(p => { delete T.pkgs[p]; }); return { changed: rm.length > 0, msg: rm.length ? '' : 'Nothing to do', results: rm.map(p => 'Removed: ' + p + '-1.0-1.el9.x86_64'), rc: 0 }; }
  if (names.length === 1 && names[0] === '*') return { changed: false, msg: 'Nothing to do', rc: 0, results: [] };
  const rs = R.repoState(T); if (!rs.length) fail('This system is not registered with an entitlement server. You can use subscription-manager to register.\nNo package ' + names[0] + ' available.', { failures: names.map(p => 'No package ' + p + ' available.'), rc: 1, results: [] });
  const bad = rs.find(x => x.err); if (bad) fail("Failed to download metadata for repo '" + bad.id + "': Cannot download repomd.xml: Cannot download repodata/repomd.xml: All mirrors were tried", { rc: 1, results: [] });
  const have = new Set(rs.filter(x => x.ok).map(x => x.which)); const todo = [], miss = [];
  for (let p of names) { const grp = p.startsWith('@'); p = p.replace(/^@/, ''); if (grp && !A.PKGROUPS[p]) { miss.push('@' + p); continue; } if (!R.PK[p] || !have.has(R.PK[p])) { miss.push((grp ? '@' : '') + p); continue; } if (!T.pkgs[p]) todo.push(p); }
  if (miss.length) fail('Failed to install some of the specified packages', { failures: miss.map(p => (p.startsWith('@') ? 'Group ' + p.slice(1) + ' is not available.' : 'No package ' + p + ' available.')), rc: 1, results: [] });
  const g = rs.find(x => x.ok && todo.some(p => R.PK[p] === x.which) && x.gpgOn && !x.keyOk && !A.boolS(m.a.disable_gpg_check)); if (g && todo.length) fail('Failed to validate GPG signature for ' + todo[0] + '-1.0-1.el9.x86_64: Public key for ' + todo[0] + '-1.0-1.el9.x86_64.rpm is not installed', { rc: 1, results: [] });
  if (!todo.length) return { changed: false, msg: 'Nothing to do', rc: 0, results: [] };
  if (!m.check) { R.pkgInstall(T, todo); for (const p of todo) if (A.PKGROUPS[p]) A.PKGROUPS[p].forEach(x => { T.pkgs[x] = true; }); }
  return { changed: true, msg: '', rc: 0, results: todo.map(p => 'Installed: ' + p + '-1.0-1.el9.x86_64') }; };
const PKP = P('name,state,enablerepo,disablerepo,disable_gpg_check,update_cache,exclude,security,bugfix,allowerasing,autoremove,conf_file,installroot,releasever,skip_broken,update_only,validate_certs,lock_timeout,download_only,use_backend');
def('dnf', { p: PKP, alias: { pkg: 'name' }, doc: 'Manages packages with the dnf package manager.', ex: '- name: Install the latest version of Apache\n  ansible.builtin.dnf:\n    name: httpd\n    state: latest', run: pkgMod });
def('yum', { p: PKP, alias: { pkg: 'name' }, doc: 'Manages packages with the yum package manager (redirected to dnf on RHEL 9).', ex: '- name: Install a list of packages\n  ansible.builtin.yum:\n    name:\n      - nginx\n      - postgresql\n    state: present', run: pkgMod });
def('package', { p: P('name,state,use'), req: ['name', 'state'], doc: 'Generic OS package manager.', ex: '- name: Install ntpdate\n  ansible.builtin.package:\n    name: ntpdate\n    state: present', run: pkgMod });
def('rpm_key', { p: P('key,state,validate_certs,fingerprint'), req: ['key'], doc: 'Adds or removes a gpg key from the rpm db.', ex: '- name: Import a key from a url\n  ansible.builtin.rpm_key:\n    state: present\n    key: http://apt.sw.be/RPM-GPG-KEY.dag.txt',
  run: m => { const T = m.T; const k = String(m.a.key); if (/^https?:/.test(k)) { const r = R.httpGet(T, k); if (r.err || (r.code && r.code >= 400)) fail('Failed to download key at ' + k + ': ' + (r.err || 'HTTP Error ' + r.code)); } else if (!T.fs[k]) fail('Not a valid key ' + k); const ch = !T.rpmKey; if (!m.check) T.rpmKey = true; return { changed: ch }; } });
def('yum_repository', { p: P('name,description,baseurl,mirrorlist,metalink,gpgcheck,gpgkey,enabled,file,state,reposdir,priority,module_hotfixes,skip_if_unavailable,sslverify,exclude,includepkgs,async,cost,keepalive,timeout'), req: ['name'], doc: 'Add or remove YUM repositories (writes /etc/yum.repos.d/<file>.repo).', ex: '- name: Add repository\n  ansible.builtin.yum_repository:\n    name: epel\n    description: EPEL YUM repo\n    baseurl: https://download.fedoraproject.org/pub/epel/$releasever/$basearch/',
  run: m => { const T = m.T; const st = m.a.state || 'present'; const file = String(m.a.file || m.a.name).replace(/\.repo$/, ''); const p = norm((m.a.reposdir || '/etc/yum.repos.d') + '/' + file + '.repo'); const before = R.read(T, p);
    const secs = A.ini(before || ''); const id = String(m.a.name); const keep = (secs._order || []).filter(s => s !== id && s !== '_top');
    const dump = (s, kv) => '[' + s + ']\n' + Object.keys(kv).sort().map(k => k + ' = ' + kv[k]).join('\n') + '\n';
    const kvOf = s => { const o = {}; for (const l of secs[s]._lines) { const x = l.match(/^([^=\s]+)\s*=\s*(.*)$/); if (x) o[x[1]] = x[2]; } return o; };
    let body = keep.map(s => dump(s, kvOf(s))).join('\n');
    if (st === 'present') { if (m.a.baseurl == null && m.a.mirrorlist == null && m.a.metalink == null) fail("Parameter 'baseurl', 'metalink' or 'mirrorlist' is required for adding a new repo."); if (m.a.description == null) fail('missing required arguments: description');
      const b = v => (v === true || /^(true|yes|1|on)$/i.test(String(v))) ? 1 : 0; const kv = { name: m.a.description };
      if (m.a.baseurl != null) kv.baseurl = lst(m.a.baseurl).join('\n        '); if (m.a.mirrorlist != null) kv.mirrorlist = m.a.mirrorlist; if (m.a.metalink != null) kv.metalink = m.a.metalink;
      if (m.a.gpgcheck != null) kv.gpgcheck = b(m.a.gpgcheck); if (m.a.gpgkey != null) kv.gpgkey = lst(m.a.gpgkey).join('\n       '); if (m.a.enabled != null) kv.enabled = b(m.a.enabled); if (m.a.priority != null) kv.priority = m.a.priority; if (m.a.skip_if_unavailable != null) kv.skip_if_unavailable = b(m.a.skip_if_unavailable);
      body = (body ? body + '\n' : '') + dump(id, kv); }
    if (!body) { if (before == null) return { changed: false, repo: id, state: st }; if (!m.check) delete T.fs[p]; return { changed: true, repo: id, state: st }; }
    if (before === body) return { changed: A.attrs(T, p, m.a), repo: id, state: st };
    if (!m.check) { if (before == null) R.mk(T, p, 'f', { c: body, mode: 0o644 }); else { T.fs[p].c = body; T.fs[p].size = undefined; } } return { changed: true, repo: id, state: st }; } });

/* services */
const unitN = s => String(s).replace(/\.service$/, '');
const svcMod = m => { const T = m.T; const nm = unitN(m.a.name || ''); if (!nm) fail('missing required arguments: name'); if (A.boolS(m.a.daemon_reload) && !m.a.state && m.a.enabled == null) return { changed: true, name: nm };
  const u = T.units[nm]; if (!u) fail('Could not find the requested service ' + nm + ': host');
  const st = m.a.state; if (st && !/^(started|stopped|restarted|reloaded)$/.test(st)) fail('value of state must be one of: reloaded, restarted, started, stopped, got: ' + st);
  let ch = false; const keepU = T.user; if (T.users[T.user].uid !== 0) fail('Unable to ' + (st ? st.replace(/ed$/, '') : 'enable') + ' service ' + nm + ': Failed to ' + (st || 'enable') + ' ' + nm + '.service: Access denied');
  if (m.a.masked != null) { const want = A.boolS(m.a.masked); if (!!u.masked !== want) { ch = true; if (!m.check) u.masked = want; } }
  if (m.a.enabled != null) { const want = A.boolS(m.a.enabled); if (!!u.enabled !== want) { ch = true; if (!m.check) { const r = A.argv(T, ['systemctl', want ? 'enable' : 'disable', nm]); if (r.rc) fail('Unable to ' + (want ? 'enable' : 'disable') + ' service ' + nm + ': ' + r.out); } } }
  if (st) { const want = st === 'stopped' ? false : true; if (st === 'restarted' || st === 'reloaded' || !!u.active !== want) { ch = true; if (!m.check) { const verb = st === 'started' ? 'start' : st === 'stopped' ? 'stop' : st === 'restarted' ? 'restart' : 'reload'; const r = A.argv(T, ['systemctl', verb === 'reload' && !u.active ? 'start' : verb, nm]); if (r.rc) fail('Unable to ' + verb + ' service ' + nm + ': Job for ' + nm + '.service failed because the control process exited with error code.\nSee "systemctl status ' + nm + '.service" and "journalctl -xeu ' + nm + '.service" for details.\n'); } } }
  T.user = keepU; return { changed: ch, name: nm, state: u.active ? 'started' : 'stopped', enabled: !!u.enabled, status: { ActiveState: u.active ? 'active' : 'inactive', UnitFileState: u.enabled ? 'enabled' : 'disabled' } }; };
def('service', { p: P('name,state,enabled,pattern,runlevel,sleep,arguments,use'), req: ['name'], doc: 'Manage services.', ex: '- name: Start service httpd, if not started\n  ansible.builtin.service:\n    name: httpd\n    state: started\n    enabled: true', run: svcMod });
def('systemd', { p: P('name,state,enabled,daemon_reload,daemon_reexec,masked,scope,no_block,force'), alias: { unit: 'name', 'daemon-reload': 'daemon_reload' }, doc: 'Manage systemd units.', ex: '- name: Make sure a service unit is running\n  ansible.builtin.systemd:\n    state: started\n    name: httpd', run: svcMod });
M.systemd_service = M.systemd;

/* users and groups */
def('group', { p: P('name,gid,state,system,local,non_unique,force'), req: ['name'], doc: 'Add or remove groups.', ex: '- name: Ensure group "somegroup" exists\n  ansible.builtin.group:\n    name: somegroup\n    state: present',
  run: m => { const T = m.T; const g = String(m.a.name); const st = m.a.state || 'present'; const ex = T.groups[g];
    if (st === 'absent') { if (!ex) return { changed: false, name: g, state: 'absent' }; if (!m.check) delete T.groups[g]; return { changed: true, name: g, state: 'absent' }; }
    if (ex) { if (m.a.gid != null && ex.gid !== +m.a.gid) { if (!m.check) ex.gid = +m.a.gid; return { changed: true, name: g, gid: +m.a.gid, state: 'present' }; } return { changed: false, name: g, gid: ex.gid, state: 'present', system: false }; }
    if (m.a.gid != null && Object.values(T.groups).some(x => x.gid === +m.a.gid)) fail("groupadd: GID '" + m.a.gid + "' already exists\n", { name: g });
    if (!m.check) R.addGroup(T, g, m.a.gid != null ? +m.a.gid : null, A.boolS(m.a.system)); return { changed: true, name: g, gid: m.check ? null : T.groups[g].gid, state: 'present', system: A.boolS(m.a.system) }; } });
def('user', { p: P('name,uid,group,groups,append,password,shell,home,comment,state,remove,force,create_home,move_home,system,generate_ssh_key,ssh_key_bits,ssh_key_type,ssh_key_file,ssh_key_comment,password_lock,update_password,expires,password_expire_max,password_expire_min,non_unique,local,skeleton,umask,seuser'), req: ['name'], alias: { createhome: 'create_home' }, doc: 'Manage user accounts.', ex: '- name: Add the user \'johnd\' with a specific uid and a primary group of \'admin\'\n  ansible.builtin.user:\n    name: johnd\n    comment: John Doe\n    uid: 1040\n    group: admin\n\n- name: Set a hashed password\n  ansible.builtin.user:\n    name: jane\n    password: "{{ \'Secret123\' | password_hash(\'sha512\') }}"',
  run: m => { const T = m.T; const u = String(m.a.name); const st = m.a.state || 'present'; const U0 = T.users[u];
    const snap = () => JSON.stringify([T.users[u] || null, Object.entries(T.groups).filter(([, g]) => g.mem.includes(u)).map(([k]) => k).sort(), !!T.fs[(T.users[u] || {}).home || '/nonexistent']]);
    const before = snap();
    if (st === 'absent') { if (!U0) return { changed: false, name: u, state: 'absent' }; if (!m.check) { const r = A.argv(T, ['userdel'].concat(A.boolS(m.a.remove) ? ['-r'] : [], [u])); if (r.rc) fail(r.out); } return { changed: true, name: u, state: 'absent', force: false, remove: A.boolS(m.a.remove) }; }
    if (m.check) return { changed: !U0, name: u, state: 'present' };
    const sup = m.a.groups != null ? lst(m.a.groups) : null; if (sup) for (const g of sup) if (!T.groups[g]) fail('Group ' + g + ' does not exist');
    if (m.a.group != null && !T.groups[String(m.a.group)] && !/^\d+$/.test(String(m.a.group))) fail('Group ' + m.a.group + ' does not exist');
    if (!U0) { const args = ['useradd']; if (m.a.uid != null) args.push('-u', String(m.a.uid)); if (m.a.group != null) args.push('-g', String(m.a.group)); if (sup && sup.length) args.push('-G', sup.join(','));
      if (m.a.shell) args.push('-s', String(m.a.shell)); if (m.a.home) args.push('-d', String(m.a.home)); if (m.a.comment != null) args.push('-c', String(m.a.comment)); if (m.a.create_home === false || /^(no|false)$/i.test(String(m.a.create_home))) args.push('-M'); args.push(u);
      const r = A.argv(T, args); if (r.rc) fail(r.out.replace(/^useradd: /, 'useradd: '), { name: u, rc: r.rc }); }
    else { const args = ['usermod']; if (m.a.uid != null && U0.uid !== +m.a.uid) args.push('-u', String(m.a.uid)); if (m.a.group != null) { const gid = T.groups[String(m.a.group)] ? T.groups[String(m.a.group)].gid : +m.a.group; if (U0.gid !== gid) args.push('-g', String(m.a.group)); }
      if (sup) { const cur = Object.entries(T.groups).filter(([, g]) => g.mem.includes(u)).map(([k]) => k); const app = A.boolS(m.a.append); const want = app ? [...new Set(cur.concat(sup))] : sup; if (want.slice().sort().join() !== cur.slice().sort().join()) { args.push('-G', want.join(',')); } }
      if (m.a.shell && U0.shell !== m.a.shell) args.push('-s', String(m.a.shell)); if (m.a.comment != null && U0.gecos !== String(m.a.comment)) args.push('-c', String(m.a.comment)); if (m.a.home && U0.home !== m.a.home) args.push('-d', String(m.a.home));
      if (args.length > 1) { args.push(u); const r = A.argv(T, args); if (r.rc) fail(r.out, { name: u }); } }
    const U = T.users[u]; let warn = null;
    if (m.a.password != null && !(m.a.update_password === 'on_create' && U0)) { const h = String(m.a.password); if (U.hash !== h) { U.hash = h; const clear = A.unHash(h); if (!/^\$\d\$/.test(h)) { warn = 'The input password appears not to have been hashed. The \'password\' argument must be encrypted for this module to work properly.'; U.pw = '\u0000' + h; } else U.pw = clear; U.locked = false; } }
    if (m.a.password_lock != null) U.locked = A.boolS(m.a.password_lock);
    if (m.a.expires != null) U.expires = m.a.expires; if (m.a.password_expire_max != null) U.max = +m.a.password_expire_max;
    if (A.boolS(m.a.generate_ssh_key)) { const kf = U.home + '/' + (m.a.ssh_key_file || '.ssh/id_rsa'); if (!T.fs[kf]) { R.mkdirp(T, R.dir(kf), { uid: U.uid, gid: U.gid, mode: 0o700 }); R.mk(T, kf, 'f', { c: 'PRIVATE KEY', uid: U.uid, gid: U.gid, mode: 0o600 }); R.mk(T, kf + '.pub', 'f', { c: 'ssh-rsa AAAA ' + u + '@' + T.name + '\n', uid: U.uid, gid: U.gid }); } }
    const ch = snap() !== before; const res = { changed: ch, name: u, uid: U.uid, group: U.gid, groups: Object.entries(T.groups).filter(([, g]) => g.mem.includes(u)).map(([k]) => k).join(','), home: U.home, shell: U.shell, state: 'present', comment: U.gecos || '' };
    if (warn) res.warnings = [warn]; if (m.a.password != null) res.password = 'NOT_LOGGING_PASSWORD'; return res; } });
def('authorized_key', { coll: 'ansible.posix', p: P('user,key,state,path,manage_dir,exclusive,key_options,comment,follow,validate_certs'), req: ['user', 'key'], doc: 'Adds or removes an SSH authorized key.', ex: '- name: Set authorized key taken from file\n  ansible.posix.authorized_key:\n    user: charlie\n    state: present\n    key: "{{ lookup(\'file\', \'/home/charlie/.ssh/id_rsa.pub\') }}"',
  run: m => { const T = m.T; const u = String(m.a.user); if (!T.users[u]) fail('Failed to lookup user ' + u + ': "getpwnam(): name not found: \'' + u + '\'"'); const k = String(m.a.key).trim(); const who = (k.split(/\s+/)[2] || '').trim(); if (!/^ssh-(rsa|ed25519|dss)|^ecdsa-/.test(k)) fail('invalid key specified: ' + k);
    T.authKeys = T.authKeys || {}; const L = T.authKeys[u] = T.authKeys[u] || []; const st = m.a.state || 'present'; const H = T.users[u].home; const f = H + '/.ssh/authorized_keys';
    if (st === 'absent') { const i = L.indexOf(who); if (i < 0) return { changed: false, user: u }; if (!m.check) L.splice(i, 1); return { changed: true, user: u }; }
    if (L.includes(who)) return { changed: false, user: u, key: k }; if (!m.check) { L.push(who); R.mkdirp(T, H + '/.ssh', { uid: T.users[u].uid, gid: T.users[u].gid, mode: 0o700 }); R.write(T, f, (R.read(T, f) || '') + k + '\n', { uid: T.users[u].uid, gid: T.users[u].gid, mode: 0o600 }); } return { changed: true, user: u, key: k }; } });

/* cron */
def('cron', { p: P('name,minute,hour,day,month,weekday,job,user,state,cron_file,special_time,disabled,backup,env,insertafter,insertbefore'), alias: { dow: 'weekday' }, doc: 'Manage cron.d and crontab entries ("#Ansible: <name>" marker lines).', ex: '- name: Ensure a job that runs at 2 and 5 exists. Creates an entry like "0 5,2 * * ls -alh > /dev/null"\n  ansible.builtin.cron:\n    name: "check dirs"\n    minute: "0"\n    hour: "5,2"\n    job: "ls -alh > /dev/null"',
  run: m => { const T = m.T; const u = String(m.a.user || T.user); if (!T.users[u]) fail("crontab: user `" + u + "' unknown"); const st = m.a.state || 'present'; const nm = m.a.name == null ? null : String(m.a.name); if (st === 'present' && m.a.job == null && !m.a.env) fail('You must specify \'job\' to install a new cron job or variable');
    const file = m.a.cron_file ? (String(m.a.cron_file).startsWith('/') ? String(m.a.cron_file) : '/etc/cron.d/' + m.a.cron_file) : '/var/spool/cron/' + u; const before = R.read(T, file); const lines = (before || '').replace(/\n$/, '').split('\n').filter((l, i, a) => !(l === '' && i === a.length - 1));
    const sched = m.a.special_time ? '@' + m.a.special_time : [m.a.minute, m.a.hour, m.a.day, m.a.month, m.a.weekday].map(x => x == null ? '*' : String(x)).join(' ');
    const jobLine = (A.boolS(m.a.disabled) ? '#' : '') + sched + (m.a.cron_file ? ' ' + u : '') + ' ' + m.a.job;
    if (!m.a.special_time && !R.cronParse(sched + ' x')) fail('Invalid cron schedule: ' + sched);
    let out = []; let found = false;
    for (let i = 0; i < lines.length; i++) { if (nm != null && lines[i] === '#Ansible: ' + nm) { found = true; i++; if (st === 'present') out.push('#Ansible: ' + nm, jobLine); continue; } out.push(lines[i]); }
    if (!found && st === 'present') { if (nm == null) { if (!lines.includes(jobLine)) out.push(jobLine); } else out.push('#Ansible: ' + nm, jobLine); }
    out = out.filter((l, i) => !(l === '' && i === 0 && out.length === 1)); const text = out.length && out.some(Boolean) ? out.join('\n') + '\n' : '';
    if (text === (before || '')) return { changed: false, jobs: out.filter(l => l.startsWith('#Ansible: ')).map(l => l.slice(10)), envs: [] };
    if (!m.check) { if (before == null) { R.mkdirp(T, R.dir(file)); R.mk(T, file, 'f', { c: text, uid: m.a.cron_file ? 0 : T.users[u].uid, gid: m.a.cron_file ? 0 : T.users[u].gid, mode: m.a.cron_file ? 0o644 : 0o600, ctx: m.a.cron_file ? 'system_cron_spool_t' : 'user_cron_spool_t' }); } else { T.fs[file].c = text; T.fs[file].size = undefined; } }
    return { changed: true, jobs: out.filter(l => l.startsWith('#Ansible: ')).map(l => l.slice(10)), envs: [] }; } });

/* firewall and SELinux */
const SVCOK = ['http', 'https', 'ssh', 'nfs', 'ftp', 'mysql', 'dns', 'ntp', 'cockpit', 'dhcpv6-client', 'samba', 'mountd', 'rpc-bind', 'smtp', 'ldap', 'kerberos', 'postgresql', 'redis', 'haproxy'];
def('firewalld', { coll: 'ansible.posix', p: P('service,port,zone,permanent,immediate,state,rich_rule,source,interface,masquerade,offline,timeout,target,icmp_block,port_forward,protocol'), req: ['state'], doc: 'Manage arbitrary ports/services with firewalld.', ex: '- name: permit traffic in default zone for https service\n  ansible.posix.firewalld:\n    service: https\n    permanent: true\n    immediate: true\n    state: enabled',
  run: m => { const T = m.T; const st = m.a.state; if (!/^(enabled|disabled|present|absent)$/.test(st)) fail('value of state must be one of: absent, disabled, enabled, present, got: ' + st);
    if (!T.units.firewalld || !T.units.firewalld.active) { if (!A.boolS(m.a.permanent) || A.boolS(m.a.immediate)) fail('firewall is not currently running, unable to perform immediate actions without a running firewall daemon'); }
    if (m.a.zone && !/^(public|trusted|internal|external|dmz|work|home|drop|block)$/.test(m.a.zone)) fail("ERROR: Exception caught: org.fedoraproject.FirewallD1.Exception: INVALID_ZONE: '" + m.a.zone + "' Permanent operation");
    let kind, val; if (m.a.service != null) { kind = 'services'; val = String(m.a.service); if (!SVCOK.includes(val)) fail("ERROR: Exception caught: org.fedoraproject.FirewallD1.Exception: INVALID_SERVICE: '" + val + "' not among existing services Permanent and Non-Permanent(immediate) operation, Services are defined by port/tcp relationship and named as they are in /etc/services (on most systems)"); }
    else if (m.a.port != null) { kind = 'ports'; val = String(m.a.port); if (!/^\d+(-\d+)?\/(tcp|udp|sctp)$/.test(val)) fail('improper port format (missing protocol?)'); }
    else if (m.a.rich_rule != null || m.a.source != null) { kind = 'rich'; val = String(m.a.rich_rule || m.a.source); } else fail('One of service, port, interface, rich_rule, source, icmp_block, masquerade, port_forward or target is required');
    const on = st === 'enabled' || st === 'present'; const tgt = []; const perm = m.a.permanent == null ? false : A.boolS(m.a.permanent); if (perm) tgt.push(T.fw.perm); if (!perm || A.boolS(m.a.immediate)) tgt.push(T.fw.rt);
    let ch = false; for (const z of tgt) { const L = z[kind] = z[kind] || []; const has = L.includes(val); if (has !== on) { ch = true; if (!m.check) { if (on) L.push(val); else L.splice(L.indexOf(val), 1); } } }
    const msg = (perm ? 'Permanent' : 'Non-permanent') + (perm && A.boolS(m.a.immediate) ? ' and Non-Permanent(immediate)' : '') + ' operation' + (ch ? ', Changed ' + (kind === 'services' ? 'service' : 'port') + ' ' + val + ' to ' + st : ''); return { changed: ch, msg }; } });
def('seboolean', { coll: 'ansible.posix', p: P('name,state,persistent,ignore_selinux_state'), req: ['name', 'state'], doc: 'Toggles SELinux booleans.', ex: '- name: Set httpd_can_network_connect flag on and keep it persistent across reboots\n  ansible.posix.seboolean:\n    name: httpd_can_network_connect\n    state: true\n    persistent: true',
  run: m => { const T = m.T; const b = T.se.bools[m.a.name]; if (!b) fail('SELinux boolean ' + m.a.name + ' does not exist.'); const v = A.boolS(m.a.state); let ch = false; if (b.rt !== v) { ch = true; if (!m.check) b.rt = v; } if (A.boolS(m.a.persistent) && b.perm !== v) { ch = true; if (!m.check) b.perm = v; } return { changed: ch, name: m.a.name, state: v, persistent: A.boolS(m.a.persistent) }; } });
def('selinux', { coll: 'ansible.posix', p: P('state,policy,configfile,update_kernel_param'), req: ['state'], alias: { conf: 'configfile', file: 'configfile' }, doc: 'Change policy and state of SELinux.', ex: '- name: Enable SELinux\n  ansible.posix.selinux:\n    policy: targeted\n    state: enforcing',
  run: m => { const T = m.T; const st = String(m.a.state); if (!/^(enforcing|permissive|disabled)$/.test(st)) fail('value of state must be one of: disabled, enforcing, permissive, got: ' + st); if (st !== 'disabled' && !m.a.policy) { /* policy defaults to the config value */ }
    const cf = '/etc/selinux/config'; const txt = R.read(T, cf) || 'SELINUX=enforcing\nSELINUXTYPE=targeted\n'; const cur = (txt.match(/^SELINUX=(\w+)/m) || [])[1] || 'enforcing'; let ch = false; const msgs = []; let reboot = false;
    if (cur !== st) { ch = true; msgs.push("Config SELinux state changed from '" + cur + "' to '" + st + "'"); if (!m.check) { T.fs[cf].c = /^SELINUX=/m.test(txt) ? txt.replace(/^SELINUX=\w+/m, 'SELINUX=' + st) : txt + 'SELINUX=' + st + '\n'; } if (cur === 'disabled' || st === 'disabled') reboot = true; }
    if (T.se.mode !== 'disabled' && st !== 'disabled' && T.se.mode !== st) { ch = true; msgs.push("SELinux state changed from '" + T.se.mode + "' to '" + st + "'"); if (!m.check) T.se.mode = st; }
    if (st === 'disabled' && T.se.mode !== 'disabled') { reboot = true; if (!m.check && T.se.mode === 'enforcing') T.se.mode = 'permissive'; }
    return { changed: ch, msg: msgs.join(', '), state: st, policy: m.a.policy || 'targeted', configfile: cf, reboot_required: reboot }; } });
def('sefcontext', { coll: 'community.general', p: P('target,setype,ftype,state,reload,seuser,selevel,ignore_selinux_state'), req: ['target', 'setype'], alias: { path: 'target' }, doc: 'Manages SELinux file context mapping definitions (like semanage fcontext). Run restorecon afterwards.', ex: '- name: Allow apache to modify files in /srv/git_repos\n  community.general.sefcontext:\n    target: \'/srv/git_repos(/.*)?\'\n    setype: httpd_sys_rw_content_t\n    state: present\n\n- name: Apply new SELinux file context to filesystem\n  ansible.builtin.command: restorecon -irv /srv/git_repos',
  run: m => { const T = m.T; const re = String(m.a.target), t = String(m.a.setype), st = m.a.state || 'present'; const i = T.se.fctx.findIndex(x => x.re === re);
    if (st === 'absent') { if (i < 0) return { changed: false, target: re }; if (!m.check) T.se.fctx.splice(i, 1); return { changed: true, target: re }; }
    if (i >= 0 && T.se.fctx[i].t === t) return { changed: false, target: re, setype: t, ftype: m.a.ftype || 'a' }; if (!m.check) { if (i >= 0) T.se.fctx.splice(i, 1); T.se.fctx.push({ re, t }); } return { changed: true, target: re, setype: t, ftype: m.a.ftype || 'a', state: 'present' }; } });
def('hostname', { p: P('name,use'), req: ['name'], doc: 'Manage hostname.', ex: '- name: Set a hostname\n  ansible.builtin.hostname:\n    name: web01', run: m => { const T = m.T; const nm = String(m.a.name); if (T.H() === nm) return { changed: false, name: nm }; if (!m.check) R.write(T, '/etc/hostname', nm + '\n'); return { changed: true, name: nm, ansible_facts: { ansible_hostname: nm.split('.')[0], ansible_fqdn: nm } }; } });

/* storage */
const sizeMb = (s, vgSize) => { const x = String(s).trim().match(/^(\d+(?:\.\d+)?)([bBkKmMgGtT]?)$/); if (!x) return null; const u = x[2].toLowerCase() || 'm'; return Math.round(+x[1] * ({ b: 1 / 1048576, k: 1 / 1024, m: 1, g: 1024, t: 1048576 })[u]); };
def('lvg', { coll: 'community.general', p: P('vg,pvs,pesize,pv_options,vg_options,state,force,reset_vg_uuid,reset_pv_uuid,pvresize'), req: ['vg'], doc: 'Configure LVM volume groups.', ex: '- name: Create a volume group on top of /dev/sda1 with physical extent size = 32MB\n  community.general.lvg:\n    vg: vg.services\n    pvs: /dev/sda1\n    pesize: 32',
  run: m => { const T = m.T; const vg = String(m.a.vg); const st = m.a.state || 'present'; const pvs = lst(m.a.pvs).map(d => R.canon(T, d) || d);
    if (st === 'absent') { if (!T.vgs[vg]) return { changed: false }; if (Object.keys(T.lvs).some(k => k.startsWith(vg + '/')) && !A.boolS(m.a.force)) fail('Refuse to remove non-empty volume group ' + vg + ' without force=true'); if (!m.check) { const r = A.argv(T, ['vgremove', '-f', vg]); if (r.rc) fail(r.out); } return { changed: true }; }
    if (T.vgs[vg]) { const add = pvs.filter(d => !T.vgs[vg].pvs.includes(d)); if (!add.length) return { changed: false }; if (!m.check) { for (const d of add) { if (!T.pvs[d]) { const r = A.argv(T, ['pvcreate', '-y', d]); if (r.rc) fail('Creating physical volume \'' + d + '\' failed', { rc: r.rc, err: r.out }); } } const r = A.argv(T, ['vgextend', vg].concat(add)); if (r.rc) fail('Unable to extend ' + vg + ' by ' + add.join(' ') + '.', { rc: r.rc, err: r.out }); } return { changed: true }; }
    if (!pvs.length) fail('No physical volumes given.'); for (const d of pvs) if (!R.devExists(T, d)) fail('Device ' + d + ' not found.');
    if (!m.check) { for (const d of pvs) if (!T.pvs[d]) { const r = A.argv(T, ['pvcreate', '-y', d]); if (r.rc) fail('Creating physical volume \'' + d + '\' failed', { rc: r.rc, err: r.out }); } const args = ['vgcreate']; if (m.a.pesize != null) args.push('-s', /^\d+$/.test(String(m.a.pesize)) ? m.a.pesize + 'M' : String(m.a.pesize)); const r = A.argv(T, args.concat([vg], pvs)); if (r.rc) fail('Creating volume group \'' + vg + '\' failed', { rc: r.rc, err: r.out }); }
    return { changed: true }; } });
def('lvol', { coll: 'community.general', p: P('vg,lv,size,state,force,resizefs,shrink,pvs,opts,snapshot,active,thinpool'), req: ['vg'], doc: 'Configure LVM logical volumes. size: e.g. 512m, 1g, 100%FREE, 60%VG.', ex: '- name: Create a logical volume of 512m\n  community.general.lvol:\n    vg: firefly\n    lv: test\n    size: 512',
  run: m => { const T = m.T; const vg = String(m.a.vg), lv = m.a.lv != null ? String(m.a.lv) : null; const st = m.a.state || 'present'; if (!T.vgs[vg]) fail('Volume group ' + vg + ' does not exist.'); if (!lv) fail('No lv given.'); const k = vg + '/' + lv; const L = T.lvs[k];
    if (st === 'absent') { if (!L) return { changed: false }; if (!A.boolS(m.a.force)) fail('Sorry, no removal of logical volume ' + lv + ' without force=true.'); if (!m.check) { const r = A.argv(T, ['lvremove', '-f', vg + '/' + lv]); if (r.rc) fail('Unable to remove ' + lv, { err: r.out }); } return { changed: true }; }
    if (m.a.size == null) { if (L) return { changed: false, lv, vg }; fail('No size given.'); }
    const sz = String(m.a.size); const pct = sz.match(/^(\d+)%(FREE|VG|PVS|ORIGIN)$/i); const pe = T.vgs[vg].pe;
    if (L) { const F = R.vgFree(T, vg); let want = pct ? (pct[2].toUpperCase() === 'FREE' ? L.le + Math.floor(F.free * +pct[1] / 100) : Math.floor(F.tot * +pct[1] / 100)) : Math.ceil(sizeMb(sz) / pe); if (want === L.le || (pct && pct[2].toUpperCase() === 'FREE' && F.free === 0)) return { changed: false, lv, vg, size: L.le * pe };
      if (want < L.le) { if (A.boolS(m.a.shrink === undefined ? true : m.a.shrink) && !A.boolS(m.a.force)) fail('Sorry, no shrinking of ' + lv + ' without force=true.'); }
      if (!m.check) { const r = A.argv(T, [want > L.le ? 'lvextend' : 'lvreduce'].concat(A.boolS(m.a.resizefs) ? ['-r'] : [], ['-l', String(want), vg + '/' + lv])); if (r.rc) fail('Unable to resize ' + lv + ' to ' + sz, { rc: r.rc, err: r.out }); } return { changed: true, lv, vg }; }
    if (!m.check) { const args = ['lvcreate', '-n', lv]; if (pct) args.push('-l', pct[1] + '%' + pct[2].toUpperCase()); else { const mb = sizeMb(sz); if (mb == null) fail('Invalid size: ' + sz); args.push('-L', mb + 'M'); } args.push(vg);
      const r = A.argv(T, args); if (r.rc) fail("Creating logical volume '" + lv + "' failed", { rc: r.rc, err: r.out.trim() }); }
    return { changed: true, lv, vg }; } });
def('filesystem', { coll: 'community.general', p: P('fstype,dev,force,resizefs,opts,state,uuid'), req: ['dev'], alias: { type: 'fstype', device: 'dev' }, doc: 'Makes a filesystem.', ex: '- name: Create a ext2 filesystem on /dev/sdb1\n  community.general.filesystem:\n    fstype: ext2\n    dev: /dev/sdb1',
  run: m => { const T = m.T; const d0 = String(m.a.dev); const d = R.canon(T, d0); if (!d || !R.devExists(T, d)) fail('Device ' + d0 + ' not found.'); const t = String(m.a.fstype || 'ext4'); const cur = T.blk[d] && T.blk[d].fs;
    if ((m.a.state || 'present') === 'absent') { if (!cur) return { changed: false }; if (!m.check) delete T.blk[d]; return { changed: true }; }
    if (cur === t && !A.boolS(m.a.force)) return { changed: false }; if (cur && cur !== t && !A.boolS(m.a.force)) fail("'" + d0 + "' is already used as " + cur + ', use force=true to overwrite', { rc: 1, err: '' });
    if (!m.check) { const r = A.argv(T, ['mkfs.' + t].concat(t === 'xfs' ? ['-f'] : t.startsWith('ext') ? ['-F'] : [], [d0])); if (r.rc) fail(r.out.split('\n')[0] || ('Creating filesystem ' + t + ' on device ' + d0 + ' failed'), { rc: r.rc }); }
    return { changed: true }; } });
def('mount', { coll: 'ansible.posix', p: P('path,src,fstype,opts,state,dump,passno,boot,backup,fstab'), req: ['path', 'state'], alias: { name: 'path' }, doc: 'Control active and configured mount points (/etc/fstab).', ex: '- name: Mount up device by label\n  ansible.posix.mount:\n    path: /srv/disk\n    src: LABEL=SOME_LABEL\n    fstype: ext4\n    state: mounted',
  run: m => { const T = m.T; const dir = norm(String(m.a.path)); const st = String(m.a.state); if (!/^(mounted|present|absent|unmounted|remounted|absent_from_fstab|ephemeral)$/.test(st)) fail('value of state must be one of: absent, absent_from_fstab, mounted, present, unmounted, remounted, ephemeral, got: ' + st);
    const fs = '/etc/fstab'; const txt = R.read(T, fs) || ''; let ch = false; const lines = txt.split('\n'); const idx = lines.findIndex(l => { const f = l.trim().split(/\s+/); return !l.trim().startsWith('#') && f[1] === dir; });
    const mounted = T.mounts.findIndex(x => x.dir === dir);
    if (st === 'mounted' || st === 'present') { if (m.a.src == null || m.a.fstype == null) fail('state is ' + st + ' but all of the following are missing: ' + ['src', 'fstype'].filter(k => m.a[k] == null).join(', '));
      const line = [m.a.src, dir, m.a.fstype, m.a.opts || 'defaults', m.a.dump != null ? m.a.dump : 0, m.a.passno != null ? m.a.passno : 0].join(' ');
      if (idx >= 0) { if (lines[idx].trim().split(/\s+/).join(' ') !== line) { lines[idx] = line; ch = true; } } else { if (lines.length && lines[lines.length - 1] === '') lines.pop(); lines.push(line, ''); ch = true; }
      if (ch && !m.check) { T.fs[fs].c = lines.join('\n'); T.fs[fs].size = undefined; T.fstabDirty = true; }
      if (st === 'mounted') { if (!T.fs[dir]) { if (!m.check) R.mkdirp(T, dir); ch = true; } if (mounted < 0) { if (!m.check) { const e = R.doMount(T, String(m.a.src), dir, String(m.a.fstype), m.a.opts || 'rw,relatime'); if (e) fail('Error mounting ' + dir + ': ' + e); } ch = true; } }
      return { changed: ch, name: dir, src: m.a.src, fstype: m.a.fstype, opts: m.a.opts || 'defaults', dump: '0', passno: '0', boot: 'yes' }; }
    if (st === 'absent' || st === 'absent_from_fstab') { if (idx >= 0) { if (!m.check) { lines.splice(idx, 1); T.fs[fs].c = lines.join('\n'); T.fs[fs].size = undefined; } ch = true; } if (st === 'absent' && mounted >= 0) { if (!m.check) T.mounts.splice(mounted, 1); ch = true; } return { changed: ch, name: dir }; }
    if (st === 'unmounted') { if (mounted >= 0) { if (!m.check) T.mounts.splice(mounted, 1); ch = true; } return { changed: ch, name: dir }; }
    return { changed: mounted >= 0, name: dir }; } });
def('parted', { coll: 'community.general', p: P('device,number,state,part_start,part_end,part_type,label,unit,flags,name,fs_type,align,resize'), req: ['device'], doc: 'Configure block device partitions.', ex: '- name: Create a new primary partition\n  community.general.parted:\n    device: /dev/sdb\n    number: 1\n    state: present\n    part_end: 1GiB',
  run: m => { const T = m.T; const dk = String(m.a.device).replace('/dev/', ''); const D = T.disks[dk]; if (!D) fail('Error: Could not stat device /dev/' + dk + ' - No such file or directory.'); const st = m.a.state || 'info';
    if (st === 'info') return { changed: false, disk: { dev: '/dev/' + dk, size: D.size, unit: 'mib', table: D.label === 'dos' ? 'msdos' : D.label || 'unknown' }, partitions: (D.parts || []).map(p => ({ num: p.n, begin: p.start, end: p.end, size: p.end - p.start, fstype: (T.blk['/dev/' + dk + p.n] || {}).fs || '', flags: p.type === '8e' ? ['lvm'] : [] })) };
    if (m.a.number == null) fail('Partition number is required'); const num = +m.a.number; const ex = (D.parts || []).find(p => p.n === num);
    if (st === 'absent') { if (!ex) return { changed: false }; if (!m.check) { const r = A.argv(T, ['parted', '-s', '/dev/' + dk, 'rm', String(num)]); if (r.rc) fail(r.out); } return { changed: true }; }
    let ch = false; if (ex) { const want = lst(m.a.flags); if (want.includes('lvm') && ex.type !== '8e') { if (!m.check) ex.type = '8e'; ch = true; } return { changed: ch }; }
    if (!m.check) { if (!D.label) { const r = A.argv(T, ['parted', '-s', '/dev/' + dk, 'mklabel', m.a.label === 'gpt' ? 'gpt' : 'msdos']); if (r.rc) fail(r.out); }
      const last = (D.parts || []).reduce((s, p) => Math.max(s, p.end), 1); const st0 = m.a.part_start != null ? String(m.a.part_start) : last + 'MiB'; const en = m.a.part_end != null ? String(m.a.part_end) : '100%';
      const r = A.argv(T, ['parted', '-s', '/dev/' + dk, 'mkpart', 'primary', st0, en]); if (r.rc) fail('Error while running parted script: /usr/sbin/parted -s -m -a optimal /dev/' + dk + ' -- unit KiB mkpart primary ' + st0 + ' ' + en, { err: r.out });
      if (lst(m.a.flags).includes('lvm')) { const p = D.parts.find(x => x.n === Math.max(...D.parts.map(y => y.n))); p.type = '8e'; } }
    return { changed: true }; } });

/* web */
def('get_url', { p: P('url,dest,mode,owner,group,force,checksum,timeout,validate_certs,setype,url_username,url_password,headers,backup,tmp_dest'), req: ['url', 'dest'], doc: 'Downloads files from HTTP, HTTPS, or FTP to node.', ex: '- name: Download foo.conf\n  ansible.builtin.get_url:\n    url: http://example.com/path/file.conf\n    dest: /etc/foo.conf\n    mode: \'0440\'',
  run: m => { const T = m.T; const r = R.httpGet(T, String(m.a.url)); if (r.err) fail('Request failed: <urlopen error ' + r.err.replace(/^curl: \(\d+\) /, '') + '>', { url: m.a.url, status_code: -1 }); if (r.code && r.code >= 400) fail('Request failed', { response: 'HTTP Error ' + r.code + ': ' + (r.code === 404 ? 'Not Found' : 'Forbidden'), status_code: r.code, url: m.a.url });
    let dest = A.absP(T.cwd, m.a.dest); if (T.fs[dest] && T.fs[dest].t === 'd') dest = norm(dest + '/' + String(m.a.url).split('/').pop()); if (T.fs[dest] && m.a.force !== true && !/^(yes|true)$/i.test(String(m.a.force))) { const ch = A.attrs(T, dest, m.a); return { changed: ch, dest, msg: 'file already exists', url: m.a.url }; }
    const ch = writeFile(m, dest, r.body, m.a); return { changed: ch, dest, url: m.a.url, status_code: 200, msg: 'OK (' + r.body.length + ' bytes)', size: r.body.length }; } });
def('uri', { p: P('url,method,return_content,status_code,body,body_format,headers,dest,timeout,validate_certs,force_basic_auth,url_username,url_password,follow_redirects'), req: ['url'], doc: 'Interacts with webservices (GET in the lab).', ex: '- name: Check that you can connect (GET) to a page and it returns a status 200\n  ansible.builtin.uri:\n    url: http://www.example.com',
  run: m => { const r = R.httpGet(m.T, String(m.a.url)); const want = lst(m.a.status_code == null ? '200' : m.a.status_code).map(Number); if (r.err) fail('Status code was -1 and not [' + want.join(', ') + ']: Request failed: <urlopen error ' + r.err.replace(/^curl: \(\d+\) /, '') + '>', { status: -1, url: m.a.url }); const code = r.code || 200;
    const res = { changed: false, status: code, url: m.a.url, msg: 'OK (' + (r.body || '').length + ' bytes)', content_length: String((r.body || '').length) }; if (A.boolS(m.a.return_content)) res.content = r.body; if (!want.includes(code)) { res.failed = true; res.msg = 'Status code was ' + code + ' and not [' + want.join(', ') + ']: HTTP Error ' + code; } return res; } });
def('reboot', { p: P('reboot_timeout,msg,pre_reboot_delay,post_reboot_delay,test_command,connect_timeout,search_paths,boot_time_command,reboot_command'), doc: 'Reboot a machine and wait for it to come back.', ex: '- name: Unconditionally reboot the machine with all defaults\n  ansible.builtin.reboot:', run: m => { if (m.check) return { changed: true, elapsed: 0, rebooted: true }; const keep = [m.T.user, m.T.cwd]; R.bootUp(m.T); [m.T.user, m.T.cwd] = keep; if (m.T.boot !== 'up') fail('Timed out waiting for last boot time check (timeout=600)', { rebooted: true }); return { changed: true, elapsed: 47, rebooted: true }; } });
def('wait_for', { p: P('host,port,state,delay,timeout,path,search_regex,connect_timeout,sleep,msg,exclude_hosts,active_connection_states'), doc: 'Waits for a condition before continuing.', ex: '- name: Wait for port 8000 to become open on the host\n  ansible.builtin.wait_for:\n    port: 8000\n    delay: 10', run: m => ({ changed: false, elapsed: 0, state: m.a.state || 'started' }) });
def('setup', { p: P('gather_subset,gather_timeout,filter,fact_path'), doc: 'Gathers facts about remote hosts.', ex: '- name: Collect only facts about hardware\n  ansible.builtin.setup:\n    gather_subset:\n      - hardware', run: m => { let f = A.facts(m.T); if (m.a.filter) { const re = new RegExp('^' + lst(m.a.filter)[0].replace(/^ansible_/, '').replace(/\*/g, '.*') + '$'); f = Object.fromEntries(Object.entries(f).filter(([k]) => re.test(k))); } return { changed: false, ansible_facts: f, __facts: true }; } });
M.gather_facts = M.setup;

// action plugins (handled by the play engine)
for (const k of ['set_fact', 'include_vars', 'include_tasks', 'import_tasks', 'include_role', 'import_role', 'meta', 'import_playbook', 'add_host', 'group_by', 'pause']) def(k, { action: true, p: [], doc: { set_fact: 'Set host variable(s) and fact(s).', include_vars: 'Load variables from files, dynamically within a task.', include_tasks: 'Dynamically include a task list.', import_tasks: 'Import a task list.', include_role: 'Load and execute a role.', import_role: 'Import a role into a play.', meta: 'Execute Ansible "actions" (flush_handlers, noop, end_play ...).', import_playbook: 'Import a playbook.', add_host: 'Add a host to the in-memory inventory.', group_by: 'Create Ansible groups based on facts.', pause: 'Pause playbook execution.' }[k], ex: { set_fact: '- name: Setting host facts using key=value pairs\n  ansible.builtin.set_fact:\n    one_fact: something\n    other_fact: "{{ local_var }}"', include_vars: '- name: Include vars of stuff.yaml into the \'stuff\' variable\n  ansible.builtin.include_vars:\n    file: stuff.yaml\n    name: stuff', include_tasks: '- name: Include task list in play\n  ansible.builtin.include_tasks:\n    file: stuff.yaml', import_tasks: '- name: Include task list in play\n  ansible.builtin.import_tasks:\n    file: stuff.yaml', include_role: '- name: Run tasks/other.yaml instead of \'main\'\n  ansible.builtin.include_role:\n    name: myrole\n    tasks_from: other', import_role: '- name: Run tasks/other.yaml instead of \'main\'\n  ansible.builtin.import_role:\n    name: myrole\n    tasks_from: other', meta: '- name: Flush handlers\n  ansible.builtin.meta: flush_handlers' }[k] || '' });

// which collection must be installed for a module name; returns {mod, fq} or null
const POSIX = ['firewalld', 'seboolean', 'selinux', 'mount', 'authorized_key'], CG = ['lvg', 'lvol', 'filesystem', 'parted', 'sefcontext'];
A.resolveModule = (name, colls, playColls, sys) => {
  const n = String(name); let m = n.match(/^(ansible)\.(builtin|legacy)\.(\w+)$/); if (m) return M[m[3]] && M[m[3]].coll === 'ansible.builtin' ? { mod: m[3], fq: 'ansible.builtin.' + m[3] } : null;
  m = n.match(/^(\w+)\.(\w+)\.(\w+)$/); if (m) { const fq = m[1] + '.' + m[2]; if (sys && fq === 'redhat.rhel_system_roles') return M[m[3]] ? { mod: m[3], fq: n } : null; if (!colls[fq] && !(sys && /^(ansible\.posix|community\.general)$/.test(fq))) return null; return M[m[3]] && M[m[3]].coll === fq ? { mod: m[3], fq: n } : null; }
  if (M[n] && M[n].coll === 'ansible.builtin') return { mod: n, fq: 'ansible.builtin.' + n };
  if (M[n]) { const c = M[n].coll; if (sys || colls[c] || (playColls || []).includes(c)) return colls[c] || sys ? { mod: n, fq: c + '.' + n } : null; }
  return null; };
A.POSIX = POSIX; A.CG = CG;
})();
