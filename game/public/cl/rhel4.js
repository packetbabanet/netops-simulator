/* NetOps Cert Lab: RHEL 9 simulator, part 4 (rootless podman, user systemd, linger, boot: GRUB, rd.break,
   init=/bin/bash, emergency mode, reboot), and the lab world with its two exam nodes. */
(function () {
'use strict';
const R = window.RHEL, C = R.C, E = R.E, opts = R.opts, pad = R.pad;

/* ---------- sessions ---------- */
C.exit = (n, a, s, io) => {
  if (n.boot === 'chroot' || n.boot === 'rdbreak' || n.boot === 'initsh') { const b = R.bootCmd(n, ['exit'], s, io); if (b != null) return b; }
  if (!n.stack.length) return io && io.console ? 'logout\n' : 'logout\n';
  const p = n.stack.pop(); n.user = p.user; n.cwd = p.cwd;
  if (p.remote) { if (n.sshUser && !n.stack.some(x => x.remote)) n.sshUser = null; io && io.leave && io.leave(p); return 'logout\nConnection to ' + p.remote + ' closed.\n'; }
  return 'logout\n';
};
C.logout = C.exit;

/* ---------- rootless podman ---------- */
const P = (n, u) => { n.pod[u] = n.pod[u] || { login: false, images: {}, ctrs: {} }; return n.pod[u]; };
const needPod = n => n.pkgs['container-tools'] || n.pkgs.podman ? null : E('bash: podman: command not found', 127);
const runSpec = (n, a) => { const sp = { vols: [], ports: [], env: [], d: false, name: null, image: null, rm: false }; let i = 0;
  for (; i < a.length; i++) { const x = a[i];
    if (x === '-d' || x === '--detach') sp.d = true; else if (x === '--rm') sp.rm = true; else if (x === '-it' || x === '-ti' || x === '-i' || x === '-t') {}
    else if (x === '--name') sp.name = a[++i]; else if (/^--name=/.test(x)) sp.name = x.slice(7);
    else if (x === '-v' || x === '--volume') sp.vols.push(a[++i]); else if (/^--volume=/.test(x)) sp.vols.push(x.slice(9));
    else if (x === '-p' || x === '--publish') sp.ports.push(a[++i]); else if (x === '-e' || x === '--env') sp.env.push(a[++i]);
    else if (/^--(restart|cidfile|cgroups|sdnotify|replace|pod|user|userns|network|label)(=|$)/.test(x)) { if (!x.includes('=')) i++; }
    else if (x.startsWith('-')) {} else { sp.image = x; break; } }
  sp.cmd = a.slice(i + 1); return sp; };
R.runSpec = runSpec;
const imgName = s => { s = s.replace(/^localhost\//, ''); return s.includes(':') ? s : s + ':latest'; };
R.podStart = (n, u, sp) => {
  const pp = P(n, u); const im = imgName(sp.image || '');
  if (!pp.images[im]) { const reg = sp.image && sp.image.startsWith(n.world.registry + '/'); if (reg && pp.login && R.reach(n, n.world.registryIp, true) && n.world.regImages.includes(sp.image.replace(n.world.registry + '/', '').replace(/:latest$/, ''))) pp.images[im] = { from: 'registry' }; else return 'Error: ' + (sp.image || '?') + ': image not known' + (reg && !pp.login ? ' (initializing source docker://' + sp.image + ': reading manifest latest: unauthorized: authentication required)' : ''); }
  const vols = []; for (const v of sp.vols) { const [src, dst, opt] = v.split(':'); if (!src.startsWith('/')) { vols.push([src, dst, opt || '']); continue; } const e = n.fs[R.norm(src)]; if (!e) return 'Error: statfs ' + src + ': no such file or directory';
    if (!R.can(n, src, 'r', u) || !R.can(n, src, 'x', u)) return 'Error: ' + src + ': permission denied'; if (/Z|z/.test(opt || '')) for (const k of R.under(n, R.norm(src))) n.fs[k].ctx = 'container_file_t'; vols.push([R.norm(src), dst, opt || '']); }
  const name = sp.name || (['quirky', 'eager', 'bold', 'calm'][Math.random() * 4 | 0] + '_' + ['turing', 'hopper', 'lovelace', 'ritchie'][Math.random() * 4 | 0]);
  if (pp.ctrs[name] && pp.ctrs[name].running && !sp.replace) return 'Error: creating container storage: the container name "' + name + '" is already in use by ' + R.uuid().replace(/-/g, '').slice(0, 12) + '. You have to remove that container to be able to reuse that name: that name is already in use';
  pp.ctrs[name] = { image: im, vols, ports: sp.ports, running: true, id: R.uuid().replace(/-/g, '').slice(0, 12) }; return null;
};
C.podman = (n, a, stdin, io) => {
  const np = needPod(n); if (np) return np; const u = n.user; const pp = P(n, u); const cmd = a[0], rest = a.slice(1);
  if (cmd === 'login') { const [o, f] = opts(rest, 'u,p'); const reg = f[0]; if (reg !== n.world.registry) return E('Error: authenticating creds for "' + reg + '": pinging container registry ' + reg + ': Get "https://' + reg + '/v2/": dial tcp: lookup ' + reg + ': no such host');
    if (!R.reach(n, n.world.registryIp, true)) return E('Error: authenticating creds for "' + reg + '": dial tcp ' + n.world.registryIp + ':443: connect: no route to host');
    const fin = (us, pw) => { if (us !== n.world.regUser || pw !== n.world.regPw) return 'Error: logging into "' + reg + '": invalid username/password\n'; pp.login = true; return 'Login Succeeded!\n'; };
    if (o.u && o.p) return fin(o.u, o.p);
    n.pending = { prompt: 'Username: ', cb: us => { n.pending = { prompt: 'Password: ', secret: true, cb: pw => fin(us.trim(), pw) }; return ''; } }; return ''; }
  if (cmd === 'logout') { pp.login = false; return 'Removed login credentials for ' + (rest[0] || n.world.registry) + '\n'; }
  if (cmd === 'search') return 'NAME                                       DESCRIPTION\n' + n.world.regImages.map(i => n.world.registry + '/' + i).join('\n') + '\n';
  if (cmd === 'pull') { const im = rest.find(x => !x.startsWith('-')); const r = R.podStart(n, u, { image: im, vols: [], ports: [], name: '__pull' }); if (r) return E(r, 125); delete pp.ctrs.__pull; return 'Trying to pull ' + im + '...\nGetting image source signatures\nCopying blob sha256:2a0f...\nWriting manifest to image destination\n' + R.uuid().replace(/-/g, '') + '\n'; }
  if (cmd === 'images') return 'REPOSITORY                                   TAG         IMAGE ID      CREATED        SIZE\n' + Object.keys(pp.images).map(k => { const [r, t] = k.split(':'); return pad(pp.images[k].from === 'registry' ? n.world.registry + '/' + r : 'localhost/' + r, 45) + pad(t, 12) + pad(btoa(k).slice(0, 12).toLowerCase(), 14) + pad('2 minutes ago', 15) + '228 MB'; }).join('\n') + '\n';
  if (cmd === 'build') { const [o, f] = opts(rest, 't,f,file,tag'); const tag = o.t || o.tag; const dir = R.abs(n, f[0] || '.'); const cf = o.f || o.file ? R.abs(n, o.f || o.file) : [dir + '/Containerfile', dir + '/Dockerfile'].find(p => n.fs[p]);
    if (!cf || !n.fs[cf]) return E('Error: no Containerfile or Dockerfile specified or found in context directory, ' + dir + ': no such file or directory', 125);
    const txt = R.read(n, cf) || ''; const from = (txt.match(/^\s*FROM\s+(\S+)/mi) || [])[1]; if (!from) return E('Error: no FROM statement found', 125);
    const fromR = from.replace(n.world.registry + '/', '').replace(/:latest$/, ''); const local = pp.images[imgName(from)];
    if (!local) { if (!from.startsWith(n.world.registry + '/') || !n.world.regImages.includes(fromR)) return E('Error: creating build container: initializing source docker://' + from + ': reading manifest: manifest unknown', 125); if (!pp.login) return E('STEP 1/3: FROM ' + from + '\nError: creating build container: initializing source docker://' + from + ': reading manifest latest in ' + from.split(':')[0] + ': unauthorized: authentication required', 125); if (!R.reach(n, n.world.registryIp, true)) return E('Error: creating build container: pinging container registry: no route to host', 125); }
    if (!tag) return E('Lab: give the image a name with -t', 125); pp.images[imgName(tag)] = { from: 'build' };
    return txt.split('\n').filter(l => l.trim() && !l.trim().startsWith('#')).map((l, i, arr) => 'STEP ' + (i + 1) + '/' + arr.length + ': ' + l.trim()).join('\n') + '\nCOMMIT ' + tag + '\n--> ' + R.uuid().replace(/-/g, '').slice(0, 12) + '\nSuccessfully tagged localhost/' + imgName(tag) + '\n'; }
  if (cmd === 'run' || cmd === 'create') { const sp = runSpec(n, rest); if (!sp.image) return E('Error: must provide image', 125); const r = R.podStart(n, u, sp); if (r) return E(r, 125); if (cmd === 'create') pp.ctrs[sp.name || Object.keys(pp.ctrs).pop()].running = false; return pp.ctrs[sp.name || Object.keys(pp.ctrs).pop()].id + 'a91b2c3d4e5f\n'; }
  if (cmd === 'ps') { const all = rest.includes('-a') || rest.includes('--all'); return 'CONTAINER ID  IMAGE                           COMMAND     CREATED        STATUS            PORTS       NAMES\n' + Object.entries(pp.ctrs).filter(([, c]) => all || c.running).map(([k, c]) => pad(c.id, 14) + pad('localhost/' + c.image, 32) + pad('', 12) + pad('3 minutes ago', 15) + pad(c.running ? 'Up 3 minutes' : 'Exited (0)', 18) + pad('', 12) + k).join('\n') + '\n'; }
  if (cmd === 'stop' || cmd === 'start' || cmd === 'rm' || cmd === 'restart') { for (const x of rest.filter(y => !y.startsWith('-'))) { const c = pp.ctrs[x]; if (!c) return E('Error: no container with name or ID "' + x + '" found: no such container', 125); if (cmd === 'rm') { if (c.running && !rest.includes('-f')) return E('Error: cannot remove container ' + x + ' as it is running - running or paused containers cannot be removed without force: container state improper', 2); delete pp.ctrs[x]; } else c.running = cmd !== 'stop'; } return rest.filter(y => !y.startsWith('-')).join('\n') + '\n'; }
  if (cmd === 'inspect') { const c = pp.ctrs[rest[0]]; if (!c) return E('Error: no such object: "' + rest[0] + '"', 125); return JSON.stringify([{ Name: rest[0], ImageName: c.image, State: { Running: c.running }, Mounts: c.vols.map(v => ({ Source: v[0], Destination: v[1] })) }], null, 2) + '\n'; }
  if (cmd === 'logs') return '';
  if (cmd === 'generate' && rest[0] === 'systemd') { const [o, f] = opts(rest.slice(1), 'restart-policy'); const name = f[0]; const c = pp.ctrs[name]; if (!c) return E('Error: ' + name + ' does not refer to a container or pod: no pod with name or ID ' + name + ' found: no such pod', 125);
    const run = 'podman run --cidfile=%t/%n.ctr-id --cgroups=no-conmon --rm --sdnotify=conmon --replace -d --name ' + name + ' ' + c.vols.map(v => '-v ' + v.filter((x, i) => i < 2 || x).join(':')).join(' ') + ' ' + c.image;
    const unit = '# container-' + name + '.service\n# autogenerated by Podman 4.9.4\n\n[Unit]\nDescription=Podman container-' + name + '.service\nWants=network-online.target\nAfter=network-online.target\n\n[Service]\nEnvironment=PODMAN_SYSTEMD_UNIT=%n\nRestart=on-failure\nExecStart=/usr/bin/' + (o.new ? run : 'podman start ' + name) + '\nExecStop=/usr/bin/podman stop --ignore -t 10 ' + name + '\nType=notify\nNotifyAccess=all\n\n[Install]\nWantedBy=default.target\n';
    if (o.files) { const p = R.norm(n.cwd + '/container-' + name + '.service'); if (!R.can(n, n.cwd, 'w')) return E('Error: open ' + p + ': permission denied', 125); R.newEntry(n, p, 'f', { uid: R.uidOf(n, u), gid: n.users[u].gid }); n.fs[p].c = unit; return p + '\n'; }
    return unit; }
  if (cmd === 'info') return 'host:\n  arch: amd64\n  security:\n    rootless: ' + (u !== 'root') + '\n    selinuxEnabled: true\n';
  return E('Error: unrecognized command `podman ' + (cmd || '') + "'", 125);
};
C.skopeo = (n, a) => a[0] === 'inspect' ? '{\n  "Name": "' + (a[1] || '').replace('docker://', '') + '",\n  "Architecture": "amd64"\n}\n' : E('Lab skopeo supports: inspect');

/* ---------- user systemd and linger ---------- */
R.uunits = (n, u) => { n.uu = n.uu || {}; n.uu[u] = n.uu[u] || {}; return n.uu[u]; };
R.userScan = (n, u) => { const h = n.users[u].home; const U = R.uunits(n, u); const seen = {};
  for (const k of R.kids(n, h + '/.config/systemd/user')) if (k.endsWith('.service')) { const nm = k.slice(0, -8); seen[nm] = 1; U[nm] = Object.assign(U[nm] || { enabled: false, active: false }, { file: h + '/.config/systemd/user/' + k, gen: false }); }
  for (const k of R.kids(n, h + '/.config/containers/systemd')) if (k.endsWith('.container')) { const nm = k.slice(0, -10); seen[nm] = 1; U[nm] = Object.assign(U[nm] || { enabled: false, active: false }, { file: h + '/.config/containers/systemd/' + k, gen: true }); }
  for (const k of Object.keys(U)) if (!seen[k]) delete U[k]; return U; };
R.unitRun = (n, u, un) => { const t = R.read(n, un.file) || '';
  if (un.gen) { const g = (k) => [...t.matchAll(new RegExp('^\\s*' + k + '\\s*=\\s*(.+)$', 'gm'))].map(m => m[1].trim()); const nm = g('ContainerName')[0] || R.base(un.file).replace(/\.container$/, ''); if (!g('Image')[0]) return { err: 'Image= is missing in ' + un.file }; return { sp: { image: g('Image')[0], name: nm, vols: g('Volume'), ports: g('PublishPort'), replace: true }, wanted: /^\s*WantedBy\s*=\s*default\.target/m.test(t) }; }
  const ex = (t.match(/^ExecStart=\/usr\/bin\/podman\s+(.+)$/m) || [])[1]; if (!ex) return { err: 'no ExecStart' };
  const ar = R.lex(ex).filter(x => x.w != null).map(x => x.w); if (ar[0] === 'start') return { start: ar[1] }; if (ar[0] === 'run') { const sp = runSpec(n, ar.slice(1)); sp.replace = true; return { sp }; } return { err: 'bad ExecStart' }; };
R.userStartUnit = (n, u, nm) => { const un = R.uunits(n, u)[nm]; if (!un) return 'Failed to start ' + nm + '.service: Unit ' + nm + '.service not found.'; const r = R.unitRun(n, u, un); if (r.err) return 'Job for ' + nm + '.service failed: ' + r.err;
  if (r.start) { const c = P(n, u).ctrs[r.start]; if (!c) return 'Job for ' + nm + '.service failed because the control process exited with error code.'; c.running = true; un.active = true; return null; }
  const e = R.podStart(n, u, r.sp); if (e) { n.journal.push([nm, e]); return 'Job for ' + nm + '.service failed because the control process exited with error code.\nSee "systemctl --user status ' + nm + '.service" and "journalctl --user -xeu ' + nm + '.service" for details.'; } un.active = true; un.ctr = r.sp.name; return null; };
R.userctl = (n, f, io) => {
  const u = n.user; if (u === 'root' || (n.sshUser !== u)) return E('Failed to connect to bus: ' + (u === 'root' ? 'No medium found' : 'No medium found') + '\n(Hint: "systemctl --user" needs a real login session of ' + u + ', e.g. ssh ' + u + '@localhost; "su" does not create one.)');
  const cmd = f[0]; const U = R.uunits(n, u);
  if (cmd === 'daemon-reload') { R.userScan(n, u); return ''; }
  if (cmd === 'list-units' || cmd === 'list-unit-files') return Object.entries(U).map(([k, x]) => pad(k + '.service', 36) + (cmd === 'list-units' ? (x.active ? 'loaded active running' : 'loaded inactive dead') : x.gen ? 'generated' : x.enabled ? 'enabled' : 'disabled')).join('\n') + '\n';
  let out = '', err = '';
  for (const s0 of f.slice(1).filter(x => !x.startsWith('-'))) { const s = s0.replace(/\.service$/, ''); const x = U[s]; if (!x) { err += (cmd === 'status' ? 'Unit ' + s + '.service could not be found.' : 'Failed to ' + cmd + ' unit: Unit file ' + s + '.service does not exist.') + '\n'; continue; }
    if (cmd === 'status') { out += (x.active ? '● ' : '○ ') + s + '.service\n     Loaded: loaded (' + x.file + '; ' + (x.gen ? 'generated' : x.enabled ? 'enabled' : 'disabled') + ')\n     Active: ' + (x.active ? 'active (running)' : 'inactive (dead)') + '\n'; continue; }
    if (cmd === 'is-enabled') { out += (x.gen ? 'generated' : x.enabled ? 'enabled' : 'disabled') + '\n'; continue; } if (cmd === 'is-active') { out += (x.active ? 'active' : 'inactive') + '\n'; continue; }
    if (cmd === 'enable' || cmd === 'disable') { if (x.gen) { err += 'Failed to enable unit: Unit /run/user/' + n.users[u].uid + '/systemd/generator/' + s + '.service is transient or generated.\n'; continue; } x.enabled = cmd === 'enable'; out += cmd === 'enable' ? 'Created symlink ' + n.users[u].home + '/.config/systemd/user/default.target.wants/' + s + '.service → ' + x.file + '.\n' : ''; if (!f.includes('--now')) continue; }
    if (cmd === 'stop' || (cmd === 'disable')) { x.active = false; const r = R.unitRun(n, u, x); const nm = r.sp ? r.sp.name : r.start; if (nm && P(n, u).ctrs[nm]) P(n, u).ctrs[nm].running = false; continue; }
    if (cmd === 'start' || cmd === 'restart' || cmd === 'enable') { const e = R.userStartUnit(n, u, s); if (e) err += e + '\n'; }
  }
  return { out, err, code: err ? 1 : 0 };
};
C.loginctl = (n, a) => { const cmd = a[0]; const u = a[1] || n.user; if (!n.users[u]) return E('Failed to look up user ' + u + ': No such process');
  if (cmd === 'enable-linger' || cmd === 'disable-linger') { if (!R.isRoot(n) && u !== n.user) return E('Could not enable linger: Access denied'); n.linger[u] = cmd === 'enable-linger'; return ''; }
  if (cmd === 'show-user') return 'Name=' + u + '\nLinger=' + (n.linger[u] ? 'yes' : 'no') + '\n'; if (cmd === 'list-users' || !cmd) return ' UID USER  LINGER STATE\n' + Object.keys(n.linger).filter(k => n.linger[k]).map(k => ' ' + n.users[k].uid + ' ' + k + ' yes    lingering').join('\n') + '\n';
  return E('Unknown command verb ' + cmd + '.'); };

/* ---------- boot ---------- */
const BANNER = (n) => 'Red Hat Enterprise Linux 9.4 (Plow)\nKernel 5.14.0-427.13.1.el9_4.x86_64 on an x86_64\n\nActivate the web console with: systemctl enable --now cockpit.socket\n\n';
R.bootUp = (n) => {
  const log = [];
  n.mounts = [{ dev: '/dev/mapper/rhel-root', dir: '/', type: 'xfs', opts: 'rw,relatime' }, { dev: '/dev/vda1', dir: '/boot', type: 'xfs', opts: 'rw,relatime' }]; n.swaps = []; n.autoLive = []; n.stack = []; n.user = 'root'; n.cwd = '/root'; n.sudoTs = false; n.sshUser = null; n.rtHost = null; n.audit = [];
  if (n.fs['/.autorelabel']) { for (const k of Object.keys(n.fs)) if (!/^\/rhome\//.test(k)) n.fs[k].ctx = R.defCtx(n, k); delete n.fs['/.autorelabel']; log.push('[  OK  ] Finished Relabel all filesystems.'); }
  const cfg = ((R.read(n, '/etc/selinux/config') || '').match(/^SELINUX=(\w+)/m) || [])[1] || 'enforcing'; n.se.mode = /^(enforcing|permissive|disabled)$/.test(cfg) ? cfg : 'enforcing';
  for (const b of Object.values(n.se.bools)) b.rt = b.perm;
  const errs = [];
  for (const l of R.fstab(n)) { if (l.dir === '/' || l.dir === '/boot') continue; const nofail = /nofail/.test(l.opts);
    if (l.bad) { errs.push('Failed to parse /etc/fstab line ' + l.line); continue; }
    if (l.type === 'swap') { const d = R.canon(n, l.spec); if (d && n.blk[d] && n.blk[d].fs === 'swap') n.swaps.push(d); else if (!nofail) errs.push('Dependency failed for /dev/disk/by-uuid/' + l.spec.replace(/^UUID=/, '') + ' (swap).'); continue; }
    if (/noauto/.test(l.opts)) continue;
    if (/^[\w.-]+:\//.test(l.spec) && !R.reach(n, n.world.classroomIp)) { if (!nofail) errs.push('Failed to mount ' + l.dir + ' (network not up yet).'); continue; }
    const e = R.doMount(n, l.spec, l.dir, l.type, l.opts); if (e) { if (!nofail) errs.push('Failed to mount ' + l.dir + '. ' + e); } else log.push('[  OK  ] Mounted ' + l.dir + '.'); }
  n.ip = null; Object.values(n.con).forEach(c => c.up = false); const ac = Object.keys(n.con).find(k => n.con[k].auto); if (ac) R.conApply(n, ac);
  for (const [k, u] of Object.entries(n.units)) { u.active = false; u.failed = false; u.why = null; }
  if (errs.length) { n.boot = 'emergency'; n.bootErr = errs; return log.concat(errs.map(e => '[FAILED] ' + e), ['[DEPEND] Dependency failed for Local File Systems.', '', 'You are in emergency mode. After logging in, type "journalctl -xb" to view', 'system logs, "systemctl reboot" to reboot, "systemctl default" or "exit"', 'to boot into default mode.']).join('\n'); }
  n.fw.rt = R.clone(n.fw.perm);
  for (const [k, u] of Object.entries(n.units)) if (u.enabled && !u.masked) { const why = R.unitStart[k] ? R.unitStart[k](n) : null; if (why) { u.failed = true; u.why = why; n.journal.push([k, why]); log.push('[FAILED] Failed to start ' + u.desc + '.'); } else { u.active = true; if (R.onStart[k]) R.onStart[k](n); } }
  n.loginBroken = n.se.mode !== 'disabled' && n.fs['/etc/shadow'] && n.fs['/etc/shadow'].ctx !== 'shadow_t';
  for (const u of Object.keys(n.linger)) if (n.linger[u] && n.users[u]) { const U = R.userScan(n, u); for (const [nm, x] of Object.entries(U)) { x.active = false; const r = R.unitRun(n, u, x); if (x.enabled || (x.gen && r.wanted)) { if (R.userStartUnit(n, u, nm)) log.push('[FAILED] user@' + n.users[u].uid + ': ' + nm + '.service'); } } }
  else if (n.users[u]) Object.values(R.uunits(n, u)).forEach(x => x.active = false);
  for (const u of Object.keys(n.pod)) if (!n.linger[u]) Object.values(n.pod[u].ctrs).forEach(c => c.running = false); else Object.entries(n.pod[u].ctrs).forEach(([nm, c]) => { if (!Object.values(R.uunits(n, u)).some(x => x.active && (x.ctr === nm || R.unitRun(n, u, x).start === nm))) c.running = false; });
  n.fstabDirty = false; n.boot = 'up'; n.policyLoaded = false; n.sysrootRo = false;
  return log.join('\n');
};
const GRUB = 'Red Hat Enterprise Linux (5.14.0-427.13.1.el9_4.x86_64) 9.4 (Plow)\nRed Hat Enterprise Linux (0-rescue-a1b2c3d4e5f6) 9.4 (Plow)\n\n   Use the ↑ and ↓ keys to change the selection.\n   Press \'e\' to edit the selected item, or \'c\' for a command prompt.\n';
R.kernelLine = n => 'load_video\nset gfxpayload=keep\ninsmod gzio\nlinux ($root)/vmlinuz-5.14.0-427.13.1.el9_4.x86_64 root=/dev/mapper/rhel-root ro resume=/dev/mapper/rhel-swap rd.lvm.lv=rhel/root rd.lvm.lv=rhel/swap rhgb quiet console=tty0 console=ttyS0,115200n8\ninitrd ($root)/initramfs-5.14.0-427.13.1.el9_4.x86_64.img $tuned_initrd\n';
R.reboot = (n, io, interactive) => {
  n.pending = null; n.stack = []; n.user = 'root'; n.cwd = '/root';
  if (!interactive) return R.bootUp(n);
  n.boot = 'grub';
  const menu = () => { n.pending = { prompt: "\n(Lab GRUB) type 'e' to edit the first entry, or press Enter to boot: ", cb: x => {
    if (x.trim() === 'e') { io.edit({ path: 'GRUB: edit the boot entry, then Save = Ctrl-x', text: R.kernelLine(n), grub: true, save: t => { const l = (t.match(/^\s*linux\s.*$/m) || [''])[0]; io.print && io.print(R.bootWith(n, l, io)); io.refresh && io.refresh(); }, cancel: () => { menu(); io.refresh && io.refresh(); } }); return ''; }
    return R.bootWith(n, '', io); } }; };
  menu(); return 'Stopping Session 3 of User root...\n[  OK  ] Stopped target Multi-User System.\n[  OK  ] Reached target System Reboot.\nreboot: Restarting system\n\n' + GRUB;
};
R.bootWith = (n, line, io) => {
  n.pending = null;
  if (/\brd\.break\b/.test(line)) { n.boot = 'rdbreak'; n.sysrootRo = true; n.policyLoaded = false; return 'Generating "/run/initramfs/rdsosreport.txt"\n\nEntering emergency mode. Exit the shell to continue.\nType "journalctl" to view system logs.\nYou might want to save "/run/initramfs/rdsosreport.txt" to a USB stick or /boot\nafter mounting them and attach it to a bug report.\n\nPress Enter for maintenance\n(or press Control-D to continue):\n'; }
  if (/\binit=\/bin\/(ba)?sh\b/.test(line)) { n.boot = 'initsh'; n.sysrootRo = true; n.policyLoaded = false; return '[    3.221] bash: cannot set terminal process group (-1): Inappropriate ioctl for device\nbash: no job control in this shell\n'; }
  const log = R.bootUp(n); if (n.boot === 'emergency') { R.emergencyLogin(n); return log + '\n'; }
  R.loginPrompt(n); return log + '\n\n' + BANNER(n);
};
R.loginPrompt = n => { n.boot = 'up'; n.pending = { prompt: n.H().split('.')[0] + ' login: ', cb: u => { u = u.trim(); n.pending = { prompt: 'Password: ', secret: true, cb: p => {
  const U = n.users[u]; if (!U || !U.pw || p !== U.pw || U.locked || (n.loginBroken && n.se.mode === 'enforcing')) { R.loginPrompt(n); return '\nLogin incorrect\n\n'; }
  if (/nologin|false/.test(U.shell)) { R.loginPrompt(n); return 'This account is currently not available.\n'; }
  n.boot = 'up'; n.user = u; n.cwd = U.home; return 'Last login: Fri Dec 18 08:58:31 on tty1\n'; } }; return ''; } }; };
R.emergencyLogin = n => { n.pending = { prompt: 'Give root password for maintenance\n(or press Control-D to continue): ', secret: true, cb: p => { if (n.users.root.pw && p === n.users.root.pw && !n.loginBroken) { n.boot = 'emerg-shell'; return ''; } R.emergencyLogin(n); return 'Login incorrect\n\n'; } }; };
const RO_CMDS = /^(passwd|touch|useradd|usermod|chpasswd|rm|mkdir|cp|mv|vim|vi|nano|echo|tee|sed)$/;
R.bootCmd = (n, args, stdin, io) => {
  const [c, ...a] = args;
  if (n.boot === 'emerg-shell') { if (c === 'exit' || (c === 'systemctl' && a[0] === 'default')) { const log = R.bootUp(n); if (n.boot === 'emergency') { R.emergencyLogin(n); return log + '\n'; } R.loginPrompt(n); return log + '\n\n' + BANNER(n); } return null; }
  if (n.boot === 'rdbreak') {
    if (c === 'mount' && a.includes('-o') && /remount/.test(a[a.indexOf('-o') + 1]) && a.includes('/sysroot')) { n.sysrootRo = !/\brw\b/.test(a[a.indexOf('-o') + 1]); return ''; }
    if (c === 'chroot' && a[0] === '/sysroot') { n.boot = 'chroot'; return ''; }
    if (c === 'exit' || c === 'reboot') { const log = R.bootUp(n); if (n.boot === 'emergency') { R.emergencyLogin(n); return log; } R.loginPrompt(n); return '[  OK  ] Reached target Switch Root.\n' + log + '\n\n' + BANNER(n); }
    if (c === 'ls' || c === 'mount' || c === 'cat' || c === 'echo') return c === 'mount' ? '/dev/mapper/rhel-root on /sysroot type xfs (' + (n.sysrootRo ? 'ro' : 'rw') + ',relatime,seclabel)\n' : null;
    if (c === 'passwd') return E('passwd: Authentication token manipulation error (you are in the initramfs: chroot /sysroot first)');
    return E('sh: ' + c + ': command not found (initramfs: use mount -o remount,rw /sysroot and chroot /sysroot)', 127);
  }
  if (n.boot === 'chroot' || n.boot === 'initsh') {
    if (c === 'exit') { if (n.boot === 'chroot') { n.boot = 'rdbreak'; return ''; } }
    if (n.boot === 'initsh' && c === 'mount' && a.includes('-o') && /remount/.test(a[a.indexOf('-o') + 1]) && a.includes('/')) { n.sysrootRo = !/\brw\b/.test(a[a.indexOf('-o') + 1]); return ''; }
    if (n.boot === 'initsh' && (c === 'exec' || c === '/sbin/init' || c === 'reboot' || c === '/sbin/reboot' || c === 'exit')) { const log = R.bootUp(n); if (n.boot === 'emergency') { R.emergencyLogin(n); return log; } R.loginPrompt(n); return log + '\n\n' + BANNER(n); }
    if (c === 'load_policy' && a.includes('-i')) { n.policyLoaded = true; return '[  128.31] SELinux:  policy capability network_peer_controls=1\n'; }
    if (c === 'restorecon' && n.policyLoaded) return null;
    if (c === 'restorecon') return E('restorecon: SELinux: Could not get canonical path for ' + (a[a.length - 1] || '') + ' restorecon: No such file or directory.\nrestorecon: Could not set context (policy not loaded: run load_policy -i first)');
    if (n.sysrootRo && RO_CMDS.test(c)) { if (c === 'passwd') return null; return E(c + ': cannot touch \'' + (a[a.length - 1] || '') + "': Read-only file system"); }
    if (c === 'reboot' || c === 'systemctl') return E('Running in chroot, ignoring command \'' + c + '\'');
    return null;
  }
  if (n.boot === 'grub' || n.boot === 'login' || n.boot === 'emergency') return E('(waiting at the console prompt)');
  return null;
};
C.reboot = (n, a, s, io) => {
  if (n.stack.some(x => x.remote) || (io && io.isRemote && io.isRemote(n))) { const from = io.leaveAll(n); R.reboot(n, io, false); return 'Connection to ' + n.name + ' closed by remote host.\n'; }
  if (!R.isRoot(n)) return E('Call to Reboot failed: Access denied');
  io && io.clear && io.clear(); return R.reboot(n, io, true);
};
C.shutdown = (n, a, s, io) => a.includes('-r') ? C.reboot(n, a, s, io) : E('Lab: powering off is disabled; use reboot');
C.poweroff = C.halt = () => E('Lab: powering off is disabled; use reboot');
C.init = (n, a, s, io) => a[0] === '6' ? C.reboot(n, a, s, io) : E('Lab: only init 6 is supported');
C.load_policy = n => E('load_policy: Can\'t load policy: policy already loaded (only needed in a chroot)');
C.grubby = (n, a) => { const [o] = opts(a, 'update-kernel,args,remove-args'); if (o['update-kernel']) { n.kargs = n.kargs || []; if (o.args) n.kargs.push(...String(o.args).split(/\s+/)); if (o['remove-args']) n.kargs = n.kargs.filter(x => !String(o['remove-args']).split(/\s+/).includes(x)); return ''; } if (a.includes('--default-kernel')) return '/boot/vmlinuz-5.14.0-427.13.1.el9_4.x86_64\n'; return 'index=0\nkernel="/boot/vmlinuz-5.14.0-427.13.1.el9_4.x86_64"\nargs="ro resume=/dev/mapper/rhel-swap rd.lvm.lv=rhel/root rd.lvm.lv=rhel/swap ' + (n.kargs || []).join(' ') + '"\nroot="/dev/mapper/rhel-root"\n'; };

/* ---------- prompt ---------- */
R.prompt = n => {
  if (n.boot === 'rdbreak') return 'switch_root:/# '; if (n.boot === 'chroot') return 'sh-5.1# '; if (n.boot === 'initsh') return 'bash-5.1# '; if (n.boot === 'emerg-shell') return '[root@' + n.H().split('.')[0] + ' ~]# ';
  const home = n.users[n.user] ? n.users[n.user].home : '/'; const short = n.cwd === home ? '~' : n.cwd === '/' ? '/' : R.base(n.cwd);
  return '[' + n.user + '@' + (n.rtHost || n.H()).split('.')[0] + ' ' + short + ']' + (R.isRoot(n) ? '# ' : '$ ');
};

/* ---------- base system image ---------- */
R.baseNode = (spec, W) => {
  const n = R.make(Object.assign({ world: W }, spec));
  n.fs['/'] = { t: 'd', mode: 0o555, uid: 0, gid: 0, ctx: 'root_t' };
  [['root', 0], ['bin', 1], ['daemon', 2], ['sys', 3], ['adm', 4], ['tty', 5], ['disk', 6], ['wheel', 10], ['mail', 12], ['users', 100], ['nobody', 65534], ['sshd', 74], ['chrony', 992], ['tss', 59]].forEach(([g, id]) => R.addGroup(n, g, id));
  n.users.root = { uid: 0, gid: 0, home: '/root', shell: '/bin/bash', gecos: 'root', pw: spec.rootPw, max: 99999, last: 19700 };
  R.addUser(n, 'bin', { uid: 1, gid: 1, home: '/bin', shell: '/sbin/nologin' }); R.addUser(n, 'nobody', { uid: 65534, gid: 65534, home: '/', shell: '/sbin/nologin' }); R.addUser(n, 'sshd', { uid: 74, gid: 74, home: '/usr/share/empty.sshd', shell: '/sbin/nologin' });
  R.addUser(n, 'chrony', { uid: 992, gid: 992, home: '/var/lib/chrony', shell: '/sbin/nologin' });
  ['/bin', '/boot', '/dev', '/etc', '/etc/sysconfig', '/etc/systemd/system', '/etc/pki/rpm-gpg', '/etc/ssh', '/etc/skel', '/home', '/mnt', '/opt', '/proc', '/run', '/srv', '/usr', '/usr/bin', '/usr/sbin', '/usr/share', '/usr/share/doc', '/usr/local', '/usr/local/bin', '/usr/local/etc', '/usr/local/lib', '/usr/local/share', '/usr/local/src', '/var', '/var/log', '/var/spool', '/var/lib', '/var/tmp'].forEach(d => R.mkdirp(n, d));
  R.mk(n, '/root', 'd', { mode: 0o550 }); R.mk(n, '/tmp', 'd', { mode: 0o1777 }); n.fs['/var/tmp'].mode = 0o1777;
  R.mkdirp(n, '/var/spool/cron'); n.fs['/var/spool/cron'].mode = 0o700; R.mkdirp(n, '/etc/yum.repos.d'); R.mkdirp(n, '/etc/sudoers.d'); n.fs['/etc/sudoers.d'].mode = 0o750;
  for (const [f, c] of Object.entries({ '.bashrc': '# .bashrc\n', '.bash_profile': '# .bash_profile\n', 'anaconda-ks.cfg': '#version=RHEL9\n' })) R.write(n, '/root/' + f, c, { mode: 0o600 });
  for (const [f, c] of Object.entries(SKEL0)) R.write(n, '/etc/skel/' + f, c);
  R.write(n, '/etc/hostname', spec.hostname + '\n'); R.write(n, '/etc/passwd', ''); R.write(n, '/etc/group', ''); R.write(n, '/etc/shadow', '', { mode: 0, ctx: 'shadow_t' });
  R.write(n, '/etc/redhat-release', 'Red Hat Enterprise Linux release 9.4 (Plow)\n'); R.write(n, '/etc/os-release', 'NAME="Red Hat Enterprise Linux"\nVERSION="9.4 (Plow)"\nID="rhel"\nVERSION_ID="9.4"\n');
  R.write(n, '/etc/selinux/config', '# This file controls the state of SELinux on the system.\n# SELINUX= can take one of these three values:\n#     enforcing - SELinux security policy is enforced.\n#     permissive - SELinux prints warnings instead of enforcing.\n#     disabled - No SELinux policy is loaded.\nSELINUX=enforcing\n# SELINUXTYPE= can take one of these three values:\nSELINUXTYPE=targeted\n');
  R.write(n, '/etc/sudoers', '## Sudoers allows particular users to run various commands as\n## the root user, without needing the root password.\nDefaults   !visiblepw\nDefaults    always_set_home\nroot\tALL=(ALL) \tALL\n## Allows people in group wheel to run all commands\n%wheel\tALL=(ALL)\tALL\n## Same thing without a password\n# %wheel\tALL=(ALL)\tNOPASSWD: ALL\n@includedir /etc/sudoers.d\n', { mode: 0o440 });
  R.write(n, '/etc/login.defs', '#\n# Password aging controls:\n#\n#\tPASS_MAX_DAYS\tMaximum number of days a password may be used.\n#\tPASS_MIN_DAYS\tMinimum number of days allowed between password changes.\n#\tPASS_WARN_AGE\tNumber of days warning given before a password expires.\n#\nPASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0\nPASS_WARN_AGE\t7\n\nUID_MIN                  1000\nUID_MAX                 60000\nCREATE_HOME\tyes\nUMASK\t\t022\nENCRYPT_METHOD SHA512\n');
  R.write(n, '/etc/chrony.conf', '# Use public servers from the pool.ntp.org project.\n# Please consider joining the pool (https://www.pool.ntp.org/join.html).\npool 2.rhel.pool.ntp.org iburst\n\n# Use NTP servers from DHCP.\nsourcedir /run/chrony-dhcp\n\n# Record the rate at which the system clock gains/losses time.\ndriftfile /var/lib/chrony/drift\n\n# Allow the system clock to be stepped in the first three updates\nmakestep 1.0 3\n\n# Enable kernel synchronization of the real-time clock (RTC).\nrtcsync\n\nkeyfile /etc/chrony.keys\nntsdumpdir /var/lib/chrony\nleapsectz right/UTC\nlogdir /var/log/chrony\n');
  R.write(n, '/etc/dnf/dnf.conf', '[main]\ngpgcheck=1\ninstallonly_limit=3\nclean_requirements_on_remove=True\nbest=True\nskip_if_unavailable=False\n');
  R.write(n, '/etc/pki/rpm-gpg/RPM-GPG-KEY-redhat-release', '-----BEGIN PGP PUBLIC KEY BLOCK-----\n(lab key)\n-----END PGP PUBLIC KEY BLOCK-----\n');
  R.write(n, '/etc/hosts', '127.0.0.1   localhost localhost.localdomain localhost4 localhost4.localdomain4\n::1         localhost localhost.localdomain localhost6 localhost6.localdomain6\n');
  R.write(n, '/etc/ssh/sshd_config', '#PermitRootLogin prohibit-password\nPermitRootLogin yes\nPasswordAuthentication yes\n');
  R.write(n, '/var/log/messages', 'Dec 18 08:58:01 ' + spec.hostname + ' systemd[1]: Started Session 1 of User root.\n'); R.write(n, '/var/log/secure', ''); R.mkdirp(n, '/var/log/audit'); R.write(n, '/var/log/audit/audit.log', '');
  for (const [p, c] of Object.entries(spec.usrLocal || {})) R.write(n, p, c);
  // disks: vda holds /boot and the rhel VG (root + 1 GiB swap)
  n.disks.vda = { size: 20480, label: 'dos', parts: [{ n: 1, start: 1, end: 1025, type: '83' }, { n: 2, start: 1025, end: 20480, type: '8e' }] };
  n.vgs.rhel = { pe: 4, pvs: ['/dev/vda2'] }; n.pvs['/dev/vda2'] = { vg: 'rhel' }; n.lvs['rhel/root'] = { le: 4352 }; n.lvs['rhel/swap'] = { le: 256 };
  n.blk['/dev/vda1'] = { fs: 'xfs', uuid: R.uuid(), size: 1024 }; n.blk['/dev/vda2'] = { fs: 'LVM2_member', uuid: R.uuid(), size: 19455 };
  n.blk['/dev/mapper/rhel-root'] = { fs: 'xfs', uuid: R.uuid(), size: 17408 }; n.blk['/dev/mapper/rhel-swap'] = { fs: 'swap', uuid: R.uuid(), size: 1024 };
  R.write(n, '/etc/fstab', '\n#\n# /etc/fstab\n# Created by anaconda on Mon Nov 30 11:02:14 2026\n#\n# Accessible filesystems, by reference, are maintained under \'/dev/disk/\'.\n# See man pages fstab(5), findfs(8), mount(8) and/or blkid(8) for more info.\n#\n# After editing this file, run \'systemctl daemon-reload\' to update systemd\n# units generated from this file.\n#\n/dev/mapper/rhel-root   /                       xfs     defaults        0 0\nUUID=' + n.blk['/dev/vda1'].uuid + ' /boot                   xfs     defaults        0 0\n/dev/mapper/rhel-swap   none                    swap    defaults        0 0\n');
  for (const [u, d] of [['sshd', 'OpenSSH server daemon'], ['firewalld', 'firewalld - dynamic firewall daemon'], ['chronyd', 'NTP client/server'], ['crond', 'Command Scheduler'], ['tuned', 'Dynamic System Tuning Daemon'], ['NetworkManager', 'Network Manager'], ['auditd', 'Security Auditing Service'], ['rsyslog', 'System Logging Service']]) R.unit(n, u, d, { enabled: true });
  ['bash', 'chrony', 'tuned', 'cronie', 'firewalld', 'lvm2', 'tar', 'policycoreutils-python-utils', 'vim-enhanced', 'xfsprogs', 'e2fsprogs', 'openssh-server', 'sudo', 'NetworkManager'].forEach(p => n.pkgs[p] = true);
  n.se.bools = Object.fromEntries(['httpd_enable_homedirs', 'httpd_can_network_connect', 'httpd_use_nfs', 'use_nfs_home_dirs', 'container_manage_cgroup', 'ftpd_anon_write', 'samba_enable_home_dirs', 'httpd_read_user_content'].map(b => [b, { rt: false, perm: false }]));
  n.con['Wired connection 1'] = { dev: 'eth0', uuid: R.uuid(), method: spec.con.method, addr: spec.con.addr || null, gw: spec.con.gw || null, dns: spec.con.dns || '', auto: true, up: false };
  n.spec.ipGiven = spec.ipGiven;
  return n;
};
const SKEL0 = { '.bash_logout': '# ~/.bash_logout\n', '.bash_profile': '# .bash_profile\n', '.bashrc': '# .bashrc\n' };

/* the lab world: two nodes plus classroom (repos, NFS, files, NTP) and a container registry */
R.world = (o = {}) => {
  const W = { dns: '172.25.250.254', gw: '172.25.250.254', classroomIp: '172.25.254.254', registry: 'registry.lab.example.com', registryIp: '172.25.250.220', regUser: o.regUser || 'admin', regPw: o.regPw || 'redhat321',
    regImages: ['ubi9/ubi', 'ubi9/ubi-minimal', 'rhel9/httpd-24', 'ubi9/python-311'],
    repo: { BaseOS: 'http://content.example.com/rhel9.4/x86_64/dvd/BaseOS', AppStream: 'http://content.example.com/rhel9.4/x86_64/dvd/AppStream' },
    nfs: {}, nfsDirs: {}, http: {}, nodes: {} };
  const rp = o.rootPw || 'redhat';
  W.nodes.node1 = R.baseNode({ name: 'node1', fqdn: 'node1.lab.example.com', hostname: 'localhost.localdomain', ipGiven: '172.25.250.10', rootPw: rp, con: { method: 'auto' } }, W);
  W.nodes.node2 = R.baseNode({ name: 'node2', fqdn: 'node2.lab.example.com', hostname: 'node2.lab.example.com', ipGiven: '172.25.250.11', rootPw: o.node2Pw || ('Rh' + Math.random().toString(36).slice(2, 10)), con: { method: 'manual', addr: '172.25.250.11/24', gw: '172.25.250.254', dns: '172.25.250.254' } }, W);
  W.nodes.node2.disks.vdb = { size: 5120, label: null, parts: [] }; W.nodes.node2.disks.vdc = { size: 2048, label: null, parts: [] };
  W.nodes.node1.disks.vdb = { size: 2048, label: null, parts: [] };
  Object.values(W.nodes).forEach(n => R.bootUp(n));
  return W;
};
})();
