/* NetOps Cert Lab: Ansible engine, part 3 (playbook engine and the ansible* commands on the control node).
   Linear strategy, facts, roles, handlers, blocks, loops, conditionals, vault, check mode,
   with output laid out like ansible-core 2.14. */
(function () {
'use strict';
const R = window.RHEL, A = window.ANS, C = R.C, AErr = A.AErr, norm = R.norm;
const pad = (s, n) => s + ' '.repeat(Math.max(0, n - s.length));
const banner = t => t + ' ' + '*'.repeat(Math.max(3, 79 - t.length));
const OMIT = '__omit_place_holder__5f1c3d2e';
const VER = { full: '2.14.14', major: 2, minor: 14, revision: 14, string: '2.14.14' };
const TK = new Set(['name', 'when', 'loop', 'loop_control', 'register', 'become', 'become_user', 'become_method', 'become_flags', 'ignore_errors', 'ignore_unreachable', 'failed_when', 'changed_when', 'notify', 'tags', 'vars', 'args', 'until', 'retries', 'delay', 'delegate_to', 'delegate_facts', 'run_once', 'check_mode', 'diff', 'no_log', 'environment', 'listen', 'any_errors_fatal', 'timeout', 'module_defaults', 'collections', 'remote_user', 'debugger', 'throttle', 'action', 'local_action', 'block', 'rescue', 'always', 'connection', 'port', 'async', 'poll']);
const PLAYK = new Set(['name', 'hosts', 'become', 'become_user', 'become_method', 'gather_facts', 'gather_subset', 'vars', 'vars_files', 'vars_prompt', 'roles', 'tasks', 'pre_tasks', 'post_tasks', 'handlers', 'remote_user', 'collections', 'serial', 'strategy', 'ignore_errors', 'ignore_unreachable', 'any_errors_fatal', 'max_fail_percentage', 'tags', 'environment', 'force_handlers', 'order', 'check_mode', 'diff', 'connection', 'port', 'module_defaults', 'run_once', 'no_log', 'throttle', 'timeout', 'fact_path', 'debugger']);

/* ---------- PK and system roles ---------- */
const addPk = o => { for (const [k, v] of Object.entries(o)) if (!R.PK[k]) R.PK[k] = v; };
addPk({ 'ansible-core': 'AppStream', 'ansible-navigator': 'AppStream', 'rhel-system-roles': 'AppStream', php: 'AppStream', 'php-mysqlnd': 'AppStream', mariadb: 'AppStream', 'mariadb-server': 'AppStream', git: 'AppStream', haproxy: 'AppStream', 'RPM Development Tools': 'AppStream', 'Development Tools': 'AppStream', 'rpm-build': 'AppStream', gcc: 'AppStream', make: 'BaseOS', tmux: 'BaseOS', 'python3-pip': 'AppStream', samba: 'BaseOS', 'mod_ssl': 'AppStream', nginx: 'AppStream', vsftpd: 'AppStream', 'chrony': 'BaseOS', 'firewalld': 'BaseOS', 'lvm2': 'BaseOS', 'stratis-cli': 'AppStream', vdo: 'BaseOS', 'redis': 'AppStream', 'postgresql-server': 'AppStream', wget: 'AppStream', 'bind-utils': 'AppStream' });
R.PKHOOK.haproxy = n => { R.unit(n, 'haproxy', 'HAProxy Load Balancer'); R.mkdirp(n, '/etc/haproxy'); if (!n.fs['/etc/haproxy/haproxy.cfg']) R.write(n, '/etc/haproxy/haproxy.cfg', 'global\n    daemon\ndefaults\n    mode http\n'); };
R.PKHOOK['php'] = n => { R.mkdirp(n, '/etc/php.d'); };
R.PKHOOK['ansible-core'] = n => { R.mkdirp(n, '/etc/ansible/roles'); if (!n.fs['/etc/ansible/ansible.cfg']) R.write(n, '/etc/ansible/ansible.cfg', '# Since Ansible 2.12 (core):\n# To generate an example config file (a "disabled" one with all default settings, commented out):\n#               $ ansible-config init --disabled > ansible.cfg\n#\n# Also you can now have a more complete file by including existing plugins:\n# ansible-config init --disabled -t all > ansible.cfg\n\n# For previous versions of Ansible you can check for examples in the \'stable\' branches of each version\n# Note that this file was always incomplete  and lagging changes to configuration settings\n\n# for example, for 2.9: https://github.com/ansible/ansible/blob/stable-2.9/examples/ansible.cfg\n'); if (!n.fs['/etc/ansible/hosts']) R.write(n, '/etc/ansible/hosts', '# This is the default ansible \'hosts\' file.\n#\n# It should live in /etc/ansible/hosts\n#\n#   - Comments begin with the \'#\' character\n#   - Blank lines are ignored\n#   - Groups of hosts are delimited by [header] elements\n#   - You can enter hostnames or ip addresses\n#   - A hostname/ip can be a member of multiple groups\n'); };
A.SYSROLES = {
  timesync: { 'defaults/main.yml': '---\n# List of NTP servers\ntimesync_ntp_servers: []\n# Name of the package which should be used: chrony\ntimesync_ntp_provider: chrony\n',
    'tasks/main.yml': '---\n- name: Install chrony\n  package:\n    name: chrony\n    state: present\n\n- name: Generate chrony.conf file\n  template:\n    src: chrony.conf.j2\n    dest: /etc/chrony.conf\n    mode: "0644"\n  notify: restart chronyd\n\n- name: Enable chronyd\n  service:\n    name: chronyd\n    state: started\n    enabled: true\n',
    'handlers/main.yml': '---\n- name: restart chronyd\n  service:\n    name: chronyd\n    state: restarted\n',
    'templates/chrony.conf.j2': '# {{ ansible_managed }}\n{% for value in timesync_ntp_servers %}\n{% if value[\'pool\'] | default(false) %}pool{% else %}server{% endif %} {{ value[\'hostname\'] }}{% if value[\'iburst\'] | default(false) %} iburst{% endif %}\n\n{% endfor %}\ndriftfile /var/lib/chrony/drift\nmakestep 1.0 3\nrtcsync\nlogdir /var/log/chrony\n',
    'README.md': '# timesync\n\nAn ansible role which installs and configures NTP via chrony.\n\n## Variables\n\n```yaml\ntimesync_ntp_servers:\n  - hostname: foo.example.com   # Hostname or address of the server\n    iburst: true                # Flag enabling fast initial synchronization\n    pool: false                 # Flag indicating that each resolved address\n```\n' },
  selinux: { 'defaults/main.yml': '---\nselinux_state: ""\nselinux_policy: targeted\nselinux_booleans: []\nselinux_fcontexts: []\nselinux_restore_dirs: []\nselinux_ports: []\n',
    'tasks/main.yml': '---\n- name: Set permanent SELinux state\n  selinux:\n    state: "{{ selinux_state }}"\n    policy: "{{ selinux_policy }}"\n  when: selinux_state | length > 0\n  register: selinux_status\n\n- name: Set SELinux booleans\n  seboolean:\n    name: "{{ item.name }}"\n    state: "{{ item.state }}"\n    persistent: "{{ item.persistent | default(false) }}"\n  loop: "{{ selinux_booleans }}"\n\n- name: Set SELinux file contexts\n  sefcontext:\n    target: "{{ item.target }}"\n    setype: "{{ item.setype }}"\n    state: "{{ item.state | default(\'present\') }}"\n  loop: "{{ selinux_fcontexts }}"\n\n- name: Restore SELinux labels on filesystem tree\n  command: restorecon -R {{ item }}\n  loop: "{{ selinux_restore_dirs }}"\n\n- name: Set an ansible fact if a reboot is needed\n  set_fact:\n    selinux_reboot_required: "{{ selinux_status.reboot_required | default(false) }}"\n',
    'README.md': '# selinux\n\nEssential SELinux functionality: state, booleans, file contexts.\n\n```yaml\nselinux_state: enforcing\nselinux_policy: targeted\nselinux_booleans:\n  - { name: \'samba_enable_home_dirs\', state: \'on\', persistent: \'yes\' }\nselinux_fcontexts:\n  - { target: \'/tmp/test_dir(/.*)?\', setype: \'user_home_dir_t\', ftype: \'d\' }\n```\nIf `selinux_reboot_required` is true after the role, reboot the host (ansible.builtin.reboot).\n' } };
A.SYSDOC = { timesync: '---\n- name: Manage time synchronization\n  hosts: all\n  vars:\n    timesync_ntp_servers:\n      - hostname: 0.pool.ntp.org\n        iburst: yes\n  roles:\n    - rhel-system-roles.timesync\n',
  selinux: '---\n- name: Manage SELinux\n  hosts: all\n  become: true\n  vars:\n    selinux_state: enforcing\n    selinux_policy: targeted\n  roles:\n    - role: rhel-system-roles.selinux\n  tasks:\n    - name: Reboot if needed\n      reboot:\n      when: selinux_reboot_required | default(false)\n' };
R.PKHOOK['rhel-system-roles'] = n => { const cb = '/usr/share/ansible/collections/ansible_collections/redhat/rhel_system_roles';
  R.write(n, cb + '/MANIFEST.json', JSON.stringify({ collection_info: { namespace: 'redhat', name: 'rhel_system_roles', version: '1.23.0' } }));
  for (const [r, files] of Object.entries(A.SYSROLES)) for (const [f, c] of Object.entries(files)) { R.write(n, '/usr/share/ansible/roles/rhel-system-roles.' + r + '/' + f, c); R.write(n, cb + '/roles/' + r + '/' + f, c); }
  for (const [r, c] of Object.entries(A.SYSDOC)) { R.write(n, '/usr/share/doc/rhel-system-roles/' + r + '/example-' + r + '-playbook.yml', c); R.write(n, '/usr/share/doc/rhel-system-roles/' + r + '/README.md', A.SYSROLES[r]['README.md']); } };
// haproxy forwards to its backends, so curl against a balancer shows the web servers in turn
const hg0 = R.httpGet;
R.httpGet = (n, url) => { const m = String(url).match(/^https?:\/\/([^/:]+)(?::(\d+))?(\/[^\s]*)?$/); if (m) { const r = R.resolve(n.world, m[1]); const T = r && r.node; const port = +(m[2] || 80);
  if (T && T.units.haproxy && T.units.haproxy.active && !(T.units.httpd && T.units.httpd.active && port === 80 && !/bind\s+\*:80/.test(R.read(T, '/etc/haproxy/haproxy.cfg') || ''))) { const cfg = R.read(T, '/etc/haproxy/haproxy.cfg') || ''; const bind = +((cfg.match(/bind\s+\S*:(\d+)/) || [])[1] || 0);
    if (bind === port) { if (T !== n && !R.reach(n, r.ip)) return { err: 'curl: (7) Failed to connect to ' + m[1] + ' port ' + port + ': No route to host' }; if (T !== n && !R.fwOpen(T, port)) return { err: 'curl: (7) Failed to connect to ' + m[1] + ' port ' + port + ': No route to host' };
      const sv = [...cfg.matchAll(/^\s*server\s+\S+\s+([\d.]+|[\w.-]+):(\d+)/gm)].map(x => [x[1], x[2]]); if (!sv.length) return { code: 503, body: '<html><body><h1>503 Service Unavailable</h1>\nNo server is available to handle this request.\n</body></html>\n' };
      for (let k = 0; k < sv.length; k++) { T.hpIdx = ((T.hpIdx || 0) + 1) % sv.length; const [h, p] = sv[T.hpIdx]; const res = hg0(T, 'http://' + h + ':' + p + (m[3] || '/')); if (!res.err && !(res.code >= 500)) return res; }
      return { code: 503, body: '<html><body><h1>503 Service Unavailable</h1>\nNo server is available to handle this request.\n</body></html>\n' }; } } }
  return hg0(n, url); };

/* ---------- argument parsing ---------- */
const VALOPT = { i: 'inventory', e: 'extra-vars', l: 'limit', t: 'tags', u: 'user', m: 'module-name', a: 'args', f: 'forks', M: 'module-path', T: 'timeout', p: 'roles-path' };
const parseArgs = (a, more = []) => { const o = { _: [] }; const multi = new Set(['extra-vars', 'vault-password-file', 'vault-id']); const withV = new Set(Object.values(VALOPT).concat(['skip-tags', 'vault-password-file', 'vault-pass-file', 'vault-id', 'become-user', 'become-method', 'start-at-task', 'new-vault-password-file', 'new-vault-id', 'output', 'init-path', 'role-file', 'requirements-file', 'collections-path', 'encrypt-vault-id', 'name', 'type', 'mode', 'pae', 'ee', 'eei', 'execution-environment-image', 'playbook-artifact-enable', 'pull-policy', 'pp', 'graph', 'host'], more));
  const set = (k, v) => { if (k === 'vault-pass-file') k = 'vault-password-file'; if (multi.has(k)) (o[k] = o[k] || []).push(v); else o[k] = v; };
  for (let i = 0; i < a.length; i++) { const x = a[i];
    if (x === '--') { o._.push(...a.slice(i + 1)); break; }
    if (/^--[\w-]+=/.test(x)) { const [k, v] = x.slice(2).split(/=(.*)/); set(k, v); continue; }
    if (x.startsWith('--')) { const k = x.slice(2); if (withV.has(k) && !(k === 'graph' && (a[i + 1] == null || a[i + 1].startsWith('-')))) set(k, a[++i]); else o[k] = true; continue; }
    if (/^-[A-Za-z]+$/.test(x)) { const fl = x.slice(1); for (let j = 0; j < fl.length; j++) { const c = fl[j]; if (VALOPT[c] && more.indexOf('-' + c) < 0) { set(VALOPT[c], fl.slice(j + 1) || a[++i]); break; } o[c] = true; } continue; }
    o._.push(x); }
  return o; };
const shWords = s => { const t = R.lex(String(s)); return t.err ? String(s).split(/\s+/) : t.map(x => x.op || x.w); };

/* ---------- a run of ansible / ansible-playbook ---------- */
class Run {
  constructor(ctl, o) { this.ctl = ctl; this.user = ctl.user; this.cwd = ctl.cwd; this.home = ctl.users[ctl.user] ? ctl.users[ctl.user].home : '/root'; this.cfg = A.cfg(ctl, this.cwd, this.user); this.opts = o; this.out = []; this.hs = {}; this.pbdir = this.cwd; this.conn = {}; this.warned = new Set();
    this.extra = {}; for (const e of o.extra || []) this.addExtra(e); this.vault = (o.vaultPw || []).slice(); }
  p(s) { this.out.push(s); }
  warn(s) { if (this.warned.has(s)) return; this.warned.add(s); this.p('[WARNING]: ' + s); }
  addExtra(e) { e = String(e).trim(); if (e.startsWith('@')) { const p = A.absP(this.cwd, e.slice(1), this.home); const t = R.read(this.ctl, p); if (t == null) throw new AErr('the file_name \'' + p + '\' does not exist, or is not readable'); Object.assign(this.extra, A.yaml(this.dec(t, p), p) || {}); return; }
    if (/^[{[]/.test(e)) { try { Object.assign(this.extra, JSON.parse(e)); return; } catch (x) { Object.assign(this.extra, A.yaml(e) || {}); return; } } Object.assign(this.extra, A.kvParse(e)); }
  dec(t, file) { if (!A.isVault(t)) return t; if (!this.vault.length) throw new AErr('Attempting to decrypt but no vault secrets found'); for (const pw of this.vault) { const r = A.vaultDecrypt(t, pw); if (r != null) return r; } throw new AErr('Decryption failed (no vault secrets were found that could decrypt) on ' + file); }
  readYaml(p) { const t = R.read(this.ctl, p); if (t == null) throw new AErr('Could not find or access \'' + p + '\' on the Ansible Controller.'); return A.yaml(this.dec(t, p), p); }
  loadInv() { const o = this.opts; let src = o.inventory || this.cfg.d('inventory'); let file = null; const inv0 = () => A.inventory('', '');
    if (src && /,/.test(src) && !R.read(this.ctl, A.absP(this.cwd, src, this.home))) { const inv = inv0(); for (const h of src.split(',').map(x => x.trim()).filter(Boolean)) { inv.hosts[h] = { vars: {} }; inv.order.push(h); } inv.groups.all.hosts = inv.order.slice(); inv.groups.ungrouped.hosts = inv.order.slice(); this.inv = inv; this.invDir = this.cwd; return; }
    file = src ? (o.inventory ? A.absP(this.cwd, src, this.home) : this.cfg.path(src)) : '/etc/ansible/hosts';
    const e = this.ctl.fs[file]; let text = null;
    if (e && e.t === 'd') { text = R.kids(this.ctl, file).filter(k => this.ctl.fs[file + '/' + k].t === 'f' && !/\.(retry|ini~|bak)$/.test(k)).map(k => R.read(this.ctl, file + '/' + k)).join('\n'); }
    else if (e) text = R.read(this.ctl, file);
    let inv = null; if (text != null) { try { inv = A.inventory(this.dec(text, file), file); } catch (x) { if (/decrypt|vault/i.test(x.message)) throw x; inv = null; } }
    if (!inv || (!inv.order.length && text != null && /\S/.test(text.replace(/^\s*[#;].*$/gm, '')))) { this.warn('Unable to parse ' + file + ' as an inventory source'); this.warn('No inventory was parsed, only implicit localhost is available'); inv = inv0(); }
    else if (!inv.order.length) { this.warn('provided hosts list is empty, only localhost is available. Note that the implicit localhost does not match \'all\''); }
    this.inv = inv; this.invFile = file; this.invDir = e && e.t === 'd' ? file : R.dir(file); }
  // group_vars / host_vars files next to the inventory and the playbook
  varFiles(dir, kind, name) { const C2 = this.ctl; const out = {}; for (const p of [dir + '/' + kind + '/' + name, dir + '/' + kind + '/' + name + '.yml', dir + '/' + kind + '/' + name + '.yaml']) { const e = C2.fs[norm(p)]; if (!e) continue;
      if (e.t === 'd') { for (const k of R.kids(C2, norm(p))) if (/\.(ya?ml|json)$/.test(k) || !k.includes('.')) Object.assign(out, this.readYaml(norm(p) + '/' + k) || {}); } else Object.assign(out, this.readYaml(norm(p)) || {}); }
    return out; }
  hostVars(h) { if (this.hvc && this.hvc[h]) return this.hvc[h]; this.hvc = this.hvc || {}; const inv = this.inv; const o = {};
    const dirs = [this.invDir].concat(this.pbdir && this.pbdir !== this.invDir ? [this.pbdir] : []);
    Object.assign(o, inv.groups.all.vars); for (const d of dirs) Object.assign(o, this.varFiles(d, 'group_vars', 'all'));
    for (const g of A.hostGroups(inv, h)) { if (g === 'ungrouped') continue; Object.assign(o, inv.groups[g].vars); for (const d of dirs) Object.assign(o, this.varFiles(d, 'group_vars', g)); }
    Object.assign(o, (inv.hosts[h] || { vars: {} }).vars); for (const d of dirs) Object.assign(o, this.varFiles(d, 'host_vars', h));
    return this.hvc[h] = o; }
  st(h) { return this.hs[h] || (this.hs[h] = { facts: null, vars: {}, failed: false, unreach: false, notified: new Set(), s: { ok: 0, changed: 0, unreachable: 0, failed: 0, skipped: 0, rescued: 0, ignored: 0 } }); }
  alive(h) { const s = this.st(h); return !s.failed && !s.unreach; }
  colls() { if (!this._colls) this._colls = A.collections(this.ctl, this.cfg, this.pbdir); return this._colls; }
  // variables for host h in a scope; a proxy renders templated values on access
  vars(h, sc, t, extra) { const run = this; const st = this.st(h); const f = st.facts || {};
    const base = Object.assign({}, sc && sc.role ? sc.role.defaults : {}, this.hostVars(h));
    const inj = {}; for (const [k, v] of Object.entries(f)) inj['ansible_' + k] = v;
    Object.assign(base, inj, { ansible_facts: f }, sc ? sc.play.vars : {}, sc ? sc.play.vfiles : {}, sc && sc.role ? sc.role.vars : {}); if (sc) for (const v of sc.vars) Object.assign(base, v); if (t && t.vars) Object.assign(base, t.vars);
    Object.assign(base, st.vars, sc && sc.role ? sc.role.params : {}, extra || {}, this.extra);
    Object.assign(base, { inventory_hostname: h, inventory_hostname_short: h.split('.')[0], groups: this.groupsV || (this.groupsV = A.groupsVar(this.inv)), group_names: A.hostGroups(this.inv, h).filter(g => g !== 'ungrouped'), playbook_dir: this.pbdir, inventory_dir: this.invDir, inventory_file: this.invFile, ansible_check_mode: !!this.opts.check, ansible_version: VER, omit: OMIT, ansible_play_hosts: sc ? sc.play.hosts.filter(x => this.alive(x)) : [], ansible_play_hosts_all: sc ? sc.play.hosts : [], play_hosts: sc ? sc.play.hosts.filter(x => this.alive(x)) : [], ansible_config_file: this.cfg.file, role_name: sc && sc.role ? sc.role.name : undefined, role_path: sc && sc.role ? sc.role.path : undefined });
    if (sc && sc.item) Object.assign(base, sc.item);
    const memo = new Map(); let depth = 0;
    const resolve = (k, v) => { if (v && typeof v === 'object' && v.__vault) v = run.dec(String(v.__vault).trim(), 'vault var ' + k);
      if (typeof v === 'string' && !/\{[{%]/.test(v)) return v; if (v == null || typeof v !== 'object' && typeof v !== 'string') return v; if (typeof v === 'object' && !JSON.stringify(v).includes('{{') && !JSON.stringify(v).includes('__vault')) return v;
      if (memo.has(k)) return memo.get(k); if (depth > 40) throw new AErr('recursive loop detected in template string: ' + v); depth++; try { const r = typeof v === 'object' ? A.deep(dv(v), P) : A.render(v, P); memo.set(k, r); return r; } finally { depth--; } };
    const dv = v => { if (Array.isArray(v)) return v.map(dv); if (v && typeof v === 'object' && v.__vault) return run.dec(String(v.__vault).trim(), 'vault var'); if (v && typeof v === 'object') { const o = {}; for (const [k, x] of Object.entries(v)) o[k] = dv(x); return o; } return v; };
    const P = new Proxy(base, { get: (o, k) => { if (k === 'hostvars') return run.hostvarsP(sc); if (typeof k !== 'string' || !(k in o)) return undefined; return resolve(k, o[k]); }, has: (o, k) => k === 'hostvars' || (k in o && o[k] !== undefined) });
    return P; }
  hostvarsP(sc) { const run = this; return new Proxy({}, { get: (o, h) => { if (typeof h !== 'string') return undefined; if (!run.inv.hosts[h] && h !== 'localhost') return undefined; return run.vars(h, sc ? Object.assign({}, sc, { vars: [], role: null, item: null }) : null); }, has: (o, h) => !!run.inv.hosts[h], ownKeys: () => run.inv.order.slice(), getOwnPropertyDescriptor: () => ({ enumerable: true, configurable: true }) }); }

  /* ---------- loading ---------- */
  loc(node, file) { const ln = node && node.__ln; if (ln == null) return ''; const lines = (this.src[file] || '').split('\n'); const l = lines[ln] || ''; const col = l.search(/\S/); return '\n\nThe error appears to be in \'' + file + "': line " + (ln + 1) + ', column ' + (col + 1) + ', but may\nbe elsewhere in the file depending on the exact syntax problem.\n\nThe offending line appears to be:\n\n' + (lines[ln - 1] != null ? lines[ln - 1] + '\n' : '') + l + '\n' + ' '.repeat(Math.max(0, col)) + '^ here'; }
  yamlFile(p) { const t = R.read(this.ctl, p); if (t == null) return null; this.src = this.src || {}; const d = this.dec(t, p); this.src[p] = d; return A.yaml(d, p); }
  loadPlaybook(file) { const p = A.absP(this.cwd, file, this.home); if (!this.ctl.fs[p]) throw new AErr('the playbook: ' + file + ' could not be found', 'pb');
    this.pbdir = R.dir(p); this.pbfile = p; this._colls = null; let y; try { y = this.yamlFile(p); } catch (e) { if (e.kind === 'yaml') { const x = new AErr('We were unable to read either as JSON nor YAML, these are the errors we got from each:\nJSON: Expecting value: line 1 column 1 (char 0)\n\n' + e.message, 'parse'); throw x; } throw e; }
    if (y == null) throw new AErr('Empty playbook, nothing to do: ' + p, 'parse');
    if (!Array.isArray(y)) throw new AErr("A playbook must be a list of plays, got a <class 'ansible.parsing.yaml.objects.AnsibleMapping'> instead" + this.loc(y, p), 'parse');
    const plays = []; for (const pl of y) { if (pl && pl.import_playbook) { const sub = new Run(this.ctl, this.opts); sub.src = this.src; sub.cwd = this.pbdir; const ps = sub.loadPlaybook(String(pl.import_playbook)); this.pbdir = R.dir(p); plays.push(...ps); continue; } plays.push(this.compilePlay(pl, p)); }
    return plays; }
  compilePlay(pl, file) { if (!pl || typeof pl !== 'object' || Array.isArray(pl)) throw new AErr('playbook entries must be either valid plays or \'import_playbook\' statements' + this.loc(pl, file), 'parse');
    for (const k of Object.keys(pl)) if (!PLAYK.has(k)) throw new AErr("'" + k + "' is not a valid attribute for a Play" + this.loc(pl, file), 'parse');
    if (pl.hosts == null || pl.hosts === '') throw new AErr("the field 'hosts' is required but was not set", 'parse');
    const P = { name: pl.name, hostsPat: pl.hosts, become: pl.become, become_user: pl.become_user, remote_user: pl.remote_user, gather: pl.gather_facts == null ? true : A.boolS(pl.gather_facts), vars: Object.assign({}, pl.vars || {}), varsFiles: pl.vars_files ? [].concat(pl.vars_files) : [], colls: [].concat(pl.collections || []), ignore_errors: pl.ignore_errors, tags: [].concat(pl.tags || []), check_mode: pl.check_mode, file, dir: R.dir(file), handlers: [], force_handlers: pl.force_handlers, any_fatal: A.boolS(pl.any_errors_fatal) };
    const ctx = { file, dir: R.dir(file), role: null, play: P, sys: false };
    const list = (v, nm) => { if (v == null) return []; if (!Array.isArray(v)) throw new AErr('A malformed block was encountered while loading ' + nm + this.loc(pl, file), 'parse'); return v; };
    P.pre = this.tasks(list(pl.pre_tasks, 'pre_tasks'), ctx); P.roles = []; const seen = new Set();
    for (const r of list(pl.roles, 'roles')) this.compileRole(r, P, seen, ctx);
    P.tasks = this.tasks(list(pl.tasks, 'tasks'), ctx); P.post = this.tasks(list(pl.post_tasks, 'post_tasks'), ctx);
    P.handlers.unshift(...this.tasks(list(pl.handlers, 'handlers'), ctx, true));
    return P; }
  compileRole(spec, P, seen, ctx, dep) { const s = typeof spec === 'string' ? { role: spec } : spec || {}; const name = s.role || s.name; if (!name) throw new AErr("role definitions must contain a role name" + this.loc(spec, ctx.file), 'parse');
    const found = A.findRole(this.ctl, this.cfg, this.pbdir, String(name)); if (!found) throw new AErr("the role '" + name + "' was not found in " + A.rolePaths(this.cfg, this.pbdir).join(':') + this.loc(spec, ctx.file), 'parse');
    const params = Object.assign({}, s.vars || {}); for (const [k, v] of Object.entries(s)) if (!/^(role|name|vars|when|tags|become|become_user|tasks_from|defaults_from|vars_from|handlers_from|public|apply|delegate_to)$/.test(k)) params[k] = v;
    const key = found.path + JSON.stringify(params); if (seen.has(key)) return; seen.add(key);
    const rd = f => { for (const e of ['.yml', '.yaml', '']) { const p = found.path + '/' + f + e; if (this.ctl.fs[p] && this.ctl.fs[p].t === 'f') return this.yamlFile(p); } return null; };
    const role = { name: found.name, path: found.path, defaults: rd('defaults/' + (s.defaults_from || 'main')) || {}, vars: rd('vars/' + (s.vars_from || 'main')) || {}, params, sys: found.sys || /rhel_system_roles|rhel-system-roles/.test(found.path) };
    const meta = rd('meta/main') || {}; for (const d of (meta.dependencies || [])) this.compileRole(d, P, seen, ctx, true);
    const rctx = { file: found.path + '/tasks/' + (s.tasks_from || 'main') + '.yml', dir: found.path + '/tasks', role, play: P, sys: role.sys };
    const tl = rd('tasks/' + (s.tasks_from || 'main')) || []; const hl = rd('handlers/' + (s.handlers_from || 'main')) || [];
    const node = { block: this.tasks(tl, rctx), rescue: [], always: [], when: [].concat(s.when != null ? s.when : []), vars: {}, role, become: s.become, become_user: s.become_user, tags: [].concat(s.tags || []), isRole: true };
    P.roles.push(node); P.handlers.push(...this.tasks(hl, Object.assign({}, rctx, { file: found.path + '/handlers/main.yml' }), true));
    return node; }
  tasks(list, ctx, handler) { if (list == null) return []; if (!Array.isArray(list)) throw new AErr('A malformed block was encountered while loading tasks: ' + A.json1(list) + ' should be a list or None but is ' + typeof list + this.loc(list, ctx.file), 'parse'); return list.map(t => this.task(t, ctx, handler)); }
  task(t, ctx, handler) { const file = ctx.file;
    if (!t || typeof t !== 'object' || Array.isArray(t)) throw new AErr('A malformed block was encountered while loading tasks' + this.loc(t, file), 'parse');
    if (t.block != null) { for (const k of Object.keys(t)) if (!TK.has(k)) throw new AErr("'" + k + "' is not a valid attribute for a Block" + this.loc(t, file), 'parse');
      return { block: this.tasks(t.block, ctx, handler), rescue: this.tasks(t.rescue || [], ctx, handler), always: this.tasks(t.always || [], ctx, handler), when: [].concat(t.when != null ? t.when : []), vars: t.vars || {}, become: t.become, become_user: t.become_user, ignore_errors: t.ignore_errors, tags: [].concat(t.tags || []), name: t.name, role: ctx.role, notify: t.notify }; }
    if (t.rescue || t.always) throw new AErr("'rescue' and 'always' need a 'block'" + this.loc(t, file), 'parse');
    const colls = this.colls(); let act = null, actKey = null, args = null; const unknown = [];
    if (t.action != null || t.local_action != null) { const v = t.action != null ? t.action : t.local_action; if (typeof v === 'string') { const [m, ...rest] = v.split(/\s+/); actKey = m; args = rest.join(' '); } else if (v && typeof v === 'object') { actKey = v.module; args = Object.assign({}, v); delete args.module; } }
    for (const k of Object.keys(t)) { if (TK.has(k) || /^with_\w+$/.test(k)) continue; const r = A.resolveModule(k, colls, ctx.play.colls, ctx.sys);
      if (r) { if (actKey != null) throw new AErr('conflicting action statements: ' + actKey + ', ' + k + this.loc(t, file), 'parse'); actKey = k; args = t[k]; act = r; } else unknown.push(k); }
    if (actKey == null) { if (unknown.length) throw new AErr("couldn't resolve module/action '" + unknown[0] + "'. This often indicates a misspelling, missing collection, or incorrect module path." + this.loc(t, file), 'parse'); throw new AErr('no module/action detected in task.' + this.loc(t, file), 'parse'); }
    if (!act) { act = A.resolveModule(actKey, colls, ctx.play.colls, ctx.sys); if (!act) throw new AErr("couldn't resolve module/action '" + actKey + "'. This often indicates a misspelling, missing collection, or incorrect module path." + this.loc(t, file), 'parse'); }
    if (unknown.length) throw new AErr("'" + unknown[0] + "' is not a valid attribute for a Task" + this.loc(t, file), 'parse');
    const mod = act.mod; const FREE = /^(command|shell|raw|include_tasks|import_tasks|include_vars|meta|import_playbook|script)$/.test(mod);
    let a; if (args == null) a = {}; else if (typeof args === 'string') { if (FREE) { a = { _raw_params: args }; const kv = args.match(/^\s*(\S+?)=\S/); if (mod === 'include_vars' || mod === 'include_tasks' || mod === 'import_tasks') a = /=/.test(args) && kv ? A.kvParse(args) : { file: args }; } else if (!/=/.test(args) && /^\{\{.*\}\}$/.test(args.trim())) a = { _raw_params: args }; else { a = A.kvParse(args); if (!Object.keys(a).length && args.trim()) a = { _raw_params: args }; } }
    else if (typeof args === 'object' && !Array.isArray(args)) a = Object.assign({}, args); else a = { _raw_params: args };
    if (t.args) Object.assign(a, t.args);
    let loop = null; if (t.loop != null) loop = { k: 'loop', e: t.loop }; else for (const k of Object.keys(t)) { const m = k.match(/^with_(\w+)$/); if (m) { if (!/^(items|list|dict|indexed_items|sequence|together|nested|fileglob|lines|file|subelements|flattened|first_found|random_choice)$/.test(m[1])) throw new AErr("couldn't resolve lookup '" + m[1] + "' for 'with_" + m[1] + "'" + this.loc(t, file), 'parse'); loop = { k: m[1], e: t[k] }; } }
    const node = { name: t.name, mod, fq: act.fq, raw: actKey, args: a, when: [].concat(t.when != null ? t.when : []), loop, lc: t.loop_control || {}, register: t.register, notify: t.notify == null ? [] : [].concat(t.notify), become: t.become, become_user: t.become_user, ignore_errors: t.ignore_errors, failed_when: t.failed_when, changed_when: t.changed_when, vars: t.vars, tags: [].concat(t.tags || []), check_mode: t.check_mode, run_once: A.boolS(t.run_once), delegate_to: t.delegate_to, no_log: A.boolS(t.no_log), until: t.until, retries: t.retries, listen: t.listen == null ? [] : [].concat(t.listen), role: ctx.role, file, ln: t.__ln, handler: !!handler, sys: ctx.sys };
    if (mod === 'import_tasks') { const f = A.absP(ctx.dir || ctx.play.dir, a.file || a._raw_params, this.home); const y = this.yamlFile(f); if (y == null) throw new AErr('Could not find or access \'' + f + '\'' + this.loc(t, file), 'parse'); return { block: this.tasks(y, Object.assign({}, ctx, { file: f, dir: R.dir(f) }), handler), rescue: [], always: [], when: node.when, vars: t.vars || {}, tags: node.tags, role: ctx.role }; }
    if (mod === 'import_role') { const sub = this.compileRole({ role: a.name, tasks_from: a.tasks_from, vars: t.vars }, { handlers: ctx.play.handlers, roles: [] , colls: ctx.play.colls }, new Set(), ctx); if (!sub) return { block: [], rescue: [], always: [], when: [], vars: {} }; sub.when = sub.when.concat(node.when); return sub; }
    if (handler && !node.name && !node.listen.length) { /* nameless handler: can only be reached by listen */ }
    node.ctx = ctx; return node; }

  /* ---------- running ---------- */
  connectH(h) { if (!this.conn[h]) this.conn[h] = A.connect(this, h); return this.conn[h]; }
  dispName(t, sc) { let n = t.name; if (n != null) { try { n = A.str(A.render(String(n), this.vars(sc.play.hosts[0] || 'localhost', sc))); } catch (e) { n = String(t.name); } } return (t.role ? t.role.name + ' : ' : '') + (n != null ? n : t.raw); }
  playbook(file) { let plays; try { plays = this.loadPlaybook(file); } catch (e) { return { out: this.out.concat(['ERROR! ' + e.message]).join('\n') + '\n', code: e.kind === 'parse' || e.kind === 'yaml' ? 4 : 1 }; }
    if (this.opts['syntax-check']) return { out: this.out.concat(['', 'playbook: ' + file]).join('\n') + '\n', code: 0 };
    try { this.loadInv(); } catch (e) { return { out: this.out.concat(['ERROR! ' + e.message]).join('\n') + '\n', code: 1 }; }
    if (this.opts['list-hosts'] || this.opts['list-tasks']) { this.p(''); this.p('playbook: ' + file); plays.forEach((P, i) => { const hs = A.match(this.inv, P.hostsPat).hosts; this.p(''); this.p('  play #' + (i + 1) + ' (' + [].concat(P.hostsPat).join(',') + '): ' + (P.name || [].concat(P.hostsPat).join(',')) + '\tTAGS: []'); if (this.opts['list-hosts']) { this.p('    pattern: [\'' + [].concat(P.hostsPat).join(',') + '\']'); this.p('    hosts (' + hs.length + '):'); hs.forEach(h => this.p('      ' + h)); } if (this.opts['list-tasks']) { this.p('    tasks:'); const walk = l => l.forEach(t => t.block ? walk(t.block) : this.p('      ' + (t.role ? t.role.name + ' : ' : '') + (t.name || t.raw) + '\tTAGS: []')); walk(P.pre); P.roles.forEach(r => walk(r.block)); walk(P.tasks); walk(P.post); } }); return { out: this.out.join('\n') + '\n', code: 0 }; }
    try { for (const P of plays) this.runPlay(P); } catch (e) { if (e && e.fatalRun) { this.p('ERROR! ' + e.message); return { out: this.out.join('\n') + '\n', code: 1 }; } throw e; }
    this.recap(); const any = Object.values(this.hs); const code = any.some(s => s.unreach) ? 4 : any.some(s => s.s.failed) ? 2 : 0; return { out: this.out.join('\n') + '\n', code }; }
  recap() { this.p(''); this.p(banner('PLAY RECAP')); for (const h of Object.keys(this.hs)) { const s = this.hs[h].s; this.p(pad(h, 26) + ' : ' + ['ok', 'changed', 'unreachable', 'failed', 'skipped', 'rescued', 'ignored'].map(k => k + '=' + pad(String(s[k]), 4)).join(' ')); } this.p(''); }
  runPlay(P) {
    let pat = P.hostsPat; try { pat = A.render(Array.isArray(pat) ? pat.join(',') : String(pat), Object.assign({}, this.extra, P.vars)); } catch (e) { }
    const m = A.match(this.inv, pat); m.warn.forEach(w => this.warn(w)); let hosts = m.hosts; if (this.opts.limit) { const lm = A.match(this.inv, this.opts.limit).hosts; hosts = hosts.filter(h => lm.includes(h)); }
    hosts = hosts.filter(h => !this.hs[h] || this.alive(h));
    this.p(''); this.p(banner('PLAY [' + (P.name != null ? P.name : [].concat(P.hostsPat).join(',')) + ']'));
    if (!hosts.length) { this.p('skipping: no hosts matched'); return; }
    P.hosts = hosts; hosts.forEach(h => this.st(h)); this.playUser = P.remote_user; this.conn = {};
    // vars_files
    P.vfiles = {}; for (const vf of P.varsFiles) { const list = [].concat(vf); let ok = false; for (const f0 of list) { let f; try { f = A.render(String(f0), Object.assign({}, this.extra, P.vars)); } catch (e) { f = String(f0); } const p = A.absP(P.dir, f, this.home); const t = R.read(this.ctl, p); if (t == null) continue; Object.assign(P.vfiles, A.yaml(this.dec(t, p), p) || {}); ok = true; break; }
      if (!ok) throw Object.assign(new AErr('vars file ' + list.join(', ') + ' was not found\nCould not find file on the Ansible Controller.\nIf you are using a module and expect the file to exist on the remote, see the remote_src option'), { fatalRun: true }); }
    const sc = { play: P, vars: [], when: [], role: null, become: P.become, become_user: P.become_user, ignore_errors: P.ignore_errors, tags: P.tags, check: P.check_mode };
    try {
      if (P.gather && this.cfg.d('gathering') !== 'explicit') { this.p(''); this.p(banner('TASK [Gathering Facts]')); for (const h of hosts) { const c = this.connectH(h); const s = this.st(h);
        if (c.err) { this.p('fatal: [' + h + ']: UNREACHABLE! => ' + A.json1({ changed: false, msg: c.err, unreachable: true })); s.unreach = true; s.s.unreachable++; continue; } s.facts = A.facts(c.T); this.p('ok: [' + h + ']'); s.s.ok++; }
        this.checkDead(P, sc); }
      this.runList(P.pre, sc); this.flush(P, sc);
      for (const r of P.roles) this.runNode(r, sc); this.runList(P.tasks, sc); this.flush(P, sc);
      this.runList(P.post, sc); this.flush(P, sc);
    } catch (e) { if (e && e.endPlay) return; throw e; } }
  checkDead(P, sc) { if (sc.rescuable) return; if (!P.hosts.some(h => this.alive(h))) { this.p(''); this.p(banner('NO MORE HOSTS LEFT')); throw { endPlay: true }; } }
  runList(list, sc) { for (const n of list) { if (!sc.play.hosts.some(h => this.alive(h))) return; this.runNode(n, sc); } }
  sub(sc, n) { return Object.assign({}, sc, { vars: n.vars && Object.keys(n.vars).length ? sc.vars.concat([n.vars]) : sc.vars, when: sc.when.concat(n.when || []), role: n.role !== undefined && n.role ? n.role : sc.role, become: n.become != null ? n.become : sc.become, become_user: n.become_user != null ? n.become_user : sc.become_user, ignore_errors: n.ignore_errors != null ? n.ignore_errors : sc.ignore_errors, tags: sc.tags.concat(n.tags || []) }); }
  runNode(n, sc) { if (n.block) { const s2 = this.sub(sc, n); const entered = (sc.only || sc.play.hosts).filter(h => this.alive(h)); if (!entered.length) return;
      const failed0 = new Set(sc.play.hosts.filter(h => this.st(h).failed)); const s3 = Object.assign({}, s2, { only: entered, rescuable: sc.rescuable || n.rescue.length > 0 });
      this.runList(n.block, s3); const bad = entered.filter(h => this.st(h).failed && !failed0.has(h));
      if (n.rescue.length && bad.length) { bad.forEach(h => { const s = this.st(h); s.failed = false; s.s.failed--; s.s.rescued++; }); this.runList(n.rescue, Object.assign({}, s2, { only: bad, rescuable: sc.rescuable })); }
      if (n.always.length) { const still = entered.filter(h => this.st(h).failed && !failed0.has(h)); still.forEach(h => { this.st(h).failed = false; }); this.runList(n.always, Object.assign({}, s2, { only: entered, rescuable: sc.rescuable })); still.forEach(h => { this.st(h).failed = true; }); }
      this.checkDead(sc.play, sc); return; }
    this.runTask(n, sc); }
  tagOk(t, sc) { const tags = new Set(sc.tags.concat(t.tags)); const want = this.opts.tags ? String(this.opts.tags).split(',') : null; const skip = this.opts['skip-tags'] ? String(this.opts['skip-tags']).split(',') : [];
    if (skip.some(x => tags.has(x))) return false; if (tags.has('never') && !(want && want.some(x => tags.has(x)))) return false; if (!want || want.includes('all')) return true; return tags.has('always') || want.some(x => tags.has(x)); }
  runTask(t, sc, hdr = 'TASK', onlyHosts) {
    if (!this.tagOk(t, sc)) return;
    const hosts = (onlyHosts || sc.only || sc.play.hosts).filter(h => this.alive(h)); if (!hosts.length) return;
    const tsc = Object.assign({}, sc, { role: t.role || sc.role });
    if (t.mod === 'meta') { const a = String(t.args._raw_params || t.args.free_form || ''); if (a === 'flush_handlers') { this.flush(sc.play, sc); return; } if (a === 'end_play') throw { endPlay: true }; if (a === 'end_host') { hosts.forEach(h => { this.st(h).failed = false; }); return; } return; }
    this.p(''); this.p(banner(hdr + ' [' + this.dispName(t, tsc) + ']'));
    if (t.mod === 'include_tasks' || t.mod === 'include_role') return this.include(t, tsc, hosts);
    const run1 = t.run_once ? hosts.slice(0, 1) : hosts;
    for (const h of run1) this.onHost(t, h, tsc);
    if (t.run_once && t.register) for (const h of hosts.slice(1)) this.st(h).vars[t.register] = this.st(run1[0]).vars[t.register];
    if (t.run_once && this.st(run1[0]).failed) hosts.slice(1).forEach(h => { this.st(h).failed = true; });
    if (!t.handler) this.checkDead(sc.play, sc); }
  include(t, sc, hosts) { const groups = new Map(); if ((sc.incDepth || 0) >= A.LIM.depth) { for (const h of hosts) this.fatal(h, { msg: 'include nesting is deeper than ' + A.LIM.depth + ' levels (recursive include?)' }); return; } sc = Object.assign({}, sc, { incDepth: (sc.incDepth || 0) + 1 });
    for (const h of hosts) { const V = this.vars(h, sc, t); let ok = true; try { for (const c of sc.when.concat(t.when)) if (!A.cond(c, V).v) { ok = false; break; } } catch (e) { this.fatal(h, { msg: 'The conditional check failed: ' + e.message }); continue; } if (!ok) { this.p('skipping: [' + h + ']'); this.st(h).s.skipped++; continue; }
      let a; try { a = A.deep(t.args, V); } catch (e) { this.fatal(h, { msg: e.message }); continue; } const key = t.mod === 'include_role' ? 'role:' + a.name + ':' + (a.tasks_from || 'main') : A.absP(t.ctx.dir || sc.play.dir, a.file || a._raw_params, this.home); if (!groups.has(key)) groups.set(key, { a, hosts: [] }); groups.get(key).hosts.push(h); }
    for (const [key, g] of groups) { let node;
      try { if (t.mod === 'include_role') { node = this.compileRole({ role: g.a.name, tasks_from: g.a.tasks_from, vars: t.vars }, { handlers: sc.play.handlers, roles: [], colls: sc.play.colls }, new Set(), t.ctx); }
        else { const y = this.yamlFile(key); if (y == null) throw new AErr('Could not find or access \'' + key + '\' on the Ansible Controller.'); node = { block: this.tasks(y, Object.assign({}, t.ctx, { file: key, dir: R.dir(key) })), rescue: [], always: [], when: [], vars: t.vars || {}, tags: t.tags }; this.p('included: ' + key + ' for ' + g.hosts.join(', ')); } }
      catch (e) { g.hosts.forEach(h => this.fatal(h, { msg: e.message, reason: e.message })); continue; }
      g.hosts.forEach(h => this.st(h).s.ok++);
      this.runNode(node, Object.assign({}, sc, { only: g.hosts })); } }
  fatal(h, r) { const s = this.st(h); this.p('fatal: [' + h + ']: FAILED! => ' + A.json1(Object.assign({ changed: false }, r))); s.failed = true; s.s.failed++; }
  loopItems(t, V) { const r = this.loopItems0(t, V); if (r.length > A.LIM.loop) throw new AErr('the loop has ' + r.length + ' items; the lab allows at most ' + A.LIM.loop); return r; }
  loopItems0(t, V) { const L = t.loop; let v = L.e; if (typeof v === 'string') v = A.render(v, V); if (A.isU(v)) String(v);
    switch (L.k) { case 'loop': case 'list': if (!Array.isArray(v)) throw new AErr("Invalid data passed to 'loop', it requires a list, got this instead: " + A.str(v) + '. Hint: If you passed a list/dict of just one element, try adding wantlist=True to your lookup invocation or use q/query instead of lookup.'); return v.map(x => A.deep(x, V));
      case 'items': case 'flattened': return [].concat(v).flat(L.k === 'flattened' ? Infinity : 1).map(x => A.deep(x, V));
      case 'dict': if (!v || typeof v !== 'object' || Array.isArray(v)) throw new AErr('with_dict expects a dict'); return Object.entries(v).map(([key, value]) => ({ key, value }));
      case 'indexed_items': return [].concat(v).map((x, i) => [i, x]);
      case 'sequence': { const s = typeof v === 'string' ? A.kvParse(v) : v; const st = +(s.start || 0), en = +(s.end != null ? s.end : s.count != null ? st + s.count - 1 : 0), stp = +(s.stride || 1); const out = []; for (let i = st; i <= en; i += stp) out.push(s.format ? String(s.format).replace(/%(\d*)d/, (m, w) => String(i).padStart(+w || 0, '0')) : String(i)); return out; }
      case 'nested': return v.reduce((acc, l) => acc.flatMap(a => [].concat(l).map(b => a.concat([b]))), [[]]);
      case 'together': return v[0].map((x, i) => v.map(l => l[i]));
      case 'file': case 'lines': return [].concat(v).map(f => A.lookup('file', [f], V));
      case 'fileglob': return [].concat(v).flatMap(pat => { const re = new RegExp('^' + A.absP(this.pbdir + '/files', pat, this.home).replace(/[.+^$(){}|\\]/g, '\\$&').replace(/\*/g, '[^/]*') + '$'); return Object.keys(this.ctl.fs).filter(k => re.test(k)); });
      case 'subelements': { const [list, key] = v; return list.flatMap(x => (x[key] || []).map(y => [x, y])); }
      default: return [].concat(v); } }
  onHost(t, h, sc) { const s = this.st(h); const V0 = this.vars(h, sc, t); const lv = (t.lc && t.lc.loop_var) || 'item';
    let items = null; if (t.loop) { try { items = this.loopItems(t, V0); } catch (e) { return this.fatal(h, { msg: e.kind === 'undef' ? "'" + e.message.replace(/^'|' is undefined$/g, '') + "' is undefined. '" + e.message.replace(/^'|' is undefined$/g, '') + "' is undefined" : e.message }); } }
    const one = (item, idx) => { const iv = items ? { [lv]: item, ansible_loop_var: lv } : {}; if (items && t.lc.index_var) iv[t.lc.index_var] = idx; if (items) iv.ansible_loop = { index: idx + 1, index0: idx, first: idx === 0, last: idx === items.length - 1, length: items.length };
      const V = items ? this.vars(h, Object.assign({}, sc, { item: iv }), t) : V0;
      for (const c of sc.when.concat(t.when)) { let r; try { r = A.cond(c, V); } catch (e) { return { failed: true, changed: false, msg: "The conditional check '" + c + "' failed. The error was: error while evaluating conditional (" + c + '): ' + e.message + (t.file ? this.loc({ __ln: t.ln }, t.file) : '') }; }
        if (r.warn) this.warn('conditional statements should not include jinja2 templating delimiters such as {{ }} or {% %}. Found: ' + c); if (!r.v) return { changed: false, skipped: true, skip_reason: 'Conditional result was False', false_condition: String(c) }; }
      let res = this.exec(t, h, V, sc);
      if (t.until != null && !res.unreachable) { const tries = Math.min(A.LIM.retries, Math.max(0, +(t.retries == null ? 3 : t.retries) || 0)); for (let k = 0; k < tries; k++) { const V2 = this.vars(h, Object.assign({}, sc, { item: Object.assign({}, iv, t.register ? { [t.register]: res } : {}) }), t); if (A.cond(t.until, V2).v) break; this.p('FAILED - RETRYING: [' + h + ']: ' + this.dispName(t, sc) + ' (' + (tries - k) + ' retries left).'); res = this.exec(t, h, V, sc); } }
      if (!res.unreachable && !res.skipped && (t.changed_when != null || t.failed_when != null)) { const V2 = this.vars(h, Object.assign({}, sc, { item: Object.assign({}, iv, t.register ? { [t.register]: res } : {}) }), t);
        try { if (t.changed_when != null) res.changed = [].concat(t.changed_when).every(c => A.cond(c, V2).v); if (t.failed_when != null) { const f = [].concat(t.failed_when).every(c => A.cond(c, V2).v); res.failed_when_result = f; if (f) { res.failed = true; if (!res.msg) res.msg = 'The failed_when condition was met'; } else delete res.failed; } }
        catch (e) { res = { failed: true, changed: false, msg: 'The conditional check failed. The error was: ' + e.message }; } }
      if (items) { res[lv] = item; res.ansible_loop_var = lv; } return res; };
    const ign = t.ignore_errors != null ? A.boolS(A.render(String(t.ignore_errors), V0)) : A.boolS(sc.ignore_errors);
    const show = (res, item) => { const lab = items ? ' => (item=' + (t.lc.label != null ? A.str(A.render(String(t.lc.label), this.vars(h, Object.assign({}, sc, { item: { [lv]: item } }), t))) : (typeof item === 'object' ? A.pyRepr(item) : A.str(item))) + ')' : '';
      if (res.unreachable) return this.p('fatal: [' + h + ']: UNREACHABLE! => ' + A.json1(clean(res)));
      if (res.failed) return this.p((items ? 'failed: [' + h + '] (item=' + (typeof item === 'object' ? A.pyRepr(item) : A.str(item)) + ') => ' : 'fatal: [' + h + ']: FAILED! => ') + A.json1(clean(res, t.no_log)));
      if (res.skipped) return this.p('skipping: [' + h + ']' + (items ? lab + ' ' : ''));
      const tag = (res.changed ? 'changed' : 'ok') + ': [' + h + ']' + lab;
      if (t.mod === 'debug') { const body = res.__var != null ? { [res.__var]: res.__val } : { msg: res.msg }; return this.p(tag + ' => ' + A.json4(body).replace(/\n/g, '\n')); }
      this.p(tag); };
    const clean = (r, nolog) => { if (nolog) return { censored: "the output has been hidden due to the fact that 'no_log: true' was specified for this result", changed: !!r.changed }; const o = {}; for (const [k, v] of Object.entries(r)) if (!k.startsWith('__') && v !== undefined && k !== 'failed' && k !== 'unreachable_') o[k] = v; return o; };
    let final;
    if (items) { if (!items.length) { this.p('skipping: [' + h + ']'); s.s.skipped++; if (t.register) s.vars[t.register] = { changed: false, msg: 'All items skipped', results: [], skipped: true, skipped_reason: 'No items in the list' }; return; }
      const rs = []; for (let i = 0; i < items.length; i++) { const r = one(items[i], i); show(r, items[i]); rs.push(r); if (r.unreachable) break; }
      final = { changed: rs.some(r => r.changed), results: rs, msg: rs.some(r => r.failed) ? 'One or more items failed' : 'All items completed', skipped: rs.every(r => r.skipped) }; if (rs.some(r => r.failed)) final.failed = true; if (rs.some(r => r.unreachable)) final.unreachable = true; }
    else { final = one(null, 0); show(final); }
    if (t.register) { const reg = Object.assign({}, final); for (const k of Object.keys(reg)) if (k.startsWith('__') && k !== '__var') delete reg[k]; if (final.__facts) { } s.vars[t.register] = reg; }
    if (final.unreachable) { if (A.boolS(t.ignore_unreachable)) { s.s.skipped++; return; } s.unreach = true; s.s.unreachable++; return; }
    if (final.failed) { if (ign) { this.p('...ignoring'); s.s.ignored++; s.s.ok++; return; } s.failed = true; s.s.failed++; return; }
    if (final.skipped) { s.s.skipped++; return; }
    s.s.ok++; if (final.changed) { s.s.changed++; for (const n of t.notify) { let nm = n; try { nm = A.str(A.render(String(n), V0)); } catch (e) { } if (!sc.play.handlers.some(x => x.name === nm || (x.role && x.role.name + ' : ' + x.name === nm) || x.listen.includes(nm))) throw Object.assign(new AErr("The requested handler '" + nm + "' was not found in either the main handlers list nor in the listening handlers list"), { fatalRun: true }); s.notified.add(nm); } } }
  flush(P, sc) { for (const hd of P.handlers) { const hosts = P.hosts.filter(h => (this.alive(h) || P.force_handlers) && [...this.st(h).notified].some(n => n === hd.name || (hd.role && hd.role.name + ' : ' + hd.name === n) || hd.listen.includes(n))); if (!hosts.length) continue;
      this.runTask(hd, Object.assign({}, sc, { role: hd.role, only: null }), 'RUNNING HANDLER', hosts); }
    for (const h of P.hosts) this.st(h).notified.clear(); }
  exec(t, h, V, sc) {
    const mod = t.mod; const s = this.st(h);
    if (mod === 'set_fact') { let a; try { a = A.deep(t.args, V); } catch (e) { return { failed: true, changed: false, msg: 'The task includes an option with an undefined variable. The error was: ' + e.message }; } delete a.cacheable; Object.assign(s.vars, a); return { changed: false, ansible_facts: a }; }
    if (mod === 'include_vars') { let a; try { a = A.deep(t.args, V); } catch (e) { return { failed: true, changed: false, msg: e.message }; } const f0 = a.file || a._raw_params; const dirs = [t.role ? t.role.path + '/vars' : null, t.ctx && t.ctx.dir, sc.play.dir].filter(Boolean); let p = null; for (const d of dirs) { const q = A.absP(d, f0, this.home); if (this.ctl.fs[q]) { p = q; break; } }
      if (!p) return { failed: true, changed: false, msg: 'Could not find or access \'' + f0 + '\' on the Ansible Controller.' }; let y; try { y = this.readYaml(p) || {}; } catch (e) { return { failed: true, changed: false, msg: e.message }; } if (a.name) s.vars[a.name] = y; else Object.assign(s.vars, y); return { changed: false, ansible_facts: a.name ? { [a.name]: y } : y, ansible_included_var_files: [p] }; }
    let a; try { a = A.deep(t.args, V); } catch (e) { return { failed: true, changed: false, msg: 'The task includes an option with an undefined variable. The error was: ' + e.message + (t.file ? this.loc({ __ln: t.ln }, t.file) : '') }; }
    for (const k of Object.keys(a)) if (a[k] === OMIT) delete a[k];
    const Md = A.MOD[mod]; if (!Md || Md.action && !Md.run) return { failed: true, changed: false, msg: 'The module ' + mod + ' is not supported in this lab' };
    if (mod === 'debug') { if (a.var != null) { const vn = String(a.var); let val; try { val = A.evalExpr(vn, V); if (A.isU(val)) val = 'VARIABLE IS NOT DEFINED!'; } catch (e) { val = 'VARIABLE IS NOT DEFINED!'; } return { changed: false, __var: vn, __val: val }; } }
    for (const [al, to] of Object.entries(Md.alias)) if (a[al] !== undefined && a[to] === undefined) { a[to] = a[al]; delete a[al]; }
    if (Md.p.length) { const bad = Object.keys(a).filter(k => !Md.p.includes(k) && k !== '_raw_params' && !(k in Md.alias)); if (bad.length) return { failed: true, changed: false, msg: 'Unsupported parameters for (' + t.fq + ') module: ' + bad.join(', ') + '. Supported parameters include: ' + Md.p.filter(x => x !== '_raw_params').concat(Object.keys(Md.alias)).sort().join(', ') + '.' };
      if (a._raw_params != null && !/^(command|shell|raw)$/.test(mod)) return { failed: true, changed: false, msg: 'this module requires key=value arguments (' + JSON.stringify(String(a._raw_params)).slice(1, -1) + ')' }; }
    const miss = Md.req.filter(k => a[k] == null); if (miss.length) return { failed: true, changed: false, msg: 'missing required arguments: ' + miss.join(', ') };
    if (mod === 'debug' || mod === 'fail' || mod === 'assert') { try { return Md.run({ a, raw: a, V, check: false }); } catch (e) { return Object.assign({ failed: true }, e.res || { msg: e.message }); } }
    const deleg = t.delegate_to != null ? A.str(A.render(String(t.delegate_to), V)) : null;
    const c = deleg ? (deleg === 'localhost' ? { T: this.ctl, ru: this.user } : A.connect(this, deleg)) : this.connectH(h); if (c.err) return { unreachable: true, changed: false, msg: c.err };
    const T = c.T; const bec = A.boolS(t.become != null ? t.become : sc.become != null ? sc.become : this.opts.become || this.cfg.pe('become'));
    let eff = c.ru; if (bec) { const bu = String(t.become_user || sc.become_user || this.opts['become-user'] || this.cfg.pe('become_user') || 'root'); const e = A.becomeOk(T, c.ru, this.opts.becomePw || V.ansible_become_password || V.ansible_become_pass); if (e) return { failed: true, changed: false, msg: e }; if (!T.users[bu]) return { failed: true, changed: false, msg: 'Failed to set permissions on the temporary files Ansible needs to create when becoming an unprivileged user (rc: 1, err: chown: invalid user: \'' + bu + '\')' }; eff = bu; }
    const check = t.check_mode != null ? A.boolS(t.check_mode) : sc.check != null ? A.boolS(sc.check) : !!this.opts.check;
    const keep = [T.user, T.cwd, T.pending]; T.user = eff; T.cwd = T.users[eff] ? T.users[eff].home : '/'; if (!T.fs[T.cwd]) T.cwd = '/';
    const SN = ['fs', 'users', 'groups', 'pkgs', 'units', 'fw', 'se', 'vgs', 'lvs', 'pvs', 'blk', 'mounts', 'disks', 'authKeys', 'rpmKey', 'swaps']; let snap = null;
    if (check && !/^(command|shell|raw|setup|stat|ping|uri|wait_for)$/.test(mod)) { snap = {}; for (const k of SN) snap[k] = T[k] === undefined ? undefined : structuredClone(T[k]); }
    let res; try { res = Md.run({ T, a, raw: a, V, ctl: this.ctl, check: check && /^(command|shell|raw|reboot)$/.test(mod), role: t.role, pbdir: sc.play.dir, h, run: this }); if (!res.failed) delete res.failed; }
    catch (e) { res = e.res ? Object.assign({ failed: true }, e.res) : { failed: true, changed: false, msg: 'MODULE FAILURE\nSee stdout/stderr for the exact error', module_stderr: String(e.msg || e.message) }; }
    finally { [T.user, T.cwd, T.pending] = keep; if (snap) for (const k of SN) T[k] = snap[k]; }
    if (res.__facts && res.ansible_facts) s.facts = Object.assign({}, s.facts || {}, res.ansible_facts);
    if (mod === 'hostname' && !check && s.facts) s.facts = A.facts(T);
    if (/^(reboot)$/.test(mod)) this.conn[h] = null;
    return res; }

  /* ---------- ad-hoc ---------- */
  adhoc(pat, mod, argstr) { try { this.loadInv(); } catch (e) { return { out: 'ERROR! ' + e.message + '\n', code: 1 }; }
    const m = A.match(this.inv, pat); m.warn.forEach(w => this.warn(w)); let hosts = m.hosts; if (this.opts.limit) { const lm = A.match(this.inv, this.opts.limit).hosts; hosts = hosts.filter(h => lm.includes(h)); }
    if (this.opts['list-hosts']) { this.p('  hosts (' + hosts.length + '):'); hosts.forEach(h => this.p('    ' + h)); return { out: this.out.join('\n') + '\n', code: 0 }; }
    if (!hosts.length) { this.warn('No hosts matched, nothing to do'); return { out: this.out.join('\n') + '\n', code: 0 }; }
    const r = A.resolveModule(mod, this.colls(), [], false);
    if (!r) { return { out: this.out.concat(['ERROR! couldn\'t resolve module/action \'' + mod + "'. This often indicates a misspelling, missing collection, or incorrect module path."]).join('\n') + '\n', code: 1 }; }
    const FREE = /^(command|shell|raw)$/.test(r.mod); let args = {}; if (argstr != null) { if (FREE) args = { _raw_params: argstr }; else if (/^\s*\{/.test(argstr)) { try { args = JSON.parse(argstr); } catch (e) { args = A.kvParse(argstr); } } else args = A.kvParse(argstr); }
    if (FREE && !argstr) return { out: 'ERROR! No argument passed to ' + r.mod + ' module\n', code: 1 };
    const P = { hosts, vars: {}, vfiles: {}, handlers: [], dir: this.cwd }; const sc = { play: P, vars: [], when: [], role: null, become: this.opts.become, become_user: this.opts['become-user'], tags: [] };
    const t = { mod: r.mod, fq: r.fq, raw: mod, args, when: [], notify: [], listen: [], tags: [], lc: {} }; let code = 0;
    const ONE = this.opts.o || this.opts['one-line']; const J = x => ONE ? A.json1(x) : A.json4(x);
    for (const h of hosts) { const s = this.st(h); const V = this.vars(h, sc, t); const res = this.exec(t, h, V, sc); const o = {}; for (const [k, v] of Object.entries(res)) if (!k.startsWith('__')) o[k] = v;
      if (res.unreachable) { this.p(h + ' | UNREACHABLE! => ' + A.json4(o)); code = 4; continue; }
      if (FREE && res.rc != null) { const ok = !res.failed; this.p(ONE ? h + ' | ' + (ok ? 'CHANGED' : 'FAILED') + ' | rc=' + res.rc + ' | (stdout) ' + String(res.stdout || '').replace(/\n/g, '\\n') : h + ' | ' + (ok ? 'CHANGED' : 'FAILED') + ' | rc=' + res.rc + ' >>\n' + (res.stdout || '') + (ok ? '' : (res.stdout ? '\n' : '') + 'non-zero return code')); if (!ok) code = 2; continue; }
      if (r.mod === 'ping' && !res.failed) o.ansible_facts = { discovered_interpreter_python: '/usr/bin/python3' };
      if (res.failed) { this.p(h + ' | FAILED! => ' + A.json4(o)); code = 2; continue; }
      if (r.mod === 'debug') { this.p(h + ' | SUCCESS => ' + A.json4(res.__var != null ? { [res.__var]: res.__val } : { msg: res.msg })); continue; }
      this.p(h + ' | ' + (res.changed ? 'CHANGED' : 'SUCCESS') + ' => ' + J(o)); }
    return { out: this.out.join('\n') + '\n', code }; }
}
A.Run = Run;
A.lookup = (name, args, V) => { const run = A.curRun; const nm = String(name).replace(/^ansible\.builtin\./, '');
  if (nm === 'env') return run && run.ctl.users[run.user] ? ({ HOME: run.home, USER: run.user, PWD: run.cwd, SHELL: '/bin/bash' })[args[0]] || '' : '';
  if (nm === 'vars') return V[args[0]];
  if (nm === 'pipe') { const r = A.sh(run.ctl, String(args[0])); return r.out; }
  if (nm === 'file' || nm === 'template' || nm === 'lines' || nm === 'first_found') { const out = []; for (const f of args) { const dirs = []; const role = V.role_path; if (role) dirs.push(role + '/' + (nm === 'template' ? 'templates' : 'files'), role); dirs.push(run.pbdir + '/' + (nm === 'template' ? 'templates' : 'files'), run.pbdir);
      let p = String(f).startsWith('/') ? String(f) : null; if (!p) for (const d of dirs) { const q = A.absP(d, f, run.home); if (run.ctl.fs[q]) { p = q; break; } } if (!p || !run.ctl.fs[p]) { if (nm === 'first_found') continue; throw new AErr('The \'' + nm + '\' lookup had an issue accessing the file \'' + f + "'. file not found, use -vvvvv to see paths searched"); }
      let c = R.content(run.ctl, p, run.ctl.fs[p]); c = run.dec(c, p); if (nm === 'template') c = A.renderText(c, V); if (nm === 'first_found') return p; out.push(nm === 'file' ? c.replace(/\n$/, '') : c); }
    if (nm === 'first_found') throw new AErr('No file was found when using first_found.'); return nm === 'lines' ? out.join('\n').split('\n') : out.length === 1 ? out[0] : out; }
  if (nm === 'password') return 'Pw' + Math.random().toString(36).slice(2, 12);
  throw new AErr('lookup plugin (' + name + ') not found'); };

/* ---------- the commands ---------- */
const E = (msg, code = 1) => ({ out: '', err: msg + '\n', code });
const needPkg = (n, p, cmd) => n.pkgs[p] ? null : { out: '', err: 'bash: ' + cmd + ': command not found\n', code: 127 };
// vault passwords from files and prompts, then run fn(passwords)
const vaultSrc = (n, o, cfg, wantPrompt) => { const pws = [], prompts = []; const home = n.users[n.user] ? n.users[n.user].home : '/root';
  const fromFile = p0 => { const p = A.absP(n.cwd, p0, home); const e = n.fs[p]; if (!e) throw new AErr('The vault password file ' + p + ' was not found'); pws.push(R.content(n, p, e).split('\n')[0].trim()); };
  for (const f of o['vault-password-file'] || []) fromFile(f);
  for (const v of o['vault-id'] || []) { const x = String(v).includes('@') ? String(v).split('@').pop() : String(v); if (x === 'prompt') prompts.push('Vault password' + (String(v).includes('@') && String(v).split('@')[0] ? ' (' + String(v).split('@')[0] + ')' : '') + ': '); else fromFile(x); }
  if (o.J || o['ask-vault-pass'] || o['ask-vault-password']) prompts.push('Vault password: ');
  if (!pws.length && !prompts.length && cfg.d('vault_password_file')) { const p = cfg.path(cfg.d('vault_password_file')); const e = n.fs[p]; if (!e) throw new AErr('The vault password file ' + p + ' was not found'); pws.push(R.content(n, p, e).split('\n')[0].trim()); }
  if (wantPrompt && !pws.length && !prompts.length) prompts.push(...wantPrompt);
  return { pws, prompts }; };
const ask = (n, prompts, done, vals = []) => { if (!prompts.length) return done(vals); const [p, ...rest] = prompts; n.pending = { prompt: p, secret: true, cb: v => { const r = ask(n, rest, done, vals.concat([v])); return typeof r === 'string' ? r : (r.out || '') + (r.err || ''); } }; return ''; };
const ver = (n, cfg, nm) => (nm || 'ansible') + ' [core 2.14.14]\n  config file = ' + (cfg.file || 'None') + '\n  configured module search path = [\'' + cfg.home + "/.ansible/plugins/modules', '/usr/share/ansible/plugins/modules']\n  ansible python module location = /usr/lib/python3.9/site-packages/ansible\n  ansible collection location = " + A.collPaths(cfg, null).join(':') + '\n  executable location = /usr/bin/' + (nm || 'ansible') + '\n  python version = 3.9.18 (main, Jan 24 2024, 00:00:00) [GCC 11.4.1 20231218 (Red Hat 11.4.1-3)] (/usr/bin/python3)\n  jinja version = 3.1.2\n  libyaml = True\n';
const mkRun = (n, o) => { const r = new Run(n, o); A.curRun = r; return r; };
const pbMain = (n, a, nm) => { const o = parseArgs(a); const cfg = A.cfg(n, n.cwd, n.user);
  if (o.version) return ver(n, cfg, nm); if (o.h || o.help || !o._.length) return E('usage: ' + nm + ' [-h] [--version] [-v] [--private-key PRIVATE_KEY_FILE] [-u REMOTE_USER] [-c CONNECTION] [-T TIMEOUT] [-b] [--become-method BECOME_METHOD] [--become-user BECOME_USER] [-K] [-i INVENTORY] [--list-hosts] [-l SUBSET] [-e EXTRA_VARS] [--vault-id VAULT_IDS] [--ask-vault-password | --vault-password-file VAULT_PASSWORD_FILES] [-f FORKS] [-M MODULE_PATH] [--syntax-check] [--list-tasks] [--list-tags] [-t TAGS] [--skip-tags SKIP_TAGS] [-C] [-D] playbook [playbook ...]\n' + nm + ': error: the following arguments are required: playbook', 2);
  let vs; try { vs = vaultSrc(n, o, cfg); } catch (e) { return E('ERROR! ' + e.message); }
  const prompts = vs.prompts.slice(); if (o.K || o['ask-become-pass']) prompts.push('BECOME password: '); if (o.k || o['ask-pass']) prompts.push('SSH password: ');
  return ask(n, prompts, vals => { const vp = vs.pws.concat(vals.slice(0, vs.prompts.length)); const rest = vals.slice(vs.prompts.length); const opts = Object.assign({}, o, { vaultPw: vp, extra: o['extra-vars'] || [], check: o.C || o.check, becomePw: (o.K || o['ask-become-pass']) ? rest.shift() : null, connPw: (o.k || o['ask-pass']) ? rest.shift() : null, become: o.b || o.become });
    let out = '', code = 0; for (const pb of o._) { let run; try { run = mkRun(n, opts); } catch (e) { return E('ERROR! ' + e.message); } let r; try { r = run.playbook(pb); } catch (e) { r = { out: run.out.join('\n') + '\nERROR! ' + (e.message || e) + '\n', code: 1 }; } out += r.out; code = Math.max(code, r.code); if (r.code && r.code !== 2) break; }
    return { out, err: '', code }; }); };
C['ansible-playbook'] = (n, a) => needPkg(n, 'ansible-core', 'ansible-playbook') || pbMain(n, a, 'ansible-playbook');
C.ansible = (n, a) => { const nf = needPkg(n, 'ansible-core', 'ansible'); if (nf) return nf; const o = parseArgs(a); const cfg = A.cfg(n, n.cwd, n.user);
  if (o.version) return ver(n, cfg); if (!o._.length) return E('usage: ansible [-h] [--version] [-v] [-b] [--become-method BECOME_METHOD] [--become-user BECOME_USER] [-K] [-i INVENTORY] [--list-hosts] [-l SUBSET] [-P POLL_INTERVAL] [-B SECONDS] [-o] [-t TREE] [--private-key PRIVATE_KEY_FILE] [-u REMOTE_USER] [-c CONNECTION] [-T TIMEOUT] [-C] [-D] [-e EXTRA_VARS] [--vault-id VAULT_IDS] [--ask-vault-password | --vault-password-file VAULT_PASSWORD_FILES] [-f FORKS] [-M MODULE_PATH] [--playbook-dir BASEDIR] [--task-timeout TASK_TIMEOUT] [-a MODULE_ARGS] [-m MODULE_NAME] pattern\nansible: error: the following arguments are required: pattern', 2);
  let vs; try { vs = vaultSrc(n, o, cfg); } catch (e) { return E('ERROR! ' + e.message); } const prompts = vs.prompts.slice(); if (o.K || o['ask-become-pass']) prompts.push('BECOME password: ');
  return ask(n, prompts, vals => { const opts = Object.assign({}, o, { vaultPw: vs.pws.concat(vals.slice(0, vs.prompts.length)), extra: o['extra-vars'] || [], check: o.C || o.check, become: o.b || o.become, becomePw: (o.K || o['ask-become-pass']) ? vals[vs.prompts.length] : null });
    let run; try { run = mkRun(n, opts); } catch (e) { return E('ERROR! ' + e.message); } let r; try { r = run.adhoc(o._[0], o['module-name'] || cfg.d('module_name') || 'command', o.args); } catch (e) { r = { out: run.out.join('\n') + '\nERROR! ' + e.message + '\n', code: 1 }; } return { out: r.out, err: '', code: r.code }; }); };
C['ansible-inventory'] = (n, a) => { const nf = needPkg(n, 'ansible-core', 'ansible-inventory'); if (nf) return nf; const o = parseArgs(a, ['graph', 'host']); const run = mkRun(n, Object.assign({}, o, { vaultPw: [] })); try { run.loadInv(); } catch (e) { return E('ERROR! ' + e.message); }
  const inv = run.inv; let out = run.out.length ? run.out.join('\n') + '\n' : '';
  if (o.graph) { const g0 = typeof o.graph === 'string' ? o.graph : (o._[0] || 'all'); if (!inv.groups[g0]) return E(out + 'ERROR! Pattern must be valid group name when using --graph'); const lines = ['@' + g0 + ':'];
    const walk = (g, ind) => { const d = inv.groups[g]; const kids = g === 'all' ? d.children : d.children; for (const c of kids) { lines.push(ind + '|--@' + c + ':'); walk(c, ind + '|  '); } const hs = g === 'all' ? [] : d.hosts.slice(); if (g === 'ungrouped') hs.splice(0, hs.length, ...inv.groups.ungrouped.hosts); for (const h of hs) lines.push(ind + '|--' + h); };
    walk(g0, '  '); if (o.vars) { } return out + lines.join('\n') + '\n'; }
  if (o.host) { const h = o.host; if (!inv.hosts[h]) return E(out + 'ERROR! You must pass a single valid host to --host parameter'); return out + A.json4(run.hostVars(h)) + '\n'; }
  if (o.list) { const j = { _meta: { hostvars: {} } }; for (const h of inv.order) { const hv = run.hostVars(h); if (Object.keys(hv).length) j._meta.hostvars[h] = hv; } for (const [g, d] of Object.entries(inv.groups)) { const e = {}; if (d.children.length) e.children = d.children.slice(); const hs = g === 'ungrouped' ? d.hosts : g === 'all' ? [] : d.hosts; if (hs.length) e.hosts = hs.slice(); j[g] = e; }
    if (o.y || o.yaml) { const y = { all: { children: {} } }; const tree = g => { const d = inv.groups[g]; const e = {}; const hs = g === 'all' ? [] : d.hosts; if (hs.length) { e.hosts = {}; hs.forEach(h => { e.hosts[h] = Object.keys(run.hostVars(h)).length ? run.hostVars(h) : null; }); } if (d.children.length) { e.children = {}; d.children.forEach(c => { e.children[c] = tree(c); }); } return Object.keys(e).length ? e : null; }; y.all = tree('all'); return out + A.dumpYaml(y) + '\n'; }
    return out + A.json4(j) + '\n'; }
  return E('usage: ansible-inventory [-h] [--version] [-v] [-i INVENTORY] [--vault-id VAULT_IDS] [--ask-vault-password | --vault-password-file VAULT_PASSWORD_FILES] [--playbook-dir BASEDIR] [-e EXTRA_VARS] [--list] [--host HOST] [--graph] [-y] [--toml] [--vars] [--export] [--output OUTPUT_FILE] [host|group]\nansible-inventory: error: No action selected, at least one of --host, --graph or --list needs to be specified.', 5); };

/* ansible-vault */
const writeSecret = (n, p, text) => { const e = n.fs[p]; if (e) { e.c = text; e.size = undefined; return; } const U = n.users[n.user]; R.mk(n, p, 'f', { c: text, uid: U.uid, gid: U.gid, mode: 0o600 }); };
C['ansible-vault'] = (n, a, stdin, io) => { const nf = needPkg(n, 'ansible-core', 'ansible-vault'); if (nf) return nf; const sub = a[0]; const o = parseArgs(a.slice(1), ['new-vault-password-file', 'new-vault-id', 'output', 'name']); const cfg = A.cfg(n, n.cwd, n.user); const home = n.users[n.user].home;
  if (!/^(create|encrypt|decrypt|view|edit|rekey|encrypt_string)$/.test(sub || '')) return E('usage: ansible-vault [-h] [--version] [-v] {create,decrypt,edit,view,encrypt,encrypt_string,rekey} ...\n\nencryption/decryption utility for Ansible data files\n\npositional arguments:\n  {create,decrypt,edit,view,encrypt,encrypt_string,rekey}\n    create              Create new vault encrypted file\n    decrypt             Decrypt vault encrypted file\n    edit                Edit vault encrypted file\n    view                View vault encrypted file\n    encrypt             Encrypt YAML file\n    encrypt_string      Encrypt a string\n    rekey               Re-key a vault encrypted file', 2);
  const files = o._.map(f => A.absP(n.cwd, f, home)); if (sub !== 'encrypt_string' && !files.length) return E('ERROR! Vault requires at least one filename as a positional argument', 5);
  const isNew = /^(create|encrypt|encrypt_string)$/.test(sub); let vs; try { vs = vaultSrc(n, o, cfg, isNew ? ['New Vault password: ', 'Confirm New Vault password: '] : ['Vault password: ']); } catch (e) { return E('ERROR! ' + e.message); }
  const pwOf = vals => { if (vs.pws.length) return { pw: vs.pws[0], all: vs.pws }; if (isNew && vs.prompts.length === 2 && vs.prompts[0].startsWith('New')) { if (vals[0] !== vals[1]) return { err: 'ERROR! Passwords do not match' }; if (!vals[0]) return { err: 'ERROR! Invalid vault password was provided' }; return { pw: vals[0], all: [vals[0]] }; } return { pw: vals[0], all: vals.slice(0, vs.prompts.length) }; };
  const dec = (f, all) => { const t = R.read(n, f); if (!A.isVault(t)) return { err: 'ERROR! input is not vault encrypted data. ' + R.base(f) + ' is not a vault encrypted file for ' + f }; for (const pw of all) { const x = A.vaultDecrypt(t, pw); if (x != null) return { text: x }; } return { err: 'ERROR! Decryption failed (no vault secrets were found that could decrypt) on ' + f + ' for ' + f }; };
  for (const f of files) { if (sub === 'create') { if (n.fs[f]) return E('ERROR! ' + f + " exists, please use 'edit' instead"); if (!n.fs[R.dir(f)]) return E('ERROR! [Errno 2] No such file or directory: \'' + f + '\''); } else if (!n.fs[f]) return E('ERROR! input is not vault encrypted data. ' + R.base(f) + ' is not a vault encrypted file for ' + f + '\nERROR! [Errno 2] No such file or directory: \'' + f + '\''); }
  if (sub === 'encrypt') for (const f of files) if (A.isVault(R.read(n, f))) return E('ERROR! input is already encrypted');
  if (/^(decrypt|view|edit|rekey)$/.test(sub)) for (const f of files) if (!A.isVault(R.read(n, f))) return E('ERROR! input is not vault encrypted data. ' + R.base(f) + ' is not a vault encrypted file for ' + f);
  const after = (vals) => { const P = pwOf(vals); if (P.err) return E(P.err);
    if (sub === 'create') { const f = files[0]; io.edit({ path: f, text: '', save: t => { writeSecret(n, f, A.vaultEncrypt(t, P.pw)); } }); return ''; }
    if (sub === 'encrypt') { for (const f of files) writeSecret(n, o.output ? A.absP(n.cwd, o.output, home) : f, A.vaultEncrypt(R.read(n, f), P.pw)); return 'Encryption successful\n'; }
    if (sub === 'encrypt_string') { const s = o._.length ? o._.join(' ') : (stdin || ''); const enc = A.vaultEncrypt(s, P.pw).trim().split('\n').map(l => '          ' + l).join('\n'); return (o.name || o.n ? (o.name || o.n) + ': ' : '') + '!vault |\n' + enc + '\nEncryption successful\n'; }
    const outs = []; for (const f of files) { const d = dec(f, P.all); if (d.err) return E(d.err); outs.push([f, d.text]); }
    if (sub === 'view') return outs.map(x => x[1]).join('');
    if (sub === 'decrypt') { for (const [f, t] of outs) { if (o.output) R.write(n, A.absP(n.cwd, o.output, home), t); else writeSecret(n, f, t); } return 'Decryption successful\n'; }
    if (sub === 'edit') { const [f, t] = outs[0]; io.edit({ path: f, text: t, save: x => { writeSecret(n, f, A.vaultEncrypt(x, P.pw)); } }); return ''; }
    if (sub === 'rekey') { let nw; try { nw = o['new-vault-password-file'] ? (() => { const p = A.absP(n.cwd, o['new-vault-password-file'], home); if (!n.fs[p]) throw new AErr('The vault password file ' + p + ' was not found'); return R.content(n, p, n.fs[p]).split('\n')[0].trim(); })() : null; } catch (e) { return E('ERROR! ' + e.message); }
      const fin = pw => { for (const [f, t] of outs) writeSecret(n, f, A.vaultEncrypt(t, pw)); return 'Rekey successful\n'; };
      if (nw) return fin(nw); return ask(n, ['New Vault password: ', 'Confirm New Vault password: '], v => v[0] !== v[1] ? 'ERROR! Passwords do not match\n' : !v[0] ? 'ERROR! Invalid vault password was provided\n' : fin(v[0])); } };
  return ask(n, vs.prompts, after); };

/* ansible-galaxy */
const SKEL = { 'README.md': 'Role Name\n=========\n\nA brief description of the role goes here.\n\nRequirements\n------------\n\nRole Variables\n--------------\n\nDependencies\n------------\n\nExample Playbook\n----------------\n\n    - hosts: servers\n      roles:\n         - { role: username.rolename, x: 42 }\n\nLicense\n-------\n\nBSD\n', 'defaults/main.yml': '---\n# defaults file for %s\n', 'handlers/main.yml': '---\n# handlers file for %s\n', 'meta/main.yml': 'galaxy_info:\n  author: your name\n  description: your role description\n  company: your company (optional)\n  license: license (GPL-2.0-or-later, MIT, etc)\n  min_ansible_version: 2.1\n  galaxy_tags: []\n\ndependencies: []\n  # List your role dependencies here, one per line. Be sure to remove the \'[]\' above,\n  # if you add dependencies to this list.\n', 'tasks/main.yml': '---\n# tasks file for %s\n', 'tests/inventory': 'localhost\n\n', 'tests/test.yml': '---\n- hosts: localhost\n  remote_user: root\n  roles:\n    - %s\n', 'vars/main.yml': '---\n# vars file for %s\n' };
C['ansible-galaxy'] = (n, a) => { const nf = needPkg(n, 'ansible-core', 'ansible-galaxy'); if (nf) return nf; let kind = 'role', args = a.slice(); if (args[0] === 'role' || args[0] === 'collection') kind = args.shift(); const sub = args.shift(); const o = parseArgs(args, ['init-path', 'role-file', 'requirements-file', 'collections-path', '-p', '-r']);
  const cfg = A.cfg(n, n.cwd, n.user); const home = n.users[n.user].home; const U = n.users[n.user]; const W = n.world;
  if (o.r == null && o['role-file']) o.r = o['role-file']; if (o.r == null && o['requirements-file']) o.r = o['requirements-file'];
  // -p and -r are value options here
  const pv = (flag) => { const i = args.indexOf(flag); return i >= 0 ? args[i + 1] : null; }; const P0 = pv('-p') || o['roles-path'] || o['collections-path'] || null; const RQ = pv('-r') || o.r || null;
  const files = args.filter((x, i) => !x.startsWith('-') && !/^-[pr]$/.test(args[i - 1] || '') && !/^--(init-path|role-file|requirements-file|collections-path|roles-path)$/.test(args[i - 1] || ''));
  const mkdir = p => R.mkdirp(n, p, { uid: U.uid, gid: U.gid }); const wr = (p, c) => { mkdir(R.dir(p)); if (n.fs[p]) { n.fs[p].c = c; n.fs[p].size = undefined; } else R.mk(n, p, 'f', { c, uid: U.uid, gid: U.gid, mode: 0o644 }); };
  const fetch = src => { const s = String(src); if (/^https?:/.test(s)) { const r = R.httpGet(n, s); if (r.err) return { err: r.err.replace(/^curl: \(\d+\) /, '') }; if (r.code >= 400) return { err: 'HTTP Error ' + r.code + ': Not Found' }; const k = (r.body.match(/^ANSPKG:(\S+)/) || [])[1]; return k && W.ansPkg && W.ansPkg[k] ? { pkg: W.ansPkg[k] } : { err: 'the file downloaded was not a tar.gz' }; }
    const p = A.absP(n.cwd, s, home); const t = R.read(n, p); if (t == null) return null; const k = (t.match(/^ANSPKG:(\S+)/) || [])[1]; return k && W.ansPkg && W.ansPkg[k] ? { pkg: W.ansPkg[k] } : { err: 'the file ' + p + ' is not a valid tar.gz' }; };
  if (sub === 'init') { const name = files[0]; if (!name) return E('usage: ansible-galaxy role init [-h] [-s API_SERVER] [--token API_KEY] [-c] [-v] [-f] [--init-path INIT_PATH] [--role-skeleton ROLE_SKELETON] [--type ROLE_TYPE] role_name\nansible-galaxy role init: error: the following arguments are required: role_name', 2);
    if (kind === 'collection') { const [ns, nm] = name.split('.'); if (!nm) return E("ERROR! Invalid collection name '" + name + "', name must be in the format <namespace>.<collection>."); const base = A.absP(n.cwd, (o['init-path'] || '.') + '/' + ns + '/' + nm, home); wr(base + '/galaxy.yml', 'namespace: ' + ns + '\nname: ' + nm + '\nversion: 1.0.0\n'); wr(base + '/README.md', '# Ansible Collection - ' + name + '\n'); mkdir(base + '/plugins'); mkdir(base + '/roles'); return '- Collection ' + name + ' was created successfully\n'; }
    const base = A.absP(n.cwd, (o['init-path'] || '.') + '/' + R.base(name), home); if (n.fs[base] && !o.f && !o.force) return E('ERROR! - the directory ' + base + ' already exists. You can use --force to re-initialize this directory,\nhowever it will reset any main.yml files that may have\nbeen modified there already.');
    for (const [f, c] of Object.entries(SKEL)) wr(base + '/' + f, c.replace(/%s/g, R.base(name))); mkdir(base + '/files'); mkdir(base + '/templates'); return '- Role ' + R.base(name) + ' was created successfully\n'; }
  if (sub === 'list') { if (kind === 'collection') { let out = ''; for (const p of A.collPaths(cfg, n.cwd)) { const cs = Object.entries(A.collections(n, cfg, n.cwd)).filter(([, c]) => c.root === R.norm(p + '/ansible_collections')); if (!cs.length) continue; const w = Math.max(29, ...cs.map(c => c[0].length)); out += '\n# ' + p + '/ansible_collections\n' + pad('Collection', w) + ' Version\n' + '-'.repeat(w) + ' -------\n' + cs.sort().map(([k, c]) => pad(k, w) + ' ' + c.ver).join('\n') + '\n'; } return out || '\n'; }
    let out = ''; for (const p of A.rolePaths(cfg, null)) { const rs = R.kids(n, p).filter(k => n.fs[p + '/' + k].t === 'd' && (n.fs[p + '/' + k + '/tasks'] || n.fs[p + '/' + k + '/meta'])); if (!n.fs[p]) { out += '[WARNING]: - the configured path ' + p + ' does not exist.\n'; continue; } out += '# ' + p + '\n' + rs.map(r => '- ' + r + ', (unknown version)').join('\n') + (rs.length ? '\n' : ''); } return out; }
  if (sub === 'remove') { const base = (P0 ? A.absP(n.cwd, P0, home) : A.rolePaths(cfg, null).map(x => x)[0]) + '/' + files[0]; if (!n.fs[base]) return '- ' + files[0] + ' is not installed, skipping.\n'; for (const k of R.under(n, base)) delete n.fs[k]; return '- successfully removed ' + files[0] + '\n'; }
  if (sub !== 'install') return E('usage: ansible-galaxy [-h] [--version] [-v] TYPE ...\n\nPerform various Role and Collection related operations.\n\npositional arguments:\n  TYPE\n    collection   Manage an Ansible Galaxy collection.\n    role         Manage an Ansible Galaxy role.', 2);
  let reqs = []; let collReqs = [];
  if (RQ) { const p = A.absP(n.cwd, RQ, home); const t = R.read(n, p); if (t == null) return E('ERROR! The requirements file \'' + p + '\' does not exist.'); let y; try { y = A.yaml(t, p); } catch (e) { return E('ERROR! ' + e.message); }
    if (Array.isArray(y)) { if (kind === 'collection') collReqs = y; else reqs = y; } else if (y && typeof y === 'object') { reqs = kind === 'collection' ? [] : (y.roles || []); collReqs = y.collections || []; if (kind === 'role' && !y.roles && y.collections) { collReqs = y.collections; } } else return E("ERROR! Expecting requirements file to be a dict with the key 'collections' that contains a list of collections to install"); }
  for (const f of files) (kind === 'collection' ? collReqs : reqs).push(kind === 'collection' ? { name: f } : { src: f });
  let out = ''; let code = 0;
  if (reqs.length) { const dest = P0 ? A.absP(n.cwd, P0, home) : cfg.d('roles_path') ? cfg.path(cfg.d('roles_path').split(':')[0]) : home + '/.ansible/roles'; out += 'Starting galaxy role install process\n';
    for (const r0 of reqs) { const r = typeof r0 === 'string' ? { src: r0 } : r0 || {}; const src = r.src || r.name; if (!src) { out += 'ERROR! Unable to load data from the requirements file\n'; code = 1; break; } const nm = r.name && r.src ? r.name : String(src).split('/').pop().replace(/\.tar\.gz$|\.tgz$/, '').replace(/^.*\./, x => /^\w+\.\w+$/.test(String(src)) ? x.slice(1) : x);
      const base = R.norm(dest + '/' + nm); if (n.fs[base] && !o.force && !o.f) { out += '- ' + nm + ' is already installed, skipping.\n'; continue; }
      if (!/^https?:|\/|\.tar\.gz$/.test(String(src))) { out += '[WARNING]: - ' + nm + ' was NOT installed successfully: - sorry, ' + src + ' was not found on https://galaxy.ansible.com/api/.\nERROR! - you can use --ignore-errors to skip failed roles and finish processing the list.\n'; code = 1; break; }
      const f = fetch(src); if (!f || f.err || f.pkg.type !== 'role') { out += '- downloading role from ' + src + '\n [WARNING]: - ' + nm + ' was NOT installed successfully: Failed to get data from the API server (' + src + '): ' + (f ? f.err || 'not a role archive' : 'file not found') + '\nERROR! - you can use --ignore-errors to skip failed roles and finish processing the list.\n'; code = 1; break; }
      out += '- downloading role from ' + src + '\n- extracting ' + nm + ' to ' + base + '\n'; if (n.fs[base]) for (const k of R.under(n, base)) delete n.fs[k]; mkdir(base); for (const [fp, c] of Object.entries(f.pkg.files)) wr(base + '/' + fp, c); out += '- ' + nm + ' was installed successfully\n'; } }
  if (collReqs.length) { const dest = P0 ? A.absP(n.cwd, P0, home) : (cfg.d('collections_path') || cfg.d('collections_paths') ? cfg.path((cfg.d('collections_path') || cfg.d('collections_paths')).split(':')[0]) : home + '/.ansible/collections'); out += 'Starting galaxy collection install process\nProcess install dependency map\n';
    const conf = A.collPaths(cfg, null).map(R.norm); if (P0 && !conf.includes(R.norm(dest)) && !conf.includes(R.norm(dest).replace(/\/ansible_collections$/, ''))) out += '[WARNING]: The specified collections path \'' + dest + '\' is not part of the configured Ansible collections paths \'' + conf.join(':') + '\'. The installed collection will not be picked up in an Ansible run, unless within a playbook-adjacent collections directory.\n';
    const pkgs = []; for (const c0 of collReqs) { const c = typeof c0 === 'string' ? { name: c0 } : c0 || {}; const src = c.source && /\.tar\.gz$/.test(c.source) ? c.source : c.name; if (!/^https?:|\/|\.tar\.gz$/.test(String(src))) { out += 'ERROR! Failed to resolve the requested dependencies map. Could not satisfy the following requirements:\n* ' + src + ':' + (c.version || '*') + ' (direct request)\n'; return { out, err: '', code: 1 }; }
      const f = fetch(src); if (!f || f.err || f.pkg.type !== 'collection') return { out: out + 'ERROR! Failed to download collection tar from \'' + src + '\': ' + (f ? f.err || 'not a collection archive' : 'file not found') + '\n', err: '', code: 1 }; pkgs.push(f.pkg); }
    out += 'Starting collection install process\n'; const root = R.norm(dest).endsWith('/ansible_collections') ? R.norm(dest) : R.norm(dest + '/ansible_collections');
    for (const k of pkgs) { const base = root + '/' + k.ns + '/' + k.name; if (n.fs[base + '/MANIFEST.json'] && !o.force && !o.f) { out += 'Nothing to do. All requested collections are already installed. If you want to reinstall them, consider using `--force`.\n'; continue; } out += "Installing '" + k.ns + '.' + k.name + ':' + k.version + "' to '" + base + "'\n"; wr(base + '/MANIFEST.json', JSON.stringify({ collection_info: { namespace: k.ns, name: k.name, version: k.version } })); for (const [fp, c] of Object.entries(k.files || {})) wr(base + '/' + fp, c); out += k.ns + '.' + k.name + ':' + k.version + ' was installed successfully\n'; } }
  if (!reqs.length && !collReqs.length) return E('ERROR! You must specify a user/role name or a roles file');
  return { out, err: '', code }; };

/* ansible-doc and ansible-config */
C['ansible-doc'] = (n, a) => { const nf = needPkg(n, 'ansible-core', 'ansible-doc'); if (nf) return nf; const o = parseArgs(a); const cfg = A.cfg(n, n.cwd, n.user); const colls = A.collections(n, cfg, n.cwd);
  const avail = Object.entries(A.MOD).filter(([k, m]) => m.coll === 'ansible.builtin' || colls[m.coll]);
  if (o.l || o.list) return avail.map(([k, m]) => pad(m.coll + '.' + k, 42) + ' ' + (typeof m.doc === 'string' ? m.doc.split('\n')[0] : '')).sort().join('\n') + '\n';
  const q = o._[0]; if (!q) return E('ERROR! Incorrect options passed', 5); const nm = q.split('.').pop(); const m = A.MOD[nm]; if (!m || !(m.coll === 'ansible.builtin' || colls[m.coll]) || (q.includes('.') && !q.startsWith(m.coll + '.') && !q.startsWith('ansible.legacy.'))) return '[WARNING]: module ' + q + ' not found in:\n' + A.collPaths(cfg, null).map(p => p + '/ansible_collections').join(':') + ':/usr/lib/python3.9/site-packages/ansible/modules\n';
  if (o.s || o.snippet) return '- name: ' + m.doc + '\n  ' + m.coll + '.' + nm + ':\n' + m.p.filter(x => x !== '_raw_params').map(x => '      ' + x + ':').join('\n') + '\n';
  return '> ' + (m.coll + '.' + nm).toUpperCase() + '    (/usr/lib/python3.9/site-packages/ansible/modules/' + nm + '.py)\n\n        ' + m.doc + '\n\nOPTIONS (= is mandatory):\n\n' + m.p.filter(x => x !== '_raw_params').map(x => (m.req.includes(x) ? '= ' : '- ') + x + (Object.entries(m.alias).filter(([, t]) => t === x).length ? '\n        aliases: [' + Object.entries(m.alias).filter(([, t]) => t === x).map(([k]) => k).join(', ') + ']' : '')).join('\n') + '\n\nEXAMPLES:\n\n' + (m.ex || '') + '\n'; };
C['ansible-config'] = (n, a) => { const nf = needPkg(n, 'ansible-core', 'ansible-config'); if (nf) return nf; const o = parseArgs(a); const cfg = A.cfg(n, n.cwd, n.user); const sub = o._[0];
  if (sub === 'init') return '[defaults]\n# (pathlist) Comma separated list of Ansible inventory sources\n;inventory=/etc/ansible/hosts\n\n# (string) Sets the login user for the target machines\n;remote_user=\n\n# (pathspec) Colon separated paths in which Ansible will search for Roles.\n;roles_path={{ ANSIBLE_HOME ~ "/roles:/usr/share/ansible/roles:/etc/ansible/roles" }}\n\n# (pathspec) Colon separated paths in which Ansible will search for collections content.\n;collections_path={{ ANSIBLE_HOME ~ "/collections:/usr/share/ansible/collections" }}\n\n# (boolean) Set this to "False" if you want to avoid host key checking by the underlying tools Ansible uses to connect to the host\n;host_key_checking=True\n\n# (path) The vault password file to use. Equivalent to --vault-password-file or --vault-id\n;vault_password_file=\n\n# (integer) Maximum number of forks Ansible will use to execute tasks on target hosts.\n;forks=5\n\n[privilege_escalation]\n# (boolean) Toggles the use of privilege escalation, allowing you to \'become\' another user after login.\n;become=False\n\n# (string) Privilege escalation method to use when `become` is enabled.\n;become_method=sudo\n\n# (string) The user your login/remote user \'becomes\' when using privilege escalation, most systems will use \'root\' when no user is specified.\n;become_user=root\n\n# (boolean) Toggle to prompt for privilege escalation password.\n;become_ask_pass=False\n';
  if (sub === 'view') return cfg.file ? R.read(n, cfg.file) : E('ERROR! No config file found; using defaults');
  if (sub === 'dump' || sub === 'list') { const rows = []; const M2 = { inventory: 'DEFAULT_HOST_LIST', remote_user: 'DEFAULT_REMOTE_USER', roles_path: 'DEFAULT_ROLES_PATH', collections_path: 'COLLECTIONS_PATHS', collections_paths: 'COLLECTIONS_PATHS', host_key_checking: 'HOST_KEY_CHECKING', vault_password_file: 'DEFAULT_VAULT_PASSWORD_FILE', forks: 'DEFAULT_FORKS', become: 'DEFAULT_BECOME', become_method: 'DEFAULT_BECOME_METHOD', become_user: 'DEFAULT_BECOME_USER', become_ask_pass: 'DEFAULT_BECOME_ASK_PASS' };
    for (const s of cfg.ini._order || []) for (const l of cfg.ini[s]._lines) { const m = l.match(/^([^=\s]+)\s*=\s*(.*)$/); if (m && M2[m[1]]) rows.push(M2[m[1]] + '(' + cfg.file + ') = ' + (/(path|inventory)/.test(m[1]) ? "['" + m[2].split(':').map(cfg.path).join("', '") + "']" : m[2])); }
    return rows.length ? rows.join('\n') + '\n' : (cfg.file ? '' : 'CONFIG_FILE() = None\n'); }
  return E('usage: ansible-config [-h] [--version] [-v] {list,dump,view,init} ...', 2); };
C['ansible-navigator'] = (n, a) => { const nf = needPkg(n, 'ansible-navigator', 'ansible-navigator'); if (nf) return nf; const args = a.slice(); const sub = args.shift();
  const strip = () => { const out = []; for (let i = 0; i < args.length; i++) { const x = args[i]; if (/^(-m|--mode|--pae|--playbook-artifact-enable|--ee|--execution-environment|--eei|--execution-environment-image|--pp|--pull-policy|--ll|--log-level|--lf|--log-file)$/.test(x)) { i++; continue; } if (/^--(mode|pae|ee|eei|pp)=/.test(x)) continue; out.push(x); } return out; };
  const interactive = !/(^|\s)(-m|--mode)\s+stdout|--mode=stdout/.test(args.join(' ')); const note = interactive ? '(lab) Interactive TUI mode is shown as stdout. Add "-m stdout" for exam-style output.\n' : '';
  const wrap = r => typeof r === 'string' ? note + r : Object.assign({}, r, { out: note + (r.out || '') });
  if (sub === 'run') return wrap(pbMain(n, strip(), 'ansible-navigator'));
  if (sub === 'inventory') return wrap(C['ansible-inventory'](n, strip()));
  if (sub === 'doc') return wrap(C['ansible-doc'](n, strip()));
  if (sub === 'collections') return wrap(C['ansible-galaxy'](n, ['collection', 'list']));
  if (sub === 'config') return wrap(C['ansible-config'](n, ['dump']));
  if (sub === 'images') return wrap('  Image                                   Tag     Execution environment  Created         Size\n0│ee-supported-rhel9                       latest  True                   3 weeks ago     1.67 GB\n');
  if (sub === 'exec') return wrap(R.run(n, strip().join(' ')) + '\n');
  return E('Usage: ansible-navigator [options] {collections,config,doc,exec,images,inventory,lint,replay,run,settings,welcome} ...\n\nNote: "ansible-navigator run playbook.yml -m stdout" runs a playbook with plain output.', 2); };
C['ansible-lint'] = (n, a) => { const nf = needPkg(n, 'ansible-navigator', 'ansible-lint'); if (nf) return nf; const run = mkRun(n, { vaultPw: [] }); try { run.loadPlaybook(a.filter(x => !x.startsWith('-'))[0] || 'site.yml'); } catch (e) { return E('syntax-check[specific]: ' + e.message, 2); } return '\nPassed: 0 failure(s), 0 warning(s) on 1 files.\n'; };
// running scripts with bash/sh, line continuations
C.bash = C.sh = (n, a, stdin, io) => { if (!a.length) return ''; if (a[0] === '-c') return R.run(n, a.slice(1).join(' '), io) + '\n'; const p = R.abs(n, a[0]); const e = n.fs[p]; if (!e || e.t !== 'f') return E('bash: ' + a[0] + ': No such file or directory', 127); return A.runScript(n, p, a.slice(1), io); };
A.runScript = (n, p, args, io) => { const lines = R.content(n, p, n.fs[p]).replace(/\\\n\s*/g, ' ').split('\n'); let out = ''; let code = 0;
  for (const l of lines) { if (/^#!|^\s*(#.*)?$/.test(l)) continue; const line = l.replace(/\$(\d)/g, (m, k) => args[k - 1] || ''); const toks = R.lex(line); if (toks.err) { out += '-bash: ' + toks.err + '\n'; continue; } const env = { HOME: n.users[n.user].home, USER: n.user, PWD: n.cwd, HOSTNAME: n.H(), SHELL: '/bin/bash', PATH: '/usr/local/bin:/usr/bin:/usr/sbin' };
    let i = 0; while (i < toks.length) { let j = i; while (j < toks.length && !(toks[j].op && /^(;|&&|\|\|)$/.test(toks[j].op))) j++; const seg = toks.slice(i, j), sep = toks[j] && toks[j].op; i = j + 1; if (!seg.length) continue; const r = R.pipeline(n, seg, env, io); out += r.out; code = r.code; if (n.pending) { n.pending = null; out += '(script waits for interactive input; aborted)\n'; code = 1; break; } if (sep === '&&' && code !== 0) break; if (sep === '||' && code === 0) break; } }
  return { out, err: '', code }; };
R.script = (n, p, args, io) => { if (!R.can(n, p, 'x')) return { out: '', err: '-bash: ' + p + ': Permission denied\n', code: 126 }; return A.runScript(n, p, args, io); };
})();
