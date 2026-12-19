/* NetOps Cert Lab: RHCE (EX294, Ansible on RHEL 9) practice exam.
   One control node and five managed nodes. Grading resets the managed nodes to their starting state,
   runs the candidate's own scripts and playbooks in task order, reboots, then checks the result,
   so only work done through Ansible counts. Tasks follow the public EX294 objectives;
   they are original practice tasks, not exam content. */
(function () {
'use strict';
const R = window.RHEL, A = window.ANS;
const pick = a => a[Math.random() * a.length | 0];
const ok = (c, why) => c ? [true, ''] : [false, why];
const all = (...l) => { for (const x of l) if (!x[0]) return x; return [true, '']; };
const V = Object.assign({}, R.V || {}, { pw: /^[A-Za-z0-9_@#%+=-]{6,16}$/, word: /^[A-Za-z][A-Za-z0-9 _.-]{2,30}$/, user: /^[a-z][a-z0-9]{2,11}$/, group: /^[a-z][a-z0-9]{2,11}$/, dir: /^\/[a-z][a-z0-9_-]{2,20}$/, num: v => /^\d{1,4}$/.test(v) });
const vok = (rule, v) => v != null && (typeof rule === 'function' ? rule(String(v)) : rule.test(String(v)));
const D = '/home/student/ansible';
const NODES = { node1: { ip: '172.25.250.10', g: 'dev', mem: 1763, bios: '1.15.0-1.el9', cpu: 2 }, node2: { ip: '172.25.250.11', g: 'test', mem: 1763, bios: '1.15.0-1.el9', cpu: 2 }, node3: { ip: '172.25.250.12', g: 'prod', mem: 3807, bios: '1.16.3-2.el9', cpu: 4 }, node4: { ip: '172.25.250.13', g: 'prod', mem: 3807, bios: '1.16.3-2.el9', cpu: 4 }, node5: { ip: '172.25.250.14', g: 'balancers', mem: 991, bios: '1.15.0-1.el9', cpu: 1 } };
const MAN = Object.keys(NODES);
const GRP = { dev: ['node1'], test: ['node2'], prod: ['node3', 'node4'], balancers: ['node5'], webservers: ['node3', 'node4'] };
const fq = h => h + '.lab.example.com';

/* ---------- materials on classroom.example.com ---------- */
const ROLEPKG = {
  '/materials/haproxy.tar.gz': { type: 'role', files: { 'meta/main.yml': 'galaxy_info:\n  author: lab\n  description: HAProxy load balancer for the web servers group\n  license: MIT\n  min_ansible_version: 2.14\ndependencies: []\n', 'defaults/main.yml': '---\nbalancer_port: 80\nbalancer_backend_group: webservers\n',
    'tasks/main.yml': '---\n- name: Install haproxy\n  ansible.builtin.dnf:\n    name: haproxy\n    state: present\n\n- name: Configure haproxy\n  ansible.builtin.template:\n    src: haproxy.cfg.j2\n    dest: /etc/haproxy/haproxy.cfg\n    mode: "0644"\n  notify: restart haproxy\n\n- name: Allow http through the firewall\n  ansible.posix.firewalld:\n    service: http\n    permanent: true\n    immediate: true\n    state: enabled\n\n- name: Start haproxy\n  ansible.builtin.service:\n    name: haproxy\n    state: started\n    enabled: true\n',
    'handlers/main.yml': '---\n- name: restart haproxy\n  ansible.builtin.service:\n    name: haproxy\n    state: restarted\n',
    'templates/haproxy.cfg.j2': 'global\n    log         127.0.0.1 local2\n    daemon\n\ndefaults\n    mode                    http\n    timeout connect         10s\n    timeout client          1m\n    timeout server          1m\n\nfrontend main\n    bind *:{{ balancer_port }}\n    default_backend app\n\nbackend app\n    balance     roundrobin\n{% for host in groups[balancer_backend_group] %}\n    server {{ host }} {{ hostvars[host][\'ansible_facts\'][\'default_ipv4\'][\'address\'] }}:80 check\n{% endfor %}\n', 'README.md': 'balancer\n========\n\nInstalls haproxy and balances http over the hosts of `balancer_backend_group` (default: webservers).\nThe facts of those hosts must be gathered in the same run.\n' } },
  '/materials/phpinfo.tar.gz': { type: 'role', files: { 'meta/main.yml': 'galaxy_info:\n  author: lab\n  description: PHP test page\n  license: MIT\n  min_ansible_version: 2.14\ndependencies: []\n', 'defaults/main.yml': '---\nphpinfo_page: /var/www/html/hello.php\n',
    'tasks/main.yml': '---\n- name: Install php and httpd\n  ansible.builtin.dnf:\n    name:\n      - php\n      - httpd\n    state: present\n\n- name: Deploy the test page\n  ansible.builtin.template:\n    src: hello.php.j2\n    dest: "{{ phpinfo_page }}"\n    mode: "0644"\n\n- name: Start httpd\n  ansible.builtin.service:\n    name: httpd\n    state: started\n    enabled: true\n',
    'templates/hello.php.j2': 'Hello PHP World from {{ ansible_facts[\'fqdn\'] }}\n', 'README.md': 'phpinfo\n=======\n\nInstalls php and httpd and publishes /hello.php.\n' } },
  '/materials/ansible-posix-1.5.4.tar.gz': { type: 'collection', ns: 'ansible', name: 'posix', version: '1.5.4', files: { 'README.md': '# ansible.posix\nmodules: firewalld, mount, seboolean, selinux, authorized_key\n' } },
  '/materials/community-general-8.5.0.tar.gz': { type: 'collection', ns: 'community', name: 'general', version: '8.5.0', files: { 'README.md': '# community.general\nmodules (lab subset): lvg, lvol, filesystem, parted, sefcontext\n' } },
  '/materials/redhat-rhel_system_roles-1.23.0.tar.gz': { type: 'collection', ns: 'redhat', name: 'rhel_system_roles', version: '1.23.0', files: Object.assign({}, ...Object.entries(A.SYSROLES).map(([r, fs]) => Object.fromEntries(Object.entries(fs).map(([f, c]) => ['roles/' + r + '/' + f, c])))) }
};

/* ---------- the world ---------- */
R.rhceWorld = (o = {}) => {
  const W = R.world({}); W.nodes = {}; W.http = {}; W.ansPkg = JSON.parse(JSON.stringify(ROLEPKG));
  for (const k of Object.keys(ROLEPKG)) W.http[k] = 'ANSPKG:' + k + '\n(binary gzip archive)\n';
  W.http['/rhel9.4/x86_64/dvd/RPM-GPG-KEY-redhat-release'] = '-----BEGIN PGP PUBLIC KEY BLOCK-----\n(lab key)\n-----END PGP PUBLIC KEY BLOCK-----\n';
  W.http['/materials/hwreport.empty'] = '# Hardware report\nHOST=inventoryhostname\nMEMORY=memory_in_MB\nBIOS=BIOS_version\nDISK_SIZE_VDA=disk_vda_size\nDISK_SIZE_VDB=disk_vdb_size\n';
  W.http['/materials/hosts.j2'] = '127.0.0.1   localhost localhost.localdomain localhost4 localhost4.localdomain4\n::1         localhost localhost.localdomain localhost6 localhost6.localdomain6\n\n';
  const mk = (name, ip, extra) => R.baseNode(Object.assign({ name, fqdn: fq(name), hostname: fq(name), ipGiven: ip, rootPw: 'Rh' + Math.random().toString(36).slice(2, 10), con: { method: 'manual', addr: ip + '/24', gw: '172.25.250.254', dns: '172.25.250.254' } }, extra || {}), W);
  const ctl = W.nodes.control = mk('control', '172.25.250.9'); ctl.hw = { mem: 3807, bios: '1.16.3-2.el9', cpu: 2 };
  for (const [h, x] of Object.entries(NODES)) { const n = W.nodes[h] = mk(h, x.ip); n.hw = { mem: x.mem, bios: x.bios, cpu: x.cpu }; }
  for (const n of Object.values(W.nodes)) R.bootUp(n);
  // control: student, repositories, ansible
  const u = (n, name, pw) => { R.addUser(n, name, { pw }); R.mkHome(n, name); return n.users[name]; };
  const S = u(ctl, 'student', 'student'); ctl.groups.wheel.mem.push('student');
  R.write(ctl, '/etc/yum.repos.d/rhel.repo', '[BaseOS]\nname=BaseOS\nbaseurl=' + W.repo.BaseOS + '\ngpgcheck=0\nenabled=1\n\n[AppStream]\nname=AppStream\nbaseurl=' + W.repo.AppStream + '\ngpgcheck=0\nenabled=1\n');
  R.pkgInstall(ctl, ['ansible-core', 'ansible-navigator']); ctl.pkgs.python3 = true;
  R.mk(ctl, D, 'd', { uid: S.uid, gid: S.gid, mode: 0o755 });
  R.mkdirp(ctl, '/home/student/.ssh'); ctl.fs['/home/student/.ssh'].uid = S.uid; ctl.fs['/home/student/.ssh'].gid = S.gid; ctl.fs['/home/student/.ssh'].mode = 0o700;
  R.write(ctl, '/home/student/.ssh/id_rsa', 'PRIVATE KEY', { uid: S.uid, gid: S.gid, mode: 0o600 }); R.write(ctl, '/home/student/.ssh/id_rsa.pub', 'ssh-rsa AAAAB3NzaC1yc2E student@control\n', { uid: S.uid, gid: S.gid });
  R.write(ctl, '/etc/sudoers.d/student', 'student ALL=(ALL) NOPASSWD: ALL\n', { mode: 0o440 });
  let hosts = '127.0.0.1   localhost localhost.localdomain\n172.25.250.9   control.lab.example.com control\n'; for (const [h, x] of Object.entries(NODES)) hosts += x.ip + '   ' + fq(h) + ' ' + h + '\n';
  for (const n of Object.values(W.nodes)) R.write(n, '/etc/hosts', hosts);
  // managed nodes: student with the control key and passwordless sudo; no repositories yet
  for (const h of MAN) { const n = W.nodes[h]; u(n, 'student', 'student'); n.authKeys = { student: ['student@control'] }; R.write(n, '/home/student/.ssh/authorized_keys', 'ssh-rsa AAAAB3NzaC1yc2E student@control\n', { uid: n.users.student.uid, gid: n.users.student.gid, mode: 0o600 }); n.fs['/home/student/.ssh'].mode = 0o700; n.fs['/home/student/.ssh'].uid = n.users.student.uid; R.write(n, '/etc/sudoers.d/student', 'student ALL=(ALL) NOPASSWD: ALL\n', { mode: 0o440 }); n.disks.vdb = { size: 2048, label: null, parts: [] }; }
  ctl.authKeys = { student: ['student@control'] };
  return W;
};
// the managed nodes as they are at the start (grading resets to this)
const snapNodes = W => JSON.stringify(Object.fromEntries(MAN.map(h => { const n = W.nodes[h]; const o = {}; for (const k of Object.keys(n)) if (!/^(world|spec|H|pending)$/.test(k)) o[k] = n[k]; return [h, o]; })));

/* ---------- task templates ---------- */
const T = {};
const ctlRead = (W, p) => R.read(W.nodes.control, p);
const cfgOf = W => A.cfg(W.nodes.control, D, 'student');
const invOf = W => { const c = cfgOf(W); const src = c.d('inventory'); if (!src) return null; const p = c.path(src); const t = ctlRead(W, p); if (t == null) return null; try { return A.inventory(t, p); } catch (e) { return null; } };
const gHosts = (inv, g) => A.groupHosts(inv, g).slice().sort().join(',');

T.inv = { w: 3, topic: 'Install and configure Ansible: static inventory, ansible.cfg, privilege escalation', run: () => [],
  gen: () => ({}),
  text: () => 'On control, as user student, configure Ansible in ' + D + ':\n  • Create a static inventory file ' + D + '/inventory:\n      node1 is in group dev, node2 in test, node3 and node4 in prod, node5 in balancers;\n      group webservers has the group prod as its child.\n  • Create ' + D + '/ansible.cfg so that:\n      the inventory above is used; remote user is student; privilege escalation (sudo) is on by default;\n      roles are looked up in ' + D + '/roles (and the default system path /usr/share/ansible/roles);\n      collections are looked up in ' + D + '/collections (and /usr/share/ansible/collections).\n  • "ansible all -m ping" must work for all managed nodes.',
  check: (W) => { const c = cfgOf(W); const inv = invOf(W);
    if (c.file !== D + '/ansible.cfg') return [false, D + '/ansible.cfg is missing'];
    if (!inv) return [false, 'the inventory set in ansible.cfg does not exist or cannot be parsed'];
    for (const [g, hs] of Object.entries(GRP)) { const got = gHosts(inv, g); if (got !== hs.slice().sort().join(',')) return [false, 'group ' + g + ' has [' + got + '], expected [' + hs.join(',') + ']']; }
    if (!(inv.groups.webservers && inv.groups.webservers.children.includes('prod'))) return [false, 'webservers must have prod as a child group (webservers:children)'];
    if (String(c.d('remote_user') || '') !== 'student') return [false, 'remote_user is not student in ansible.cfg'];
    if (!A.boolS(c.pe('become'))) return [false, '[privilege_escalation] become = true is missing'];
    const rp = (c.d('roles_path') || '').split(':').map(c.path); if (!rp.includes(D + '/roles')) return [false, 'roles_path does not include ' + D + '/roles'];
    const cp = (c.d('collections_path') || c.d('collections_paths') || '').split(':').map(c.path); if (!cp.includes(D + '/collections')) return [false, 'collections_path does not include ' + D + '/collections'];
    return [true, '']; },
  sol: () => ['cat > ' + D + '/inventory <<EOF', '[dev]\nnode1\n[test]\nnode2\n[prod]\nnode3\nnode4\n[balancers]\nnode5\n[webservers:children]\nprod\nEOF', 'vim ' + D + '/ansible.cfg', '[defaults]\ninventory = ' + D + '/inventory\nremote_user = student\nhost_key_checking = false\nroles_path = ' + D + '/roles:/usr/share/ansible/roles\ncollections_path = ' + D + '/collections:/usr/share/ansible/collections\n\n[privilege_escalation]\nbecome = true\nbecome_method = sudo\nbecome_user = root\nbecome_ask_pass = false', 'ansible all -m ping', 'ansible-inventory --graph'] };

T.repo = { w: 3, topic: 'Ad-hoc commands: yum_repository from a shell script', ai: { bname: 'word', aname: 'word' },
  gen: (a) => ({ bname: vok(/^[A-Z][A-Z0-9_]{3,15}$/, a.bname) ? a.bname : pick(['EX294_BASE', 'RH294_BASE', 'LAB_BASEOS']), aname: vok(/^[A-Z][A-Z0-9_]{3,15}$/, a.aname) ? a.aname : pick(['EX294_STREAM', 'RH294_APPS', 'LAB_APPSTREAM']) }),
  run: () => [['sh', 'adhoc.sh']],
  text: (p, W) => 'Create the shell script ' + D + '/adhoc.sh that uses Ansible ad-hoc commands to configure these repositories on all managed nodes:\n  Repository 1: name ' + p.bname + ', description "' + p.bname.replace(/_/g, ' ').toLowerCase() + ' software"\n    baseurl ' + W.repo.BaseOS + '\n    GPG checking on, key http://content.example.com/rhel9.4/x86_64/dvd/RPM-GPG-KEY-redhat-release, enabled\n  Repository 2: name ' + p.aname + ', description "' + p.aname.replace(/_/g, ' ').toLowerCase() + ' software"\n    baseurl ' + W.repo.AppStream + '\n    the same GPG settings, enabled\nThe script is run from ' + D + '.',
  check: (W, p) => { for (const h of MAN) { const n = W.nodes[h]; const rs = R.repoState(n); const b = rs.find(x => x.id === p.bname), a = rs.find(x => x.id === p.aname);
      if (!b || !a) return [false, h + ': repository ' + (!b ? p.bname : p.aname) + ' is not configured after running adhoc.sh'];
      if (!b.ok || b.which !== 'BaseOS') return [false, h + ': ' + p.bname + ' does not point to the BaseOS URL']; if (!a.ok || a.which !== 'AppStream') return [false, h + ': ' + p.aname + ' does not point to the AppStream URL'];
      if (!b.gpgOn || !a.gpgOn) return [false, h + ': gpgcheck must be on']; if (!b.key || !a.key) return [false, h + ': gpgkey is missing']; }
    return [true, '']; },
  sol: (p, W) => ['vim ' + D + '/adhoc.sh', '#!/bin/bash\nansible all -m yum_repository -a "name=' + p.bname + ' description=\'' + p.bname.replace(/_/g, ' ').toLowerCase() + ' software\' baseurl=' + W.repo.BaseOS + ' gpgcheck=yes gpgkey=http://content.example.com/rhel9.4/x86_64/dvd/RPM-GPG-KEY-redhat-release enabled=yes"\nansible all -m yum_repository -a "name=' + p.aname + ' description=\'' + p.aname.replace(/_/g, ' ').toLowerCase() + ' software\' baseurl=' + W.repo.AppStream + ' gpgcheck=yes gpgkey=http://content.example.com/rhel9.4/x86_64/dvd/RPM-GPG-KEY-redhat-release enabled=yes"', 'chmod +x adhoc.sh && ./adhoc.sh', 'ansible all -a "dnf repolist"'] };

T.pkgs = { w: 3, topic: 'Playbook: install packages and package groups on host groups', ai: { p1: 'pkg', p2: 'pkg' },
  gen: (a) => { const OK = ['php', 'mariadb', 'git', 'tmux', 'httpd', 'nginx', 'vsftpd', 'wget']; const p1 = OK.includes(a.p1) ? a.p1 : pick(['php', 'git', 'tmux']); let p2 = OK.includes(a.p2) && a.p2 !== p1 ? a.p2 : pick(['mariadb', 'wget', 'vsftpd'].filter(x => x !== p1)); return { p1, p2, grp: 'RPM Development Tools' }; },
  run: () => [['ansible-playbook', 'packages.yml']],
  text: p => 'Create the playbook ' + D + '/packages.yml that:\n  • installs the packages ' + p.p1 + ' and ' + p.p2 + ' on the hosts in the dev, test and prod groups;\n  • installs the "' + p.grp + '" package group on the hosts in the dev group;\n  • updates all packages to the latest version on the hosts in the dev group.',
  check: (W, p) => { for (const h of ['node1', 'node2', 'node3', 'node4']) { const n = W.nodes[h]; if (!n.pkgs[p.p1] || !n.pkgs[p.p2]) return [false, h + ': ' + (!n.pkgs[p.p1] ? p.p1 : p.p2) + ' is not installed by packages.yml']; }
    if (W.nodes.node5.pkgs[p.p1] && W.nodes.node5.pkgs[p.p2]) return [false, 'node5 (balancers) must not get the packages'];
    if (!W.nodes.node1.pkgs[p.grp]) return [false, 'node1: the "' + p.grp + '" group is not installed']; if (W.nodes.node2.pkgs[p.grp]) return [false, 'the group must be installed on dev only'];
    return [true, '']; },
  sol: p => ['vim ' + D + '/packages.yml', '---\n- name: Install packages\n  hosts: dev,test,prod\n  tasks:\n    - name: Install ' + p.p1 + ' and ' + p.p2 + '\n      ansible.builtin.dnf:\n        name:\n          - ' + p.p1 + '\n          - ' + p.p2 + '\n        state: present\n\n- name: Development tools\n  hosts: dev\n  tasks:\n    - name: Install the package group\n      ansible.builtin.dnf:\n        name: "@' + p.grp + '"\n        state: present\n    - name: Update all packages\n      ansible.builtin.dnf:\n        name: "*"\n        state: latest', 'ansible-playbook packages.yml'] };

T.timesync = { w: 3, topic: 'RHEL system roles: timesync', ai: {},
  gen: () => ({ srv: 'classroom.example.com' }),
  run: () => [['ansible-playbook', 'timesync.yml']],
  text: p => 'Install the RHEL system roles package on control (rhel-system-roles) and create the playbook ' + D + '/timesync.yml that runs on all managed nodes and:\n  • uses the timesync role;\n  • configures ' + p.srv + ' as the NTP server, with iburst enabled.',
  check: (W, p) => { if (!W.nodes.control.pkgs['rhel-system-roles']) return [false, 'rhel-system-roles is not installed on control'];
    for (const h of MAN) { const n = W.nodes[h]; const c = R.read(n, '/etc/chrony.conf') || ''; if (!new RegExp('^server\\s+' + p.srv.replace(/\./g, '\\.') + '\\s+iburst', 'm').test(c)) return [false, h + ': /etc/chrony.conf has no "server ' + p.srv + ' iburst" line'];
      if (!(n.units.chronyd && n.units.chronyd.active && n.units.chronyd.enabled)) return [false, h + ': chronyd is not running and enabled']; }
    return [true, '']; },
  sol: p => ['sudo dnf install -y rhel-system-roles', 'cat /usr/share/doc/rhel-system-roles/timesync/example-timesync-playbook.yml', 'vim ' + D + '/timesync.yml', '---\n- name: Time synchronization\n  hosts: all\n  vars:\n    timesync_ntp_servers:\n      - hostname: ' + p.srv + '\n        iburst: yes\n  roles:\n    - rhel-system-roles.timesync   # or redhat.rhel_system_roles.timesync', 'ansible-playbook timesync.yml'] };

T.seroles = { w: 2, topic: 'RHEL system roles: selinux', ai: {},
  gen: () => ({ st: 'permissive' }),
  run: () => [['ansible-playbook', 'selinux.yml']],
  text: p => 'Create the playbook ' + D + '/selinux.yml that uses the RHEL selinux system role on all managed nodes to set SELinux to ' + p.st + ' mode, both now and persistently. (rhel-system-roles must be installed on control.)',
  check: (W, p) => { if (!W.nodes.control.pkgs['rhel-system-roles']) return [false, 'rhel-system-roles is not installed on control']; for (const h of MAN) { const n = W.nodes[h]; const c = ((R.read(n, '/etc/selinux/config') || '').match(/^SELINUX=(\w+)/m) || [])[1]; if (c !== p.st) return [false, h + ': SELINUX=' + c + ' in /etc/selinux/config']; if (n.se.mode !== p.st) return [false, h + ': SELinux runs in ' + n.se.mode + ' mode after reboot']; } return [true, '']; },
  sol: p => ['vim ' + D + '/selinux.yml', '---\n- name: SELinux mode\n  hosts: all\n  vars:\n    selinux_state: ' + p.st + '\n    selinux_policy: targeted\n  roles:\n    - rhel-system-roles.selinux', 'ansible-playbook selinux.yml'] };

T.collections = { w: 2, topic: 'Install Ansible content collections from a requirements file', ai: {},
  gen: () => ({}), run: () => [],
  text: () => 'Create ' + D + '/collections/requirements.yml and use it to install these collections into ' + D + '/collections:\n  http://classroom.example.com/materials/ansible-posix-1.5.4.tar.gz\n  http://classroom.example.com/materials/community-general-8.5.0.tar.gz\nThe collections must be usable by playbooks run from ' + D + '.',
  check: (W) => { const c = A.collections(W.nodes.control, cfgOf(W), D); const rq = ctlRead(W, D + '/collections/requirements.yml');
    if (rq == null) return [false, D + '/collections/requirements.yml is missing']; let y; try { y = A.yaml(rq); } catch (e) { return [false, 'requirements.yml is not valid YAML: ' + e.message.split('\n')[1]]; } const s = JSON.stringify(y);
    if (!/ansible-posix-1\.5\.4\.tar\.gz/.test(s) || !/community-general-8\.5\.0\.tar\.gz/.test(s)) return [false, 'requirements.yml does not list both collection tarballs'];
    for (const k of ['ansible.posix', 'community.general']) { if (!c[k]) return [false, k + ' is not installed in a collection path that playbooks in ' + D + ' use']; if (!c[k].root.startsWith(D + '/collections')) return [false, k + ' is not installed in ' + D + '/collections']; }
    return [true, '']; },
  sol: () => ['mkdir -p ' + D + '/collections', 'vim ' + D + '/collections/requirements.yml', '---\ncollections:\n  - name: http://classroom.example.com/materials/ansible-posix-1.5.4.tar.gz\n    type: url\n  - name: http://classroom.example.com/materials/community-general-8.5.0.tar.gz\n    type: url', 'ansible-galaxy collection install -r collections/requirements.yml -p collections', 'ansible-galaxy collection list'] };

T.galaxy = { w: 2, topic: 'Ansible Galaxy: install roles from a requirements file', ai: {},
  gen: () => ({}), run: () => [],
  text: () => 'Create ' + D + '/roles/requirements.yml and use it to install these roles into ' + D + '/roles:\n  http://classroom.example.com/materials/haproxy.tar.gz  → the role must be named balancer\n  http://classroom.example.com/materials/phpinfo.tar.gz  → the role must be named phpinfo',
  check: (W) => { const n = W.nodes.control; const rq = ctlRead(W, D + '/roles/requirements.yml'); if (rq == null) return [false, D + '/roles/requirements.yml is missing'];
    let y; try { y = A.yaml(rq); } catch (e) { return [false, 'requirements.yml is not valid YAML']; } const list = Array.isArray(y) ? y : (y && y.roles) || [];
    const has = (u, nm) => list.some(r => r && String(r.src || '').endsWith(u) && r.name === nm); if (!has('/materials/haproxy.tar.gz', 'balancer')) return [false, 'requirements.yml has no entry: src ...haproxy.tar.gz, name balancer']; if (!has('/materials/phpinfo.tar.gz', 'phpinfo')) return [false, 'requirements.yml has no entry: src ...phpinfo.tar.gz, name phpinfo'];
    for (const r of ['balancer', 'phpinfo']) if (!n.fs[D + '/roles/' + r + '/tasks/main.yml']) return [false, 'role ' + r + ' is not installed in ' + D + '/roles'];
    return [true, '']; },
  sol: () => ['vim ' + D + '/roles/requirements.yml', '---\n- src: http://classroom.example.com/materials/haproxy.tar.gz\n  name: balancer\n- src: http://classroom.example.com/materials/phpinfo.tar.gz\n  name: phpinfo', 'ansible-galaxy role install -r roles/requirements.yml -p roles', 'ansible-galaxy role list'] };

T.apache = { w: 4, topic: 'Create and use a role: package, service, firewall, Jinja2 template', needs: ['collections'], ai: { msg: 'word' },
  gen: (a) => ({ msg: vok(/^[A-Z][A-Za-z ]{3,20}$/, a.msg) ? a.msg : pick(['Welcome to', 'Served by', 'Hello from']) }),
  run: () => [['ansible-playbook', 'apache.yml']],
  text: p => 'Create a role named apache in ' + D + '/roles that:\n  • installs httpd and firewalld; httpd is started and enabled at boot;\n  • allows the http service through the firewall, now and persistently;\n  • deploys the template index.html.j2 to /var/www/html/index.html with exactly this content:\n      ' + p.msg + ' HOSTNAME on IPADDRESS\n    where HOSTNAME is the fully qualified host name and IPADDRESS the IPv4 address of the node.\nCreate the playbook ' + D + '/apache.yml that uses this role on the webservers group.',
  check: (W, p) => { const ctl = W.nodes.control; if (!ctl.fs[D + '/roles/apache/tasks/main.yml']) return [false, 'role apache has no tasks/main.yml'];
    for (const h of GRP.webservers) { const n = W.nodes[h]; if (!(n.units.httpd && n.units.httpd.enabled && n.units.httpd.active)) return [false, h + ': httpd is not running and enabled after reboot'];
      const r = R.httpGet(ctl, 'http://' + fq(h) + '/'); if (r.err) return [false, h + ': ' + r.err.replace(/^curl: \(\d+\) /, '')]; const want = p.msg + ' ' + fq(h) + ' on ' + NODES[h].ip; if ((r.body || '').trim() !== want) return [false, h + ': the page shows "' + (r.body || '').trim().slice(0, 80) + '", expected "' + want + '"']; }
    return [true, '']; },
  sol: p => ['ansible-galaxy role init --init-path roles apache', 'vim roles/apache/tasks/main.yml', '---\n- name: Packages\n  ansible.builtin.dnf:\n    name: [httpd, firewalld]\n    state: present\n- name: firewalld\n  ansible.builtin.service:\n    name: firewalld\n    state: started\n    enabled: true\n- name: httpd\n  ansible.builtin.service:\n    name: httpd\n    state: started\n    enabled: true\n- name: Firewall\n  ansible.posix.firewalld:\n    service: http\n    permanent: true\n    immediate: true\n    state: enabled\n- name: Page\n  ansible.builtin.template:\n    src: index.html.j2\n    dest: /var/www/html/index.html', 'echo "' + p.msg + ' {{ ansible_facts[\'fqdn\'] }} on {{ ansible_facts[\'default_ipv4\'][\'address\'] }}" > roles/apache/templates/index.html.j2', 'vim apache.yml   # - hosts: webservers\\n  roles:\\n    - apache', 'ansible-playbook apache.yml', 'curl http://node3'] };

T.roles = { w: 4, topic: 'Use roles from Ansible Galaxy in a multi-play playbook', needs: ['galaxy', 'apache'], ai: {},
  gen: () => ({}), run: () => [['ansible-playbook', 'roles.yml']],
  text: () => 'Create the playbook ' + D + '/roles.yml that:\n  • first play: on the webservers group, uses the phpinfo role (it publishes /hello.php);\n  • second play: on the balancers group, uses the balancer role.\nAfterwards http://node5.lab.example.com/ must return the pages of node3 and node4 in turn (the apache role page),\nand http://node3.lab.example.com/hello.php must show "Hello PHP World from node3.lab.example.com".',
  check: (W) => { const ctl = W.nodes.control; const seen = new Set(); for (let i = 0; i < 4; i++) { const r = R.httpGet(ctl, 'http://node5.lab.example.com/'); if (r.err) return [false, 'node5: ' + r.err.replace(/^curl: \(\d+\) /, '')]; if (r.code >= 400) return [false, 'node5 answers HTTP ' + r.code]; const m = (r.body || '').match(/node[34]\.lab\.example\.com/); if (m) seen.add(m[0]); }
    if (seen.size < 2) return [false, 'the balancer on node5 does not return both node3 and node4 (seen: ' + ([...seen].join(', ') || 'none') + ')'];
    for (const h of GRP.webservers) { const r = R.httpGet(ctl, 'http://' + fq(h) + '/hello.php'); if (r.err || (r.body || '').trim() !== 'Hello PHP World from ' + fq(h)) return [false, h + ': /hello.php is wrong (' + ((r.err || r.body || '').trim().slice(0, 60)) + ')']; }
    return [true, '']; },
  sol: () => ['vim ' + D + '/roles.yml', '---\n- name: PHP test page\n  hosts: webservers\n  roles:\n    - phpinfo\n\n- name: Load balancer\n  hosts: balancers\n  roles:\n    - balancer', 'ansible-playbook roles.yml', 'curl http://node5; curl http://node5'] };

T.lvm = { w: 4, topic: 'Storage: LVM with block/rescue and conditionals on facts', needs: ['collections'], ai: { lv: 'user', size: 'num' },
  gen: (a) => ({ lv: vok(/^[a-z]{3,8}$/, a.lv) ? a.lv : pick(['data', 'store', 'vault']), vg: 'research', size: vok(v => +v >= 1200 && +v <= 1700, a.size) ? +a.size : pick([1500, 1400, 1600]), small: 800 }),
  setup: (W, p) => { const vg = (h, mb) => { const n = W.nodes[h]; n.disks.vdb = { size: mb + 4, label: 'dos', parts: [{ n: 1, start: 1, end: mb + 3, type: '8e' }] }; n.pvs['/dev/vdb1'] = { vg: p.vg }; n.blk['/dev/vdb1'] = { fs: 'LVM2_member', uuid: R.uuid().slice(0, 32), size: mb + 2 }; n.vgs[p.vg] = { pe: 4, pvs: ['/dev/vdb1'] }; };
    vg('node2', 2048); vg('node3', 2048); vg('node4', 1024); },
  run: () => [['ansible-playbook', 'lvm.yml']],
  text: p => 'Create the playbook ' + D + '/lvm.yml that runs on all managed nodes and:\n  • creates a logical volume ' + p.lv + ' of ' + p.size + ' MiB in the volume group ' + p.vg + ';\n  • if the volume group does not have enough space, prints the message\n      Could not create logical volume of that size\n    and creates a ' + p.small + ' MiB logical volume instead;\n  • if the volume group ' + p.vg + ' does not exist, prints the message\n      Volume group does not exist\n  • formats the logical volume with ext4. Do not mount it.',
  check: (W, p, L) => { const out = (L && L.runs && L.runs.lvm) || ''; const want = { node2: p.size, node3: p.size, node4: p.small };
    for (const [h, mb] of Object.entries(want)) { const n = W.nodes[h]; const x = n.lvs[p.vg + '/' + p.lv]; const s = x ? x.le * n.vgs[p.vg].pe : 0; if (!x) return [false, h + ': ' + p.vg + '/' + p.lv + ' was not created']; if (Math.abs(s - mb) > 4) return [false, h + ': ' + p.lv + ' is ' + s + ' MiB, expected ' + mb]; const b = n.blk['/dev/mapper/' + p.vg + '-' + p.lv]; if (!b || b.fs !== 'ext4') return [false, h + ': ' + p.lv + ' is not formatted with ext4']; if (n.mounts.some(m => R.canon(n, m.dev) === '/dev/mapper/' + p.vg + '-' + p.lv)) return [false, h + ': ' + p.lv + ' must not be mounted']; }
    if (!/Could not create logical volume of that size/.test(out)) return [false, 'the playbook does not print "Could not create logical volume of that size" on node4'];
    if (!/Volume group does not exist/.test(out)) return [false, 'the playbook does not print "Volume group does not exist" on node1/node5'];
    if (/fatal: \[node[1-5]\]/.test(out.replace(/fatal:[^\n]*\n\.\.\.ignoring/g, '')) && !/rescued=1/.test(out)) return [false, 'the playbook ends with failed hosts; handle the errors (block/rescue, when)'];
    return [true, '']; },
  sol: p => ['vim ' + D + '/lvm.yml', '---\n- name: Logical volumes\n  hosts: all\n  tasks:\n    - name: Create the LV\n      block:\n        - name: ' + p.size + ' MiB\n          community.general.lvol:\n            vg: ' + p.vg + '\n            lv: ' + p.lv + '\n            size: ' + p.size + 'm\n      rescue:\n        - name: Not enough space\n          ansible.builtin.debug:\n            msg: Could not create logical volume of that size\n        - name: ' + p.small + ' MiB\n          community.general.lvol:\n            vg: ' + p.vg + '\n            lv: ' + p.lv + '\n            size: ' + p.small + 'm\n      always:\n        - name: ext4\n          community.general.filesystem:\n            dev: /dev/' + p.vg + '/' + p.lv + '\n            fstype: ext4\n      when: ansible_facts[\'lvm\'][\'vgs\'][\'' + p.vg + '\'] is defined\n    - name: No VG\n      ansible.builtin.debug:\n        msg: Volume group does not exist\n      when: ansible_facts[\'lvm\'][\'vgs\'][\'' + p.vg + '\'] is not defined', 'ansible-playbook lvm.yml'] };

T.hosts = { w: 3, topic: 'Jinja2 template with a loop over the inventory and hostvars', ai: {},
  gen: () => ({ f: '/etc/myhosts' }), run: () => [['ansible-playbook', 'hosts.yml']],
  text: p => 'Download http://classroom.example.com/materials/hosts.j2 to ' + D + ' and complete it so that it produces a line for every inventory host in the same format as /etc/hosts:\n  IP_ADDRESS  FQDN  SHORT_NAME\nCreate the playbook ' + D + '/hosts.yml that deploys this template to ' + p.f + ' on the hosts in the dev group. Facts of all hosts must be gathered.',
  check: (W, p) => { const t = R.read(W.nodes.node1, p.f); if (t == null) return [false, 'node1: ' + p.f + ' is missing']; if (!/127\.0\.0\.1\s+localhost/.test(t)) return [false, p.f + ' does not keep the header of hosts.j2'];
    for (const [h, x] of Object.entries(NODES)) if (!new RegExp('^' + x.ip.replace(/\./g, '\\.') + '\\s+' + fq(h).replace(/\./g, '\\.') + '\\s+' + h + '\\s*$', 'm').test(t)) return [false, p.f + ' has no line "' + x.ip + ' ' + fq(h) + ' ' + h + '"'];
    if (R.read(W.nodes.node2, p.f) != null) return [false, p.f + ' must exist on dev hosts only']; return [true, '']; },
  sol: p => ['wget http://classroom.example.com/materials/hosts.j2', 'vim hosts.j2   # append:', "{% for host in groups['all'] %}\n{{ hostvars[host]['ansible_facts']['default_ipv4']['address'] }} {{ hostvars[host]['ansible_facts']['fqdn'] }} {{ hostvars[host]['ansible_facts']['hostname'] }}\n{% endfor %}", 'vim hosts.yml', '---\n- name: Gather facts of all hosts\n  hosts: all\n\n- name: Hosts file\n  hosts: dev\n  tasks:\n    - ansible.builtin.template:\n        src: hosts.j2\n        dest: ' + p.f, 'ansible-playbook hosts.yml'] };

T.issue = { w: 2, topic: 'Conditionals on group membership: replace file content', ai: { a: 'word', b: 'word', c: 'word' },
  gen: (a) => ({ a: vok(/^[A-Z][a-z]{3,14}$/, a.a) ? a.a : 'Development', b: vok(/^[A-Z][a-z]{3,14}$/, a.b) ? a.b : 'Test', c: vok(/^[A-Z][a-z]{3,14}$/, a.c) ? a.c : 'Production' }),
  run: () => [['ansible-playbook', 'issue.yml']],
  text: p => 'Create the playbook ' + D + '/issue.yml that replaces the content of /etc/issue on all managed nodes with one line:\n  hosts in dev:  ' + p.a + '\n  hosts in test: ' + p.b + '\n  hosts in prod: ' + p.c,
  check: (W, p) => { const want = { node1: p.a, node2: p.b, node3: p.c, node4: p.c }; for (const [h, s] of Object.entries(want)) { const t = (R.read(W.nodes[h], '/etc/issue') || '').trim(); if (t !== s) return [false, h + ': /etc/issue is "' + t.slice(0, 40) + '", expected "' + s + '"']; } return [true, '']; },
  sol: p => ['vim ' + D + '/issue.yml', "---\n- name: /etc/issue\n  hosts: all\n  tasks:\n    - ansible.builtin.copy:\n        content: \"" + p.a + "\\n\"\n        dest: /etc/issue\n      when: inventory_hostname in groups['dev']\n    - ansible.builtin.copy:\n        content: \"" + p.b + "\\n\"\n        dest: /etc/issue\n      when: inventory_hostname in groups['test']\n    - ansible.builtin.copy:\n        content: \"" + p.c + "\\n\"\n        dest: /etc/issue\n      when: inventory_hostname in groups['prod']", 'ansible-playbook issue.yml'] };

T.webcontent = { w: 4, topic: 'Files, groups, set-GID, symlink and SELinux context for web content', needs: ['collections'], ai: { dir: 'dir', group: 'group', text: 'word' },
  gen: (a) => ({ dir: vok(/^\/[a-z]{3,10}$/, a.dir) && !/^\/(etc|usr|var|tmp|home|root|bin|boot|dev|proc|sys|run|srv|opt|mnt)$/.test(a.dir) ? a.dir : pick(['/webdev', '/devweb', '/webapp']), group: vok(V.group, a.group) ? a.group : pick(['webdev', 'webteam', 'devweb']), text: vok(/^[A-Za-z][A-Za-z ]{3,20}$/, a.text) ? a.text : 'Development' }),
  run: () => [['ansible-playbook', 'webcontent.yml']],
  text: p => 'Create the playbook ' + D + '/webcontent.yml that runs on the dev group and:\n  • makes sure httpd is installed, started and enabled, and http is allowed through the firewall (now and persistently);\n  • creates the group ' + p.group + ' and the directory ' + p.dir + ' owned by group ' + p.group + ', permissions rwxrwsr-x;\n  • gives ' + p.dir + ' the SELinux type httpd_sys_content_t persistently (a file-context rule) and applies it;\n  • creates the symbolic link /var/www/html' + p.dir + ' → ' + p.dir + ';\n  • creates ' + p.dir + '/index.html with the content "' + p.text + '".\nhttp://node1.lab.example.com' + p.dir + '/ must show "' + p.text + '".',
  check: (W, p) => { const n = W.nodes.node1; const d = n.fs[p.dir]; if (!d || d.t !== 'd') return [false, 'node1: ' + p.dir + ' is missing']; if (!n.groups[p.group] || d.gid !== n.groups[p.group].gid) return [false, p.dir + ' is not owned by group ' + p.group]; if ((d.mode & 0o7777) !== 0o2775) return [false, p.dir + ' has mode ' + (d.mode & 0o7777).toString(8) + ', expected 2775'];
    if (!n.se.fctx.some(x => { try { return new RegExp('^' + x.re + '$').test(p.dir) && x.t === 'httpd_sys_content_t'; } catch (e) { return false; } })) return [false, 'there is no persistent file-context rule for ' + p.dir + ' (sefcontext)'];
    const l = n.fs['/var/www/html' + p.dir]; if (!l || l.t !== 'l' || R.norm(l.tgt) !== p.dir) return [false, '/var/www/html' + p.dir + ' is not a symlink to ' + p.dir];
    const r = R.httpGet(W.nodes.control, 'http://node1.lab.example.com' + p.dir + '/'); if (r.err) return [false, r.err.replace(/^curl: \(\d+\) /, '')]; if ((r.body || '').trim() !== p.text) return [false, 'the page shows "' + (r.body || '').trim().slice(0, 60) + '" (HTTP ' + (r.code || 200) + ')'];
    return [true, '']; },
  sol: p => ['vim ' + D + '/webcontent.yml', "---\n- name: Web content\n  hosts: dev\n  tasks:\n    - ansible.builtin.dnf: { name: [httpd, firewalld], state: present }\n    - ansible.builtin.service: { name: httpd, state: started, enabled: true }\n    - ansible.posix.firewalld: { service: http, permanent: true, immediate: true, state: enabled }\n    - ansible.builtin.group: { name: " + p.group + " }\n    - ansible.builtin.file:\n        path: " + p.dir + "\n        state: directory\n        group: " + p.group + "\n        mode: '2775'\n    - community.general.sefcontext:\n        target: '" + p.dir + "(/.*)?'\n        setype: httpd_sys_content_t\n    - ansible.builtin.command: restorecon -Rv " + p.dir + "\n    - ansible.builtin.file:\n        src: " + p.dir + "\n        dest: /var/www/html" + p.dir + "\n        state: link\n    - ansible.builtin.copy:\n        content: \"" + p.text + "\\n\"\n        dest: " + p.dir + "/index.html\n        setype: httpd_sys_content_t", 'ansible-playbook webcontent.yml', 'curl http://node1' + p.dir + '/'] };

T.hwreport = { w: 3, topic: 'Facts in a report file: lineinfile/template with defaults', ai: {},
  gen: () => ({ f: '/root/hwreport.txt' }), run: () => [['ansible-playbook', 'hwreport.yml']],
  setup: (W) => { delete W.nodes.node5.disks.vdb; },
  text: p => 'Create the playbook ' + D + '/hwreport.yml that creates ' + p.f + ' on all managed nodes from http://classroom.example.com/materials/hwreport.empty and fills in:\n  HOST= the inventory host name, MEMORY= total memory in MB, BIOS= BIOS version,\n  DISK_SIZE_VDA= size of disk vda, DISK_SIZE_VDB= size of disk vdb.\nEvery line keeps the key=value form. If a value does not exist, write NONE.',
  check: (W, p) => { for (const h of MAN) { const n = W.nodes[h]; const t = R.read(n, p.f); if (t == null) return [false, h + ': ' + p.f + ' is missing']; const f = A.facts(n); const kv = {}; for (const l of t.split('\n')) { const m = l.match(/^(\w+)=(.*)$/); if (m) kv[m[1]] = m[2].trim(); }
      const want = { HOST: h, MEMORY: String(f.memtotal_mb), BIOS: f.bios_version, DISK_SIZE_VDA: f.devices.vda ? f.devices.vda.size : 'NONE', DISK_SIZE_VDB: f.devices.vdb ? f.devices.vdb.size : 'NONE' };
      for (const [k, v] of Object.entries(want)) if (kv[k] !== v) return [false, h + ': ' + k + '=' + (kv[k] == null ? '(missing)' : kv[k]) + ', expected ' + v]; }
    return [true, '']; },
  sol: p => ['vim ' + D + '/hwreport.yml', "---\n- name: Hardware report\n  hosts: all\n  tasks:\n    - ansible.builtin.get_url:\n        url: http://classroom.example.com/materials/hwreport.empty\n        dest: " + p.f + "\n    - ansible.builtin.lineinfile:\n        path: " + p.f + "\n        regexp: '^{{ item.k }}='\n        line: '{{ item.k }}={{ item.v }}'\n      loop:\n        - { k: HOST, v: \"{{ inventory_hostname }}\" }\n        - { k: MEMORY, v: \"{{ ansible_facts['memtotal_mb'] }}\" }\n        - { k: BIOS, v: \"{{ ansible_facts['bios_version'] }}\" }\n        - { k: DISK_SIZE_VDA, v: \"{{ ansible_facts['devices']['vda']['size'] | default('NONE') }}\" }\n        - { k: DISK_SIZE_VDB, v: \"{{ ansible_facts['devices']['vdb']['size'] | default('NONE') }}\" }", 'ansible-playbook hwreport.yml'] };

T.vault = { w: 3, topic: 'Ansible Vault: encrypted variable file and a vault password file', ai: { pw1: 'pw', pw2: 'pw', vpw: 'pw' },
  gen: (a) => ({ pw1: vok(V.pw, a.pw1) ? a.pw1 : pick(['Imadev', 'Dev2026!x', 'Iamdevel']), pw2: vok(V.pw, a.pw2) ? a.pw2 : pick(['Imamgr', 'Mgr2026!x', 'Iammanag']), vpw: vok(V.pw, a.vpw) ? a.vpw : pick(['whenyouwish', 'upontastar', 'sunsetblvd']) }),
  run: () => [],
  text: p => 'Create the Ansible vault ' + D + '/locker.yml with these variables:\n  pw_developer: ' + p.pw1 + '\n  pw_manager: ' + p.pw2 + '\nThe vault password is ' + p.vpw + '. Store it in the password file ' + D + '/secret.txt (only the password on the first line).',
  check: (W, p) => { const t = ctlRead(W, D + '/locker.yml'); if (t == null) return [false, 'locker.yml is missing']; if (!A.isVault(t)) return [false, 'locker.yml is not encrypted'];
    const pw = (ctlRead(W, D + '/secret.txt') || '').split('\n')[0].trim(); if (pw !== p.vpw) return [false, 'secret.txt does not contain the vault password']; const d = A.vaultDecrypt(t, p.vpw); if (d == null) return [false, 'locker.yml is not encrypted with the password ' + p.vpw];
    let y; try { y = A.yaml(d); } catch (e) { return [false, 'the decrypted locker.yml is not valid YAML']; } if (!y || String(y.pw_developer) !== p.pw1 || String(y.pw_manager) !== p.pw2) return [false, 'locker.yml does not hold pw_developer and pw_manager with the given values']; return [true, '']; },
  sol: p => ['echo ' + p.vpw + ' > ' + D + '/secret.txt; chmod 600 ' + D + '/secret.txt', 'ansible-vault create --vault-password-file secret.txt locker.yml', 'pw_developer: ' + p.pw1 + '\npw_manager: ' + p.pw2, 'ansible-vault view --vault-password-file secret.txt locker.yml'] };

const JOBS = ['developer', 'manager'];
T.users = { w: 4, topic: 'Users from a variable file with vault passwords, loops and conditionals', needs: ['vault'], ai: { g1: 'group', g2: 'group' },
  gen: (a, P) => { const names = ['bob', 'sally', 'fred', 'leyla', 'kamran', 'nigar', 'tural', 'aysel', 'derek', 'paula'].filter(x => x !== a.cronUser).sort(() => Math.random() - 0.5); return { g1: vok(V.group, a.g1) ? a.g1 : pick(['devops', 'devteam']), g2: vok(V.group, a.g2) ? a.g2 : pick(['opsmgr', 'mgrteam']), list: [{ name: names[0], job: 'developer', uid: 3000 }, { name: names[1], job: 'manager', uid: 3001 }, { name: names[2], job: 'developer', uid: 3002 }, { name: names[3], job: 'manager', uid: 3003 }], vault: P.vault || T.vault.gen({}) }; },
  setup: (W, p) => { W.http['/materials/user_list.yml'] = '---\nusers:\n' + p.list.map(u => '  - name: ' + u.name + '\n    job: ' + u.job + '\n    uid: ' + u.uid + '\n').join(''); },
  run: () => [['ansible-playbook', '--vault-password-file', 'secret.txt', 'users.yml']],
  text: p => 'Download http://classroom.example.com/materials/user_list.yml to ' + D + '. Create the playbook ' + D + '/users.yml that uses the vault locker.yml (vault password file secret.txt) and:\n  • creates the users whose job is developer on the hosts in dev and test, in the supplementary group ' + p.g1 + ', password pw_developer;\n  • creates the users whose job is manager on the hosts in prod, in the supplementary group ' + p.g2 + ', password pw_manager;\n  • uses the uid from the list; passwords are SHA512 hashes.\nThe grader runs: ansible-playbook --vault-password-file secret.txt users.yml',
  check: (W, p) => { for (const [hs, job, g, pw] of [[['node1', 'node2'], 'developer', p.g1, p.vault.pw1], [['node3', 'node4'], 'manager', p.g2, p.vault.pw2]]) for (const h of hs) { const n = W.nodes[h];
      for (const u of p.list) { const U = n.users[u.name]; if (u.job !== job) { if (U) return [false, h + ': user ' + u.name + ' (' + u.job + ') must not be created here']; continue; }
        if (!U) return [false, h + ': user ' + u.name + ' is missing']; if (U.uid !== u.uid) return [false, h + ': ' + u.name + ' has uid ' + U.uid + ', expected ' + u.uid]; if (!n.groups[g] || !n.groups[g].mem.includes(u.name)) return [false, h + ': ' + u.name + ' is not in group ' + g];
        if (!U.hash || !/^\$6\$/.test(U.hash)) return [false, h + ': the password of ' + u.name + ' is not a SHA512 hash']; if (U.pw !== pw) return [false, h + ': ' + u.name + ' cannot log in with its vault password']; } }
    return [true, '']; },
  sol: p => ['wget http://classroom.example.com/materials/user_list.yml', 'vim ' + D + '/users.yml', "---\n- name: Developers\n  hosts: dev,test\n  vars_files:\n    - locker.yml\n    - user_list.yml\n  tasks:\n    - ansible.builtin.group:\n        name: " + p.g1 + "\n    - ansible.builtin.user:\n        name: \"{{ item.name }}\"\n        uid: \"{{ item.uid }}\"\n        groups: " + p.g1 + "\n        append: true\n        password: \"{{ pw_developer | password_hash('sha512') }}\"\n      loop: \"{{ users }}\"\n      when: item.job == 'developer'\n\n- name: Managers\n  hosts: prod\n  vars_files:\n    - locker.yml\n    - user_list.yml\n  tasks:\n    - ansible.builtin.group:\n        name: " + p.g2 + "\n    - ansible.builtin.user:\n        name: \"{{ item.name }}\"\n        uid: \"{{ item.uid }}\"\n        groups: " + p.g2 + "\n        append: true\n        password: \"{{ pw_manager | password_hash('sha512') }}\"\n      loop: \"{{ users }}\"\n      when: item.job == 'manager'", 'ansible-playbook --vault-password-file secret.txt users.yml'] };

T.rekey = { w: 2, topic: 'Ansible Vault: rekey an existing vault', ai: { old: 'pw', nw: 'pw' },
  gen: (a) => ({ old: vok(V.pw, a.old) ? a.old : pick(['insecure8sure', 'oldsecret42', 'changeme2026']), nw: vok(V.pw, a.nw) ? a.nw : pick(['bbe2de98389b', 'k3ysafe2027', 'n3wvaultpw']) }),
  setup: (W, p) => { W.http['/materials/salaries.yml'] = A.vaultEncrypt('---\nsalaries:\n  ops: 5200\n  dev: 6100\n', p.old); },
  run: () => [],
  text: p => 'Download http://classroom.example.com/materials/salaries.yml to ' + D + '. It is a vault with the password ' + p.old + '. Rekey it so that its new password is ' + p.nw + '. The content must stay the same.',
  check: (W, p) => { const t = ctlRead(W, D + '/salaries.yml'); if (t == null) return [false, D + '/salaries.yml is missing']; if (!A.isVault(t)) return [false, 'salaries.yml is not a vault any more']; const d = A.vaultDecrypt(t, p.nw); if (d == null) return [false, 'salaries.yml does not open with the new password']; if (!/ops: 5200/.test(d)) return [false, 'the content of salaries.yml changed']; return [true, '']; },
  sol: p => ['wget http://classroom.example.com/materials/salaries.yml', 'ansible-vault rekey salaries.yml   # Vault password: ' + p.old + ' / New Vault password: ' + p.nw, 'ansible-vault view salaries.yml'] };

T.cron = { w: 2, topic: 'Scheduled tasks with the cron module', ai: { user: 'user', every: 'num', msg: 'word' },
  gen: (a, P) => ({ user: (u => vok(V.user, u) && !(P.users && P.users.list.some(x => x.name === u)) && u !== 'student' ? u : pick(['natasha', 'harry', 'elvin']))(a.user), every: vok(v => +v >= 2 && +v <= 30, a.every) ? +a.every : pick([2, 5, 10]), msg: vok(/^[A-Za-z0-9 ]{4,30}$/, a.msg) ? a.msg : pick(['EX294 in progress', 'Automation check', 'Ansible was here']) }),
  run: () => [['ansible-playbook', 'cron.yml']],
  text: p => 'Create the playbook ' + D + '/cron.yml that runs on the test group and:\n  • creates the user ' + p.user + ' if it does not exist;\n  • adds a cron job for ' + p.user + ' that runs every ' + p.every + ' minutes the command:\n      logger "' + p.msg + '"',
  check: (W, p) => { const n = W.nodes.node2; if (!n.users[p.user]) return [false, 'node2: user ' + p.user + ' is missing']; const t = R.read(n, '/var/spool/cron/' + p.user) || ''; const l = t.split('\n').find(x => /logger/.test(x) && !x.startsWith('#'));
    if (!l) return [false, 'node2: no cron job with logger for ' + p.user]; const c = R.cronParse(l); if (!c) return [false, 'the cron line is not valid: ' + l]; const mins = [...c.mi].sort((a, b) => a - b); const step = mins.length > 1 ? mins[1] - mins[0] : 60;
    if (step !== p.every || mins[0] !== 0 || c.h.size !== 24) return [false, 'the job does not run every ' + p.every + ' minutes (' + l.split(/\s+/).slice(0, 5).join(' ') + ')']; if (!c.cmd.includes(p.msg)) return [false, 'the job does not log "' + p.msg + '"']; return [true, '']; },
  sol: p => ['vim ' + D + '/cron.yml', '---\n- name: Cron job\n  hosts: test\n  tasks:\n    - ansible.builtin.user:\n        name: ' + p.user + '\n    - ansible.builtin.cron:\n        name: log message\n        user: ' + p.user + '\n        minute: "*/' + p.every + '"\n        job: logger "' + p.msg + '"', 'ansible-playbook cron.yml'] };

R.RHCE = { T, must: ['inv', 'repo', 'pkgs', 'collections', 'apache', 'vault', 'users'], pool: ['timesync', 'seroles', 'galaxy', 'roles', 'lvm', 'hosts', 'issue', 'webcontent', 'hwreport', 'rekey', 'cron'], order: ['inv', 'repo', 'pkgs', 'timesync', 'seroles', 'collections', 'galaxy', 'apache', 'roles', 'lvm', 'hosts', 'issue', 'webcontent', 'hwreport', 'vault', 'users', 'rekey', 'cron'] };

R.buildRhce = (plan) => {
  plan = plan || {}; const vals = plan.vals || {}; const n0 = plan.n || 16;
  let ids = (plan.ids || []).filter(id => T[id]); for (const m of R.RHCE.must) if (!ids.includes(m)) ids.push(m);
  const rest = R.RHCE.pool.filter(x => !ids.includes(x)).sort(() => Math.random() - 0.5); while (ids.length < n0 && rest.length) ids.push(rest.shift());
  for (let k = 0; k < 3; k++) for (const id of ids.slice()) for (const d of T[id].needs || []) if (!ids.includes(d)) ids.push(d);
  ids = R.RHCE.order.filter(x => ids.includes(x));
  const W = R.rhceWorld({}); const P = {}; for (const id of ids) P[id] = T[id].gen(vals[id] || {}, P);
  for (const id of ids) if (T[id].setup) T[id].setup(W, P[id]);
  W.pristine = snapNodes(W);
  const wsum = ids.reduce((s, id) => s + T[id].w, 0); let left = 300; const tasks = [];
  ids.forEach((id, i) => { const pts = i === ids.length - 1 ? left : Math.round(T[id].w * 300 / wsum); left -= pts; tasks.push({ id, node: 'control', pts, p: P[id], text: T[id].text(P[id], W) }); });
  return { exam: 'rhce', W, tasks, intro: plan.intro || '', pass: 210, total: 300, minutes: 240 };
};
// grading: copy the world, put the managed nodes back to the start, run the candidate's work in task order, reboot, check
R.gradeRhce = (L) => {
  const W2 = R.cloneWorld(L.W); const base = JSON.parse(L.W.pristine);
  for (const h of MAN) { const n = W2.nodes[h]; for (const k of Object.keys(n)) if (!/^(world|spec|H|pending)$/.test(k)) delete n[k]; Object.assign(n, base[h]); n.world = W2; n.spec.world = W2; }
  const ctl = W2.nodes.control; const runs = {}; const logs = [];
  for (const t of L.tasks) { const steps = (T[t.id].run ? T[t.id].run(t.p) : []); if (!steps.length) continue; let out = '';
    for (const argv of steps) { if (argv[0] === 'sh' && !ctl.fs[D + '/' + argv[1]]) { out += argv[1] + ': No such file or directory\n'; continue; } if (argv[0] === 'ansible-playbook' && !ctl.fs[D + '/' + argv[argv.length - 1]]) { out += 'ERROR! the playbook: ' + argv[argv.length - 1] + ' could not be found\n'; continue; }
      const keep = [ctl.user, ctl.cwd, ctl.pending]; ctl.user = 'student'; ctl.cwd = D; ctl.pending = null; let r;
      try { r = R.exec(ctl, argv, null, { print: s => { out += s + '\n'; }, edit: () => {} }); if (ctl.pending) { ctl.pending = null; out += '(interactive prompt: the grader cannot answer it)\n'; } } catch (e) { r = { out: 'grader error: ' + e.message }; }
      [ctl.user, ctl.cwd, ctl.pending] = keep; out += typeof r === 'string' ? r : (r.out || '') + (r.err || ''); }
    runs[t.id] = out; logs.push('$ ' + steps.map(s => s.join(' ')).join('; ') + '\n' + out); }
  for (const h of MAN) R.bootUp(W2.nodes[h]);
  const LX = { runs };
  const res = L.tasks.map(t => { let r; try { r = T[t.id].check(W2, t.p, LX); } catch (e) { r = [false, 'check error: ' + e.message]; }
    const lg = runs[t.id] || ''; const miss = lg.match(/the playbook: (\S+) could not be found|^(\S+): No such file or directory/m); if (!r[0] && miss) r = [false, D + '/' + (miss[1] || miss[2]) + ' does not exist; grading re-runs it on fresh managed nodes, so work done by hand does not count'];
    else if (!r[0] && /^ERROR! /m.test(lg)) r = [false, r[1] + ' — the playbook stops with: ' + (lg.match(/^ERROR! .*/m) || [''])[0].slice(0, 160)]; return { id: t.id, pts: t.pts, ok: r[0], why: r[1], sol: T[t.id].sol(t.p, W2), topic: T[t.id].topic, log: runs[t.id] || '' }; });
  const score = res.reduce((s, r) => s + (r.ok ? r.pts : 0), 0); return { res, score, pass: score >= L.pass, logs };
};
R.rhceEnv = () => 'control.lab.example.com  172.25.250.9    user student / student (sudo)\nnode1..node5.lab.example.com  172.25.250.10 - .14  (ssh as student with the key, sudo without password)\nnetwork 172.25.250.0/24 · DNS, gateway 172.25.250.254\nclassroom.example.com / content.example.com  172.25.254.254 (materials: http://classroom.example.com/materials/)\nWork directory: ' + D + ' · ansible-core 2.14, ansible-navigator, docs: ansible-doc, /usr/share/doc/rhel-system-roles';
R.rhceCatalog = () => R.RHCE.pool.concat(R.RHCE.must).map(id => ({ id, topic: T[id].topic, keys: Object.keys(T[id].ai || {}) }));
})();
