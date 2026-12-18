/* NetOps Cert Lab: RHCSA (EX200, RHEL 9) task templates.
   Each template builds its own starting state, writes the task the way exam tasks are worded,
   and grades the final state after a reboot. Tasks follow the public EX200 objectives; they are
   original practice tasks, not exam content. */
(function () {
'use strict';
const R = window.RHEL;
const pick = a => a[Math.random() * a.length | 0];
const shuffle = a => a.map(x => [Math.random(), x]).sort((p, q) => p[0] - q[0]).map(x => x[1]);
const NAMES = ['natasha', 'harry', 'sarah', 'alex', 'tom', 'john', 'maria', 'leyla', 'kamran', 'aysel', 'orxan', 'nigar', 'elvin', 'fidan', 'tural', 'derek', 'paula', 'ivan', 'rashad', 'gunel'];
const GROUPS = ['sysmgrs', 'admins', 'devops', 'finance', 'webteam', 'opsgrp', 'netadm', 'auditors', 'dbteam'];
const ok = (c, why) => c ? [true, ''] : [false, why];
const all = (...l) => { for (const x of l) if (!x[0]) return x; return [true, '']; };
// AI-supplied values are accepted only when they match these rules
const V = { user: /^[a-z][a-z0-9]{2,11}$/, group: /^[a-z][a-z0-9]{2,11}$/, pw: /^[A-Za-z0-9!@#%^*_+=-]{6,16}$/, dir: /^\/[a-z0-9_/-]{2,40}$/, word: /^[a-z]{3,10}$/, port: v => +v >= 1024 && +v <= 65000 && ![8008, 8009, 8443, 9000, 3306, 5432].includes(+v), num: v => /^\d{1,6}$/.test(v) };
R.V = V;
const vok = (rule, v) => v != null && (typeof rule === 'function' ? rule(String(v)) : rule.test(String(v)));

/* ---------- helpers on the world ---------- */
const N1 = W => W.nodes.node1, N2 = W => W.nodes.node2;
const usr = (n, u, o) => { if (!n.users[u]) { R.addUser(n, u, o || {}); R.mkHome(n, u); } return n.users[u]; };
const httpFrom = (W, from, url) => R.httpGet(from, url);

const T = {};

T.net = { node: 'node1', w: 2, topic: 'Configure IPv4 networking and the host name with NetworkManager',
  gen: () => ({ ip: '172.25.250.10', host: 'node1.lab.example.com' }),
  text: p => 'Configure networking on node1 (you have console access only). Use these settings:\n  Host name: ' + p.host + '\n  IP address: ' + p.ip + '/24\n  Gateway: 172.25.250.254\n  DNS server: 172.25.250.254\nThe configuration must be persistent.',
  check: (W, p) => { const n = N1(W); const c = n.con['Wired connection 1'] || Object.values(n.con)[0];
    return all(ok(n.H() === p.host, 'host name is "' + n.H() + '", not ' + p.host + ' (persistent: /etc/hostname / hostnamectl)'), ok(c && c.method === 'manual' && c.addr === p.ip + '/24', 'connection profile is not manual with ' + p.ip + '/24'), ok(c && c.gw === '172.25.250.254', 'gateway is not set in the profile'), ok(c && /172\.25\.250\.254/.test(c.dns || ''), 'DNS is not set in the profile'), ok(c && c.auto, 'the profile does not autoconnect'), ok(n.ip && n.ip.addr === p.ip + '/24', 'after reboot the address is not active')); },
  sol: p => ['nmcli con mod "Wired connection 1" ipv4.addresses ' + p.ip + '/24 ipv4.gateway 172.25.250.254 ipv4.dns 172.25.250.254 ipv4.method manual connection.autoconnect yes', 'nmcli con up "Wired connection 1"', 'hostnamectl set-hostname ' + p.host] };

const repoTask = node => ({ node, w: 1, topic: 'Configure dnf repositories (BaseOS and AppStream) on ' + node,
  gen: () => ({}),
  text: (p, W) => 'Configure ' + node + ' to use these repositories as the default repositories:\n  ' + W.repo.BaseOS + '\n  ' + W.repo.AppStream + '\nPackages from them must install without errors.',
  check: (W) => { const n = W.nodes[node]; const st = R.repoState(n); const b = st.find(x => x.which === 'BaseOS' && x.ok), a = st.find(x => x.which === 'AppStream' && x.ok);
    return all(ok(b, 'BaseOS repository is missing or unreachable'), ok(a, 'AppStream repository is missing or unreachable'), ok(!st.some(x => x.err), 'a broken repository is enabled: ' + ((st.find(x => x.err) || {}).id || '')), ok(![b, a].some(x => x && x.gpgOn && !x.keyOk), 'GPG check is on but no key is configured: dnf install fails')); },
  sol: (p, W) => ['vim /etc/yum.repos.d/rhel.repo   # [BaseOS] baseurl=' + W.repo.BaseOS + ' gpgcheck=0 enabled=1, the same for [AppStream]', 'dnf repolist', '# or: dnf config-manager --add-repo URL; then set gpgcheck=0 or rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-redhat-release'] });
T.repo1 = repoTask('node1'); T.repo2 = repoTask('node2');

T.web = { node: 'node1', w: 2, topic: 'SELinux: a web server on a non-standard port with mislabeled content',
  ai: { port: V.port }, gen: a => ({ port: vok(V.port, a.port) ? +a.port : pick([82, 8909, 8987, 8181, 8766]), files: ['file1', 'file2', 'file3'] }),
  setup: (W, p) => { const n = N1(W); n.pkgs.httpd = true; R.PKHOOK.httpd(n); R.write(n, '/etc/httpd/conf/httpd.conf', 'ServerRoot "/etc/httpd"\nListen ' + p.port + '\nInclude conf.modules.d/*.conf\nUser apache\nGroup apache\nServerAdmin root@localhost\nDocumentRoot "/var/www/html"\n<Directory "/var/www/html">\n    Options Indexes FollowSymLinks\n    AllowOverride None\n    Require all granted\n</Directory>\nIncludeOptional conf.d/*.conf\n');
    p.files.forEach((f, i) => R.mk(n, '/var/www/html/' + f, 'f', { c: 'EX200 Testing ' + (i + 1) + '\n', mode: 0o644, ctx: i === 1 ? 'admin_home_t' : 'default_t' })); n.units.httpd.enabled = false; },
  text: p => 'A web server running on port ' + p.port + ' on node1 has a problem serving content. Debug and fix the issue so that:\n  - The web server on node1 serves all existing HTML files in /var/www/html (do not delete or change their content).\n  - The web server serves this content on port ' + p.port + ' and is reachable from node2.\n  - The web server starts automatically at system boot.',
  check: (W, p) => { const n = N1(W), u = n.units.httpd; const r = p.files.map(f => httpFrom(W, N2(W), 'http://node1.lab.example.com:' + p.port + '/' + f));
    return all(ok(u && u.enabled, 'httpd is not enabled'), ok(u && u.active, 'httpd is not running after reboot (' + (u && u.why || 'inactive') + ')'), ok((n.se.ports.http_port_t || []).includes(p.port + '/tcp'), 'port ' + p.port + '/tcp is not labeled http_port_t'), ok(n.fw.perm.ports.includes(p.port + '/tcp'), 'port ' + p.port + '/tcp is not open permanently in firewalld'),
      ok(n.se.mode === 'enforcing', 'SELinux must stay enforcing'), ok(r.every(x => !x.err && !x.code), 'not every file is served from node2: ' + (r.map((x, i) => x.err || x.code ? p.files[i] + ' → ' + (x.code || x.err) : '').filter(Boolean).join(', ')))); },
  sol: p => ['semanage port -a -t http_port_t -p tcp ' + p.port, 'restorecon -Rv /var/www/html', 'firewall-cmd --permanent --add-port=' + p.port + '/tcp && firewall-cmd --reload', 'systemctl enable --now httpd'] };

T.users = { node: 'node1', w: 2, topic: 'Users, groups, secondary groups, non-interactive shell',
  ai: { group: V.group, u1: V.user, u2: V.user, u3: V.user, pw: V.pw },
  gen: a => { const nm = shuffle(NAMES); const g = vok(V.group, a.group) ? a.group : pick(GROUPS); const us = [a.u1, a.u2, a.u3].map((x, i) => vok(V.user, x) ? x : nm[i]); if (new Set(us).size < 3) us.splice(0, 3, nm[0], nm[1], nm[2]); return { group: g, u1: us[0], u2: us[1], u3: us[2], pw: vok(V.pw, a.pw) ? a.pw : pick(['flectrag', 'Ex200pass', 'trootent', 'redhat123']) }; },
  text: p => 'Create the following users, groups and group memberships on node1:\n  - A group named ' + p.group + '.\n  - A user ' + p.u1 + ' who belongs to ' + p.group + ' as a secondary group.\n  - A user ' + p.u2 + ' who also belongs to ' + p.group + ' as a secondary group.\n  - A user ' + p.u3 + ' who does not have access to an interactive shell on the system and who is not a member of ' + p.group + '.\n  - The password of ' + p.u1 + ', ' + p.u2 + ' and ' + p.u3 + ' is ' + p.pw + '.',
  check: (W, p) => { const n = N1(W); const g = n.groups[p.group]; const u = k => n.users[p[k]];
    return all(ok(g, 'group ' + p.group + ' does not exist'), ...['u1', 'u2', 'u3'].map(k => ok(u(k), 'user ' + p[k] + ' does not exist')), ok(g && g.mem.includes(p.u1) && n.users[p.u1].gid !== g.gid, p.u1 + ' is not in ' + p.group + ' as a secondary group'), ok(g && g.mem.includes(p.u2) && n.users[p.u2].gid !== g.gid, p.u2 + ' is not in ' + p.group + ' as a secondary group'),
      ok(u('u3') && /nologin|false/.test(u('u3').shell), p.u3 + ' still has an interactive shell'), ok(!(g && (g.mem.includes(p.u3) || (u('u3') && u('u3').gid === g.gid))), p.u3 + ' must not be in ' + p.group), ...['u1', 'u2', 'u3'].map(k => ok(u(k) && u(k).pw === p.pw, 'password of ' + p[k] + ' is not ' + p.pw))); },
  sol: p => ['groupadd ' + p.group, 'useradd -G ' + p.group + ' ' + p.u1, 'useradd -G ' + p.group + ' ' + p.u2, 'useradd -s /sbin/nologin ' + p.u3, 'for u in ' + p.u1 + ' ' + p.u2 + ' ' + p.u3 + '; do echo ' + p.pw + ' | passwd --stdin $u; done'] };

T.collab = { node: 'node1', w: 1, needs: 'users', topic: 'Collaborative directory with set-GID and group permissions',
  ai: { dir: V.dir }, gen: (a, P) => ({ shared: !!P.users, dir: vok(V.dir, a.dir) ? a.dir : pick(['/common/admin', '/shared/team', '/srv/project', '/data/collab']), group: P.users ? P.users.group : pick(GROUPS) }),
  setup: (W, p) => { const n = N1(W); if (!p.shared && !n.groups[p.group]) R.addGroup(n, p.group, null); },
  text: p => 'Create a collaborative directory ' + p.dir + ' on node1 with these characteristics:\n  - Group ownership of ' + p.dir + ' is ' + p.group + '.\n  - The directory is readable, writable and accessible by members of ' + p.group + ', but not by any other user (root has access to all files on the system).\n  - Files created in ' + p.dir + ' automatically have group ownership set to the ' + p.group + ' group.',
  check: (W, p) => { const n = N1(W); const e = n.fs[p.dir]; return all(ok(e && e.t === 'd', p.dir + ' does not exist'), ok(e && n.groups[p.group] && e.gid === n.groups[p.group].gid, 'group owner is not ' + p.group), ok(e && ((e.mode >> 3) & 7) === 7, 'group does not have rwx'), ok(e && (e.mode & 7) === 0, 'other users still have access'), ok(e && (e.mode & 0o2000), 'set-GID bit is missing')); },
  sol: p => ['mkdir -p ' + p.dir, 'chgrp ' + p.group + ' ' + p.dir, 'chmod 2770 ' + p.dir] };

T.cron = { node: 'node1', w: 1, topic: 'Scheduled job with cron for a user',
  ai: { user: V.user }, gen: (a, P) => { const kind = pick(['every', 'daily']); return { shared: !!P.users, user: P.users ? P.users.u1 : (vok(V.user, a.user) ? a.user : pick(NAMES)), kind, every: pick([2, 3, 5, 10]), h: 10 + (Math.random() * 10 | 0), m: pick([5, 23, 30, 45]), msg: pick(['EX200 in progress', 'Lab audit check', 'RHCSA cron test']) }; },
  setup: (W, p) => { if (!p.shared) usr(N1(W), p.user); },
  text: p => 'Configure a cron job on node1 that runs ' + (p.kind === 'every' ? 'every ' + p.every + ' minutes' : 'daily at ' + String(p.h).padStart(2, '0') + ':' + String(p.m).padStart(2, '0')) + ' and executes:\n  logger "' + p.msg + '"\nas the user ' + p.user + '.',
  check: (W, p) => { const n = N1(W); const t = R.read(n, '/var/spool/cron/' + p.user) || ''; const es = t.split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#')).map(R.cronParse).filter(Boolean);
    const okE = es.find(e => /logger/.test(e.cmd) && e.cmd.includes(p.msg) && e.d.size === 31 && e.mo.size === 12 && e.w.size === 7 && (p.kind === 'every' ? e.h.size === 24 && [...e.mi].every(v => v % p.every === 0) && e.mi.size === Math.ceil(60 / p.every) : e.h.size === 1 && e.h.has(p.h) && e.mi.size === 1 && e.mi.has(p.m)));
    return all(ok(t, 'no crontab for ' + p.user), ok(okE, 'no entry with the right schedule and command'), ok(n.units.crond.active && n.units.crond.enabled, 'crond is not running')); },
  sol: p => ['crontab -e -u ' + p.user, (p.kind === 'every' ? '*/' + p.every + ' * * * *' : p.m + ' ' + p.h + ' * * *') + ' logger "' + p.msg + '"'] };

T.ntp = { node: 'node1', w: 1, topic: 'Time synchronization with chrony',
  gen: () => ({ srv: 'classroom.example.com' }),
  text: p => 'Configure node1 as an NTP client of ' + p.srv + '.',
  check: (W, p) => { const n = N1(W); const s = R.chronySrv(n); return all(ok(n.units.chronyd.enabled && n.units.chronyd.active, 'chronyd is not enabled and running'), ok(s.includes(p.srv) || s.includes('172.25.254.254'), p.srv + ' is not a configured source'), ok(R.reach(n, W.classroomIp, true), 'the time server is not reachable (network/DNS)')); },
  sol: p => ['vim /etc/chrony.conf   # server ' + p.srv + ' iburst', 'systemctl enable chronyd; systemctl restart chronyd', 'chronyc sources -v'] };

T.autofs = { node: 'node1', w: 2, topic: 'autofs: remote user home directories from NFS',
  gen: () => { const k = 1 + (Math.random() * 5 | 0); return { user: 'remoteuser' + k, uid: 1500 + k, base: pick(['/rhome', '/netdir', '/rhome']) }; },
  setup: (W, p) => { const n = N1(W); R.addUser(n, p.user, { uid: p.uid, home: p.base + '/' + p.user, pw: 'redhat' }); W.nfs[p.base] = 1; W.nfsDirs[p.base + '/' + p.user] = { uid: p.uid, gid: n.users[p.user].gid, mode: 0o700, files: { 'notes.txt': { c: 'remote home of ' + p.user + '\n', uid: p.uid, gid: n.users[p.user].gid, mode: 0o644 } } }; },
  text: (p, W) => 'Configure autofs to automount the home directory of the user ' + p.user + ' as follows:\n  - classroom.example.com (172.25.254.254) NFS-exports ' + p.base + ' to your system. This file system contains a pre-configured home directory for ' + p.user + '.\n  - The home directory of ' + p.user + ' is classroom.example.com:' + p.base + '/' + p.user + '.\n  - It must be automounted locally beneath ' + p.base + ' as ' + p.base + '/' + p.user + '.\n  - The home directory must be writable by its user.',
  check: (W, p) => { const n = N1(W); const mp = p.base + '/' + p.user; const u = n.units.autofs; if (u && u.active) R.autofsHit(n, mp + '/'); const m = n.mounts.find(x => x.dir === mp);
    return all(ok(n.pkgs.autofs, 'autofs is not installed'), ok(u && u.enabled, 'autofs is not enabled'), ok(u && u.active, 'autofs is not running after reboot'), ok(m, mp + ' is not automounted (check the master map and the map entry)'), ok(m && /\brw\b/.test(m.opts), 'the mount is not read-write'), ok(m && m.dev === 'classroom.example.com:' + p.base + '/' + p.user || (m && /:/.test(m.dev)), 'wrong NFS source')); },
  sol: p => ['dnf install -y autofs', 'echo "' + p.base + '  /etc/auto.' + p.base.slice(1) + '" > /etc/auto.master.d/' + p.base.slice(1) + '.autofs', 'echo "' + p.user + '  -rw,sync,fstype=nfs4  classroom.example.com:' + p.base + '/' + p.user + '" > /etc/auto.' + p.base.slice(1), 'systemctl enable --now autofs', 'su - ' + p.user + '   # or: ls ' + p.base + '/' + p.user] };

T.uid = { node: 'node1', w: 1, topic: 'User with a specific UID', ai: { user: V.user, pw: V.pw },
  gen: a => ({ user: vok(V.user, a.user) ? a.user : pick(['manalo', 'jsmith', 'operator1', 'backupusr']), uid: 2000 + (Math.random() * 6000 | 0), pw: vok(V.pw, a.pw) ? a.pw : pick(['flectrag', 'redhat321', 'Secret2024']) }),
  text: p => 'Create a user ' + p.user + ' on node1 with the user ID ' + p.uid + '. The password of this user is ' + p.pw + '.',
  check: (W, p) => { const u = N1(W).users[p.user]; return all(ok(u, 'user ' + p.user + ' does not exist'), ok(u && u.uid === p.uid, 'UID is ' + (u && u.uid) + ', not ' + p.uid), ok(u && u.pw === p.pw, 'wrong password')); },
  sol: p => ['useradd -u ' + p.uid + ' ' + p.user, 'echo ' + p.pw + ' | passwd --stdin ' + p.user] };

T.find = { node: 'node1', w: 1, topic: 'Locate files by owner and copy them', ai: { user: V.user },
  gen: a => ({ user: vok(V.user, a.user) ? a.user : pick(['jacques', 'harold', 'simone', 'rebecca']), dst: pick(['/root/findfiles', '/root/found', '/root/ownedfiles']) }),
  setup: (W, p) => { const n = N1(W); const U = usr(n, p.user); p.list = []; for (const f of ['/etc/' + p.user + '.conf', '/opt/.' + p.user + 'rc', '/var/tmp/report-' + p.user + '.txt', '/usr/share/doc/' + p.user + '-notes', '/srv/' + p.user + '.data', '/tmp/' + p.user + '.lock']) { R.mkdirp(n, R.dir(f)); R.mk(n, f, 'f', { uid: U.uid, gid: U.gid, c: 'owned by ' + p.user + '\n' }); p.list.push(R.base(f)); } },
  text: p => 'Find all files on node1 owned by the user ' + p.user + ' (files only, the home directory excluded) and copy them to the directory ' + p.dst + '.',
  check: (W, p) => { const n = N1(W); const e = n.fs[p.dst]; const have = e ? R.kids(n, p.dst) : []; const miss = p.list.filter(f => !have.includes(f)); return all(ok(e && e.t === 'd', p.dst + ' is not a directory'), ok(!miss.length, 'missing: ' + miss.join(', '))); },
  sol: p => ['mkdir -p ' + p.dst, 'find / -user ' + p.user + ' -type f -not -path "/home/*" -exec cp -a {} ' + p.dst + ' \\;'] };

T.grep = { node: 'node1', w: 1, topic: 'Search text with grep and save the result', ai: { word: V.word },
  gen: a => ({ word: vok(V.word, a.word) ? a.word : pick(['ich', 'ser', 'tor', 'ang', 'ine']), src: '/usr/share/dict/words', dst: pick(['/root/lines', '/root/wordlist', '/root/matches.txt']) }),
  setup: (W, p) => { const n = N1(W); const base = ['abandon', 'ability', 'anchor', 'angle', 'angry', 'archive', 'bitter', 'butcher', 'canister', 'chicken', 'cluster', 'conductor', 'creator', 'dangerous', 'directory', 'doctor', 'engine', 'fashion', 'fortune', 'gingerbread', 'imagine', 'kitchen', 'machine', 'mentor', 'monitor', 'ostrich', 'passenger', 'pitcher', 'rich', 'routine', 'sandwich', 'senior', 'server', 'service', 'stranger', 'switch', 'tutorial', 'twitch', 'vector', 'visitor', 'wine', 'whichever']; R.write(n, p.src, base.join('\n') + '\n'); p.want = base.filter(w => w.includes(p.word)); },
  text: p => 'Find all lines in ' + p.src + ' that contain the string "' + p.word + '". Copy all these lines, in their original order, to ' + p.dst + '. ' + p.dst + ' must not contain empty lines, and every line must be an exact copy of the original line.',
  check: (W, p) => { const t = R.read(N1(W), p.dst); return all(ok(t != null, p.dst + ' does not exist'), ok(t != null && t.replace(/\n$/, '').split('\n').join('|') === p.want.join('|'), 'content does not match the expected ' + p.want.length + ' lines')); },
  sol: p => ['grep ' + p.word + ' ' + p.src + ' > ' + p.dst] };

T.tar = { node: 'node1', w: 1, topic: 'Compressed archive with tar',
  gen: () => { const z = pick(['gzip', 'bzip2', 'xz']); return { z, src: '/usr/local', dst: '/root/backup.tar.' + { gzip: 'gz', bzip2: 'bz2', xz: 'xz' }[z] }; },
  setup: (W, p) => { const n = N1(W); R.write(n, '/usr/local/etc/app.conf', 'mode=prod\n'); R.write(n, '/usr/local/bin/backup.sh', '#!/bin/bash\necho backup\n', { mode: 0o755 }); R.write(n, '/usr/local/share/readme', 'local data\n'); },
  text: p => 'Create a tar archive named ' + p.dst + ' that contains ' + p.src + '. It must be compressed with ' + p.z + '.',
  check: (W, p) => { const e = N1(W).fs[p.dst]; const t = e && e.meta && e.meta.tar; return all(ok(t, p.dst + ' is not a tar archive'), ok(t && t.z === p.z, 'compression is ' + (t && t.z || 'none') + ', not ' + p.z), ok(t && t.srcs.includes(p.src) && Object.keys(t.files).some(k => k.startsWith('/usr/local/etc')), 'the archive does not contain ' + p.src)); },
  sol: p => ['tar -c' + { gzip: 'z', bzip2: 'j', xz: 'J' }[p.z] + 'f ' + p.dst + ' ' + p.src] };

T.container = { node: 'node1', w: 3, topic: 'Rootless container built from a Containerfile, run as a systemd user service with volumes',
  ai: { user: V.user, image: V.word, name: V.word },
  gen: a => ({ user: vok(V.user, a.user) ? a.user : pick(['athena', 'wallah', 'contsvc', 'appuser']), image: vok(V.word, a.image) ? a.image : pick(['monitor', 'pdfconv', 'process']), name: vok(V.word, a.name) ? a.name : pick(['ascii2pdf', 'converter', 'watcher']), src1: '/opt/files', dst1: '/opt/incoming', src2: '/opt/processed', dst2: '/opt/outgoing', upw: 'redhat' }),
  setup: (W, p) => { const n = N1(W); usr(n, p.user).pw = p.upw; W.http['/Containerfile'] = 'FROM registry.lab.example.com/ubi9/ubi:latest\nRUN dnf -y install python3 && dnf clean all\nCOPY . /opt\nCMD ["/usr/bin/python3", "-m", "http.server"]\n'; },
  text: (p, W) => 'Configure a container that runs as a systemd service on node1:\n  - Create a container image named ' + p.image + ' as the user ' + p.user + ' (password ' + p.upw + '), using the Containerfile at http://classroom.example.com/Containerfile.\n  - The registry ' + W.registry + ' requires login: user ' + W.regUser + ', password ' + W.regPw + '.\n  - As ' + p.user + ', run a container named ' + p.name + ' from the image ' + p.image + '.\n  - Map the host directory ' + p.src1 + ' to ' + p.dst1 + ' and ' + p.src2 + ' to ' + p.dst2 + ' in the container (create the host directories, owned by ' + p.user + ').\n  - Configure it as a systemd user service of ' + p.user + ' named container-' + p.name + ' that starts automatically at system boot, without manual intervention.',
  check: (W, p) => { const n = N1(W); const pp = (n.pod[p.user] || { ctrs: {}, images: {} }); const c = pp.ctrs[p.name]; const hasV = (s, d) => c && c.vols.some(v => v[0] === s && v[1] === d);
    return all(ok(n.pkgs['container-tools'] || n.pkgs.podman, 'container-tools is not installed'), ok(pp.images[p.image + ':latest'], 'image ' + p.image + ' was not built by ' + p.user), ok(n.linger[p.user], 'linger is not enabled for ' + p.user + ' (loginctl enable-linger)'), ok(c, 'container ' + p.name + ' does not exist for ' + p.user), ok(c && c.running, 'container ' + p.name + ' is not running after reboot'), ok(hasV(p.src1, p.dst1) && hasV(p.src2, p.dst2), 'volume mappings are wrong'), ok(n.fs[p.src1] && n.fs[p.src1].ctx === 'container_file_t', p.src1 + ' is not labeled for containers (:Z)')); },
  sol: p => ['ssh ' + p.user + '@localhost', 'wget http://classroom.example.com/Containerfile', 'podman login registry.lab.example.com', 'podman build -t ' + p.image + ' .', '# as root: mkdir ' + p.src1 + ' ' + p.src2 + '; chown ' + p.user + ': ' + p.src1 + ' ' + p.src2, 'podman run -d --name ' + p.name + ' -v ' + p.src1 + ':' + p.dst1 + ':Z -v ' + p.src2 + ':' + p.dst2 + ':Z ' + p.image, 'mkdir -p ~/.config/systemd/user && cd ~/.config/systemd/user', 'podman generate systemd --name ' + p.name + ' --files --new', 'systemctl --user daemon-reload && systemctl --user enable --now container-' + p.name, 'loginctl enable-linger ' + p.user] };

T.sudo = { node: 'node1', w: 1, topic: 'Privilege escalation with sudo', ai: { group: V.group },
  gen: a => ({ group: vok(V.group, a.group) ? a.group : pick(['admin', 'opsadm', 'helpdesk']) }),
  setup: (W, p) => { const n = N1(W); if (!n.groups[p.group]) R.addGroup(n, p.group, null); },
  text: p => 'Configure sudo on node1 so that members of the group ' + p.group + ' can run any command as root without being asked for a password.',
  check: (W, p) => { const n = N1(W); const r = R.sudoRules(n).find(x => x.who === '%' + p.group); return all(ok(r, 'no sudo rule for %' + p.group), ok(r && r.nopw, 'the rule still asks for a password')); },
  sol: p => ["echo '%" + p.group + " ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/" + p.group, 'visudo -c'] };

T.passage = { node: 'node1', w: 1, topic: 'Password aging defaults for new users',
  gen: () => ({ days: pick([20, 30, 45, 60, 90]) }),
  text: p => 'On node1, the passwords of all new users must expire after ' + p.days + ' days.',
  check: (W, p) => { const m = (R.read(N1(W), '/etc/login.defs') || '').match(/^\s*PASS_MAX_DAYS\s+(\d+)/m); return ok(m && +m[1] === p.days, 'PASS_MAX_DAYS is ' + (m ? m[1] : 'not set') + ', not ' + p.days); },
  sol: p => ['vim /etc/login.defs   # PASS_MAX_DAYS ' + p.days] };

T.acl = { node: 'node1', w: 1, needs: 'users', topic: 'File access control lists',
  gen: (a, P) => ({ shared: !!P.users, u1: P.users ? P.users.u1 : 'natasha', u2: P.users ? P.users.u2 : 'harry', dst: '/var/tmp/fstab' }),
  setup: (W, p) => { if (p.shared) return; const n = N1(W); usr(n, p.u1); usr(n, p.u2); },
  text: p => 'Copy the file /etc/fstab to ' + p.dst + ' on node1 and configure it so that:\n  - The file is owned by the user root and belongs to the group root.\n  - It is not executable by anyone.\n  - The user ' + p.u1 + ' can read and write it.\n  - The user ' + p.u2 + ' can neither read nor write it.\n  - All other users (current and future) can read it.',
  check: (W, p) => { const n = N1(W); const e = n.fs[p.dst]; const A = e && e.acl || {}; return all(ok(e, p.dst + ' does not exist'), ok(e && e.uid === 0 && e.gid === 0, 'owner/group is not root'), ok(e && !(e.mode & 0o111), 'the file is executable'), ok(A['u:' + p.u1] === 6, p.u1 + ' does not have rw-'), ok(A['u:' + p.u2] === 0, p.u2 + ' must have ---'), ok(e && (e.mode & 4), 'others cannot read'), ok(R.content(n, p.dst, e || {}) === R.read(n, '/etc/fstab') || (e && e.c), 'content is not a copy of /etc/fstab')); },
  sol: p => ['cp /etc/fstab ' + p.dst, 'setfacl -m u:' + p.u1 + ':rw- ' + p.dst, 'setfacl -m u:' + p.u2 + ':--- ' + p.dst, 'getfacl ' + p.dst] };

T.script = { node: 'node1', w: 1, topic: 'Shell script that finds and copies files',
  gen: () => ({ name: pick(['myfiles', 'findsize', 'collect']), lo: 30, hi: 50, dst: '/root/' + pick(['sized', 'medium', 'myfiles']) }),
  setup: (W, p) => { const n = N1(W); R.mkdirp(n, '/usr/share/lab'); const sz = [12, 31, 38, 44, 49, 52, 61, 35]; p.want = []; sz.forEach((k, i) => { const f = '/usr/share/lab/data' + i + '.bin'; R.mk(n, f, 'f', { c: '', size: k * 1024 - 100 }); if (k * 1024 - 100 > p.lo * 1024 && k * 1024 - 100 < p.hi * 1024) p.want.push('data' + i + '.bin'); }); },
  text: p => 'Create a script /usr/local/bin/' + p.name + ' on node1 that finds all files under /usr/share/lab that are larger than ' + p.lo + ' KiB and smaller than ' + p.hi + ' KiB and copies them to ' + p.dst + ' (the script creates the directory if needed). Run the script once.',
  check: (W, p) => { const n = N1(W); const f = n.fs['/usr/local/bin/' + p.name]; const have = n.fs[p.dst] ? R.kids(n, p.dst) : []; const miss = p.want.filter(x => !have.includes(x)); const extra = have.filter(x => !p.want.includes(x));
    return all(ok(f, 'the script does not exist'), ok(f && (f.mode & 0o100), 'the script is not executable'), ok(n.fs[p.dst], p.dst + ' does not exist (run the script)'), ok(!miss.length, 'missing files: ' + miss.join(', ')), ok(!extra.length, 'files outside the size range: ' + extra.join(', '))); },
  sol: p => ['vim /usr/local/bin/' + p.name, '#!/bin/bash\nmkdir -p ' + p.dst + '\nfind /usr/share/lab -type f -size +' + p.lo + 'k -size -' + p.hi + 'k -exec cp {} ' + p.dst + ' \\;', 'chmod +x /usr/local/bin/' + p.name, '/usr/local/bin/' + p.name] };

/* node2 */
T.rootpw = { node: 'node2', w: 2, topic: 'Reset the root password from the boot loader (rd.break)', ai: { pw: V.pw },
  gen: a => ({ pw: vok(V.pw, a.pw) ? a.pw : pick(['trootent', 'Redhat2026', 'rootpass9']) }),
  text: p => 'Set the root password of node2 to ' + p.pw + '. You do not know the current root password: use the console of node2 to get access. The system must boot normally and root must be able to log in with the new password.',
  check: (W, p) => { const n = N2(W); return all(ok(n.users.root.pw === p.pw, 'root password is not ' + p.pw), ok(!n.loginBroken, 'root cannot log in after reboot: /etc/shadow has a wrong SELinux label (touch /.autorelabel was missing)'), ok(n.boot !== 'emergency', 'node2 does not boot normally')); },
  sol: p => ['reboot node2 from its console, press e in GRUB, add rd.break to the linux line, Ctrl-x', 'mount -o remount,rw /sysroot', 'chroot /sysroot', 'echo ' + p.pw + ' | passwd --stdin root   (or: passwd)', 'touch /.autorelabel', 'exit; exit'] };

T.swap = { node: 'node2', w: 2, topic: 'Add a persistent swap partition',
  gen: () => ({ size: pick([256, 384, 512, 768]) }),
  text: p => 'Add a swap partition of ' + p.size + ' MiB on node2 (use the free space on /dev/vdb). The new swap must be activated automatically at boot. Do not remove or change the existing swap.',
  check: (W, p) => { const n = N2(W); const s = n.swaps.filter(d => /^\/dev\/vd[bc]\d+$/.test(d)).map(d => [d, R.devSize(n, d)]); const good = s.find(([, z]) => z >= p.size * 0.9 && z <= p.size * 1.1);
    return all(ok(n.boot !== 'emergency', 'node2 drops to emergency mode at boot (check /etc/fstab)'), ok(s.length, 'no new swap is active after reboot (fstab entry?)'), ok(good, 'the new swap is ' + (s[0] ? s[0][1] : 0) + ' MiB, not about ' + p.size + ' MiB'), ok(n.swaps.includes('/dev/mapper/rhel-swap'), 'the original swap is no longer active')); },
  sol: p => ['fdisk /dev/vdb   # n, p, 1, Enter, +' + p.size + 'M, t, 82, w', 'mkswap /dev/vdb1', 'echo "UUID=$(blkid -s UUID -o value /dev/vdb1) none swap defaults 0 0" >> /etc/fstab   (or write the UUID from blkid)', 'swapon -a; swapon --show'] };

T.lvm = { node: 'node2', w: 3, topic: 'LVM: volume group with a set extent size, logical volume, file system, persistent mount',
  ai: { vg: V.word, lv: V.word }, gen: a => ({ vg: vok(V.word, a.vg) ? a.vg : pick(['myvol', 'datavg', 'qagroup']), lv: vok(V.word, a.lv) ? a.lv : pick(['database', 'qa', 'records']), pe: pick([8, 16, 32]), le: pick([20, 40, 50, 60]), fs: pick(['ext3', 'ext4', 'xfs']), mnt: pick(['/mnt/database', '/mnt/qa', '/srv/records']) }),
  text: p => 'On node2, create a logical volume named ' + p.lv + ' that belongs to the volume group ' + p.vg + ', with these requirements:\n  - Logical volumes in ' + p.vg + ' have an extent size of ' + p.pe + ' MiB.\n  - ' + p.lv + ' has a size of ' + p.le + ' extents.\n  - Format it with the ' + p.fs + ' file system.\n  - It is mounted automatically under ' + p.mnt + ' at system boot.\nUse free space on /dev/vdb or /dev/vdc.',
  check: (W, p) => { const n = N2(W); const V_ = n.vgs[p.vg], L = n.lvs[p.vg + '/' + p.lv]; const d = '/dev/mapper/' + p.vg + '-' + p.lv; const m = n.mounts.find(x => x.dir === p.mnt);
    return all(ok(n.boot !== 'emergency', 'node2 drops to emergency mode at boot (check /etc/fstab)'), ok(V_, 'VG ' + p.vg + ' does not exist'), ok(V_ && V_.pe === p.pe, 'PE size is ' + (V_ && V_.pe) + ' MiB, not ' + p.pe), ok(L, 'LV ' + p.lv + ' does not exist'), ok(L && L.le === p.le, 'LV has ' + (L && L.le) + ' extents, not ' + p.le), ok(n.blk[d] && n.blk[d].fs === p.fs, 'file system is not ' + p.fs), ok(m && m.dev === d, p.mnt + ' is not mounted after reboot')); },
  sol: p => ['fdisk /dev/vdb   # new partition of about ' + (p.pe * p.le + 64) + 'M, type 8e', 'pvcreate /dev/vdb2', 'vgcreate -s ' + p.pe + 'M ' + p.vg + ' /dev/vdb2', 'lvcreate -l ' + p.le + ' -n ' + p.lv + ' ' + p.vg, 'mkfs.' + p.fs + ' /dev/' + p.vg + '/' + p.lv, 'mkdir -p ' + p.mnt, 'echo "/dev/' + p.vg + '/' + p.lv + ' ' + p.mnt + ' ' + p.fs + ' defaults 0 0" >> /etc/fstab', 'systemctl daemon-reload; mount -a'] };

T.resize = { node: 'node2', w: 2, topic: 'Resize a logical volume and its file system',
  gen: () => { const fs = pick(['xfs', 'ext4']); const cur = pick([160, 200, 240]); const lo = cur + pick([60, 80, 100]); return { vg: 'vg_app', lv: 'lv_app', fs, cur, lo, hi: lo + 50, mnt: '/app' }; },
  setup: (W, p) => { const n = N2(W); n.disks.vdc = { size: 2048, label: 'dos', parts: [{ n: 1, start: 1, end: 2048, type: '8e' }] }; n.pvs['/dev/vdc1'] = { vg: p.vg }; n.blk['/dev/vdc1'] = { fs: 'LVM2_member', uuid: R.uuid(), size: 2047 };
    n.vgs[p.vg] = { pe: 4, pvs: ['/dev/vdc1'] }; n.lvs[p.vg + '/' + p.lv] = { le: p.cur / 4 }; const d = '/dev/mapper/' + p.vg + '-' + p.lv; n.blk[d] = { fs: p.fs, uuid: R.uuid(), size: p.cur }; R.mkdirp(n, p.mnt); R.write(n, p.mnt + '/data.db', 'records\n');
    R.write(n, '/etc/fstab', R.read(n, '/etc/fstab') + '/dev/mapper/' + p.vg + '-' + p.lv + ' ' + p.mnt + ' ' + p.fs + ' defaults 0 0\n'); R.bootUp(n); },
  text: p => 'On node2, resize the logical volume ' + p.lv + ' (volume group ' + p.vg + ', mounted on ' + p.mnt + ') and its ' + p.fs + ' file system to a size between ' + p.lo + ' MiB and ' + p.hi + ' MiB. The data on it must stay available.',
  check: (W, p) => { const n = N2(W); const L = n.lvs[p.vg + '/' + p.lv]; const s = L ? L.le * n.vgs[p.vg].pe : 0; const b = n.blk['/dev/mapper/' + p.vg + '-' + p.lv];
    return all(ok(L, 'the LV is gone'), ok(s >= p.lo && s <= p.hi, 'LV size is ' + s + ' MiB, not between ' + p.lo + ' and ' + p.hi), ok(b && b.fs === p.fs && b.size === s, 'the file system was not grown to the LV size (' + (b && b.size) + ' MiB)'), ok(n.mounts.some(m => m.dir === p.mnt), p.mnt + ' is not mounted after reboot'), ok(n.fs[p.mnt + '/data.db'], 'the data on ' + p.mnt + ' is gone')); },
  sol: p => ['lvextend -r -L ' + (p.lo + 20) + 'M /dev/' + p.vg + '/' + p.lv, '# or: lvextend -L ' + (p.lo + 20) + 'M ...; ' + (p.fs === 'xfs' ? 'xfs_growfs ' + p.mnt : 'resize2fs /dev/' + p.vg + '/' + p.lv), 'df -h ' + p.mnt] };

T.tuned = { node: 'node2', w: 1, topic: 'Recommended tuned profile',
  gen: () => ({ rec: pick(['virtual-guest', 'throughput-performance']) }),
  setup: (W, p) => { const n = N2(W); n.tuned.rec = p.rec; n.tuned.active = 'balanced'; },
  text: () => 'Set the recommended tuned profile for node2 as its active profile.',
  check: (W, p) => { const n = N2(W); return all(ok(n.units.tuned.enabled && n.units.tuned.active, 'tuned is not running'), ok(n.tuned.active === p.rec, 'active profile is ' + n.tuned.active + ', recommended is ' + p.rec)); },
  sol: p => ['tuned-adm recommend', 'tuned-adm profile ' + p.rec, 'tuned-adm active'] };

R.RHCSA = { T, must: ['net', 'repo1', 'repo2', 'rootpw'], pool: ['web', 'users', 'collab', 'cron', 'ntp', 'autofs', 'uid', 'find', 'grep', 'tar', 'container', 'sudo', 'passage', 'acl', 'script', 'swap', 'lvm', 'resize', 'tuned'], order: ['net', 'repo1', 'web', 'users', 'collab', 'acl', 'cron', 'ntp', 'autofs', 'uid', 'sudo', 'passage', 'find', 'grep', 'tar', 'script', 'container', 'rootpw', 'repo2', 'swap', 'lvm', 'resize', 'tuned'] };

/* build one exam: ids (from the AI or random), AI values per id, then setup in task order */
R.buildRhcsa = (plan) => {
  plan = plan || {}; const vals = plan.vals || {}; const n0 = plan.n || 17;
  let ids = (plan.ids || []).filter(id => T[id]); for (const m of R.RHCSA.must) if (!ids.includes(m)) ids.push(m);
  const rest = shuffle(R.RHCSA.pool.filter(x => !ids.includes(x))); while (ids.length < n0 && rest.length) ids.push(rest.shift());
  for (const id of ids.slice()) if (T[id].needs && !ids.includes(T[id].needs)) ids.push(T[id].needs);
  ids = R.RHCSA.order.filter(x => ids.includes(x));
  const W = R.world({}); const P = {}; const tasks = [];
  // user names must not clash between tasks (cron and acl reuse the users task on purpose)
  const taken = new Set(); const names = p => ['user', 'u1', 'u2', 'u3'].map(k => p[k]).filter(Boolean);
  for (const id of ids) { const t = T[id]; let p = t.gen(vals[id] || {}, P);
    if (!p.shared) for (let k = 0; k < 6 && names(p).some(x => taken.has(x)); k++) p = t.gen({}, P);
    if (!p.shared) names(p).forEach(x => taken.add(x)); P[id] = p; }
  for (const id of ids) { const t = T[id]; if (t.setup) t.setup(W, P[id]); }
  Object.values(W.nodes).forEach(n => { if (n.name === 'node1') { R.bootUp(n); } });
  const wsum = ids.reduce((s, id) => s + T[id].w, 0); let left = 300;
  ids.forEach((id, i) => { const pts = i === ids.length - 1 ? left : Math.round(T[id].w * 300 / wsum); left -= pts; tasks.push({ id, node: T[id].node, pts, p: P[id], text: T[id].text(P[id], W) }); });
  return { exam: 'rhcsa', W, tasks, intro: plan.intro || '', pass: 210, total: 300, minutes: 150 };
};
// grade on a copy of the world after a clean reboot, so the live lab is left as it is
R.gradeRhcsa = (L) => {
  const W2 = R.cloneWorld(L.W); Object.values(W2.nodes).forEach(n => R.bootUp(n));
  const res = L.tasks.map(t => { const n = W2.nodes[t.node]; let r; if (n.boot === 'emergency') r = [false, t.node + ' does not boot: emergency mode (' + (n.bootErr || []).join('; ') + ')']; else { try { r = T[t.id].check(W2, t.p); } catch (e) { r = [false, 'check error: ' + e.message]; } } return { id: t.id, pts: t.pts, ok: r[0], why: r[1], sol: T[t.id].sol(t.p, W2) }; });
  const score = res.reduce((s, r) => s + (r.ok ? r.pts : 0), 0); return { res, score, pass: score >= L.pass };
};
R.cloneWorld = W => {
  const seen = new WeakMap();
  const cp = (v, key) => { if (key === 'world' || typeof v === 'function') return undefined; if (v === null || typeof v !== 'object') return v; if (seen.has(v)) return seen.get(v);
    const o = Array.isArray(v) ? [] : {}; seen.set(v, o); for (const k of Object.keys(v)) { if (k === 'world' || k === 'H' || k === 'pending') continue; const x = cp(v[k], k); if (x !== undefined) o[k] = x; } return o; };
  const W2 = cp(W); for (const n of Object.values(W2.nodes)) { n.world = W2; n.spec.world = W2; n.H = () => n.fs['/etc/hostname'] ? n.fs['/etc/hostname'].c.trim() || 'localhost' : 'localhost'; n.pending = null; }
  return W2;
};
R.rhcsaCatalog = () => R.RHCSA.pool.concat(R.RHCSA.must).map(id => ({ id, node: T[id].node, topic: T[id].topic, keys: Object.keys(T[id].ai || {}) }));
})();
