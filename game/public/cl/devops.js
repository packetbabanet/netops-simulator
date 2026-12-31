/* NetOps Cert Lab: DevOps hands-on lab (Docker, Compose, Git, Kubernetes, nginx, systemd) on the RHEL console engine.
   The DevOps engine (cl/dvo.js) keeps its state in node.dx; this file connects it to the RHEL shell (pipes,
   redirects, vim, reboot) and holds the task templates. Tasks follow public objectives of CKAD / Docker DCA /
   LFCS-style exams; they are original practice tasks, not exam content. Grading runs after a simulated reboot. */
(function () {
'use strict';
const R = window.RHEL, D = window.DVO; if (!R || !D) return;
const pick = a => a[Math.random() * a.length | 0];
const ok = (c, why) => c ? [true, ''] : [false, why];
const I = (a, b) => a + Math.floor(Math.random() * (b - a + 1));
const v = (val, re, def) => (val != null && re.test(String(val)) ? String(val) : def);

/* ---------- the RHEL shell drives the DevOps engine ---------- */
const H = (n, io) => ({ X: n.dx, read: p => R.read(n, p), write: (p, c) => { R.write(n, p, c); }, del: p => { delete n.fs[R.norm(p)]; },
  ls: d => n.fs[R.norm(d)] ? R.kids(n, d) : [], isDir: p => !!n.fs[R.norm(p)] && n.fs[R.norm(p)].t === 'd', cwd: () => n.cwd, root: () => R.isRoot(n), user: () => n.user,
  edit: io && io.edit ? o => io.edit(o) : null });
R.dvoH = H;
const C = R.C;
for (const c of ['docker', 'docker-compose', 'kubectl', 'git', 'glab', 'nginx', 'openssl', 'certbot']) {
  const old = C[c]; C[c] = (n, a, s, io) => { if (n.dx) { const r = D.run(H(n, io), [c].concat(a)); if (r != null) return r; } return old ? old(n, a, s, io) : R.E('bash: ' + c + ': command not found', 127); }; }
for (const c of ['systemctl', 'journalctl', 'df', 'du', 'truncate', 'rm', 'ss']) {
  const old = C[c]; if (!old) continue; C[c] = (n, a, s, io) => { if (n.dx) { const r = D.run(H(n, io), [c].concat(a)); if (r != null) { if (c === 'systemctl' && a[0] === 'daemon-reload') old(n, a, s, io); return r; } } return old(n, a, s, io); }; }
// name resolution on node1: /etc/hosts first, then the lab DNS server (records in X.labDns)
const resolve = (n, host) => { if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) return host; for (const l of (R.read(n, '/etc/hosts') || '').split('\n')) { const f = l.replace(/#.*/, '').trim().split(/\s+/); if (f.length > 1 && f.slice(1).includes(host)) return f[0]; }
  return (n.dx && n.dx.labDns && n.dx.labDns[host.toLowerCase().replace(/\.$/, '')]) || null; };
R.dvoResolve = resolve;
const remote = n => (host, port, path, https, o) => { const ip = resolve(n, host); if (!ip) return { dns: true }; if (ip === n.dx.ip || /^127\./.test(ip)) return D.http(n.dx, host, port, path, https, o) || { refused: true }; return { timeout: true }; };
{ const oc = C.curl; C.curl = (n, a, s, io) => { if (n.dx) { const r = D.run(H(n, io), ['curl'].concat(a), remote(n)); if (r != null) return r; } return oc(n, a, s, io); }; }
{ const og = C.getent; C.getent = (n, a, s, io) => { if (n.dx && a[0] === 'hosts' && a[1]) { const ip = resolve(n, a[1]); return ip ? (ip + '      ').slice(0, 16) + a[1] + '\n' : { out: '', err: '', code: 2 }; } return og ? og(n, a, s, io) : R.E('bash: getent: command not found', 127); }; }
C.host = C.nslookup = (n, a) => { const nm = a.filter(x => !x.startsWith('-')).pop(); if (!nm) return R.E('Usage: host <name>'); const ip = n.dx ? resolve(n, nm) : null;
  return ip ? nm + ' has address ' + ip + '\n' : R.E('Host ' + nm + ' not found: 3(NXDOMAIN)'); };
const ob = R.bootUp; R.bootUp = n => { const r = ob(n); if (n.dx && n.boot === 'up') D.boot(H(n)); return r; };

/* ---------- lab world ---------- */
const REG = 'registry.lab.example.com';
function lab(W) {
  const n = W.nodes.node1; if (n.dx) return n.dx; R.write(n, '/etc/hostname', 'node1.lab.example.com\n'); const X = n.dx = D.make({ host: 'node1', ip: '172.25.250.10', user: 'root', dns: '172.25.250.254' }); const h = H(n);
  X.names = ['node1', 'node1.lab.example.com'];
  X.labDns = { 'node1.lab.example.com': '172.25.250.10', 'node2.lab.example.com': '172.25.250.11', [REG]: '172.25.250.220', 'git.lab.example.com': '172.25.250.230', 'content.example.com': '172.25.254.254' };
  D.unit(X, 'docker', { kind: 'docker', desc: 'Docker Application Container Engine', en: true, on: true });
  D.unit(X, 'nginx', { kind: 'nginx', desc: 'The nginx HTTP and reverse proxy server', en: false, on: false }); X.ngx = { on: false, loaded: [] };
  h.write('/etc/nginx/nginx.conf', 'user nginx;\nworker_processes auto;\nerror_log /var/log/nginx/error.log;\npid /run/nginx.pid;\n\nevents {\n    worker_connections 1024;\n}\n\nhttp {\n    access_log /var/log/nginx/access.log;\n    include /etc/nginx/conf.d/*.conf;\n}\n');
  h.write('/var/log/nginx/error.log', ''); ['/etc/nginx/conf.d', '/etc/docker', '/etc/systemd/system', '/root/repos', '/opt'].forEach(d => R.mkdirp(n, d));
  D.img(X, 'nginx:1.27', { k: 'web', title: 'Welcome to nginx!', port: 80, mem: 16, ver: '1.27' }, false, { size: .19 });
  D.img(X, 'postgres:16-alpine', { k: 'db', port: 5432, need: ['POSTGRES_PASSWORD'], mem: 64 }, false, { size: .25 });
  D.img(X, 'redis:7', { k: 'cache', port: 6379, mem: 16 }, false, { size: .12 });
  D.k8s(X, { ip: '172.25.250.10', nodes: [['k8s-cp01', 'control-plane'], ['k8s-w01', '<none>'], ['k8s-w02', '<none>']] });
  return X; }
const XN = W => W.nodes.node1.dx; const HW = W => H(W.nodes.node1);
const get = (W, p) => R.read(W.nodes.node1, p);
const http = (W, host, port, path) => D.http(XN(W), host, port, path || '/', false, {}) || {};
const tipOf = (X, p) => { const G = X.git[p]; if (!G) return null; return G.commits.find(c => c.id === G.remoteIds[G.remoteIds.length - 1]); };

const T = {
dkrun: { node: 'node1', w: 3, topic: 'Docker: run a container with a port and a restart policy', ai: { name: 1, port: 1 },
  gen: (x) => ({ name: v(x.name, /^[a-z][a-z0-9]{2,11}$/, pick(['webfront', 'landing', 'promo', 'docs'])), port: +v(x.port, /^(80[89]\d|8[1-9]\d\d)$/, String(I(8081, 8099))) }),
  setup: (W) => { lab(W); },
  text: p => `Run a container named ${p.name} from the image nginx:1.27 in the background.\nPublish container port 80 on host port ${p.port}.\nThe container must come back automatically after a reboot (unless an administrator stopped it).`,
  check: (W, p) => { const c = D.ctr(XN(W), p.name); if (!c) return [false, 'no container named ' + p.name];
    if (D.full(c.image) !== 'nginx:1.27') return [false, 'image is ' + c.image]; if (c.restart !== 'unless-stopped') return [false, 'restart policy is ' + c.restart + ' (the task asks for unless-stopped)']; if (c.st !== 'running') return [false, 'container is not running after the reboot'];
    if (!(c.ports || []).some(x => x.h === p.port && x.c === 80)) return [false, 'host port ' + p.port + ' is not published to container port 80'];
    return ok(http(W, 'localhost', p.port).code === 200, 'http://localhost:' + p.port + ' does not answer'); },
  sol: p => [`docker run -d --name ${p.name} -p ${p.port}:80 --restart unless-stopped nginx:1.27`, `curl -I http://localhost:${p.port}`] },
dkenv: { node: 'node1', w: 3, topic: 'Docker: environment variables and memory limit', ai: { name: 1, env: 1 },
  gen: (x) => ({ name: v(x.name, /^[a-z][a-z0-9]{2,11}$/, pick(['orderapi', 'stockapi', 'payapi'])), env: v(x.env, /^[a-z]{3,10}$/, pick(['staging', 'prod', 'qa'])), port: I(18080, 18099), mem: pick([256, 384, 512]) }),
  setup: (W, p) => { const X = lab(W); D.img(X, REG + '/shop/api:2.1', { k: 'api', name: 'shop-api', port: 8080, need: ['APP_ENV', 'DB_HOST'], ext: [], mem: 200, ver: '2.1' }, false, { size: .3 }); },
  text: p => `Run a container named ${p.name} from ${REG}/shop/api:2.1 with:\n  - environment variables APP_ENV=${p.env} and DB_HOST=db.lab.example.com\n  - container port 8080 published on host port ${p.port}\n  - a memory limit of ${p.mem} MiB\n  - restart policy "always"\nCheck that http://localhost:${p.port}/healthz answers.`,
  check: (W, p) => { const c = D.ctr(XN(W), p.name); if (!c) return [false, 'no container named ' + p.name]; if (c.image !== REG + '/shop/api:2.1') return [false, 'wrong image ' + c.image];
    if ((c.env || {}).APP_ENV !== p.env || (c.env || {}).DB_HOST !== 'db.lab.example.com') return [false, 'environment is APP_ENV=' + (c.env || {}).APP_ENV + ' DB_HOST=' + (c.env || {}).DB_HOST];
    if (c.mem !== p.mem) return [false, 'memory limit is ' + (c.mem || 'unlimited') + ' MiB']; if (c.restart !== 'always') return [false, 'restart policy is ' + c.restart];
    if (c.st !== 'running') return [false, 'container is not running']; return ok(http(W, 'localhost', p.port, '/healthz').code === 200, '/healthz on port ' + p.port + ' does not answer'); },
  sol: p => [`docker run -d --name ${p.name} -e APP_ENV=${p.env} -e DB_HOST=db.lab.example.com -p ${p.port}:8080 -m ${p.mem}m --restart always ${REG}/shop/api:2.1`, `curl http://localhost:${p.port}/healthz`] },
cmpup: { node: 'node1', w: 5, topic: 'Docker Compose: a two-service project with an .env file', ai: { proj: 1, pw: 1 },
  gen: (x) => ({ proj: v(x.proj, /^[a-z][a-z0-9]{2,11}$/, pick(['blog', 'wiki', 'crm', 'helpdesk'])), pw: v(x.pw, /^[A-Za-z0-9]{6,16}$/, 'Pg' + I(1000, 9999) + pick(['xQ', 'mR', 'tZ'])), port: I(8101, 8199) }),
  setup: (W, p) => { lab(W); R.mkdirp(W.nodes.node1, '/root/' + p.proj); },
  text: p => `Create a Docker Compose project in /root/${p.proj} (file compose.yaml) with two services:\n  - web: image nginx:1.27, host port ${p.port} → container port 80, restart unless-stopped\n  - db: image postgres:16-alpine, restart unless-stopped, POSTGRES_PASSWORD=${p.pw}\nThe password must be kept in /root/${p.proj}/.env and must not appear in compose.yaml.\nStart the project in the background.`,
  check: (W, p) => { const X = XN(W); const cf = get(W, '/root/' + p.proj + '/compose.yaml') || get(W, '/root/' + p.proj + '/docker-compose.yml'); if (!cf) return [false, 'no compose.yaml in /root/' + p.proj];
    if (cf.includes(p.pw)) return [false, 'the password is written in compose.yaml']; if (!(get(W, '/root/' + p.proj + '/.env') || '').includes(p.pw)) return [false, '.env does not hold the password'];
    const w = X.ctrs.find(c => c.proj === p.proj && c.svc === 'web'), d = X.ctrs.find(c => c.proj === p.proj && c.svc === 'db');
    if (!w || !d) return [false, 'services web and db of project ' + p.proj + ' are not created (docker compose up -d)']; if (w.st !== 'running' || d.st !== 'running') return [false, 'web or db is not running after the reboot'];
    if ((d.env || {}).POSTGRES_PASSWORD !== p.pw) return [false, 'db does not get POSTGRES_PASSWORD']; if (w.restart !== 'unless-stopped' || d.restart !== 'unless-stopped') return [false, 'restart policy must be unless-stopped'];
    return ok(http(W, 'localhost', p.port).code === 200, 'web does not answer on port ' + p.port); },
  sol: p => [`mkdir -p /root/${p.proj} && cd /root/${p.proj}`, `echo "POSTGRES_PASSWORD=${p.pw}" > .env`, 'vim compose.yaml', 'services:', '  web:', '    image: nginx:1.27', '    restart: unless-stopped', '    ports:', `      - "${p.port}:80"`, '  db:', '    image: postgres:16-alpine', '    restart: unless-stopped', '    env_file: .env', 'docker compose up -d && docker compose ps'] },
cmpfix: { node: 'node1', w: 4, topic: 'Docker Compose: troubleshoot a failing service', ai: { app: 1 },
  gen: (x) => ({ app: v(x.app, /^[a-z][a-z0-9]{2,11}$/, pick(['tracker', 'notify', 'invoice'])), k: pick(['env', 'mem']), port: I(8201, 8299), key: 'K' + I(100000, 999999) }),
  setup: (W, p) => { const X = lab(W); const h = HW(W); const img = REG + '/tools/' + p.app + ':1.4';
    D.img(X, img, { k: 'api', name: p.app, port: 8080, need: ['API_KEY'], mem: 192, ver: '1.4' }, true, { size: .2 });
    h.write('/opt/' + p.app + '/compose.yaml', `services:\n  api:\n    image: ${img}\n    restart: unless-stopped\n    env_file: .env\n    ports:\n      - "${p.port}:8080"\n    mem_limit: ${p.k === 'mem' ? '64m' : '256m'}\n`);
    h.write('/opt/' + p.app + '/.env', 'LOG_LEVEL=info\n' + (p.k === 'env' ? '' : 'API_KEY=' + p.key + '\n'));
    h.write('/opt/' + p.app + '/README', p.app + ' 1.4\n- needs API_KEY (key for this server: ' + p.key + ')\n- memory: at least 192 MiB\n');
    D.compose(h, ['-f', '/opt/' + p.app + '/compose.yaml', 'up', '-d']); },
  text: p => `The Compose project in /opt/${p.app} does not work: the service api keeps failing.\nFind the cause and fix the project so that http://localhost:${p.port}/healthz answers.\nDo not change the image and keep the restart policy.`,
  check: (W, p) => { const c = XN(W).ctrs.find(x => x.proj === p.app && x.svc === 'api'); if (!c) return [false, 'the api container of the project is missing'];
    if (c.image !== REG + '/tools/' + p.app + ':1.4') return [false, 'the image was changed']; if (c.restart !== 'unless-stopped') return [false, 'restart policy changed to ' + c.restart];
    if (c.st !== 'running') return [false, 'api is not running (' + c.st + ', exit ' + c.code + ')']; return ok(http(W, 'localhost', p.port, '/healthz').code === 200, '/healthz does not answer'); },
  sol: p => [`cd /opt/${p.app} && docker compose ps && docker compose logs api`, p.k === 'env' ? `echo "API_KEY=${p.key}" >> .env   # the log says API_KEY is missing` : "sed -i 's/mem_limit: 64m/mem_limit: 256m/' compose.yaml   # exit 137, OOMKilled", 'docker compose up -d', `curl http://localhost:${p.port}/healthz`] },
prune: { node: 'node1', w: 3, topic: 'Docker: reclaim disk space and keep a rollback image', ai: {},
  gen: () => { const vs = ['2.2', '2.3', '2.4', '2.5', '2.6', '2.7']; const keep = pick(vs.slice(2)); return { keep, old: vs.filter(x => x !== keep) }; },
  setup: (W, p) => { const X = lab(W); p.old.concat(p.keep).forEach((x, i) => D.img(X, REG + '/batch/etl:' + x, { k: 'worker', ver: x }, true, { size: 2.6, age: (80 - i * 9) * 864e5 })); },
  text: p => `Docker on node1 uses too much disk space. Remove every ${REG}/batch/etl image except ${REG}/batch/etl:${p.keep}, which is kept for a rollback.\nImages that containers use must not be removed.`,
  check: (W, p) => { const X = XN(W); const left = p.old.filter(x => X.images[REG + '/batch/etl:' + x]); if (left.length) return [false, 'still present: etl:' + left.join(', etl:')];
    if (!X.images[REG + '/batch/etl:' + p.keep]) return [false, 'the rollback image etl:' + p.keep + ' was removed'];
    const miss = X.ctrs.filter(c => !X.images[c.image]).map(c => c.name); return ok(!miss.length, 'images of containers were removed: ' + miss.join(', ')); },
  sol: p => ['docker images ' + REG + '/batch/etl', 'docker rmi ' + p.old.map(x => REG + '/batch/etl:' + x).join(' '), 'docker system df'] },
dlogs: { node: 'node1', w: 3, topic: 'Docker daemon: log rotation in daemon.json', ai: {},
  gen: () => ({ sz: pick(['10m', '20m', '50m']), nf: pick([3, 4, 5]) }),
  setup: (W) => { lab(W); },
  text: p => `Configure the Docker daemon on node1 so that container logs use the json-file driver with at most ${p.nf} files of ${p.sz} each.\nThe setting must be active, and Docker must start normally after a reboot.`,
  check: (W, p) => { const X = XN(W); if (!X.units.docker.on) return [false, 'docker does not start: check /etc/docker/daemon.json (journalctl -u docker)'];
    let j = {}; try { j = JSON.parse(X.daemon.snap || '{}') || {}; } catch (e) { return [false, 'daemon.json is not valid JSON']; }
    const o = j['log-opts'] || {}; if (j['log-driver'] && j['log-driver'] !== 'json-file') return [false, 'log-driver is ' + j['log-driver']];
    return ok(o['max-size'] === p.sz && String(o['max-file']) === String(p.nf), 'log-opts are ' + JSON.stringify(o)); },
  sol: p => [`echo '{ "log-driver": "json-file", "log-opts": { "max-size": "${p.sz}", "max-file": "${p.nf}" } }' > /etc/docker/daemon.json`, 'systemctl restart docker', "docker info | grep -i 'logging driver'"] },
gitcm: { node: 'node1', w: 3, topic: 'Git: change, commit and push', ai: { repo: 1 },
  gen: (x) => ({ repo: v(x.repo, /^[a-z][a-z0-9-]{2,11}$/, pick(['webcfg', 'appconf', 'infra'])), key: pick(['replicas', 'workers', 'timeout']), val: String(I(4, 9)), msg: pick(['Raise capacity for the campaign', 'Tune the worker pool', 'Adjust the request timeout']) }),
  setup: (W, p) => { const X = lab(W); const h = HW(W); D.repo(h, '/root/repos/' + p.repo, { remote: 'git@git.lab.example.com:ops/' + p.repo + '.git', prot: true,
    commits: [{ msg: 'Initial config', files: { 'config/app.yaml': 'name: shop\nreplicas: 2\nworkers: 2\ntimeout: 3\n', 'README.md': '# ' + p.repo + '\n' }, age: 30 * 864e5 }, { msg: 'Add log level', files: { 'config/app.yaml': 'name: shop\nreplicas: 2\nworkers: 2\ntimeout: 3\nlog_level: info\n' }, age: 5 * 864e5 }] }); X.git['/root/repos/' + p.repo].orig = X.git['/root/repos/' + p.repo].commits.map(c => c.id); },
  text: p => `In the Git repository /root/repos/${p.repo}, set ${p.key} to ${p.val} in config/app.yaml.\nCommit only this change with the message "${p.msg}" and push it to origin (branch main).`,
  check: (W, p) => { const X = XN(W); const G = X.git['/root/repos/' + p.repo]; const t = tipOf(X, '/root/repos/' + p.repo); if (!G.orig.every((id, i) => G.remoteIds[i] === id)) return [false, 'the published history was rewritten'];
    if (t.id === G.orig[G.orig.length - 1]) return [false, 'nothing was pushed']; let y = {}; try { y = window.ANS.yaml(t.tree['config/app.yaml'] || ''); } catch (e) { return [false, 'config/app.yaml is not valid YAML']; }
    if (String(y[p.key]) !== p.val) return [false, p.key + ' on origin/main is ' + y[p.key]]; if (t.msg.split('\n')[0] !== p.msg) return [false, 'commit message is "' + t.msg.split('\n')[0] + '"'];
    return ok(y.log_level === 'info' && y.name === 'shop', 'other settings were changed'); },
  sol: p => [`cd /root/repos/${p.repo}`, `sed -i 's/^${p.key}: .*/${p.key}: ${p.val}/' config/app.yaml`, 'git diff', `git commit -am "${p.msg}"`, 'git push', 'git log --oneline -3'] },
revert: { node: 'node1', w: 4, topic: 'Git: undo a published commit with revert', ai: { repo: 1 },
  gen: (x) => ({ repo: v(x.repo, /^[a-z][a-z0-9-]{2,11}$/, pick(['payments', 'edge', 'portal'])), bad: pick(['Enable debug mode in production', 'Switch upstream to the test cluster']) }),
  setup: (W, p) => { const X = lab(W); const h = HW(W); const f0 = 'upstream: prod.lab.example.com\ndebug: false\nport: 8443\n';
    const f1 = p.bad.startsWith('Enable') ? f0.replace('debug: false', 'debug: true') : f0.replace('prod.lab', 'test.lab');
    D.repo(h, '/root/repos/' + p.repo, { remote: 'git@git.lab.example.com:ops/' + p.repo + '.git', prot: true, commits: [{ msg: 'Initial settings', files: { 'settings.yaml': f0, 'CHANGELOG.md': '# Changelog\n' }, age: 40 * 864e5 },
      { msg: p.bad, files: { 'settings.yaml': f1 }, age: 3 * 864e5 }, { msg: 'Document the release', files: { 'CHANGELOG.md': '# Changelog\n\n- 1.4: release notes\n' }, age: 2 * 864e5 }] });
    const G = X.git['/root/repos/' + p.repo]; G.orig = G.commits.map(c => c.id); G.bad = G.commits[1].id; },
  text: p => `In /root/repos/${p.repo}, the published commit "${p.bad}" broke production.\nUndo only that commit without rewriting the published history (main is protected), and push the result.`,
  check: (W, p) => { const X = XN(W); const G = X.git['/root/repos/' + p.repo]; const t = tipOf(X, '/root/repos/' + p.repo); if (!G.orig.every((id, i) => G.remoteIds[i] === id)) return [false, 'the published history was rewritten'];
    if (!G.commits.some(c => c.reverts === G.bad && G.remoteIds.includes(c.id))) return [false, 'no pushed revert commit of "' + p.bad + '"'];
    if (t.tree['settings.yaml'] !== 'upstream: prod.lab.example.com\ndebug: false\nport: 8443\n') return [false, 'settings.yaml on origin/main is not back to the previous state'];
    return ok(/1\.4: release notes/.test(t.tree['CHANGELOG.md'] || ''), 'the later commit "Document the release" was lost'); },
  sol: p => [`cd /root/repos/${p.repo}`, 'git log --oneline', 'git revert <id of "' + p.bad + '">   # e.g. git revert HEAD~1', 'git push'] },
kdep: { node: 'node1', w: 5, topic: 'Kubernetes: namespace, Deployment and NodePort Service', ai: { ns: 1, name: 1 },
  gen: (x) => ({ ns: v(x.ns, /^[a-z][a-z0-9-]{2,11}$/, pick(['blue', 'team-a', 'marketing'])), name: v(x.name, /^[a-z][a-z0-9-]{2,11}$/, pick(['frontend', 'webapp', 'portal'])), rep: pick([2, 3, 4]), ver: pick(['1.3', '1.4', '1.5']) }),
  setup: (W, p) => { const X = lab(W); D.img(X, REG + '/web/storefront:' + p.ver, { k: 'web', title: 'Storefront', port: 8080, ver: p.ver }); },
  text: p => `Create the namespace ${p.ns}. In it, create a Deployment named ${p.name} with ${p.rep} replicas of the image ${REG}/web/storefront:${p.ver} (container port 8080).\nExpose it with a Service named ${p.name} of type NodePort, port 80 → targetPort 8080.\nAll replicas must be ready and the Service must have endpoints.`,
  check: (W, p) => { const X = XN(W); const d = X.k8s.deps[p.ns + '/' + p.name]; if (!d) return [false, 'no Deployment ' + p.ns + '/' + p.name]; if (d.tpl.image !== REG + '/web/storefront:' + p.ver) return [false, 'image is ' + d.tpl.image];
    if (d.replicas !== p.rep) return [false, 'replicas: ' + d.replicas]; const P = D.pods(X, p.ns).filter(x => x.d === d); if (P.filter(x => x.ready).length !== p.rep) return [false, 'not all replicas are ready'];
    const s = X.k8s.svcs[p.ns + '/' + p.name]; if (!s) return [false, 'no Service ' + p.name]; if (s.type !== 'NodePort' || s.port !== 80 || s.tport !== 8080) return [false, 'Service is ' + s.type + ' ' + s.port + '→' + s.tport];
    return ok(D.endpoints(X, p.ns, p.name).length === p.rep, 'the Service has ' + D.endpoints(X, p.ns, p.name).length + ' endpoints'); },
  sol: p => [`kubectl create namespace ${p.ns}`, `kubectl create deployment ${p.name} --image=${REG}/web/storefront:${p.ver} --replicas=${p.rep} --port=8080 -n ${p.ns}`, `kubectl expose deployment ${p.name} --port=80 --target-port=8080 --type=NodePort -n ${p.ns}`, `kubectl get deploy,svc,ep -n ${p.ns}`] },
kroll: { node: 'node1', w: 4, topic: 'Kubernetes: rolling update, scale and change-cause', ai: {},
  gen: () => ({ v1: '3.1.0', v2: pick(['3.2.0', '3.2.1', '3.3.0']), rep: pick([3, 4, 5]), cause: 'CHG' + I(10000, 99999) }),
  setup: (W, p) => { const X = lab(W); for (const x of [p.v1, p.v2]) D.img(X, REG + '/shop/orders:' + x, { k: 'api', name: 'orders', port: 8080, ver: x }); X.k8s.ns.shop = 1;
    D.dep(X, { ns: 'shop', name: 'orders', image: REG + '/shop/orders:' + p.v1, replicas: 2, cause: 'initial release', age: 20 * 864e5, lastAge: 20 * 864e5 }); D.ksvc(X, { ns: 'shop', name: 'orders', port: 80, tport: 8080 }); },
  text: p => `Update the Deployment orders in namespace shop to the image ${REG}/shop/orders:${p.v2} and scale it to ${p.rep} replicas.\nRecord "${p.cause}" as the change cause of the new revision. The rollout must complete.`,
  check: (W, p) => { const X = XN(W); const d = X.k8s.deps['shop/orders']; if (!d) return [false, 'the Deployment was deleted']; if (d.tpl.image !== REG + '/shop/orders:' + p.v2) return [false, 'image is ' + d.tpl.image];
    if (d.replicas !== p.rep) return [false, 'replicas: ' + d.replicas]; const P = D.pods(X, 'shop').filter(x => x.d === d); if (P.length !== p.rep || !P.every(x => x.ready && x.r.tpl.image === d.tpl.image)) return [false, 'the rollout is not complete'];
    const c = d.rs.reduce((a, b) => b.rev > a.rev ? b : a); return ok(String(c.cause || '').includes(p.cause), 'change cause of the current revision: ' + (c.cause || '<none>')); },
  sol: p => [`kubectl set image deploy/orders orders=${REG}/shop/orders:${p.v2} -n shop`, `kubectl scale deploy/orders --replicas=${p.rep} -n shop`, `kubectl annotate deploy/orders kubernetes.io/change-cause="${p.cause}" --overwrite -n shop`, 'kubectl rollout status deploy/orders -n shop', 'kubectl rollout history deploy/orders -n shop'] },
kfix: { node: 'node1', w: 4, topic: 'Kubernetes: troubleshoot a Service without endpoints', ai: {},
  gen: () => ({ k: pick(['sel', 'tp', 'tag']), np: I(30100, 30199), ver: pick(['2.0.4', '2.1.0']) }),
  setup: (W, p) => { const X = lab(W); const img = REG + '/shop/catalog:'; D.img(X, img + p.ver, { k: 'api', name: 'catalog', port: 8080, ver: p.ver }); X.k8s.ns.store = 1;
    const d = D.dep(X, { ns: 'store', name: 'catalog', image: p.k === 'tag' ? img + 'v' + p.ver : img + p.ver, replicas: 3, cause: 'release ' + p.ver, age: 9 * 864e5, lastAge: 3600e3 }); d.recreate = true; D.settle(X, d);
    D.ksvc(X, { ns: 'store', name: 'catalog', type: 'NodePort', port: 80, tport: p.k === 'tp' ? 80 : 8080, nport: p.np, sel: p.k === 'sel' ? { app: 'catalog-v2' } : { app: 'catalog' } }); X.k8s.fixAt = d.at; },
  text: p => `The application catalog in namespace store does not answer: curl http://node1:${p.np}/ fails.\nFix it without deleting the Deployment or the Service. The approved image version is ${p.ver}; 3 replicas.`,
  check: (W, p) => { const X = XN(W); const d = X.k8s.deps['store/catalog'], s = X.k8s.svcs['store/catalog']; if (!d || !s) return [false, 'the Deployment or Service was deleted']; if (d.at !== X.k8s.fixAt) return [false, 'the Deployment was recreated'];
    if (d.tpl.image !== REG + '/shop/catalog:' + p.ver) return [false, 'image is ' + d.tpl.image]; if (D.endpoints(X, 'store', 'catalog').length !== 3) return [false, 'the Service has ' + D.endpoints(X, 'store', 'catalog').length + ' endpoints'];
    return ok(http(W, 'localhost', p.np).code === 200, 'NodePort ' + p.np + ' does not answer'); },
  sol: p => ['kubectl get pods,svc,ep -n store', 'kubectl describe svc catalog -n store', p.k === 'sel' ? `kubectl patch svc catalog -n store -p '{"spec":{"selector":{"app":"catalog"}}}'` : p.k === 'tp' ? `kubectl patch svc catalog -n store -p '{"spec":{"ports":[{"port":80,"targetPort":8080}]}}'` : `kubectl set image deploy/catalog catalog=${REG}/shop/catalog:${p.ver} -n store`, `curl http://localhost:${p.np}/`] },
proxy: { node: 'node1', w: 4, topic: 'nginx: reverse proxy to a container', ai: { host: 1 },
  gen: (x) => ({ host: v(x.host, /^[a-z][a-z0-9-]{2,11}$/, pick(['shop', 'status', 'app'])), port: I(9001, 9099) }),
  setup: (W, p) => { const X = lab(W); X.labDns[p.host + '.lab.example.com'] = '172.25.250.10'; D.img(X, REG + '/web/shopweb:5.0', { k: 'web', title: 'Shopweb', port: 8080, ver: '5.0' }, true); D.newCtr(X, { name: 'shopweb', image: REG + '/web/shopweb:5.0', ports: [{ h: p.port, c: 8080 }], restart: 'always', age: 864e5 }); },
  text: p => `A web application runs in the container shopweb, published on host port ${p.port}.\nConfigure nginx on node1 as a reverse proxy: requests for http://${p.host}.lab.example.com/ must be forwarded to the application.\nPut the configuration in /etc/nginx/conf.d/${p.host}.conf. nginx must start at boot.`,
  check: (W, p) => { const X = XN(W); if (!get(W, '/etc/nginx/conf.d/' + p.host + '.conf')) return [false, 'no /etc/nginx/conf.d/' + p.host + '.conf']; const t = D.ngTest(HW(W)); if (t.err) return [false, 'nginx -t: ' + t.err];
    if (!X.units.nginx.en) return [false, 'nginx is not enabled']; if (!X.units.nginx.on) return [false, 'nginx does not run after the reboot'];
    const r = D.http(X, p.host + '.lab.example.com', 80, '/', false, {}); return ok(r.code === 200 && /Shopweb/.test(r.body || ''), 'http://' + p.host + '.lab.example.com/ returns ' + (r.code || 'no answer')); },
  sol: p => [`vim /etc/nginx/conf.d/${p.host}.conf`, 'server {', '    listen 80;', `    server_name ${p.host}.lab.example.com;`, '    location / {', `        proxy_pass http://127.0.0.1:${p.port};`, '        proxy_set_header Host $host;', '    }', '}', 'nginx -t && systemctl enable --now nginx', `curl -H 'Host: ${p.host}.lab.example.com' http://localhost/`] },
unit: { node: 'node1', w: 4, topic: 'systemd: a service unit for an application', ai: { svc: 1 },
  gen: (x) => ({ svc: v(x.svc, /^[a-z][a-z0-9]{2,11}$/, pick(['reportd', 'ingest', 'metricsd'])), port: I(7001, 7099) }),
  setup: (W, p) => { const X = lab(W); const h = HW(W); const bin = '/opt/' + p.svc + '/bin/' + p.svc; R.write(W.nodes.node1, bin, '(ELF 64-bit LSB executable, x86-64)\n', { mode: 0o755 });
    h.write('/opt/' + p.svc + '/README', p.svc + ' — usage: ' + bin + ' --port <port>\n');
    D.unit(X, p.svc, { kind: 'app', desc: p.svc, file: '/etc/systemd/system/' + p.svc + '.service', en: false, app: { ver: '1.0' } }); },
  text: p => `The program /opt/${p.svc}/bin/${p.svc} must run as the systemd service ${p.svc}.service, listening on port ${p.port} (option --port ${p.port}).\nIt must restart on failure, start at boot, and be running now.`,
  check: (W, p) => { const X = XN(W); const f = get(W, '/etc/systemd/system/' + p.svc + '.service'); if (!f) return [false, 'no /etc/systemd/system/' + p.svc + '.service'];
    if (!/^\s*Restart\s*=\s*(on-failure|always)/m.test(f)) return [false, 'Restart=on-failure is missing']; const u = X.units[p.svc]; if (!u.en) return [false, p.svc + ' is not enabled'];
    if (!u.on) return [false, p.svc + ' does not run after the reboot']; return ok(http(W, 'localhost', p.port, '/health').code === 200, 'nothing answers on port ' + p.port); },
  sol: p => [`vim /etc/systemd/system/${p.svc}.service`, '[Unit]', `Description=${p.svc}`, 'After=network-online.target', '', '[Service]', `ExecStart=/opt/${p.svc}/bin/${p.svc} --port ${p.port}`, 'Restart=on-failure', '', '[Install]', 'WantedBy=multi-user.target', 'systemctl daemon-reload && systemctl enable --now ' + p.svc, `curl http://localhost:${p.port}/health`] }
};
R.DEVOPS = { T, must: ['dkrun', 'cmpup', 'kdep', 'revert'], pool: ['dkenv', 'cmpfix', 'prune', 'dlogs', 'gitcm', 'kroll', 'kfix', 'proxy', 'unit'],
  order: ['dkrun', 'dkenv', 'cmpup', 'cmpfix', 'prune', 'dlogs', 'gitcm', 'revert', 'kdep', 'kroll', 'kfix', 'proxy', 'unit'] };
R.buildDevops = (plan) => {
  plan = plan || {}; const vals = plan.vals || {}; const n0 = Math.min(13, Math.max(10, plan.n || 13));
  let ids = (plan.ids || []).filter(id => T[id]); for (const m of R.DEVOPS.must) if (!ids.includes(m)) ids.push(m);
  const rest = R.DEVOPS.pool.filter(x => !ids.includes(x)).sort(() => Math.random() - .5); while (ids.length < n0 && rest.length) ids.push(rest.shift());
  ids = R.DEVOPS.order.filter(x => ids.includes(x));
  const W = R.world({}); lab(W); const P = {}; const tasks = []; const used = new Set();
  for (const id of ids) { let p = T[id].gen(vals[id] || {}); const key = p.name || p.proj || p.app || p.repo || p.svc || p.host; for (let k = 0; k < 6 && key && used.has(p.name || p.proj || p.app || p.repo || p.svc || p.host); k++) p = T[id].gen({}); used.add(p.name || p.proj || p.app || p.repo || p.svc || p.host); P[id] = p; }
  // published ports must not collide between tasks
  const ports = new Set(); for (const id of ids) { const p = P[id]; if (p.port) { while (ports.has(p.port)) p.port++; ports.add(p.port); } }
  for (const id of ids) T[id].setup(W, P[id]);
  R.bootUp(W.nodes.node1);
  const wsum = ids.reduce((s, id) => s + T[id].w, 0); let left = 300;
  ids.forEach((id, i) => { const pts = i === ids.length - 1 ? left : Math.round(T[id].w * 300 / wsum); left -= pts; tasks.push({ id, node: 'node1', pts, p: P[id], text: T[id].text(P[id], W) }); });
  return { exam: 'devops', W, tasks, intro: plan.intro || '', pass: 210, total: 300, minutes: 120 };
};
R.gradeDevops = (L) => {
  const W2 = R.cloneWorld(L.W); R.bootUp(W2.nodes.node1);
  const res = L.tasks.map(t => { let r; try { r = T[t.id].check(W2, t.p); } catch (e) { r = [false, 'check error: ' + e.message]; } return { id: t.id, pts: t.pts, ok: r[0], why: r[1], sol: T[t.id].sol(t.p, W2) }; });
  const score = res.reduce((s, r) => s + (r.ok ? r.pts : 0), 0); return { res, score, pass: score >= L.pass };
};
R.devopsEnv = () => `node1.lab.example.com  172.25.250.10   root password: redhat (console)
Docker Engine 27 + docker compose · git · kubectl (cluster "lab": k8s-cp01, k8s-w01, k8s-w02) · nginx · systemd
registry: ${REG} (no login needed) · git server: git.lab.example.com
NodePorts of the cluster answer on node1 (curl http://localhost:<nodePort>/)`;
})();
