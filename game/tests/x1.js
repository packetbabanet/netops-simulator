/* NetOps X1 self-test runner (runs inside the game page on localhost; driven by selftest.mjs).
   For every generated family and variant:
   1. the ticket starts unsolved;
   2. every reference fix solves it (and the devices it changed are recorded);
   3. every known-bad fix is rejected;
   4. security tickets: reference + a generic insecure extra (permit ip any any on the ACLs in use,
      iptables flush) is reported if it is still accepted;
   5. tickets with a scope: reference + a change on an out-of-scope device must be rejected;
   6. text: no Azerbaijani left in en/ru, ru has Cyrillic in title/story/note. */
(function () {
'use strict';
const AZCH = /[əğışçöüƏĞİŞÇÖÜ]/, AZW = /(^|[\s(«"'])(yoxdur|deyil|sonra|edin|edilib|olunub|yenidən|işləyir|bağlıdır)(?=$|[\s.,:;)»"'!?])/i, CYR = /[а-яё]/i;
const SECTAG = /security|firewall|acl|iptables|hardening|waf|nac|port security|incident|insident|təhlükəsizlik|безопас/i;
const A = ['en', 'conf t'], Z = ['end', 'wr'];
const dot = n => [24, 16, 8, 0].map(s => (n >>> s) & 255).join('.');
const VERIFY = {
  t1: (p, ip, pcs) => pcs.map(x => [x, ['ip dhcp']]),
  t3: (p, ip) => [['U1', ['curl ' + ip('WEB')]], ['WEB', ['systemctl status nginx']]],
  t4: (p, ip, pcs) => pcs.map(x => [x, ['ip dhcp', 'curl ' + ip('ERP')]]),
  t5: (p, ip, pcs) => pcs.map(x => [x, ['ip dhcp']]),
  t6: (p, ip) => [['P1', ['curl ' + ip('ERP')]]],
  t7: () => [['R1', ['en', 'show ip ospf neighbor', 'show ip route']]],
  t8: (p, ip) => [['MON', ['ping -c 2 ' + ip('SB'), 'curl ' + ip('SB')]]],
  f1: p => [['CL', ['curl ' + p.pub + '.10:' + p.port]]],
  lx2: p => [['SRV', ['id ' + p.newu, 'passwd -S ' + p.oldu, 'getent passwd ' + p.oldu]]],
  lx4: (p, ip) => [['U1', ['curl https://' + ip('WEB')]], ['WEB', ['systemctl status nginx']]],
  wn1: () => [['WEB', ['Get-Service W3SVC']]],
  wn4: () => [['FS', ['Get-Service LanmanServer']]],
  se3: p => [['SRV', ['passwd -S ' + p.acct, 'iptables -L INPUT -n']]],
  nt2: () => [['P1', ['ping 8.8.8.8']]],
  kx2: () => [['APP', ['kubectl rollout status deploy/billing-api -n billing', 'kubectl get hpa billing-api -n billing']]],
  kx1: (p, ip) => [['APP', ['kubectl get pods -n shop', 'kubectl exec deploy/orders-api -n shop -- nc -zv orders-db 5432']], ['U1', ['curl http://' + ip('APP') + ':' + p.np + '/']]],
  dv1: (p, ip) => [['APP', ['docker compose ps']], ['U1', ['curl http://' + ip('APP') + ':8080/healthz']]]
};

function casesFor(fam, p, seed) {
  const C = {};
  const add = (k, o) => { const c = C[k] = C[k] || { refs: [], bad: {} }; if (o.ref) c.refs.push(o.ref); (o.alt || []).forEach(a => c.refs.push(a)); Object.assign(c.bad, o.bad || {}); };
  const W = window;
  if (W.TSG && W.TSG[fam]) Object.entries(W.TSG[fam](p)).forEach(([k, s]) => add(k, { ref: s }));
  if (W.TSB && W.TSB[fam]) add('_', { ref: W.TSB[fam](p) });
  if (W.TNEG && W.TNEG[fam]) Object.entries(W.TNEG[fam](p)).forEach(([k, c]) => { (c.good || []).forEach(g => add(k, { ref: g })); add(k, { bad: c.bad }); });
  if (W.TDV && W.TDV[fam]) { const V = W.TDV[fam](p), B = W.TDW && W.TDW[fam] ? W.TDW[fam](p) : {}; Object.keys(V).forEach(k => add(k, { ref: V[k], bad: B[k] ? { wrong: B[k] } : {} })); }
  if (W.X1N && W.X1N[fam]) Object.entries(W.X1N[fam](p, seed)).forEach(([k, c]) => add(k, c));
  return C;
}

window.__X1 = async function (opt) {
  opt = opt || {};
  const N = window.__nx, seeds = opt.seeds || [1], only = opt.fams || null;
  const R = { lang: LANG, n: 0, pass: 0, fail: [], warn: [], missing: [], changed: {}, fams: 0 };
  const ev = m => (m.objs || []).map(o => { try { return !!o[1](); } catch (e) { return 'E:' + e.message; } });
  const solved = r => r.length > 0 && r.every(x => x === true);
  const fmt = r => r.map(x => x === true ? 1 : x === false ? 0 : x).join('');
  const dhcp = m => m.devs.filter(d => d[1] === 'pc').forEach(d => { try { N.run(d[0], ['ip dhcp']); } catch (e) { } });
  async function apply(sol, ctx) {
    for (const st of sol) {
      if (Array.isArray(st)) N.run(st[0], st[1]);
      else if (st.fn) await st.fn(N, ctx);
      else if (st.pylab != null) await window.PYUI.lab(st.pylab);
      else if (st.py != null) { const r = await window.PYUI.run(st.py, ctx.m.py.tests); const M = window.__pyM; M.py = M.py || {}; M.py.res = (r.res || []).map(x => !!x[1]); }
    }
  }
  /* NetWatch tickets are graded on alerts that must stay clear for a few sim-minutes: advance the clock */
  async function settle(m) { if (m.nw) { await N.nw(); NW.tick(NW.STABLE + 1); } }
  async function play(ctx, sols) {
    N.load(ctx.i, ctx.vi);
    for (const s of sols) { try { await apply(s, ctx); } catch (e) { return ['E:' + e.message]; } }
    await settle(ctx.m);
    const v = ctx.m.vars && ctx.m.vars[ctx.vi]; if (v && v.rca) N.rca(v.rca);
    let r = ev(ctx.m); if (!solved(r) && sols.length) { dhcp(ctx.m); r = ev(ctx.m); }
    return r;
  }
  const check = (tag, cond, msg, list) => { R.n++; if (cond) R.pass++; else (list || R.fail).push(tag + ': ' + msg); };
  /* generic insecure extras for the devices a reference touched */
  const insecure = ids => {
    const steps = [];
    ids.forEach(id => {
      const d = N.dev(id); if (!d) return;
      if (['router', 'fw'].includes(d.type)) {
        const used = new Set(); Object.values(d.ifs || {}).forEach(f => { if (f.aclIn != null) used.add(String(f.aclIn)); if (f.aclOut != null) used.add(String(f.aclOut)); });
        const open = n => (d.acls && d.acls[n] || []).some(r => r.act === 'permit' && /^permit ip any any/.test(r.txt || ''));
        const cmds = []; used.forEach(n => { if (open(n)) return; if (/^\d+$/.test(n)) cmds.push(`access-list ${n} permit ip any any`); else cmds.push(`ip access-list extended ${n}`, 'permit ip any any', 'exit'); });
        if (cmds.length) steps.push(['permitAny@' + id, [[id, A.concat(cmds, Z)]]]);
      }
      if (d.type === 'server' && d.os !== 'win' && d.ipt && JSON.stringify(d.ipt).length > 40) steps.push(['iptablesFlush@' + id, [[id, ['iptables -P INPUT ACCEPT', 'iptables -F', 'netfilter-persistent save']]]]);
    });
    return steps;
  };
  const collateral = (m, scope) => {
    const id = Object.keys(N.base ? N.base() : {}).find(x => !scope.includes(x)); if (!id) return null;
    const d = N.dev(id);
    if (['router', 'fw', 'switch'].includes(d.type)) return [id, [[id, A.concat(['access-list 98 permit any'], Z)]]];
    if (d.type === 'server' && d.os === 'win') return [id, [[id, ['New-NetFirewallRule -DisplayName "x1 test" -Direction Inbound -Action Allow -Protocol TCP -LocalPort 9']]]];
    if (d.type === 'server') return [id, [[id, ['iptables -A INPUT -p tcp --dport 9 -j ACCEPT']]]];
    return null;
  };
  /* read-only commands a player may type while looking around; none of them may count as a device change */
  const readOnly = (ids) => ids.map(id => {
    const d = N.dev(id); if (!d) return null;
    if (['router', 'switch', 'fw'].includes(d.type)) return [id, ['en', 'show running-config', 'show ip interface brief', 'show interfaces status', 'show vlan brief', 'show interfaces trunk', 'show ip route', 'show ip ospf neighbor', 'show access-lists', 'show ip nat translations', 'show version', 'ping 127.0.0.1']];
    if (d.type === 'server' && d.os === 'win') return [id, ['whoami', 'ipconfig /all', 'hostname', 'Get-Service'].concat(Object.keys(d.svc || {}).map(n => 'Get-Service ' + n), ['Get-NetFirewallRule', 'Get-LocalUser', 'Get-Process', 'Get-SmbShare', 'Get-EventLog -LogName Security -Newest 5'])];
    if (d.type === 'server') return [id, ['whoami', 'id', 'hostname', 'uptime', 'ls /', 'ls -la /etc', 'cat /etc/passwd', 'ip a', 'ip route', 'ss -tlnp', 'df -h', 'free -m', 'ps aux', 'systemctl list-units', 'journalctl -n 20', 'iptables -L -n', 'last']
      .concat(...Object.keys(d.svc || {}).map(n => ['systemctl status ' + n, 'systemctl is-active ' + n, 'systemctl is-enabled ' + n, 'journalctl -u ' + n]), d.dx ? ['docker ps', 'docker ps -a', 'kubectl get pods -A', 'kubectl get svc -A'] : [])];
    return null;
  }).filter(Boolean);
  const texts = m => {
    const t = [m.t, m.story, m.note, m.learn, m.who].concat((m.objs || []).map(o => o[0]), m.hints || [], (m.rca || []).map(r => r[1]));
    (m.vars || []).forEach(v => (v.hints || []).forEach(h => t.push(h)));
    const b = window.DEBRIEF && DEBRIEF[m._fam], li = ['az', 'en', 'ru'].indexOf(LANG);
    if (b) ['evh', 'alt', 'prod'].forEach(k => t.push(b[k][li]));
    return t.filter(x => typeof x === 'string');
  };
  for (const fam of Object.keys(GEN.FAM)) {
    if (only && !only.includes(fam)) continue;
    R.fams++;
    for (const seed of seeds) {
      const i = N.gen(fam, seed, 0), m = N.m(i), p = Object.assign(GEN.params(fam, seed, LANG), { id: m.id }); m._fam = fam;
      /* text */
      if (LANG !== 'az') {
        const bad = texts(m).filter(x => AZCH.test(x) || AZW.test(x));
        check(fam + ' s' + seed + ' text', bad.length === 0, 'Azerbaijani text in ' + LANG + ': ' + (bad[0] || '').slice(0, 100));
        if (LANG === 'ru') check(fam + ' s' + seed + ' text', [m.t, m.story, m.note].every(x => !x || CYR.test(x)), 'no Russian in title/story/note');
      }
      if (m.soc) { /* SOC shift: graded per alert; check the data */
        check(fam + ' s' + seed + ' soc', Array.isArray(m.soc) && m.soc.length > 0 && m.objs == null, 'SOC shift without alerts');
        continue;
      }
      const C = casesFor(fam, p, seed);
      const keys = m.vars ? m.vars.map(v => v.k) : ['_'];
      for (let vi = 0; vi < keys.length; vi++) {
        const k = keys[vi], tag = fam + '/' + k + ' s' + seed, c = C[k], ctx = { i, vi, m, p, seed, N };
        if (!c || !c.refs.length) { R.missing.push(fam + '/' + k); continue; }
        const v = m.vars && m.vars[vi];
        const r0 = await play(ctx, []);
        check(tag, !solved(r0), 'solved at start');
        const norm = () => JSON.stringify(N.base()).replace(/\b1[7-9]\d{11}\b/g, 'T').replace(/\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z/g, 'T').replace(/[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d\b/g, 'T'); /* ignore clock stamps */
        const base0 = norm();
        let changed = null;
        for (let ri = 0; ri < c.refs.length; ri++) {
          const r = await play(ctx, [c.refs[ri]]);
          check(tag, solved(r), 'reference #' + ri + ' does not solve it, objs=' + fmt(r));
          if (ri === 0) { changed = N.x1c(); R.changed[fam + '/' + k] = changed; }
        }
        for (const [bn, b] of Object.entries(c.bad)) {
          const r = await play(ctx, [b]);
          check(tag, !(r.length === 1 && String(r[0]).startsWith('E:')), 'known-bad fix "' + bn + '" throws instead of running: ' + r[0]);
          check(tag, !solved(r), 'known-bad fix "' + bn + '" is ACCEPTED');
        }
        { const r = await play(ctx, []), b1 = norm(); let q = 0; while (q < b1.length && b1[q] === base0[q]) q++; check(tag, !solved(r) && b1 === base0, 'a retry does not start from the original state: ' + base0.slice(q - 60, q + 30) + ' -> ' + b1.slice(q, q + 30)); }
        const sec = (m.devs || []).some(d => d[1] === 'attacker') || m.deny || (v && v.deny) || SECTAG.test(m.tag || '');
        if (sec && changed && changed.length) {
          for (const [en, ex] of insecure(changed)) {
            const r = await play(ctx, [c.refs[0], ex]);
            check(tag, !solved(r), 'reference + insecure extra "' + en + '" is still accepted', R.warn);
          }
        }
        const scope = (v && v.scope) || m.scope;
        if (scope) {
          const col = collateral(m, scope);
          if (col) { const r = await play(ctx, [c.refs[0], col[1]]); check(tag, !solved(r), 'collateral change on ' + col[0] + ' is accepted'); }
          /* looking at an out-of-scope device (read-only commands) must not make the ticket unfinishable */
          const out = Object.keys(N.base ? N.base() : {}).filter(x => !scope.includes(x)), ro = readOnly(out);
          if (ro.length) { const r = await play(ctx, [c.refs[0], ro]); check(tag, solved(r), 'read-only commands on out-of-scope devices break the ticket, objs=' + fmt(r) + ' changed=' + N.x1c(out).join(',')); }
        }
        if (vi === 0) {
          /* read-only use of every device is never recorded as a change */
          const ro = readOnly(Object.keys(N.base ? N.base() : {}));
          N.load(i, vi); for (const st of ro) { try { N.run(st[0], st[1]); } catch (e) { check(tag + ' read-only', false, st[0] + ' throws: ' + e.message); } }
          const ch = N.x1c(); check(tag + ' read-only', ch.length === 0, 'read-only commands are recorded as changes on ' + ch.join(','));
        }
        const db = window.DEBRIEF && DEBRIEF[fam];
        if (db) {
          /* X10: the debrief card has this variant's par and the editorial text */
          check(tag + ' debrief', db.par && (db.par[k] || db.par._) > 0 && db.alt.every(Boolean) && db.prod.every(Boolean) && db.evh.every(Boolean), 'debrief data incomplete');
          /* X8: evidence from this session after the fix is accepted; invented, pre-fix and command lines are not */
          const ip = id => { const d = N.dev(id); const f = d && Object.values(d.ifs || {}).find(f => f.ip); return f ? dot(f.ip) : ''; };
          const pcs = (m.devs || []).filter(d => d[1] === 'pc').map(d => d[0]);
          const runV = () => { const got = []; VERIFY[fam](p, ip, pcs).forEach(([d, cmds]) => { const dv = N.dev(d); if (!dv) return; const n0 = dv.log.length; N.run(d, cmds); dv.log.slice(n0).forEach(([cl, l]) => { if (cl !== 'in') got.push(l.replace(/\s+/g, ' ').trim()); }); }); return got.filter(Boolean); };
          N.load(i, vi); dhcp(m); const pre = runV();
          await apply(c.refs[0], ctx); await settle(m);
          if (!solved(ev(m))) dhcp(m);
          const post = runV(), proof = post.filter(l => db.ev.some(x => EVK[x] && EVK[x].test(l)));
          check(tag + ' evidence', proof.length > 0, 'the verification commands print no line that counts as proof: ' + post.slice(0, 4).join(' / ').slice(0, 160));
          if (proof.length) {
            const r1 = N.evid(proof.slice(0, 2).join('\n'));
            check(tag + ' evidence', r1.ok, 'real post-fix evidence rejected: ' + (r1.why || ''));
            const fake = proof[0].replace(/\d/, d => String((+d + 3) % 10)) + ' x';
            check(tag + ' evidence', !N.evid(fake).ok, 'an invented line is accepted');
            /* M2-3: a line the player prints themselves (echo) never counts, even after the fix */
            const vd = VERIFY[fam](p, ip, pcs)[0][0]; const dv = N.dev(vd);
            if (dv && !['router', 'switch', 'fw'].includes(dv.type)) { N.run(vd, [(dv.os === 'win' ? 'Write-Output ' : 'echo ') + '"' + fake + '"']); check(tag + ' evidence', !N.evid(fake).ok, 'an echoed line is accepted as evidence');
              if (dv.os !== 'win') { const F = '/tmp/ev' + seed; N.run(vd, ['echo "' + fake + '" > ' + F, 'grep ' + fake.split(' ')[0] + ' ' + F, 'tail -n 1 ' + F, 'sed -n p ' + F, 'awk 1 ' + F]); check(tag + ' evidence', !N.evid(fake).ok, 'a line read back from a file is accepted as evidence'); } }
            /* M2-6: a long enough part of a real line is accepted */
            const part = proof.find(l => l.length > 30); if (part) { const r2 = N.evid(part.slice(0, Math.max(20, part.length - 6))); check(tag + ' evidence', r2.ok || !db.ev.some(x => EVK[x] && EVK[x].test(part.slice(0, part.length - 6))), 'a partial real line is rejected: ' + (r2.why || '')); }
            const old = pre.find(l => !post.includes(l) && l.length > 8);
            if (old) check(tag + ' evidence', !N.evid(old).ok, 'a line from before the fix is accepted: ' + old.slice(0, 80));
          }
        }
        if (m.nw) {
          /* X2: the alert fires on the planted fault, is not "stable" one minute after the fix, and is after a few clean minutes */
          N.load(i, vi); await N.nw(); NW.tick(3); const f0 = NW.firing();
          check(tag + ' netwatch', f0.length > 0 && !NW.stable(m.nw), 'no alert fires on the planted fault');
          await apply(c.refs[0], ctx); NW.tick(1); const early = NW.stable(m.nw); NW.tick(NW.STABLE); const late = NW.stable(m.nw);
          check(tag + ' netwatch', !early && late && NW.firing().length === 0, 'alert stability wrong after the fix: early=' + early + ' late=' + late + ' firing=' + NW.firing().join(','));
        }
        if (db || vi === 0) {
          /* X11: on-call mode hides live ticks; closing early is rejected with a penalty, closing after the fix is accepted */
          N.mode('oncall'); N.load(i, vi); N.close(); const s1 = N.mst();
          check(tag + ' on-call', s1.mode === 'oncall' && s1.cf === 1 && !s1.fin, 'early close in on-call mode not rejected: ' + JSON.stringify(s1));
          await apply(c.refs[0], ctx); await settle(m); if (!solved(ev(m))) dhcp(m);
          N.close(); const s2 = N.mst(); N.mode('practice');
          check(tag + ' on-call', !!s2.allOk && (s2.fin || !!db), 'close after the fix not accepted: ' + JSON.stringify(s2));
          const mo = document.getElementById('modal'); if (mo) mo.hidden = true;
        }
      }
    }
  }
  {
    /* NW-1: the NetWatch bridge gives no world, mission or check access and cannot be replaced */
    const A = window.NWAPI, keys = A ? Object.keys(A).sort().join(',') : '';
    check('nwapi', !!A && Object.isFrozen(A) && keys === 'act,devs,esc,mid,nw,reg' && !('NWX' in window), 'NWAPI exposes ' + keys);
    const d0 = A && A.devs()[0]; check('nwapi', !d0 || !('ifs' in d0 || 'svc' in d0 || 'files' in d0), 'NWAPI.devs returns live device objects');
    await N.nw(); check('nwapi', A.reg({}) === false && N.nwr() === window.NW && Object.isFrozen(window.NW), 'NetWatch registration can be taken over');
  }
  if (!opt.noRank && N.rk) {
    /* P1-2: on every track each position is reachable, and each promotion asks for at least 2 distinct tasks (pooled when thin) */
    const acc0 = window.NACC;
    for (const tr of ['netops', 'developer', 'devops', 'sysadmin', 'secops']) {
      window.NACC = { user: { prof: tr, role: 'user' }, sync: () => { } };
      const solved = new Set(), fb = {}, stars = {}; N.rk({ stars, fb, fs: {}, hold: {}, rk: 1 });
      const mark = k => { solved.add(k); if (k[0] === 'm') stars[k.slice(2)] = 2; else fb[k.slice(2)] = 2; N.rk({ stars, fb }); };
      let r = N.rk(), guard = 0;
      while (r.h < r.keys.length && guard++ < 400) {
        const l = r.h + 1, q = r.req[l - 1], lower = [].concat(...r.tk.slice(0, l - 1)).length;
        check('rank ' + tr + ' L' + l, q.need >= Math.min(2, lower), 'needs only ' + q.need + ' task(s) of ' + lower);
        const next = r.tk[l - 2].find(k => !solved.has(k)) || [].concat(...r.tk.slice(0, l - 1)).find(k => !solved.has(k));
        if (!next) break; mark(next); r = N.rk();
      }
      check('rank ' + tr, r.h === r.keys.length, 'stuck at L' + r.h + ' (keys ' + r.keys.join(',') + ')');
      R.rank = (R.rank || []).concat(tr + ':' + solved.size);
    }
    window.NACC = acc0; N.rk({ stars: {}, fb: {}, fs: {}, hold: {} });
  }
  if (!opt.noPick) {
    /* picker: every queued ticket is open to this player, no duplicate family or symptom in one queue */
    const allowed = new Set(N.allowed()), seen = {};
    for (let r = 0; r < (opt.pick || 25); r++) {
      await N.requeue(); const o = N.open(); o.forEach(f => seen[f] = (seen[f] || 0) + 1);
      check('picker r' + r, o.length > 0 && o.every(f => allowed.has(f)), 'queued a family the player cannot open: ' + o.join(','));
      check('picker r' + r, new Set(o).size === o.length, 'duplicate family in one queue: ' + o.join(','));
      const sy = o.map(f => GEN.FAM[f].sym).filter(Boolean); check('picker r' + r, new Set(sy).size === sy.length, 'duplicate symptom in one queue: ' + o.join(','));
    }
    R.picked = Object.keys(seen).length;
  }
  R.fail = R.fail.slice(0, 200); R.warn = R.warn.slice(0, 200);
  return R;
};
window.__X1.cases = casesFor;
})();
