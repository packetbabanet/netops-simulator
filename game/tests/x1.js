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
      else if (st.py != null) { const r = await window.PYUI.run(st.py, ctx.m.py.tests); const M = window.__pyM; M.py = M.py || {}; M.py.res = (r.res || []).map(x => !!x[1]); }
    }
  }
  async function play(ctx, sols) {
    N.load(ctx.i, ctx.vi);
    for (const s of sols) { try { await apply(s, ctx); } catch (e) { return ['E:' + e.message]; } }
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
  const texts = m => {
    const t = [m.t, m.story, m.note, m.learn, m.who].concat((m.objs || []).map(o => o[0]), m.hints || [], (m.rca || []).map(r => r[1]));
    (m.vars || []).forEach(v => (v.hints || []).forEach(h => t.push(h)));
    return t.filter(x => typeof x === 'string');
  };
  for (const fam of Object.keys(GEN.FAM)) {
    if (only && !only.includes(fam)) continue;
    R.fams++;
    for (const seed of seeds) {
      const i = N.gen(fam, seed, 0), m = N.m(i), p = Object.assign(GEN.params(fam, seed, LANG), { id: m.id });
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
        const norm = () => JSON.stringify(N.base()).replace(/\b1[7-9]\d{11}\b/g, 'T').replace(/\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z/g, 'T').replace(/\b[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d\b/g, 'T'); /* ignore clock stamps */
        const base0 = norm();
        let changed = null;
        for (let ri = 0; ri < c.refs.length; ri++) {
          const r = await play(ctx, [c.refs[ri]]);
          check(tag, solved(r), 'reference #' + ri + ' does not solve it, objs=' + fmt(r));
          if (ri === 0) { changed = N.x1c(); R.changed[fam + '/' + k] = changed; }
        }
        for (const [bn, b] of Object.entries(c.bad)) {
          const r = await play(ctx, [b]);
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
        }
      }
    }
  }
  R.fail = R.fail.slice(0, 200); R.warn = R.warn.slice(0, 200);
  return R;
};
})();
