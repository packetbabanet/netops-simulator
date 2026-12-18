/* NetOps Cert Lab: Cisco IOS simulator, part 3 (network state: links, VLANs, trunks, EtherChannel, STP root,
   OSPF adjacencies and SPF, routing tables, DHCP, HSRP, NAT, ACLs; ping, traceroute, SSH; VPCS hosts). */
(function () {
'use strict';
const I = window.IOS, { ip2n, n2ip, lmask, mlen, v6n, v6s, v6mask } = I;
const pad = (s, n) => String(s).padEnd(n), lpad = (s, n) => String(s).padStart(n);
const devs = W => Object.values(W.devs);
const L3 = d => d.kind === 'router' || (d.kind === 'switch' && d.c.ipRouting);

/* ---------- state ---------- */
I.state = W => { if (W._st && W._st.ver === W.ver) return W._st; const st = compute(W); st.ver = W.ver; Object.defineProperty(W, '_st', { value: st, enumerable: false, configurable: true, writable: true }); return st; };
function compute(W) {
  const st = { peer: {}, phys: {}, up: {}, bundle: {}, po: {}, trunk: {}, eps: [], seg: {}, rt: {}, rt6: {}, ospf: {}, nbr: {}, lease: {}, hsrp: {}, stpRoot: {}, vlanAct: {}, errd: {} };
  for (const [a, ai, b, bi] of W.links) { st.peer[a + '|' + ai] = [b, bi]; st.peer[b + '|' + bi] = [a, ai]; }
  const D = n => W.devs[n], F = (d, n) => d.c.ifs ? d.c.ifs[n] : null;
  // physical ports
  for (const d of devs(W)) { if (d.kind === 'pc') { st.phys[d.name + '|eth0'] = st.peer[d.name + '|eth0'] ? 'up' : 'down'; continue; }
    for (const [n, f] of Object.entries(d.c.ifs)) { if (!I.isPhys(n)) continue; const pr = st.peer[d.name + '|' + n]; let s = 'up';
      if (f.shut) s = 'admin'; else if (!pr) s = 'down'; else { const pd = D(pr[0]); const pf = pd.kind === 'pc' ? null : F(pd, pr[1]); if (pf && pf.shut) s = 'down'; }
      if (s === 'up' && d.kind === 'switch' && f.sw && pr && D(pr[0]).kind === 'switch') { const access = f.sw.mode === 'access'; const pfast = f.pf || (d.c.pfDefault && access); if (f.bg || (d.c.bgDefault && pfast)) { s = 'err'; st.errd[d.name + '|' + n] = 'bpduguard'; } }
      st.phys[d.name + '|' + n] = s; } }
  for (const k of Object.keys(st.phys)) if (st.phys[k] === 'err') { const pr = st.peer[k]; if (pr && st.phys[pr[0] + '|' + pr[1]] === 'up') st.phys[pr[0] + '|' + pr[1]] = 'down'; }
  // EtherChannel
  const ok2 = (a, b) => (a === 'on' && b === 'on') || (a === 'active' && (b === 'active' || b === 'passive')) || (a === 'passive' && b === 'active') || (a === 'desirable' && (b === 'desirable' || b === 'auto')) || (a === 'auto' && b === 'desirable');
  const swSame = (x, y) => JSON.stringify([x.mode, x.native, x.allowed, x.access]) === JSON.stringify([y.mode, y.native, y.allowed, y.access]);
  for (const d of devs(W)) { if (d.kind !== 'switch') continue; for (const [n, f] of Object.entries(d.c.ifs)) { if (!f.ch) continue; const k = d.name + '|' + n; let s = 'D';
    if (st.phys[k] === 'up') { const pr = st.peer[k]; const pd = pr && D(pr[0]); const pf = pd && pd.kind === 'switch' ? F(pd, pr[1]) : null; const po = F(d, 'Port-channel' + f.ch.grp);
      if (pf && pf.ch && ok2(f.ch.mode, pf.ch.mode)) s = po && f.sw && po.sw && !swSame(f.sw, po.sw) ? 's' : 'P'; else s = f.ch.mode === 'on' ? 'D' : 'I'; }
    st.bundle[k] = s; if (s === 'P') (st.po[d.name + '|Port-channel' + f.ch.grp] = st.po[d.name + '|Port-channel' + f.ch.grp] || []).push(n); } }
  // L2 domains
  const par = {}; const find = k => { while (par[k] && par[k] !== k) { par[k] = par[par[k]] || par[k]; k = par[k]; } return k; }; const uni = (a, b) => { a = find(a); b = find(b); if (a !== b) par[a] = b; };
  const vex = (d, v) => !!d.c.vlans[v]; const allow = (sw, v) => sw.allowed === 'all' || sw.allowed.includes(v);
  const L2port = (d, n) => { const f = F(d, n); if (st.bundle[d.name + '|' + n] === 'P') return { n: 'Port-channel' + f.ch.grp, f: F(d, 'Port-channel' + f.ch.grp) }; return { n, f }; };
  const opMode = (a, b) => { if (!b) return a.mode === 'trunk' ? 'trunk' : 'access'; const t = (a.mode === 'trunk' && b.mode !== 'access' && !(a.nonego && b.mode !== 'trunk')) || (b.mode === 'trunk' && a.mode !== 'access' && !(b.nonego && a.mode !== 'trunk')) || (a.mode === 'desirable' && (b.mode === 'auto' || b.mode === 'desirable')) || (b.mode === 'desirable' && a.mode === 'auto'); if (t) return 'trunk'; return a.mode === 'trunk' ? 'trunk' : 'access'; };
  const endpointKey = (d, n) => 'E|' + d.name + '|' + n;
  const attach = (sd, sn, sw, mode, d, n) => { // endpoint device d interface n on switch port sn
    const f = d.kind === 'pc' ? null : F(d, n);
    if (mode === 'access') { if (vex(sd, sw.access)) uni(endpointKey(d, n), 'S|' + sd.name + '|' + sw.access); }
    else { if (vex(sd, sw.native) && allow(sw, sw.native)) uni(endpointKey(d, n), 'S|' + sd.name + '|' + sw.native); }
    if (f) for (const [sn2, sf] of Object.entries(d.c.ifs)) if (I.parent(sn2) === n && sf.enc) { if (mode !== 'trunk') continue; const v = sf.native ? sw.native : sf.enc; if (vex(sd, v) && allow(sw, v)) uni(endpointKey(d, sn2), 'S|' + sd.name + '|' + v); } };
  const seen = new Set();
  for (const [a, ai, b, bi] of W.links) {
    const da = D(a), db = D(b); if (st.phys[a + '|' + ai] !== 'up' || st.phys[b + '|' + bi] !== 'up') continue;
    const sa = da.kind === 'switch' && F(da, ai).sw, sb = db.kind === 'switch' && F(db, bi).sw;
    if (sa && sb) { const pa = L2port(da, ai), pb = L2port(db, bi); const key = [a, pa.n, b, pb.n].join('|'); if (seen.has(key)) continue; seen.add(key);
      const x = pa.f.sw, y = pb.f.sw; const ma = opMode(x, y), mb = opMode(y, x); st.trunk[a + '|' + pa.n] = ma === 'trunk' ? { peer: b, native: x.native } : null; st.trunk[b + '|' + pb.n] = mb === 'trunk' ? { peer: a, native: y.native } : null;
      if (ma === 'trunk' && mb === 'trunk') { for (const v of Object.keys(da.c.vlans).map(Number)) if (v !== x.native && vex(db, v) && allow(x, v) && allow(y, v) && v !== y.native) uni('S|' + a + '|' + v, 'S|' + b + '|' + v); if (vex(da, x.native) && vex(db, y.native)) uni('S|' + a + '|' + x.native, 'S|' + b + '|' + y.native); }
      else if (ma === 'trunk' || mb === 'trunk') { const [td, tsw, ad, asw] = ma === 'trunk' ? [a, x, b, y] : [b, y, a, x]; if (vex(D(td), tsw.native) && vex(D(ad), asw.access)) uni('S|' + td + '|' + tsw.native, 'S|' + ad + '|' + asw.access); }
      else if (vex(da, x.access) && vex(db, y.access)) uni('S|' + a + '|' + x.access, 'S|' + b + '|' + y.access);
      continue; }
    if (sa || sb) { const [sd, sn, od, on] = sa ? [da, ai, db, bi] : [db, bi, da, ai]; const p = L2port(sd, sn); const m = p.f.sw.mode === 'trunk' ? 'trunk' : 'access'; st.trunk[sd.name + '|' + p.n] = m === 'trunk' ? { peer: od.name, native: p.f.sw.native } : null; attach(sd, p.n, p.f.sw, m, od, od.kind === 'pc' ? 'eth0' : on); continue; }
    // two routed ends (router, PC, or routed switch port)
    uni(endpointKey(da, da.kind === 'pc' ? 'eth0' : ai), endpointKey(db, db.kind === 'pc' ? 'eth0' : bi));
    if (da.kind !== 'pc' && db.kind !== 'pc') for (const [n1, f1] of Object.entries(da.c.ifs)) if (I.parent(n1) === ai && f1.enc) for (const [n2, f2] of Object.entries(db.c.ifs)) if (I.parent(n2) === bi && f2.enc === f1.enc) uni(endpointKey(da, n1), endpointKey(db, n2));
  }
  // VLANs with a live port, SVIs
  for (const d of devs(W)) { if (d.kind !== 'switch') continue; const act = new Set();
    for (const [n, f] of Object.entries(d.c.ifs)) { if (!f.sw || !I.isPhys(n) || st.phys[d.name + '|' + n] !== 'up') continue; const p = L2port(d, n); const tr = st.trunk[d.name + '|' + p.n];
      if (tr) { for (const v of Object.keys(d.c.vlans).map(Number)) if (allow(p.f.sw, v)) act.add(v); } else if (vex(d, p.f.sw.access)) act.add(p.f.sw.access); }
    st.vlanAct[d.name] = act; for (const v of Object.keys(d.c.vlans)) uni('S|' + d.name + '|' + v, 'S|' + d.name + '|' + v); }
  // interface oper state
  const upOf = (d, n) => { const f = F(d, n); if (!f) return false; if (f.shut) return false; if (/^Loopback/.test(n)) return true; if (I.parent(n)) return upOf(d, I.parent(n));
    if (/^Port-channel/.test(n)) return !!st.po[d.name + '|' + n]; if (/^Tunnel/.test(n)) return !!(st.tunUp && st.tunUp[d.name + '|' + n]); if (/^Vlan(\d+)/.test(n)) { const v = +n.slice(4); return vex(d, v) && st.vlanAct[d.name] && st.vlanAct[d.name].has(v); } return st.phys[d.name + '|' + n] === 'up'; };
  st.upOf = (d, n) => d.kind === 'pc' ? st.phys[d.name + '|eth0'] === 'up' : upOf(d, n);
  // endpoints (L3 interfaces and hosts)
  for (const d of devs(W)) {
    if (d.kind === 'pc') { const k = endpointKey(d, 'eth0'); st.eps.push({ d, n: 'eth0', seg: find(k), up: st.phys[d.name + '|eth0'] === 'up' }); continue; }
    for (const [n, f] of Object.entries(d.c.ifs)) { if (f.sw && I.isPhys(n)) continue; if (/^Port-channel/.test(n) && f.sw) continue; const k = endpointKey(d, n);
      if (/^Vlan(\d+)/.test(n)) uni(k, 'S|' + d.name + '|' + n.slice(4)); st.eps.push({ d, n, f, seg: find(/^Loopback/.test(n) ? k : k), up: upOf(d, n) }); } }
  for (const e of st.eps) e.seg = find(endpointKey(e.d, e.n));
  st.find = find;
  // addresses
  for (const e of st.eps) { e.v4 = []; e.v6 = [];
    if (e.d.kind === 'pc') { if (e.d.c.ip && !e.d.c.dhcp) e.v4.push({ ip: e.d.c.ip, len: e.d.c.len }); if (e.d.c.v6) e.v6.push({ n: v6n(e.d.c.v6), len: e.d.c.v6len }); continue; }
    if (!e.up) continue; if (e.f.ip) e.v4.push({ ip: e.f.ip[0], len: mlen(e.f.ip[1]) }); for (const s of e.f.sec) e.v4.push({ ip: s[0], len: mlen(s[1]) });
    for (const a of e.f.v6) { const m = a.match(/^([0-9A-Fa-f:]+)\/(\d+)( eui-64)?$/); if (m) { let n = v6n(m[1]); if (m[3]) n = (n & v6mask(64)) | (BigInt('0x' + e.d.mac.replace(/\./g, '')) & 0xffffffffffffn) | 0x0200000000000000n; e.v6.push({ n, len: +m[2] }); } } }
  // HSRP: the highest priority (then highest address) is active and answers for the virtual address
  st.trk = I.tracksEarly ? I.tracksEarly(W, st) : {};
  const dec = (h, d) => (h.track || []).reduce((sum, t) => sum + (I.trackDown(st, d, t) ? (t.dec == null ? 10 : t.dec) : 0), 0);
  const hs = {}; for (const e of st.eps) if (e.up && e.f && e.v4.length) {
    for (const [g, h] of Object.entries(e.f.hsrp || {})) if (h.ip) (hs[e.seg + '|' + g + (h.auth ? '|' + h.auth : '')] = hs[e.seg + '|' + g + (h.auth ? '|' + h.auth : '')] || []).push({ e, g, h, t: 'hsrp', base: h.prio == null ? 100 : h.prio, pre: !!h.pre });
    for (const [g, h] of Object.entries(e.f.vrrp || {})) if (h.ip) { const own = e.v4.some(a => a.ip === h.ip); (hs['V' + e.seg + '|' + g] = hs['V' + e.seg + '|' + g] || []).push({ e, g, h, t: 'vrrp', own, base: own ? 255 : h.prio == null ? 100 : h.prio, pre: h.pre !== false }); } }
  st.vrrp = {};
  for (const [k, l] of Object.entries(hs)) { const ipn = x => ip2n(x.e.v4[0].ip); l.forEach(x => { x.prio = x.own ? 255 : Math.max(1, x.base - dec(x.h, x.e.d)); });
    const init = l.slice().sort((a, b) => b.base - a.base || ipn(b) - ipn(a))[0]; const best = l.slice().sort((a, b) => b.prio - a.prio || ipn(b) - ipn(a))[0];
    const act = best !== init && best.pre && best.prio > init.prio ? best : init; const rest = l.filter(x => x !== act).sort((a, b) => b.prio - a.prio || ipn(b) - ipn(a)); const ord = [act, ...rest];
    ord.forEach((x, i) => { x.state = x.t === 'vrrp' ? (i === 0 ? 'Master' : 'Backup') : i === 0 ? 'Active' : i === 1 ? 'Standby' : 'Listen'; });
    if (l[0].t === 'vrrp') st.vrrp[k] = ord; else st.hsrp[k] = ord; act.e.vip = (act.e.vip || []).concat(act.h.ip); }
  // routing (re-run when a GRE tunnel or an IP SLA track changes state)
  st.tunUp = st.tunUp || {};
  routing(W, st);
  if (I.post) for (let k = 0; k < 4 && I.post(W, st); k++) routing(W, st);
  for (const d of devs(W)) if (d.kind !== 'pc' && L3(d)) { st.rt6[d.name] = route6(st, d); }
  // DHCP leases (relay through ip helper-address when the server is reachable)
  dhcp(W, st);
  // STP root per VLAN
  for (const d of devs(W)) { if (d.kind !== 'switch') continue; for (const v of Object.keys(d.c.vlans).map(Number)) { if (!st.vlanAct[d.name].has(v)) continue; const prio = (d.c.stpPrio[v] != null ? d.c.stpPrio[v] : 32768) + v; const cur = st.stpRoot[v];
    if (!cur || prio < cur.prio || (prio === cur.prio && d.mac < cur.mac)) st.stpRoot[v] = { dev: d.name, prio, mac: d.mac }; } }
  return st;
}
I.ep = (st, d, n) => st.eps.find(e => e.d === d && e.n === n);
I.trackDown = (st, d, obj) => { if (obj && typeof obj === 'object' && obj.intf) return !st.upOf(d, obj.intf); const k = obj && typeof obj === 'object' ? obj.obj : obj; return ((st.trk || {})[d.name] || {})[k] === false; };
const cost = (d, n, ref) => { const f = d.c.ifs[n]; if (f.ospf.cost != null) return f.ospf.cost; const bw = f.bw || (/^Loopback/.test(n) ? 8000000 : /^Tunnel/.test(n) ? 100 : /FastEthernet/.test(I.parent(n) || n) ? 100000 : /^Vlan/.test(n) ? 1000000 : /^Port-channel/.test(n) ? 200000 : 1000000); return Math.max(1, Math.floor(((ref || 100) * 1000) / bw)); };
const VK = (d, v) => v ? d.name + '%' + v : d.name; I.VK = VK;
const vrfOf = e => (e.f && e.f.vrf) || null; I.vrfOf = vrfOf;
const vrfsOf = d => [null, ...new Set(Object.values(d.c.ifs).map(f => f.vrf).filter(Boolean))]; I.vrfsOf = vrfsOf;
function routing(W, st) {
  const L3s = devs(W).filter(d => d.kind !== 'pc' && L3(d)); const passes = I.passes ? I.passes(W) : 1;
  // BGP results feed the IGPs (default-information originate, redistribute bgp) on a second round
  const needBgp = L3s.some(d => d.c.bgp) && L3s.some(d => Object.values(d.c.ospf || {}).some(o => o.dio === 'yes' || (o.redis || []).some(r => r && r.src === 'bgp')) || Object.values(d.c.eigrp || {}).some(P => P.redis.some(r => r.src === 'bgp')));
  st.bgpPrev = null;
  for (let round = 0; round < (needBgp ? 2 : 1); round++) { st.prevRt = null;
    for (let p = 0; p < passes; p++) {
      st.nbr = {}; st.ospf = {};
      for (const d of L3s) for (const v of vrfsOf(d)) { st.rt[VK(d, v)] = connected(st, d, v); statics(st, d, false, v); if (!v && st.bgpPrev && st.bgpPrev[d.name]) for (const r of st.bgpPrev[d.name]) st.rt[d.name].push(Object.assign({}, r)); }
      ospf(W, st); if (I.igp) I.igp(W, st);
      if (p < passes - 1) st.prevRt = Object.fromEntries(Object.entries(st.rt).map(([k, v]) => [k, v.slice()]));
    }
    if (I.bgpRun) I.bgpRun(W, st);
    if (!needBgp || round) break;
    st.bgpPrev = Object.fromEntries(L3s.map(d => [d.name, (st.rt[d.name] || []).filter(r => r.code === 'B')]));
  }
  for (const d of L3s) for (const v of vrfsOf(d)) { statics(st, d, true, v); select(st, VK(d, v)); }
}
function connected(st, d, vrf) { vrf = vrf || null; const r = []; for (const e of st.eps) if (e.d === d && e.up && vrfOf(e) === vrf) for (const a of e.v4) { r.push({ code: 'C', net: (ip2n(a.ip) & lmask(a.len)) >>> 0, len: a.len, ad: 0, metric: 0, nh: [{ intf: e.n }] }); r.push({ code: 'L', net: ip2n(a.ip), len: 32, ad: 0, metric: 0, nh: [{ intf: e.n }] }); } return r; }
const lpm = (tbl, ip, skip) => { const n = ip2n(ip); let best = null; for (const r of tbl) { if (skip && skip(r)) continue; if (((n & lmask(r.len)) >>> 0) === r.net && (!best || r.len > best.len || (r.len === best.len && r.ad < best.ad))) best = r; } return best; };
I.lpm = lpm;
function statics(st, d, second, vrf) { vrf = vrf || null; const tbl = st.rt[VK(d, vrf)];
  for (const s of d.c.routes) { if ((s.vrf || null) !== vrf) continue; if (s.track != null && I.trackDown(st, d, s.track)) continue; const net = ip2n(s.net), len = mlen(s.mask); const ad = s.ad || 1; if (tbl.some(r => r.code[0] === 'S' && r.net === net && r.len === len && r.src === s)) continue;
    let nh = null; if (s.intf === 'Null0') nh = { intf: 'Null0' }; else if (s.intf) { const e = I.ep(st, d, s.intf); if (!e || !e.up) continue; nh = { intf: s.intf, ip: s.nh || null }; }
    else { const via = lpm(tbl, s.nh, r => r.code[0] === 'S' && r.net === net && r.len === len); if (!via || (!second && /^[OD]/.test(via.code)) || via.nh[0].intf === 'Null0') continue; if (via.code === 'L') continue; nh = { ip: s.nh, intf: via.nh[0].intf, rec: via.code !== 'C' }; }
    tbl.push({ code: net === 0 && len === 0 ? 'S*' : 'S', net, len, ad, metric: 0, nh: [nh], src: s }); } }
function select(st, key) { const tbl = st.rt[key]; const best = {}; for (const r of tbl) { const k = r.net + '/' + r.len; if (!best[k] || r.ad < best[k][0].ad) best[k] = [r]; else if (r.ad === best[k][0].ad && r !== best[k][0] && r.code === best[k][0].code && r.code[0] === 'S') best[k].push(r); }
  st.rt[key] = Object.values(best).flat(); st.rtAll = st.rtAll || {}; st.rtAll[key] = tbl; }

/* ---------- OSPF ---------- */
// one SPF node per router and VRF ("R1" or "R1%MGMT"); multi-area with stub, totally stubby and NSSA areas, ranges and authentication
const areaType = (d, pid, a) => { const x = (((d.c.ospf[pid] || {}).areas) || {})[a] || {}; return x.nssa ? 'nssa' : x.stub ? 'stub' : 'normal'; };
const ospfAuth = x => { const f = x.e.f, ar = (((x.d.c.ospf[x.pid] || {}).areas) || {})[x.area] || {}; const t = f.ospf.auth || ar.auth || 'null'; return { t, md5: f.ospf.md5 || null, key: f.ospf.akey || null }; };
const authWhy = (a, b) => { const p = ospfAuth(a), q = ospfAuth(b); if (p.t !== q.t) return 'authentication type mismatch (' + p.t + ' / ' + q.t + ')'; if (p.t === 'md5' && (!p.md5 || !q.md5 || p.md5.id !== q.md5.id || p.md5.key !== q.md5.key)) return 'MD5 key mismatch'; if (p.t === 'text' && p.key !== q.key) return 'authentication key mismatch'; return null; };
I.ospfAuth = ospfAuth;
function ospf(W, st) {
  const ifs = [];
  for (const d of devs(W)) { if (d.kind === 'pc' || !L3(d)) continue; for (const [pid, o] of Object.entries(d.c.ospf)) {
    const vrf = o.vrf || null, node = VK(d, vrf);
    const mine = []; for (const e of st.eps) { if (e.d !== d || !e.up || !e.v4.length || vrfOf(e) !== vrf) continue; const f = e.f; let area = null;
      if (f.ospf.pid == pid && f.ospf.area != null) area = f.ospf.area; else { let bw = 99; for (const [n, w, a] of o.nets) { const wl = I.wlen(w); if (wl < 0) continue; if (I.inNet(e.v4[0].ip, n, wl) && 32 - wl < bw) { bw = 32 - wl; area = a; } } }
      if (area == null) continue; const pas = o.pasDef ? !o.nopas.includes(e.n) : o.pas.includes(e.n); const lo = /^Loopback/.test(e.n);
      mine.push({ d, node, pid: +pid, e, n: e.n, area: +area, pas: pas || lo, lo, type: f.ospf.net || (lo ? 'loopback' : /^Tunnel/.test(e.n) ? 'point-to-point' : 'broadcast'), hello: f.ospf.hello || 10, dead: f.ospf.dead || (f.ospf.hello || 10) * 4, prio: f.ospf.prio == null ? 1 : f.ospf.prio, cost: cost(d, e.n, o.ref), ip: e.v4[0].ip, len: e.v4[0].len }); }
    let rid = d.rt.rid[pid]; const auto = () => { const cand = st.eps.filter(e => e.d === d && e.up && e.v4.length && vrfOf(e) === vrf); const lo = cand.filter(e => /^Loopback/.test(e.n)).map(e => ip2n(e.v4[0].ip)); const l = lo.length ? lo : cand.map(e => ip2n(e.v4[0].ip)); return l.length ? n2ip(Math.max(...l)) : null; };
    if (!rid) { rid = o.rid || auto(); if (rid && mine.length) d.rt.rid[pid] = rid; }
    st.ospf[d.name + '|' + pid] = { d, pid: +pid, rid, o, ifs: mine, node, vrf }; mine.forEach(x => { x.rid = rid; ifs.push(x); }); } }
  // adjacencies on each segment
  const bySeg = {}; for (const x of ifs) if (!x.lo) (bySeg[x.e.seg] = bySeg[x.e.seg] || []).push(x);
  const adj = []; st.ospfWhy = [];
  for (const l of Object.values(bySeg)) { for (let i = 0; i < l.length; i++) for (let j = i + 1; j < l.length; j++) { const a = l[i], b = l[j]; if (a.d === b.d) continue; let why = null;
    if (a.pas || b.pas) why = 'passive'; else if (a.area !== b.area) why = 'area mismatch'; else if (a.len !== b.len || !I.inNet(a.ip, b.ip, a.len)) why = 'subnet mismatch'; else if (a.hello !== b.hello || a.dead !== b.dead) why = 'hello/dead timer mismatch';
    else if (areaType(a.d, a.pid, a.area) !== areaType(b.d, b.pid, b.area)) why = 'area type mismatch in area ' + a.area + ' (' + areaType(a.d, a.pid, a.area) + ' / ' + areaType(b.d, b.pid, b.area) + ')'; else if (a.rid === b.rid) why = 'duplicate router-id ' + a.rid; else why = authWhy(a, b);
    if (why) { if (why !== 'passive') st.ospfWhy.push({ a: a.d.name, b: b.d.name, why }); continue; } adj.push({ a, b, bad: (a.type === 'point-to-point') !== (b.type === 'point-to-point') }); } }
  // DR / BDR on broadcast segments
  const role = new Map(); for (const l of Object.values(bySeg)) { const cand = l.filter(x => !x.pas && x.type === 'broadcast' && adj.some(p => p.a === x || p.b === x) && x.prio > 0).sort((p, q) => q.prio - p.prio || ip2n(q.rid) - ip2n(p.rid)); if (cand[0]) role.set(cand[0], 'DR'); if (cand[1]) role.set(cand[1], 'BDR'); for (const x of l) if (!role.has(x)) role.set(x, x.type === 'broadcast' ? 'DROTHER' : '-'); }
  const stOf = (me, him, p2p) => { if (p2p) return 'FULL/  -'; const r = role.get(him); if (r === 'DR' || r === 'BDR') return 'FULL/' + r; if (role.get(me) === 'DR' || role.get(me) === 'BDR') return 'FULL/DROTHER'; return '2WAY/DROTHER'; };
  st.adj = adj; st.role = role;
  for (const p of adj) { const add = (me, him) => { const k = me.d.name; (st.nbr[k] = st.nbr[k] || []).push({ rid: him.rid, prio: him.prio, state: stOf(me, him, me.type === 'point-to-point'), addr: him.ip, intf: me.n, me, him, bad: p.bad }); }; add(p.a, p.b); add(p.b, p.a); }
  // SPF per node over FULL adjacencies (areas change only through area 0 at an ABR)
  const full = adj.filter(p => !p.bad && (!/2WAY/.test(stOf(p.a, p.b, p.a.type === 'point-to-point')) || !/2WAY/.test(stOf(p.b, p.a, p.b.type === 'point-to-point'))));
  const PofNode = {}; for (const P of Object.values(st.ospf)) if (P.ifs.length) PofNode[P.node] = P;
  const areasOf = node => new Set(ifs.filter(x => x.node === node).map(x => x.area));
  const areaCfg = (node, a) => { const P = PofNode[node]; return P ? ((P.o.areas || {})[a] || {}) : {}; };
  const abrs = a => [...new Set(ifs.filter(x => x.area === a).map(x => x.node))].filter(n => areasOf(n).size > 1 && areasOf(n).has(0));
  const lsdb = ifs.map(x => ({ dev: x.node, area: x.area, net: x.type === 'loopback' ? ip2n(x.ip) : (ip2n(x.ip) & lmask(x.len)) >>> 0, len: x.type === 'loopback' ? 32 : x.len, cost: x.cost }));
  const ext = []; for (const P of Object.values(PofNode)) { const d = P.d; const tbl = st.rt[P.node] || []; const ar = areasOf(P.node);
    if (P.o.dio && (P.o.dio === 'always' || tbl.some(r => r.net === 0 && r.len === 0 && !/^O/.test(r.code)))) ext.push({ dev: P.node, net: 0, len: 0, metric: 1, def: true, areas: ar });
    for (const a of ar) if (a !== 0 && ar.has(0) && areaCfg(P.node, a).nssa && areaCfg(P.node, a).nssaDio) ext.push({ dev: P.node, net: 0, len: 0, metric: 1, def: true, only: a, areas: ar });
    for (const rd0 of P.o.redis || []) { const rd = typeof rd0 === 'string' ? { src: rd0, subnets: true } : rd0; const cand = rd.src === 'static' ? tbl.filter(r => r.code[0] === 'S' && r.len > 0) : rd.src === 'connected' ? tbl.filter(r => r.code === 'C' && !lsdb.some(l => l.dev === P.node && l.net === r.net && l.len === r.len)) : I.redisSrc ? I.redisSrc(st, d, rd, P.node) : [];
      for (const r of cand) { if (!rd.subnets && r.len !== I.classLen(r.net)) continue; const m = { metric: rd.metric || 20, tag: rd.tag != null ? rd.tag : r.tag || 0 }; if (rd.rmap) { const z = I.rmapEval(d, rd.rmap, { net: r.net, len: r.len, tag: r.tag || 0, proto: rd.src }); if (!z.permit) continue; if (z.set.metric != null) m.metric = z.set.metric; if (z.set.tag != null) m.tag = z.set.tag; }
        if (!ext.some(x => x.dev === P.node && x.net === r.net && x.len === r.len)) ext.push({ dev: P.node, net: r.net, len: r.len, metric: m.metric, tag: m.tag, areas: ar }); } } }
  st.ospfExt = ext;
  for (const P of Object.values(PofNode)) { const src = P.node; const dist = {}, hop = {}; const key = (n, a) => n + '#' + a; const q = [];
    for (const a of areasOf(src)) { dist[key(src, a)] = 0; hop[key(src, a)] = []; q.push(key(src, a)); }
    while (q.length) { q.sort((x, y) => dist[x] - dist[y]); const cur = q.shift(); const i = cur.lastIndexOf('#'); const n = cur.slice(0, i), area = +cur.slice(i + 1);
      const relax = (k2, c, h) => { if (dist[k2] == null || c < dist[k2]) { dist[k2] = c; hop[k2] = h; if (!q.includes(k2)) q.push(k2); } else if (c === dist[k2]) { for (const x of h) if (!hop[k2].some(y => y.ip === x.ip && y.intf === x.intf)) hop[k2].push(x); } };
      for (const p of full) for (const [me, him] of [[p.a, p.b], [p.b, p.a]]) { if (me.node !== n || me.area !== area) continue; const c = dist[cur] + me.cost; relax(key(him.node, area), c, n === src ? [{ ip: him.ip, intf: me.n }] : hop[cur]); }
      const ar = areasOf(n); if (ar.size > 1) for (const b of ar) if (b !== area && (b === 0 || area === 0)) relax(key(n, b), dist[cur], hop[cur]); }
    const mine = areasOf(src); const tbl = st.rt[src] = st.rt[src] || [];
    const restricted = [...mine].every(a => a !== 0 && (areaCfg(src, a).stub || areaCfg(src, a).nssa));
    const totally = restricted && [...mine].some(a => abrs(a).some(n => areaCfg(n, a).nosum));
    const rangeOf = l => { for (const n of abrs(l.area)) { if (n === src && mine.has(l.area)) continue; for (const [rn, rm] of (areaCfg(n, l.area).ranges || [])) { const rl = mlen(rm); if (l.len >= rl && ((l.net & lmask(rl)) >>> 0) === ip2n(rn)) return { net: ip2n(rn), len: rl }; } } return null; };
    const best = {}; for (const l0 of lsdb) { const k = key(l0.dev, l0.area); if (dist[k] == null || l0.dev === src) continue; const c = dist[k] + l0.cost; const code = mine.has(l0.area) ? 'O' : 'O IA'; if (code === 'O IA' && totally) continue;
      const rg = code === 'O IA' ? rangeOf(l0) : null; const l = rg ? Object.assign({}, l0, rg) : l0; const pk = l.net + '/' + l.len;
      if (!best[pk] || c < best[pk].metric || (c === best[pk].metric && code === 'O' && best[pk].code !== 'O')) best[pk] = { code, net: l.net, len: l.len, ad: 110, metric: c, nh: hop[k].slice() }; else if (c === best[pk].metric) for (const h of hop[k]) if (!best[pk].nh.some(y => y.ip === h.ip)) best[pk].nh.push(h); }
    if (restricted) { const ab = [...mine].filter(a => areaCfg(src, a).stub || areaCfg(abrs(a)[0] || '', a).nosum).flatMap(a => abrs(a).map(n => key(n, a))).filter(k => dist[k] != null && !k.startsWith(src + '#')).sort((p, q) => dist[p] - dist[q]); if (ab[0]) best['0/0'] = { code: 'O*IA', net: 0, len: 0, ad: 110, metric: dist[ab[0]] + 1, nh: hop[ab[0]].slice() }; }
    for (const a of mine) if (mine.size > 1) for (const [rn, rm] of (areaCfg(src, a).ranges || [])) { if (!tbl.some(t => t.net === ip2n(rn) && t.len === mlen(rm) && t.code === 'O')) tbl.push({ code: 'O', net: ip2n(rn), len: mlen(rm), ad: 110, metric: 0, nh: [{ intf: 'Null0' }], summary: true }); }
    for (const x of ext) { if (x.dev === src) continue; const nssaHere = [...x.areas].find(a => mine.has(a) && areaCfg(src, a).nssa);
      if (x.only != null && !mine.has(x.only)) continue; if (restricted && nssaHere == null && x.only == null) continue; if (!restricted && x.only != null && mine.has(0) && false) continue;
      const ks = (nssaHere != null ? [key(x.dev, nssaHere)] : x.only != null ? [key(x.dev, x.only)] : [...x.areas].map(a => key(x.dev, a))).filter(k => dist[k] != null); if (!ks.length) continue; ks.sort((p, q) => dist[p] - dist[q]);
      const n2 = nssaHere != null || x.only != null; const pk = x.net + '/' + x.len; if (best[pk] && best[pk].code[0] === 'O' && !/[EN]2/.test(best[pk].code)) continue; if (best[pk] && /E2/.test(best[pk].code) && n2) continue;
      best[pk] = { code: (x.def ? 'O*' : 'O ') + (n2 ? 'N2' : 'E2'), net: x.net, len: x.len, ad: 110, metric: x.metric, tag: x.tag || 0, nh: hop[ks[0]].slice() }; }
    for (const r of Object.values(best)) if (!tbl.some(t => t.code === 'C' && t.net === r.net && t.len === r.len)) tbl.push(r); }
}
I.ospfIfs = (st, d) => Object.values(st.ospf).filter(P => P.d === d).flatMap(P => P.ifs);

/* ---------- IPv6 ---------- */
function route6(st, d) { const r = []; for (const e of st.eps) if (e.d === d && e.up) for (const a of e.v6) { r.push({ code: 'C', net: a.n & v6mask(a.len), len: a.len, ad: 0, nh: [{ intf: e.n }] }); r.push({ code: 'L', net: a.n, len: 128, ad: 0, nh: [{ intf: e.n }] }); }
  for (const s of d.c.routes6) { const p = I.v6p(s.pfx); let nh = null; if (s.intf) { const e = I.ep(st, d, s.intf); if (!e || !e.up) continue; nh = { intf: s.intf, ip: s.nh }; } else { const via = lpm6(r, v6n(s.nh)); if (!via || via.code === 'L') continue; nh = { ip: s.nh, intf: via.nh[0].intf }; } r.push({ code: p.len === 0 ? 'S' : 'S', net: p.n & v6mask(p.len), len: p.len, ad: s.ad || 1, nh: [nh] }); }
  return r; }
const lpm6 = (tbl, n) => { let best = null; for (const r of tbl) if ((n & v6mask(r.len)) === r.net && (!best || r.len > best.len || (r.len === best.len && r.ad < best.ad))) best = r; return best; };

/* ---------- DHCP ---------- */
function dhcp(W, st) {
  const used = new Set(); for (const e of st.eps) for (const a of e.v4) used.add(a.ip);
  const pcs = devs(W).filter(d => d.kind === 'pc' && d.c.dhcp).sort((a, b) => a.name.localeCompare(b.name));
  for (const pc of pcs) { const me = I.ep(st, pc, 'eth0'); if (!me || !me.up) continue;
    const rtrs = st.eps.filter(e => e !== me && e.seg === me.seg && e.d.kind !== 'pc' && e.up && e.v4.length);
    let got = null;
    for (const g of rtrs) { const servers = [];
      for (const P of Object.values(g.d.c.pools)) servers.push({ srv: g.d, P, relay: g.v4[0].ip });
      for (const h of g.f.helper || []) { const t = owner(st, h); if (t && t.d.kind !== 'pc' && pathOk(W, st, g.d, h)) for (const P of Object.values(t.d.c.pools)) servers.push({ srv: t.d, P, relay: g.v4[0].ip }); }
      for (const s of servers) { const P = s.P; if (!P.net) continue; const len = mlen(P.mask); if (!I.inNet(s.relay, P.net, len)) continue;
        const ex = a => s.srv.c.dhcpEx.some(([x, y]) => ip2n(a) >= ip2n(x) && ip2n(a) <= ip2n(y || x));
        const base = (ip2n(P.net) & lmask(len)) >>> 0; for (let k = 1; k < Math.pow(2, 32 - len) - 1; k++) { const a = n2ip(base + k); if (ex(a) || used.has(a)) continue; got = { ip: a, len, gw: P.gw, dns: P.dns, srv: s.srv.name, pool: Object.keys(s.srv.c.pools).find(n => s.srv.c.pools[n] === P) }; used.add(a); break; }
        if (got) break; }
      if (got) break; }
    if (got) { st.lease[pc.name] = got; me.v4.push({ ip: got.ip, len: got.len }); } }
}
const owner = (st, ip) => st.eps.find(e => e.up && (e.v4.some(a => a.ip === ip) || (e.vip || []).includes(ip)));
I.owner = owner;
const pathOk = (W, st, from, ip) => { const r = I.send(W, from, ip, { proto: 'udp', dport: 67, noNat: true }, st); return r.ok; };

/* ---------- packet walk ---------- */
// one direction; returns {ok, at, hops, err:'.'|'U', why}
I.walk = (W, st, from, p, opt = {}) => {
  let d = from, arrive = null; const hops = []; const nat = opt.nat || [];
  for (let ttl = 0; ttl < 30; ttl++) {
    const vrf = arrive ? vrfOf(arrive) : (opt.vrf || null);
    if (arrive && d.kind !== 'pc' && arrive.f && arrive.f.acl.in) { const r = I.aclCheck(d, arrive.f.acl.in, p); if (!r.ok) return { err: 'U', why: 'ACL ' + arrive.f.acl.in + ' (in) on ' + d.c.host + ' ' + I.short(arrive.n) + ' dropped it', hops, at: d }; }
    // outside -> inside: undo NAT
    if (arrive && arrive.f && arrive.f.nat === 'outside') { const tr = nat.find(t => t.dev === d.name && t.glob === p.dst && (!t.peer || t.peer === p.src)) || d.c.natStatic.map(s => ({ loc: s[0], glob: s[1] })).find(t => t.glob === p.dst); if (tr) p = Object.assign({}, p, { dst: tr.loc }); }
    const mineEp = st.eps.find(e => e.d === d && e.up && (d.kind === 'pc' || vrfOf(e) === vrf) && (e.v4.some(a => a.ip === p.dst) || (e.vip || []).includes(p.dst)));
    if (mineEp) return { ok: true, at: d, hops, p, ep: mineEp };
    let nhIp, out;
    if (d.kind === 'pc' || !L3(d)) { if (arrive) return { err: '.', why: d.name + ' does not route', hops };
      const me = d.kind === 'pc' ? I.ep(st, d, 'eth0') : st.eps.find(e => e.d === d && e.up && e.v4.length); if (!me || !me.v4.length) return { err: '.', why: d.name + ' has no IP address', hops, noip: true };
      const a = me.v4[0]; const gw = d.kind === 'pc' ? (st.lease[d.name] ? st.lease[d.name].gw : d.c.gw) : d.c.defGw; nhIp = I.inNet(p.dst, a.ip, a.len) ? p.dst : gw; out = me; if (!nhIp) return { err: '.', why: d.name + ' has no default gateway', hops, nogw: true };
      if (!I.inNet(nhIp, a.ip, a.len)) return { err: '.', why: 'the gateway ' + nhIp + ' of ' + d.name + ' is not in its subnet', hops, nogw: true }; }
    else { const tbl = st.rt[VK(d, vrf)] || []; const pbr = arrive && arrive.f && arrive.f.policy && I.pbr ? I.pbr(st, d, arrive, p) : null;
      if (pbr) { out = pbr.out; nhIp = pbr.nh; } else {
      let r = lpm(tbl, p.dst); if (r && r.code === 'L') r = null; if (!r) return { err: arrive ? 'U' : '.', why: d.c.host + ' has no route to ' + p.dst + (vrf ? ' in VRF ' + vrf : ''), hops, at: d };
      const h = r.nh[0]; if (h.intf === 'Null0') return { err: 'U', why: d.c.host + ' drops it: the best route ' + n2ip(r.net) + '/' + r.len + ' points to Null0', hops, at: d }; out = I.ep(st, d, h.intf); nhIp = h.ip && !(r.code === 'C') ? h.ip : p.dst; if (r.code === 'S' && h.intf && !h.ip) nhIp = p.dst;
      if (h.rec) { const r2 = lpm(tbl, h.ip); if (r2) { out = I.ep(st, d, r2.nh[0].intf); if (r2.code !== 'C' && r2.nh[0].ip) nhIp = r2.nh[0].ip; } } }
      if (!out || !out.up) return { err: 'U', why: d.c.host + ' exit interface is down', hops };
      // inside -> outside NAT
      if (!opt.noNat && arrive && arrive.f && arrive.f.nat === 'inside' && out.f.nat === 'outside') { const st1 = d.c.natStatic.find(s => s[0] === p.src); if (st1) { nat.push({ dev: d.name, loc: p.src, glob: st1[1], peer: null }); p = Object.assign({}, p, { src: st1[1] }); }
        else for (const n of d.c.nat) { if (n.rmap ? I.rmapEval && I.rmapEval(d, n.rmap, { pkt: p, out: out.n }).permit : I.aclCheck(d, n.acl, { src: p.src }).ok && d.c.acls[n.acl]) { const ge = I.ep(st, d, n.intf); if (!ge || !ge.v4.length) break; nat.push({ dev: d.name, loc: p.src, glob: ge.v4[0].ip, peer: p.dst, proto: p.proto }); (d.rt.nat = d.rt.nat || []).push({ proto: p.proto, ig: ge.v4[0].ip, il: p.src, og: p.dst }); d.rt.nat = d.rt.nat.slice(-12); p = Object.assign({}, p, { src: ge.v4[0].ip }); break; } } }
      if (out.f.acl.out) { const r3 = I.aclCheck(d, out.f.acl.out, p); if (!r3.ok) return { err: 'U', why: 'ACL ' + out.f.acl.out + ' (out) on ' + d.c.host + ' ' + I.short(out.n) + ' dropped it', hops, at: d }; } }
    const next = st.eps.find(e => e !== out && e.seg === out.seg && e.up && (e.v4.some(a => a.ip === nhIp) || (e.vip || []).includes(nhIp)));
    if (!next) return { err: '.', why: (d.kind === 'pc' ? d.name : d.c.host) + ': nobody answers ARP for ' + nhIp + ' on ' + (d.kind === 'pc' ? 'eth0' : I.short(out.n)), hops, at: d };
    hops.push(next.v4.find(a => a.ip === nhIp) ? nhIp : next.v4[0] ? next.v4[0].ip : nhIp); d = next.d; arrive = next; }
  return { err: '.', why: 'routing loop', hops };
};
I.src = (st, d, dst, srcIf, vrf) => { if (d.kind === 'pc') { const e = I.ep(st, d, 'eth0'); return e && e.v4[0] ? e.v4[0].ip : null; } if (srcIf) { const e = I.ep(st, d, srcIf); return e && e.v4[0] ? e.v4[0].ip : null; }
  if (!L3(d)) { const e = st.eps.find(x => x.d === d && x.up && x.v4.length); return e ? e.v4[0].ip : null; } const r = lpm(st.rt[VK(d, vrf)] || [], dst); if (!r || r.nh[0].intf === 'Null0') return null; let e = I.ep(st, d, r.nh[0].intf); if (r.nh[0].rec) { const r2 = lpm(st.rt[VK(d, vrf)], r.nh[0].ip); if (r2) e = I.ep(st, d, r2.nh[0].intf); } return e && e.v4[0] ? e.v4[0].ip : null; };
// round trip
I.send = (W, from, dst, opt = {}, st) => { st = st || I.state(W); const src = opt.src || I.src(st, from, dst, opt.srcIf, opt.vrf); if (!src) return { ok: false, err: '.', why: 'no source address' };
  const nat = []; const p = { src, dst, proto: opt.proto || 'icmp', dport: opt.dport, sport: 50000 + Math.floor(Math.random() * 9000) };
  const a = I.walk(W, st, from, p, { nat, noNat: opt.noNat, vrf: opt.vrf }); if (!a.ok) return Object.assign({ ok: false }, a);
  const back = { src: a.p.dst, dst: a.p.src, proto: p.proto, sport: p.dport, dport: p.sport, reply: true, icmp: 'echo-reply' };
  const b = I.walk(W, st, a.at, back, { nat, noNat: opt.noNat, vrf: a.ep && a.ep.f ? vrfOf(a.ep) : null }); if (!b.ok || b.at !== from) return Object.assign({ ok: false }, b, { why: 'reply lost: ' + (b.why || 'wrong host') });
  return { ok: true, hops: a.hops, at: a.at, ep: a.ep, src }; };
// IPv6 one-way + back, no NAT/ACL
I.send6 = (W, from, dst6, st) => { st = st || I.state(W); const dn = v6n(dst6); if (dn == null) return { ok: false };
  const walk = (d, dst) => { const hops = []; let arrive = null; for (let t = 0; t < 30; t++) { const mine = st.eps.find(e => e.d === d && e.up && e.v6.some(a => a.n === dst)); if (mine) return { ok: true, at: d, hops };
      let out, nh; if (d.kind === 'pc') { if (arrive) return { why: 'host' }; const me = I.ep(st, d, 'eth0'); if (!me.v6.length) return { why: d.name + ' has no IPv6 address' }; const a = me.v6[0]; out = me; nh = ((dst & v6mask(a.len)) === (a.n & v6mask(a.len))) ? dst : (d.c.v6gw ? v6n(d.c.v6gw) : null); if (nh == null) return { why: d.name + ' has no IPv6 gateway' }; }
      else { if (arrive && !d.c.v6Routing) return { why: d.c.host + ' does not route IPv6 (ipv6 unicast-routing)' }; const r = lpm6(st.rt6[d.name] || [], dst); if (!r || r.code === 'L') return { why: d.c.host + ' has no IPv6 route to ' + v6s(dst) }; out = I.ep(st, d, r.nh[0].intf); nh = r.code === 'C' ? dst : (r.nh[0].ip ? v6n(r.nh[0].ip) : dst); }
      const next = st.eps.find(e => e !== out && e.seg === out.seg && e.up && e.v6.some(a => a.n === nh)); if (!next) return { why: 'no neighbor ' + v6s(nh) }; hops.push(v6s(nh)); d = next.d; arrive = next; } return { why: 'loop' }; };
  const me = from.kind === 'pc' ? I.ep(st, from, 'eth0') : null; let srcN;
  if (from.kind === 'pc') { if (!me || !me.v6.length) return { ok: false, why: 'no IPv6 address' }; srcN = me.v6[0].n; } else { const r = lpm6(st.rt6[from.name] || [], dn); if (!r) return { ok: false, why: 'no route' }; const e = I.ep(st, from, r.nh[0].intf); if (!e || !e.v6.length) return { ok: false }; srcN = e.v6[0].n; }
  const a = walk(from, dn); if (!a.ok) return { ok: false, why: a.why }; const b = walk(a.at, srcN); if (!b.ok || b.at !== from) return { ok: false, why: 'reply lost: ' + (b.why || '') }; return { ok: true, hops: a.hops }; };

/* ---------- console events (link and OSPF changes) ---------- */
I.snapshot = d => { if (!d.W) return null; const st = I.state(d.W); const s = {}; for (const x of devs(d.W)) { if (x.kind === 'pc') continue; for (const n of Object.keys(x.c.ifs)) s[x.name + '|' + n] = [x.c.ifs[n].shut ? 'admin' : st.upOf(x, n) ? 'up' : 'down', st.errd[x.name + '|' + n] || null];
  for (const nb of st.nbr[x.name] || []) if (!nb.bad && /^FULL/.test(nb.state)) s['N|' + x.name + '|' + nb.rid + '|' + nb.intf] = 1; } return s; };
I.events = (d, before) => {
  if (!before || !d.W) { const l = d.rt.log.splice(0).map(m => I.stamp() + m).join('\n'); return l; }
  d.W.ver = (d.W.ver || 0) + 0; const after = I.snapshot(d); const out = {};
  const push = (dev, m) => (out[dev] = out[dev] || []).push(I.stamp() + m);
  for (const [k, v] of Object.entries(after)) { if (k.startsWith('N|')) { if (!before[k]) { const [, dev, rid, intf] = k.split('|'); push(dev, '%OSPF-5-ADJCHG: Process ' + Object.keys(d.W.devs[dev].c.ospf)[0] + ', Nbr ' + rid + ' on ' + intf + ' from LOADING to FULL, Loading Done'); } continue; }
    const b = before[k]; if (!b) continue; const [dev, n] = k.split('|'); if (b[0] === v[0] && b[1] === v[1]) continue;
    if (v[1] === 'bpduguard' && b[1] !== v[1]) { push(dev, '%SPANTREE-2-BLOCK_BPDUGUARD: Received BPDU on port ' + n + ' with BPDU Guard enabled. Disabling port.'); push(dev, '%PM-4-ERR_DISABLE: bpduguard error detected on ' + I.short(n) + ', putting ' + I.short(n) + ' in err-disable state'); continue; }
    const phys = I.isPhys(n) || /^(Port-channel|Vlan|Loopback)/.test(n);
    if (v[0] === 'admin') push(dev, '%LINK-5-CHANGED: Interface ' + n + ', changed state to administratively down');
    else if (phys && !I.parent(n)) push(dev, '%LINK-3-UPDOWN: Interface ' + n + ', changed state to ' + v[0]);
    if (!I.parent(n)) push(dev, '%LINEPROTO-5-UPDOWN: Line protocol on Interface ' + n + ', changed state to ' + (v[0] === 'up' ? 'up' : 'down')); }
  for (const k of Object.keys(before)) if (k.startsWith('N|') && !after[k]) { const [, dev, rid, intf] = k.split('|'); push(dev, '%OSPF-5-ADJCHG: Process ' + (Object.keys(d.W.devs[dev].c.ospf)[0] || 1) + ', Nbr ' + rid + ' on ' + intf + ' from FULL to DOWN, Neighbor Down: Interface down or detached'); }
  for (const [dev, l] of Object.entries(out)) if (dev !== d.name) d.W.devs[dev].rt.logBuf.push(...l);
  const own = d.rt.log.splice(0).map(m => I.stamp() + m); return own.concat(out[d.name] || []).join('\n');
};

/* ---------- ping, traceroute, ssh, telnet ---------- */
I.ping = (x, target, srcIf, vrf) => { const W = x.d.W, d = x.d; const st = I.state(W); if (srcIf && d.c.ifs[srcIf] && d.c.ifs[srcIf].vrf) vrf = d.c.ifs[srcIf].vrf;
  if (v6n(target) != null) { const r = I.send6(W, d, target, st); return 'Type escape sequence to abort.\nSending 5, 100-byte ICMP Echos to ' + target.toUpperCase() + ', timeout is 2 seconds:\n' + (r.ok ? '!!!!!\nSuccess rate is 100 percent (5/5), round-trip min/avg/max = 1/1/3 ms' : '.....\nSuccess rate is 0 percent (0/5)'); }
  let ip = target; if (ip2n(ip) == null) { const t = devs(W).find(y => I.hostOf(y).toLowerCase() === ip.toLowerCase()); if (!t || !d.c.lookup) return 'Translating "' + target + '"' + (d.c.lookup ? '...domain server (255.255.255.255)' : '') + '\n% Unrecognized host or address, or protocol not running.'; return 'Translating "' + target + '"...domain server (255.255.255.255)\n% Unrecognized host or address, or protocol not running.'; }
  const r = I.send(W, d, ip, { srcIf, vrf }, st); d.rt.arp = d.rt.arp || {}; const first = r.ok && !d.rt.arp[ip]; if (r.ok) d.rt.arp[ip] = 1;
  const marks = r.ok ? (first ? '.!!!!' : '!!!!!') : r.err === 'U' ? 'U.U.U' : '.....';
  const ok = (marks.match(/!/g) || []).length;
  return 'Type escape sequence to abort.\nSending 5, 100-byte ICMP Echos to ' + ip + ', timeout is 2 seconds:\n' + (srcIf ? 'Packet sent with a source address of ' + I.src(st, d, ip, srcIf) + '\n' : '') + marks + '\nSuccess rate is ' + ok * 20 + ' percent (' + ok + '/5)' + (ok ? ', round-trip min/avg/max = 1/' + (1 + r.hops.length) + '/' + (3 + r.hops.length) + ' ms' : ''); };
I.trace = (x, ip) => { const W = x.d.W, st = I.state(W); if (ip2n(ip) == null) return '% Unrecognized host or address.'; const r = I.send(W, x.d, ip, {}, st); const a = I.walk(W, st, x.d, { src: I.src(st, x.d, ip) || '0.0.0.0', dst: ip, proto: 'udp', dport: 33434 }, { nat: [] });
  let out = 'Type escape sequence to abort.\nTracing the route to ' + ip + '\nVRF info: (vrf in name/id, vrf out name/id)\n'; (a.hops || []).forEach((h, i) => { out += lpad(i + 1, 2) + ' ' + h + ' ' + (i + 1) + ' msec ' + (i + 1) + ' msec ' + (i + 2) + ' msec\n'; }); if (!a.ok) for (let i = (a.hops || []).length; i < (a.hops || []).length + 3; i++) out += lpad(i + 1, 2) + '  *  *  * \n'; return out.trimEnd(); };
const remote = (x, ip, proto, port) => { const W = x.d.W, st = I.state(W); const t = owner(st, ip); const r = I.send(W, x.d, ip, { proto: 'tcp', dport: port }, st); if (!t || !r.ok) return { err: '% Connection timed out; remote host not responding' };
  const y = t.d; if (y.kind === 'pc') return { err: '% Connection refused by remote host' }; const vty = y.c.lines.vty; const tr = vty.transport;
  if (!(tr === 'all' || tr.includes(proto))) return { err: '% Connection refused by remote host' }; if (proto === 'ssh' && !(y.c.keys >= 768 || (y.c.keys && y.c.sshVer !== '2'))) return { err: '% Connection refused by remote host' };
  if (vty.acl && !I.aclCheck(y, vty.acl, { src: r.src }).ok) return { err: '% Connection refused by remote host' }; return { y, vty, src: r.src }; };
const loginTo = (x, y, vty, user, banner) => { const S = x.S; const go = (priv) => { S.stack.push({ d: y, mode: priv ? 'priv' : 'user', ctx: null, remote: true }); return ''; };
  if (vty.local) { const u = y.c.users[user]; let tries = 0; const ask = () => { S.pending = { prompt: 'Password: ', secret: true, cb: p => { if (u && (u.secret === p || u.pw === p)) return (banner ? '\n' + banner + '\n' : '') + go(u.priv === 15); if (++tries >= 3) return '% Authentication failed\n\n[Connection to ' + y.c.host + ' closed by foreign host]\n'; ask(); return '% Authentication failed\n'; } }; }; ask(); return ''; }
  if (vty.login) { if (!vty.pw) return 'Password required, but none set\n\n[Connection to ' + y.c.host + ' closed by foreign host]'; S.pending = { prompt: 'Password: ', secret: true, cb: p => p === vty.pw ? (banner ? banner + '\n' : '') + go(false) : '% Bad passwords\n' }; return ''; }
  return go(false); };
I.ssh = (x, user, ip) => { const r = remote(x, ip, 'ssh', 22); if (r.err) return r.err; return loginTo(x, r.y, r.vty, user, r.y.c.banner); };
I.telnet = (x, ip) => { const r = remote(x, ip, 'telnet', 23); if (r.err) return 'Trying ' + ip + ' ...\n' + r.err; if (r.vty.local) { x.S.pending = { prompt: 'Trying ' + ip + ' ... Open\n' + (r.y.c.banner ? r.y.c.banner + '\n' : '') + '\nUser Access Verification\n\nUsername: ', cb: u => loginTo(x, r.y, r.vty, u.trim(), null) }; return ''; } return 'Trying ' + ip + ' ... Open\n' + loginTo(x, r.y, r.vty, null, r.y.c.banner); };
I.leave = (S, io) => { const f = S.stack.pop(); if (S.stack.length) return '\n[Connection to ' + I.hostOf(f.d) + ' closed by foreign host]';
  S.stack.push({ d: f.d, mode: 'user', ctx: null }); I.consoleLogin(S, f.d); return '\n\n\n' + f.d.c.host + ' con0 is now available\n\n\n\n\n\nPress RETURN to get started.\n'; };
I.consoleLogin = (S, d, first) => { const con = d.c.lines.con; S.pending = { prompt: '', cb: () => {
  const ban = d.c.banner ? d.c.banner + '\n' : ''; if (con.local) { S.pending = { prompt: ban + '\nUser Access Verification\n\nUsername: ', cb: u => { S.pending = { prompt: 'Password: ', secret: true, cb: p => { const x = d.c.users[u.trim()]; if (x && (x.secret === p || x.pw === p)) { if (x.priv === 15) I.top(S).mode = 'priv'; return ''; } I.consoleLogin(S, d); return '% Login invalid\n'; } }; return ''; } }; return ''; }
  if (con.login && con.pw) { S.pending = { prompt: ban + '\nUser Access Verification\n\nPassword: ', secret: true, cb: p => { if (p === con.pw) return ''; I.consoleLogin(S, d); return '% Password:  timeout expired!\n'.slice(0, 0) + '% Bad passwords\n'; } }; return ''; }
  return ban; } }; };
I.reload = x => { const d = x.d, S = x.S; const remote = S.stack.length > 1 && I.top(S).d === d; I.reloadDev(d); if (remote) { d.W.ver = (d.W.ver || 0) + 1; S.stack.pop(); return '\n[Connection to ' + d.c.host + ' closed by foreign host]'; } d.W.ver = (d.W.ver || 0) + 1; while (S.stack.length > 1) S.stack.pop(); S.stack[0] = { d: S.stack[0].d, mode: S.stack[0].d.kind === 'pc' ? 'pc' : 'user', ctx: null };
  const boot = '\n%SYS-5-RELOAD: Reload requested by console. Reload Reason: Reload Command.\nSystem Bootstrap, Version 16.9(4r), RELEASE SOFTWARE\nInitializing Hardware ...\n\nCisco IOS Software, ' + (d.kind === 'router' ? 'ISR Software (X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 16.9.4' : 'C2960 Software (C2960-LANBASEK9-M), Version 15.2(7)E2') + ', RELEASE SOFTWARE (fc2)\n' + (d.s ? '' : '\n         --- System Configuration Dialog ---\n\nWould you like to enter the initial configuration dialog? [yes/no]: no\n') + '\nPress RETURN to get started!\n';
  if (S.stack[0].d === d) I.consoleLogin(S, d); return boot; };

/* ---------- show ---------- */
const sh = (spec, f) => I.def('show', spec, f);
I.show = (x, rest) => { const parts = rest.split(/\s+\|\s+/); const r = I.parse('show', parts[0], true); if (r.err) return r.err.replace(/^\s*\^/, m => '      ' + m); let out = r.spec.f(x, r.vals) || '';
  if (parts[1]) { const m = parts[1].match(/^(i|in|inc|incl|include|e|ex|exclude|b|be|begin|s|se|sec|section)\s+(.+)$/i); if (!m) return "% Invalid input detected at '^' marker."; const re = new RegExp(m[2], 'i'); const L = out.split('\n'); const k = m[1][0].toLowerCase();
    if (k === 'i') out = L.filter(l => re.test(l)).join('\n'); else if (k === 'e') out = L.filter(l => !re.test(l)).join('\n'); else if (k === 'b') { const i = L.findIndex(l => re.test(l)); out = i < 0 ? '' : L.slice(i).join('\n'); }
    else { const o = []; for (let i = 0; i < L.length; i++) if (re.test(L[i]) && !/^\s/.test(L[i])) { o.push(L[i]); while (i + 1 < L.length && /^\s/.test(L[i + 1])) o.push(L[++i]); } out = o.join('\n'); } }
  return out; };
const ST = x => I.state(x.d.W);
const ifState = (x, d, n) => { const f = d.c.ifs[n]; const st = ST(x); if (f.shut) return ['administratively down', 'down']; if (st.errd[d.name + '|' + n]) return ['down', 'down (err-disabled)']; const u = st.upOf(d, n); return u ? ['up', 'up'] : ['down', 'down']; };
sh('running-config', x => I.runCfg(x.d));
sh('running-config interface <if>', (x, v) => { const all = I.runCfg(x.d).split('\n'); const i = all.indexOf('interface ' + v[0]); if (i < 0) return "% Invalid input detected at '^' marker."; const o = ['Building configuration...', '', 'Current configuration : 120 bytes', '!']; o.push(all[i]); for (let k = i + 1; k < all.length && /^ /.test(all[k]); k++) o.push(all[k]); o.push('end'); return o.join('\n'); });
sh('startup-config', x => x.d.s ? I.runCfg(x.d, x.d.s).replace('Current configuration', 'Using 1873 out of 33554432 bytes\n!\n! Last configuration change').replace('Building configuration...\n\n', '') : 'startup-config is not present');
sh('ip interface brief', x => { const d = x.d, st = ST(x); let o = pad('Interface', 27) + pad('IP-Address', 16) + 'OK? Method Status                Protocol\n';
  for (const n of Object.keys(d.c.ifs).sort(I.ifSort)) { const f = d.c.ifs[n]; const [s, p] = ifState(x, d, n); const ip = f.ip ? f.ip[0] : f.dhcp ? 'unassigned' : 'unassigned'; o += pad(n, 27) + pad(ip, 16) + 'YES ' + pad(f.ip ? 'manual' : f.dhcp ? 'DHCP' : 'unset', 7) + pad(s, 22) + p.replace(' (err-disabled)', '') + '\n'; } return o.trimEnd(); });
sh('ipv6 interface brief', x => { const d = x.d, st = ST(x); let o = ''; for (const n of Object.keys(d.c.ifs).sort(I.ifSort)) { const f = d.c.ifs[n]; const [s, p] = ifState(x, d, n); o += pad(n, 23) + '[' + s + '/' + p + ']\n'; const e = I.ep(st, d, n); const ll = f.v6.find(a => /link-local/.test(a));
  if (f.v6.length || f.v6en) { o += '    ' + (ll ? ll.split(' ')[0] : 'FE80::' + d.mac.replace(/\./g, '').slice(6, 10).toUpperCase() + ':' + d.mac.replace(/\./g, '').slice(8).toUpperCase()) + '\n'; for (const a of (e ? e.v6 : [])) o += '    ' + v6s(a.n) + '\n'; } else o += '    unassigned\n'; } return o.trimEnd(); });
sh('interfaces', x => Object.keys(x.d.c.ifs).sort(I.ifSort).map(n => ifDetail(x, n)).join('\n'));
sh('interfaces <if>', (x, v) => x.d.c.ifs[v[0]] ? ifDetail(x, v[0]) : "% Invalid input detected at '^' marker.");
const ifDetail = (x, n) => { const d = x.d, f = d.c.ifs[n]; const [s, p] = ifState(x, d, n); return n + ' is ' + s + ', line protocol is ' + p + '\n  Hardware is ' + (/Gigabit/.test(n) ? 'iGbE' : /Fast/.test(n) ? 'Fast Ethernet' : n.replace(/\d.*/, '')) + ', address is ' + d.mac + ' (bia ' + d.mac + ')\n' + (f.desc ? '  Description: ' + f.desc + '\n' : '') + (f.ip ? '  Internet address is ' + f.ip[0] + '/' + mlen(f.ip[1]) + '\n' : '') + '  MTU 1500 bytes, BW ' + (f.bw || (/Fast/.test(n) ? 100000 : 1000000)) + ' Kbit/sec, DLY 10 usec,\n' + (f.enc ? '  Encapsulation 802.1Q Virtual LAN, Vlan ID  ' + f.enc + '.\n' : '  Encapsulation ARPA, loopback not set\n') + '  Full-duplex, ' + (/Fast/.test(n) ? '100Mb/s' : '1000Mb/s') + ', media type is RJ45'; };
sh('interfaces status', x => { const d = x.d, st = ST(x); if (d.kind !== 'switch') return "% Invalid input detected at '^' marker."; let o = pad('Port', 10) + pad('Name', 19) + pad('Status', 13) + pad('Vlan', 11) + 'Duplex  Speed Type\n';
  for (const n of Object.keys(d.c.ifs).filter(k => d.c.ifs[k].sw && (I.isPhys(k) || /^Port-channel/.test(k))).sort(I.ifSort)) { const f = d.c.ifs[n]; const k = d.name + '|' + n; const stt = f.shut ? 'disabled' : st.errd[k] ? 'err-disabled' : st.upOf(d, n) ? 'connected' : 'notconnect'; const tr = st.trunk[k] || (f.ch && st.bundle[k] === 'P' && st.trunk[d.name + '|Port-channel' + f.ch.grp]);
    o += pad(I.short(n), 10) + pad(f.desc.slice(0, 18), 19) + pad(stt, 13) + pad(tr ? 'trunk' : f.sw.access, 11) + pad(stt === 'connected' ? 'a-full' : 'auto', 8) + pad(stt === 'connected' ? (/Fast/.test(n) ? 'a-100' : 'a-1000') : 'auto', 6) + (/Fast/.test(n) ? '10/100BaseTX' : /Port/.test(n) ? '' : '10/100/1000BaseTX') + '\n'; } return o.trimEnd(); });
sh('interfaces trunk', x => { const d = x.d, st = ST(x); const tr = Object.keys(d.c.ifs).filter(n => st.trunk[d.name + '|' + n] && st.upOf(d, n)).sort(I.ifSort); if (!tr.length) return ''; const f = n => d.c.ifs[n].sw;
  const act = n => Object.keys(d.c.vlans).map(Number).filter(v => f(n).allowed === 'all' || f(n).allowed.includes(v));
  return '\n' + pad('Port', 12) + pad('Mode', 13) + pad('Encapsulation', 14) + pad('Status', 14) + 'Native vlan\n' + tr.map(n => pad(I.short(n), 12) + pad(f(n).mode === 'trunk' ? 'on' : f(n).mode, 13) + pad('802.1q', 14) + pad('trunking', 14) + f(n).native).join('\n') +
    '\n\n' + pad('Port', 12) + 'Vlans allowed on trunk\n' + tr.map(n => pad(I.short(n), 12) + (f(n).allowed === 'all' ? '1-4094' : I.vstr(f(n).allowed) || 'none')).join('\n') +
    '\n\n' + pad('Port', 12) + 'Vlans allowed and active in management domain\n' + tr.map(n => pad(I.short(n), 12) + (I.vstr(act(n)) || 'none')).join('\n') +
    '\n\n' + pad('Port', 12) + 'Vlans in spanning tree forwarding state and not pruned\n' + tr.map(n => pad(I.short(n), 12) + (I.vstr(act(n)) || 'none')).join('\n'); });
sh('interfaces <if> switchport', (x, v) => { const f = x.d.c.ifs[v[0]]; if (!f || !f.sw) return "% Invalid input detected at '^' marker."; const st = ST(x); const tr = st.trunk[x.d.name + '|' + v[0]];
  return 'Name: ' + I.short(v[0]) + '\nSwitchport: Enabled\nAdministrative Mode: ' + (f.sw.mode === 'trunk' ? 'trunk' : f.sw.mode === 'access' ? 'static access' : 'dynamic ' + f.sw.mode) + '\nOperational Mode: ' + (tr ? 'trunk' : st.upOf(x.d, v[0]) ? 'static access' : 'down') + '\nAdministrative Trunking Encapsulation: dot1q\nNegotiation of Trunking: ' + (f.sw.nonego ? 'Off' : 'On') + '\nAccess Mode VLAN: ' + f.sw.access + ' (' + ((x.d.c.vlans[f.sw.access] || {}).name || 'Inactive') + ')\nTrunking Native Mode VLAN: ' + f.sw.native + ' (' + ((x.d.c.vlans[f.sw.native] || {}).name || 'Inactive') + ')\nVoice VLAN: ' + (f.sw.voice || 'none') + '\nTrunking VLANs Enabled: ' + (f.sw.allowed === 'all' ? 'ALL' : I.vstr(f.sw.allowed)); });
sh('vlan brief', x => vlanShow(x)); sh('vlan', x => vlanShow(x));
const vlanShow = x => { const d = x.d, st = ST(x); if (d.kind !== 'switch') return "% Invalid input detected at '^' marker."; let o = '\n' + pad('VLAN', 5) + pad('Name', 33) + pad('Status', 10) + 'Ports\n---- -------------------------------- --------- -------------------------------\n';
  for (const [v, x2] of Object.entries(d.c.vlans).sort((a, b) => a[0] - b[0])) { const ports = Object.keys(d.c.ifs).filter(n => { const f = d.c.ifs[n]; if (!f.sw || !I.isPhys(n)) return false; if (st.trunk[d.name + '|' + n] || (f.ch && st.bundle[d.name + '|' + n] === 'P') || f.sw.mode === 'trunk') return false; return f.sw.access === +v; }).sort(I.ifSort).map(I.short);
    const lines = []; for (let i = 0; i < ports.length; i += 4) lines.push(ports.slice(i, i + 4).join(', ')); o += pad(v, 5) + pad(x2.name, 33) + pad('active', 10) + (lines[0] || '') + '\n' + lines.slice(1).map(l => ' '.repeat(48) + l + '\n').join(''); }
  return o + '1002 fddi-default                     act/unsup \n1003 token-ring-default               act/unsup \n1004 fddinet-default                  act/unsup \n1005 trnet-default                    act/unsup'; };
sh('etherchannel summary', x => { const d = x.d, st = ST(x); const grp = {}; for (const [n, f] of Object.entries(d.c.ifs)) if (f.ch) (grp[f.ch.grp] = grp[f.ch.grp] || []).push(n);
  let o = 'Flags:  D - down        P - bundled in port-channel\n        I - stand-alone s - suspended\n        H - Hot-standby (LACP only)\n        R - Layer3      S - Layer2\n        U - in use      f - failed to allocate aggregator\n\n        M - not in use, minimum links not met\n        u - unsuitable for bundling\n        w - waiting to be aggregated\n        d - default port\n\n\nNumber of channel-groups in use: ' + Object.keys(grp).length + '\nNumber of aggregators:           ' + Object.keys(grp).length + '\n\nGroup  Port-channel  Protocol    Ports\n------+-------------+-----------+-----------------------------------------------\n';
  for (const [g, l] of Object.entries(grp)) { const up = !!st.po[d.name + '|Port-channel' + g]; const m = d.c.ifs[l[0]].ch.mode; o += pad(g, 7) + pad('Po' + g + '(S' + (up ? 'U' : 'D') + ')', 14) + pad(/active|passive/.test(m) ? 'LACP' : /desirable|auto/.test(m) ? 'PAgP' : '-', 12) + l.sort(I.ifSort).map(n => I.short(n) + '(' + (st.bundle[d.name + '|' + n] || 'D') + ')').join(' ') + '\n'; } return o.trimEnd(); });
sh('spanning-tree', x => stpShow(x, null)); sh('spanning-tree vlan <n>', (x, v) => stpShow(x, +v[0]));
const stpShow = (x, only) => { const d = x.d, st = ST(x); if (d.kind !== 'switch') return "% Invalid input detected at '^' marker."; let o = '';
  for (const v of Object.keys(d.c.vlans).map(Number).filter(v => (only == null || v === only) && st.vlanAct[d.name].has(v))) { const r = st.stpRoot[v]; const me = (d.c.stpPrio[v] != null ? d.c.stpPrio[v] : 32768) + v;
    o += '\nVLAN' + String(v).padStart(4, '0') + '\n  Spanning tree enabled protocol ' + (d.c.stpMode === 'rapid-pvst' ? 'rstp' : d.c.stpMode === 'mst' ? 'mstp' : 'ieee') + '\n  Root ID    Priority    ' + r.prio + '\n             Address     ' + r.mac + '\n' + (r.dev === d.name ? '             This bridge is the root\n' : '             Cost        4\n             Port        1 (' + 'FastEthernet0/1)\n') + '             Hello Time   2 sec  Max Age 20 sec  Forward Delay 15 sec\n\n  Bridge ID  Priority    ' + me + '  (priority ' + (me - v) + ' sys-id-ext ' + v + ')\n             Address     ' + d.mac + '\n\nInterface           Role Sts Cost      Prio.Nbr Type\n------------------- ---- --- --------- -------- --------------------------------\n';
    for (const n of Object.keys(d.c.ifs).sort(I.ifSort)) { const f = d.c.ifs[n]; if (!f.sw || !st.upOf(d, n) || (f.ch && st.bundle[d.name + '|' + n] === 'P')) continue; const tr = st.trunk[d.name + '|' + n]; if (!(tr ? f.sw.allowed === 'all' || f.sw.allowed.includes(v) : f.sw.access === v)) continue; const edge = f.pf || (d.c.pfDefault && f.sw.mode === 'access');
      o += pad(I.short(n), 20) + pad(r.dev === d.name ? 'Desg' : tr ? 'Root' : 'Desg', 5) + 'FWD ' + pad(/Fast/.test(n) ? 19 : /Port/.test(n) ? 12 : 4, 10) + pad('128.' + (n.match(/(\d+)$/) || [0, 1])[1], 9) + (d.c.stpMode === 'rapid-pvst' ? 'P2p' : 'P2p') + (edge ? ' Edge' : '') + '\n'; } }
  return o || 'No spanning tree instance exists.'; };
sh('spanning-tree summary', x => 'Switch is in ' + x.d.c.stpMode + ' mode\nRoot bridge for: ' + (Object.entries(ST(x).stpRoot).filter(([, r]) => r.dev === x.d.name).map(([v]) => 'VLAN' + String(v).padStart(4, '0')).join(', ') || 'none') + '\nPortFast Default                         is ' + (x.d.c.pfDefault ? 'enabled' : 'disabled') + '\nPortFast BPDU Guard Default              is ' + (x.d.c.bgDefault ? 'enabled' : 'disabled'));
sh('port-security', x => { const d = x.d; let o = 'Secure Port  MaxSecureAddr  CurrentAddr  SecurityViolation  Security Action\n                (Count)       (Count)          (Count)\n---------------------------------------------------------------------------\n'; for (const n of Object.keys(d.c.ifs).sort(I.ifSort)) { const f = d.c.ifs[n]; if (!f.ps || f.ps.off) continue; o += lpad(I.short(n), 11) + lpad(f.ps.max, 15) + lpad(Math.min(1, f.ps.max), 13) + lpad(0, 18) + '         ' + f.ps.viol[0].toUpperCase() + f.ps.viol.slice(1) + '\n'; } return o + '---------------------------------------------------------------------------\nTotal Addresses in System (excluding one mac per port)     : 0\nMax Addresses limit in System (excluding one mac per port) : 4096'; });
sh('port-security interface <if>', (x, v) => { const f = x.d.c.ifs[v[0]]; if (!f || !f.ps) return 'Port Security              : Disabled'; const st = ST(x); const peer = st.peer[x.d.name + '|' + v[0]]; const pm = peer ? x.d.W.devs[peer[0]].mac : null;
  return 'Port Security              : ' + (f.ps.off ? 'Disabled' : 'Enabled') + '\nPort Status                : Secure-' + (st.upOf(x.d, v[0]) ? 'up' : 'down') + '\nViolation Mode             : ' + f.ps.viol[0].toUpperCase() + f.ps.viol.slice(1) + '\nAging Time                 : 0 mins\nAging Type                 : Absolute\nSecureStatic Address Aging : Disabled\nMaximum MAC Addresses      : ' + f.ps.max + '\nTotal MAC Addresses        : ' + (pm ? 1 : 0) + '\nConfigured MAC Addresses   : ' + f.ps.macs.length + '\nSticky MAC Addresses       : ' + (f.ps.sticky && pm ? 1 : 0) + '\nLast Source Address:Vlan   : ' + (pm || '0000.0000.0000') + ':' + f.sw.access + '\nSecurity Violation Count   : 0'; });
sh('mac address-table', x => { const d = x.d, st = ST(x); let o = '          Mac Address Table\n-------------------------------------------\n\nVlan    Mac Address       Type        Ports\n----    -----------       --------    -----\n';
  for (const e of st.eps) { if (e.d === d || !e.up) continue; for (const n of Object.keys(d.c.ifs)) { const f = d.c.ifs[n]; if (!f.sw || !I.isPhys(n)) continue; const pr = st.peer[d.name + '|' + n]; if (pr && pr[0] === e.d.name && (e.d.kind === 'pc' || pr[1] === e.n)) o += ' ' + pad(f.sw.access, 7) + pad(e.d.mac, 18) + pad('DYNAMIC', 12) + I.short(n) + '\n'; } } return o.trimEnd(); });
sh('cdp neighbors', x => { const d = x.d, st = ST(x); if (!d.c.cdp) return '% CDP is not enabled'; let o = 'Capability Codes: R - Router, T - Trans Bridge, B - Source Route Bridge\n                  S - Switch, H - Host, I - IGMP, r - Repeater, P - Phone\n\nDevice ID        Local Intrfce     Holdtme    Capability  Platform  Port ID\n';
  for (const n of Object.keys(d.c.ifs).sort(I.ifSort)) { if (!I.isPhys(n) || st.phys[d.name + '|' + n] !== 'up' || !d.c.ifs[n].cdp) continue; const pr = st.peer[d.name + '|' + n]; const pd = d.W.devs[pr[0]]; if (pd.kind === 'pc' || !pd.c.cdp || !pd.c.ifs[pr[1]].cdp) continue; o += pad(pd.c.host + (pd.c.domain ? '.' + pd.c.domain : ''), 17) + pad(I.short(n).replace(/(\D+)/, '$1 '), 18) + pad(163, 11) + pad(pd.kind === 'router' ? 'R B S I' : 'S I', 12) + pad(pd.kind === 'router' ? 'ISR4331' : 'WS-C2960', 10) + I.short(pr[1]).replace(/(\D+)/, '$1 ') + '\n'; }
  return o + '\nTotal cdp entries displayed : ' + (o.split('\n').length - 5); });
sh('lldp neighbors', x => { const d = x.d, st = ST(x); if (!d.c.lldp) return '% LLDP is not enabled'; let o = 'Device ID           Local Intf     Hold-time  Capability      Port ID\n'; let k = 0; for (const n of Object.keys(d.c.ifs).sort(I.ifSort)) { if (!I.isPhys(n) || st.phys[d.name + '|' + n] !== 'up') continue; const pr = st.peer[d.name + '|' + n]; const pd = d.W.devs[pr[0]]; if (pd.kind === 'pc' || !pd.c.lldp) continue; o += pad(pd.c.host, 20) + pad(I.short(n), 15) + pad(120, 11) + pad(pd.kind === 'router' ? 'R' : 'B', 16) + I.short(pr[1]) + '\n'; k++; } return o + '\nTotal entries displayed: ' + k; });

sh('ip route', x => routeShow(x, null)); sh('ip route {ospf|static|connected}', (x, v) => routeShow(x, v[0]));
const CODES = 'Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP\n       D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area \n       N1 - OSPF NSSA external type 1, N2 - OSPF NSSA external type 2\n       E1 - OSPF external type 1, E2 - OSPF external type 2\n       i - IS-IS, su - IS-IS summary, L1 - IS-IS level-1, L2 - IS-IS level-2\n       ia - IS-IS inter area, * - candidate default, U - per-user static route\n       o - ODR, P - periodic downloaded static route, H - NHRP, l - LISP\n       a - application route\n       + - replicated route, % - next hop override, p - overrides from PfR\n\n';
const routeShow = (x, filt, key) => { const d = x.d, st = ST(x); if (!L3(d)) return 'Default gateway is ' + (d.c.defGw || 'not set') + '\n\nHost               Gateway           Last Use    Total Uses  Interface\nICMP redirect cache is empty'; const tbl = (st.rt[key || d.name] || []).slice().sort((a, b) => a.net - b.net || a.len - b.len);
  const def = tbl.find(r => r.net === 0 && r.len === 0); let o = CODES + 'Gateway of last resort is ' + (def ? (def.nh[0].ip || '0.0.0.0') + ' to network 0.0.0.0' : 'not set') + '\n\n';
  const keep = r => !filt || (filt === 'ospf' && r.code[0] === 'O') || (filt === 'static' && r.code[0] === 'S') || (filt === 'connected' && /^[CL]$/.test(r.code)) || (filt === 'eigrp' && r.code[0] === 'D') || (filt === 'bgp' && r.code[0] === 'B');
  const major = {}; for (const r of tbl.filter(keep)) { if (r.net === 0 && r.len === 0) continue; const cls = (r.net >>> 24) < 128 ? 8 : (r.net >>> 24) < 192 ? 16 : 24; const m = n2ip((r.net & lmask(cls)) >>> 0) + '/' + cls; (major[m] = major[m] || []).push(r); }
  if (def && keep(def)) o += pad(def.code, 9) + '0.0.0.0/0 [' + def.ad + '/' + def.metric + '] via ' + (def.nh[0].ip || def.nh[0].intf) + (def.code[0] === 'O' ? ', 00:01:12, ' + def.nh[0].intf : '') + '\n';
  for (const [m, l] of Object.entries(major)) { const lens = new Set(l.map(r => r.len)); o += '      ' + m.split('/')[0] + '/' + m.split('/')[1] + ' is ' + (lens.size > 1 ? 'variably ' : '') + 'subnetted, ' + l.length + ' subnets' + (lens.size > 1 ? ', ' + lens.size + ' masks' : '') + '\n';
    for (const r of l) { const pfx = n2ip(r.net) + '/' + r.len; if (r.code === 'C' || r.code === 'L') o += pad(r.code, 9) + pad(pfx, 0) + ' is directly connected, ' + r.nh[0].intf + '\n'; else if (r.nh[0].intf === 'Null0' && !r.nh[0].ip) o += pad(r.code, 9) + pfx + (r.code[0] === 'S' ? ' is directly connected, Null0' : ' is a summary, 00:04:12, Null0') + '\n'; else r.nh.forEach((h, i) => { o += (i ? ' '.repeat(9) + ' '.repeat(pfx.length) : pad(r.code, 9) + pfx) + ' [' + r.ad + '/' + r.metric + '] via ' + (h.ip || h.intf) + (/^[OD]/.test(r.code) ? ', 00:0' + (3 + i) + ':1' + i + ', ' + h.intf : r.code[0] === 'B' ? ', 00:02:4' + i : h.ip && h.intf && !h.rec && d.c.routes.some(s => s.intf) ? ', ' + h.intf : '') + '\n'; }); } }
  return o.trimEnd(); };
sh('ipv6 route', x => { const d = x.d, st = ST(x); let o = 'IPv6 Routing Table - default - ' + (st.rt6[d.name] || []).length + ' entries\nCodes: C - Connected, L - Local, S - Static, U - Per-user Static route\n       B - BGP, R - RIP, H - NHRP, I1 - ISIS L1, I2 - ISIS L2\n       IA - ISIS interarea, IS - ISIS summary, D - EIGRP, EX - EIGRP external\n       O - OSPF Intra, OI - OSPF Inter, OE1 - OSPF ext 1, OE2 - OSPF ext 2\n\n';
  for (const r of st.rt6[d.name] || []) o += pad(r.code, 3) + v6s(r.net) + '/' + r.len + ' [' + r.ad + '/0]\n     via ' + (r.code === 'C' || r.code === 'L' ? r.nh[0].intf + ', ' + (r.code === 'C' ? 'directly connected' : 'receive') : (r.nh[0].ip || '') + (r.nh[0].intf ? ', ' + r.nh[0].intf : '')) + '\n'; return o.trimEnd(); });
sh('ip ospf neighbor', x => { const st = ST(x); const l = (st.nbr[x.d.name] || []); return '\nNeighbor ID     Pri   State           Dead Time   Address         Interface\n' + l.map(n => pad(n.rid, 16) + lpad(n.prio, 3) + '   ' + pad(n.state, 16) + pad('00:00:3' + (n.rid.length % 10), 12) + pad(n.addr, 16) + n.intf).join('\n'); });
sh('ip ospf interface brief', x => { const st = ST(x); const l = I.ospfIfs(st, x.d); return 'Interface    PID   Area            IP Address/Mask    Cost  State Nbrs F/C\n' + l.map(i => pad(I.short(i.n), 13) + pad(i.pid, 6) + pad(i.area, 16) + pad(i.ip + '/' + i.len, 19) + pad(i.cost, 6) + pad(i.pas && !i.lo ? 'DOWN' : i.lo ? 'LOOP' : i.type === 'point-to-point' ? 'P2P' : st.role.get(i) || 'DR', 6) + ((st.nbr[x.d.name] || []).filter(n => n.intf === i.n).length + '/' + (st.nbr[x.d.name] || []).filter(n => n.intf === i.n && /FULL/.test(n.state)).length)).join('\n'); });
sh('ip ospf interface <if>', (x, v) => { const st = ST(x); const i = I.ospfIfs(st, x.d).find(y => y.n === v[0]); if (!i) return v[0] + ' is ' + (st.upOf(x.d, v[0]) ? 'up' : 'down') + ', line protocol is ' + (st.upOf(x.d, v[0]) ? 'up' : 'down') + '\n  OSPF not enabled on this interface'; return v[0] + ' is up, line protocol is up \n  Internet Address ' + i.ip + '/' + i.len + ', Area ' + i.area + ', Attached via ' + (x.d.c.ifs[v[0]].ospf.pid ? 'Interface Enable' : 'Network Statement') + '\n  Process ID ' + i.pid + ', Router ID ' + i.rid + ', Network Type ' + (i.type === 'point-to-point' ? 'POINT_TO_POINT' : i.lo ? 'LOOPBACK' : 'BROADCAST') + ', Cost: ' + i.cost + '\n' + (i.type === 'broadcast' ? '  Transmit Delay is 1 sec, State ' + (st.role.get(i) || 'DR') + ', Priority ' + i.prio + '\n' : '') + '  Timer intervals configured, Hello ' + i.hello + ', Dead ' + i.dead + ', Wait ' + i.dead + ', Retransmit 5\n' + (i.pas ? '    No Hellos (Passive interface)\n' : '    Hello due in 00:00:0' + (i.hello % 10) + '\n') + '  Neighbor Count is ' + (st.nbr[x.d.name] || []).filter(n => n.intf === i.n).length + ', Adjacent neighbor count is ' + (st.nbr[x.d.name] || []).filter(n => n.intf === i.n && /FULL/.test(n.state)).length; });
sh('ip protocols', x => { const st = ST(x); let o = '*** IP Routing is NSF aware ***\n\nRouting Protocol is "application"\n  Sending updates every 0 seconds\n  Invalid after 0 seconds, hold down 0, flushed after 0\n  Outgoing update filter list for all interfaces is not set\n  Incoming update filter list for all interfaces is not set\n  Maximum path: 32\n  Routing for Networks:\n  Routing Information Sources:\n    Gateway         Distance      Last Update\n  Distance: (default is 4)\n';
  for (const P of Object.values(st.ospf).filter(P => P.d === x.d)) { const o2 = P.o; o += '\nRouting Protocol is "ospf ' + P.pid + '"\n  Outgoing update filter list for all interfaces is not set\n  Incoming update filter list for all interfaces is not set\n  Router ID ' + (P.rid || '0.0.0.0') + '\n' + (o2.dio ? '  It is an autonomous system boundary router\n' : '') + '  Number of areas in this router is ' + new Set(P.ifs.map(i => i.area)).size + '. ' + new Set(P.ifs.map(i => i.area)).size + ' normal 0 stub 0 nssa\n  Maximum path: 4\n  Routing for Networks:\n' + o2.nets.map(n => '    ' + n[0] + ' ' + n[1] + ' area ' + n[2]).join('\n') + (o2.nets.length ? '\n' : '') + '  Routing on Interfaces Configured Explicitly (Area ' + (P.ifs.find(i => x.d.c.ifs[i.n].ospf.pid) || { area: 0 }).area + '):\n' + P.ifs.filter(i => x.d.c.ifs[i.n].ospf.pid).map(i => '    ' + i.n).join('\n') + '\n  Passive Interface(s):\n' + P.ifs.filter(i => i.pas && !i.lo).map(i => '    ' + i.n).join('\n') + '\n  Routing Information Sources:\n    Gateway         Distance      Last Update\n' + (st.nbr[x.d.name] || []).map(n => '    ' + pad(n.rid, 16) + pad(110, 14) + '00:01:12').join('\n') + '\n  Distance: (default is 110)\n'; } return o.trimEnd(); });
sh('ip ospf', x => { const st = ST(x); return Object.values(st.ospf).filter(P => P.d === x.d).map(P => ' Routing Process "ospf ' + P.pid + '" with ID ' + (P.rid || '0.0.0.0') + '\n Start time: 00:01:12.345, Time elapsed: 00:12:09.861\n Supports only single TOS(TOS0) routes\n' + (P.o.dio ? ' It is an autonomous system boundary router\n' : '') + ' Reference bandwidth unit is ' + (P.o.ref || 100) + ' mbps\n    Area ' + [...new Set(P.ifs.map(i => i.area))].join(', ')).join('\n') || '%OSPF: Router process not running'; });
sh('ip dhcp binding', x => { const st = ST(x); let o = 'Bindings from all pools not associated with VRF:\nIP address      Client-ID/              Lease expiration        Type       State      Interface\n                Hardware address/\n                User name\n'; for (const [pc, l] of Object.entries(st.lease)) if (l.srv === x.d.name) o += pad(l.ip, 16) + pad('0100.' + x.d.W.devs[pc].mac, 24) + pad('Dec 20 2026 09:12 AM', 24) + pad('Automatic', 11) + pad('Active', 11) + 'Unknown\n'; return o.trimEnd(); });
sh('ip dhcp pool', x => Object.entries(x.d.c.pools).map(([n, P]) => '\nPool ' + n + ' :\n Utilization mark (high/low)    : 100 / 0\n Subnet size (first/next)       : 0 / 0 \n Total addresses                : ' + (P.mask ? Math.pow(2, 32 - mlen(P.mask)) - 2 : 0) + '\n Leased addresses               : ' + Object.values(ST(x).lease).filter(l => l.srv === x.d.name && l.pool === n).length + '\n Pending event                  : none\n 1 subnet is currently in the pool :\n Current index        IP address range                    Leased addresses\n ' + (P.net || '0.0.0.0')).join('\n') || '');
sh('ip nat translations', x => { const l = x.d.rt.nat || []; const s = x.d.c.natStatic; return 'Pro  Inside global         Inside local          Outside local         Outside global\n' + s.map(t => pad('---', 5) + pad(t[1], 22) + pad(t[0], 22) + pad('---', 22) + '---').concat(l.map((t, i) => pad(t.proto, 5) + pad(t.ig + ':' + (i + 1), 22) + pad(t.il + ':' + (i + 1), 22) + pad(t.og + ':' + (i + 1), 22) + t.og + ':' + (i + 1))).join('\n'); });
sh('ip nat statistics', x => { const d = x.d; return 'Total active translations: ' + ((d.rt.nat || []).length + d.c.natStatic.length) + ' (' + d.c.natStatic.length + ' static, ' + (d.rt.nat || []).length + ' dynamic; ' + (d.rt.nat || []).length + ' extended)\nOutside interfaces:\n  ' + Object.keys(d.c.ifs).filter(n => d.c.ifs[n].nat === 'outside').join(', ') + '\nInside interfaces: \n  ' + Object.keys(d.c.ifs).filter(n => d.c.ifs[n].nat === 'inside').join(', ') + '\nDynamic mappings:\n-- Inside Source\n' + d.c.nat.map(n => '[Id: 1] access-list ' + n.acl + ' interface ' + n.intf + ' refcount ' + (d.rt.nat || []).length).join('\n'); });
const aclShow = (x, std) => { const o = []; for (const [n, a] of Object.entries(x.d.c.acls)) { o.push((a.type === 'std' ? 'Standard' : 'Extended') + ' IP access list ' + n); for (const r of a.rules) if (r.remark == null) o.push('    ' + r.seq + ' ' + I.aclLine(r) + (r.hits ? ' (' + r.hits + ' matches)' : '')); } return o.join('\n'); };
sh('access-lists', x => aclShow(x)); sh('ip access-lists', x => aclShow(x)); sh('access-lists <w>', (x, v) => aclShow(x).split(/\n(?=\S)/).filter(b => b.split('\n')[0].endsWith(' ' + v[0])).join('\n'));
sh('ntp associations', x => { const st = ST(x); return '\n  address         ref clock       st   when   poll reach  delay  offset   disp\n' + x.d.c.ntp.map(n => { const ok = I.send(x.d.W, x.d, n, { proto: 'udp', dport: 123 }, st).ok; return (ok ? '*~' : ' ~') + pad(n, 16) + pad(ok ? '.GPS.' : '.INIT.', 16) + pad(ok ? 1 : 16, 5) + pad(ok ? 12 : '-', 7) + pad(64, 7) + pad(ok ? 377 : 0, 6) + pad(ok ? '1.024' : '0.000', 7) + pad('0.000', 9) + (ok ? '1.939' : '15937.') ; }).join('\n') + '\n * sys.peer, # selected, + candidate, - outlyer, x falseticker, ~ configured'; });
sh('ntp status', x => { const st = ST(x); const ok = x.d.c.ntp.some(n => I.send(x.d.W, x.d, n, { proto: 'udp', dport: 123 }, st).ok); return ok ? 'Clock is synchronized, stratum 2, reference is ' + x.d.c.ntp.find(n => I.send(x.d.W, x.d, n, { proto: 'udp', dport: 123 }, st).ok) : 'Clock is unsynchronized, stratum 16, no reference clock'; });
sh('standby brief', x => { const st = ST(x); let o = '                     P indicates configured to preempt.\n                     |\nInterface   Grp  Pri P State   Active          Standby         Virtual IP\n';
  for (const l of Object.values(st.hsrp)) for (const h of l) if (h.e.d === x.d) { const a = l.find(y => y.state === 'Active'), s = l.find(y => y.state === 'Standby'); o += pad(I.short(h.e.n), 12) + pad(h.g, 5) + pad(h.prio, 4) + pad(h.h.pre ? 'P' : '', 2) + pad(h.state, 8) + pad(h.state === 'Active' ? 'local' : a.e.v4[0].ip, 16) + pad(h.state === 'Standby' ? 'local' : s ? s.e.v4[0].ip : 'unknown', 16) + h.h.ip + '\n'; } return o.trimEnd(); });
sh('arp', x => { const st = ST(x); let o = 'Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n'; for (const e of st.eps) if (e.d === x.d && e.up) for (const a of e.v4) { o += 'Internet  ' + pad(a.ip, 17) + pad('-', 11) + pad(x.d.mac, 16) + 'ARPA   ' + e.n + '\n'; for (const p of st.eps) if (p.seg === e.seg && p.d !== x.d && p.up) for (const b of p.v4) if (I.inNet(b.ip, a.ip, a.len) && x.d.rt.arp && x.d.rt.arp[b.ip]) o += 'Internet  ' + pad(b.ip, 17) + pad('0', 11) + pad(p.d.mac, 16) + 'ARPA   ' + e.n + '\n'; } return o.trimEnd(); });
sh('ip ssh', x => { const c = x.d.c; return c.keys ? 'SSH Enabled - version ' + (c.sshVer === '2' ? '2.0' : '1.99') + '\nAuthentication methods:publickey,keyboard-interactive,password\nAuthentication timeout: 120 secs; Authentication retries: 3\nMinimum expected Diffie Hellman key size : 2048 bits\nIOS Keys in SECSH format(ssh-rsa, base64 encoded): ' + c.host + '.' + c.domain + '\nModulus Size : ' + c.keys + ' bits' : 'SSH Disabled - version 1.99\n%Please create RSA keys to enable SSH (and of atleast 768 bits for SSH v2).'; });
sh('crypto key mypubkey rsa', x => x.d.c.keys ? '% Key pair was generated at: 09:12:44 UTC Dec 18 2026\nKey name: ' + x.d.c.host + '.' + x.d.c.domain + '\nKey type: RSA KEYS\n Storage Device: private-config\n Usage: General Purpose Key\n Key is not exportable. Redundancy enabled.\n Key Data:\n  30820122 300D0609 2A864886 F70D0101 01050003 82010F00 3082010A 02820101' : '');
sh('version', x => (x.d.kind === 'router' ? 'Cisco IOS XE Software, Version 16.09.04\nCisco IOS Software [Fuji], ISR Software (X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 16.9.4, RELEASE SOFTWARE (fc2)' : 'Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.2(7)E2, RELEASE SOFTWARE (fc3)') + '\n\n' + x.d.c.host + ' uptime is 2 hours, 14 minutes\nSystem image file is "' + (x.d.kind === 'router' ? 'bootflash:isr4300-universalk9.16.09.04.SPA.bin' : 'flash:c2960-lanbasek9-mz.152-7.E2.bin') + '"\n\ncisco ' + x.d.model + ' processor with 1795979K/6147K bytes of memory.\nConfiguration register is 0x2102');
sh('clock', () => '*' + new Date().toUTCString().replace(/^\w+, /, '').replace(' GMT', '.123 UTC'));
sh('users', x => '    Line       User       Host(s)              Idle       Location\n*  0 con 0                idle                 00:00:00');
sh('history', x => '');
sh('logging', x => 'Syslog logging: enabled (0 messages dropped, 0 messages rate-limited)\n    Console logging: level debugging\n    Trap logging: level informational\n' + x.d.c.logHosts.map(h => '        Logging to ' + h + '  (udp port 514, audit disabled,\n              link up),').join('\n'));
sh('flash:', () => '-#- --length-- -----date/time------ path\n1    517373952 Dec 18 2026 08:00:00 isr4300-universalk9.16.09.04.SPA.bin');

/* ---------- VPCS hosts ---------- */
I.pc = (S, f, line, io) => { const d = f.d, c = d.c, W = d.W; const t = line.trim().split(/\s+/); const cmd = (t[0] || '').toLowerCase(); if (!cmd) return '';
  if (cmd === '?' || cmd === 'help') return '\nclear ip|ipv6       Clear IPv4/IPv6 settings\nip ARG ... [OPTION] Configure the IP address\n  ip ADDRESS/MASK GATEWAY  ip ADDRESS MASK GATEWAY  ip dhcp  ip dns ADDRESS\n  ip IPV6/LEN [GATEWAY6]\nping HOST [-c N]    Ping the HOST\nshow [ip|ipv6]      Print the information\ntrace HOST          Print the path packets take to network HOST\nsave                Save the configuration';
  if (cmd === 'ip') { const a = t.slice(1); if (!a.length) return 'Incomplete command.';
    if (a[0] === 'dhcp') { c.dhcp = true; c.ip = null; W.ver++; const st = I.state(W); const l = st.lease[d.name]; if (!l) { return 'DDD\nCan\'t find dhcp server'; } return 'DORA IP ' + l.ip + '/' + l.len + ' GW ' + (l.gw || '0.0.0.0'); }
    if (a[0] === 'dns') { if (ip2n(a[1]) == null) return 'Invalid address'; c.dns = a[1]; return ''; }
    if (v6n((a[0] || '').split('/')[0]) != null) { const p = I.v6p(a[0].includes('/') ? a[0] : a[0] + '/64'); if (!p) return 'Invalid address'; c.v6 = v6s(p.n); c.v6len = p.len; if (a[1]) { if (v6n(a[1]) == null) return 'Invalid gateway'; c.v6gw = v6s(v6n(a[1])); } W.ver++; return 'PC1 : ' + c.v6 + '/' + c.v6len; }
    let ip, len, gw; const m = a[0].match(/^(\d+\.\d+\.\d+\.\d+)(?:\/(\d+))?$/); if (!m || ip2n(m[1]) == null) return 'Invalid address';
    ip = m[1]; if (m[2]) { len = +m[2]; gw = a[1]; } else if (a[1] && mlen(a[1]) >= 0) { len = mlen(a[1]); gw = a[2]; } else { len = 24; gw = a[1]; }
    if (len < 1 || len > 30) return 'Invalid netmask'; if (gw && ip2n(gw) == null) return 'Invalid gateway'; if (gw && !I.inNet(gw, ip, len)) return 'Invalid gateway';
    c.ip = ip; c.len = len; c.gw = gw || null; c.dhcp = false; W.ver++; return 'Checking for duplicate address...\n' + d.name + ' : ' + ip + ' ' + n2ip(lmask(len)) + (gw ? ' gateway ' + gw : ''); }
  if (cmd === 'clear') { if ((t[1] || '') === 'ipv6') { c.v6 = null; c.v6gw = null; } else { c.ip = null; c.gw = null; c.dhcp = false; } W.ver++; return 'IPv' + ((t[1] || '') === 'ipv6' ? '6' : '4') + ' address/mask, gateway, DNS, and DHCP cleared'; }
  if (cmd === 'show' || cmd === 'sh') { const st = I.state(W); const l = st.lease[d.name]; const me = I.ep(st, d, 'eth0');
    if ((t[1] || '') === 'ipv6') return '\nNAME              : ' + d.name + '[1]\nLINK-LOCAL SCOPE  : fe80::250:79ff:fe66:68' + d.name.slice(-1).padStart(2, '0') + '/64\nGLOBAL SCOPE      : ' + (c.v6 ? c.v6.toLowerCase() + '/' + c.v6len : '') + '\nROUTER LINK-LAYER : ' + (c.v6gw ? '' : '') + '\nMAC               : ' + d.mac.replace(/\./g, '').replace(/(..)(?=.)/g, '$1:') + '\nLPORT             : 20000\nRHOST:PORT        : 127.0.0.1:30000\nMTU:              : 1500';
    const ip = l ? l.ip + '/' + l.len : c.ip ? c.ip + '/' + c.len : '0.0.0.0/0'; return '\nNAME        : ' + d.name + '[1]\nIP/MASK     : ' + ip + '\nGATEWAY     : ' + (l ? l.gw || '0.0.0.0' : c.gw || '0.0.0.0') + '\nDNS         : ' + (l && l.dns ? l.dns.join('  ') : c.dns || '') + '\n' + (c.dhcp ? 'DHCP SERVER : ' + (l ? (W.devs[l.srv].c.ifs ? I.state(W).eps.find(e => e.d.name === l.srv && e.v4.length).v4[0].ip : '') : '') + '\nDHCP LEASE  : ' + (l ? '86394, 86400/43200/75600' : '') + '\n' : '') + 'MAC         : ' + d.mac.replace(/\./g, '').replace(/(..)(?=.)/g, '$1:') + '\nLPORT       : 20000\nRHOST:PORT  : 127.0.0.1:30000\nMTU         : 1500'; }
  if (cmd === 'ping') { const tgt = t[1]; if (!tgt) return 'Incomplete command.'; const nc = t.includes('-c') ? Math.max(1, Math.min(10, +t[t.indexOf('-c') + 1] || 5)) : 5; const st = I.state(W);
    if (v6n(tgt) != null) { const r = I.send6(W, d, tgt, st); return Array.from({ length: nc }, (_, i) => r.ok ? tgt + ' icmp6_seq=' + (i + 1) + ' ttl=' + (64 - r.hops.length) + ' time=' + (1 + Math.random()).toFixed(3) + ' ms' : tgt + ' icmp6_seq=' + (i + 1) + ' timeout').join('\n'); }
    if (ip2n(tgt) == null) return 'Cannot resolve ' + tgt; const r = I.send(W, d, tgt, {}, st); if (r.noip || (!r.ok && r.why === 'no source address')) return 'host (' + tgt + ') not reachable'; if (!r.ok && r.nogw) return 'host (' + tgt + ') not reachable';
    return Array.from({ length: nc }, (_, i) => r.ok ? '84 bytes from ' + tgt + ' icmp_seq=' + (i + 1) + ' ttl=' + (64 - r.hops.length + (r.hops.length ? 0 : 0)) + ' time=' + (0.8 + r.hops.length * 0.6 + Math.random()).toFixed(3) + ' ms' : r.err === 'U' && i === 0 ? '*' + (r.at && r.at.c ? I.state(W).eps.find(e => e.d === r.at && e.v4.length).v4[0].ip : tgt) + ' icmp_seq=' + (i + 1) + ' ttl=255 time=0.9 ms (ICMP type:3, code:' + (/ACL/.test(r.why || '') ? 13 : 1) + ', ' + (/ACL/.test(r.why || '') ? 'Communication administratively prohibited' : 'Destination host unreachable') + ')' : tgt + ' icmp_seq=' + (i + 1) + ' timeout').join('\n'); }
  if (cmd === 'trace' || cmd === 'tracert') { const tgt = t[1]; if (ip2n(tgt) == null) return 'Cannot resolve ' + tgt; const st = I.state(W); const a = I.walk(W, st, d, { src: I.src(st, d, tgt) || '0.0.0.0', dst: tgt, proto: 'udp', dport: 33434 }, { nat: [] }); let o = 'trace to ' + tgt + ', 8 hops max, press Ctrl+C to stop\n'; (a.hops || []).forEach((h, i) => { o += ' ' + (i + 1) + '   ' + h + '   ' + (1 + i) + '.1' + i + '2 ms  ' + (1 + i) + '.3' + i + '1 ms  ' + (1 + i) + '.2' + i + '9 ms\n'; }); if (!a.ok) o += ' ' + ((a.hops || []).length + 1) + '   *  *  *'; return o.trimEnd(); }
  if (cmd === 'save') return 'Saving startup configuration to startup.vpc\n.  done';
  if (cmd === 'arp') return 'arp table is empty';
  return 'Bad command: "' + line.trim() + '". Use ? for help.'; };
I.routeShow = routeShow;
})();
