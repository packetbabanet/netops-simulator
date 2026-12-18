/* NetOps Cert Lab: Cisco IOS simulator, part 4 (CCNP Enterprise features).
   EIGRP (classic and named mode, stub, summarization, MD5), BGP (eBGP/iBGP, path selection, policy), prefix-lists,
   route-maps, redistribution, VRF-lite, GRE tunnels, IP SLA and object tracking, PBR, OSPF areas and authentication,
   HSRP/VRRP options, MST, AAA, SNMPv3 and NTP authentication. */
(function () {
'use strict';
const I = window.IOS; if (!I) return;
const { ip2n, n2ip, lmask, mlen } = I;
const def = I.def;
const BAD = "% Invalid input detected at '^' marker.";
const bump = d => { if (d.W) d.W.ver = (d.W.ver || 0) + 1; };
const devs = W => Object.values(W.devs);
const L3 = d => d.kind === 'router' || (d.kind === 'switch' && d.c.ipRouting);
const isSw = d => d.kind === 'switch';
const pad = (s, n) => String(s).padEnd(n), lpad = (s, n) => String(s).padStart(n);
const IFS = x => (x.f.ctx && x.f.ctx.ifs ? x.f.ctx.ifs : x.f.ctx || []).map(n => x.d.c.ifs[n]).filter(Boolean);
const X = (d, k, v) => (d.c[k] = d.c[k] || v);
const ST = x => I.state(x.d.W);
const toks = s => String(s || '').trim().split(/\s+/).filter(Boolean);
const redef = (mode, spec, f, priv) => { const L = I.MODES[mode] || []; for (let i = L.length - 1; i >= 0; i--) if (L[i].t.join(' ') === spec) L.splice(i, 1); def(mode, spec, f, priv); };
const undef = (mode, spec) => { const L = I.MODES[mode] || []; for (let i = L.length - 1; i >= 0; i--) if (L[i].t.join(' ') === spec) L.splice(i, 1); };
const pfxStr = (net, len) => n2ip(net) + '/' + len;
const lenToMask = l => n2ip(lmask(l));
const rib = tbl => { const best = {}; for (const r of tbl || []) { const k = r.net + '/' + r.len; if (!best[k] || r.ad < best[k]) best[k] = r.ad; } return (tbl || []).filter(r => r.ad === best[r.net + '/' + r.len]); };
I.rib = rib;

Object.assign(I.MP, { reigrp: '(config-router)#', enamed: '(config-router)#', eaf: '(config-router-af)#', eafi: '(config-router-af-interface)#', etop: '(config-router-af-topology)#',
  bgp: '(config-router)#', bgpaf: '(config-router-af)#', rmap: '(config-route-map)#', vrf: '(config-vrf)#', vrfaf: '(config-vrf-af)#', sla: '(config-ip-sla)#', slae: '(config-ip-sla-echo)#',
  track: '(config-track)#', kc: '(config-keychain)#', kck: '(config-keychain-key)#', mst: '(config-mst)#' });
Object.assign(I.PARENT, { eafi: 'eaf', etop: 'eaf', eaf: 'enamed', bgpaf: 'bgp', kck: 'kc', slae: 'sla', vrfaf: 'vrf' });
const cfg = (spec, f) => def('config', spec, f);
const IFM = ['if', 'subif', 'range'];
const ic = (spec, f) => { for (const m of IFM) def(m, spec, f); };
const goCfg = x => { x.f.mode = 'config'; x.f.ctx = null; return ''; };

/* ======================= prefix-lists and route-maps ======================= */
cfg('ip prefix-list <w> <rest>', (x, v) => { const pl = X(x.d, 'pfx', {}); const name = v[0]; const t = toks(v[1]);
  if (t[0] === 'description') { pl[name] = pl[name] || { desc: '', e: [] }; pl[name].desc = x.neg ? '' : t.slice(1).join(' '); return ''; }
  let seq = null, i = 0; if (t[0] === 'seq') { seq = +t[1]; i = 2; if (!(seq > 0)) return BAD; }
  const act = t[i]; if (act !== 'permit' && act !== 'deny') { if (x.neg && !t.length) { delete pl[name]; bump(x.d); return ''; } return BAD; }
  const m = String(t[i + 1] || '').match(/^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/); if (!m || ip2n(m[1]) == null || +m[2] > 32) return BAD;
  const len = +m[2]; let ge = null, le = null; for (let k = i + 2; k < t.length; k += 2) { if (t[k] === 'ge') ge = +t[k + 1]; else if (t[k] === 'le') le = +t[k + 1]; else return BAD; }
  if ((ge != null && (ge <= len || ge > 32)) || (le != null && (le < len || le > 32)) || (ge != null && le != null && ge > le)) return '% Invalid prefix range for ' + m[0] + ', make sure: len < ge-value <= le-value';
  const net = (ip2n(m[1]) & lmask(len)) >>> 0; if (net !== ip2n(m[1])) return '% Invalid prefix ' + m[0] + ' (should be ' + n2ip(net) + '/' + len + ')';
  const L = pl[name] = pl[name] || { desc: '', e: [] };
  if (x.neg) { L.e = L.e.filter(e => !(e.net === m[1] && e.len === len && e.act === act) && (seq == null || e.seq !== seq)); if (!L.e.length && !L.desc) delete pl[name]; bump(x.d); return ''; }
  if (seq == null) seq = (L.e.length ? Math.max(...L.e.map(e => e.seq)) : 0) + 5;
  L.e = L.e.filter(e => e.seq !== seq); L.e.push({ seq, act, net: m[1], len, ge, le }); L.e.sort((a, b) => a.seq - b.seq); bump(x.d); return ''; });
cfg('ip prefix-list <w>', (x, v) => { if (!x.neg) return '% Incomplete command.'; delete X(x.d, 'pfx', {})[v[0]]; bump(x.d); return ''; });
// prefix-list match: a list that does not exist permits everything (as IOS does for BGP filters)
const plMatch = (d, name, net, len) => { const L = (d.c.pfx || {})[name]; if (!L) return true;
  for (const e of L.e) { const pn = ip2n(e.net); if (((net & lmask(e.len)) >>> 0) !== pn || len < e.len) continue; const lo = e.ge != null ? e.ge : e.le != null ? e.len : e.len, hi = e.le != null ? e.le : e.ge != null ? 32 : e.len; if (len >= lo && len <= hi) return e.act === 'permit'; } return false; };
I.plMatch = plMatch;

const rmEnter = (x, name, act, seq) => { const R = X(x.d, 'rmaps', {}); seq = seq == null ? 10 : +seq;
  if (x.neg) { if (act == null) delete R[name]; else if (R[name]) { R[name] = R[name].filter(e => e.seq !== seq); if (!R[name].length) delete R[name]; } bump(x.d); return ''; }
  const L = R[name] = R[name] || []; let e = L.find(y => y.seq === seq); if (!e) { e = { seq, act: act || 'permit', match: {}, set: {} }; L.push(e); L.sort((a, b) => a.seq - b.seq); } else if (act) e.act = act;
  x.f.mode = 'rmap'; x.f.ctx = { name, seq }; bump(x.d); return ''; };
cfg('route-map <w>', (x, v) => rmEnter(x, v[0], x.neg ? null : null, null));
cfg('route-map <w> {permit|deny}', (x, v) => rmEnter(x, v[0], v[1], null));
cfg('route-map <w> {permit|deny} <n>', (x, v) => rmEnter(x, v[0], v[1], v[2]));
const RM = x => ((x.d.c.rmaps || {})[x.f.ctx.name] || []).find(e => e.seq === x.f.ctx.seq) || { match: {}, set: {} };
const rm = (spec, f) => def('rmap', spec, f);
rm('exit', goCfg);
rm('description <rest>', (x, v) => { RM(x).desc = x.neg ? null : v[0]; return ''; });
rm('match ip address prefix-list <rest>', (x, v) => { const e = RM(x); if (x.neg) delete e.match.pl; else e.match.pl = toks(v[0]); bump(x.d); return ''; });
rm('match ip address <rest>', (x, v) => { const e = RM(x); if (x.neg) delete e.match.acl; else e.match.acl = toks(v[0]); bump(x.d); return ''; });
rm('match tag <rest>', (x, v) => { const e = RM(x); if (x.neg) delete e.match.tag; else { const l = toks(v[0]).map(Number); if (l.some(isNaN)) return BAD; e.match.tag = l; } bump(x.d); return ''; });
rm('match interface <if>', (x, v) => { const e = RM(x); if (x.neg) delete e.match.intf; else e.match.intf = [v[0]]; bump(x.d); return ''; });
rm('match source-protocol <rest>', (x, v) => { const e = RM(x); if (x.neg) delete e.match.proto; else e.match.proto = toks(v[0]); bump(x.d); return ''; });
const setv = (k, conv) => (x, v) => { const e = RM(x); if (x.neg) delete e.set[k]; else e.set[k] = conv ? conv(v) : v[0]; bump(x.d); return ''; };
rm('set metric <n>', setv('metric', v => +v[0]));
rm('set metric <n> <n> <n> <n> <n>', setv('emetric', v => v.map(Number)));
rm('set tag <n>', setv('tag', v => +v[0]));
rm('set local-preference <n>', setv('lp', v => +v[0]));
rm('set weight <n>', setv('weight', v => +v[0]));
rm('set as-path prepend <rest>', (x, v) => { const l = toks(v[0]).map(Number); if (!x.neg && (!l.length || l.some(n => !(n > 0)))) return BAD; return setv('prepend', () => l)(x, v); });
rm('set origin {igp|incomplete}', setv('origin', v => v[0] === 'igp' ? 'i' : '?'));
rm('set metric-type {type-1|type-2}', setv('mtype', v => v[0]));
rm('set ip next-hop <rest>', (x, v) => { const l = toks(v[0]); if (!x.neg && (!l.length || l.some(a => ip2n(a) == null))) return BAD; return setv('nh', () => l)(x, v); });
rm('set community <rest>', setv('comm', v => v[0]));
// route-map evaluation. obj is a route {net,len,tag,proto} or a packet {pkt, out}
I.rmapEval = (d, name, obj) => { const L = (d.c.rmaps || {})[name]; if (!L) return { permit: false, set: {}, none: true };
  for (const e of L) { const m = e.match; let hit = true;
    if (m.acl) hit = hit && m.acl.some(a => (d.c.acls || {})[a] && (obj.pkt ? I.aclCheck(d, a, obj.pkt).ok : I.aclCheck(d, a, { src: n2ip(obj.net) }).ok));
    if (m.pl) hit = hit && !obj.pkt && m.pl.some(p => plMatch(d, p, obj.net, obj.len));
    if (m.tag) hit = hit && !obj.pkt && m.tag.includes(obj.tag || 0);
    if (m.intf) hit = hit && obj.out != null && m.intf.includes(obj.out);
    if (m.proto) hit = hit && !obj.pkt && obj.proto != null && m.proto[0] === String(obj.proto).split(':')[0];
    if (hit) return { permit: e.act === 'permit', set: e.act === 'permit' ? e.set : {}, seq: e.seq }; }
  return { permit: false, set: {} }; };

/* ======================= key chains ======================= */
cfg('key chain <w>', (x, v) => { const K = X(x.d, 'keychains', {}); if (x.neg) { delete K[v[0]]; bump(x.d); return ''; } K[v[0]] = K[v[0]] || {}; x.f.mode = 'kc'; x.f.ctx = { chain: v[0] }; return ''; });
def('kc', 'exit', goCfg);
def('kc', 'key <n>', (x, v) => { const C = x.d.c.keychains[x.f.ctx.chain]; if (x.neg) { delete C[v[0]]; bump(x.d); return ''; } if (!(v[0] in C)) C[v[0]] = null; x.f.mode = 'kck'; x.f.ctx = { chain: x.f.ctx.chain, key: v[0], up: x.f.ctx }; return ''; });
def('kck', 'exit', x => { x.f.mode = 'kc'; x.f.ctx = x.f.ctx.up; return ''; });
def('kck', 'key-string <w>', (x, v) => { x.d.c.keychains[x.f.ctx.chain][x.f.ctx.key] = x.neg ? null : v[0]; bump(x.d); return ''; });
def('kck', 'key-string 0 <w>', (x, v) => { x.d.c.keychains[x.f.ctx.chain][x.f.ctx.key] = x.neg ? null : v[1]; bump(x.d); return ''; });
def('kck', 'accept-lifetime <rest>', () => ''); def('kck', 'send-lifetime <rest>', () => ''); def('kck', 'cryptographic-algorithm <w>', () => '');
const keyOf = (d, chain) => { const C = (d.c.keychains || {})[chain]; if (!C) return null; const ids = Object.keys(C).map(Number).filter(i => C[i]).sort((a, b) => a - b); return ids.length ? ids[0] + ':' + C[ids[0]] : null; };

/* ======================= VRF-lite ======================= */
const vrfEnter = legacy => (x, v) => { const V = X(x.d, 'vrfs', {}); if (x.neg) { delete V[v[0]]; for (const f of Object.values(x.d.c.ifs)) if (f.vrf === v[0]) { f.vrf = null; f.ip = null; f.sec = []; } bump(x.d); return ''; }
  V[v[0]] = V[v[0]] || { rd: null, legacy, af4: legacy, desc: '' }; x.f.mode = 'vrf'; x.f.ctx = { vrf: v[0] }; bump(x.d); return ''; };
cfg('vrf definition <w>', vrfEnter(false));
cfg('ip vrf <w>', vrfEnter(true));
const VR = x => x.d.c.vrfs[x.f.ctx.vrf];
def('vrf', 'exit', goCfg);
def('vrf', 'rd <w>', (x, v) => { if (!x.neg && !/^(\d+|\d+\.\d+\.\d+\.\d+):\d+$/.test(v[0])) return '% Invalid RD format'; const r = VR(x); if (r.rd && !x.neg && r.rd !== v[0]) return '% Can not change existing RD. Remove the VRF and recreate it with the new RD.'; r.rd = x.neg ? null : v[0]; bump(x.d); return ''; });
def('vrf', 'description <rest>', (x, v) => { VR(x).desc = x.neg ? '' : v[0]; return ''; });
def('vrf', 'route-target <rest>', () => '');
def('vrf', 'address-family ipv4', x => { VR(x).af4 = !x.neg; if (!x.neg) { x.f.mode = 'vrfaf'; x.f.ctx = { vrf: x.f.ctx.vrf, up: x.f.ctx }; } bump(x.d); return ''; });
def('vrf', 'address-family ipv4 unicast', x => { VR(x).af4 = !x.neg; if (!x.neg) { x.f.mode = 'vrfaf'; x.f.ctx = { vrf: x.f.ctx.vrf, up: x.f.ctx }; } bump(x.d); return ''; });
def('vrfaf', 'exit-address-family', x => { x.f.mode = 'vrf'; x.f.ctx = x.f.ctx.up; return ''; });
def('vrfaf', 'exit', x => { x.f.mode = 'vrf'; x.f.ctx = x.f.ctx.up; return ''; });
const vrfIf = legacy => (x, v) => { const V = x.d.c.vrfs || {}; const out = [];
  if (!x.neg && (!V[v[0]] || (!legacy && !V[v[0]].af4 && !V[v[0]].legacy))) return '% VRF ' + v[0] + ' not configured';
  if (!x.neg && !legacy && V[v[0]].legacy) return '% Use \'ip vrf forwarding\' command for VRF ' + v[0];
  for (const n of (x.f.ctx || [])) { const f = x.d.c.ifs[n]; const nv = x.neg ? null : v[0]; if (f.vrf === nv) continue; if (f.ip || f.sec.length) out.push('% Interface ' + n + ' IPv4 disabled and address(es) removed due to ' + (x.neg ? 'disabling' : 'enabling') + ' VRF ' + v[0]); f.ip = null; f.sec = []; f.vrf = nv; }
  bump(x.d); return out.join('\n'); };
ic('vrf forwarding <w>', vrfIf(false));
ic('ip vrf forwarding <w>', vrfIf(true));
// static routes in a VRF
const addVrfRoute = (x, vrf, net, mask, nh, intf, ad) => { const c = x.d.c; if (!(c.vrfs || {})[vrf]) return '% VRF ' + vrf + ' does not exist'; if (mlen(mask) < 0 || ((ip2n(net) & lmask(mlen(mask))) >>> 0) !== ip2n(net)) return '%Inconsistent address and mask';
  const key = r => r.vrf === vrf && r.net === net && r.mask === mask && (r.nh || null) === (nh || null) && (r.intf || null) === (intf || null);
  c.routes = c.routes.filter(r => !key(r)); if (!x.neg) c.routes.push({ vrf, net, mask, nh: nh || null, intf: intf || null, ad: ad ? +ad : null }); bump(x.d); return ''; };
cfg('ip route vrf <w> <ip> <mask> <ip>', (x, v) => addVrfRoute(x, v[0], v[1], v[2], v[3]));
cfg('ip route vrf <w> <ip> <mask> <ip> <n>', (x, v) => addVrfRoute(x, v[0], v[1], v[2], v[3], null, v[4]));
cfg('ip route vrf <w> <ip> <mask> <if>', (x, v) => x.d.c.ifs[v[3]] || v[3] === 'Null0' ? addVrfRoute(x, v[0], v[1], v[2], null, v[3]) : BAD);
cfg('ip route vrf <w> <ip> <mask> <if> <ip>', (x, v) => x.d.c.ifs[v[3]] ? addVrfRoute(x, v[0], v[1], v[2], v[4], v[3]) : BAD);
// tracked and named global static routes
const addTracked = (x, net, mask, nh, intf, ad, tr) => { const c = x.d.c; if (mlen(mask) < 0 || ((ip2n(net) & lmask(mlen(mask))) >>> 0) !== ip2n(net)) return '%Inconsistent address and mask';
  const key = r => !r.vrf && r.net === net && r.mask === mask && (r.nh || null) === (nh || null) && (r.intf || null) === (intf || null);
  c.routes = c.routes.filter(r => !key(r)); if (!x.neg) c.routes.push({ net, mask, nh: nh || null, intf: intf || null, ad: ad ? +ad : null, track: tr != null ? +tr : null }); bump(x.d); return ''; };
cfg('ip route <ip> <mask> <ip> track <n>', (x, v) => addTracked(x, v[0], v[1], v[2], null, null, v[3]));
cfg('ip route <ip> <mask> <ip> <n> track <n>', (x, v) => addTracked(x, v[0], v[1], v[2], null, v[3], v[4]));
cfg('ip route <ip> <mask> <if> <ip> track <n>', (x, v) => x.d.c.ifs[v[2]] ? addTracked(x, v[0], v[1], v[3], v[2], null, v[4]) : BAD);
cfg('ip route <ip> <mask> <if> <ip> <n> track <n>', (x, v) => x.d.c.ifs[v[2]] ? addTracked(x, v[0], v[1], v[3], v[2], v[4], v[5]) : BAD);
cfg('ip route <ip> <mask> <ip> name <w>', (x, v) => { const o = addTracked(x, v[0], v[1], v[2], null, null, null); const r = x.d.c.routes.find(y => !y.vrf && y.net === v[0] && y.mask === v[1] && y.nh === v[2]); if (r) r.name = v[3]; return o; });

/* ======================= GRE tunnels ======================= */
const TUN = x => IFS(x).filter((f, i) => /^Tunnel/.test((x.f.ctx || [])[i]));
const tunOnly = (x, fn) => { const names = x.f.ctx || []; if (!names.every(n => /^Tunnel/.test(n))) return BAD; names.forEach(n => { const f = x.d.c.ifs[n]; f.tun = f.tun || { src: null, dst: null, mode: 'gre ip', ka: null }; fn(f.tun, f); }); bump(x.d); return ''; };
ic('tunnel source <if>', (x, v) => tunOnly(x, t => { t.src = x.neg ? null : v[0]; }));
ic('tunnel source <ip>', (x, v) => tunOnly(x, t => { t.src = x.neg ? null : v[0]; }));
ic('tunnel destination <ip>', (x, v) => tunOnly(x, t => { t.dst = x.neg ? null : v[0]; }));
ic('tunnel mode gre ip', x => tunOnly(x, t => { t.mode = 'gre ip'; }));
ic('tunnel mode gre multipoint', x => tunOnly(x, t => { t.mode = x.neg ? 'gre ip' : 'gre multipoint'; }));
ic('tunnel key <n>', (x, v) => tunOnly(x, t => { t.key = x.neg ? null : +v[0]; }));
ic('keepalive', x => tunOnly(x, t => { t.ka = x.neg ? null : [10, 3]; }));
ic('keepalive <n> <n>', (x, v) => tunOnly(x, t => { t.ka = x.neg ? null : [+v[0], +v[1]]; }));
ic('ip mtu <n>', (x, v) => { IFS(x).forEach(f => f.mtu = x.neg ? null : +v[0]); return ''; });
ic('ip tcp adjust-mss <n>', (x, v) => { IFS(x).forEach(f => f.mss = x.neg ? null : +v[0]); return ''; });
ic('delay <n>', (x, v) => { IFS(x).forEach(f => f.delay = x.neg ? null : +v[0]); bump(x.d); return ''; });
ic('ip policy route-map <w>', (x, v) => { IFS(x).forEach(f => f.policy = x.neg ? null : v[0]); bump(x.d); return ''; });

/* ======================= IP SLA and tracking ======================= */
cfg('ip sla <n>', (x, v) => { const S = X(x.d, 'sla', {}); if (x.neg) { delete S[v[0]]; delete X(x.d, 'slaSched', {})[v[0]]; bump(x.d); return ''; }
  if (S[v[0]] && (x.d.c.slaSched || {})[v[0]]) return '%Entry already running and cannot be modified\n(only can delete (no) and start over)\n(check to see if the probe has finished exiting)';
  S[v[0]] = S[v[0]] || { type: null, tgt: null, srcIf: null, srcIp: null, freq: 60, timeout: 5000, thr: 5000 }; x.f.mode = 'sla'; x.f.ctx = { id: v[0] }; return ''; });
def('sla', 'exit', goCfg);
const slaEcho = (x, ip, si, sip) => { const s = x.d.c.sla[x.f.ctx.id]; s.type = 'icmp-echo'; s.tgt = ip; s.srcIf = si || null; s.srcIp = sip || null; x.f.mode = 'slae'; x.f.ctx = { id: x.f.ctx.id, up: x.f.ctx }; bump(x.d); return ''; };
def('sla', 'icmp-echo <ip>', (x, v) => slaEcho(x, v[0]));
def('sla', 'icmp-echo <ip> source-interface <if>', (x, v) => slaEcho(x, v[0], v[1]));
def('sla', 'icmp-echo <ip> source-ip <ip>', (x, v) => slaEcho(x, v[0], null, v[1]));
def('slae', 'exit', x => { x.f.mode = 'config'; x.f.ctx = null; return ''; });
const SL = x => x.d.c.sla[x.f.ctx.id];
def('slae', 'frequency <n>', (x, v) => { SL(x).freq = x.neg ? 60 : +v[0]; return ''; });
def('slae', 'timeout <n>', (x, v) => { SL(x).timeout = x.neg ? 5000 : +v[0]; return ''; });
def('slae', 'threshold <n>', (x, v) => { SL(x).thr = x.neg ? 5000 : +v[0]; return ''; });
def('slae', 'tag <w>', () => ''); def('slae', 'request-data-size <n>', () => '');
def('slae', 'vrf <w>', (x, v) => { SL(x).vrf = x.neg ? null : v[0]; bump(x.d); return ''; });
cfg('ip sla schedule <n> <rest>', (x, v) => { const S = X(x.d, 'slaSched', {}); if (x.neg) { delete S[v[0]]; bump(x.d); return ''; } if (!(x.d.c.sla || {})[v[0]]) return '%No IP SLAs probe ' + v[0] + ' configured';
  const t = toks(v[1]); const life = t.indexOf('life'), st = t.indexOf('start-time'); const sch = { life: life >= 0 ? t[life + 1] : '3600', start: st >= 0 ? t.slice(st + 1).join(' ').replace(/\s*(life|recurring|ageout).*$/, '') : 'pending' };
  if (life >= 0 && !/^(forever|\d+)$/.test(sch.life)) return BAD; if (st >= 0 && !/^(now|pending|after .+|\d.+)$/.test(sch.start)) return BAD; S[v[0]] = sch; bump(x.d); return ''; });
cfg('ip sla schedule <n>', (x, v) => { const S = X(x.d, 'slaSched', {}); if (x.neg) { delete S[v[0]]; bump(x.d); return ''; } if (!(x.d.c.sla || {})[v[0]]) return '%No IP SLAs probe ' + v[0] + ' configured'; S[v[0]] = { life: '3600', start: 'pending' }; bump(x.d); return ''; });
const trEnter = (x, id, o) => { const T = X(x.d, 'tracks', {}); if (x.neg) { delete T[id]; bump(x.d); return ''; } T[id] = Object.assign(T[id] && T[id].type === o.type ? T[id] : {}, o); x.f.mode = 'track'; x.f.ctx = { id }; bump(x.d); return ''; };
cfg('track <n> ip sla <n>', (x, v) => trEnter(x, v[0], { type: 'sla', sla: +v[1], what: 'state' }));
cfg('track <n> ip sla <n> {reachability|state}', (x, v) => trEnter(x, v[0], { type: 'sla', sla: +v[1], what: v[2] }));
cfg('track <n> interface <if> line-protocol', (x, v) => trEnter(x, v[0], { type: 'intf', intf: v[1] }));
cfg('track <n> interface <if> ip routing', (x, v) => trEnter(x, v[0], { type: 'intf', intf: v[1], ipr: true }));
cfg('track <n>', (x, v) => { if (x.neg) { delete X(x.d, 'tracks', {})[v[0]]; bump(x.d); return ''; } if (!(x.d.c.tracks || {})[v[0]]) return '% Incomplete command.'; x.f.mode = 'track'; x.f.ctx = { id: v[0] }; return ''; });
def('track', 'exit', goCfg);
def('track', 'delay <rest>', (x, v) => { x.d.c.tracks[x.f.ctx.id].delay = x.neg ? null : v[0]; return ''; });
const slaRunning = (d, id) => { const s = (d.c.sla || {})[id], k = (d.c.slaSched || {})[id]; return !!(s && s.type && k && (k.start === 'now' || /^after|^\d/.test(k.start))); };
// tracks that depend only on interfaces are known before routing; SLA tracks start Up and are re-checked after routing (I.post)
I.tracksEarly = (W, st) => { const out = {}; for (const d of devs(W)) { if (d.kind === 'pc') continue; const o = out[d.name] = {};
    for (const [id, t] of Object.entries(d.c.tracks || {})) { if (t.type === 'intf') o[id] = st.upOf(d, t.intf) && (!t.ipr || !!((d.c.ifs[t.intf] || {}).ip)); else if (t.type === 'sla') o[id] = slaRunning(d, t.sla) ? true : false; } }
  return out; };

/* ======================= HSRP / VRRP options ======================= */
const hs = (x, g) => IFS(x).map(f => (f.hsrp[g] = f.hsrp[g] || {}));
redef('if', 'standby version {1|2}', (x, v) => { IFS(x).forEach(f => f.hsrpv = x.neg ? null : +v[0]); bump(x.d); return ''; });
undef('subif', 'standby version {1|2}'); undef('range', 'standby version {1|2}');
for (const m of ['subif', 'range']) def(m, 'standby version {1|2}', (x, v) => { IFS(x).forEach(f => f.hsrpv = x.neg ? null : +v[0]); bump(x.d); return ''; });
ic('standby <n> track <n> decrement <n>', (x, v) => { hs(x, v[0]).forEach(h => { h.track = (h.track || []).filter(t => t.obj !== +v[1]); if (!x.neg) h.track.push({ obj: +v[1], dec: +v[2] }); }); bump(x.d); return ''; });
ic('standby <n> track <n>', (x, v) => { hs(x, v[0]).forEach(h => { h.track = (h.track || []).filter(t => t.obj !== +v[1]); if (!x.neg) h.track.push({ obj: +v[1], dec: 10 }); }); bump(x.d); return ''; });
ic('standby <n> track <if> <n>', (x, v) => { hs(x, v[0]).forEach(h => { h.track = (h.track || []).filter(t => t.intf !== v[1]); if (!x.neg) h.track.push({ intf: v[1], dec: +v[2] }); }); bump(x.d); return ''; });
ic('standby <n> authentication md5 key-string <w>', (x, v) => { hs(x, v[0]).forEach(h => h.auth = x.neg ? null : 'md5:' + v[1]); bump(x.d); return ''; });
ic('standby <n> authentication <w>', (x, v) => { hs(x, v[0]).forEach(h => h.auth = x.neg ? null : 'text:' + v[1]); bump(x.d); return ''; });
ic('standby <n> timers <n> <n>', (x, v) => { hs(x, v[0]).forEach(h => h.timers = x.neg ? null : [+v[1], +v[2]]); return ''; });
ic('standby <n> name <w>', (x, v) => { hs(x, v[0]).forEach(h => h.name = x.neg ? null : v[1]); return ''; });
ic('standby <n> preempt delay minimum <n>', (x, v) => { hs(x, v[0]).forEach(h => { h.pre = !x.neg; h.preDelay = x.neg ? null : +v[1]; }); bump(x.d); return ''; });
const vr = (x, g) => IFS(x).map(f => { f.vrrp = f.vrrp || {}; return (f.vrrp[g] = f.vrrp[g] || {}); });
ic('vrrp <n> ip <ip>', (x, v) => { if (x.neg) { IFS(x).forEach(f => { if (f.vrrp) delete f.vrrp[v[0]]; }); bump(x.d); return ''; } vr(x, v[0]).forEach(h => h.ip = v[1]); bump(x.d); return ''; });
ic('vrrp <n> priority <n>', (x, v) => { if (+v[1] < 1 || +v[1] > 254) return BAD; vr(x, v[0]).forEach(h => h.prio = x.neg ? null : +v[1]); bump(x.d); return ''; });
ic('vrrp <n> preempt', (x, v) => { vr(x, v[0]).forEach(h => h.pre = !x.neg); bump(x.d); return ''; });
ic('vrrp <n> description <rest>', (x, v) => { vr(x, v[0]).forEach(h => h.desc = x.neg ? null : v[1]); return ''; });
ic('vrrp <n> track <n> decrement <n>', (x, v) => { vr(x, v[0]).forEach(h => { h.track = (h.track || []).filter(t => t.obj !== +v[1]); if (!x.neg) h.track.push({ obj: +v[1], dec: +v[2] }); }); bump(x.d); return ''; });
ic('vrrp <n> authentication md5 key-string <w>', (x, v) => { vr(x, v[0]).forEach(h => h.auth = x.neg ? null : 'md5:' + v[1]); bump(x.d); return ''; });

/* ======================= OSPF additions ======================= */
const O = x => x.d.c.ospf[x.f.ctx];
const AR = (x, a) => { const o = O(x); o.areas = o.areas || {}; return (o.areas[a] = o.areas[a] || {}); };
const areaClean = (x, a) => { const o = O(x); const z = (o.areas || {})[a]; if (z && !Object.keys(z).some(k => z[k] != null && z[k] !== false && !(Array.isArray(z[k]) && !z[k].length))) delete o.areas[a]; };
const rc = (spec, f) => def('router', spec, f);
rc('area <n> stub', (x, v) => { if (+v[0] === 0) return '% OSPF: Backbone can not be configured as stub area'; const z = AR(x, v[0]); if (x.neg) { z.stub = false; z.nosum = false; } else { z.stub = true; z.nssa = false; } areaClean(x, v[0]); bump(x.d); return ''; });
rc('area <n> stub no-summary', (x, v) => { if (+v[0] === 0) return '% OSPF: Backbone can not be configured as stub area'; const z = AR(x, v[0]); if (x.neg) z.nosum = false; else { z.stub = true; z.nssa = false; z.nosum = true; } areaClean(x, v[0]); bump(x.d); return ''; });
rc('area <n> nssa', (x, v) => { if (+v[0] === 0) return '% OSPF: Backbone can not be configured as NSSA area'; const z = AR(x, v[0]); if (x.neg) { z.nssa = false; z.nosum = false; z.nssaDio = false; } else { z.nssa = true; z.stub = false; } areaClean(x, v[0]); bump(x.d); return ''; });
rc('area <n> nssa <rest>', (x, v) => { if (+v[0] === 0) return '% OSPF: Backbone can not be configured as NSSA area'; const t = toks(v[1]); if (t.some(w => !['no-summary', 'default-information-originate'].includes(w))) return BAD; const z = AR(x, v[0]);
  if (x.neg) { if (t.includes('no-summary')) z.nosum = false; if (t.includes('default-information-originate')) z.nssaDio = false; } else { z.nssa = true; z.stub = false; z.nosum = t.includes('no-summary'); z.nssaDio = t.includes('default-information-originate'); } areaClean(x, v[0]); bump(x.d); return ''; });
rc('area <n> range <ip> <mask>', (x, v) => { if (I.mlen(v[2]) < 0) return BAD; const z = AR(x, v[0]); z.ranges = (z.ranges || []).filter(r => !(r[0] === v[1] && r[1] === v[2])); if (!x.neg) z.ranges.push([n2ip((ip2n(v[1]) & lmask(mlen(v[2]))) >>> 0), v[2]]); areaClean(x, v[0]); bump(x.d); return ''; });
rc('area <n> authentication', (x, v) => { AR(x, v[0]).auth = x.neg ? null : 'text'; areaClean(x, v[0]); bump(x.d); return ''; });
rc('area <n> authentication message-digest', (x, v) => { AR(x, v[0]).auth = x.neg ? null : 'md5'; areaClean(x, v[0]); bump(x.d); return ''; });
rc('maximum-paths <n>', () => '');
rc('distance <n>', (x, v) => { O(x).dist = x.neg ? null : +v[0]; return ''; });
rc('timers throttle spf <n> <n> <n>', () => '');
rc('bfd all-interfaces', () => '');
rc('summary-address <ip> <mask>', (x, v) => { const o = O(x); o.sumx = (o.sumx || []).filter(s => s[0] !== v[0]); if (!x.neg) o.sumx.push([v[0], v[1]]); bump(x.d); return ''; });
// redistribution with every IOS option: [process] [metric n] [metric-type 1|2] [subnets] [tag n] [route-map name]
const redisParse = (t, igp) => { const src = t[0]; if (!['static', 'connected', 'ospf', 'eigrp', 'bgp', 'rip'].includes(src)) return null; const r = { src }; let i = 1;
  if (['ospf', 'eigrp', 'bgp'].includes(src)) { if (!/^\d+$/.test(t[1] || '')) return null; r.pid = +t[1]; i = 2; }
  for (; i < t.length; i++) { const w = t[i];
    if (w === 'metric') { if (igp === 'eigrp') { const m = t.slice(i + 1, i + 6).map(Number); if (m.length < 5 || m.some(isNaN)) return null; r.metric = m; i += 5; } else { if (!/^\d+$/.test(t[i + 1] || '')) return null; r.metric = +t[++i]; } }
    else if (w === 'metric-type') { if (!/^[12]$/.test(t[i + 1] || '')) return null; r.mtype = +t[++i]; }
    else if (w === 'subnets') r.subnets = true;
    else if (w === 'tag') { if (!/^\d+$/.test(t[i + 1] || '')) return null; r.tag = +t[++i]; }
    else if (w === 'route-map') { if (!t[i + 1]) return null; r.rmap = t[++i]; }
    else if (w === 'include-connected' || w === 'match') { if (w === 'match') i++; }
    else return null; }
  if (igp === 'ospf') r.subnets = true; // IOS-XE 16+ redistributes subnets by default and shows the keyword
  return r; };
const redisStr = (r, igp) => 'redistribute ' + r.src + (r.pid != null ? ' ' + r.pid : '') + (r.metric != null ? ' metric ' + (Array.isArray(r.metric) ? r.metric.join(' ') : r.metric) : '') + (r.mtype ? ' metric-type ' + r.mtype : '') + (igp === 'ospf' && r.subnets ? ' subnets' : '') + (r.tag != null ? ' tag ' + r.tag : '') + (r.rmap ? ' route-map ' + r.rmap : '');
undef('router', 'redistribute {static|connected}'); undef('router', 'redistribute {static|connected} subnets');
rc('redistribute <rest>', (x, v) => { const o = O(x); const r = redisParse(toks(v[0]), 'ospf'); if (!r) return BAD;
  o.redis = (o.redis || []).map(y => typeof y === 'string' ? { src: y, subnets: true } : y).filter(y => !(y.src === r.src && (y.pid || null) === (r.pid || null)));
  if (!x.neg) { if (r.src === 'ospf' && r.pid == x.f.ctx) return '% Can\'t redistribute OSPF process into itself'; o.redis.push(r); } bump(x.d); return ''; });
redef('config', 'router ospf <n>', (x, v) => { const c = x.d.c; if (x.neg) { delete c.ospf[v[0]]; for (const f of Object.values(c.ifs)) if (f.ospf.pid == v[0]) { f.ospf.pid = null; f.ospf.area = null; } bump(x.d); return ''; }
  if (!c.ipRouting) return '% IP routing not enabled'; if (c.ospf[v[0]] && c.ospf[v[0]].vrf) return '% Process ' + v[0] + ' is already used by VRF ' + c.ospf[v[0]].vrf;
  c.ospf[v[0]] = c.ospf[v[0]] || { rid: null, nets: [], pas: [], nopas: [], pasDef: false, dio: null, ref: null, redis: [] }; x.f.mode = 'router'; x.f.ctx = v[0]; bump(x.d); return ''; });
cfg('router ospf <n> vrf <w>', (x, v) => { const c = x.d.c; if (x.neg) { delete c.ospf[v[0]]; bump(x.d); return ''; } if (!(c.vrfs || {})[v[1]]) return '% VRF ' + v[1] + ' does not exist';
  if (c.ospf[v[0]] && (c.ospf[v[0]].vrf || null) !== v[1]) return '% Process ' + v[0] + ' is already used by ' + (c.ospf[v[0]].vrf ? 'VRF ' + c.ospf[v[0]].vrf : 'the global table');
  c.ospf[v[0]] = c.ospf[v[0]] || { rid: null, nets: [], pas: [], nopas: [], pasDef: false, dio: null, ref: null, redis: [], vrf: v[1] }; x.f.mode = 'router'; x.f.ctx = v[0]; bump(x.d); return ''; });
// OSPF interface authentication
ic('ip ospf authentication', x => { IFS(x).forEach(f => f.ospf.auth = x.neg ? null : 'text'); bump(x.d); return ''; });
ic('ip ospf authentication message-digest', x => { IFS(x).forEach(f => f.ospf.auth = x.neg ? null : 'md5'); bump(x.d); return ''; });
ic('ip ospf authentication null', x => { IFS(x).forEach(f => f.ospf.auth = x.neg ? null : 'null'); bump(x.d); return ''; });
ic('ip ospf authentication-key <w>', (x, v) => { IFS(x).forEach(f => f.ospf.akey = x.neg ? null : v[0]); bump(x.d); return ''; });
ic('ip ospf message-digest-key <n> md5 <w>', (x, v) => { if (+v[0] < 1 || +v[0] > 255) return BAD; IFS(x).forEach(f => f.ospf.md5 = x.neg ? null : { id: +v[0], key: v[1] }); bump(x.d); return ''; });
ic('ip ospf message-digest-key <n> md5 0 <w>', (x, v) => { IFS(x).forEach(f => f.ospf.md5 = x.neg ? null : { id: +v[0], key: v[1] }); bump(x.d); return ''; });
I.ospfCfg = (o, p) => { for (const [a, z] of Object.entries(o.areas || {})) { if (z.auth) p(' area ' + a + ' authentication' + (z.auth === 'md5' ? ' message-digest' : ''));
    if (z.stub) p(' area ' + a + ' stub' + (z.nosum ? ' no-summary' : '')); if (z.nssa) p(' area ' + a + ' nssa' + (z.nosum ? ' no-summary' : '') + (z.nssaDio ? ' default-information-originate' : ''));
    for (const r of z.ranges || []) p(' area ' + a + ' range ' + r[0] + ' ' + r[1]); }
  for (const s of o.sumx || []) p(' summary-address ' + s[0] + ' ' + s[1]);
  for (const r of o.redis || []) p(' ' + redisStr(typeof r === 'string' ? { src: r, subnets: true } : r, 'ospf')); };

/* ======================= EIGRP ======================= */
const newE = (as, named) => ({ as: +as, named: named || null, rid: null, nets: [], pas: [], nopas: [], pasDef: false, stub: null, redis: [], dm: null, variance: 1, afif: {}, maxp: 4 });
cfg('router eigrp <n>', (x, v) => { const c = x.d.c; const E = X(x.d, 'eigrp', {}); if (x.neg) { delete E[v[0]]; bump(x.d); return ''; } if (!c.ipRouting) return '% IP routing not enabled';
  if (+v[0] < 1 || +v[0] > 65535) return BAD; if (E[v[0]] && E[v[0]].named) return '% AS ' + v[0] + ' is in use by named-mode instance ' + E[v[0]].named;
  E[v[0]] = E[v[0]] || newE(v[0]); x.f.mode = 'reigrp'; x.f.ctx = { as: v[0] }; bump(x.d); return ''; });
cfg('router eigrp <w>', (x, v) => { const c = x.d.c; const N = X(x.d, 'eigrpN', {}); if (x.neg) { delete N[v[0]]; const E = X(x.d, 'eigrp', {}); for (const k of Object.keys(E)) if (E[k].named === v[0]) delete E[k]; bump(x.d); return ''; }
  if (!c.ipRouting) return '% IP routing not enabled'; N[v[0]] = N[v[0]] || { name: v[0] }; x.f.mode = 'enamed'; x.f.ctx = { name: v[0] }; bump(x.d); return ''; });
const EP = x => x.d.c.eigrp[x.f.ctx.as];
const enet = (x, n, w) => { const P = EP(x); P.nets = P.nets.filter(k => !(k[0] === n && (k[1] || null) === (w || null))); if (!x.neg) P.nets.push([n, w || null]); bump(x.d); return ''; };
const eCommon = mode => { const e = (spec, f) => def(mode, spec, f);
  e('network <ip>', (x, v) => enet(x, n2ip((ip2n(v[0]) & lmask(I.classLen(v[0]))) >>> 0), null));
  e('network <ip> <wild>', (x, v) => { if (I.wlen(v[1]) < 0) return '% Lab: use a contiguous wildcard mask such as 0.0.0.255'; return enet(x, n2ip((ip2n(v[0]) & lmask(I.wlen(v[1]))) >>> 0), v[1]); });
  e('eigrp router-id <ip>', (x, v) => { EP(x).rid = x.neg ? null : v[0]; bump(x.d); return ''; });
  e('eigrp stub', x => { EP(x).stub = x.neg ? null : ['connected', 'summary']; bump(x.d); return ''; });
  e('eigrp stub <rest>', (x, v) => { const t = toks(v[0]); if (t.some(w => !['connected', 'summary', 'static', 'redistributed', 'receive-only', 'leak-map'].includes(w))) return BAD; if (t.includes('receive-only') && t.length > 1) return BAD; EP(x).stub = x.neg ? null : t; bump(x.d); return ''; });
  e('metric maximum-hops <n>', () => ''); e('maximum-paths <n>', (x, v) => { EP(x).maxp = x.neg ? 4 : +v[0]; bump(x.d); return ''; });
  e('variance <n>', (x, v) => { EP(x).variance = x.neg ? 1 : +v[0]; bump(x.d); return ''; });
};
eCommon('reigrp'); eCommon('eaf');
const re = (spec, f) => def('reigrp', spec, f);
re('exit', goCfg);
re('no auto-summary', () => ''); re('auto-summary', x => x.neg ? '' : '% Lab: auto-summary is off by default since IOS 15 and is not used in this lab');
re('passive-interface <if>', (x, v) => { const P = EP(x); if (P.pasDef) { P.nopas = P.nopas.filter(n => n !== v[0]); if (x.neg) P.nopas.push(v[0]); } else { P.pas = P.pas.filter(n => n !== v[0]); if (!x.neg) P.pas.push(v[0]); } bump(x.d); return ''; });
re('passive-interface default', x => { const P = EP(x); P.pasDef = !x.neg; P.pas = []; P.nopas = []; bump(x.d); return ''; });
const eRedis = (x, v) => { const P = EP(x); const r = redisParse(toks(v[0]), 'eigrp'); if (!r) return BAD; P.redis = P.redis.filter(y => !(y.src === r.src && (y.pid || null) === (r.pid || null))); if (!x.neg) { if (r.src === 'eigrp' && r.pid === P.as) return BAD; P.redis.push(r); } bump(x.d); return ''; };
const eDm = (x, v) => { EP(x).dm = x.neg ? null : v.map(Number); bump(x.d); return ''; };
re('redistribute <rest>', eRedis); re('default-metric <n> <n> <n> <n> <n>', eDm);
re('distance eigrp <n> <n>', () => '');
// named mode
const en = (spec, f) => def('enamed', spec, f);
en('exit', goCfg);
const afEnter = (x, as) => { const E = X(x.d, 'eigrp', {}); const name = x.f.ctx.name; if (x.neg) { delete E[as]; bump(x.d); return ''; }
  if (E[as] && E[as].named !== name) return '% AS ' + as + ' is in use by ' + (E[as].named ? 'named instance ' + E[as].named : 'router eigrp ' + as); E[as] = E[as] || newE(as, name);
  x.f.mode = 'eaf'; x.f.ctx = { as: String(as), name, up: x.f.ctx }; bump(x.d); return ''; };
en('address-family ipv4 unicast autonomous-system <n>', (x, v) => afEnter(x, v[0]));
en('address-family ipv4 autonomous-system <n>', (x, v) => afEnter(x, v[0]));
const ea = (spec, f) => def('eaf', spec, f);
ea('exit-address-family', x => { x.f.mode = 'enamed'; x.f.ctx = x.f.ctx.up; return ''; });
ea('exit', x => { x.f.mode = 'enamed'; x.f.ctx = x.f.ctx.up; return ''; });
const afiEnter = (x, n) => { const P = EP(x); P.afif[n] = P.afif[n] || {}; x.f.mode = 'eafi'; x.f.ctx = { as: x.f.ctx.as, intf: n, up: x.f.ctx }; bump(x.d); return ''; };
ea('af-interface <if>', (x, v) => { if (!x.d.c.ifs[v[0]]) return BAD; if (x.neg) { delete EP(x).afif[v[0]]; bump(x.d); return ''; } return afiEnter(x, v[0]); });
ea('af-interface default', x => { if (x.neg) { delete EP(x).afif.default; bump(x.d); return ''; } return afiEnter(x, 'default'); });
ea('topology base', x => { x.f.mode = 'etop'; x.f.ctx = { as: x.f.ctx.as, up: x.f.ctx }; return ''; });
const AFI = x => EP(x).afif[x.f.ctx.intf];
const ai = (spec, f) => def('eafi', spec, f);
ai('exit-af-interface', x => { x.f.mode = 'eaf'; x.f.ctx = x.f.ctx.up; return ''; });
ai('exit', x => { x.f.mode = 'eaf'; x.f.ctx = x.f.ctx.up; return ''; });
ai('passive-interface', x => { AFI(x).pas = !x.neg; bump(x.d); return ''; });
ai('authentication mode md5', x => { AFI(x).auth = Object.assign(AFI(x).auth || {}, { mode: x.neg ? null : 'md5' }); bump(x.d); return ''; });
ai('authentication mode hmac-sha-256 <w>', (x, v) => { AFI(x).auth = Object.assign(AFI(x).auth || {}, { mode: x.neg ? null : 'sha256', pw: v[0] }); bump(x.d); return ''; });
ai('authentication key-chain <w>', (x, v) => { AFI(x).auth = Object.assign(AFI(x).auth || {}, { chain: x.neg ? null : v[0] }); bump(x.d); return ''; });
ai('summary-address <ip> <mask>', (x, v) => { const a = AFI(x); a.summ = (a.summ || []).filter(s => s[0] !== v[0]); if (!x.neg) a.summ.push([n2ip((ip2n(v[0]) & lmask(mlen(v[1]))) >>> 0), v[1]]); bump(x.d); return ''; });
ai('hello-interval <n>', (x, v) => { AFI(x).hello = x.neg ? null : +v[0]; return ''; });
ai('hold-time <n>', (x, v) => { AFI(x).hold = x.neg ? null : +v[0]; return ''; });
ai('split-horizon', x => { AFI(x).nosh = x.neg; return ''; });
ai('bandwidth-percent <n>', () => '');
const et = (spec, f) => def('etop', spec, f);
et('exit-af-topology', x => { x.f.mode = 'eaf'; x.f.ctx = x.f.ctx.up; return ''; });
et('exit', x => { x.f.mode = 'eaf'; x.f.ctx = x.f.ctx.up; return ''; });
et('redistribute <rest>', eRedis); et('default-metric <n> <n> <n> <n> <n>', eDm);
et('variance <n>', (x, v) => { EP(x).variance = x.neg ? 1 : +v[0]; bump(x.d); return ''; });
et('maximum-paths <n>', (x, v) => { EP(x).maxp = x.neg ? 4 : +v[0]; bump(x.d); return ''; });
et('no auto-summary', () => ''); et('distance eigrp <n> <n>', () => '');
// classic interface commands
const eif = (x, fn) => { IFS(x).forEach(f => { f.eigrp = f.eigrp || { auth: {}, summ: [], hello: {} }; fn(f.eigrp); }); bump(x.d); return ''; };
ic('ip authentication mode eigrp <n> md5', (x, v) => eif(x, e => { e.auth[v[0]] = Object.assign(e.auth[v[0]] || {}, { mode: x.neg ? null : 'md5' }); }));
ic('ip authentication key-chain eigrp <n> <w>', (x, v) => eif(x, e => { e.auth[v[0]] = Object.assign(e.auth[v[0]] || {}, { chain: x.neg ? null : v[1] }); }));
ic('ip summary-address eigrp <n> <ip> <mask>', (x, v) => eif(x, e => { e.summ = e.summ.filter(s => !(s[0] === +v[0] && s[1] === v[1])); if (!x.neg) e.summ.push([+v[0], n2ip((ip2n(v[1]) & lmask(mlen(v[2]))) >>> 0), v[2]]); }));
ic('ip hello-interval eigrp <n> <n>', (x, v) => eif(x, e => { e.hello[v[0]] = x.neg ? null : +v[1]; }));
ic('ip hold-time eigrp <n> <n>', () => '');
ic('ip split-horizon eigrp <n>', (x, v) => eif(x, e => { e.nosh = e.nosh || {}; e.nosh[v[0]] = !!x.neg; }));
ic('ip bandwidth-percent eigrp <n> <n>', () => '');

/* ---------- EIGRP computation ---------- */
const EDLY = n => /^Loopback/.test(n) ? 5000 : /^Tunnel/.test(n) ? 50000 : /^Serial/.test(n) ? 20000 : /FastEthernet/.test(I.parent(n) || n) ? 100 : 10;
const EBW = n => /^Loopback/.test(n) ? 8000000 : /^Tunnel/.test(n) ? 100 : /^Serial/.test(n) ? 1544 : /FastEthernet/.test(I.parent(n) || n) ? 100000 : /^Port-channel/.test(n) ? 2000000 : 1000000;
const ifBw = (d, n) => (d.c.ifs[n] && d.c.ifs[n].bw) || EBW(n);
const ifDly = (d, n) => d.c.ifs[n] && d.c.ifs[n].delay != null ? d.c.ifs[n].delay * 10 : EDLY(n);
const emetric = (bw, dly) => 256 * (Math.floor(1e7 / bw) + Math.floor(dly / 10));
I.ifBw = ifBw; I.ifDly = ifDly;
const eEnabled = (P, ip) => P.nets.some(([n, w]) => w ? I.inNet(ip, n, I.wlen(w)) : I.inNet(ip, n, I.classLen(n)));
const eAuth = (d, P, n) => { if (P.named) { const a = (P.afif[n] || {}).auth || (P.afif.default || {}).auth; return a && a.mode ? a : null; } const e = (d.c.ifs[n].eigrp || {}).auth || {}; const a = e[P.as]; return a && a.mode ? a : null; };
const eSumm = (d, P, n) => { if (P.named) return ((P.afif[n] || {}).summ || []).map(s => [s[0], s[1]]); return ((d.c.ifs[n].eigrp || {}).summ || []).filter(s => s[0] === P.as).map(s => [s[1], s[2]]); };
const ePas = (P, n) => { if (P.named) { const a = P.afif[n] || {}, z = P.afif.default || {}; return a.pas != null ? !!a.pas : !!z.pas; } return P.pasDef ? !P.nopas.includes(n) : P.pas.includes(n); };
const authKey = (d, a) => { if (!a) return 'none'; if (a.mode === 'sha256') return 'sha:' + a.pw; const k = a.chain ? keyOf(d, a.chain) : null; return 'md5:' + (k || 'no-key'); };
const redisRoutes = (st, d, rd, node, from) => { // the routes another source would hand to a redistributing protocol
  const cur = rib(st.rt[node] || []), prev = rib((st.prevRt || {})[node] || []); const tagOf = r => r.tag || 0;
  if (rd.src === 'static') return cur.filter(r => r.code[0] === 'S');
  if (rd.src === 'connected') return cur.filter(r => r.code === 'C');
  if (rd.src === 'ospf') { const src = from === 'ospf' ? prev : cur; const P = Object.values(st.ospf).find(p => p.d === d && p.pid === rd.pid && !p.vrf); if (!P) return [];
    const conn = cur.filter(r => r.code === 'C' && P.ifs.some(i => ((ip2n(i.ip) & lmask(i.len)) >>> 0) === r.net && i.len === r.len));
    return src.filter(r => /^O/.test(r.code) && !r.summary).concat(conn).map(r => Object.assign({}, r, { tag: tagOf(r), proto: 'ospf' })); }
  if (rd.src === 'eigrp') { const src = from === 'eigrp' ? cur : prev; const p = ((st.eigrp || {}).procs || []).find(q => q.d === d && q.as === rd.pid); const conn = p ? cur.filter(r => r.code === 'C' && p.ifs.some(i => ((ip2n(i.ip) & lmask(i.len)) >>> 0) === r.net && i.len === r.len)) : [];
    return src.filter(r => /^D/.test(r.code) && (r.proto || '') === 'eigrp:' + rd.pid && !r.summary).concat(conn).map(r => Object.assign({}, r, { tag: tagOf(r), proto: 'eigrp' })); }
  if (rd.src === 'bgp') return rib(st.rt[node] || []).filter(r => r.code === 'B' && !r.summary).map(r => Object.assign({}, r, { proto: 'bgp' }));
  return []; };
I.redisSrc = (st, d, rd, node) => redisRoutes(st, d, rd, node, 'ospf');
I.passes = W => { let mut = false; for (const d of devs(W)) { if (d.kind === 'pc') continue; for (const o of Object.values(d.c.ospf || {})) if ((o.redis || []).some(r => r && typeof r === 'object' && ['eigrp', 'bgp'].includes(r.src))) mut = true; for (const P of Object.values(d.c.eigrp || {})) if (P.redis.some(r => ['ospf', 'bgp'].includes(r.src))) mut = true; } return mut ? 3 : 1; };
function eigrp(W, st) {
  const procs = []; st.eigrp = { procs, adj: [], why: [] };
  for (const d of devs(W)) { if (d.kind === 'pc' || !L3(d)) continue; for (const P of Object.values(d.c.eigrp || {})) {
    const ifs = st.eps.filter(e => e.d === d && e.up && e.v4.length && !I.vrfOf(e) && eEnabled(P, e.v4[0].ip)).map(e => ({ e, n: e.n, ip: e.v4[0].ip, len: e.v4[0].len, pas: ePas(P, e.n) || /^Loopback/.test(e.n), auth: eAuth(d, P, e.n), summ: eSumm(d, P, e.n) }));
    const cand = st.eps.filter(e => e.d === d && e.up && e.v4.length && !I.vrfOf(e)); const lo = cand.filter(e => /^Loopback/.test(e.n));
    const rid = P.rid || ((lo.length ? lo : cand).map(e => ip2n(e.v4[0].ip)).sort((a, b) => b - a).map(n2ip)[0]) || '0.0.0.0';
    procs.push({ d, P, as: P.as, ifs, rid, stub: P.stub, node: d.name, nbr: [] }); } }
  // neighbors
  for (let i = 0; i < procs.length; i++) for (let j = i + 1; j < procs.length; j++) { const p = procs[i], q = procs[j]; if (p.d === q.d) continue;
    for (const a of p.ifs) for (const b of q.ifs) { if (a.e.seg !== b.e.seg || a.pas || b.pas) continue;
      if (p.as !== q.as) { st.eigrp.why.push({ a: p.d.name, b: q.d.name, why: 'AS mismatch (' + p.as + ' / ' + q.as + ')' }); continue; }
      if (!I.inNet(a.ip, b.ip, a.len) || !I.inNet(b.ip, a.ip, b.len)) { st.eigrp.why.push({ a: p.d.name, b: q.d.name, why: 'not on common subnet' }); continue; }
      const ka = authKey(p.d, a.auth), kb = authKey(q.d, b.auth); if (ka !== kb) { st.eigrp.why.push({ a: p.d.name, b: q.d.name, why: 'authentication mismatch' }); continue; }
      if (p.rid === q.rid) { st.eigrp.why.push({ a: p.d.name, b: q.d.name, why: 'duplicate router-id ' + p.rid }); continue; }
      p.nbr.push({ me: a, him: b, q }); q.nbr.push({ me: b, him: a, q: p }); st.eigrp.adj.push({ p, q, a, b }); } }
  // what each process originates
  const origin = p => { const o = {}; const tbl = st.rt[p.node] || [];
    for (const a of p.ifs) { const net = (ip2n(a.ip) & lmask(a.len)) >>> 0; o[net + '/' + a.len] = { net, len: a.len, bw: ifBw(p.d, a.n), dly: ifDly(p.d, a.n), org: 'C', ext: false, tag: 0, nh: [] }; }
    for (const rd of p.P.redis) { const cand = redisRoutes(st, p.d, rd, p.node, 'eigrp'); const seed = rd.metric || p.P.dm;
      for (const r of cand) { const k = r.net + '/' + r.len; if (o[k]) continue; let bw, dly;
        if (seed) { bw = seed[0]; dly = seed[1] * 10; } else if (rd.src === 'static' || rd.src === 'connected') { const n = r.nh[0].intf; if (n && n !== 'Null0' && p.d.c.ifs[n]) { bw = ifBw(p.d, n); dly = ifDly(p.d, n); } else { bw = 1e7; dly = 0; } }
        else { st.eigrp.noSeed = st.eigrp.noSeed || []; if (!st.eigrp.noSeed.some(z => z.dev === p.d.name && z.src === rd.src)) st.eigrp.noSeed.push({ dev: p.d.name, src: rd.src }); continue; }
        let tag = rd.tag != null ? rd.tag : r.tag || 0; if (rd.rmap) { const z = I.rmapEval(p.d, rd.rmap, { net: r.net, len: r.len, tag: r.tag || 0, proto: rd.src }); if (!z.permit) continue; if (z.set.tag != null) tag = z.set.tag; if (z.set.emetric) { bw = z.set.emetric[0]; dly = z.set.emetric[1] * 10; } }
        o[k] = { net: r.net, len: r.len, bw: Math.max(1, bw), dly, org: 'X', ext: true, tag, nh: [], src: rd.src }; } }
    for (const k of Object.keys(o)) o[k].metric = emetric(o[k].bw, o[k].dly); return o; };
  const ORG = new Map(procs.map(p => [p, origin(p)]));
  const covers = (s, r) => { const sl = mlen(s[1]); return r.len > sl && ((r.net & lmask(sl)) >>> 0) === ip2n(s[0]); };
  const advertise = (q, b, T) => { const tbl = T.get(q); const out = []; const fl = q.stub || null; if (fl && fl.includes('receive-only')) return out;
    for (const r of Object.values(tbl)) { if (fl) { const okk = (r.org === 'C' && fl.includes('connected')) || (r.org === 'X' && (fl.includes('redistributed') || (fl.includes('static') && r.src === 'static'))) || (r.org === 'S' && fl.includes('summary')); if (!okk) continue; }
      const sh = !(q.P.named ? ((q.P.afif[b.n] || {}).nosh) : (((q.d.c.ifs[b.n].eigrp || {}).nosh || {})[q.as])); if (sh && r.nh.some(h => h.intf === b.n)) continue;
      if (b.summ.some(s => covers(s, r))) continue; out.push(r); }
    for (const s of b.summ) { const comp = Object.values(tbl).filter(r => covers(s, r)); if (!comp.length) continue; if (fl && !fl.includes('summary')) continue; const m = comp.reduce((a, c) => c.metric < a.metric ? c : a); out.push({ net: ip2n(s[0]), len: mlen(s[1]), bw: m.bw, dly: m.dly, metric: m.metric, org: 'S', ext: false, tag: 0, nh: [] }); }
    return out; };
  let T = new Map(procs.map(p => [p, JSON.parse(JSON.stringify(ORG.get(p)))]));
  for (let it = 0; it < 30; it++) { const N = new Map(); let changed = false;
    for (const p of procs) { const tbl = JSON.parse(JSON.stringify(ORG.get(p))); const offers = {};
      for (const nb of p.nbr) for (const r of advertise(nb.q, nb.him, T)) { const k = r.net + '/' + r.len; if (tbl[k] && (tbl[k].org === 'C' || tbl[k].org === 'X')) continue;
        const bw = Math.min(r.bw, ifBw(p.d, nb.me.n)), dly = r.dly + ifDly(p.d, nb.me.n); const m = emetric(bw, dly); const off = { ip: nb.him.ip, intf: nb.me.n, rd: r.metric, metric: m };
        (offers[k] = offers[k] || []).push(off); const cur = tbl[k];
        if (!cur || m < cur.metric) tbl[k] = { net: r.net, len: r.len, bw, dly, metric: m, org: r.ext ? 'X2' : 'L', ext: r.ext, tag: r.tag, nh: [{ ip: nb.him.ip, intf: nb.me.n }] };
        else if (m === cur.metric && cur.nh.length && cur.nh.length < p.P.maxp && !cur.nh.some(h => h.ip === nb.him.ip)) cur.nh.push({ ip: nb.him.ip, intf: nb.me.n }); }
      for (const [k, l] of Object.entries(offers)) if (tbl[k]) tbl[k].offers = l;
      N.set(p, tbl); if (!changed && JSON.stringify(tbl) !== JSON.stringify(T.get(p))) changed = true; }
    T = N; if (!changed) break; }
  st.eigrp.T = T;
  for (const p of procs) { const tbl = st.rt[p.node] = st.rt[p.node] || []; const T0 = T.get(p);
    for (const r of Object.values(T0)) { if (!r.nh.length) continue; const fd = r.metric; const fs = (r.offers || []).filter(o => o.rd < fd); let nh = r.nh;
      if (p.P.variance > 1) nh = fs.filter(o => o.metric <= fd * p.P.variance).map(o => ({ ip: o.ip, intf: o.intf })).slice(0, p.P.maxp);
      tbl.push({ code: r.ext ? 'D EX' : 'D', net: r.net, len: r.len, ad: r.ext ? 170 : 90, metric: r.metric, tag: r.tag, nh: nh.length ? nh : r.nh, proto: 'eigrp:' + p.as }); }
    for (const a of p.ifs) for (const s of a.summ) { const comp = Object.values(T0).filter(r => covers(s, r)); if (!comp.length) continue; if (tbl.some(t => t.code === 'D' && t.summary && t.net === ip2n(s[0]) && t.len === mlen(s[1]))) continue; tbl.push({ code: 'D', net: ip2n(s[0]), len: mlen(s[1]), ad: 5, metric: Math.min(...comp.map(c => c.metric)), nh: [{ intf: 'Null0' }], summary: true, proto: 'eigrp:' + p.as }); } }
}
I.igp = (W, st) => eigrp(W, st);

/* ======================= BGP ======================= */
cfg('router bgp <n>', (x, v) => { const c = x.d.c; if (x.neg) { if (c.bgp && c.bgp.as === +v[0]) c.bgp = null; bump(x.d); return ''; } if (!c.ipRouting) return '% IP routing not enabled';
  if (+v[0] < 1 || +v[0] > 4294967295) return BAD; if (c.bgp && c.bgp.as !== +v[0]) return '% BGP is already running; AS is ' + c.bgp.as;
  c.bgp = c.bgp || { as: +v[0], rid: null, log: true, noDef: false, nbrs: {}, nets: [], aggs: [], redis: [], maxp: 1 }; x.f.mode = 'bgp'; x.f.ctx = { as: v[0] }; bump(x.d); return ''; });
const B = x => x.d.c.bgp;
const NB = (x, ip, create) => { const b = B(x); if (!b.nbrs[ip] && create) b.nbrs[ip] = { ras: null, us: null, nhs: false, mh: null, pw: null, shut: false, act: null, rm: {}, pl: {}, rrc: false, dorig: false, weight: null, desc: null, sc: false }; return b.nbrs[ip]; };
const nbCmd = (fn, needRas) => (x, v) => { const n = NB(x, v[0], false); if (!n) { if (x.neg) return ''; return '% Specify remote-as or peer-group commands first'; } if (needRas && !n.ras) return '% Specify remote-as or peer-group commands first'; const o = fn(n, v, x) || ''; bump(x.d); return o; };
const bgpCommon = mode => { const b = (spec, f) => def(mode, spec, f);
  b('neighbor <ip> remote-as <n>', (x, v) => { if (x.neg) { delete B(x).nbrs[v[0]]; bump(x.d); return ''; } const n = NB(x, v[0], true); n.ras = +v[1]; bump(x.d); return ''; });
  b('neighbor <ip> update-source <if>', nbCmd((n, v, x) => { if (!x.neg && !x.d.c.ifs[v[1]]) return BAD; n.us = x.neg ? null : v[1]; }));
  b('neighbor <ip> next-hop-self', nbCmd((n, v, x) => { n.nhs = !x.neg; }));
  b('neighbor <ip> ebgp-multihop', nbCmd((n, v, x) => { n.mh = x.neg ? null : 255; }));
  b('neighbor <ip> ebgp-multihop <n>', nbCmd((n, v, x) => { n.mh = x.neg ? null : +v[1]; }));
  b('neighbor <ip> disable-connected-check', nbCmd((n, v, x) => { n.dcc = !x.neg; }));
  b('neighbor <ip> password <w>', nbCmd((n, v, x) => { n.pw = x.neg ? null : v[1]; }));
  b('neighbor <ip> password 0 <w>', nbCmd((n, v, x) => { n.pw = x.neg ? null : v[1]; }));
  b('neighbor <ip> shutdown', nbCmd((n, v, x) => { n.shut = !x.neg; }));
  b('neighbor <ip> description <rest>', nbCmd((n, v, x) => { n.desc = x.neg ? null : v[1]; }));
  b('neighbor <ip> route-map <w> {in|out}', nbCmd((n, v, x) => { if (x.neg) delete n.rm[v[2]]; else n.rm[v[2]] = v[1]; }));
  b('neighbor <ip> prefix-list <w> {in|out}', nbCmd((n, v, x) => { if (x.neg) delete n.pl[v[2]]; else n.pl[v[2]] = v[1]; }));
  b('neighbor <ip> activate', nbCmd((n, v, x) => { n.act = !x.neg; }));
  b('neighbor <ip> route-reflector-client', nbCmd((n, v, x) => { n.rrc = !x.neg; }));
  b('neighbor <ip> default-originate', nbCmd((n, v, x) => { n.dorig = !x.neg; }));
  b('neighbor <ip> weight <n>', nbCmd((n, v, x) => { n.weight = x.neg ? null : +v[1]; }));
  b('neighbor <ip> send-community', nbCmd((n, v, x) => { n.sc = !x.neg; }));
  b('neighbor <ip> send-community {both|standard|extended}', nbCmd((n, v, x) => { n.sc = !x.neg; }));
  b('neighbor <ip> soft-reconfiguration inbound', nbCmd(() => {}));
  b('neighbor <ip> timers <n> <n>', nbCmd((n, v, x) => { n.timers = x.neg ? null : [+v[1], +v[2]]; }));
  b('neighbor <ip> version 4', nbCmd(() => {}));
  b('network <ip> mask <mask>', (x, v) => { if (mlen(v[1]) < 0) return BAD; const bb = B(x); const net = n2ip((ip2n(v[0]) & lmask(mlen(v[1]))) >>> 0); bb.nets = bb.nets.filter(k => !(k[0] === net && k[1] === v[1])); if (!x.neg) bb.nets.push([net, v[1]]); bump(x.d); return ''; });
  b('network <ip>', (x, v) => { const bb = B(x); const l = I.classLen(v[0]); const net = n2ip((ip2n(v[0]) & lmask(l)) >>> 0), m = lenToMask(l); bb.nets = bb.nets.filter(k => !(k[0] === net && k[1] === m)); if (!x.neg) bb.nets.push([net, m]); bump(x.d); return ''; });
  b('aggregate-address <ip> <mask>', (x, v) => { const bb = B(x); bb.aggs = bb.aggs.filter(a => !(a[0] === v[0] && a[1] === v[1])); if (!x.neg) bb.aggs.push([v[0], v[1], false]); bump(x.d); return ''; });
  b('aggregate-address <ip> <mask> summary-only', (x, v) => { const bb = B(x); bb.aggs = bb.aggs.filter(a => !(a[0] === v[0] && a[1] === v[1])); if (!x.neg) bb.aggs.push([v[0], v[1], true]); bump(x.d); return ''; });
  b('redistribute <rest>', (x, v) => { const bb = B(x); const r = redisParse(toks(v[0]), 'bgp'); if (!r) return BAD; bb.redis = bb.redis.filter(y => !(y.src === r.src && (y.pid || null) === (r.pid || null))); if (!x.neg) bb.redis.push(r); bump(x.d); return ''; });
  b('maximum-paths <n>', (x, v) => { B(x).maxp = x.neg ? 1 : +v[0]; return ''; });
  b('bgp router-id <ip>', (x, v) => { B(x).rid = x.neg ? null : v[0]; bump(x.d); return ''; });
  b('bgp log-neighbor-changes', x => { B(x).log = !x.neg; return ''; });
  b('bgp bestpath as-path ignore', () => '');
  b('synchronization', () => ''); b('auto-summary', () => '');
};
bgpCommon('bgp'); bgpCommon('bgpaf');
def('bgp', 'exit', goCfg);
def('bgp', 'bgp default ipv4-unicast', x => { B(x).noDef = !!x.neg; bump(x.d); return ''; });
def('bgp', 'address-family ipv4', x => { x.f.mode = 'bgpaf'; x.f.ctx = { as: x.f.ctx.as, up: x.f.ctx }; return ''; });
def('bgp', 'address-family ipv4 unicast', x => { x.f.mode = 'bgpaf'; x.f.ctx = { as: x.f.ctx.as, up: x.f.ctx }; return ''; });
def('bgpaf', 'exit-address-family', x => { x.f.mode = 'bgp'; x.f.ctx = x.f.ctx.up; return ''; });
def('bgpaf', 'exit', x => { x.f.mode = 'bgp'; x.f.ctx = x.f.ctx.up; return ''; });
def('exec', 'clear ip bgp <w>', x => { x.d.rt.bgpReset = (x.d.rt.bgpReset || 0) + 1; return ''; }, true);
def('exec', 'clear ip bgp <w> soft', () => '', true);
def('exec', 'clear ip bgp <w> {in|out}', () => '', true);

/* ---------- BGP computation ---------- */
const OR = { i: 0, e: 1, '?': 2 };
const bgpRid = (st, d) => { const b = d.c.bgp; if (b.rid) return b.rid; const cand = st.eps.filter(e => e.d === d && e.up && e.v4.length && !I.vrfOf(e)); const lo = cand.filter(e => /^Loopback/.test(e.n)); const l = (lo.length ? lo : cand).map(e => ip2n(e.v4[0].ip)); return l.length ? n2ip(Math.max(...l)) : '0.0.0.0'; };
function bgpSessions(W, st, spk) {
  const conn = (d, ip) => { const r = I.lpm(st.rt[d.name] || [], ip); return r && r.code === 'C'; };
  const srcOf = (d, cfg, ip) => { if (cfg.us) { const e = I.ep(st, d, cfg.us); return e && e.up && e.v4.length ? e.v4[0].ip : null; } return I.src(st, d, ip); };
  const tryDir = (A, ip) => { const cfg = A.c.bgp.nbrs[ip]; const ebgpGuess = cfg.ras !== A.c.bgp.as; const src = srcOf(A, cfg, ip);
    if (!src) return { why: cfg.us ? 'update-source ' + I.short(cfg.us) + ' has no address or is down' : 'no route to ' + ip };
    if (!I.lpm(st.rt[A.name] || [], ip)) return { why: 'no route to ' + ip };
    if (ebgpGuess && !cfg.mh && !cfg.dcc && !conn(A, ip)) return { why: 'eBGP peer ' + ip + ' is not directly connected (needs ebgp-multihop)', state: 'Idle' };
    const pe = I.owner(st, ip); if (!pe || pe.d.kind === 'pc' || I.vrfOf(pe)) return { why: 'nobody owns ' + ip };
    const Bd = pe.d; if (!Bd.c.bgp || !spk.has(Bd)) return { why: 'no BGP on ' + Bd.c.host + ' (connection refused)', state: 'Active' };
    const r = I.send(W, A, ip, { proto: 'tcp', dport: 179, src }, st); if (!r.ok) return { why: 'TCP 179 to ' + ip + ' fails: ' + r.why, state: 'Active' };
    const bc = Bd.c.bgp.nbrs[src]; if (!bc || !bc.ras) return { why: Bd.c.host + ' has no neighbor statement for ' + src, state: 'Active' };
    if (bc.ras !== A.c.bgp.as) return { why: Bd.c.host + ' expects AS ' + bc.ras + ' for ' + src + ' (bad peer AS)', state: 'Idle' };
    if (cfg.ras !== Bd.c.bgp.as) return { why: 'peer ' + ip + ' is in AS ' + Bd.c.bgp.as + ', not ' + cfg.ras + ' (bad remote AS)', state: 'Idle' };
    if (bc.shut) return { why: 'shut down on ' + Bd.c.host, state: 'Idle' };
    if (ebgpGuess && !bc.mh && !bc.dcc && !conn(Bd, src)) return { why: Bd.c.host + ' sees ' + src + ' as a multihop eBGP peer (needs ebgp-multihop)', state: 'Idle' };
    if ((cfg.pw || '') !== (bc.pw || '')) return { why: 'TCP MD5 password mismatch', state: 'Idle' };
    if (bgpRid(st, A) === bgpRid(st, Bd)) return { why: 'duplicate BGP router-id ' + bgpRid(st, A), state: 'Idle' };
    return { ok: true, src, peer: Bd, peerKey: src }; };
  const S = {};
  for (const A of spk) { S[A.name] = {};
    for (const [ip, cfg] of Object.entries(A.c.bgp.nbrs)) { if (!cfg.ras) continue; let r;
      if (cfg.shut) r = { state: 'Idle (Admin)', why: 'neighbor shutdown' };
      else { r = tryDir(A, ip); if (!r.ok) { const pe = I.owner(st, ip); const Bd = pe && pe.d; if (Bd && Bd.c && Bd.c.bgp && spk.has(Bd)) for (const [ip2, c2] of Object.entries(Bd.c.bgp.nbrs)) { const o = I.owner(st, ip2); if (!o || o.d !== A || !c2.ras || c2.shut) continue; const r2 = tryDir(Bd, ip2); if (r2.ok && r2.src === ip) { r = { ok: true, src: ip2, peer: Bd, peerKey: ip }; break; } } } }
      S[A.name][ip] = r.ok ? { state: 'Established', peer: r.peer, src: r.src, ebgp: r.peer.c.bgp.as !== A.c.bgp.as } : { state: r.state || 'Active', why: r.why }; } }
  // both ends must agree
  for (const A of spk) for (const [ip, s] of Object.entries(S[A.name])) if (s.state === 'Established') { const o = S[s.peer.name][s.src]; if (!o || o.state !== 'Established') { const nb = s.peer.c.bgp.nbrs[s.src]; if (nb && nb.ras && !nb.shut) S[s.peer.name][s.src] = { state: 'Established', peer: A, src: ip, ebgp: s.ebgp }; else s.state = 'Active'; } }
  return S;
}
function bgpRun(W, st) {
  for (const k of Object.keys(st.rt)) if (!k.includes('%')) st.rt[k] = st.rt[k].filter(r => r.code !== 'B');
  const spk = new Set(devs(W).filter(d => d.kind !== 'pc' && L3(d) && d.c.bgp)); st.bgp = {}; if (!spk.size) return;
  const S = bgpSessions(W, st, spk);
  const tblOf = d => st.rt[d.name] || [];
  const igpMetric = (d, nh) => { const r = I.lpm(tblOf(d), nh); return r ? r.metric || 0 : 1e9; };
  const nhOk = (d, nh) => { if (nh === '0.0.0.0') return true; const r = I.lpm(tblOf(d), nh); return !!r && r.code !== 'L' && !(r.nh[0] && r.nh[0].intf === 'Null0' && !r.nh[0].ip); };
  const applySet = (p, s) => { p = Object.assign({}, p); if (s.lp != null) p.lp = s.lp; if (s.weight != null) p.weight = s.weight; if (s.metric != null) p.med = s.metric; if (s.origin) p.origin = s.origin; if (s.prepend) p.asPath = s.prepend.concat(p.asPath); if (s.nh && s.nh[0]) p.nh = s.nh[0]; return p; };
  const local = {};
  for (const d of spk) { const b = d.c.bgp; const L = local[d.name] = {}; const rt = rib(tblOf(d));
    for (const [n, m] of b.nets) { const net = ip2n(n), len = mlen(m); const r = rt.find(y => y.net === net && y.len === len && y.code !== 'L'); if (!r) continue; L[net + '/' + len] = { net, len, nh: '0.0.0.0', asPath: [], lp: 100, med: r.metric || 0, weight: 32768, origin: 'i', local: true, igp: 0 }; }
    for (const rd of b.redis) { const cand = redisRoutes(st, d, rd, d.name, 'bgp'); for (const r of cand) { const k = r.net + '/' + r.len; if (L[k] || r.code === 'L') continue; let p = { net: r.net, len: r.len, nh: '0.0.0.0', asPath: [], lp: 100, med: r.metric || 0, weight: 32768, origin: '?', local: true, igp: 0 };
      if (rd.rmap) { const z = I.rmapEval(d, rd.rmap, { net: r.net, len: r.len, tag: r.tag || 0, proto: rd.src }); if (!z.permit) continue; p = applySet(p, z.set); } L[k] = p; } } }
  const better = (a, b) => (b.weight - a.weight) || (b.lp - a.lp) || ((b.local ? 1 : 0) - (a.local ? 1 : 0)) || (a.asPath.length - b.asPath.length) || (OR[a.origin] - OR[b.origin]) || ((a.asPath[0] || 0) === (b.asPath[0] || 0) ? a.med - b.med : 0) || ((a.ibgp ? 1 : 0) - (b.ibgp ? 1 : 0)) || (a.igp - b.igp) || (ip2n(a.prid || '0.0.0.0') - ip2n(b.prid || '0.0.0.0')) || (ip2n(a.from || '0.0.0.0') - ip2n(b.from || '0.0.0.0'));
  const filt = (d, cfg, dir, p) => { if (cfg.pl[dir] && !plMatch(d, cfg.pl[dir], p.net, p.len)) return null; if (cfg.rm[dir]) { const z = I.rmapEval(d, cfg.rm[dir], { net: p.net, len: p.len, tag: 0 }); if (!z.permit) return null; return applySet(p, z.set); } return p; };
  const active = (d, ip) => { const c = d.c.bgp.nbrs[ip]; return c.act === true || (c.act == null && !d.c.bgp.noDef); };
  let best = {}; const paths = {};
  const choose = () => { const nb = {}; for (const d of spk) { const P = paths[d.name]; const out = nb[d.name] = {};
      for (const [k, l] of Object.entries(P)) { const ok = l.filter(p => nhOk(d, p.nh)); l.forEach(p => { p.valid = ok.includes(p); p.igp = p.local ? 0 : igpMetric(d, p.nh); }); if (!ok.length) continue; ok.sort(better); out[k] = ok[0]; } } return nb; };
  for (const d of spk) { paths[d.name] = {}; for (const [k, p] of Object.entries(local[d.name])) paths[d.name][k] = [p]; }
  // aggregates
  const addAggs = () => { for (const d of spk) { for (const [n, m, so] of d.c.bgp.aggs) { const net = ip2n(n), len = mlen(m); const k = net + '/' + len; const comp = Object.entries(paths[d.name]).filter(([kk, l]) => { const [nn, ll] = kk.split('/').map(Number); return ll > len && ((nn & lmask(len)) >>> 0) === net && l.some(p => p.valid !== false); });
      const P = paths[d.name]; if (P[k]) P[k] = P[k].filter(p => !p.agg); if (!comp.length) continue; (P[k] = P[k] || []).push({ net, len, nh: '0.0.0.0', asPath: [], lp: 100, med: 0, weight: 32768, origin: 'i', local: true, agg: true, igp: 0 });
      if (so) for (const [kk] of comp) P[kk].forEach(p => { p.sup = true; }); } } };
  for (let it = 0; it < 16; it++) {
    addAggs(); best = choose();
    const next = {}; for (const d of spk) { next[d.name] = {}; for (const [k, p] of Object.entries(local[d.name])) next[d.name][k] = [p]; }
    for (const A of spk) for (const [ip, s] of Object.entries(S[A.name])) { if (s.state !== 'Established' || !active(A, ip)) continue; const Bd = s.peer; const bkey = s.src; const bcfg = Bd.c.bgp.nbrs[bkey]; if (!bcfg || !active(Bd, bkey)) continue;
      const acfg = A.c.bgp.nbrs[ip]; const ebgp = s.ebgp; const adv = Object.values(best[A.name] || {}).slice();
      if (acfg.dorig) adv.push({ net: 0, len: 0, nh: '0.0.0.0', asPath: [], lp: 100, med: 0, weight: 0, origin: 'i', local: true, igp: 0 });
      for (const p0 of adv) { if (p0.sup) continue;
        if (!ebgp && p0.ibgp) { const fromCli = p0.fromRrc; const toCli = acfg.rrc; if (!(fromCli || toCli)) continue; }
        if (p0.from === ip) continue;
        let p = { net: p0.net, len: p0.len, asPath: p0.asPath.slice(), origin: p0.origin, med: p0.med, lp: ebgp ? 100 : p0.lp, weight: 0, nh: p0.nh };
        if (ebgp) { p.nh = s.src; p.med = p0.local ? p0.med : 0; } else if (acfg.nhs || p0.local || p0.nh === '0.0.0.0') p.nh = p0.local || acfg.nhs ? s.src : p0.nh;
        p = filt(A, acfg, 'out', p); if (!p) continue; if (ebgp) p.asPath = [A.c.bgp.as].concat(p.asPath);
        if (ebgp && p.asPath.includes(Bd.c.bgp.as)) continue;
        p = Object.assign(p, { from: bkey, prid: bgpRid(st, A), ibgp: !ebgp, fromRrc: !ebgp && bcfg.rrc, weight: bcfg.weight || 0, local: false });
        p = filt(Bd, bcfg, 'in', p); if (!p) continue; if (p.weight == null) p.weight = 0;
        const k = p.net + '/' + p.len; (next[Bd.name][k] = next[Bd.name][k] || []).push(p); } }
    const sig = JSON.stringify(Object.fromEntries(Object.entries(next).map(([n, P]) => [n, Object.fromEntries(Object.entries(P).map(([k, l]) => [k, l.map(p => [p.from, p.nh, p.asPath.join(' '), p.lp, p.med, p.weight])]))])));
    for (const d of spk) paths[d.name] = next[d.name];
    if (sig === st._bgpSig) break; st._bgpSig = sig; }
  addAggs(); best = choose();
  for (const d of spk) { const tbl = st.rt[d.name] = st.rt[d.name] || []; st.bgp[d.name] = { as: d.c.bgp.as, rid: bgpRid(st, d), sess: S[d.name], paths: paths[d.name], best: best[d.name] || {} };
    for (const p of Object.values(best[d.name] || {})) { if (p.local && !p.agg) continue; if (p.agg) { tbl.push({ code: 'B', net: p.net, len: p.len, ad: 200, metric: 0, nh: [{ intf: 'Null0' }], summary: true }); continue; }
      const via = I.lpm(tbl.filter(r => r.code !== 'B'), p.nh); if (!via) continue; tbl.push({ code: 'B', net: p.net, len: p.len, ad: p.ibgp ? 200 : 20, metric: p.med, nh: [{ ip: p.nh, intf: via.nh[0].intf, rec: via.code !== 'C' }], bgp: p }); } }
  delete st._bgpSig;
}
I.bgpRun = bgpRun;

/* ======================= tunnels and SLA after routing ======================= */
I.post = (W, st) => { let changed = false;
  // GRE: up when the source is up and the destination is routable (not through the tunnel itself)
  const tuns = []; for (const d of devs(W)) { if (d.kind === 'pc') continue; for (const [n, f] of Object.entries(d.c.ifs)) if (/^Tunnel/.test(n)) tuns.push({ d, n, f }); }
  const srcIp = (d, t) => { if (!t.src) return null; if (ip2n(t.src) != null) return st.eps.some(e => e.d === d && e.up && e.v4.some(a => a.ip === t.src)) ? t.src : null; const e = I.ep(st, d, t.src); return e && e.up && e.v4.length ? e.v4[0].ip : null; };
  st.tunWhy = st.tunWhy || {};
  const ups = {}; for (const T of tuns) { const k = T.d.name + '|' + T.n; const t = T.f.tun; let up = false, why = '';
    if (T.f.shut) why = 'administratively down'; else if (!t || !t.src) why = 'no tunnel source'; else if (!t.dst) why = 'no tunnel destination'; else if (!srcIp(T.d, t)) why = 'tunnel source is down or has no address';
    else { const r = I.lpm(st.rt[T.d.name] || [], t.dst); if (!r || r.code === 'L') why = 'no route to tunnel destination ' + t.dst; else if (r.nh.some(h => h.intf === T.n) || (r.nh[0].rec && (I.lpm(st.rt[T.d.name], r.nh[0].ip) || { nh: [{}] }).nh[0].intf === T.n)) { why = 'recursive routing (the route to ' + t.dst + ' points into ' + T.n + ')'; if (!(T.d.rt.recur || {})[T.n]) { T.d.rt.recur = T.d.rt.recur || {}; T.d.rt.recur[T.n] = 1; I.log(T.d, '%TUN-5-RECURDOWN: ' + T.n + ' temporarily disabled due to recursive routing'); } } else up = true; }
    ups[k] = { up, why }; }
  // a tunnel pair shares a segment when the far end mirrors it and the underlay works
  for (const T of tuns) { const k = T.d.name + '|' + T.n; T.peer = null; if (!ups[k].up) continue; const t = T.f.tun, me = srcIp(T.d, t);
    for (const U of tuns) { if (U === T || !ups[U.d.name + '|' + U.n].up) continue; const u = U.f.tun; if (u.dst !== me || srcIp(U.d, u) !== t.dst || (u.key || null) !== (t.key || null)) continue;
      const r = I.send(W, T.d, t.dst, { proto: 'gre', src: me }, st); if (r.ok) { T.peer = U; break; } } }
  for (const T of tuns) { const k = T.d.name + '|' + T.n; let up = ups[k].up; if (up && T.f.tun.ka && !T.peer) { up = false; ups[k].why = 'keepalives from the far end are missing'; }
    st.tunWhy[k] = ups[k].why; const seg = T.peer ? 'TUN|' + [k, T.peer.d.name + '|' + T.peer.n].sort().join('|') : 'TUN|' + k;
    if (!!st.tunUp[k] !== up || (up && (I.ep(st, T.d, T.n) || {}).seg !== seg)) { changed = true; st.tunUp[k] = up; const e = I.ep(st, T.d, T.n); if (e) { e.up = up; e.seg = seg; e.v4 = up && T.f.ip ? [{ ip: T.f.ip[0], len: mlen(T.f.ip[1]) }] : []; e.v6 = []; } } }
  // IP SLA probes and the tracks that follow them (a track only goes down once per computation, so routing settles)
  st.slaRes = st.slaRes || {};
  for (const d of devs(W)) { if (d.kind === 'pc') continue;
    for (const [id, s] of Object.entries(d.c.sla || {})) { const k = d.name + '|' + id; if (!slaRunning(d, id) || s.type !== 'icmp-echo') { st.slaRes[k] = { ok: false, code: 'Unknown', run: false }; continue; }
      const r = I.send(W, d, s.tgt, { srcIf: s.srcIf || undefined, src: s.srcIp || undefined, vrf: s.vrf || undefined }, st); st.slaRes[k] = { ok: r.ok, code: r.ok ? 'OK' : 'Timeout', run: true, why: r.why }; }
    for (const [id, t] of Object.entries(d.c.tracks || {})) { if (t.type !== 'sla') continue; const res = st.slaRes[d.name + '|' + t.sla]; const now = !!(res && res.ok);
      if ((st.trk[d.name] || {})[id] !== false && !now) { (st.trk[d.name] = st.trk[d.name] || {})[id] = false; changed = true; } } }
  return changed; };

/* ======================= PBR ======================= */
I.pbr = (st, d, arrive, p) => { const name = arrive.f.policy; const L = (d.c.rmaps || {})[name]; if (!L) return null;
  for (const e of L) { const m = e.match; let hit = true; if (m.acl) hit = m.acl.some(a => (d.c.acls || {})[a] && I.aclCheck(d, a, p).ok); if (!hit) continue;
    if (e.act !== 'permit') return null; for (const nh of e.set.nh || []) { const out = st.eps.find(x => x.d === d && x.up && x.v4.some(a => I.inNet(nh, a.ip, a.len)) && I.vrfOf(x) === I.vrfOf(arrive)); if (out) { (d.rt.pbr = d.rt.pbr || {})[name] = ((d.rt.pbr || {})[name] || 0) + 1; return { out, nh }; } } return null; }
  return null; };

/* ======================= MST, AAA, SNMP, NTP ======================= */
cfg('spanning-tree mst configuration', x => { if (!isSw(x.d)) return BAD; X(x.d, 'mst', { name: '', rev: 0, inst: {} }); x.f.mode = 'mst'; x.f.ctx = {}; return ''; });
def('mst', 'exit', goCfg);
def('mst', 'name <w>', (x, v) => { x.d.c.mst.name = x.neg ? '' : v[0]; bump(x.d); return ''; });
def('mst', 'revision <n>', (x, v) => { x.d.c.mst.rev = x.neg ? 0 : +v[0]; bump(x.d); return ''; });
def('mst', 'instance <n> vlan <w>', (x, v) => { if (+v[0] < 1 || +v[0] > 4094) return BAD; const l = I.vlist(v[1]); if (!l) return BAD; const M = x.d.c.mst.inst; const cur = M[v[0]] || [];
  if (x.neg) { M[v[0]] = cur.filter(z => !l.includes(z)); if (!M[v[0]].length) delete M[v[0]]; } else { for (const k of Object.keys(M)) M[k] = M[k].filter(z => !l.includes(z)); M[v[0]] = [...new Set(cur.concat(l))].sort((a, b) => a - b); for (const k of Object.keys(M)) if (!M[k].length) delete M[k]; } bump(x.d); return ''; });
def('mst', 'show pending', x => { const m = x.d.c.mst; return 'Pending MST configuration\nName      [' + m.name + ']\nRevision  ' + m.rev + '     Instances configured ' + (Object.keys(m.inst).length + 1); });
def('mst', 'abort', goCfg);
cfg('spanning-tree mst <n> priority <n>', (x, v) => { if (!isSw(x.d)) return BAD; if (+v[1] % 4096) return '% Bridge Priority must be in increments of 4096.\n% Allowed values are:\n  0     4096  8192  12288 16384 20480 24576 28672\n  32768 36864 40960 45056 49152 53248 57344 61440'; const P = X(x.d, 'mstPrio', {}); if (x.neg) delete P[v[0]]; else P[v[0]] = +v[1]; bump(x.d); return ''; });
cfg('spanning-tree mst <n> root {primary|secondary}', (x, v) => { if (!isSw(x.d)) return BAD; const P = X(x.d, 'mstPrio', {}); if (x.neg) delete P[v[0]]; else P[v[0]] = v[1] === 'primary' ? 24576 : 28672; bump(x.d); return ''; });
const mstRegion = d => { const m = d.c.mst || { name: '', rev: 0, inst: {} }; return JSON.stringify([m.name, m.rev, Object.keys(m.inst).sort().map(k => [k, m.inst[k]])]); };
I.mstRoots = W => { const sws = devs(W).filter(d => d.kind === 'switch' && d.c.stpMode === 'mst'); const out = {}; const regions = new Set(sws.map(mstRegion));
  for (const d of sws) for (const k of ['0', ...Object.keys((d.c.mst || {}).inst || {})]) { const pr = ((d.c.mstPrio || {})[k] != null ? d.c.mstPrio[k] : 32768) + +k; const key = mstRegion(d) + '#' + k; const cur = out[key]; if (!cur || pr < cur.prio || (pr === cur.prio && d.mac < cur.mac)) out[key] = { dev: d.name, prio: pr, mac: d.mac, inst: +k }; }
  return { roots: out, regions: regions.size, region: mstRegion }; };
cfg('aaa new-model', x => { const a = X(x.d, 'aaa', { on: false, authn: {}, authz: {}, acct: {} }); a.on = !x.neg; bump(x.d); return ''; });
const aaaOn = x => (x.d.c.aaa || {}).on;
cfg('aaa authentication login <w> <rest>', (x, v) => { if (!aaaOn(x)) return BAD; const a = x.d.c.aaa; if (x.neg) delete a.authn[v[0]]; else { const l = toks(v[1]); if (l.some(m => !['local', 'group', 'tacacs+', 'radius', 'enable', 'none', 'line', 'local-case'].includes(m) && !/^[A-Za-z][\w-]*$/.test(m))) return BAD; a.authn[v[0]] = l; } bump(x.d); return ''; });
cfg('aaa authorization exec <w> <rest>', (x, v) => { if (!aaaOn(x)) return BAD; const a = x.d.c.aaa; if (x.neg) delete a.authz[v[0]]; else a.authz[v[0]] = toks(v[1]); bump(x.d); return ''; });
cfg('aaa accounting <rest>', (x, v) => { if (!aaaOn(x)) return BAD; const a = x.d.c.aaa; a.acct[v[0]] = !x.neg; return ''; });
cfg('aaa session-id common', () => '');
cfg('login block-for <n> attempts <n> within <n>', (x, v) => { x.d.c.loginBlock = x.neg ? null : v.map(Number); bump(x.d); return ''; });
cfg('login on-failure log', () => ''); cfg('login on-success log', () => '');
cfg('snmp-server community <w> {ro|rw}', (x, v) => { const s = X(x.d, 'snmp', { comm: {}, groups: {}, users: {}, hosts: [], loc: null, contact: null, traps: false }); if (x.neg) delete s.comm[v[0]]; else s.comm[v[0]] = { rw: v[1], acl: null }; bump(x.d); return ''; });
cfg('snmp-server community <w> {ro|rw} <w>', (x, v) => { const s = X(x.d, 'snmp', { comm: {}, groups: {}, users: {}, hosts: [], loc: null, contact: null, traps: false }); if (x.neg) delete s.comm[v[0]]; else s.comm[v[0]] = { rw: v[1], acl: v[2] }; bump(x.d); return ''; });
const SN = x => X(x.d, 'snmp', { comm: {}, groups: {}, users: {}, hosts: [], loc: null, contact: null, traps: false });
cfg('snmp-server group <w> v3 {noauth|auth|priv}', (x, v) => { const s = SN(x); if (x.neg) delete s.groups[v[0]]; else s.groups[v[0]] = { sec: v[1] }; bump(x.d); return ''; });
cfg('snmp-server group <w> v3 {noauth|auth|priv} <rest>', (x, v) => { const s = SN(x); if (x.neg) { delete s.groups[v[0]]; bump(x.d); return ''; } const t = toks(v[2]); const g = { sec: v[1] }; for (let i = 0; i < t.length; i += 2) { if (!['read', 'write', 'access', 'notify', 'context'].includes(t[i]) || !t[i + 1]) return BAD; g[t[i]] = t[i + 1]; } s.groups[v[0]] = g; bump(x.d); return ''; });
cfg('snmp-server user <w> <w> v3 <rest>', (x, v) => { const s = SN(x); if (x.neg) { delete s.users[v[0]]; bump(x.d); return ''; } const t = toks(v[2]); const u = { group: v[1], auth: null, priv: null };
  for (let i = 0; i < t.length; i++) { if (t[i] === 'auth') { if (!['sha', 'md5'].includes(t[i + 1]) || !t[i + 2]) return BAD; u.auth = { alg: t[i + 1], key: t[i + 2] }; i += 2; } else if (t[i] === 'priv') { let alg = t[i + 1]; if (alg === 'aes') { if (!/^(128|192|256)$/.test(t[i + 2] || '')) return BAD; alg = 'aes ' + t[i + 2]; i++; } else if (!['des', '3des'].includes(alg)) return BAD; if (!t[i + 2]) return BAD; u.priv = { alg, key: t[i + 2] }; i += 2; } else if (t[i] === 'access') i++; else return BAD; }
  if (u.priv && !u.auth) return BAD; if (u.auth && u.auth.key.length < 8) return '% Password too short (minimum 8 characters)'; if (!s.groups[v[1]]) return '% Group ' + v[1] + ' does not exist'; s.users[v[0]] = u; bump(x.d); return ''; });
cfg('snmp-server host <ip> version 3 {noauth|auth|priv} <w>', (x, v) => { const s = SN(x); s.hosts = s.hosts.filter(h => h.ip !== v[0]); if (!x.neg) s.hosts.push({ ip: v[0], sec: v[1], user: v[2] }); bump(x.d); return ''; });
cfg('snmp-server location <rest>', (x, v) => { SN(x).loc = x.neg ? null : v[0]; return ''; });
cfg('snmp-server contact <rest>', (x, v) => { SN(x).contact = x.neg ? null : v[0]; return ''; });
cfg('snmp-server enable traps', x => { SN(x).traps = !x.neg; return ''; });
cfg('snmp-server enable traps <rest>', x => { SN(x).traps = !x.neg; return ''; });
cfg('ntp authenticate', x => { X(x.d, 'ntpa', { on: false, keys: {}, trusted: [], srvKey: {} }).on = !x.neg; bump(x.d); return ''; });
const NA = x => X(x.d, 'ntpa', { on: false, keys: {}, trusted: [], srvKey: {} });
cfg('ntp authentication-key <n> md5 <w>', (x, v) => { const a = NA(x); if (x.neg) delete a.keys[v[0]]; else a.keys[v[0]] = v[1]; bump(x.d); return ''; });
cfg('ntp authentication-key <n> md5 <w> <n>', (x, v) => { const a = NA(x); if (x.neg) delete a.keys[v[0]]; else a.keys[v[0]] = v[1]; bump(x.d); return ''; });
cfg('ntp trusted-key <n>', (x, v) => { const a = NA(x); a.trusted = a.trusted.filter(k => k !== +v[0]); if (!x.neg) a.trusted.push(+v[0]); bump(x.d); return ''; });
cfg('ntp server <ip> key <n>', (x, v) => { const c = x.d.c, a = NA(x); c.ntp = c.ntp.filter(n => n !== v[0]); if (x.neg) delete a.srvKey[v[0]]; else { c.ntp.push(v[0]); a.srvKey[v[0]] = +v[1]; } bump(x.d); return ''; });
cfg('ntp server <ip> prefer', (x, v) => { const c = x.d.c; c.ntp = c.ntp.filter(n => n !== v[0]); if (!x.neg) c.ntp.push(v[0]); bump(x.d); return ''; });
cfg('ntp source <if>', (x, v) => { x.d.c.ntpSrc = x.neg ? null : v[0]; return ''; });
cfg('ntp master <n>', (x, v) => { x.d.c.ntpMaster = x.neg ? null : +v[0]; return ''; });
cfg('ntp master', x => { x.d.c.ntpMaster = x.neg ? null : 8; return ''; });

/* ======================= running-config ======================= */
I.ifCfg = (d, n, f, p) => {
  if (f.hsrpv === 2) p(' standby version 2');
  for (const [g, h] of Object.entries(f.hsrp || {})) { if (h.auth) p(' standby ' + g + ' authentication ' + (/^md5:/.test(h.auth) ? 'md5 key-string ' + h.auth.slice(4) : h.auth.slice(5))); if (h.name) p(' standby ' + g + ' name ' + h.name); if (h.timers) p(' standby ' + g + ' timers ' + h.timers.join(' '));
    for (const t of h.track || []) p(' standby ' + g + ' track ' + (t.intf ? t.intf + ' ' + t.dec : t.obj + ' decrement ' + t.dec)); }
  for (const [g, h] of Object.entries(f.vrrp || {})) { if (h.desc) p(' vrrp ' + g + ' description ' + h.desc); if (h.ip) p(' vrrp ' + g + ' ip ' + h.ip); if (h.prio != null) p(' vrrp ' + g + ' priority ' + h.prio); if (h.pre === false) p(' no vrrp ' + g + ' preempt'); for (const t of h.track || []) p(' vrrp ' + g + ' track ' + t.obj + ' decrement ' + t.dec); if (h.auth) p(' vrrp ' + g + ' authentication md5 key-string ' + h.auth.slice(4)); }
  const o = f.ospf || {}; if (o.auth) p(' ip ospf authentication' + (o.auth === 'md5' ? ' message-digest' : o.auth === 'null' ? ' null' : '')); if (o.akey) p(' ip ospf authentication-key ' + o.akey); if (o.md5) p(' ip ospf message-digest-key ' + o.md5.id + ' md5 ' + o.md5.key);
  const e = f.eigrp; if (e) { for (const [as, a] of Object.entries(e.auth || {})) { if (a.mode) p(' ip authentication mode eigrp ' + as + ' md5'); if (a.chain) p(' ip authentication key-chain eigrp ' + as + ' ' + a.chain); } for (const [as, h] of Object.entries(e.hello || {})) if (h) p(' ip hello-interval eigrp ' + as + ' ' + h); for (const s of e.summ || []) p(' ip summary-address eigrp ' + s[0] + ' ' + s[1] + ' ' + s[2]); for (const [as, z] of Object.entries(e.nosh || {})) if (z) p(' no ip split-horizon eigrp ' + as); }
  if (f.delay != null) p(' delay ' + f.delay); if (f.mtu) p(' ip mtu ' + f.mtu); if (f.mss) p(' ip tcp adjust-mss ' + f.mss); if (f.policy) p(' ip policy route-map ' + f.policy);
  if (f.tun) { const t = f.tun; if (t.ka) p(' keepalive ' + t.ka.join(' ')); if (t.src) p(' tunnel source ' + t.src); if (t.dst) p(' tunnel destination ' + t.dst); if (t.mode !== 'gre ip') p(' tunnel mode ' + t.mode); if (t.key != null) p(' tunnel key ' + t.key); }
};
I.cfgExt = (d, c, p, where) => {
  if (where === 'top') {
    for (const [n, v] of Object.entries(c.vrfs || {})) { if (v.legacy) { p('ip vrf ' + n); if (v.desc) p(' description ' + v.desc); if (v.rd) p(' rd ' + v.rd); p('!'); continue; } p('vrf definition ' + n); if (v.desc) p(' description ' + v.desc); if (v.rd) p(' rd ' + v.rd); if (v.af4) { p(' !'); p(' address-family ipv4'); p(' exit-address-family'); } p('!'); }
    const a = c.aaa; if (a && a.on) { p('aaa new-model'); for (const [l, m] of Object.entries(a.authn)) p('aaa authentication login ' + l + ' ' + m.join(' ')); for (const [l, m] of Object.entries(a.authz)) p('aaa authorization exec ' + l + ' ' + m.join(' ')); p('!'); }
    if (c.loginBlock) p('login block-for ' + c.loginBlock[0] + ' attempts ' + c.loginBlock[1] + ' within ' + c.loginBlock[2]);
    if (c.stpMode === 'mst' || c.mst) { const m = c.mst; if (m) { p('spanning-tree mst configuration'); if (m.name) p(' name ' + m.name); if (m.rev) p(' revision ' + m.rev); for (const [k, l] of Object.entries(m.inst)) p(' instance ' + k + ' vlan ' + I.vstr(l)); p('!'); } for (const [k, v] of Object.entries(c.mstPrio || {})) p('spanning-tree mst ' + k + ' priority ' + v); }
    for (const [n, K] of Object.entries(c.keychains || {})) { p('key chain ' + n); for (const [id, s] of Object.entries(K)) { p(' key ' + id); if (s) p('  key-string ' + (c.spe ? '7 ' + I.t7(s, 5) : s)); } p('!'); }
  }
  if (where === 'routers') {
    for (const P of Object.values(c.eigrp || {})) { if (P.named) continue; p('!'); p('router eigrp ' + P.as); for (const r of P.redis) p(' ' + redisStr(r, 'eigrp')); if (P.dm) p(' default-metric ' + P.dm.join(' ')); if (P.variance > 1) p(' variance ' + P.variance);
      if (P.pasDef) p(' passive-interface default'); for (const x of P.pas) p(' passive-interface ' + x); for (const x of P.nopas) p(' no passive-interface ' + x); for (const [n, w] of P.nets) p(' network ' + n + (w ? ' ' + w : '')); if (P.rid) p(' eigrp router-id ' + P.rid); if (P.stub) p(' eigrp stub ' + P.stub.join(' ')); }
    for (const N of Object.values(c.eigrpN || {})) { p('!'); p('router eigrp ' + N.name); for (const P of Object.values(c.eigrp || {}).filter(z => z.named === N.name)) { p(' !'); p(' address-family ipv4 unicast autonomous-system ' + P.as);
      for (const [n, a] of Object.entries(P.afif)) { p('  !'); p('  af-interface ' + n); if (a.summ) for (const s of a.summ) p('   summary-address ' + s[0] + ' ' + s[1]); if (a.auth && a.auth.mode) p('   authentication mode ' + (a.auth.mode === 'md5' ? 'md5' : 'hmac-sha-256 ' + a.auth.pw)); if (a.auth && a.auth.chain) p('   authentication key-chain ' + a.auth.chain); if (a.hello) p('   hello-interval ' + a.hello); if (a.pas) p('   passive-interface'); if (a.nosh) p('   no split-horizon'); p('  exit-af-interface'); }
      p('  !'); p('  topology base'); for (const r of P.redis) p('   ' + redisStr(r, 'eigrp')); if (P.dm) p('   default-metric ' + P.dm.join(' ')); if (P.variance > 1) p('   variance ' + P.variance); p('  exit-af-topology');
      for (const [n, w] of P.nets) p('  network ' + n + (w ? ' ' + w : '')); if (P.rid) p('  eigrp router-id ' + P.rid); if (P.stub) p('  eigrp stub ' + P.stub.join(' ')); p(' exit-address-family'); } }
    const b = c.bgp; if (b) { p('!'); p('router bgp ' + b.as); if (b.rid) p(' bgp router-id ' + b.rid); if (b.log) p(' bgp log-neighbor-changes'); if (b.noDef) p(' no bgp default ipv4-unicast');
      for (const [ip, n] of Object.entries(b.nbrs)) { if (n.ras) p(' neighbor ' + ip + ' remote-as ' + n.ras); if (n.desc) p(' neighbor ' + ip + ' description ' + n.desc); if (n.pw) p(' neighbor ' + ip + ' password ' + (c.spe ? '7 ' + I.t7(n.pw, 3) : n.pw)); if (n.mh) p(' neighbor ' + ip + ' ebgp-multihop ' + n.mh); if (n.dcc) p(' neighbor ' + ip + ' disable-connected-check'); if (n.us) p(' neighbor ' + ip + ' update-source ' + n.us); if (n.timers) p(' neighbor ' + ip + ' timers ' + n.timers.join(' ')); if (n.shut) p(' neighbor ' + ip + ' shutdown'); }
      p(' !'); p(' address-family ipv4'); for (const [n, m] of b.nets) p('  network ' + n + ' mask ' + m); for (const a of b.aggs) p('  aggregate-address ' + a[0] + ' ' + a[1] + (a[2] ? ' summary-only' : '')); for (const r of b.redis) p('  ' + redisStr(r, 'bgp'));
      for (const [ip, n] of Object.entries(b.nbrs)) { if (!n.ras) continue; if (n.act === true || (n.act == null && !b.noDef)) p('  neighbor ' + ip + ' activate'); if (n.rrc) p('  neighbor ' + ip + ' route-reflector-client'); if (n.nhs) p('  neighbor ' + ip + ' next-hop-self'); if (n.dorig) p('  neighbor ' + ip + ' default-originate'); if (n.sc) p('  neighbor ' + ip + ' send-community'); if (n.weight != null) p('  neighbor ' + ip + ' weight ' + n.weight);
        for (const dir of ['in', 'out']) { if (n.pl[dir]) p('  neighbor ' + ip + ' prefix-list ' + n.pl[dir] + ' ' + dir); if (n.rm[dir]) p('  neighbor ' + ip + ' route-map ' + n.rm[dir] + ' ' + dir); } }
      if (b.maxp > 1) p('  maximum-paths ' + b.maxp); p(' exit-address-family'); }
  }
  if (where === 'bottom') {
    for (const [n, L] of Object.entries(c.pfx || {})) { if (L.desc) p('ip prefix-list ' + n + ' description ' + L.desc); for (const e of L.e) p('ip prefix-list ' + n + ' seq ' + e.seq + ' ' + e.act + ' ' + e.net + '/' + e.len + (e.ge != null ? ' ge ' + e.ge : '') + (e.le != null ? ' le ' + e.le : '')); }
    for (const [id, s] of Object.entries(c.sla || {})) { p('ip sla ' + id); if (s.type === 'icmp-echo') { p(' icmp-echo ' + s.tgt + (s.srcIf ? ' source-interface ' + s.srcIf : s.srcIp ? ' source-ip ' + s.srcIp : '')); if (s.vrf) p(' vrf ' + s.vrf); if (s.thr !== 5000) p(' threshold ' + s.thr); if (s.timeout !== 5000) p(' timeout ' + s.timeout); if (s.freq !== 60) p(' frequency ' + s.freq); } }
    for (const [id, k] of Object.entries(c.slaSched || {})) p('ip sla schedule ' + id + ' life ' + k.life + ' start-time ' + k.start);
    for (const [id, t] of Object.entries(c.tracks || {})) { p('!'); p('track ' + id + (t.type === 'sla' ? ' ip sla ' + t.sla + ' ' + t.what : ' interface ' + t.intf + (t.ipr ? ' ip routing' : ' line-protocol'))); if (t.delay) p(' delay ' + t.delay); }
    for (const [n, L] of Object.entries(c.rmaps || {})) for (const e of L) { p('!'); p('route-map ' + n + ' ' + e.act + ' ' + e.seq); if (e.desc) p(' description ' + e.desc); const m = e.match, s = e.set;
      if (m.acl) p(' match ip address ' + m.acl.join(' ')); if (m.pl) p(' match ip address prefix-list ' + m.pl.join(' ')); if (m.tag) p(' match tag ' + m.tag.join(' ')); if (m.intf) p(' match interface ' + m.intf.join(' ')); if (m.proto) p(' match source-protocol ' + m.proto.join(' '));
      if (s.metric != null) p(' set metric ' + s.metric); if (s.emetric) p(' set metric ' + s.emetric.join(' ')); if (s.mtype) p(' set metric-type ' + s.mtype); if (s.tag != null) p(' set tag ' + s.tag); if (s.lp != null) p(' set local-preference ' + s.lp); if (s.weight != null) p(' set weight ' + s.weight); if (s.prepend) p(' set as-path prepend ' + s.prepend.join(' ')); if (s.origin) p(' set origin ' + (s.origin === 'i' ? 'igp' : 'incomplete')); if (s.nh) p(' set ip next-hop ' + s.nh.join(' ')); if (s.comm) p(' set community ' + s.comm); }
    const sn = c.snmp; if (sn) { p('!'); for (const [n, x] of Object.entries(sn.comm)) p('snmp-server community ' + n + ' ' + x.rw.toUpperCase() + (x.acl ? ' ' + x.acl : '')); if (sn.loc) p('snmp-server location ' + sn.loc); if (sn.contact) p('snmp-server contact ' + sn.contact);
      for (const [n, g] of Object.entries(sn.groups)) p('snmp-server group ' + n + ' v3 ' + g.sec + ['read', 'write', 'notify', 'access', 'context'].filter(k => g[k]).map(k => ' ' + k + ' ' + g[k]).join('')); if (sn.traps) p('snmp-server enable traps'); for (const h of sn.hosts) p('snmp-server host ' + h.ip + ' version 3 ' + h.sec + ' ' + h.user); }
    const na = c.ntpa; if (na) { for (const [k, v] of Object.entries(na.keys)) p('ntp authentication-key ' + k + ' md5 ' + I.t7(v, 4).toUpperCase() + ' 7'); if (na.on) p('ntp authenticate'); for (const k of na.trusted) p('ntp trusted-key ' + k); for (const [ip, k] of Object.entries(na.srvKey)) p('ntp server ' + ip + ' key ' + k); }
    if (c.ntpSrc) p('ntp source ' + c.ntpSrc); if (c.ntpMaster) p('ntp master ' + c.ntpMaster);
  }
};
// the global "ip nat ... interface" line would duplicate route-map NAT; print those here
cfg('ip nat inside source route-map <w> interface <if> overload', (x, v) => { const c = x.d.c; c.nat = c.nat.filter(n => n.rmap !== v[0]); if (!x.neg) c.nat.push({ rmap: v[0], acl: null, intf: v[1], ovl: true }); bump(x.d); return ''; });

/* ======================= show commands ======================= */
const sh = (spec, f) => def('show', spec, f);
const up6 = '00:12:44';
sh('ip route {eigrp|bgp}', (x, v) => I.routeShow(x, v[0]));
sh('ip route vrf <w>', (x, v) => { if (!((x.d.c.vrfs || {})[v[0]])) return '% IP routing table ' + v[0] + ' does not exist'; return '\nRouting Table: ' + v[0] + '\n' + I.routeShow(x, null, I.VK(x.d, v[0])); });
sh('ip route <ip>', (x, v) => { const st = ST(x); const r = I.lpm(rib(st.rt[x.d.name] || []), v[0]); if (!r || (r.net === 0 && r.len === 0 && v[0] !== '0.0.0.0')) return '% Network not in table';
  const proto = { C: 'connected', L: 'connected', S: 'static', D: 'eigrp', B: 'bgp', O: 'ospf' }[r.code[0]]; let o = 'Routing entry for ' + pfxStr(r.net, r.len) + '\n  Known via "' + proto + '", distance ' + r.ad + ', metric ' + (r.metric || 0) + (r.code === 'D EX' ? ', type external' : r.code === 'D' ? ', type internal' : '') + '\n';
  if (r.tag) o += '  Tag ' + r.tag + '\n'; o += '  Routing Descriptor Blocks:\n'; for (const h of r.nh) o += '  * ' + (h.ip ? h.ip + (h.intf ? ', via ' + h.intf : '') : 'directly connected, via ' + h.intf) + '\n      Route metric is ' + (r.metric || 0) + ', traffic share count is 1\n'; return o.trimEnd(); });
const eNbrs = x => { const st = ST(x); return ((st.eigrp || {}).procs || []).filter(p => p.d === x.d); };
sh('ip eigrp neighbors', x => { const ps = eNbrs(x); if (!ps.length) return ''; let o = ''; for (const p of ps) { o += 'EIGRP-IPv4 Neighbors for AS(' + p.as + ')\nH   Address                 Interface              Hold Uptime   SRTT   RTO  Q  Seq\n                                                   (sec)         (ms)       Cnt Num\n';
  p.nbr.forEach((n, i) => { o += pad(i, 4) + pad(n.him.ip, 24) + pad(I.short(n.me.n), 23) + lpad(12 + (i % 3), 4) + ' ' + pad(up6, 9) + lpad(1 + i, 4) + lpad(100 + 50 * i, 6) + '  0  ' + (9 + i) + (n.q.stub ? '\n   Stub Peer Advertising (' + n.q.stub.map(s => s.toUpperCase()).join(' ') + ' ) Routes\n   Suppressing queries' : '') + '\n'; }); } return o.trimEnd(); });
sh('ip eigrp interfaces', x => { const ps = eNbrs(x); let o = ''; for (const p of ps) { o += 'EIGRP-IPv4 Interfaces for AS(' + p.as + ')\n                              Xmit Queue   PeerQ        Mean   Pacing Time   Multicast    Pending\nInterface              Peers  Un/Reliable  Un/Reliable  SRTT   Un/Reliable   Flow Timer   Routes\n';
  for (const a of p.ifs.filter(z => !ePas(p.P, z.n))) o += pad(I.short(a.n), 23) + lpad(p.nbr.filter(n => n.me === a).length, 5) + '        0/0       0/0           1       0/0           50           0\n'; } return o.trimEnd(); });
sh('ip eigrp topology', x => { const st = ST(x); let o = ''; for (const p of eNbrs(x)) { const T = st.eigrp.T.get(p); o += 'EIGRP-IPv4 Topology Table for AS(' + p.as + ')/ID(' + p.rid + ')\nCodes: P - Passive, A - Active, U - Update, Q - Query, R - Reply,\n       r - reply Status, s - sia Status \n\n';
  const sums = []; for (const a of p.ifs) for (const s of a.summ) if (Object.values(T).some(r => r.len > mlen(s[1]) && ((r.net & lmask(mlen(s[1]))) >>> 0) === ip2n(s[0]))) sums.push({ net: ip2n(s[0]), len: mlen(s[1]), metric: Math.min(...Object.values(T).filter(r => r.len > mlen(s[1]) && ((r.net & lmask(mlen(s[1]))) >>> 0) === ip2n(s[0])).map(r => r.metric)), sum: true });
  for (const r of Object.values(T).concat(sums).sort((a, b) => a.net - b.net || a.len - b.len)) { const fd = r.metric; if (r.sum) { o += 'P ' + pfxStr(r.net, r.len) + ', 1 successors, FD is ' + fd + '\n        via Summary (' + fd + '/0), Null0\n'; continue; }
    if (!r.nh.length) { o += 'P ' + pfxStr(r.net, r.len) + ', 1 successors, FD is ' + fd + (r.tag ? ', tag is ' + r.tag : '') + '\n        via ' + (r.org === 'C' ? 'Connected, ' + I.short(p.ifs.find(a => ((ip2n(a.ip) & lmask(a.len)) >>> 0) === r.net && a.len === r.len).n) : 'Redistributed (' + fd + '/0)') + '\n'; continue; }
    const offs = (r.offers || []).filter(f => f.metric === fd || f.rd < fd).sort((a, b) => a.metric - b.metric); o += 'P ' + pfxStr(r.net, r.len) + ', ' + r.nh.length + ' successors, FD is ' + fd + (r.tag ? ', tag is ' + r.tag : '') + '\n'; for (const f of offs) o += '        via ' + f.ip + ' (' + f.metric + '/' + f.rd + '), ' + f.intf + '\n'; } } return o.trimEnd(); });
const bgpOf = x => { const st = ST(x); return (st.bgp || {})[x.d.name]; };
sh('ip bgp summary', x => { const b = x.d.c.bgp; if (!b) return '% BGP not active'; const s = bgpOf(x); if (!s) return '% BGP not active'; const n = Object.keys(s.best).length;
  let o = 'BGP router identifier ' + s.rid + ', local AS number ' + b.as + '\nBGP table version is ' + (n + 1) + ', main routing table version ' + (n + 1) + '\n' + n + ' network entries using ' + n * 248 + ' bytes of memory\n' + Object.values(s.paths).reduce((a, l) => a + l.length, 0) + ' path entries using ' + Object.values(s.paths).reduce((a, l) => a + l.length, 0) * 136 + ' bytes of memory\n\nNeighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd\n';
  for (const [ip, c] of Object.entries(b.nbrs)) { if (!c.ras) continue; const ss = s.sess[ip] || { state: 'Idle' }; const rcv = Object.values(s.paths).reduce((a, l) => a + l.filter(p => p.from === (ss.peer ? ip : '-')).length, 0);
    o += pad(ip, 16) + '4' + lpad(c.ras, 13) + lpad(ss.state === 'Established' ? 25 : 0, 8) + lpad(ss.state === 'Established' ? 27 : 0, 8) + lpad(ss.state === 'Established' ? n + 1 : 1, 9) + '    0    0 ' + pad(ss.state === 'Established' ? up6 : 'never', 9) + (ss.state === 'Established' ? rcv : ss.state) + '\n'; }
  return o.trimEnd(); });
sh('bgp ipv4 unicast summary', x => I.show(x, 'ip bgp summary'));
sh('ip bgp', x => { const b = x.d.c.bgp; if (!b) return '% BGP not active'; const s = bgpOf(x); if (!s) return '';
  let o = 'BGP table version is ' + (Object.keys(s.best).length + 1) + ', local router ID is ' + s.rid + '\nStatus codes: s suppressed, d damped, h history, * valid, > best, i - internal,\n              r RIB-failure, S Stale, m multipath, b backup-path, f RT-Filter,\n              x best-external, a additional-path, c RIB-compressed,\nOrigin codes: i - IGP, e - EGP, ? - incomplete\nRPKI validation codes: V valid, I invalid, N Not found\n\n     Network          Next Hop            Metric LocPrf Weight Path\n';
  const keys = Object.keys(s.paths).sort((a, b) => { const [p, q] = [a.split('/').map(Number), b.split('/').map(Number)]; return p[0] - q[0] || p[1] - q[1]; });
  for (const k of keys) { const l = s.paths[k].slice().sort((p, q) => (s.best[k] === p ? -1 : s.best[k] === q ? 1 : 0)); l.forEach((p, i) => { const st0 = (p.sup ? 's' : p.valid === false ? ' ' : '*') + (s.best[k] === p ? '>' : ' ') + (p.ibgp ? 'i' : ' ');
    o += ' ' + pad(st0, 4) + pad(i === 0 ? pfxStr(p.net, p.len) : '', 17) + pad(p.nh, 20) + lpad(p.med || (p.local ? 0 : p.ibgp ? 0 : 0), 6) + lpad(p.ibgp || p.lp !== 100 ? p.lp : '', 7) + lpad(p.weight, 7) + ' ' + (p.asPath.length ? p.asPath.join(' ') + ' ' : '') + p.origin + '\n'; }); }
  return o.trimEnd(); });
sh('ip bgp <ip>', (x, v) => { const s = bgpOf(x); if (!s) return '% BGP not active'; const n = ip2n(v[0]); const ks = Object.keys(s.paths).filter(k => { const [a, l] = k.split('/').map(Number); return ((n & lmask(l)) >>> 0) === a; }).sort((a, b) => +b.split('/')[1] - +a.split('/')[1]); if (!ks.length) return '% Network not in table';
  const k = ks[0]; const l = s.paths[k]; const [a, len] = k.split('/').map(Number); let o = 'BGP routing table entry for ' + pfxStr(a, len) + ', version 4\nPaths: (' + l.length + ' available, best #' + (l.indexOf(s.best[k]) + 1) + ', table default)\n';
  for (const p of l) o += '  ' + (p.asPath.length ? p.asPath.join(' ') : 'Local') + '\n    ' + p.nh + (p.from ? ' from ' + p.from + ' (' + p.prid + ')' : ' from 0.0.0.0 (' + s.rid + ')') + '\n      Origin ' + { i: 'IGP', e: 'EGP', '?': 'incomplete' }[p.origin] + ', metric ' + (p.med || 0) + ', localpref ' + p.lp + ', weight ' + p.weight + ', ' + (p.valid === false ? 'invalid' : 'valid') + ', ' + (p.local ? 'sourced, local' : p.ibgp ? 'internal' : 'external') + (s.best[k] === p ? ', best' : '') + '\n';
  return o.trimEnd(); });
sh('ip bgp neighbors', x => { const b = x.d.c.bgp; if (!b) return ''; const s = bgpOf(x) || { sess: {} }; let o = ''; for (const [ip, c] of Object.entries(b.nbrs)) { const ss = s.sess[ip] || { state: 'Idle' };
  o += 'BGP neighbor is ' + ip + ',  remote AS ' + c.ras + ', ' + (c.ras === b.as ? 'internal' : 'external') + ' link\n' + (c.desc ? ' Description: ' + c.desc + '\n' : '') + '  BGP version 4, remote router ID ' + (ss.peer ? bgpRid(ST(x), ss.peer) : '0.0.0.0') + '\n  BGP state = ' + ss.state + (ss.state === 'Established' ? ', up for ' + up6 : '') + '\n' + (ss.why && ss.state !== 'Established' ? '  Last reset reason: ' + ss.why + '\n' : '') + (c.us ? '  Update source: ' + c.us + '\n' : '') + (ss.src ? '  Local host: ' + ss.src + ', Local port: 179\n  Foreign host: ' + ip + ', Foreign port: 50123\n' : '') + '\n'; } return o.trimEnd(); });
sh('ip prefix-list', x => { let o = ''; for (const [n, L] of Object.entries(x.d.c.pfx || {})) { o += 'ip prefix-list ' + n + ': ' + L.e.length + ' entries\n'; for (const e of L.e) o += '   seq ' + e.seq + ' ' + e.act + ' ' + e.net + '/' + e.len + (e.ge != null ? ' ge ' + e.ge : '') + (e.le != null ? ' le ' + e.le : '') + '\n'; } return o.trimEnd(); });
sh('route-map', x => { let o = ''; for (const [n, L] of Object.entries(x.d.c.rmaps || {})) for (const e of L) { o += 'route-map ' + n + ', ' + e.act + ', sequence ' + e.seq + '\n  Match clauses:\n'; const m = e.match, s = e.set;
  if (m.acl) o += '    ip address (access-lists): ' + m.acl.join(' ') + '\n'; if (m.pl) o += '    ip address prefix-lists: ' + m.pl.join(' ') + '\n'; if (m.tag) o += '    tag ' + m.tag.join(' ') + '\n'; if (m.intf) o += '    interface ' + m.intf.join(' ') + '\n';
  o += '  Set clauses:\n'; if (s.metric != null) o += '    metric ' + s.metric + '\n'; if (s.emetric) o += '    metric ' + s.emetric.join(' ') + '\n'; if (s.tag != null) o += '    tag ' + s.tag + '\n'; if (s.lp != null) o += '    local-preference ' + s.lp + '\n'; if (s.weight != null) o += '    weight ' + s.weight + '\n'; if (s.prepend) o += '    as-path prepend ' + s.prepend.join(' ') + '\n'; if (s.nh) o += '    ip next-hop ' + s.nh.join(' ') + '\n';
  o += '  Policy routing matches: ' + (((x.d.rt.pbr || {})[n]) || 0) + ' packets, 0 bytes\n'; } return o.trimEnd(); });
const vrfShow = x => { let o = '  Name                             Default RD            Protocols   Interfaces\n'; for (const [n, v] of Object.entries(x.d.c.vrfs || {})) { const ifs = Object.entries(x.d.c.ifs).filter(([, f]) => f.vrf === n).map(([k]) => I.short(k)); o += '  ' + pad(n, 33) + pad(v.rd || '<not set>', 22) + pad(v.legacy || v.af4 ? 'ipv4' : '', 12) + (ifs[0] || '') + '\n'; for (const i of ifs.slice(1)) o += ' '.repeat(69) + i + '\n'; } return o.trimEnd(); };
sh('vrf', vrfShow); sh('ip vrf', vrfShow); sh('vrf brief', vrfShow);
sh('ip vrf interfaces', x => { let o = 'Interface              IP-Address      VRF                              Protocol\n'; for (const [n, f] of Object.entries(x.d.c.ifs)) if (f.vrf) o += pad(I.short(n), 23) + pad(f.ip ? f.ip[0] : 'unassigned', 16) + pad(f.vrf, 33) + (ST(x).upOf(x.d, n) ? 'up' : 'down') + '\n'; return o.trimEnd(); });
sh('ip sla statistics', x => { const st = ST(x); let o = 'IPSLAs Latest Operation Statistics\n'; for (const [id, s] of Object.entries(x.d.c.sla || {})) { const r = (st.slaRes || {})[x.d.name + '|' + id] || { code: 'Unknown', run: false };
  o += '\nIPSLA operation id: ' + id + '\n        Latest RTT: ' + (r.ok ? '1 milliseconds' : 'NoConnection/Busy/Timeout') + '\nLatest operation start time: ' + (r.run ? '10:21:33 UTC Fri Dec 18 2026' : 'Never') + '\nLatest operation return code: ' + r.code + '\nNumber of successes: ' + (r.ok ? 25 : 0) + '\nNumber of failures: ' + (r.run && !r.ok ? 25 : 0) + '\nOperation time to live: ' + (r.run ? ((x.d.c.slaSched || {})[id].life === 'forever' ? 'Forever' : (x.d.c.slaSched || {})[id].life + ' sec') : '0') + '\n'; } return o.trimEnd(); });
sh('ip sla summary', x => { const st = ST(x); let o = 'IPSLAs Latest Operation Summary\nCodes: * active, ^ inactive, ~ pending\n\nID           Type        Destination       Stats       Return      Last\n                                           (ms)        Code        Run\n-----------------------------------------------------------------------\n';
  for (const [id, s] of Object.entries(x.d.c.sla || {})) { const r = (st.slaRes || {})[x.d.name + '|' + id] || { code: 'Unknown', run: false }; o += pad((r.run ? '*' : '~') + id, 13) + pad(s.type || '-', 12) + pad(s.tgt || '-', 18) + pad(r.ok ? 'RTT=1' : '-', 12) + pad(r.code, 12) + (r.run ? '3 seconds ago' : '-') + '\n'; } return o.trimEnd(); });
sh('ip sla configuration', x => { let o = ''; for (const [id, s] of Object.entries(x.d.c.sla || {})) { const k = (x.d.c.slaSched || {})[id]; o += 'IP SLAs Infrastructure Engine-III\nEntry number: ' + id + '\nType of operation to perform: ' + (s.type || 'none') + '\nTarget address/Source interface: ' + (s.tgt || '') + '/' + (s.srcIf || 'not set') + '\nOperation timeout (milliseconds): ' + s.timeout + '\nSchedule:\n   Operation frequency (seconds): ' + s.freq + '\n   Next Scheduled Start Time: ' + (k ? (k.start === 'now' ? 'Start Time already passed' : k.start) : 'Pending trigger') + '\n   Life (seconds): ' + (k ? k.life : '3600') + '\nThreshold (milliseconds): ' + s.thr + '\n\n'; } return o.trimEnd(); });
const trackLines = (x, id, t) => { const st = ST(x); const dn = I.trackDown(st, x.d, id); const users = []; if ((x.d.c.routes || []).some(r => r.track === +id)) users.push('Static IP Routing 0'); for (const [n, f] of Object.entries(x.d.c.ifs)) for (const [g, h] of Object.entries(f.hsrp || {})) if ((h.track || []).some(z => z.obj === +id)) users.push('HSRP ' + I.short(n) + ' ' + g);
  const what = t.type === 'sla' ? 'IP SLA ' + t.sla + ' ' + t.what : 'Interface ' + t.intf + (t.ipr ? ' ip routing' : ' line-protocol'); const word = t.type === 'sla' ? (t.what === 'reachability' ? 'Reachability' : 'State') : t.ipr ? 'IP routing' : 'Line protocol';
  const r = t.type === 'sla' ? (st.slaRes || {})[x.d.name + '|' + t.sla] : null;
  return 'Track ' + id + '\n  ' + what + '\n  ' + word + ' is ' + (dn ? 'Down' : 'Up') + '\n    ' + (dn ? '2 changes, last change 00:00:21' : '1 change, last change ' + up6) + '\n' + (r ? '  Latest operation return code: ' + r.code + '\n' + (r.ok ? '  Latest RTT (millisecs) 1\n' : '') : '') + (users.length ? '  Tracked by:\n' + users.map(u => '    ' + u + '\n').join('') : ''); };
sh('track', x => Object.entries(x.d.c.tracks || {}).map(([id, t]) => trackLines(x, id, t)).join('\n').trimEnd());
sh('track <n>', (x, v) => { const t = (x.d.c.tracks || {})[v[0]]; return t ? trackLines(x, v[0], t).trimEnd() : '% Track object ' + v[0] + ' does not exist'; });
sh('track brief', x => { let o = 'Track Type        Instance                   Parameter        State Last Change\n'; for (const [id, t] of Object.entries(x.d.c.tracks || {})) o += pad(id, 6) + pad(t.type === 'sla' ? 'ip sla' : 'interface', 14) + pad(t.type === 'sla' ? t.sla : I.short(t.intf), 27) + pad(t.type === 'sla' ? t.what : 'line-protocol', 17) + pad(I.trackDown(ST(x), x.d, id) ? 'Down' : 'Up', 6) + up6 + '\n'; return o.trimEnd(); });
sh('vrrp brief', x => { const st = ST(x); let o = 'Interface          Grp Pri Time  Own Pre State   Master addr     Group addr\n'; for (const l of Object.values(st.vrrp || {})) for (const h of l) if (h.e.d === x.d) { const m = l.find(y => y.state === 'Master');
  o += pad(I.short(h.e.n), 19) + pad(h.g, 4) + pad(h.prio, 4) + pad('3609', 6) + pad(h.own ? 'Y' : '', 4) + pad(h.pre ? 'Y' : '', 4) + pad(h.state, 8) + pad(m.e.v4[0].ip, 16) + h.h.ip + '\n'; } return o.trimEnd(); });
sh('vrrp', x => I.show(x, 'vrrp brief'));
sh('spanning-tree mst configuration', x => { if (x.d.kind !== 'switch') return BAD; const m = x.d.c.mst || { name: '', rev: 0, inst: {} }; let o = 'Name      [' + m.name + ']\nRevision  ' + m.rev + '     Instances configured ' + (Object.keys(m.inst).length + 1) + '\n\nInstance  Vlans mapped\n--------  ---------------------------------------------------------------------\n';
  const used = new Set(Object.values(m.inst).flat()); const rest = []; for (let v = 1; v <= 4094; v++) if (!used.has(v)) rest.push(v); o += pad('0', 10) + I.vstr(rest) + '\n'; for (const [k, l] of Object.entries(m.inst)) o += pad(k, 10) + I.vstr(l) + '\n'; return o + '-------------------------------------------------------------------------------'; });
sh('spanning-tree mst', x => { if (x.d.kind !== 'switch') return BAD; if (x.d.c.stpMode !== 'mst') return '% Switch is not in mst mode'; const R = I.mstRoots(x.d.W); const m = x.d.c.mst || { inst: {} }; let o = '';
  for (const k of ['0', ...Object.keys(m.inst)]) { const r = R.roots[R.region(x.d) + '#' + k]; const me = ((x.d.c.mstPrio || {})[k] != null ? x.d.c.mstPrio[k] : 32768) + +k; o += '\n##### MST' + k + '    vlans mapped:   ' + (k === '0' ? '1-' + '4094 (rest)' : I.vstr(m.inst[k])) + '\nBridge        address ' + x.d.mac + '  priority      ' + me + ' (' + (me - +k) + ' sysid ' + k + ')\n' + (r && r.dev === x.d.name ? 'Root          this switch for ' + (k === '0' ? 'the CIST' : 'MST' + k) : 'Root          address ' + (r ? r.mac : '-') + '  priority      ' + (r ? r.prio : '-')) + '\n'; }
  return o.trim(); });
sh('key chain', x => { let o = ''; for (const [n, K] of Object.entries(x.d.c.keychains || {})) { o += 'Key-chain ' + n + ':\n'; for (const [id, s] of Object.entries(K)) o += '    key ' + id + ' -- text "' + (s || '') + '"\n        accept lifetime (always valid) - (always valid) [valid now]\n        send lifetime (always valid) - (always valid) [valid now]\n'; } return o.trimEnd(); });
sh('ip policy', x => { let o = 'Interface      Route map\n'; for (const [n, f] of Object.entries(x.d.c.ifs)) if (f.policy) o += pad(I.short(n), 15) + f.policy + '\n'; return o.trimEnd(); });
sh('snmp user', x => { const s = x.d.c.snmp; if (!s) return ''; return Object.entries(s.users).map(([n, u]) => 'User name: ' + n + '\nEngine ID: 800000090300' + x.d.mac.replace(/\./g, '').toUpperCase() + '\nstorage-type: nonvolatile        active\nAuthentication Protocol: ' + (u.auth ? u.auth.alg.toUpperCase() : 'None') + '\nPrivacy Protocol: ' + (u.priv ? u.priv.alg.toUpperCase().replace(' ', '') : 'None') + '\nGroup-name: ' + u.group + '\n').join('\n').trimEnd(); });
sh('snmp group', x => { const s = x.d.c.snmp; if (!s) return ''; return Object.entries(s.groups).map(([n, g]) => 'groupname: ' + n + '                             security model:v3 ' + g.sec + '\nreadview : ' + (g.read || 'v1default') + '                         writeview: ' + (g.write || '<no writeview specified>') + '\n').join('\n').trimEnd(); });
sh('interfaces tunnel <n>', (x, v) => { const n = 'Tunnel' + v[0]; const f = x.d.c.ifs[n]; if (!f) return BAD; const st = ST(x); const up = st.upOf(x.d, n); const t = f.tun || {};
  return n + ' is ' + (f.shut ? 'administratively down' : up ? 'up' : 'up') + ', line protocol is ' + (up ? 'up' : 'down') + '\n  Hardware is Tunnel\n' + (f.ip ? '  Internet address is ' + f.ip[0] + '/' + mlen(f.ip[1]) + '\n' : '') + '  MTU 17916 bytes, BW 100 Kbit/sec, DLY 50000 usec,\n  Encapsulation TUNNEL, loopback not set\n  Keepalive ' + (t.ka ? 'set (' + t.ka.join(' sec), retries ') + ')' : 'not set') + '\n  Tunnel linestate evaluation ' + (up ? 'up' : 'down') + (up ? '' : ' (' + ((st.tunWhy || {})[x.d.name + '|' + n] || '') + ')') + '\n  Tunnel source ' + (t.src || 'UNKNOWN') + ', destination ' + (t.dst || 'UNKNOWN') + '\n  Tunnel protocol/transport GRE/IP\n    Key disabled, sequencing disabled\n    Checksumming of packets disabled'; });
sh('aaa servers', () => 'RADIUS: none configured\nTACACS+: none configured');
sh('login', x => x.d.c.loginBlock ? 'A login delay of 1 seconds is applied.\nQuiet-Mode access list is not configured.\nRouter enabled to watch for login Attacks.\nIf more than ' + x.d.c.loginBlock[1] + ' login failures occur in ' + x.d.c.loginBlock[2] + ' seconds or less,\nlogins will be disabled for ' + x.d.c.loginBlock[0] + ' seconds.\n\nRouter presently in Normal-Mode.' : 'No login delay has been applied.\nNo Quiet-Mode access list has been configured.\n\nRouter NOT enabled to watch for login Attacks');
// protocol summary: the existing OSPF text plus EIGRP and BGP
{ const L = I.MODES.show; const i = L.findIndex(s => s.t.join(' ') === 'ip protocols'); const old = i >= 0 ? L[i].f : () => ''; if (i >= 0) L.splice(i, 1);
  sh('ip protocols', x => { let o = old(x) || ''; const st = ST(x);
    for (const p of ((st.eigrp || {}).procs || []).filter(q => q.d === x.d)) { o += '\nRouting Protocol is "eigrp ' + p.as + '"\n  Outgoing update filter list for all interfaces is not set\n  Incoming update filter list for all interfaces is not set\n  Default networks flagged in outgoing updates\n  Default networks accepted from incoming updates\n' + (p.P.redis.length ? '  Redistributing: ' + p.P.redis.map(r => r.src + (r.pid != null ? ' ' + r.pid : '')).join(', ') + '\n' : '') + '  EIGRP-IPv4 Protocol for AS(' + p.as + ')\n    Metric weight K1=1, K2=0, K3=1, K4=0, K5=0\n    Soft SIA disabled\n    NSF-aware route hold timer is 240\n    Router-ID: ' + p.rid + '\n' + (p.stub ? '    Stub, ' + p.stub.join(', ') + '\n' : '') + '    Topology : 0 (base) \n      Active Timer: 3 min\n      Distance: internal 90 external 170\n      Maximum path: ' + p.P.maxp + '\n      Maximum hopcount 100\n      Maximum metric variance ' + p.P.variance + '\n\n  Automatic Summarization: disabled\n  Maximum path: ' + p.P.maxp + '\n  Routing for Networks:\n' + p.P.nets.map(([n, w]) => '    ' + n + (w ? '/' + I.wlen(w) : '') + '\n').join('') + (p.ifs.some(a => a.pas) ? '  Passive Interface(s):\n' + p.ifs.filter(a => a.pas).map(a => '    ' + a.n + '\n').join('') : '') + '  Routing Information Sources:\n    Gateway         Distance      Last Update\n' + p.nbr.map(n => '    ' + pad(n.him.ip, 16) + pad('90', 14) + up6 + '\n').join('') + '  Distance: internal 90 external 170\n'; }
    const b = x.d.c.bgp; if (b) { const s = (st.bgp || {})[x.d.name]; o += '\nRouting Protocol is "bgp ' + b.as + '"\n  Outgoing update filter list for all interfaces is not set\n  Incoming update filter list for all interfaces is not set\n  IGP synchronization is disabled\n  Automatic route summarization is disabled\n' + (b.redis.length ? '  Redistributing: ' + b.redis.map(r => r.src + (r.pid != null ? ' ' + r.pid : '')).join(', ') + '\n' : '') + '  Neighbor(s):\n    Address          FiltIn FiltOut DistIn DistOut Weight RouteMap\n' + Object.entries(b.nbrs).map(([ip, n]) => '    ' + pad(ip, 17) + (n.rm.in || n.rm.out ? lpad('', 37) + (n.rm.in || n.rm.out) : '') + '\n').join('') + '  Maximum path: ' + b.maxp + '\n  Routing Information Sources:\n    Gateway         Distance      Last Update\n' + (s ? Object.entries(s.sess).filter(([, z]) => z.state === 'Established').map(([ip, z]) => '    ' + pad(ip, 16) + pad(z.ebgp ? '20' : '200', 14) + up6 + '\n').join('') : '') + '  Distance: external 20 internal 200 local 200\n'; }
    return o.trimEnd(); }); }
// vrf-aware ping and traceroute
def('exec', 'ping vrf <w> <w>', (x, v) => { if (!((x.d.c.vrfs || {})[v[0]])) return '% VRF ' + v[0] + ' does not have a usable source address'; return I.ping(x, v[1], null, v[0]); });
def('exec', 'ping vrf <w> <w> source <if>', (x, v) => { if (!((x.d.c.vrfs || {})[v[0]])) return '% VRF ' + v[0] + ' does not have a usable source address'; return I.ping(x, v[1], v[2], v[0]); });
def('exec', 'traceroute vrf <w> <w>', (x, v) => { const W = x.d.W, st = I.state(W); const src = I.src(st, x.d, v[1], null, v[0]); if (!src) return '% No route'; const a = I.walk(W, st, x.d, { src, dst: v[1], proto: 'udp', dport: 33434 }, { nat: [], vrf: v[0] }); let o = 'Type escape sequence to abort.\nTracing the route to ' + v[1] + '\nVRF info: (vrf in name/id, vrf out name/id)\n'; (a.hops || []).forEach((h, i) => { o += lpad(i + 1, 2) + ' ' + h + ' 1 msec 1 msec 1 msec\n'; }); if (!a.ok) o += lpad((a.hops || []).length + 1, 2) + '  *  *  * \n'; return o.trimEnd(); });
})();
