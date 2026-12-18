/* NetOps Cert Lab: Cisco IOS simulator, part 1 (addresses, device model, command grammar with IOS-style
   abbreviations, exec/config modes, running-config, save and reload). Used by the CCNA and CCNP labs. */
(function () {
'use strict';
const I = window.IOS = window.IOS || {};

/* ---------- IPv4 / IPv6 ---------- */
const ip2n = s => { const p = String(s).split('.'); if (p.length !== 4) return null; let n = 0; for (const x of p) { if (!/^\d{1,3}$/.test(x) || +x > 255) return null; n = n * 256 + +x; } return n >>> 0; };
const n2ip = n => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
const lmask = l => l <= 0 ? 0 : (0xffffffff << (32 - l)) >>> 0;
const mlen = m => { const n = ip2n(m); if (n == null) return -1; for (let l = 0; l <= 32; l++) if (lmask(l) === n) return l; return -1; };
const wlen = w => { const n = ip2n(w); if (n == null) return -1; return mlen(n2ip(~n >>> 0)); };
const netOf = (ip, len) => (ip2n(ip) & lmask(len)) >>> 0;
const inNet = (ip, net, len) => ((ip2n(ip) & lmask(len)) >>> 0) === ((ip2n(net) & lmask(len)) >>> 0);
const v6n = s => { s = String(s).toLowerCase(); if (!/^[0-9a-f:]+$/.test(s) || !s.includes(':')) return null; const dc = s.split('::'); if (dc.length > 2) return null;
  const a = dc[0] ? dc[0].split(':') : [], b = dc.length > 1 && dc[1] ? dc[1].split(':') : []; const fill = 8 - a.length - b.length;
  if ((dc.length === 1 && a.length !== 8) || fill < 0 || (dc.length > 1 && fill < 1)) return null; const g = [...a, ...Array(dc.length > 1 ? fill : 0).fill('0'), ...b];
  if (g.length !== 8 || g.some(x => !/^[0-9a-f]{1,4}$/.test(x))) return null; return g.reduce((n, x) => (n << 16n) | BigInt('0x' + x), 0n); };
const v6s = n => { const g = []; for (let i = 7; i >= 0; i--) g.push(((n >> BigInt(i * 16)) & 0xffffn).toString(16).toUpperCase());
  let bs = -1, bl = 0; for (let i = 0; i < 8;) { if (g[i] === '0') { let j = i; while (j < 8 && g[j] === '0') j++; if (j - i > bl && j - i > 1) { bs = i; bl = j - i; } i = j; } else i++; }
  if (bs < 0) return g.join(':'); return (g.slice(0, bs).join(':') + '::' + g.slice(bs + bl).join(':')); };
const v6mask = l => l <= 0 ? 0n : ((1n << 128n) - 1n) ^ ((1n << BigInt(128 - l)) - 1n);
const v6p = s => { const m = String(s).match(/^([0-9a-fA-F:]+)\/(\d{1,3})$/); if (!m || +m[2] > 128) return null; const n = v6n(m[1]); return n == null ? null : { n, len: +m[2] }; };
Object.assign(I, { ip2n, n2ip, lmask, mlen, wlen, netOf, inNet, v6n, v6s, v6mask, v6p });
I.classLen = n => { n = typeof n === 'string' ? ip2n(n) : n; const a = n >>> 24; return a < 128 ? 8 : a < 192 ? 16 : 24; };
I.clone = o => JSON.parse(JSON.stringify(o));

/* ---------- interface names ---------- */
const TYPES = [['GigabitEthernet', 'Gi'], ['FastEthernet', 'Fa'], ['Loopback', 'Lo'], ['Port-channel', 'Po'], ['Vlan', 'Vl'], ['Serial', 'Se'], ['Tunnel', 'Tu'], ['Null', 'Nu']];
I.ifn = s => { const m = String(s).match(/^([a-zA-Z-]+)\s*(\d+(?:\/\d+)*(?:\.\d+)?)$/); if (!m) return null; const a = m[1].toLowerCase();
  const t = TYPES.filter(([full]) => full.toLowerCase().startsWith(a)); return t.length === 1 ? t[0][0] + m[2] : null; };
I.short = n => { for (const [full, sh] of TYPES) if (n.startsWith(full)) return sh + n.slice(full.length); return n; };
I.isPhys = n => /^(GigabitEthernet|FastEthernet|Serial)\d+(\/\d+)+$/.test(n);
I.parent = n => n.includes('.') ? n.split('.')[0] : null;

/* ---------- Cisco type 7 (service password-encryption) and type 9 style secrets for display ---------- */
const XL = 'dsfd;kfoA,.iyewrkldJKDHSUBsgvca69834ncxv9873254k;fg87';
I.t7 = (pw, seed) => { const s = (seed == null ? pw.length % 16 : seed); let o = String(s).padStart(2, '0'); for (let i = 0; i < pw.length; i++) o += ((pw.charCodeAt(i) ^ XL.charCodeAt((s + i) % XL.length)).toString(16).toUpperCase().padStart(2, '0')); return o; };
I.t9 = pw => { let h = 0x811c9dc5; for (const c of pw) h = Math.imul(h ^ c.charCodeAt(0), 16777619) >>> 0; const b = (h.toString(36) + 'Xk3vQ7pL0aZ').repeat(4); return '$9$' + b.slice(0, 14) + '$' + b.slice(5, 48); };

/* ---------- device model ---------- */
const newIf = (d, n) => { const r = d.kind === 'router';
  return { shut: r ? !/^(Loopback|Vlan)/.test(n) || /^Vlan/.test(n) : /^Vlan/.test(n), desc: '', ip: null, sec: [], dhcp: false, v6: [], v6en: false, enc: null, native: false,
    sw: d.kind === 'switch' && !/^(Vlan|Loopback)/.test(n) ? { mode: 'auto', access: 1, native: 1, allowed: 'all', nonego: false, voice: null } : null,
    ps: null, pf: false, bg: false, ch: null, ospf: {}, nat: null, acl: { in: null, out: null }, helper: [], hsrp: {}, cdp: true, bw: null, speed: 'auto', duplex: 'auto' }; };
I.newIf = newIf;
I.make = (name, kind, o = {}) => {
  const d = { name, kind, model: o.model || (kind === 'router' ? 'ISR4331' : kind === 'switch' ? 'WS-C2960-24TT-L' : 'VPCS'), c: null, s: null, rt: { rid: {}, keys: null, log: [], logBuf: [] }, mac: o.mac || ('0050.79' + Math.floor(Math.random() * 0xffff).toString(16).padStart(4, '0').replace(/(..)(..)/, '$1$2') + '.' + Math.floor(Math.random() * 0xffff).toString(16).padStart(4, '0')) };
  if (kind === 'pc') { d.c = { host: name, ip: null, len: 24, gw: null, dhcp: false, v6: null, v6len: 64, v6gw: null, dns: null }; d.s = I.clone(d.c); return d; }
  d.c = { host: kind === 'router' ? 'Router' : 'Switch', enSecret: null, enPw: null, spe: false, banner: null, users: {}, domain: null, keys: null, sshVer: null, lookup: true,
    ipRouting: kind === 'router', v6Routing: false, routes: [], routes6: [], ospf: {}, ospf6: {}, dhcpEx: [], pools: {}, nat: [], natStatic: [], acls: {}, ntp: [], logHosts: [], cdp: true, lldp: false,
    stpMode: 'pvst', stpPrio: {}, pfDefault: false, bgDefault: false, vlans: kind === 'switch' ? { 1: { name: 'default' } } : {}, defGw: null,
    lines: { con: { pw: null, login: false, local: false, sync: false }, vty: { pw: null, login: true, local: false, transport: 'all', acl: null, last: 4 } }, ifs: {} };
  const ports = kind === 'router' ? (o.ports || ['GigabitEthernet0/0/0', 'GigabitEthernet0/0/1', 'GigabitEthernet0/0/2']) : (o.ports || [...Array.from({ length: 24 }, (_, i) => 'FastEthernet0/' + (i + 1)), 'GigabitEthernet0/1', 'GigabitEthernet0/2', 'Vlan1']);
  for (const p of ports) d.c.ifs[p] = newIf(d, p);
  d.s = null; return d;
};
I.hostOf = d => d.kind === 'pc' ? d.name : d.c.host;

/* ---------- grammar ---------- */
// spec tokens: literal words, {a|b} choice, <ip> <mask> <wild> <n> <w> <if> <v6p> <v6> <rest>
const MODES = {}; I.MODES = MODES;
const def = (mode, spec, f, priv) => { (MODES[mode] = MODES[mode] || []).push({ t: spec.split(' '), f, priv }); };
I.def = def;
const tokType = (t, u) => {
  if (t === '<ip>' || t === '<mask>' || t === '<wild>') return ip2n(u) != null;
  if (t === '<n>') return /^\d+$/.test(u);
  if (t === '<w>') return true;
  if (t === '<v6p>') return !!v6p(u);
  if (t === '<v6>') return v6n(u) != null;
  return false;
};
function matchSpec(spec, toks) {
  const vals = []; let i = 0, exact = 0;
  for (let k = 0; k < spec.length; k++) {
    const t = spec[k];
    if (t === '<rest>') { if (i >= toks.length) return { inc: true, at: i }; vals.push(toks.slice(i).join(' ')); return { vals, exact, used: toks.length }; }
    if (i >= toks.length) return { inc: true, at: i, vals, exact };
    const u = toks[i];
    if (t === '<if>') { let n = I.ifn(u), c = 1; if (!n && i + 1 < toks.length) { n = I.ifn(u + toks[i + 1]); c = 2; } if (!n) return { bad: i }; vals.push(n); i += c; continue; }
    if (t[0] === '<') { if (!tokType(t, u)) return { bad: i }; vals.push(u); i++; continue; }
    const alts = t[0] === '{' ? t.slice(1, -1).split('|') : [t]; const lu = u.toLowerCase();
    const hit = alts.filter(a => a.startsWith(lu)); if (!hit.length) return { bad: i };
    const ex = hit.find(a => a === lu); const pickd = ex || (hit.length === 1 ? hit[0] : null); if (!pickd) return { amb: i };
    if (ex) exact++; if (alts.length > 1) vals.push(pickd); i++;
  }
  if (i < toks.length) return { bad: i };
  return { vals, exact, used: i };
}
const ERR = { bad: (line, toks, i) => { const pos = toks.slice(0, i).join(' ').length + (i ? 1 : 0); return '% Invalid input detected at \'^\' marker.'; },
  inc: () => '% Incomplete command.', amb: line => '% Ambiguous command:  "' + line + '"' };
// tokens of the line; "no" is split off by the caller
I.parse = (mode, line, privOk) => {
  const toks = line.trim().split(/\s+/).filter(Boolean); if (!toks.length) return { empty: true };
  const specs = (MODES[mode] || []).filter(s => !s.priv || privOk);
  const res = specs.map(s => ({ s, r: matchSpec(s.t, toks) }));
  const full = res.filter(x => x.r.vals && !x.r.inc && !x.r.bad && x.r.amb == null && x.r.used != null);
  if (full.length) {
    // the first word decides between commands; among matches prefer more exact words
    const firstWords = new Set(full.map(x => x.s.t[0])); if (firstWords.size > 1 && !full.some(x => x.s.t[0] === toks[0].toLowerCase())) return { err: ERR.amb(line) };
    full.sort((a, b) => b.r.exact - a.r.exact); return { spec: full[0].s, vals: full[0].r.vals, toks };
  }
  if (res.some(x => x.r.amb != null)) return { err: ERR.amb(line) };
  const inc = res.filter(x => x.r.inc); if (inc.length) return { err: ERR.inc(), toks };
  const far = Math.max(0, ...res.map(x => x.r.bad == null ? 0 : x.r.bad)); const caret = ' '.repeat(toks.slice(0, far).join(' ').length + (far ? 1 : 0)) + '^';
  return { err: caret + '\n' + ERR.bad(line, toks, far), far, toks };
};
// "?" help: the words that may come next
I.help = (mode, line, privOk) => {
  if (mode === 'exec') { const m = line.match(/^\s*sh(?:o|ow)?\s+([\s\S]*)$/i); if (m) return I.help('show', m[1], privOk); }
  const toks = line.replace(/\?$/, '').trim().split(/\s+/).filter(Boolean); const partial = !/\s\?$|^\?$/.test(line) && toks.length ? toks.pop() : '';
  const out = new Set(); for (const s of (MODES[mode] || []).filter(s => !s.priv || privOk)) { const r = matchSpec(s.t.slice(0, toks.length), toks); if (!r.vals) continue; const nt = s.t[toks.length]; if (!nt) { out.add('<cr>'); continue; } if (nt[0] === '{') nt.slice(1, -1).split('|').forEach(a => out.add(a)); else if (nt[0] !== '<') out.add(nt); else out.add(nt === '<if>' ? 'GigabitEthernet|FastEthernet|Loopback|Port-channel|Vlan' : nt === '<rest>' ? 'LINE' : nt.replace(/[<>]/g, '').toUpperCase().replace('W', 'WORD').replace(/^N$/, '<0-4294967295>').replace('IP', 'A.B.C.D')); }
  return [...out].filter(w => w.toLowerCase().startsWith(partial.toLowerCase())).sort().map(w => '  ' + w).join('\n');
};
I.complete = (mode, line, privOk) => {
  if (mode === 'exec') { const m = line.match(/^(\s*sh(?:o|ow)?\s+)([\s\S]*)$/i); if (m) { const c = I.complete('show', m[2], privOk); return c ? 'show ' + c : null; } }
  const toks = line.split(/\s+/); const last = toks.pop(); const pre = toks.filter(Boolean); if (!last) return null; const cand = new Set();
  for (const s of (MODES[mode] || []).filter(s => !s.priv || privOk)) { const r = matchSpec(s.t.slice(0, pre.length), pre); if (!r.vals) continue; const nt = s.t[pre.length]; if (!nt || nt[0] === '<') continue; (nt[0] === '{' ? nt.slice(1, -1).split('|') : [nt]).forEach(a => { if (a.startsWith(last.toLowerCase())) cand.add(a); }); }
  return cand.size === 1 ? [...pre, [...cand][0]].join(' ') + ' ' : null;
};

/* ---------- sessions and prompts ---------- */
// a session is a stack of frames {d, mode, ctx}; ssh pushes a frame
I.top = S => S.stack[S.stack.length - 1];
const MP = { user: '>', priv: '#', config: '(config)#', if: '(config-if)#', subif: '(config-subif)#', range: '(config-if-range)#', router: '(config-router)#', rv6: '(config-rtr)#', line: '(config-line)#', vlan: '(config-vlan)#', dhcp: '(dhcp-config)#', std: '(config-std-nacl)#', ext: '(config-ext-nacl)#' }; I.MP = MP; I.PARENT = {};
I.prompt = S => { if (S.pending) return S.pending.prompt; const f = I.top(S); if (!f) return ''; if (f.d.kind === 'pc') return f.d.name + '> '; return f.d.c.host + MP[f.mode]; };
I.session = d => ({ stack: [{ d, mode: d.kind === 'pc' ? 'pc' : 'user', ctx: null }], pending: null, home: d.name });

/* ---------- running config ---------- */
const pw = (d, p) => d.c.spe ? '7 ' + I.t7(p, 8) : p;
const ifSort = (a, b) => { const k = n => [TYPES.findIndex(t => n.startsWith(t[0])), ...(n.match(/\d+/g) || []).map(Number)]; const x = k(a), y = k(b); for (let i = 0; i < Math.max(x.length, y.length); i++) { if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) - (y[i] || 0); } return 0; };
I.ifSort = ifSort;
const vlist = s => { const out = []; for (const p of String(s).split(',')) { const m = p.match(/^(\d+)(?:-(\d+))?$/); if (!m) return null; for (let v = +m[1]; v <= +(m[2] || m[1]); v++) { if (v < 1 || v > 4094) return null; out.push(v); } } return out; };
const vstr = l => { l = [...new Set(l)].sort((a, b) => a - b); const r = []; for (let i = 0; i < l.length;) { let j = i; while (j + 1 < l.length && l[j + 1] === l[j] + 1) j++; r.push(j > i ? l[i] + '-' + l[j] : '' + l[i]); i = j + 1; } return r.join(','); };
I.vlist = vlist; I.vstr = vstr;
I.aclLine = (r) => r.remark != null ? 'remark ' + r.remark : r.act + ' ' + (r.proto ? r.proto + ' ' : '') + r.src + (r.sport ? ' ' + r.sport : '') + (r.dst != null ? ' ' + r.dst : '') + (r.dport ? ' ' + r.dport : '') + (r.est ? ' established' : '') + (r.log ? ' log' : '');
I.runCfg = (d, c) => {
  c = c || d.c; const L = []; const p = x => L.push(x);
  if (d.kind === 'pc') { p('NAME   : ' + d.name); return L.join('\n'); }
  p('Building configuration...'); p(''); p('Current configuration : ' + (2000 + Object.keys(c.ifs).length * 60) + ' bytes'); p('!'); p('version 15.' + (d.kind === 'router' ? '9' : '2')); p('service timestamps debug datetime msec'); p('service timestamps log datetime msec');
  p((c.spe ? '' : 'no ') + 'service password-encryption'); p('!'); p('hostname ' + c.host); p('!'); p('boot-start-marker'); p('boot-end-marker'); p('!');
  if (c.enSecret) p('enable secret 9 ' + I.t9(c.enSecret)); if (c.enPw) p('enable password ' + pw(d, c.enPw)); p('!'); p('no aaa new-model');
  if (!c.lookup) p('no ip domain lookup'); if (c.domain) p('ip domain name ' + c.domain);
  for (const e of c.dhcpEx) p('ip dhcp excluded-address ' + e[0] + (e[1] ? ' ' + e[1] : '')); p('!');
  for (const [n, P] of Object.entries(c.pools)) { p('ip dhcp pool ' + n); if (P.net) p(' network ' + P.net + ' ' + P.mask); if (P.gw) p(' default-router ' + P.gw); if (P.dns) p(' dns-server ' + P.dns.join(' ')); if (P.domain) p(' domain-name ' + P.domain); p('!'); }
  if (d.kind === 'switch' && c.ipRouting) p('ip routing'); if (c.v6Routing) p('ipv6 unicast-routing'); p('!');
  for (const [u, x] of Object.entries(c.users)) p('username ' + u + (x.priv != null ? ' privilege ' + x.priv : '') + (x.secret ? ' secret 9 ' + I.t9(x.secret) : ' password ' + pw(d, x.pw)));
  if (c.sshVer) p('ip ssh version ' + c.sshVer);
  if (d.kind === 'switch') { p('!'); p('spanning-tree mode ' + c.stpMode); if (c.pfDefault) p('spanning-tree portfast default'); if (c.bgDefault) p('spanning-tree portfast bpduguard default'); p('spanning-tree extend system-id');
    for (const [v, x] of Object.entries(c.stpPrio)) p('spanning-tree vlan ' + v + ' priority ' + x); p('!');
    for (const [v, x] of Object.entries(c.vlans).sort((a, b) => a[0] - b[0])) if (+v !== 1) { p('vlan ' + v); if (x.name) p(' name ' + x.name); p('!'); } }
  if (!c.cdp) p('no cdp run'); if (c.lldp) p('lldp run');
  if (I.cfgExt) I.cfgExt(d, c, p, 'top');
  for (const n of Object.keys(c.ifs).sort(ifSort)) { const f = c.ifs[n]; p('!'); p('interface ' + n); if (f.desc) p(' description ' + f.desc);
    if (f.enc) p(' encapsulation dot1Q ' + f.enc + (f.native ? ' native' : ''));
    if (f.vrf) p(' vrf forwarding ' + f.vrf);
    if (f.sw && d.kind === 'switch') { const s = f.sw; if (s.mode === 'trunk' && s.native !== 1) p(' switchport trunk native vlan ' + s.native); if (s.mode === 'trunk' && s.allowed !== 'all') p(' switchport trunk allowed vlan ' + (s.allowed.length ? vstr(s.allowed) : 'none'));
      if (s.access !== 1) p(' switchport access vlan ' + s.access); if (s.voice) p(' switchport voice vlan ' + s.voice); if (s.mode === 'access' || s.mode === 'trunk') p(' switchport mode ' + s.mode); if (s.mode === 'desirable') p(' switchport mode dynamic desirable'); if (s.nonego) p(' switchport nonegotiate'); }
    if (f.ps) { p(' switchport port-security'); if (f.ps.max !== 1) p(' switchport port-security maximum ' + f.ps.max); if (f.ps.viol !== 'shutdown') p(' switchport port-security violation ' + f.ps.viol); if (f.ps.sticky) p(' switchport port-security mac-address sticky'); for (const m of f.ps.macs || []) p(' switchport port-security mac-address ' + (f.ps.sticky ? 'sticky ' : '') + m); }
    if (f.ip) p(' ip address ' + f.ip[0] + ' ' + f.ip[1]); for (const s of f.sec) p(' ip address ' + s[0] + ' ' + s[1] + ' secondary'); if (f.dhcp) p(' ip address dhcp');
    if (!f.ip && !f.dhcp && !f.sw && d.kind === 'router') p(' no ip address');
    for (const h of f.helper) p(' ip helper-address ' + h); if (f.acl.in) p(' ip access-group ' + f.acl.in + ' in'); if (f.acl.out) p(' ip access-group ' + f.acl.out + ' out'); if (f.nat) p(' ip nat ' + f.nat);
    const o = f.ospf; if (o.net) p(' ip ospf network ' + o.net); if (o.prio != null) p(' ip ospf priority ' + o.prio); if (o.cost != null) p(' ip ospf cost ' + o.cost); if (o.hello) p(' ip ospf hello-interval ' + o.hello); if (o.dead) p(' ip ospf dead-interval ' + o.dead); if (o.pid) p(' ip ospf ' + o.pid + ' area ' + o.area);
    for (const [g, h] of Object.entries(f.hsrp)) { if (h.ip) p(' standby ' + g + ' ip ' + h.ip); if (h.prio != null) p(' standby ' + g + ' priority ' + h.prio); if (h.pre) p(' standby ' + g + ' preempt'); }
    if (f.v6en) p(' ipv6 enable'); for (const a of f.v6) p(' ipv6 address ' + a); if (f.ospf6 && f.ospf6.pid) p(' ipv6 ospf ' + f.ospf6.pid + ' area ' + f.ospf6.area);
    if (f.pf) p(' spanning-tree portfast'); if (f.bg) p(' spanning-tree bpduguard enable'); if (f.ch) p(' channel-group ' + f.ch.grp + ' mode ' + f.ch.mode); if (!f.cdp) p(' no cdp enable');
    if (I.ifCfg) I.ifCfg(d, n, f, p);
    if (f.shut) p(' shutdown'); }
  for (const [pid, o] of Object.entries(c.ospf)) { p('!'); p('router ospf ' + pid + (o.vrf ? ' vrf ' + o.vrf : '')); if (o.rid) p(' router-id ' + o.rid); if (o.ref) p(' auto-cost reference-bandwidth ' + o.ref); if (I.ospfCfg) I.ospfCfg(o, p); if (o.pasDef) p(' passive-interface default'); for (const x of o.pas || []) p(' passive-interface ' + x); for (const x of o.nopas || []) p(' no passive-interface ' + x); for (const n of o.nets) p(' network ' + n[0] + ' ' + n[1] + ' area ' + n[2]); if (o.dio) p(' default-information originate' + (o.dio === 'always' ? ' always' : '')); }
  for (const [pid, o] of Object.entries(c.ospf6 || {})) { p('!'); p('ipv6 router ospf ' + pid); if (o.rid) p(' router-id ' + o.rid); }
  if (I.cfgExt) I.cfgExt(d, c, p, 'routers');
  p('!'); p('ip forward-protocol nd'); if (d.kind === 'router') p('no ip http server');
  for (const n of c.nat) p('ip nat inside source ' + (n.rmap ? 'route-map ' + n.rmap : 'list ' + n.acl) + ' interface ' + n.intf + (n.ovl ? ' overload' : '')); for (const s of c.natStatic) p('ip nat inside source static ' + s[0] + ' ' + s[1]);
  if (c.defGw) p('ip default-gateway ' + c.defGw);
  for (const r of c.routes) p('ip route ' + (r.vrf ? 'vrf ' + r.vrf + ' ' : '') + r.net + ' ' + r.mask + ' ' + [r.intf, r.nh].filter(Boolean).join(' ') + (r.ad ? ' ' + r.ad : '') + (r.track != null ? ' track ' + r.track : '') + (r.name ? ' name ' + r.name : ''));
  for (const r of c.routes6) p('ipv6 route ' + r.pfx + ' ' + [r.intf, r.nh].filter(Boolean).join(' ') + (r.ad ? ' ' + r.ad : ''));
  p('!');
  for (const [n, a] of Object.entries(c.acls).sort()) { if (/^\d+$/.test(n)) { for (const r of a.rules) p('access-list ' + n + ' ' + I.aclLine(r)); } else { p('ip access-list ' + (a.type === 'std' ? 'standard' : 'extended') + ' ' + n); for (const r of a.rules) p(' ' + I.aclLine(r)); } }
  if (I.cfgExt) I.cfgExt(d, c, p, 'bottom');
  for (const h of c.logHosts) p('logging host ' + h); p('!');
  if (c.banner) { p('banner motd ^C' + c.banner + '^C'); p('!'); }
  const lc = c.lines.con; p('line con 0'); if (lc.sync) p(' logging synchronous'); if (lc.pw) p(' password ' + pw(d, lc.pw)); if (lc.local) p(' login local'); else if (lc.login) p(' login');
  p('line aux 0'); const lv = c.lines.vty; p('line vty 0 ' + lv.last); if (lv.acl) p(' access-class ' + lv.acl + ' in'); if (lv.pw) p(' password ' + pw(d, lv.pw)); if (lv.local) p(' login local'); else if (lv.login) p(' login'); if (lv.transport !== 'all' || d.kind === 'router') p(' transport input ' + lv.transport);
  p('!'); for (const n of c.ntp) p('ntp server ' + n); p('!'); p('end');
  return L.join('\n');
};

/* ---------- logging to the console ---------- */
I.log = (d, msg) => { d.rt.log.push(msg); };
const stamp = () => { const t = new Date(); return '*' + t.toLocaleString('en-US', { month: 'short' }) + ' ' + String(t.getDate()).padStart(2, ' ') + ' ' + t.toTimeString().slice(0, 8) + '.' + String(t.getMilliseconds()).padStart(3, '0') + ': '; };
I.stamp = stamp;

/* ---------- run one line in a session ---------- */
I.run = (S, line, io) => {
  io = io || {};
  if (S.pending) { const p = S.pending; S.pending = null; return p.cb(line) || ''; }
  const f = I.top(S); if (!f) return '';
  const d = f.d;
  if (d.kind === 'pc') return I.pc(S, f, line, io);
  let raw = line.replace(/\s+$/, ''); if (!raw.trim()) return '';
  if (/\?$/.test(raw)) { const m = f.mode === 'user' || f.mode === 'priv' ? 'exec' : f.mode; return I.help(m, raw.replace(/^\s*no\s+/i, ''), f.mode !== 'user') + '\n'; }
  return I.exec(S, f, raw, io);
};
I.exec = (S, f, raw, io) => {
  const d = f.d; const cfgMode = f.mode !== 'user' && f.mode !== 'priv';
  let neg = false, line = raw.trim();
  if (cfgMode && /^do\s+/i.test(line)) { const keep = f.mode; f.mode = 'priv'; const o = I.exec(S, f, line.replace(/^do\s+/i, ''), io); if (f.mode === 'priv') f.mode = keep; return o; }
  if (cfgMode && /^(end|\^z)$/i.test(line)) { f.mode = 'priv'; f.ctx = null; I.log(d, '%SYS-5-CONFIG_I: Configured from console by console'); return I.events(d, null); }
  if (/^no\s+/i.test(line) && cfgMode) { neg = true; line = line.replace(/^no\s+/i, ''); }
  const mode = cfgMode ? f.mode : 'exec';
  // in a sub-mode, a global command drops back to config mode (as IOS does)
  let r = I.parse(mode, line, f.mode !== 'user');
  if (r.err && cfgMode && f.mode !== 'config') { let m = f.mode, c = f.ctx; while (I.PARENT[m]) { m = I.PARENT[m]; c = c && c.up; const g = I.parse(m, line, true); if (g.spec && !/^exit/.test(line)) { f.mode = m; f.ctx = c; r = g; break; } }
    if (r.err) { const g = I.parse('config', line, true); if (g.spec && !/^exit$/.test(line)) { f.mode = 'config'; f.ctx = null; r = g; } } }
  if (r.empty) return '';
  if (r.err) { if (mode === 'exec' && !r.toks) return r.err; if (mode === 'exec' && r.far === 0 && r.toks && r.toks.length === 1 && f.mode === 'user' || (mode === 'exec' && r.far === 0 && r.toks.length === 1)) return 'Translating "' + r.toks[0] + '"' + (d.c.lookup ? '...domain server (255.255.255.255)\n% Unknown command or computer name, or unable to find computer address' : '\n% Unknown command or computer name, or unable to find computer address'); return '\n' + I.prompt(S).replace(/./g, ' ').slice(0, 0) + r.err; }
  const before = I.snapshot ? I.snapshot(d) : null;
  const out = r.spec.f({ S, f, d, neg, io, toks: r.toks, line }, r.vals) || '';
  const after = I.events ? I.events(d, before) : '';
  return out + (after ? (out && !out.endsWith('\n') ? '\n' : '') + after : '');
};

/* ---------- save / reload ---------- */
I.save = d => { d.s = I.clone(d.c); d.rt.saved = true; };
I.reloadDev = d => { d.c = d.s ? I.clone(d.s) : I.make(d.name, d.kind, { ports: Object.keys(d.c.ifs).filter(I.isPhys) }).c; if (d.kind !== 'pc') { d.rt.keys = d.c.keys; d.rt.rid = {}; d.rt.leases = {}; d.rt.nat = []; } };
})();
