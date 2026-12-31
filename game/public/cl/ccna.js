/* NetOps Cert Lab: CCNA (200-301) lab tasks on the IOS simulator.
   One branch site: ISP - R1 - R2, two access switches with an EtherChannel, four PCs.
   Tasks follow the public CCNA exam topics; they are original practice tasks, not exam content.
   Grading reloads every router and switch first, so only the saved configuration counts. */
(function () {
'use strict';
const I = window.IOS; if (!I) return;
const pick = a => a[Math.random() * a.length | 0];
const shuffle = a => a.map(x => [Math.random(), x]).sort((p, q) => p[0] - q[0]).map(x => x[1]);
const ok = (c, why) => c ? [true, ''] : [false, why];
const all = (...l) => { for (const x of l) if (!x[0]) return x; return [true, '']; };
const GI = n => 'GigabitEthernet0/0/' + n;

/* ---------- world ---------- */
const DEVS = [['ISP', 'router'], ['R1', 'router'], ['R2', 'router'], ['SW1', 'switch'], ['SW2', 'switch'], ['PC1', 'pc'], ['PC2', 'pc'], ['PC3', 'pc'], ['PC4', 'pc']];
const LINKS = [['ISP', GI(0), 'R1', GI(0)], ['R1', GI(1), 'R2', GI(0)], ['R1', GI(2), 'SW1', 'FastEthernet0/24'], ['SW1', 'GigabitEthernet0/1', 'SW2', 'GigabitEthernet0/1'], ['SW1', 'GigabitEthernet0/2', 'SW2', 'GigabitEthernet0/2'],
  ['SW1', 'FastEthernet0/1', 'PC1', 'eth0'], ['SW1', 'FastEthernet0/2', 'PC2', 'eth0'], ['SW2', 'FastEthernet0/1', 'PC3', 'eth0'], ['R2', GI(1), 'PC4', 'eth0']];
const attach = W => { for (const d of Object.values(W.devs)) Object.defineProperty(d, 'W', { value: W, enumerable: false, configurable: true }); return W; };
I.world = () => { const W = { devs: {}, links: LINKS.map(l => l.slice()), ver: 1 }; let k = 0x10;
  for (const [n, kind] of DEVS) W.devs[n] = I.make(n, kind, { mac: (kind === 'pc' ? '0050.7966.68' : kind === 'router' ? '00a3.8e1c.4b' : '0c2f.9a41.7e') + (k++).toString(16).padStart(2, '0') });
  return attach(W); };
I.ser = W => JSON.stringify({ ver: W.ver, links: W.links, devs: Object.fromEntries(Object.entries(W.devs).map(([n, d]) => [n, { name: d.name, kind: d.kind, model: d.model, mac: d.mac, c: d.c, s: d.s, rt: d.rt }])) });
I.revive = s => { const j = typeof s === 'string' ? JSON.parse(s) : s; return attach({ ver: j.ver || 1, links: j.links, devs: j.devs }); };
I.cloneW = W => I.revive(I.ser(W));
// run configuration lines as an operator would type them; any IOS error stops the build (used for the starting state and to prove the solutions)
I.apply = (W, dev, lines) => { const d = W.devs[dev]; const S = I.session(d); if (d.kind !== 'pc') S.stack[0].mode = 'priv';
  for (const l of lines) { if (/^!/.test(l)) continue; let o; try { o = I.run(S, l, {}); } catch (e) { o = (e && e.msg) || String(e); } for (let k = 0; k < 3 && S.pending; k++) o += I.run(S, "", {});
    if (/% ?(Invalid|Incomplete|Ambiguous|Bad|Lab:)|Command rejected|Invalid (address|gateway|netmask)|overlaps/.test(o)) throw new Error(dev + ': "' + l + '" -> ' + o.trim().split('\n').pop()); }
  if (d.kind !== 'pc') I.run(S, 'end', {}); W.ver++; };

/* ---------- the variant's values ---------- */
const CITIES = ['BAKU', 'GANJA', 'SHEKI', 'QUBA', 'LANKARAN', 'BERLIN', 'LONDON', 'OSLO', 'MADRID', 'DUBAI', 'TOKYO', 'AUSTIN'];
const NA = ['SALES', 'STAFF', 'USERS', 'ENGINEERING', 'FINANCE', 'HR', 'OFFICE', 'ACCOUNTING'], NB = ['GUEST', 'VOICE', 'LAB', 'IOT', 'PRINTERS', 'CAMERAS', 'STUDENTS'], NM = ['MGMT', 'ADMIN', 'NETOPS', 'INFRA'];
const WORDS = ['falcon', 'cedar', 'atlas', 'harbor', 'zenith', 'nimbus', 'quartz', 'orbit', 'summit', 'delta'];
const PW = () => pick(['Cisco', 'Lab', 'Net', 'Secure', 'Admin']) + pick(['#', '@', '!', '_']) + (100 + Math.random() * 899 | 0);
const V = { vlan: v => /^\d{1,3}$/.test(v) && +v >= 2 && +v <= 254, name: /^[A-Za-z][A-Za-z0-9_-]{2,15}$/, pw: /^[A-Za-z0-9!@#%^*_+=-]{6,16}$/, user: /^[a-z][a-z0-9]{2,11}$/, word: /^[a-z]{3,12}$/, site: /^[A-Za-z]{3,10}$/, pid: v => /^\d{1,3}$/.test(v) && +v >= 1 && +v <= 999 };
const vok = (r, v) => v != null && (typeof r === 'function' ? r(String(v)) : r.test(String(v)));
const take = (vals, k, rule, def) => vok(rule, vals[k]) ? String(vals[k]) : def;
I.ccnaValues = (vals) => {
  const v = id => vals[id] || {};
  const used = new Set(); const vid = (want) => { let x = want && vok(V.vlan, want) && !used.has(+want) ? +want : 0; while (!x || used.has(x)) x = pick([10, 20, 30, 40, 50, 60, 70, 80, 90, 110, 120, 130, 140, 150, 160]); used.add(x); return x; };
  const native = pick([99, 199, 222, 250]); used.add(native);
  const vA = vid(v('vlans').va), vB = vid(v('vlans').vb), vM = vid(null);
  const site = take(v('basic'), 'site', V.site, pick(CITIES)).toUpperCase();
  const lan = pick([16, 18, 20, 24, 30, 31]) + '.' + (10 + Math.random() * 200 | 0);
  const G = { site, vA, vB, vM, native, nA: take(v('vlans'), 'na', V.name, pick(NA)).toUpperCase(), nB: take(v('vlans'), 'nb', V.name, pick(NB)).toUpperCase(), nM: pick(NM),
    netA: '192.168.' + vA, netB: '192.168.' + vB, netM: '192.168.' + vM, lan: '172.' + lan, l6: (() => { let v; do v = 0x10 + Math.random() * 0xef | 0; while (v === 0x12); return v.toString(16); })() /* 12 is the R1-R2 transit /64 */,
    pid: +take(v('ospf'), 'pid', V.pid, String(pick([1, 10, 100, 7, 42]))), secret: take(v('basic'), 'pw', V.pw, PW()), conpw: PW(), dom: take(v('ssh'), 'dom', V.word, pick(WORDS)) + '.lab',
    user: take(v('ssh'), 'user', V.user, pick(['netadmin', 'ops', 'admin', 'noc', 'support'])), upw: take(v('ssh'), 'pw', V.pw, PW()), acl: take(v('acl'), 'name', V.name, pick(['BLOCK-GUEST', 'NO-GUEST', 'PROTECT-SRV', 'SRV-FILTER'])).toUpperCase() };
  if (G.nA === G.nB) G.nB = G.nB + '2';
  G.h = { R1: site + '-R1', R2: site + '-R2', SW1: site + '-SW1', SW2: site + '-SW2' };
  return G; };
const mask24 = '255.255.255.0';

/* ---------- tasks ---------- */
const T = {};
// ipv4 addressing on the routed links (infra: built for you when it is not one of your tasks)
T.ipv4 = { w: 2, infra: true, devs: ['R1', 'R2'], topic: 'IPv4 addressing of router interfaces',
  text: G => 'Configure IPv4 addressing on the routers and bring the interfaces up:\n  R1 Gi0/0/0  203.0.113.2/30   (to ISP)\n  R1 Gi0/0/1  10.0.12.1/30     (to R2)\n  R2 Gi0/0/0  10.0.12.2/30     (to R1)\n  R2 Gi0/0/1  ' + G.lan + '.1/24  (server LAN, PC4)\nAdd the description "TO-ISP" on R1 Gi0/0/0.',
  sol: G => ({ R1: ['configure terminal', 'interface g0/0/0', 'description TO-ISP', 'ip address 203.0.113.2 255.255.255.252', 'no shutdown', 'interface g0/0/1', 'ip address 10.0.12.1 255.255.255.252', 'no shutdown', 'end', 'copy running-config startup-config'],
    R2: ['configure terminal', 'interface g0/0/0', 'ip address 10.0.12.2 255.255.255.252', 'no shutdown', 'interface g0/0/1', 'ip address ' + G.lan + '.1 ' + mask24, 'no shutdown', 'end', 'copy running-config startup-config'] }),
  check: (W, G, st) => { const f = (d, n) => W.devs[d].c.ifs[GI(n)]; const ip = (d, n, a, m) => ok(f(d, n).ip && f(d, n).ip[0] === a && f(d, n).ip[1] === m && st.upOf(W.devs[d], GI(n)), d + ' Gi0/0/' + n + ' is not up/up with ' + a + ' ' + m);
    return all(ip('R1', 0, '203.0.113.2', '255.255.255.252'), ip('R1', 1, '10.0.12.1', '255.255.255.252'), ip('R2', 0, '10.0.12.2', '255.255.255.252'), ip('R2', 1, G.lan + '.1', mask24), ok(/^TO-ISP$/i.test(f('R1', 0).desc), 'R1 Gi0/0/0 has no description TO-ISP')); } };

T.basic = { w: 2, devs: ['R1', 'R2', 'SW1', 'SW2'], topic: 'Device names and basic device security',
  base: G => Object.fromEntries(['R1', 'R2', 'SW1', 'SW2'].map(d => [d, ['configure terminal', 'hostname ' + G.h[d], 'no ip domain lookup']])),
  text: G => 'On every router and switch:\n  - set the host names ' + G.h.R1 + ', ' + G.h.R2 + ', ' + G.h.SW1 + ', ' + G.h.SW2 + '\n  - protect privileged EXEC mode with the secret "' + G.secret + '" using the strongest hash available\n  - protect the console line with the password "' + G.conpw + '" and require it at login\n  - encrypt every plain-text password in the configuration\n  - show the banner "Authorized access only" before login (MOTD)',
  sol: G => Object.fromEntries(['R1', 'R2', 'SW1', 'SW2'].map(d => [d, ['configure terminal', 'hostname ' + G.h[d], 'enable secret ' + G.secret, 'line console 0', 'password ' + G.conpw, 'login', 'exit', 'service password-encryption', 'banner motd #Authorized access only#', 'end', 'copy running-config startup-config']])),
  check: (W, G) => all(...['R1', 'R2', 'SW1', 'SW2'].map(n => { const c = W.devs[n].c; return all(ok(c.host === G.h[n], n + ' host name is ' + c.host + ', not ' + G.h[n]), ok(c.enSecret === G.secret, c.host + ': enable secret is missing or wrong' + (c.enPw ? ' (enable password is not a hashed secret)' : '')), ok(c.lines.con.pw === G.conpw && (c.lines.con.login || c.lines.con.local), c.host + ': console password/login is missing'), ok(c.spe, c.host + ': service password-encryption is off'), ok(/authorized access only/i.test(c.banner || ''), c.host + ': MOTD banner is missing')); })) };

T.vlans = { w: 2, infra: true, devs: ['SW1', 'SW2'], topic: 'VLANs and access ports',
  text: G => 'On SW1 and SW2 create these VLANs:\n  VLAN ' + G.vA + '  name ' + G.nA + '\n  VLAN ' + G.vB + '  name ' + G.nB + '\n  VLAN ' + G.vM + '  name ' + G.nM + '\nMake these ports static access ports:\n  SW1 Fa0/1 (PC1) -> VLAN ' + G.vA + '\n  SW1 Fa0/2 (PC2) -> VLAN ' + G.vB + '\n  SW2 Fa0/1 (PC3) -> VLAN ' + G.vA,
  sol: G => { const v = ['configure terminal', 'vlan ' + G.vA, 'name ' + G.nA, 'vlan ' + G.vB, 'name ' + G.nB, 'vlan ' + G.vM, 'name ' + G.nM, 'exit'];
    return { SW1: v.concat(['interface fa0/1', 'switchport mode access', 'switchport access vlan ' + G.vA, 'interface fa0/2', 'switchport mode access', 'switchport access vlan ' + G.vB, 'end', 'copy running-config startup-config']), SW2: v.concat(['interface fa0/1', 'switchport mode access', 'switchport access vlan ' + G.vA, 'end', 'copy running-config startup-config']) }; },
  check: (W, G) => { const vl = (s, id, nm) => { const x = W.devs[s].c.vlans[id]; return ok(x && x.name.toUpperCase() === nm, s + ': VLAN ' + id + (x ? ' is named ' + x.name + ', not ' + nm : ' does not exist')); };
    const ap = (s, p, id) => { const f = W.devs[s].c.ifs['FastEthernet0/' + p].sw; return ok(f.mode === 'access' && f.access === id, s + ' Fa0/' + p + ' is not a static access port in VLAN ' + id); };
    return all(...['SW1', 'SW2'].flatMap(s => [vl(s, G.vA, G.nA), vl(s, G.vB, G.nB), vl(s, G.vM, G.nM)]), ap('SW1', 1, G.vA), ap('SW1', 2, G.vB), ap('SW2', 1, G.vA)); } };

T.etherch = { w: 3, infra: true, devs: ['SW1', 'SW2'], topic: 'EtherChannel (LACP) trunk',
  text: G => 'Bundle the two links between SW1 and SW2 (Gi0/1 and Gi0/2) into Port-channel 1 with LACP (the industry standard protocol). The port-channel must be an 802.1Q trunk:\n  - create VLAN ' + G.native + ' named NATIVE and use it as the native VLAN\n  - allow only VLANs ' + [G.vA, G.vB, G.vM, G.native].join(',') + ' on the trunk',
  sol: G => { const s = ['configure terminal', 'vlan ' + G.native, 'name NATIVE', 'exit', 'interface range gi0/1 - 2', 'channel-group 1 mode active', 'exit', 'interface port-channel 1', 'switchport mode trunk', 'switchport trunk native vlan ' + G.native, 'switchport trunk allowed vlan ' + [G.vA, G.vB, G.vM, G.native].join(','), 'end', 'copy running-config startup-config']; return { SW1: s, SW2: s }; },
  check: (W, G, st) => { const want = [G.vA, G.vB, G.vM, G.native].sort((a, b) => a - b).join(',');
    const sw = s => { const d = W.devs[s], po = d.c.ifs['Port-channel1']; const mem = ['GigabitEthernet0/1', 'GigabitEthernet0/2'].map(n => d.c.ifs[n]);
      return all(ok(mem.every(f => f.ch && f.ch.grp === 1), s + ': Gi0/1-2 are not in channel-group 1'), ok(mem.every(f => f.ch && /active|passive/.test(f.ch.mode)), s + ': the channel does not use LACP (mode active/passive)'),
        ok(mem.every((f, i) => st.bundle[s + '|GigabitEthernet0/' + (i + 1)] === 'P'), s + ': Gi0/1-2 are not bundled (P) in Po1 (both sides passive, or settings differ)'),
        ok(po && st.trunk[s + '|Port-channel1'], s + ': Port-channel1 is not trunking'), ok(po && po.sw.native === G.native, s + ': native VLAN on Po1 is not ' + G.native), ok(po && po.sw.allowed !== 'all' && po.sw.allowed.slice().sort((a, b) => a - b).join(',') === want, s + ': Po1 allows VLANs ' + (po ? (po.sw.allowed === 'all' ? 'all' : I.vstr(po.sw.allowed)) : '-') + ', expected ' + want), ok(d.c.vlans[G.native], s + ': VLAN ' + G.native + ' does not exist')); };
    return all(sw('SW1'), sw('SW2')); } };

T.roas = { w: 3, infra: true, devs: ['R1', 'SW1'], topic: 'Inter-VLAN routing (router on a stick)',
  text: G => 'Configure inter-VLAN routing on R1 Gi0/0/2 (link to SW1 Fa0/24). Use subinterface numbers equal to the VLAN IDs and the first host address of each subnet:\n  VLAN ' + G.vA + '  ' + G.netA + '.0/24\n  VLAN ' + G.vB + '  ' + G.netB + '.0/24\n  VLAN ' + G.vM + '  ' + G.netM + '.0/24\nSW1 Fa0/24 must be a static 802.1Q trunk.',
  sol: G => ({ R1: ['configure terminal', 'interface g0/0/2', 'no shutdown'].concat(...[[G.vA, G.netA], [G.vB, G.netB], [G.vM, G.netM]].map(([v, n]) => ['interface g0/0/2.' + v, 'encapsulation dot1Q ' + v, 'ip address ' + n + '.1 ' + mask24])).concat(['end', 'copy running-config startup-config']),
    SW1: ['configure terminal', 'interface fa0/24', 'switchport mode trunk', 'end', 'copy running-config startup-config'] }),
  check: (W, G, st) => { const R = W.devs.R1; const sub = (v, n) => { const nm = GI(2) + '.' + v, f = R.c.ifs[nm]; return all(ok(f, 'R1 has no subinterface Gi0/0/2.' + v), ok(f && f.enc === v, 'Gi0/0/2.' + v + ' is not dot1Q ' + v), ok(f && f.ip && f.ip[0] === n + '.1' && f.ip[1] === mask24, 'Gi0/0/2.' + v + ' does not have ' + n + '.1/24'), ok(f && st.upOf(R, nm), 'Gi0/0/2.' + v + ' is not up (is Gi0/0/2 shut down?)')); };
    const sw = W.devs.SW1.c.ifs['FastEthernet0/24'].sw; const pc = I.ep(st, W.devs.PC1, 'eth0'), r = I.ep(st, R, GI(2) + '.' + G.vA);
    return all(sub(G.vA, G.netA), sub(G.vB, G.netB), sub(G.vM, G.netM), ok(sw && sw.mode === 'trunk', 'SW1 Fa0/24 is not a static trunk (switchport mode trunk)'), ok(pc && r && pc.seg === r.seg, 'frames from VLAN ' + G.vA + ' do not reach R1 Gi0/0/2.' + G.vA)); } };

T.dhcp = { w: 3, infra: true, devs: ['R1'], topic: 'DHCP server',
  text: G => 'Make R1 the DHCP server for VLAN ' + G.vA + ' and VLAN ' + G.vB + ':\n  - pools named ' + G.nA + '-POOL and ' + G.nB + '-POOL\n  - exclude the first ten addresses (.1 - .10) of each subnet\n  - hand out the default gateway (R1 subinterface) and DNS server 8.8.8.8\nThen set PC1, PC2 and PC3 to get their addresses by DHCP (VPCS: ip dhcp).',
  sol: G => { const pool = (nm, n) => ['ip dhcp excluded-address ' + n + '.1 ' + n + '.10', 'ip dhcp pool ' + nm + '-POOL', 'network ' + n + '.0 ' + mask24, 'default-router ' + n + '.1', 'dns-server 8.8.8.8', 'exit'];
    return { R1: ['configure terminal'].concat(pool(G.nA, G.netA), pool(G.nB, G.netB), ['end', 'copy running-config startup-config']), PC1: ['ip dhcp'], PC2: ['ip dhcp'], PC3: ['ip dhcp'] }; },
  check: (W, G, st) => { const l = (pc, n) => { const x = st.lease[pc], c = W.devs[pc].c; return all(ok(c.dhcp, pc + ' does not use DHCP (ip dhcp)'), ok(x, pc + ' got no DHCP lease'), ok(x && I.inNet(x.ip, n + '.0', 24), pc + ' got ' + (x && x.ip) + ', not an address in ' + n + '.0/24'), ok(x && +x.ip.split('.')[3] > 10, pc + ' got an excluded address ' + (x && x.ip)), ok(x && x.gw === n + '.1', pc + ' got gateway ' + (x && x.gw) + ', not ' + n + '.1'), ok(x && x.dns && x.dns.includes('8.8.8.8'), pc + ' got no DNS server 8.8.8.8')); };
    const pools = Object.keys(W.devs.R1.c.pools).map(s => s.toUpperCase());
    return all(ok(pools.includes(G.nA + '-POOL') && pools.includes(G.nB + '-POOL'), 'R1 needs the pools ' + G.nA + '-POOL and ' + G.nB + '-POOL'), l('PC1', G.netA), l('PC2', G.netB), l('PC3', G.netA)); } };

T.svi = { w: 2, devs: ['SW1', 'SW2'], topic: 'Switch management (SVI, default gateway)',
  text: G => 'Configure remote management of the switches in VLAN ' + G.vM + ' (' + G.netM + '.0/24):\n  SW1 interface VLAN ' + G.vM + '  ' + G.netM + '.2/24\n  SW2 interface VLAN ' + G.vM + '  ' + G.netM + '.3/24\nThe switches must reach other subnets through R1 (' + G.netM + '.1).',
  sol: G => { const s = a => ['configure terminal', 'interface vlan ' + G.vM, 'ip address ' + G.netM + '.' + a + ' ' + mask24, 'no shutdown', 'exit', 'ip default-gateway ' + G.netM + '.1', 'end', 'copy running-config startup-config']; return { SW1: s(2), SW2: s(3) }; },
  check: (W, G, st) => { const sw = (s, a) => { const d = W.devs[s], f = d.c.ifs['Vlan' + G.vM]; return all(ok(f && f.ip && f.ip[0] === G.netM + '.' + a, s + ' interface Vlan' + G.vM + ' does not have ' + G.netM + '.' + a), ok(f && st.upOf(d, 'Vlan' + G.vM), s + ' Vlan' + G.vM + ' is not up'), ok(d.c.defGw === G.netM + '.1', s + ' default gateway is not ' + G.netM + '.1')); };
    return all(sw('SW1', 2), sw('SW2', 3), ok(I.send(W, W.devs.PC1, G.netM + '.3', {}, st).ok, 'PC1 cannot ping SW2 ' + G.netM + '.3 (default gateway or trunk)')); } };

T.default = { w: 1, infra: true, devs: ['R1'], topic: 'Static default route',
  text: () => 'On R1 configure a static default route to the ISP next hop 203.0.113.1.',
  sol: () => ({ R1: ['configure terminal', 'ip route 0.0.0.0 0.0.0.0 203.0.113.1', 'end', 'copy running-config startup-config'] }),
  check: (W, G, st) => { const r = (st.rt.R1 || []).find(x => x.net === 0 && x.len === 0); return ok(r && r.code === 'S*' && r.nh[0].ip === '203.0.113.1', 'R1 has no static default route via 203.0.113.1'); } };

T.ospf = { w: 4, infra: true, devs: ['R1', 'R2'], topic: 'Single-area OSPFv2',
  text: G => 'Configure OSPFv2 process ' + G.pid + ', area 0, between R1 and R2:\n  - router IDs: R1 1.1.1.1, R2 2.2.2.2\n  - advertise the R1-R2 link, the three VLAN subnets on R1 and the server LAN on R2\n  - the R1-R2 link is an OSPF point-to-point network (no DR/BDR election)\n  - do not send hellos on the LAN interfaces (R1 subinterfaces, R2 Gi0/0/1)\n  - R1 advertises its default route into OSPF',
  sol: G => ({ R1: ['configure terminal', 'interface g0/0/1', 'ip ospf network point-to-point', 'exit', 'router ospf ' + G.pid, 'router-id 1.1.1.1', 'network 10.0.12.0 0.0.0.3 area 0', 'network ' + G.netA + '.0 0.0.0.255 area 0', 'network ' + G.netB + '.0 0.0.0.255 area 0', 'network ' + G.netM + '.0 0.0.0.255 area 0', 'passive-interface g0/0/2.' + G.vA, 'passive-interface g0/0/2.' + G.vB, 'passive-interface g0/0/2.' + G.vM, 'default-information originate', 'end', 'copy running-config startup-config'],
    R2: ['configure terminal', 'interface g0/0/0', 'ip ospf network point-to-point', 'exit', 'router ospf ' + G.pid, 'router-id 2.2.2.2', 'network 10.0.12.0 0.0.0.3 area 0', 'network ' + G.lan + '.0 0.0.0.255 area 0', 'passive-interface g0/0/1', 'end', 'copy running-config startup-config'] }),
  check: (W, G, st) => { const P = n => st.ospf[n + '|' + G.pid]; const nb = (st.nbr.R2 || []).find(x => x.rid === '1.1.1.1');
    const has = (n, net) => (st.rt[n] || []).some(r => r.code[0] === 'O' && r.net === I.ip2n(net) && r.len === 24);
    const pas = (n, intf) => { const x = I.ospfIfs(st, W.devs[n]).find(i => i.n === intf); return ok(x && x.pas, n + ' ' + I.short(intf) + ' is not in OSPF or still sends hellos (passive-interface)'); };
    return all(ok(P('R1') && P('R1').rid === '1.1.1.1', 'R1 OSPF ' + G.pid + ' router ID is ' + (P('R1') ? P('R1').rid : 'not running') + ', not 1.1.1.1'), ok(P('R2') && P('R2').rid === '2.2.2.2', 'R2 OSPF ' + G.pid + ' router ID is ' + (P('R2') ? P('R2').rid : 'not running') + ', not 2.2.2.2'),
      ok(!(nb && nb.bad), 'the OSPF network types of R1 and R2 differ (point-to-point and broadcast): routes are not installed'), ok(nb && /^FULL/.test(nb.state), 'R1 and R2 are not FULL neighbors' + ((st.ospfWhy || []).length ? ' (' + st.ospfWhy[0].why + ')' : '')), ok(nb && nb.me.type === 'point-to-point' && nb.him.type === 'point-to-point', 'the R1-R2 link is not an OSPF point-to-point network on both sides'),
      ok(has('R2', G.netA + '.0') && has('R2', G.netB + '.0') && has('R2', G.netM + '.0'), 'R2 does not learn all three VLAN subnets by OSPF'), ok(has('R1', G.lan + '.0'), 'R1 does not learn ' + G.lan + '.0/24 by OSPF'),
      ok((st.rt.R2 || []).some(r => r.code === 'O*E2' && r.net === 0), 'R2 has no OSPF default route (O*E2)'), pas('R2', GI(1)), pas('R1', GI(2) + '.' + G.vA), pas('R1', GI(2) + '.' + G.vB)); } };

T.nat = { w: 3, devs: ['R1'], topic: 'NAT overload (PAT)',
  text: G => 'The ISP routes only 203.0.113.0/30 back to you. On R1 configure PAT so that hosts in VLAN ' + G.vA + ', VLAN ' + G.vB + ' and the server LAN ' + G.lan + '.0/24 reach the Internet (test: 8.8.8.8) using the address of Gi0/0/0. Use standard access list 1 to match the inside hosts.',
  sol: G => ({ R1: ['configure terminal', 'access-list 1 permit ' + G.netA + '.0 0.0.0.255', 'access-list 1 permit ' + G.netB + '.0 0.0.0.255', 'access-list 1 permit ' + G.lan + '.0 0.0.0.255', 'interface g0/0/2.' + G.vA, 'ip nat inside', 'interface g0/0/2.' + G.vB, 'ip nat inside', 'interface g0/0/1', 'ip nat inside', 'interface g0/0/0', 'ip nat outside', 'exit', 'ip nat inside source list 1 interface g0/0/0 overload', 'end', 'copy running-config startup-config'] }),
  check: (W, G, st) => { const c = W.devs.R1.c; const p = pc => { const r = I.send(W, W.devs[pc], '8.8.8.8', {}, st); return ok(r.ok, pc + ' cannot reach 8.8.8.8: ' + (r.why || '')); };
    return all(ok(c.nat.some(n => n.ovl && n.intf === GI(0)), 'R1 has no "ip nat inside source list ... interface Gi0/0/0 overload"'), ok(c.ifs[GI(0)].nat === 'outside', 'R1 Gi0/0/0 is not ip nat outside'), ok(c.acls['1'], 'access list 1 does not exist'), p('PC1'), p('PC2'), p('PC4')); } };

T.acl = { w: 3, devs: ['R2'], topic: 'Standard named ACL',
  text: G => 'Hosts in VLAN ' + G.vB + ' (' + G.netB + '.0/24) must not reach the server LAN ' + G.lan + '.0/24. All other traffic must keep working. Use a standard named ACL ' + G.acl + ' and apply it on the router closest to the destination, in the right direction.',
  sol: G => ({ R2: ['configure terminal', 'ip access-list standard ' + G.acl, 'deny ' + G.netB + '.0 0.0.0.255', 'permit any', 'exit', 'interface g0/0/1', 'ip access-group ' + G.acl + ' out', 'end', 'copy running-config startup-config'] }),
  check: (W, G, st) => { const c = W.devs.R2.c; const a = Object.keys(c.acls).find(k => k.toUpperCase() === G.acl); const pc4 = G.lan + '.10'; const s = (pc, dst) => I.send(W, W.devs[pc], dst, {}, st);
    return all(ok(a && c.acls[a].type === 'std', 'R2 has no standard named ACL ' + G.acl), ok(a && c.ifs[GI(1)].acl.out === a, G.acl + ' is not applied outbound on R2 Gi0/0/1 (closest to the destination)'), ok(st.lease.PC2 || W.devs.PC2.c.ip, 'PC2 has no IP address to test with'),
      ok(!s('PC2', pc4).ok, 'PC2 (VLAN ' + G.vB + ') can still reach PC4'), ok(s('PC1', pc4).ok, 'PC1 can no longer reach PC4: the ACL blocks too much'), ok(s('PC2', '10.0.12.2').ok, 'PC2 cannot reach R2 10.0.12.2: the ACL is in the wrong place')); } };

T.ssh = { w: 3, devs: ['R1'], topic: 'SSH and VTY access control',
  text: G => 'Configure secure remote access on R1:\n  - domain name ' + G.dom + ', RSA key of 2048 bits, SSH version 2 only\n  - local user ' + G.user + ' with privilege 15 and the hashed secret "' + G.upw + '"\n  - VTY lines 0 4 accept SSH only and authenticate against the local database\n  - only the management subnet ' + G.netM + '.0/24 may open VTY sessions (standard ACL 10)',
  sol: G => ({ R1: ['configure terminal', 'ip domain name ' + G.dom, 'crypto key generate rsa modulus 2048', 'ip ssh version 2', 'username ' + G.user + ' privilege 15 secret ' + G.upw, 'access-list 10 permit ' + G.netM + '.0 0.0.0.255', 'line vty 0 4', 'access-class 10 in', 'login local', 'transport input ssh', 'end', 'copy running-config startup-config'] }),
  check: (W, G) => { const R = W.devs.R1, c = R.c, v = c.lines.vty; const u = c.users[G.user];
    return all(ok(c.domain === G.dom, 'domain name is not ' + G.dom), ok(c.keys >= 2048, 'no RSA key of 2048 bits'), ok(c.sshVer === '2', 'SSH version 2 is not enforced'), ok(u && u.secret === G.upw && u.priv === 15, 'user ' + G.user + ' with privilege 15 and secret is missing'), ok(v.local, 'VTY lines do not use login local'), ok(v.transport === 'ssh', 'VTY lines accept ' + v.transport + ', not only SSH'),
      ok(v.acl && c.acls[v.acl], 'no access-class on the VTY lines'), ok(v.acl && I.aclCheck(R, v.acl, { src: G.netM + '.20' }).ok && !I.aclCheck(R, v.acl, { src: G.netA + '.20' }).ok, 'the VTY ACL does not allow only ' + G.netM + '.0/24')); } };

T.portsec = { w: 2, devs: ['SW1'], topic: 'Port security and unused ports',
  text: G => 'On SW1:\n  - Fa0/1 (PC1): enable port security, allow at most 2 MAC addresses, learn them dynamically into the running configuration (sticky), and on a violation drop the frames, log and count them without disabling the port\n  - shut down the unused ports Fa0/5 to Fa0/20',
  sol: () => ({ SW1: ['configure terminal', 'interface fa0/1', 'switchport port-security', 'switchport port-security maximum 2', 'switchport port-security mac-address sticky', 'switchport port-security violation restrict', 'exit', 'interface range fa0/5 - 20', 'shutdown', 'end', 'copy running-config startup-config'] }),
  check: W => { const c = W.devs.SW1.c, ps = c.ifs['FastEthernet0/1'].ps; const off = []; for (let i = 5; i <= 20; i++) if (!c.ifs['FastEthernet0/' + i].shut) off.push('Fa0/' + i);
    return all(ok(ps && !ps.off, 'port security is not enabled on Fa0/1'), ok(ps && ps.max === 2, 'maximum is not 2'), ok(ps && ps.sticky, 'sticky learning is off'), ok(ps && ps.viol === 'restrict', 'violation mode is ' + (ps ? ps.viol : '-') + ', not restrict'), ok(!off.length, 'unused ports still enabled: ' + off.slice(0, 4).join(', ') + (off.length > 4 ? '…' : ''))); } };

T.stp = { w: 2, devs: ['SW1', 'SW2'], topic: 'Rapid PVST+, root bridge, PortFast and BPDU Guard',
  text: G => 'Spanning tree on SW1 and SW2:\n  - run Rapid PVST+\n  - SW1 is the root bridge for VLANs ' + G.vA + ', ' + G.vB + ' and ' + G.vM + '; SW2 has priority 28672 for them (backup root)\n  - the ports to PC1, PC2 and PC3 go straight to forwarding and are disabled if they receive a BPDU',
  sol: G => { const vl = [G.vA, G.vB, G.vM].join(','); return { SW1: ['configure terminal', 'spanning-tree mode rapid-pvst', 'spanning-tree vlan ' + vl + ' root primary', 'interface range fa0/1 - 2', 'spanning-tree portfast', 'spanning-tree bpduguard enable', 'end', 'copy running-config startup-config'], SW2: ['configure terminal', 'spanning-tree mode rapid-pvst', 'spanning-tree vlan ' + vl + ' priority 28672', 'interface fa0/1', 'spanning-tree portfast', 'spanning-tree bpduguard enable', 'end', 'copy running-config startup-config'] }; },
  check: (W, G, st) => { const s1 = W.devs.SW1.c, s2 = W.devs.SW2.c; const edge = (c, n) => { const f = c.ifs['FastEthernet0/' + n]; return (f.pf || (c.pfDefault && f.sw.mode === 'access')) && (f.bg || (c.bgDefault && (f.pf || c.pfDefault))); };
    return all(ok(s1.stpMode === 'rapid-pvst' && s2.stpMode === 'rapid-pvst', 'both switches must run rapid-pvst'), ...[G.vA, G.vB, G.vM].map(v => ok(st.stpRoot[v] && st.stpRoot[v].dev === 'SW1', 'SW1 is not the root bridge for VLAN ' + v + (st.stpRoot[v] ? ' (root: ' + st.stpRoot[v].dev + ')' : ''))),
      ...[G.vA, G.vB, G.vM].map(v => ok(s2.stpPrio[v] === 28672, 'SW2 priority for VLAN ' + v + ' is not 28672')), ok(edge(s1, 1) && edge(s1, 2) && edge(s2, 1), 'PortFast + BPDU Guard missing on a PC port (SW1 Fa0/1, Fa0/2, SW2 Fa0/1)')); } };

T.ipv6 = { w: 3, devs: ['R1', 'R2'], topic: 'IPv6 addressing and static routing',
  text: G => 'Add IPv6 (PC4 already has 2001:db8:acad:' + G.l6 + '::10/64, gateway ::1):\n  - enable IPv6 routing on R1 and R2\n  R1 Gi0/0/1   2001:db8:acad:12::1/64\n  R2 Gi0/0/0   2001:db8:acad:12::2/64\n  R2 Gi0/0/1   2001:db8:acad:' + G.l6 + '::1/64\n  R1 Loopback0 2001:db8:acad:ff::1/64\n  - R1: static route to 2001:db8:acad:' + G.l6 + '::/64 via R2; R2: IPv6 default route via R1\nPC4 must reach 2001:db8:acad:ff::1.',
  sol: G => ({ R1: ['configure terminal', 'ipv6 unicast-routing', 'interface g0/0/1', 'ipv6 address 2001:db8:acad:12::1/64', 'interface loopback0', 'ipv6 address 2001:db8:acad:ff::1/64', 'exit', 'ipv6 route 2001:db8:acad:' + G.l6 + '::/64 2001:db8:acad:12::2', 'end', 'copy running-config startup-config'],
    R2: ['configure terminal', 'ipv6 unicast-routing', 'interface g0/0/0', 'ipv6 address 2001:db8:acad:12::2/64', 'interface g0/0/1', 'ipv6 address 2001:db8:acad:' + G.l6 + '::1/64', 'exit', 'ipv6 route ::/0 2001:db8:acad:12::1', 'end', 'copy running-config startup-config'] }),
  check: (W, G, st) => { const r = I.send6(W, W.devs.PC4, '2001:db8:acad:ff::1', st);
    return all(ok(W.devs.R1.c.v6Routing && W.devs.R2.c.v6Routing, 'ipv6 unicast-routing is missing on a router'), ok(W.devs.R2.c.routes6.some(x => x.pfx === '::/0'), 'R2 has no IPv6 default route'), ok(r.ok, 'PC4 cannot reach 2001:db8:acad:ff::1 (' + (r.why || '') + ')')); } };

T.ntp = { w: 1, devs: ['R1', 'R2'], topic: 'NTP and syslog',
  text: () => 'R1 and R2 take their time from the NTP server 198.51.100.10. R1 also sends its log messages to the syslog server 198.51.100.10.',
  sol: () => ({ R1: ['configure terminal', 'ntp server 198.51.100.10', 'logging host 198.51.100.10', 'end', 'copy running-config startup-config'], R2: ['configure terminal', 'ntp server 198.51.100.10', 'end', 'copy running-config startup-config'] }),
  check: (W, G, st) => all(ok(W.devs.R1.c.ntp.includes('198.51.100.10') && W.devs.R2.c.ntp.includes('198.51.100.10'), 'NTP server 198.51.100.10 is missing on a router'), ok(W.devs.R1.c.logHosts.includes('198.51.100.10'), 'R1 does not log to 198.51.100.10'), ok(I.send(W, W.devs.R1, '198.51.100.10', { proto: 'udp', dport: 123 }, st).ok, 'R1 cannot reach the NTP server')) };

T.cdp = { w: 1, devs: ['R1', 'R2'], topic: 'CDP and LLDP',
  text: () => 'R1 must not send CDP to the ISP (Gi0/0/0 only; keep CDP on the other links). Enable LLDP on R1 and R2.',
  sol: () => ({ R1: ['configure terminal', 'interface g0/0/0', 'no cdp enable', 'exit', 'lldp run', 'end', 'copy running-config startup-config'], R2: ['configure terminal', 'lldp run', 'end', 'copy running-config startup-config'] }),
  check: W => { const c = W.devs.R1.c; return all(ok(!c.ifs[GI(0)].cdp, 'CDP still runs on R1 Gi0/0/0'), ok(c.cdp && c.ifs[GI(1)].cdp, 'CDP was turned off on more than Gi0/0/0'), ok(c.lldp && W.devs.R2.c.lldp, 'LLDP is not enabled on R1 and R2')); } };

const ORDER = ['basic', 'ipv4', 'vlans', 'etherch', 'roas', 'dhcp', 'svi', 'default', 'ospf', 'nat', 'acl', 'ssh', 'portsec', 'stp', 'ipv6', 'ntp', 'cdp'];
const MUST = ['ipv4', 'vlans', 'roas', 'ospf'];
I.CCNA = { T, ORDER, MUST };
// the provider side and PC4 are ready when the exam starts
const ISP = ['configure terminal', 'hostname ISP', 'interface g0/0/0', 'description TO-CUSTOMER', 'ip address 203.0.113.1 255.255.255.252', 'no shutdown', 'interface loopback0', 'ip address 8.8.8.8 255.255.255.255', 'interface loopback1', 'ip address 198.51.100.10 255.255.255.255', 'end'];

I.buildCcna = plan => {
  plan = plan || {}; const vals = plan.vals || {}; const n0 = plan.n || (11 + Math.random() * 3 | 0);
  let ids = (plan.ids || []).filter(id => T[id]); for (const m of MUST) if (!ids.includes(m)) ids.push(m);
  const rest = shuffle(ORDER.filter(x => !ids.includes(x))); while (ids.length < n0 && rest.length) ids.push(rest.shift());
  ids = ORDER.filter(x => ids.includes(x));
  const G = I.ccnaValues(vals); const W = I.world();
  I.apply(W, 'ISP', ISP); I.save(W.devs.ISP);
  I.apply(W, 'PC4', ['ip ' + G.lan + '.10/24 ' + G.lan + '.1', 'ip 2001:db8:acad:' + G.l6 + '::10/64 2001:db8:acad:' + G.l6 + '::1']);
  // what is not your task is built for you; the order matters (addresses before routing)
  for (const id of ORDER) { if (ids.includes(id)) continue; const t = T[id]; const cfg = t.infra ? t.sol(G) : t.base ? t.base(G) : null; if (!cfg) continue; for (const [d, l] of Object.entries(cfg)) I.apply(W, d, l.filter(x => !/^copy /.test(x))); }
  for (const d of Object.values(W.devs)) if (d.kind !== 'pc') { I.save(d); d.rt.log = []; d.rt.logBuf = []; }
  const wsum = ids.reduce((s, id) => s + T[id].w, 0); let left = 100; const tasks = [];
  ids.forEach((id, i) => { const pts = i === ids.length - 1 ? left : Math.round(T[id].w * 100 / wsum); left -= pts; tasks.push({ id, node: T[id].devs.join(', '), pts, text: T[id].text(G) }); });
  return { exam: 'ccna', W, G, tasks, intro: plan.intro || '', pass: 80, total: 100, minutes: 120 };
};
// grade on a copy after every router and switch reloads, so only the saved configuration counts
I.gradeCcna = L => {
  const W = I.cloneW(L.W); const unsaved = new Set();
  for (const d of Object.values(W.devs)) if (d.kind !== 'pc' && d.name !== 'ISP') { if (JSON.stringify(d.c) !== JSON.stringify(d.s)) unsaved.add(d.name); I.reloadDev(d); }
  W.ver++; const st = I.state(W);
  const res = L.tasks.map(t => { const tp = T[t.id]; let r; try { r = tp.check(W, L.G, st); } catch (e) { r = [false, 'check error: ' + e.message]; }
    let why = r[1]; const lost = tp.devs.filter(d => unsaved.has(d)); if (!r[0] && lost.length) why += ' — note: the running-config of ' + lost.join(', ') + ' was not saved before the reload (copy running-config startup-config)';
    return { id: t.id, pts: t.pts, ok: r[0], why, topic: tp.topic, sol: I.solText(tp.sol(L.G)) }; });
  const score = res.reduce((s, r) => s + (r.ok ? r.pts : 0), 0); return { res, score, pass: score >= L.pass };
};
I.solText = cfg => Object.entries(cfg).flatMap(([d, l]) => ['! ' + d, ...l, '']).slice(0, -1);
I.ccnaEnv = G => `R1  Gi0/0/0  203.0.113.2/30  -> ISP .1
R1  Gi0/0/1  10.0.12.1/30    -> R2
R1  Gi0/0/2  subinterfaces   -> SW1 Fa0/24
R2  Gi0/0/0  10.0.12.2/30
R2  Gi0/0/1  ${G.lan}.1/24  -> PC4 .10
SW1 Gi0/1-2  <-> SW2 Gi0/1-2 (EtherChannel)
SW1 Fa0/1 PC1 · SW1 Fa0/2 PC2 · SW2 Fa0/1 PC3
VLAN ${G.vA}  ${G.nA}  ${G.netA}.0/24
VLAN ${G.vB}  ${G.nB}  ${G.netB}.0/24
VLAN ${G.vM}  ${G.nM}  ${G.netM}.0/24
Internet test: 8.8.8.8
NTP / syslog: 198.51.100.10 (ISP, no access)`;
I.ccnaCatalog = () => ORDER.map(id => ({ id, topic: T[id].topic }));
})();
