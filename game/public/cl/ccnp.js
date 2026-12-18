/* NetOps Cert Lab: CCNP Enterprise (ENCOR 350-401 / ENARSI 300-410) lab on the IOS simulator.
   HQ campus (two L3 distribution switches, multi-area OSPF), an Internet edge router dual-homed to two ISPs with BGP,
   a branch reached over a GRE tunnel with EIGRP, a management VRF and IP SLA failover.
   Tasks follow the public exam topics; they are original practice tasks, not exam content.
   Grading reloads every device except the ISPs, so only the saved configuration counts. */
(function () {
'use strict';
const I = window.IOS; if (!I || !I.bgpRun) return;
const pick = a => a[Math.random() * a.length | 0];
const shuffle = a => a.map(x => [Math.random(), x]).sort((p, q) => p[0] - q[0]).map(x => x[1]);
const ok = (c, why) => c ? [true, ''] : [false, why];
const all = (...l) => { for (const x of l) if (!x[0]) return x; return [true, '']; };
const GI = n => 'GigabitEthernet0/0/' + n, SG = n => 'GigabitEthernet1/0/' + n;
const M30 = '255.255.255.252', M24 = '255.255.255.0', M32 = '255.255.255.255';

/* ---------- world ---------- */
const RP = [0, 1, 2, 3].map(GI);
const SP = [...Array.from({ length: 24 }, (_, i) => SG(i + 1)), 'Vlan1'];
const DEVS = [['ISP1', 'router'], ['ISP2', 'router'], ['R1', 'router'], ['R2', 'router'], ['BR', 'router'], ['DSW1', 'switch'], ['DSW2', 'switch'], ['PC1', 'pc'], ['PC2', 'pc'], ['PC3', 'pc'], ['MGMT', 'pc']];
const LINKS = [['R1', GI(0), 'R2', GI(0)], ['R1', GI(1), 'DSW1', SG(1)], ['R1', GI(2), 'DSW2', SG(1)], ['R1', GI(3), 'MGMT', 'eth0'],
  ['DSW1', SG(2), 'DSW2', SG(2)], ['DSW1', SG(3), 'DSW2', SG(3)], ['DSW1', SG(10), 'PC1', 'eth0'], ['DSW2', SG(10), 'PC2', 'eth0'],
  ['R2', GI(1), 'ISP1', GI(0)], ['R2', GI(2), 'ISP2', GI(0)], ['BR', GI(1), 'ISP1', GI(1)], ['BR', GI(2), 'ISP2', GI(1)], ['ISP1', GI(2), 'ISP2', GI(2)], ['BR', GI(0), 'PC3', 'eth0']];
const attach = W => { for (const d of Object.values(W.devs)) Object.defineProperty(d, 'W', { value: W, enumerable: false, configurable: true }); return W; };
I.ccnpWorld = () => { const W = { devs: {}, links: LINKS.map(l => l.slice()), ver: 1 }; let k = 0x30;
  for (const [n, kind] of DEVS) W.devs[n] = I.make(n, kind, { ports: kind === 'router' ? RP : kind === 'switch' ? SP : undefined, model: kind === 'switch' ? 'C9300-24T' : kind === 'router' ? 'ISR4331' : undefined, mac: (kind === 'pc' ? '0050.7966.6a' : kind === 'router' ? '00a3.8e1c.5c' : '0c2f.9a41.8d') + (k++).toString(16).padStart(2, '0') });
  return attach(W); };

/* ---------- values ---------- */
const V = { vlan: v => /^\d{1,3}$/.test(v) && +v >= 2 && +v <= 254, name: /^[A-Za-z][A-Za-z0-9_-]{2,15}$/, key: /^[A-Za-z0-9!@#%^*_+=-]{6,16}$/, asn: v => /^\d{5}$/.test(v) && +v >= 64512 && +v <= 65534 && ![65001, 65002].includes(+v), num: v => /^\d{1,4}$/.test(v) && +v >= 1 && +v <= 9999 };
const vok = (r, v) => v != null && (typeof r === 'function' ? r(String(v)) : r.test(String(v)));
const take = (vals, k, rule, def) => vok(rule, vals[k]) ? String(vals[k]) : def;
const KEY = () => pick(['Ospf', 'Lab', 'Net', 'Core', 'Edge', 'Wan']) + pick(['#', '@', '!', '_']) + (100 + Math.random() * 899 | 0);
I.ccnpValues = vals => { const v = id => vals[id] || {};
  const used = new Set(); const vid = w => { let x = w && vok(V.vlan, w) && !used.has(+w) ? +w : 0; while (!x || used.has(x)) x = pick([10, 20, 30, 40, 50, 60, 70, 80, 90, 110, 120, 130, 140, 150]); used.add(x); return x; };
  const vA = vid(v('hsrp').va), vB = vid(v('hsrp').vb);
  const G = { vA, vB, nA: pick(['USERS', 'STAFF', 'SALES', 'ENG']), nB: pick(['VOICE', 'LAB', 'FINANCE', 'DEV']),
    as: +take(v('ebgp'), 'as', V.asn, String(pick([65100, 65200, 64600, 64800, 65010]))), pid: +take(v('ospf'), 'pid', V.num, String(pick([1, 10, 100, 7, 42]))),
    eas: +take(v('eigrp'), 'as', V.num, String(pick([100, 200, 90, 300, 55]))), eNamed: Math.random() < 0.5, eName: take(v('eigrp'), 'name', V.name, pick(['BRANCH', 'WAN', 'CORP', 'ENTERPRISE'])).toUpperCase(),
    okey: take(v('ospfauth'), 'key', V.key, KEY()), okid: 1 + (Math.random() * 9 | 0), kc: take(v('eigrpsec'), 'chain', V.name, pick(['EIGRP-KEYS', 'WAN-KEYS', 'KC-TUN'])).toUpperCase(), ekey: take(v('eigrpsec'), 'key', V.key, KEY()),
    hkey: take(v('hsrp'), 'key', V.key, KEY()), bpw: take(v('ebgp'), 'pw', V.key, KEY()), tag: +take(v('redis'), 'tag', V.num, String(pick([100, 200, 300, 777]))),
    vrf: take(v('vrf'), 'name', V.name, pick(['MGMT', 'OOB', 'ADMIN', 'NOC'])).toUpperCase(), sla: 1 + (Math.random() * 20 | 0), trk: 1 + (Math.random() * 20 | 0), freq: pick([5, 10, 15]),
    region: take(v('mst'), 'region', V.name, pick(['CAMPUS', 'HQ', 'CORE', 'REGION1'])).toUpperCase(), rev: 1 + (Math.random() * 9 | 0),
    pl: pick(['ONLY-OURS', 'NO-TRANSIT', 'OUR-PREFIX']), rmIn: pick(['ISP2-IN', 'PREFER-ISP2', 'LP-ISP2']), rmOut: pick(['ISP1-OUT', 'PREPEND-ISP1', 'AS-PREPEND']), pbr: pick(['PBR-' + 'B', 'POLICY-B', 'VLAN-B-PBR']),
    snGrp: pick(['NETOPS', 'NMS', 'MONITOR']), snUser: pick(['nms', 'zabbix', 'prtg', 'librenms']), snAuth: KEY() + 'a', snPriv: KEY() + 'p', admin: pick(['netadmin', 'ops', 'noc']), apw: KEY() };
  if (G.nA === G.nB) G.nB += '2';
  G.netA = '10.10.' + vA; G.netB = '10.10.' + vB; G.rd = G.as + ':' + (10 + Math.random() * 80 | 0); G.trk2 = G.trk === 20 ? 19 : G.trk + 1;
  return G; };

/* ---------- the starting network (always built) ---------- */
const BASE = G => ({
  ISP1: ['configure terminal', 'hostname ISP1', 'interface g0/0/0', 'ip address 100.64.1.1 ' + M30, 'no shutdown', 'interface g0/0/1', 'ip address 100.64.3.1 ' + M30, 'no shutdown', 'interface g0/0/2', 'ip address 100.64.12.1 ' + M30, 'no shutdown',
    'interface loopback0', 'ip address 8.8.8.8 ' + M24, 'interface loopback1', 'ip address 1.1.1.1 ' + M32,
    'router bgp 65001', 'bgp router-id 1.1.1.1', 'neighbor 100.64.1.2 remote-as ' + G.as, 'neighbor 100.64.1.2 password ' + G.bpw, 'neighbor 100.64.1.2 default-originate', 'neighbor 100.64.12.2 remote-as 65002', 'network 8.8.8.0 mask ' + M24, 'network 1.1.1.1 mask ' + M32, 'redistribute connected'],
  ISP2: ['configure terminal', 'hostname ISP2', 'interface g0/0/0', 'ip address 100.64.2.1 ' + M30, 'no shutdown', 'interface g0/0/1', 'ip address 100.64.4.1 ' + M30, 'no shutdown', 'interface g0/0/2', 'ip address 100.64.12.2 ' + M30, 'no shutdown',
    'interface loopback0', 'ip address 9.9.9.9 ' + M24, 'router bgp 65002', 'bgp router-id 9.9.9.9', 'neighbor 100.64.2.2 remote-as ' + G.as, 'neighbor 100.64.2.2 default-originate', 'neighbor 100.64.12.1 remote-as 65001', 'network 9.9.9.0 mask ' + M24, 'redistribute connected'],
  R1: ['configure terminal', 'hostname R1', 'interface g0/0/0', 'description TO-R2', 'ip address 10.0.12.1 ' + M30, 'no shutdown', 'interface g0/0/1', 'description TO-DSW1', 'ip address 10.10.1.1 ' + M30, 'no shutdown', 'interface g0/0/2', 'description TO-DSW2', 'ip address 10.10.2.1 ' + M30, 'no shutdown', 'interface loopback0', 'ip address 10.0.0.1 ' + M32],
  R2: ['configure terminal', 'hostname R2', 'interface g0/0/0', 'description TO-R1', 'ip address 10.0.12.2 ' + M30, 'ip nat inside', 'no shutdown', 'interface g0/0/1', 'description TO-ISP1', 'ip address 100.64.1.2 ' + M30, 'ip nat outside', 'no shutdown', 'interface g0/0/2', 'description TO-ISP2', 'ip address 100.64.2.2 ' + M30, 'ip nat outside', 'no shutdown',
    'interface loopback0', 'ip address 10.0.0.2 ' + M32, 'interface loopback1', 'description PUBLIC-SERVICES', 'ip address 203.0.113.1 ' + M24,
    'ip access-list standard NAT-SRC', 'permit 10.0.0.0 0.255.255.255', 'route-map NAT-ISP1 permit 10', 'match ip address NAT-SRC', 'match interface g0/0/1', 'route-map NAT-ISP2 permit 10', 'match ip address NAT-SRC', 'match interface g0/0/2',
    'ip nat inside source route-map NAT-ISP1 interface g0/0/1 overload', 'ip nat inside source route-map NAT-ISP2 interface g0/0/2 overload', 'ip route 100.64.3.0 ' + M30 + ' 100.64.1.1 name BR-UNDERLAY'],
  BR: ['configure terminal', 'hostname BR', 'interface g0/0/0', 'description BRANCH-LAN', 'ip address 10.20.0.1 ' + M24, 'ip nat inside', 'no shutdown', 'interface g0/0/1', 'description TO-ISP1', 'ip address 100.64.3.2 ' + M30, 'ip nat outside', 'no shutdown', 'interface g0/0/2', 'description TO-ISP2', 'ip address 100.64.4.2 ' + M30, 'ip nat outside', 'no shutdown',
    'interface loopback1', 'ip address 10.20.1.1 ' + M24, 'interface loopback2', 'ip address 10.20.2.1 ' + M24, 'interface loopback3', 'ip address 10.20.3.1 ' + M24,
    'ip access-list standard NAT-SRC', 'permit 10.20.0.0 0.0.255.255', 'route-map NAT-ISP1 permit 10', 'match ip address NAT-SRC', 'match interface g0/0/1', 'route-map NAT-ISP2 permit 10', 'match ip address NAT-SRC', 'match interface g0/0/2',
    'ip nat inside source route-map NAT-ISP1 interface g0/0/1 overload', 'ip nat inside source route-map NAT-ISP2 interface g0/0/2 overload', 'ip route 100.64.1.0 ' + M30 + ' 100.64.3.1 name HQ-UNDERLAY'],
  DSW1: dsw(G, 1), DSW2: dsw(G, 2),
  PC1: ['ip ' + G.netA + '.10/24 ' + G.netA + '.1'], PC2: ['ip ' + G.netB + '.10/24 ' + G.netB + '.1'], PC3: ['ip 10.20.0.10/24 10.20.0.1'], MGMT: ['ip 10.100.1.10/24 10.100.1.1'] });
function dsw(G, n) { return ['configure terminal', 'hostname DSW' + n, 'ip routing', 'vlan ' + G.vA, 'name ' + G.nA, 'vlan ' + G.vB, 'name ' + G.nB, 'exit',
  'interface range g1/0/2 - 3', 'switchport trunk encapsulation dot1q', 'switchport mode trunk', 'switchport trunk allowed vlan ' + G.vA + ',' + G.vB, 'channel-group 1 mode active', 'exit',
  'interface port-channel1', 'switchport trunk encapsulation dot1q', 'switchport mode trunk', 'switchport trunk allowed vlan ' + G.vA + ',' + G.vB,
  'interface g1/0/10', 'switchport mode access', 'switchport access vlan ' + (n === 1 ? G.vA : G.vB), 'spanning-tree portfast',
  'interface g1/0/1', 'no switchport', 'ip address 10.10.' + n + '.2 ' + M30, 'no shutdown', 'interface loopback0', 'ip address 10.10.255.' + n + ' ' + M32,
  'interface vlan' + G.vA, 'ip address ' + G.netA + '.' + (n + 1) + ' ' + M24, 'no shutdown', 'interface vlan' + G.vB, 'ip address ' + G.netB + '.' + (n + 1) + ' ' + M24, 'no shutdown']; }

/* ---------- check helpers ---------- */
const P = (s, len) => { const [a, l] = s.split('/'); return { net: I.ip2n(a), len: +(l || len) }; };
const route = (st, dev, pfx) => { const p = P(pfx); return (st.rt[dev] || []).find(r => r.net === p.net && r.len === p.len); };
const routeTo = (st, dev, ip) => I.lpm(st.rt[dev] || [], ip);
const send = (W, st, from, ip, o) => I.send(W, W.devs[from], ip, o || {}, st);
const cfgOf = (W, d) => I.runCfg(W.devs[d]);
const nbr = (st, a, b) => (st.nbr[a] || []).find(n => n.him.d.name === b);
const enbr = (st, a, b) => (((st.eigrp || {}).procs) || []).some(p => p.d.name === a && p.nbr.some(n => n.q.d.name === b));
const sess = (st, a, ip) => (((st.bgp || {})[a] || {}).sess || {})[ip] || { state: 'not configured' };
const best = (st, a, pfx) => (((st.bgp || {})[a] || {}).best || {})[P(pfx).net + '/' + P(pfx).len];
const tweak = (W, dev, lines) => { const W2 = I.cloneW(W); I.apply(W2, dev, lines); W2.ver++; return W2; };
const whyO = (st, a, b) => { const w = (st.ospfWhy || []).find(x => (x.a === a && x.b === b) || (x.a === b && x.b === a)); return w ? ' (' + w.why + ')' : ''; };
const whyE = (st, a, b) => { const w = ((st.eigrp || {}).why || []).find(x => (x.a === a && x.b === b) || (x.a === b && x.b === a)); return w ? ' (' + w.why + ')' : ''; };
const eIf = (G, n) => G.eNamed ? ['af-interface ' + n] : null;

/* ---------- tasks ---------- */
const T = {};
T.ospf = { w: 4, infra: true, devs: ['R1', 'R2', 'DSW1', 'DSW2'], topic: 'Multi-area OSPFv2',
  text: G => 'Configure OSPF process ' + G.pid + ':\n  Area 0:  R1–R2 link (10.0.12.0/30) and the loopbacks 10.0.0.1 (R1) and 10.0.0.2 (R2)\n  Area 10: R1–DSW1 (10.10.1.0/30), R1–DSW2 (10.10.2.0/30), the DSW loopbacks and both VLAN SVIs\nRouter IDs: R1 10.0.0.1, R2 10.0.0.2, DSW1 10.10.255.1, DSW2 10.10.255.2.\nThe R1–R2 link must run as point-to-point (no DR/BDR election). The SVIs must not form adjacencies.\nR2 advertises a default route into OSPF only when it has one (learned from the ISPs).',
  sol: G => ({ R1: ['configure terminal', 'router ospf ' + G.pid, 'router-id 10.0.0.1', 'network 10.0.12.0 0.0.0.3 area 0', 'network 10.0.0.1 0.0.0.0 area 0', 'network 10.10.1.0 0.0.0.3 area 10', 'network 10.10.2.0 0.0.0.3 area 10', 'interface g0/0/0', 'ip ospf network point-to-point', 'end', 'copy running-config startup-config'],
    R2: ['configure terminal', 'router ospf ' + G.pid, 'router-id 10.0.0.2', 'network 10.0.12.0 0.0.0.3 area 0', 'network 10.0.0.2 0.0.0.0 area 0', 'default-information originate', 'interface g0/0/0', 'ip ospf network point-to-point', 'end', 'copy running-config startup-config'],
    DSW1: ['configure terminal', 'router ospf ' + G.pid, 'router-id 10.10.255.1', 'network 10.10.0.0 0.0.255.255 area 10', 'passive-interface vlan' + G.vA, 'passive-interface vlan' + G.vB, 'end', 'copy running-config startup-config'],
    DSW2: ['configure terminal', 'router ospf ' + G.pid, 'router-id 10.10.255.2', 'network 10.10.0.0 0.0.255.255 area 10', 'passive-interface vlan' + G.vA, 'passive-interface vlan' + G.vB, 'end', 'copy running-config startup-config'] }),
  check: (W, G, st) => { const r = n => W.devs[n].rt.rid[G.pid];
    return all(ok(nbr(st, 'R1', 'R2'), 'R1 has no OSPF neighbor R2' + whyO(st, 'R1', 'R2')), ok(nbr(st, 'R1', 'DSW1'), 'R1 has no OSPF neighbor DSW1' + whyO(st, 'R1', 'DSW1')), ok(nbr(st, 'R1', 'DSW2'), 'R1 has no OSPF neighbor DSW2' + whyO(st, 'R1', 'DSW2')),
      ok(Object.keys(W.devs.R1.c.ospf).includes(String(G.pid)) && Object.keys(W.devs.DSW1.c.ospf).includes(String(G.pid)), 'OSPF process ' + G.pid + ' is not used'),
      ok(r('R1') === '10.0.0.1' && r('R2') === '10.0.0.2' && r('DSW1') === '10.10.255.1' && r('DSW2') === '10.10.255.2', 'router IDs are not as required (R1 ' + r('R1') + ', R2 ' + r('R2') + ', DSW1 ' + r('DSW1') + ', DSW2 ' + r('DSW2') + ')'),
      ok(/FULL\/  -/.test((nbr(st, 'R1', 'R2') || {}).state || ''), 'R1–R2 is not point-to-point (state ' + ((nbr(st, 'R1', 'R2') || {}).state) + ')'),
      ok(!nbr(st, 'DSW1', 'DSW2'), 'DSW1 and DSW2 form an adjacency over the SVIs (make them passive)'),
      ok(nbr(st, 'R1', 'DSW1') && nbr(st, 'R1', 'R2') && nbr(st, 'R1', 'DSW1').me.area === 10 && nbr(st, 'R1', 'R2').me.area === 0, 'the links are not in the required areas'),
      ok(routeTo(st, 'R2', G.netA + '.10') && /^O/.test(routeTo(st, 'R2', G.netA + '.10').code), 'R2 has no OSPF route to VLAN ' + G.vA),
      ok(Object.values(W.devs.R2.c.ospf).some(o => o.dio === 'yes'), 'R2 does not originate the default route (default-information originate)')); } };
T.ospfauth = { w: 2, devs: ['R1', 'R2'], topic: 'OSPF MD5 authentication',
  text: G => 'Protect the area 0 adjacency between R1 and R2 with OSPF MD5 authentication on the link interfaces:\n  key ID ' + G.okid + ', key "' + G.okey + '"\nThe adjacency must stay FULL.',
  sol: G => ({ R1: ['configure terminal', 'interface g0/0/0', 'ip ospf authentication message-digest', 'ip ospf message-digest-key ' + G.okid + ' md5 ' + G.okey, 'end', 'copy running-config startup-config'],
    R2: ['configure terminal', 'interface g0/0/0', 'ip ospf authentication message-digest', 'ip ospf message-digest-key ' + G.okid + ' md5 ' + G.okey, 'end', 'copy running-config startup-config'] }),
  check: (W, G, st) => { const a = (d) => { const e = I.ep(st, W.devs[d], GI(0)); const P0 = e && I.ospfIfs(st, W.devs[d]).find(x => x.n === GI(0)); return P0 ? I.ospfAuth(P0) : { t: 'null' }; };
    const x = a('R1'), y = a('R2'); return all(ok(x.t === 'md5' && y.t === 'md5', 'MD5 authentication is not enabled on both ends (R1 ' + x.t + ', R2 ' + y.t + ')'), ok(x.md5 && x.md5.id === G.okid && x.md5.key === G.okey && y.md5 && y.md5.id === G.okid && y.md5.key === G.okey, 'the key ID or key is not ' + G.okid + ' / ' + G.okey), ok(nbr(st, 'R1', 'R2'), 'R1–R2 adjacency is down' + whyO(st, 'R1', 'R2'))); } };
T.stub = { w: 2, devs: ['R1', 'DSW1', 'DSW2'], topic: 'OSPF totally stubby area',
  text: () => 'Make area 10 a totally stubby area. DSW1 and DSW2 must keep only intra-area routes plus a single default route from R1;\nthe campus hosts must still reach R2 (10.0.0.2).',
  sol: () => ({ R1: ['configure terminal', 'router ospf ' + '%PID%', 'area 10 stub no-summary', 'end', 'copy running-config startup-config'], DSW1: ['configure terminal', 'router ospf %PID%', 'area 10 stub', 'end', 'copy running-config startup-config'], DSW2: ['configure terminal', 'router ospf %PID%', 'area 10 stub', 'end', 'copy running-config startup-config'] }),
  check: (W, G, st) => { const t = st.rt.DSW1 || []; return all(ok(nbr(st, 'R1', 'DSW1') && nbr(st, 'R1', 'DSW2'), 'R1 lost its area 10 neighbors' + whyO(st, 'R1', 'DSW1') + whyO(st, 'R1', 'DSW2')),
    ok(t.some(r => r.code === 'O*IA' && r.len === 0), 'DSW1 has no O*IA default route'), ok(!t.some(r => (r.code === 'O IA' && r.len > 0) || /E2|N2/.test(r.code)), 'DSW1 still has inter-area or external routes (use no-summary on R1)'),
    ok(send(W, st, 'PC1', '10.0.0.2').ok, 'PC1 cannot reach 10.0.0.2')); } };
T.range = { w: 2, devs: ['R1'], topic: 'OSPF inter-area summarization',
  text: () => 'On the ABR, summarize area 10 into area 0 as 10.10.0.0/16. R2 must see only the summary, not the /24 and /30 networks.',
  sol: () => ({ R1: ['configure terminal', 'router ospf %PID%', 'area 10 range 10.10.0.0 255.255.0.0', 'end', 'copy running-config startup-config'] }),
  check: (W, G, st) => all(ok(route(st, 'R2', '10.10.0.0/16') && /^O IA/.test(route(st, 'R2', '10.10.0.0/16').code), 'R2 has no O IA 10.10.0.0/16'), ok(!route(st, 'R2', G.netA + '.0/24') && !route(st, 'R2', '10.10.1.0/30'), 'R2 still has area 10 component routes')) };
T.hsrp = { w: 4, devs: ['DSW1', 'DSW2'], topic: 'HSRPv2 with object tracking',
  text: G => 'Configure HSRP version 2 on the SVIs (group number = VLAN ID, virtual IP .1 in each VLAN):\n  VLAN ' + G.vA + ': DSW1 active (priority 110), DSW2 standby\n  VLAN ' + G.vB + ': DSW2 active (priority 110), DSW1 standby\nBoth switches preempt in both groups. Use MD5 authentication with key-string "' + G.hkey + '".\nOn each switch track the uplink Gi1/0/1 line protocol with track object ' + G.trk + ' and lower the priority by 20 in the group it is active for, so the peer takes over when the uplink fails.',
  sol: G => { const s = (n) => { const act = n === 1 ? G.vA : G.vB, sb = n === 1 ? G.vB : G.vA; return ['configure terminal', 'track ' + G.trk + ' interface g1/0/1 line-protocol', 'exit',
      'interface vlan' + act, 'standby version 2', 'standby ' + act + ' ip ' + (act === G.vA ? G.netA : G.netB) + '.1', 'standby ' + act + ' priority 110', 'standby ' + act + ' preempt', 'standby ' + act + ' authentication md5 key-string ' + G.hkey, 'standby ' + act + ' track ' + G.trk + ' decrement 20',
      'interface vlan' + sb, 'standby version 2', 'standby ' + sb + ' ip ' + (sb === G.vA ? G.netA : G.netB) + '.1', 'standby ' + sb + ' preempt', 'standby ' + sb + ' authentication md5 key-string ' + G.hkey, 'end', 'copy running-config startup-config']; };
    return { DSW1: s(1), DSW2: s(2) }; },
  base: G => ({ DSW1: ['configure terminal', 'interface vlan' + G.vA, 'standby ' + G.vA + ' ip ' + G.netA + '.1', 'interface vlan' + G.vB, 'standby ' + G.vB + ' ip ' + G.netB + '.1'], DSW2: ['configure terminal', 'interface vlan' + G.vA, 'standby ' + G.vA + ' ip ' + G.netA + '.1', 'interface vlan' + G.vB, 'standby ' + G.vB + ' ip ' + G.netB + '.1'] }),
  check: (W, G, st) => { const grp = (s, v) => Object.values(s.hsrp).find(l => l[0] && l[0].g == v && l.length === 2 && l.some(x => x.e.d.name === 'DSW1') && l.some(x => x.e.d.name === 'DSW2'));
    const act = (s, v) => { const l = grp(s, v); return l ? l.find(x => x.state === 'Active').e.d.name : null; };
    const f = (d, v) => (W.devs[d].c.ifs['Vlan' + v] || {}); const h = (d, v) => (f(d, v).hsrp || {})[v] || {};
    const r = all(ok(grp(st, G.vA) && grp(st, G.vB), 'the switches do not form one HSRP group per VLAN (check group numbers, VIP and authentication)'), ok(['DSW1', 'DSW2'].every(d => f(d, G.vA).hsrpv === 2 && f(d, G.vB).hsrpv === 2), 'HSRP version 2 is not set on every SVI'),
      ok(['DSW1', 'DSW2'].every(d => [G.vA, G.vB].every(v => h(d, v).ip === (v === G.vA ? G.netA : G.netB) + '.1' && h(d, v).pre && h(d, v).auth === 'md5:' + G.hkey)), 'VIP .1, preempt and MD5 key-string are required in both groups on both switches'),
      ok(act(st, G.vA) === 'DSW1', 'DSW1 is not active for VLAN ' + G.vA), ok(act(st, G.vB) === 'DSW2', 'DSW2 is not active for VLAN ' + G.vB), ok(send(W, st, 'PC1', '10.10.1.1').ok, 'PC1 cannot reach R1 through the virtual gateway'));
    if (!r[0]) return r;
    const W2 = tweak(W, 'R1', ['configure terminal', 'interface g0/0/1', 'shutdown']); const s2 = I.state(W2);
    const W3 = tweak(W, 'R1', ['configure terminal', 'interface g0/0/2', 'shutdown']); const s3 = I.state(W3);
    return all(ok(act(s2, G.vA) === 'DSW2', 'when the DSW1 uplink fails, DSW2 does not take over VLAN ' + G.vA + ' (tracking/decrement/preempt)'), ok(act(s3, G.vB) === 'DSW1', 'when the DSW2 uplink fails, DSW1 does not take over VLAN ' + G.vB)); } };
T.mst = { w: 2, devs: ['DSW1', 'DSW2'], topic: 'MST (802.1s)',
  text: G => 'Run MST on both distribution switches: region "' + G.region + '", revision ' + G.rev + ', instance 1 = VLAN ' + G.vA + ', instance 2 = VLAN ' + G.vB + '.\nDSW1 must be the root bridge of instance 1 (root primary) and DSW2 of instance 2, matching the HSRP active gateways.',
  sol: G => { const s = n => ['configure terminal', 'spanning-tree mode mst', 'spanning-tree mst configuration', 'name ' + G.region, 'revision ' + G.rev, 'instance 1 vlan ' + G.vA, 'instance 2 vlan ' + G.vB, 'exit', 'spanning-tree mst ' + n + ' root primary', 'spanning-tree mst ' + (3 - n) + ' root secondary', 'end', 'copy running-config startup-config']; return { DSW1: s(1), DSW2: s(2) }; },
  check: (W, G, st) => { const a = W.devs.DSW1.c, b = W.devs.DSW2.c; if (a.stpMode !== 'mst' || b.stpMode !== 'mst') return [false, 'spanning-tree mode mst is not set on both switches']; const m = a.mst || {};
    const R = I.mstRoots(W); const root = k => (R.roots[R.region(W.devs.DSW1) + '#' + k] || {}).dev;
    return all(ok(m.name === G.region && m.rev === G.rev && JSON.stringify(m.inst[1]) === JSON.stringify([G.vA]) && JSON.stringify(m.inst[2]) === JSON.stringify([G.vB]), 'DSW1 region name/revision/instance mapping is not as required'), ok(R.regions === 1, 'DSW1 and DSW2 are in different MST regions (name, revision and mapping must match)'), ok(root(1) === 'DSW1', 'DSW1 is not the root of MST1'), ok(root(2) === 'DSW2', 'DSW2 is not the root of MST2')); } };
T.gre = { w: 3, infra: true, devs: ['R2', 'BR'], topic: 'GRE tunnel over the Internet',
  text: () => 'Build a point-to-point GRE tunnel between R2 and BR across ISP1:\n  R2 Tunnel0 172.31.0.1/30, source Gi0/0/1 (100.64.1.2), destination 100.64.3.2\n  BR Tunnel0 172.31.0.2/30, source Gi0/0/1 (100.64.3.2), destination 100.64.1.2\nSet ip mtu 1400 and ip tcp adjust-mss 1360 on both tunnel interfaces.',
  sol: () => ({ R2: ['configure terminal', 'interface tunnel0', 'ip address 172.31.0.1 ' + M30, 'ip mtu 1400', 'ip tcp adjust-mss 1360', 'tunnel source g0/0/1', 'tunnel destination 100.64.3.2', 'end', 'copy running-config startup-config'],
    BR: ['configure terminal', 'interface tunnel0', 'ip address 172.31.0.2 ' + M30, 'ip mtu 1400', 'ip tcp adjust-mss 1360', 'tunnel source g0/0/1', 'tunnel destination 100.64.1.2', 'end', 'copy running-config startup-config'] }),
  check: (W, G, st) => { const f = d => W.devs[d].c.ifs.Tunnel0 || {}; return all(ok(f('R2').tun && f('BR').tun, 'Tunnel0 is missing'), ok(st.upOf(W.devs.R2, 'Tunnel0') && st.upOf(W.devs.BR, 'Tunnel0'), 'Tunnel0 is not up/up (' + ((st.tunWhy || {})['R2|Tunnel0'] || (st.tunWhy || {})['BR|Tunnel0'] || 'check source/destination') + ')'),
    ok(f('R2').mtu === 1400 && f('BR').mtu === 1400 && f('R2').mss === 1360 && f('BR').mss === 1360, 'ip mtu 1400 / ip tcp adjust-mss 1360 missing'), ok(send(W, st, 'R2', '172.31.0.2').ok, 'R2 cannot ping 172.31.0.2 over the tunnel')); } };
T.eigrp = { w: 4, infra: true, devs: ['R2', 'BR'], topic: 'EIGRP over the GRE tunnel',
  text: G => 'Run EIGRP ' + (G.eNamed ? 'named mode (instance name ' + G.eName + ', address-family ipv4 autonomous-system ' + G.eas + ')' : 'classic mode, AS ' + G.eas) + ' between R2 and BR over Tunnel0 only.\nRouter IDs: R2 10.0.0.2, BR 10.0.0.3. BR advertises 10.20.0.0/24 and its loopbacks 10.20.1-3.0/24.\nThe branch LAN interface Gi0/0/0 must be passive. Never advertise the Internet (100.64.x) links into EIGRP.',
  sol: G => G.eNamed ? { R2: ['configure terminal', 'router eigrp ' + G.eName, 'address-family ipv4 unicast autonomous-system ' + G.eas, 'eigrp router-id 10.0.0.2', 'network 172.31.0.0 0.0.0.3', 'exit-address-family', 'end', 'copy running-config startup-config'],
      BR: ['configure terminal', 'router eigrp ' + G.eName, 'address-family ipv4 unicast autonomous-system ' + G.eas, 'eigrp router-id 10.0.0.3', 'network 172.31.0.0 0.0.0.3', 'network 10.20.0.0 0.0.3.255', 'af-interface g0/0/0', 'passive-interface', 'exit-af-interface', 'exit-address-family', 'end', 'copy running-config startup-config'] }
    : { R2: ['configure terminal', 'router eigrp ' + G.eas, 'eigrp router-id 10.0.0.2', 'network 172.31.0.0 0.0.0.3', 'end', 'copy running-config startup-config'], BR: ['configure terminal', 'router eigrp ' + G.eas, 'eigrp router-id 10.0.0.3', 'network 172.31.0.0 0.0.0.3', 'network 10.20.0.0 0.0.3.255', 'passive-interface g0/0/0', 'end', 'copy running-config startup-config'] },
  check: (W, G, st) => { const p = d => ((st.eigrp || {}).procs || []).find(x => x.d.name === d && x.as === G.eas); const P2 = W.devs.R2.c.eigrp && W.devs.R2.c.eigrp[G.eas], PB = W.devs.BR.c.eigrp && W.devs.BR.c.eigrp[G.eas]; const r = routeTo(st, 'R2', '10.20.0.10');
    return all(ok(P2 && PB, 'EIGRP AS ' + G.eas + ' is not configured on R2 and BR'), ok(G.eNamed ? P2.named === G.eName && PB.named === G.eName : !P2.named && !PB.named, G.eNamed ? 'named mode "' + G.eName + '" is required' : 'classic mode (router eigrp ' + G.eas + ') is required'),
      ok(enbr(st, 'R2', 'BR'), 'R2 and BR are not EIGRP neighbors' + whyE(st, 'R2', 'BR')), ok(p('R2') && p('R2').nbr.every(n => n.me.n === 'Tunnel0'), 'the adjacency must run over Tunnel0 only'), ok(p('R2').rid === '10.0.0.2' && p('BR') && p('BR').rid === '10.0.0.3', 'EIGRP router IDs are not 10.0.0.2 / 10.0.0.3'),
      ok(r && /^D/.test(r.code), 'R2 has no EIGRP route to 10.20.0.0/24'), ok(['10.20.1.1', '10.20.3.1'].every(ip => (routeTo(st, 'R2', ip) || {}).code && /^D/.test(routeTo(st, 'R2', ip).code)), 'R2 does not learn the BR loopback networks'),
      ok(!['R2', 'BR'].some(d => p(d) && p(d).ifs.some(a => (I.ip2n(a.ip) >>> 24) === 100)) && !(st.rt.R2 || []).some(x => /^D/.test(x.code) && (x.net >>> 24) === 100), 'an Internet (100.64.x) interface is enabled for EIGRP (the network statements are too broad)'), ok(p('BR').ifs.some(a => a.n === GI(0) && a.pas), 'BR Gi0/0/0 is not passive')); } };
T.eigrpsec = { w: 3, devs: ['R2', 'BR'], topic: 'EIGRP authentication and stub',
  text: G => 'Secure the EIGRP adjacency with MD5 authentication: key chain ' + G.kc + ', key 1, key-string "' + G.ekey + '" on both routers (applied ' + (G.eNamed ? 'under af-interface Tunnel0' : 'on interface Tunnel0') + ').\nConfigure BR as an EIGRP stub router that advertises only connected and summary routes.',
  sol: G => { const kc = ['key chain ' + G.kc, 'key 1', 'key-string ' + G.ekey, 'exit', 'exit'];
    const auth = G.eNamed ? ['router eigrp ' + G.eName, 'address-family ipv4 unicast autonomous-system ' + G.eas, 'af-interface tunnel0', 'authentication mode md5', 'authentication key-chain ' + G.kc, 'exit-af-interface', 'exit-address-family'] : ['interface tunnel0', 'ip authentication mode eigrp ' + G.eas + ' md5', 'ip authentication key-chain eigrp ' + G.eas + ' ' + G.kc];
    const stub = G.eNamed ? ['router eigrp ' + G.eName, 'address-family ipv4 unicast autonomous-system ' + G.eas, 'eigrp stub connected summary', 'exit-address-family'] : ['router eigrp ' + G.eas, 'eigrp stub connected summary'];
    return { R2: ['configure terminal', ...kc, ...auth, 'end', 'copy running-config startup-config'], BR: ['configure terminal', ...kc, ...auth, ...stub, 'end', 'copy running-config startup-config'] }; },
  check: (W, G, st) => { const a = d => { const P0 = (W.devs[d].c.eigrp || {})[G.eas]; if (!P0) return {}; return P0.named ? ((P0.afif.Tunnel0 || {}).auth || (P0.afif.default || {}).auth || {}) : (((W.devs[d].c.ifs.Tunnel0 || {}).eigrp || {}).auth || {})[G.eas] || {}; };
    const k = d => ((W.devs[d].c.keychains || {})[G.kc] || {})[1]; const PB = (W.devs.BR.c.eigrp || {})[G.eas] || {};
    return all(ok(k('R2') === G.ekey && k('BR') === G.ekey, 'key chain ' + G.kc + ' key 1 with the required key-string is missing'), ok(a('R2').mode === 'md5' && a('BR').mode === 'md5' && a('R2').chain === G.kc && a('BR').chain === G.kc, 'MD5 authentication with key chain ' + G.kc + ' is not applied on both tunnel ends'),
      ok(enbr(st, 'R2', 'BR'), 'the EIGRP adjacency is down' + whyE(st, 'R2', 'BR')), ok(PB.stub && PB.stub.includes('connected') && PB.stub.includes('summary') && PB.stub.length === 2, 'BR is not "eigrp stub connected summary"')); } };
T.eigrpsum = { w: 2, devs: ['BR'], topic: 'EIGRP summarization',
  text: () => 'On BR, advertise the branch networks to R2 as a single summary 10.20.0.0/22 ' + '(on Tunnel0). R2 must not see the /24 routes.',
  sol: G => ({ BR: G.eNamed ? ['configure terminal', 'router eigrp ' + G.eName, 'address-family ipv4 unicast autonomous-system ' + G.eas, 'af-interface tunnel0', 'summary-address 10.20.0.0 255.255.252.0', 'exit-af-interface', 'exit-address-family', 'end', 'copy running-config startup-config'] : ['configure terminal', 'interface tunnel0', 'ip summary-address eigrp ' + G.eas + ' 10.20.0.0 255.255.252.0', 'end', 'copy running-config startup-config'] }),
  check: (W, G, st) => all(ok(route(st, 'R2', '10.20.0.0/22') && /^D/.test(route(st, 'R2', '10.20.0.0/22').code), 'R2 has no EIGRP summary 10.20.0.0/22'), ok(!route(st, 'R2', '10.20.0.0/24') && !route(st, 'R2', '10.20.1.0/24'), 'R2 still learns the /24 branch routes'), ok((st.rt.BR || []).some(r => r.summary && r.net === I.ip2n('10.20.0.0') && r.len === 22), 'BR has no summary route to Null0')) };
T.redis = { w: 4, devs: ['R2'], topic: 'Mutual redistribution OSPF ⇄ EIGRP',
  text: G => 'On R2, redistribute between OSPF ' + G.pid + ' and EIGRP ' + G.eas + ':\n  EIGRP → OSPF: as external type 2 routes with tag ' + G.tag + '\n  OSPF → EIGRP: seed metric bandwidth 10000, delay 100, reliability 255, load 1, MTU 1500\nPC1 (' + G.netA + '.10) and PC3 (10.20.0.10) must reach each other.',
  sol: G => ({ R2: ['configure terminal', 'router ospf ' + G.pid, 'redistribute eigrp ' + G.eas + ' subnets tag ' + G.tag, 'exit', ...(G.eNamed ? ['router eigrp ' + G.eName, 'address-family ipv4 unicast autonomous-system ' + G.eas, 'topology base', 'redistribute ospf ' + G.pid + ' metric 10000 100 255 1 1500', 'exit-af-topology', 'exit-address-family'] : ['router eigrp ' + G.eas, 'redistribute ospf ' + G.pid + ' metric 10000 100 255 1 1500']), 'end', 'copy running-config startup-config'] }),
  check: (W, G, st) => { const r = routeTo(st, 'R1', '10.20.0.10'); const b = routeTo(st, 'BR', G.netA + '.10');
    return all(ok(r && /E2/.test(r.code), 'R1 has no O E2 route to the branch' + (r ? ' (found ' + r.code + ')' : '')), ok(r && r.tag === G.tag, 'the branch routes on R1 do not carry tag ' + G.tag), ok(b && b.code === 'D EX', 'BR has no D EX route to the HQ campus' + ((st.eigrp || {}).noSeed || []).filter(z => z.dev === 'R2').map(() => ' (no seed metric for OSPF routes)').join('')),
      ok(send(W, st, 'PC1', '10.20.0.10').ok, 'PC1 cannot reach PC3: ' + (send(W, st, 'PC1', '10.20.0.10').why || '')), ok(send(W, st, 'PC3', G.netA + '.10').ok, 'PC3 cannot reach PC1')); } };
T.ebgp = { w: 4, infra: true, devs: ['R2'], topic: 'eBGP dual-homing',
  text: G => 'R2 is AS ' + G.as + ' (router ID 10.0.0.2). Peer with ISP1 (100.64.1.1, AS 65001) and ISP2 (100.64.2.1, AS 65002).\nThe ISP1 session is protected with the MD5 password "' + G.bpw + '".\nAdvertise the public prefix 203.0.113.0/24 (Loopback1) to both ISPs. Both ISPs send you a default route.',
  sol: G => ({ R2: ['configure terminal', 'router bgp ' + G.as, 'bgp router-id 10.0.0.2', 'neighbor 100.64.1.1 remote-as 65001', 'neighbor 100.64.1.1 password ' + G.bpw, 'neighbor 100.64.2.1 remote-as 65002', 'network 203.0.113.0 mask 255.255.255.0', 'end', 'copy running-config startup-config'] }),
  check: (W, G, st) => { const s1 = sess(st, 'R2', '100.64.1.1'), s2 = sess(st, 'R2', '100.64.2.1');
    return all(ok(W.devs.R2.c.bgp && W.devs.R2.c.bgp.as === G.as, 'BGP AS ' + G.as + ' is not running on R2'), ok(s1.state === 'Established', 'the ISP1 session is ' + s1.state + (s1.why ? ' (' + s1.why + ')' : '')), ok(s2.state === 'Established', 'the ISP2 session is ' + s2.state + (s2.why ? ' (' + s2.why + ')' : '')),
      ok(best(st, 'ISP1', '203.0.113.0/24') && best(st, 'ISP2', '203.0.113.0/24'), 'the ISPs do not receive 203.0.113.0/24'), ok(route(st, 'R2', '0.0.0.0/0') && route(st, 'R2', '0.0.0.0/0').code[0] === 'B', 'R2 has no BGP default route'),
      ok(send(W, st, 'R2', '8.8.8.8', { srcIf: 'Loopback1' }).ok, 'R2 cannot reach 8.8.8.8 from 203.0.113.1')); } };
T.ibgp = { w: 3, devs: ['R1', 'R2'], topic: 'iBGP between loopbacks',
  text: G => 'Form an iBGP session in AS ' + G.as + ' between R1 (10.0.0.1) and R2 (10.0.0.2) using the loopbacks as the session source.\nR1 router ID 10.0.0.1. R2 must set itself as next hop for the routes it sends to R1. R1 must install 8.8.8.0/24 from BGP.',
  sol: G => ({ R1: ['configure terminal', 'router bgp ' + G.as, 'bgp router-id 10.0.0.1', 'neighbor 10.0.0.2 remote-as ' + G.as, 'neighbor 10.0.0.2 update-source loopback0', 'end', 'copy running-config startup-config'],
    R2: ['configure terminal', 'router bgp ' + G.as, 'neighbor 10.0.0.1 remote-as ' + G.as, 'neighbor 10.0.0.1 update-source loopback0', 'neighbor 10.0.0.1 next-hop-self', 'end', 'copy running-config startup-config'] }),
  check: (W, G, st) => { const s = sess(st, 'R1', '10.0.0.2'); const b = best(st, 'R1', '8.8.8.0/24'); const n2 = ((W.devs.R2.c.bgp || {}).nbrs || {})['10.0.0.1'] || {}; const n1 = ((W.devs.R1.c.bgp || {}).nbrs || {})['10.0.0.2'] || {};
    return all(ok(s.state === 'Established', 'the R1–R2 iBGP session is ' + s.state + (s.why ? ' (' + s.why + ')' : '')), ok(n1.us === 'Loopback0' && n2.us === 'Loopback0', 'update-source Loopback0 is required on both routers'), ok(n2.nhs, 'R2 does not use next-hop-self toward R1'),
      ok(b && b.nh === '10.0.0.2', 'R1 has no BGP path to 8.8.8.0/24 via next hop 10.0.0.2'), ok(route(st, 'R1', '8.8.8.0/24') && route(st, 'R1', '8.8.8.0/24').code === 'B', 'R1 does not install 8.8.8.0/24 as a BGP route')); } };
T.bgppol = { w: 4, devs: ['R2'], topic: 'BGP path control and filtering',
  text: G => 'BGP policy on R2:\n  1. Outbound traffic prefers ISP2: route-map ' + G.rmIn + ' sets local-preference 200 on everything received from ISP2.\n  2. Inbound traffic prefers ISP2: route-map ' + G.rmOut + ' prepends your AS twice on updates to ISP1.\n  3. No transit: prefix-list ' + G.pl + ' lets only 203.0.113.0/24 out to both ISPs.',
  sol: G => ({ R2: ['configure terminal', 'ip prefix-list ' + G.pl + ' seq 5 permit 203.0.113.0/24', 'route-map ' + G.rmIn + ' permit 10', 'set local-preference 200', 'exit', 'route-map ' + G.rmOut + ' permit 10', 'match ip address prefix-list ' + G.pl, 'set as-path prepend ' + G.as + ' ' + G.as, 'exit',
    'router bgp ' + G.as, 'neighbor 100.64.2.1 route-map ' + G.rmIn + ' in', 'neighbor 100.64.2.1 prefix-list ' + G.pl + ' out', 'neighbor 100.64.1.1 route-map ' + G.rmOut + ' out', 'end', 'copy running-config startup-config'] }),
  check: (W, G, st) => { const b = best(st, 'R2', '8.8.8.0/24'), i1 = best(st, 'ISP1', '203.0.113.0/24'); const leak = isp => Object.values(((st.bgp || {})[isp] || {}).paths || {}).flat().filter(p => p.asPath[0] === G.as && !(p.net === I.ip2n('203.0.113.0') && p.len === 24));
    const pl = ((W.devs.R2.c.pfx || {})[G.pl] || { e: [] }).e; const nb = ((W.devs.R2.c.bgp || {}).nbrs) || {};
    const outOk = (ip, net, len) => { const n = nb[ip]; if (!n) return false; if (n.pl.out && !I.plMatch(W.devs.R2, n.pl.out, I.ip2n(net), len)) return false; if (n.rm.out && !I.rmapEval(W.devs.R2, n.rm.out, { net: I.ip2n(net), len, tag: 0 }).permit) return false; return true; };
    const noTransit = ip => outOk(ip, '203.0.113.0', 24) && !outOk(ip, '8.8.8.0', 24) && !outOk(ip, '9.9.9.0', 24) && !outOk(ip, '0.0.0.0', 0);
    return all(ok(b && b.nh === '100.64.2.1' && b.lp === 200, 'R2 does not prefer ISP2 (local-preference 200) for 8.8.8.0/24'), ok(i1 && i1.asPath.join(' ') === '65002 ' + G.as, 'ISP1 does not reach 203.0.113.0/24 through ISP2 (best AS path: ' + (i1 ? i1.asPath.join(' ') : 'none') + ')'),
      ok(i1 && (((st.bgp.ISP1.paths)[I.ip2n('203.0.113.0') + '/24'] || []).some(p => p.asPath.join(' ') === [G.as, G.as, G.as].join(' '))), 'ISP1 does not see the prepended path ' + [G.as, G.as, G.as].join(' ')),
      ok(!leak('ISP1').length && !leak('ISP2').length && noTransit('100.64.1.1') && noTransit('100.64.2.1'), 'the outbound filters toward ' + ['100.64.1.1', '100.64.2.1'].filter(ip => !noTransit(ip)).map(ip => ip === '100.64.1.1' ? 'ISP1' : 'ISP2').join(' and ') + ' would let other prefixes through (transit)'), ok(pl.length && pl.every(e => e.net === '203.0.113.0' && e.len === 24 && e.act === 'permit'), 'prefix-list ' + G.pl + ' must permit only 203.0.113.0/24')); } };
T.pbr = { w: 3, devs: ['R2'], topic: 'Policy-based routing',
  text: G => 'On R2, Internet-bound traffic from VLAN ' + G.vB + ' (' + G.netB + '.0/24) must leave via %ISP% (next hop %NH%) whatever BGP prefers,\nusing extended ACL and route-map ' + G.pbr + ' applied inbound on Gi0/0/0. Traffic to internal 10.0.0.0/8 destinations must keep normal routing.',
  sol: G => ({ R2: ['configure terminal', 'ip access-list extended ' + G.pbr, 'deny ip ' + G.netB + '.0 0.0.0.255 10.0.0.0 0.255.255.255', 'permit ip ' + G.netB + '.0 0.0.0.255 any', 'exit', 'route-map ' + G.pbr + ' permit 10', 'match ip address ' + G.pbr, 'set ip next-hop %NH%', 'exit', 'interface g0/0/0', 'ip policy route-map ' + G.pbr, 'end', 'copy running-config startup-config'] }),
  check: (W, G, st) => { const st2 = I.state(W); const p2 = I.walk(W, st2, W.devs.PC2, { src: G.netB + '.10', dst: '8.8.8.8', proto: 'icmp' }, { nat: [] }); const p1 = I.walk(W, st2, W.devs.PC1, { src: G.netA + '.10', dst: '8.8.8.8', proto: 'icmp' }, { nat: [] });
    const f = W.devs.R2.c.ifs[GI(0)];
    return all(ok(f.policy === G.pbr, 'route-map ' + G.pbr + ' is not applied with ip policy on R2 Gi0/0/0'), ok(p2.hops && p2.hops.includes(G.pbrNh), 'VLAN ' + G.vB + ' traffic to 8.8.8.8 does not use next hop ' + G.pbrNh + ' (path: ' + (p2.hops || []).join(' > ') + ')'),
      ok(!(p1.hops || []).includes(G.pbrNh), 'VLAN ' + G.vA + ' traffic is policy-routed too'), ok(send(W, st, 'PC2', '8.8.8.8').ok, 'PC2 cannot reach 8.8.8.8'),
      ok(I.aclCheck(W.devs.R2, G.pbr, { src: G.netB + '.10', dst: '10.20.0.10', proto: 'icmp' }).ok === false || !(W.devs.R2.c.acls || {})[G.pbr], 'the ACL also policy-routes internal 10.0.0.0/8 traffic')); } };
T.vrf = { w: 4, devs: ['R1', 'R2'], topic: 'VRF-lite management network',
  text: G => 'Build an isolated management VRF named ' + G.vrf + ' (vrf definition, RD ' + G.rd + ', IPv4 address family):\n  R1 Gi0/0/3 (to the MGMT PC)  10.100.1.1/24\n  R1 Gi0/0/0.100 and R2 Gi0/0/0.100, 802.1Q VLAN 100: 10.100.12.1/30 and .2/30\n  R2 Loopback100 10.100.2.2/32 (management server)\nUse static routes inside the VRF. MGMT must reach 10.100.2.2, and the VRF must stay invisible in the global routing table.',
  sol: G => { const v = ['vrf definition ' + G.vrf, 'rd ' + G.rd, 'address-family ipv4', 'exit-address-family', 'exit'];
    return { R1: ['configure terminal', ...v, 'interface g0/0/3', 'vrf forwarding ' + G.vrf, 'ip address 10.100.1.1 ' + M24, 'no shutdown', 'interface g0/0/0.100', 'encapsulation dot1Q 100', 'vrf forwarding ' + G.vrf, 'ip address 10.100.12.1 ' + M30, 'exit', 'ip route vrf ' + G.vrf + ' 10.100.2.2 ' + M32 + ' 10.100.12.2', 'end', 'copy running-config startup-config'],
      R2: ['configure terminal', ...v, 'interface g0/0/0.100', 'encapsulation dot1Q 100', 'vrf forwarding ' + G.vrf, 'ip address 10.100.12.2 ' + M30, 'interface loopback100', 'vrf forwarding ' + G.vrf, 'ip address 10.100.2.2 ' + M32, 'exit', 'ip route vrf ' + G.vrf + ' 10.100.1.0 ' + M24 + ' 10.100.12.1', 'end', 'copy running-config startup-config'] }; },
  check: (W, G, st) => { const vf = d => (W.devs[d].c.vrfs || {})[G.vrf] || {}; const inV = (d, n) => (W.devs[d].c.ifs[n] || {}).vrf === G.vrf; const r = send(W, st, 'MGMT', '10.100.2.2');
    return all(ok(vf('R1').rd === G.rd && vf('R2').rd === G.rd && vf('R1').af4 && vf('R2').af4, 'vrf definition ' + G.vrf + ' with RD ' + G.rd + ' and address-family ipv4 is missing'), ok(inV('R1', GI(3)) && inV('R1', GI(0) + '.100') && inV('R2', GI(0) + '.100') && inV('R2', 'Loopback100'), 'the management interfaces are not in VRF ' + G.vrf),
      ok(r.ok, 'MGMT cannot reach 10.100.2.2: ' + (r.why || '')), ok(!(st.rt.R1 || []).concat(st.rt.R2 || []).some(x => (x.net >>> 16) === ((10 << 8) | 100)), 'the 10.100.x networks leak into the global routing table'), ok(!send(W, st, 'MGMT', '10.0.0.2').ok, 'MGMT can reach the global network 10.0.0.2 (the VRF is not isolated)')); } };
T.sla = { w: 4, devs: ['BR'], topic: 'IP SLA and tracked static routes',
  text: G => 'Give BR a reliable Internet exit:\n  IP SLA ' + G.sla + ': icmp-echo to 1.1.1.1 sourced from Gi0/0/1, frequency ' + G.freq + ' s, running forever from now\n  track ' + G.trk2 + ' follows the SLA reachability\n  default route via ISP1 (100.64.3.1) tied to track ' + G.trk2 + '; floating default via ISP2 (100.64.4.1) with distance 10\nWhen ISP1 stops forwarding, BR must switch to ISP2 by itself.',
  sol: G => ({ BR: ['configure terminal', 'ip sla ' + G.sla, 'icmp-echo 1.1.1.1 source-interface g0/0/1', 'frequency ' + G.freq, 'exit', 'ip sla schedule ' + G.sla + ' life forever start-time now', 'track ' + G.trk2 + ' ip sla ' + G.sla + ' reachability', 'exit',
    'ip route 0.0.0.0 0.0.0.0 100.64.3.1 track ' + G.trk2, 'ip route 0.0.0.0 0.0.0.0 100.64.4.1 10', 'end', 'copy running-config startup-config'] }),
  base: () => ({ BR: ['configure terminal', 'ip route 0.0.0.0 0.0.0.0 100.64.3.1'] }),
  check: (W, G, st) => { const s = (W.devs.BR.c.sla || {})[G.sla] || {}; const t = (W.devs.BR.c.tracks || {})[G.trk2] || {}; const d0 = routeTo(st, 'BR', '8.8.4.4');
    const r = all(ok(s.type === 'icmp-echo' && s.tgt === '1.1.1.1' && s.srcIf === GI(1) && s.freq === G.freq, 'IP SLA ' + G.sla + ' is not icmp-echo 1.1.1.1 from Gi0/0/1 every ' + G.freq + ' s'), ok(((W.devs.BR.c.slaSched || {})[G.sla] || {}).life === 'forever' && ((W.devs.BR.c.slaSched || {})[G.sla] || {}).start === 'now', 'the SLA is not scheduled "life forever start-time now"'),
      ok(t.type === 'sla' && t.sla === G.sla, 'track ' + G.trk2 + ' does not follow SLA ' + G.sla), ok(W.devs.BR.c.routes.some(x => x.net === '0.0.0.0' && x.nh === '100.64.3.1' && x.track === G.trk2) && W.devs.BR.c.routes.some(x => x.net === '0.0.0.0' && x.nh === '100.64.4.1' && x.ad === 10), 'the tracked default via ISP1 and the floating default (AD 10) via ISP2 are required'),
      ok(d0 && d0.nh[0].ip === '100.64.3.1', 'in normal operation BR does not use ISP1'), ok(send(W, st, 'PC3', '8.8.8.8').ok, 'PC3 cannot reach 8.8.8.8'));
    if (!r[0]) return r;
    const W2 = tweak(W, 'ISP1', ['configure terminal', 'ip access-list extended LAB-FAIL', 'deny ip host 100.64.3.2 any', 'permit ip any any', 'exit', 'interface g0/0/1', 'ip access-group LAB-FAIL in']); const s2 = I.state(W2); const d2 = routeTo(s2, 'BR', '8.8.4.4');
    return all(ok(d2 && d2.nh[0].ip === '100.64.4.1', 'when ISP1 stops forwarding, BR keeps its default route via ISP1'), ok(send(W2, s2, 'BR', '8.8.8.8').ok, 'after the failover BR cannot reach 8.8.8.8')); } };
T.mgmt = { w: 3, devs: ['R1', 'R2'], topic: 'Device access: AAA, SNMPv3, login protection',
  text: G => 'Harden management access on R1 and R2:\n  aaa new-model; login and exec authorization use the local database (method list "default")\n  local user ' + G.admin + ' privilege 15 with secret "' + G.apw + '"\n  login block-for 120 attempts 3 within 60\n  SNMPv3: group ' + G.snGrp + ' (priv), user ' + G.snUser + ' in that group with SHA auth "' + G.snAuth + '" and AES-128 privacy "' + G.snPriv + '"',
  sol: G => { const s = ['configure terminal', 'username ' + G.admin + ' privilege 15 secret ' + G.apw, 'aaa new-model', 'aaa authentication login default local', 'aaa authorization exec default local', 'login block-for 120 attempts 3 within 60', 'snmp-server group ' + G.snGrp + ' v3 priv', 'snmp-server user ' + G.snUser + ' ' + G.snGrp + ' v3 auth sha ' + G.snAuth + ' priv aes 128 ' + G.snPriv, 'end', 'copy running-config startup-config']; return { R1: s, R2: s }; },
  check: (W, G) => { for (const n of ['R1', 'R2']) { const c = W.devs[n].c; const a = c.aaa || {}; const u = ((c.snmp || {}).users || {})[G.snUser]; const g = ((c.snmp || {}).groups || {})[G.snGrp];
      const r = all(ok(a.on, n + ': aaa new-model is missing'), ok(JSON.stringify((a.authn || {}).default) === '["local"]', n + ': aaa authentication login default local is missing'), ok(JSON.stringify((a.authz || {}).default) === '["local"]', n + ': aaa authorization exec default local is missing'),
        ok(c.users[G.admin] && c.users[G.admin].secret === G.apw && +c.users[G.admin].priv === 15, n + ': local user ' + G.admin + ' (privilege 15, secret) is missing'), ok(JSON.stringify(c.loginBlock) === '[120,3,60]', n + ': login block-for 120 attempts 3 within 60 is missing'),
        ok(g && g.sec === 'priv', n + ': SNMPv3 group ' + G.snGrp + ' priv is missing'), ok(u && u.group === G.snGrp && u.auth && u.auth.alg === 'sha' && u.auth.key === G.snAuth && u.priv && u.priv.alg === 'aes 128' && u.priv.key === G.snPriv, n + ': SNMPv3 user ' + G.snUser + ' is not configured as required'));
      if (!r[0]) return r; } return [true, '']; } };

const ORDER = ['ospf', 'ospfauth', 'stub', 'range', 'hsrp', 'mst', 'gre', 'eigrp', 'eigrpsec', 'eigrpsum', 'redis', 'ebgp', 'ibgp', 'bgppol', 'pbr', 'vrf', 'sla', 'mgmt'];
const MUST = ['ospf', 'eigrp', 'ebgp'];
const fill = (G, lines) => lines.map(l => l.replace(/%PID%/g, G.pid).replace(/%NH%/g, G.pbrNh).replace(/%ISP%/g, G.pbrIsp));
const solOf = (id, G) => Object.fromEntries(Object.entries(T[id].sol(G)).map(([d, l]) => [d, fill(G, l)]));
I.CCNP = { T, ORDER, MUST };
I.buildCcnp = plan => {
  plan = plan || {}; const vals = plan.vals || {}; const n0 = plan.n || (12 + Math.random() * 3 | 0);
  let ids = (plan.ids || []).filter(id => T[id]); for (const m of MUST) if (!ids.includes(m)) ids.push(m);
  const rest = shuffle(ORDER.filter(x => !ids.includes(x))); while (ids.length < n0 && rest.length) ids.push(rest.shift()); ids = ORDER.filter(x => ids.includes(x));
  const G = I.ccnpValues(vals); G.ids = ids; G.pbrIsp = ids.includes('bgppol') ? 'ISP1' : 'ISP2'; G.pbrNh = G.pbrIsp === 'ISP1' ? '100.64.1.1' : '100.64.2.1';
  const W = I.ccnpWorld(); const B = BASE(G);
  for (const d of ['ISP1', 'ISP2', 'R1', 'R2', 'BR', 'DSW1', 'DSW2', 'PC1', 'PC2', 'PC3', 'MGMT']) I.apply(W, d, B[d]);
  for (const id of ORDER) { if (ids.includes(id)) continue; const t = T[id]; const cfg = t.infra ? solOf(id, G) : t.base ? t.base(G) : null; if (!cfg) continue; for (const [d, l] of Object.entries(cfg)) I.apply(W, d, fill(G, l).filter(x => !/^copy /.test(x))); }
  for (const d of Object.values(W.devs)) if (d.kind !== 'pc') { I.save(d); d.rt.log = []; d.rt.logBuf = []; }
  const wsum = ids.reduce((s, id) => s + T[id].w, 0); let left = 100; const tasks = [];
  ids.forEach((id, i) => { const pts = i === ids.length - 1 ? left : Math.round(T[id].w * 100 / wsum); left -= pts; tasks.push({ id, node: T[id].devs.join(', '), pts, text: fill(G, [T[id].text(G)])[0] }); });
  return { exam: 'ccnp', W, G, tasks, intro: plan.intro || '', pass: 80, total: 100, minutes: 150 };
};
I.gradeCcnp = L => {
  const W = I.cloneW(L.W); const unsaved = new Set();
  for (const d of Object.values(W.devs)) if (d.kind !== 'pc' && !/^ISP/.test(d.name)) { if (JSON.stringify(d.c) !== JSON.stringify(d.s)) unsaved.add(d.name); I.reloadDev(d); }
  W.ver++; const st = I.state(W);
  const res = L.tasks.map(t => { const tp = T[t.id]; let r; try { r = tp.check(W, L.G, st); } catch (e) { r = [false, 'check error: ' + e.message]; }
    let why = r[1]; const lost = tp.devs.filter(d => unsaved.has(d)); if (!r[0] && lost.length) why += ' — note: the running-config of ' + lost.join(', ') + ' was not saved before the reload (copy running-config startup-config)';
    return { id: t.id, pts: t.pts, ok: r[0], why, topic: tp.topic, sol: I.solText(solOf(t.id, L.G)) }; });
  const score = res.reduce((s, r) => s + (r.ok ? r.pts : 0), 0); return { res, score, pass: score >= L.pass };
};
I.ccnpSol = (id, G) => solOf(id, G);
I.ccnpEnv = G => `R1  Gi0/0/0 10.0.12.1/30 -> R2 · Gi0/0/1 10.10.1.1/30 -> DSW1 · Gi0/0/2 10.10.2.1/30 -> DSW2 · Gi0/0/3 -> MGMT · Lo0 10.0.0.1
R2  Gi0/0/0 10.0.12.2/30 · Gi0/0/1 100.64.1.2/30 -> ISP1 · Gi0/0/2 100.64.2.2/30 -> ISP2 · Lo0 10.0.0.2 · Lo1 203.0.113.1/24
BR  Gi0/0/0 10.20.0.1/24 -> PC3 · Gi0/0/1 100.64.3.2/30 -> ISP1 · Gi0/0/2 100.64.4.2/30 -> ISP2 · Lo1-3 10.20.1-3.1/24
DSW1/DSW2  Gi1/0/1 routed uplink 10.10.1.2 / 10.10.2.2 · Gi1/0/2-3 Po1 trunk · Gi1/0/10 PC · Lo0 10.10.255.1 / .2
VLAN ${G.vA} ${G.nA} ${G.netA}.0/24 (DSW1 .2, DSW2 .3, gateway .1) · PC1 .10
VLAN ${G.vB} ${G.nB} ${G.netB}.0/24 (DSW1 .2, DSW2 .3, gateway .1) · PC2 .10
NAT to both ISPs is prebuilt on R2 and BR (route-maps NAT-ISP1 / NAT-ISP2)
ISP1 AS 65001 (8.8.8.0/24, 1.1.1.1) · ISP2 AS 65002 (9.9.9.0/24) · no access to the ISP routers`;
I.ccnpCatalog = () => ORDER.map(id => ({ id, topic: T[id].topic }));
})();
