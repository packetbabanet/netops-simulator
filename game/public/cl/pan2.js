/* NetOps Cert Lab: PAN-OS firewall simulator, part 2.
   The firewall dataplane (zones, virtual router, PBF, NAT, security policy, App-ID, decryption, URL filtering, antivirus,
   anti-spyware with DNS sinkhole, vulnerability protection, file blocking, zone protection, IPsec, path monitoring, DHCP),
   traffic/threat/url/system logs and sessions, operational commands, and the Linux hosts around the firewall. */
(function () {
'use strict';
const P = window.PAN; if (!P || !P.ROOT) return;
const { ip2n, n2ip, cidr, inNet, range, ent, pad } = P;
const lm = P.lmask;
const pick = a => a[Math.random() * a.length | 0];

/* ---------- clock ---------- */
const two = n => String(n).padStart(2, '0');
P.now = () => { const t = new Date(); return t.getFullYear() + '/' + two(t.getMonth() + 1) + '/' + two(t.getDate()) + ' ' + two(t.getHours()) + ':' + two(t.getMinutes()) + ':' + two(t.getSeconds()); };
P.syslog = (d, type, sev, msg) => { d.rt.logs.system.push({ when: P.now(), type, sev, msg }); if (d.rt.logs.system.length > 300) d.rt.logs.system.splice(0, 50); };

/* ---------- App-ID, URL and threat databases ---------- */
const APPS = {
  'web-browsing': { p: ['tcp/80'], cat: 'general-internet', risk: 4 }, ssl: { p: ['tcp/443'], cat: 'networking', risk: 4 }, dns: { p: ['tcp/53', 'udp/53'], cat: 'networking', risk: 3 },
  ssh: { p: ['tcp/22'], cat: 'networking', risk: 4 }, ping: { p: ['icmp'], cat: 'networking', risk: 2 }, icmp: { p: ['icmp'], cat: 'networking', risk: 2 }, traceroute: { p: ['icmp', 'udp/33434-33534'], cat: 'networking', risk: 1 },
  ntp: { p: ['udp/123'], cat: 'networking', risk: 2 }, ftp: { p: ['tcp/21'], cat: 'general-internet', risk: 5 }, smtp: { p: ['tcp/25'], cat: 'collaboration', risk: 5 }, telnet: { p: ['tcp/23'], cat: 'networking', risk: 5 },
  'ms-rdp': { p: ['tcp/3389'], cat: 'networking', risk: 4 }, snmp: { p: ['udp/161'], cat: 'networking', risk: 3 }, syslog: { p: ['udp/514'], cat: 'networking', risk: 3 }, mysql: { p: ['tcp/3306'], cat: 'business-systems', risk: 3 },
  'facebook-base': { p: ['tcp/80', 'tcp/443'], cat: 'collaboration', risk: 4, sni: /(^|\.)facebook\.com$/ }, 'youtube-base': { p: ['tcp/80', 'tcp/443'], cat: 'media', risk: 3, sni: /(^|\.)youtube\.com$/ },
  bittorrent: { p: ['tcp/6881-6889', 'udp/6881-6889'], cat: 'general-internet', risk: 5 }, ike: { p: ['udp/500', 'udp/4500'], cat: 'networking', risk: 2 }, 'ipsec-esp': { p: ['ip/50'], cat: 'networking', risk: 2 },
  'paloalto-updates': { p: ['tcp/443'], cat: 'business-systems', risk: 1 }, 'git-base': { p: ['tcp/443', 'tcp/9418'], cat: 'business-systems', risk: 3 },
  'unknown-tcp': { p: [], cat: 'unknown', risk: 4 }, 'unknown-udp': { p: [], cat: 'unknown', risk: 4 }, incomplete: { p: [], cat: 'unknown', risk: 1 }, 'insufficient-data': { p: [], cat: 'unknown', risk: 1 }
};
P.APPS = APPS;
const CATS = ['abortion', 'abused-drugs', 'adult', 'alcohol-and-tobacco', 'artificial-intelligence', 'auctions', 'business-and-economy', 'command-and-control', 'computer-and-internet-info', 'content-delivery-networks', 'copyright-infringement', 'cryptocurrency', 'dating', 'dynamic-dns', 'educational-institutions', 'entertainment-and-arts', 'extremism', 'financial-services', 'gambling', 'games', 'government', 'grayware', 'hacking', 'health-and-medicine', 'high-risk', 'home-and-garden', 'hunting-and-fishing', 'insufficient-content', 'internet-communications-and-telephony', 'internet-portals', 'job-search', 'legal', 'low-risk', 'malware', 'medium-risk', 'military', 'motor-vehicles', 'music', 'newly-registered-domain', 'news', 'not-resolved', 'nudity', 'online-storage-and-backup', 'parked', 'peer-to-peer', 'personal-sites-and-blogs', 'philosophy-and-political-advocacy', 'phishing', 'private-ip-addresses', 'proxy-avoidance-and-anonymizers', 'questionable', 'ransomware', 'real-estate', 'real-time-detection', 'recreation-and-hobbies', 'reference-and-research', 'religion', 'scanning-activity', 'search-engines', 'sex-education', 'shareware-and-freeware', 'shopping', 'social-networking', 'society', 'sports', 'stock-advice-and-tools', 'streaming-media', 'swimsuits-and-intimate-apparel', 'training-and-tools', 'translation', 'travel', 'unknown', 'weapons', 'web-advertisements', 'web-based-email', 'web-hosting'];
P.CATS = CATS;
const DEFBLOCK = ['abused-drugs', 'adult', 'command-and-control', 'gambling', 'grayware', 'hacking', 'malware', 'phishing', 'questionable', 'ransomware', 'weapons'];
const EICAR = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
const C2 = 'update.c2-beacon.example';
// the Internet around the lab
const NET = [
  { ip: '8.8.8.8', names: ['dns.google'], tcp: [53, 443], udp: [53], dns: true, cat: 'computer-and-internet-info' },
  { ip: '9.9.9.9', names: ['dns.quad9.net'], tcp: [53], udp: [53], dns: true, cat: 'computer-and-internet-info' },
  { ip: '93.184.216.34', names: ['www.example.com', 'example.com'], tcp: [80, 443], cat: 'computer-and-internet-info', title: 'Example Domain' },
  { ip: '198.51.100.80', names: ['news.example.net'], tcp: [80, 443], cat: 'news', title: 'Example News - Today\'s headlines' },
  { ip: '34.107.151.202', names: ['urlfiltering.paloaltonetworks.com'], tcp: [80, 443], cat: 'computer-and-internet-info', title: 'URL filtering test pages', test: true },
  { ip: '34.107.151.210', names: ['wftest.example.org'], tcp: [80, 443], cat: 'computer-and-internet-info', title: 'Web filter category test pages', test: true },
  { ip: '89.238.73.97', names: ['www.eicar.org', 'secure.eicar.org'], tcp: [80, 443], cat: 'computer-and-internet-info', title: 'EICAR - anti-malware test file' },
  { ip: '198.51.100.90', names: ['files.example.net'], tcp: [80, 443], cat: 'online-storage-and-backup', title: 'Example file share' },
  { ip: '198.51.100.120', names: ['ibank.example.org'], tcp: [443], cat: 'financial-services', title: 'Example Bank - online banking' },
  { ip: '198.51.100.22', names: ['ssh.example.org'], tcp: [22, 80], acl: { 22: '192.0.2.2' }, cat: 'computer-and-internet-info', title: 'Partner gateway' },
  { ip: '198.51.100.66', names: [C2], tcp: [80, 443], cat: 'command-and-control', title: 'ok' },
  { ip: '198.51.100.140', names: ['casino.example.biz'], tcp: [80, 443], cat: 'gambling', title: 'Lucky Example Casino' },
  { ip: '157.240.1.35', names: ['www.facebook.com', 'facebook.com'], tcp: [443], cat: 'social-networking', title: 'Facebook' },
  { ip: '142.250.1.91', names: ['www.youtube.com', 'youtube.com'], tcp: [443], cat: 'streaming-media', title: 'YouTube' },
  { ip: '162.159.200.1', names: ['pool.ntp.org'], udp: [123], cat: 'computer-and-internet-info' },
  { ip: '198.51.100.50', names: ['client.internet.example'], tcp: [], cat: 'unknown' }
];
const netHost = ip => NET.find(h => h.ip === ip);
const ISP = { isp1: { port: 'ethernet1/1', net: '203.0.113.0/24', gw: '203.0.113.1' }, isp2: { port: 'ethernet1/4', net: '192.0.2.0/24', gw: '192.0.2.1' } };
const MGMT = { ip: '192.168.1.1', net: '192.168.1.0/24', syslog: '192.168.1.50' };
const HQNETS = ['10.1.0.0/16', '172.16.1.0/24'];
P.NET = NET; P.ISP = ISP;
const resolveName = (W, name) => { name = String(name).toLowerCase().replace(/\.$/, ''); const e = W.env || {}; if (e.pub && e.pub.name === name) return e.pub.ip; const h = NET.find(x => x.names.includes(name)); return h ? h.ip : null; };
P.resolveName = resolveName;
const urlCatPre = (W, host, path) => { const e = W.env || {}; if (ip2n(host) != null) { const n = ip2n(host); return ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'].some(c => { const x = cidr(c); return inNet(n, x.net, x.len); }) ? 'private-ip-addresses' : (netHost(host) || {}).cat || 'unknown'; }
  if (e.pub && host === e.pub.name) return 'shopping';
  const h = NET.find(x => x.names.includes(host)); if (!h) return 'not-resolved';
  if (h.test && path) { const m = path.match(/^\/test-([a-z-]+)/); if (m && CATS.includes(m[1])) return m[1]; }
  return h.cat; };

/* ---------- running state of the firewall ---------- */
const cache = new WeakMap();
const fwOf = W => W.devs.FW;
const segOfPort = { 'ethernet1/1': 'isp1', 'ethernet1/2': 'lan', 'ethernet1/3': 'dmz', 'ethernet1/4': 'isp2' };
function state(W) {
  const d = fwOf(W); const key = (W.ver || 0) + ':' + (d.ver || 0) + ':' + JSON.stringify((W.env || {}).isp || {});
  const c0 = cache.get(W); if (c0 && c0.key === key) return c0.st;
  P._env = W.env; const R = d.run || {}; const st = { R, d, ifs: {}, zones: {}, vrs: {}, tun: {}, pm: {}, key };
  const zoneOf = {}; for (const z of R.zone || []) for (const m of (((z.network || {}).layer3) || [])) if (!zoneOf[m]) zoneOf[m] = z['@name'];
  const vrOf = {}; for (const v of ((R.network || {})['virtual-router']) || []) for (const m of v.interface || []) if (!vrOf[m]) vrOf[m] = v['@name'];
  const ethCfg = n => ent((((R.network || {}).interface || {}).ethernet) || [], n);
  for (const x of P.ifList(R)) { const phys = x.phys ? ethCfg(x.phys) : null; const linkDown = phys && phys['link-state'] === 'down';
    const up = x.tun || x.lo ? true : !linkDown && !!segOfPort[x.phys];
    const ips = (x.cfg.ip || []).map(a => { const p = cidr(a['@name']) || (() => { const ao = ent(R.address, a['@name']); return ao && cidr(ao['ip-netmask']); })(); return p ? { ip: p.ip, len: p.len, net: p.net, s: a['@name'] } : null; }).filter(Boolean);
    const mpn = x.cfg['interface-management-profile']; const mp = mpn ? ent((((R.network || {}).profiles || {})['interface-management-profile']) || [], mpn) : null;
    st.ifs[x.name] = { name: x.name, ips, zone: zoneOf[x.name] || null, vr: vrOf[x.name] || null, up, sub: !!x.sub, tun: !!x.tun, lo: !!x.lo, phys: x.phys, tag: x.tag != null ? +x.tag : 0, mp, seg: x.phys ? segOfPort[x.phys] : null, mtu: x.cfg.mtu }; }
  st.zones = Object.fromEntries((R.zone || []).map(z => [z['@name'], z]));
  st.ifByIp = {}; for (const i of Object.values(st.ifs)) for (const a of i.ips) st.ifByIp[a.ip] = i;
  // virtual routers
  for (const v of ((R.network || {})['virtual-router']) || []) { const rt = [];
    for (const m of v.interface || []) { const i = st.ifs[m]; if (!i || !i.up) continue; for (const a of i.ips) { rt.push({ net: a.net, len: a.len, if: m, nh: null, ad: 0, metric: 0, type: 'C' }); rt.push({ net: a.ip, len: 32, if: m, nh: null, ad: 0, metric: 0, type: 'H', local: true }); } }
    st.vrs[v['@name']] = { name: v['@name'], rt, cfg: v }; }
  for (const v of Object.values(st.vrs)) for (const r of ((((v.cfg['routing-table'] || {}).ip) || {})['static-route']) || []) {
    const dst = cidr(r.destination); if (!dst) continue; const nh = (r.nexthop || {})['ip-address'] ? ip2n(r.nexthop['ip-address']) : null; const disc = !!(r.nexthop || {}).discard;
    let ifn = r.interface || null; if (!ifn && nh != null) { const c = v.rt.find(x => x.type === 'C' && inNet(nh, x.net, x.len)); if (c) ifn = c.if; }
    const ok = disc || (ifn && st.ifs[ifn] && st.ifs[ifn].up && (v.cfg.interface || []).includes(ifn) && (nh == null || st.ifs[ifn].tun || v.rt.some(x => x.type === 'C' && x.if === ifn && inNet(nh, x.net, x.len))));
    const e = { net: dst.net, len: dst.len, if: ifn, nh, ad: +(r['admin-dist'] || 10), metric: +(r.metric || 10), type: 'S', name: r['@name'], disc, cfg: r, valid: !!ok };
    const pm = r['path-monitor']; if (ok && pm && pm.enable === 'yes') { const res = pmEval(W, st, e, pm); e.pm = res; st.pm[v.name + '/' + r['@name']] = res; if (!res.up) e.valid = false; }
    v.rt.push(e); }
  for (const t of (((R.network || {}).tunnel || {}).ipsec) || []) st.tun[t['@name']] = vpnEval(W, st, t);
  cache.set(W, { key, st }); return st;
}
P.state = state;
const lpm = (v, dst) => { let best = null; for (const r of (v ? v.rt : [])) { if (r.type === 'S' && !r.valid) continue; if (!inNet(dst, r.net, r.len)) continue; if (!best || r.len > best.len || (r.len === best.len && (r.ad < best.ad || (r.ad === best.ad && r.metric < best.metric)))) best = r; } return best; };
P.lpm = lpm;
const ifIp = i => i && i.ips[0] ? i.ips[0].ip : null;

// path monitoring: the firewall pings the destination through the static route's own interface and next hop
function pmEval(W, st, route, pm) {
  const dests = (pm['monitor-destinations'] || []).filter(m => m.enable !== 'no'); if (!dests.length) return { up: true, dests: [] };
  const res = dests.map(m => { const srcIf = st.ifs[m.source] || Object.values(st.ifs).find(i => i.ips.some(a => n2ip(a.ip) === String(m.source).split('/')[0]));
    const src = srcIf ? ifIp(srcIf) : null; const r = src == null || !m.destination ? { ok: false } : linkSend(W, st, st.ifs[route.if], route.nh, { src, dst: ip2n(m.destination), proto: 'icmp', app: 'ping' }, true);
    return { name: m['@name'], dst: m.destination, src: src == null ? null : n2ip(src), up: !!r.ok }; });
  const up = (pm['failure-condition'] || 'any') === 'any' ? res.every(x => x.up) : res.some(x => x.up);
  return { up, dests: res };
}

/* ---------- IKE / IPsec against the branch peer ---------- */
const IKEPRE = { default: { encryption: ['aes-128-cbc', '3des'], hash: ['sha1'], 'dh-group': ['group2'] }, 'Suite-B-GCM-128': { encryption: ['aes-128-cbc'], hash: ['sha256'], 'dh-group': ['group19'] }, 'Suite-B-GCM-256': { encryption: ['aes-256-cbc'], hash: ['sha384'], 'dh-group': ['group20'] } };
const IPSPRE = { default: { esp: { encryption: ['aes-128-cbc', '3des'], authentication: ['sha1'] }, 'dh-group': 'group2' }, 'Suite-B-GCM-128': { esp: { encryption: ['aes-128-gcm'], authentication: ['none'] }, 'dh-group': 'group19' }, 'Suite-B-GCM-256': { esp: { encryption: ['aes-256-gcm'], authentication: ['none'] }, 'dh-group': 'group20' } };
function vpnEval(W, st, t) {
  const R = st.R; const B = (W.env || {}).branch; const out = { name: t['@name'], up: false, why: '', ifn: t['tunnel-interface'] };
  if (t.disabled === 'yes') return Object.assign(out, { why: 'tunnel is disabled' });
  const gwn = ((((t['auto-key'] || {})['ike-gateway']) || [])[0] || {})['@name']; const gw = ent(((R.network || {}).ike || {}).gateway || [], gwn); out.gw = gwn;
  if (!gw || !B) return Object.assign(out, { why: 'IKE gateway ' + (gwn || '') + ' is not configured' });
  const peer = ((gw['peer-address'] || {}).ip || '').split('/')[0]; out.peer = peer;
  const la = gw['local-address'] || {}; const li = st.ifs[la.interface]; const lip = la.ip ? ip2n(String(la.ip).split('/')[0]) : ifIp(li); out.local = lip != null ? n2ip(lip) : '';
  if (!li || !li.up || lip == null) return Object.assign(out, { why: 'local interface ' + (la.interface || '') + ' is down or has no address', ike: 'down' });
  if (peer !== B.peer) return Object.assign(out, { why: 'IKE: no response from peer ' + peer + ' (negotiation timeout)' });
  const r = lpm(st.vrs[li.vr], ip2n(peer)); if (!r) return Object.assign(out, { why: 'no route to peer ' + peer });
  if (r.if !== li.name) return Object.assign(out, { why: 'IKE packets to ' + peer + ' leave ' + r.if + ' but are sourced from ' + out.local + ' (' + li.name + '): the ISP drops them' });
  const ping = linkSend(W, st, st.ifs[r.if], r.nh, { src: lip, dst: ip2n(peer), proto: 'udp', dport: 500, app: 'ike' }, true);
  if (!ping.ok) return Object.assign(out, { why: 'IKE: no response from peer ' + peer + ' (' + (ping.why || 'timeout') + ')' });
  if (out.local !== B.hq) return Object.assign(out, { why: 'IKE: peer ' + peer + ' has no gateway for ' + out.local + ' (negotiation timeout)' });
  const ver = ((gw.protocol || {}).version) || 'ikev1'; out.ver = ver;
  if (ver === 'ikev1') return Object.assign(out, { why: 'IKEv1 phase-1 negotiation failed: peer ' + peer + ' only speaks IKEv2 (received INVALID_MAJOR_VERSION)' });
  const cpn = (((gw.protocol || {}).ikev2 || {})['ike-crypto-profile']) || 'default';
  const cp = ent(((((R.network || {}).ike || {})['crypto-profiles'] || {})['ike-crypto-profiles']) || [], cpn) || IKEPRE[cpn] || IKEPRE.default;
  const inter = (a, b) => (a || []).find(x => (b || []).includes(x));
  const enc = inter(cp.encryption, [B.ike.enc]), hash = inter(cp.hash, [B.ike.hash]), dh = inter(cp['dh-group'], [B.ike.dh]);
  if (!enc || !hash || !dh) return Object.assign(out, { why: 'IKEv2 IKE SA negotiation failed: no suitable proposal found in peer\'s SA payload (' + [!enc && 'encryption', !hash && 'hash', !dh && 'DH group'].filter(Boolean).join(', ') + ' mismatch)' });
  const psk = (((gw.authentication || {})['pre-shared-key']) || {}).key; if (psk !== B.psk) return Object.assign(out, { why: 'IKEv2 IKE SA negotiation failed: authentication failed (pre-shared key mismatch)' });
  out.ike = { enc, hash, dh, since: P.now() };
  const ipn = (t['auto-key'] || {})['ipsec-crypto-profile'] || 'default';
  const ip = ent(((((R.network || {}).ike || {})['crypto-profiles'] || {})['ipsec-crypto-profiles']) || [], ipn) || IPSPRE[ipn] || IPSPRE.default;
  const eenc = inter((ip.esp || {}).encryption, [B.esp.enc]), eauth = inter((ip.esp || {}).authentication || ['none'], [B.esp.auth]); const pfs = ip['dh-group'] || 'group2';
  if (!eenc || !eauth || pfs !== B.esp.dh) return Object.assign(out, { why: 'IKEv2 child SA negotiation failed: no suitable proposal found (' + [!eenc && 'ESP encryption', !eauth && 'ESP authentication', pfs !== B.esp.dh && 'PFS DH group'].filter(Boolean).join(', ') + ' mismatch)' });
  for (const px of (((t['auto-key'] || {})['proxy-id']) || [])) { const rem = cidr(px.remote), loc = cidr(px.local); const bl = cidr(B.lan);
    if (!rem || !inNet(bl.net, rem.net, rem.len) || rem.len > bl.len || !loc) return Object.assign(out, { why: 'IKEv2 child SA negotiation failed: traffic selectors unacceptable (proxy-id ' + px['@name'] + ')' }); }
  if (!t['tunnel-interface'] || !st.ifs[t['tunnel-interface']]) return Object.assign(out, { why: 'tunnel interface ' + (t['tunnel-interface'] || '') + ' does not exist' });
  out.esp = { enc: eenc, auth: eauth, dh: pfs }; out.up = true; out.spi = (0x8000000 + (lip ^ 0x5a5a) % 0x7ffffff).toString(16).toUpperCase(); return out;
}

/* ---------- object matching ---------- */
const addrOf = (R, n, seen) => { if (n === 'any') return [{ any: true }]; const c = cidr(n); if (c) return [{ net: c.net, len: c.len }]; const r = range(n); if (r) return [{ lo: r.lo, hi: r.hi }];
  const a = ent(R.address, n); if (a) { if (a['ip-netmask']) { const x = cidr(a['ip-netmask']); return x ? [{ net: x.net, len: x.len }] : []; } if (a['ip-range']) { const x = range(a['ip-range']); return x ? [x] : []; } if (a.fqdn) { const ip = ip2n(P.resolveName({ env: P._env }, a.fqdn) || ''); return ip != null ? [{ net: ip, len: 32 }] : []; } }
  const g = ent(R['address-group'], n); if (g) { seen = seen || new Set(); if (seen.has(n)) return []; seen.add(n); return (g.static || []).flatMap(m => addrOf(R, m, seen)); } return []; };
const addrHit = (R, list, ip) => !list || !list.length || list.some(n => addrOf(R, n).some(a => a.any || (a.lo != null ? ip >= a.lo && ip <= a.hi : inNet(ip, a.net, a.len))));
const portIn = (spec, port) => String(spec).split(',').some(p => { const [a, b] = p.split('-').map(Number); return b == null ? port === a : port >= a && port <= b; });
const appDefault = (app, proto, port) => { const a = APPS[app]; if (!a) return false; if (proto === 'icmp') return a.p.includes('icmp'); return a.p.some(x => { const [pr, ps] = x.split('/'); return pr === proto && ps && portIn(ps, port); }); };
const svcHit = (R, list, app, proto, port, seen) => (list || ['any']).some(n => { if (n === 'any') return true; if (n === 'application-default') return appDefault(app, proto, port);
  if (n === 'service-http') return proto === 'tcp' && (port === 80 || port === 8080); if (n === 'service-https') return proto === 'tcp' && port === 443;
  const s = ent(R.service, n); if (s) { const p = s.protocol || {}; return !!(p[proto] && p[proto].port && portIn(p[proto].port, port)); }
  const g = ent(R['service-group'], n); if (g) { seen = seen || new Set(); if (seen.has(n)) return false; seen.add(n); return svcHit(R, g.members, app, proto, port, seen); } return false; });
const appHit = (R, list, app) => (list || ['any']).some(n => n === 'any' || n === app || ((ent(R['application-group'], n) || {}).members || []).includes(app));
const zoneHit = (list, z) => (list || []).includes('any') || (list || []).includes(z);
const customCats = (R, host, path) => { const out = []; const full = (host + (path || '')).toLowerCase(); for (const c of (((R.profiles || {})['custom-url-category']) || [])) { if (c.type === 'Category Match') continue; for (const e of c.list || []) { let p = String(e).toLowerCase().replace(/^https?:\/\//, ''); const w = p.startsWith('*.');
      if (w) { p = p.slice(2); if (host === p || host.endsWith('.' + p)) { out.push(c['@name']); break; } } else if (p === host || p === host + '/' || (p.includes('/') && full.startsWith(p.replace(/\/$/, '')))) { out.push(c['@name']); break; } } } return out; };
const catsOf = (W, R, host, path) => host ? customCats(R, host, path).concat([urlCatPre(W, host, path)]) : ['any'];
P.catsOf = catsOf;
const catHit = (list, cats) => !list || !list.length || list.includes('any') || cats.some(c => list.includes(c));

/* ---------- policy lookups ---------- */
const rules = (R, rb) => ((((R.rulebase || {})[rb] || {}).rules) || []);
function secLookup(W, st, q) {
  const R = st.R; let i = 0;
  for (const r of rules(R, 'security')) { i++; if (r.disabled === 'yes') continue; const rt = r['rule-type'] || 'universal';
    if (rt === 'intrazone' && q.from !== q.to) continue; if (rt === 'interzone' && q.from === q.to) continue;
    if (!zoneHit(r.from, q.from) || !zoneHit(r.to, q.to)) continue;
    if (addrHit(R, r.source, q.src) === (r['negate-source'] === 'yes')) continue; if (addrHit(R, r.destination, q.dst) === (r['negate-destination'] === 'yes')) continue;
    if (!appHit(R, r.application, q.app)) continue; if (!svcHit(R, r.service, q.app, q.proto, q.port) && !(q.dec && q.port === 443 && (r.service || []).includes('application-default') && APPS[q.app] && APPS[q.app].p.includes('tcp/80'))) continue; if (!catHit(r.category, q.cats || ['any'])) continue;
    return { rule: r['@name'], r, idx: i, action: r.action || 'allow', logEnd: r['log-end'] !== 'no', logStart: r['log-start'] === 'yes' }; }
  const dn = q.from === q.to ? 'intrazone-default' : 'interzone-default'; const o = ent(rules(R, 'default-security-rules'), dn) || {};
  return { rule: dn, r: o, def: true, idx: i + (q.from === q.to ? 1 : 2), action: o.action || (q.from === q.to ? 'allow' : 'deny'), logEnd: o['log-end'] === 'yes', logStart: o['log-start'] === 'yes' };
}
function natLookup(W, st, q) {
  const R = st.R;
  for (const r of rules(R, 'nat')) { if (r.disabled === 'yes') continue;
    if (!zoneHit(r.from, q.from) || !zoneHit(r.to, q.to)) continue; const ti = r['to-interface']; if (ti && ti !== 'any' && ti !== q.egress) continue;
    if (!addrHit(R, r.source, q.src) || !addrHit(R, r.destination, q.dst)) continue; if (r.service && r.service !== 'any' && !svcHit(R, [r.service], q.app, q.proto, q.port)) continue;
    const out = { rule: r['@name'], r }; const s = r['source-translation'] || {};
    if (s['dynamic-ip-and-port']) { const x = s['dynamic-ip-and-port']; if (x['interface-address']) { const i = st.ifs[x['interface-address'].interface]; const ip = x['interface-address'].ip ? cidr(x['interface-address'].ip) : null; out.src = ip ? ip.ip : ifIp(i); } else { const a = addrOf(R, (x['translated-address'] || [])[0] || ''); out.src = a[0] ? (a[0].lo != null ? a[0].lo : a[0].net === undefined ? null : (a[0].len === 32 ? a[0].net : a[0].net + 1)) : null; } out.pat = true; }
    else if (s['dynamic-ip']) { const a = addrOf(R, ((s['dynamic-ip']['translated-address']) || [])[0] || ''); out.src = a[0] ? (a[0].lo != null ? a[0].lo : a[0].net) : null; }
    else if (s['static-ip']) { const a = addrOf(R, s['static-ip']['translated-address'] || ''); out.src = a[0] ? (a[0].lo != null ? a[0].lo : a[0].net) : null; }
    const dt = r['destination-translation']; if (dt) { const a = addrOf(R, dt['translated-address'] || ''); out.dst = a[0] ? (a[0].lo != null ? a[0].lo : a[0].net) : null; if (dt['translated-port']) out.port = +dt['translated-port']; }
    return out; }
  return null;
}
function pbfLookup(W, st, q) {
  const R = st.R;
  for (const r of rules(R, 'pbf')) { if (r.disabled === 'yes') continue; const fr = r.from || {};
    if (fr.zone && !fr.zone.includes(q.from)) continue; if (fr.interface && !fr.interface.includes(q.inIf)) continue;
    if (!addrHit(R, r.source, q.src) || !addrHit(R, r.destination, q.dst)) continue; if (!appHit(R, r.application, q.app)) continue; if (!svcHit(R, (r.service || ['any']).filter(x => x !== 'application-default').length ? r.service : ['any'], q.app, q.proto, q.port)) continue;
    const a = r.action || {}; if (a.discard) return { rule: r['@name'], discard: true }; if (a['no-pbf']) return null;
    const f = a.forward; if (!f) continue; const E = st.ifs[f['egress-interface']]; if (!E || !E.up) continue;
    const nh = (f.nexthop || {})['ip-address'] ? ip2n(f.nexthop['ip-address']) : null;
    const mon = f.monitor; if (mon && mon['ip-address'] && mon['disable-if-unreachable'] === 'yes') { const m = linkSend(W, st, E, nh, { src: ifIp(E), dst: ip2n(mon['ip-address']), proto: 'icmp', app: 'ping' }, true); if (!m.ok) continue; }
    return { rule: r['@name'], egress: E.name, nh }; }
  return null;
}
function decLookup(W, st, q) {
  const R = st.R;
  for (const r of rules(R, 'decryption')) { if (r.disabled === 'yes') continue; if (!zoneHit(r.from, q.from) || !zoneHit(r.to, q.to)) continue; if (!addrHit(R, r.source, q.src) || !addrHit(R, r.destination, q.dst)) continue;
    if (!catHit(r.category, q.cats)) continue; if (r.service && !svcHit(R, r.service, 'ssl', q.proto, q.port)) continue;
    return { rule: r['@name'], decrypt: (r.action || 'no-decrypt') === 'decrypt' && !!(r.type || {})['ssl-forward-proxy'] }; }
  return null;
}
P.secLookup = secLookup; P.natLookup = natLookup;

/* ---------- security profiles ---------- */
function profsOf(R, rr) { const ps = (rr && rr['profile-setting']) || {}; const out = {};
  if (ps.group && ps.group[0]) { const g = ent(R['profile-group'], ps.group[0]); if (g) for (const t of ['virus', 'spyware', 'vulnerability', 'url-filtering', 'file-blocking', 'wildfire-analysis']) if (g[t] && g[t][0]) out[t] = g[t][0]; }
  else for (const [t, l] of Object.entries(ps.profiles || {})) if (l[0]) out[t] = l[0];
  return out; }
const profCfg = (R, t, n) => ent(((R.profiles || {})[t]) || [], n);
function urlAction(R, name, cats) { if (!name) return 'allow';
  const u = profCfg(R, 'url-filtering', name); if (!u) return cats.some(c => DEFBLOCK.includes(c)) ? 'block' : 'allow';
  const order = ['block', 'override', 'continue', 'alert', 'allow']; for (const c of cats) for (const a of order) if ((u[a] || []).includes(c)) return a; return 'allow'; }
function avAction(R, name, dec) { if (!name) return null; const v = profCfg(R, 'virus', name); const e = v ? ent(v.decoder || [], dec) : null; const a = (e && e.action) || 'default'; return a === 'default' ? ({ http: 'reset-both', http2: 'reset-both', ftp: 'reset-both', smb: 'reset-both', smtp: 'alert', imap: 'alert', pop3: 'alert' })[dec] : a; }
function threatAction(R, t, name, sig) { if (!name) return null;
  if (name === 'default' || name === 'strict') { if (['critical', 'high', 'medium'].includes(sig.sev) || name === 'strict') return sig.def; return 'alert'; }
  const p = profCfg(R, t, name); if (!p) return null;
  for (const r of p.rules || []) { const sev = r.severity || ['any']; if (!sev.includes('any') && !sev.includes(sig.sev)) continue; if (t === 'vulnerability' && r.host && r.host !== 'any' && r.host !== sig.host) continue; if (r['threat-name'] && r['threat-name'] !== 'any' && !sig.name.toLowerCase().includes(r['threat-name'].toLowerCase())) continue;
    const a = Object.keys(r.action || { default: {} })[0] || 'default'; return a === 'default' ? sig.def : a; }
  return null; }
function dnsAction(R, name) { if (!name) return null; if (name === 'strict') return { a: 'sinkhole', ip: '72.5.65.111' }; if (name === 'default') return { a: 'alert' };
  const p = profCfg(R, 'spyware', name); if (!p) return null; const bd = p['botnet-domains'] || {}; const l = ent(bd.lists || [], 'default-paloalto-dns'); const a = l ? Object.keys(l.action || {})[0] : null; if (!a) return null;
  let ip = ((bd.sinkhole || {})['ipv4-address']) || 'pan-sinkhole-default-ip'; if (ip === 'pan-sinkhole-default-ip') ip = '72.5.65.111'; return { a, ip }; }
function fbAction(R, name, app, type) { if (!name) return null; const pre = { 'basic file blocking': { block: ['bat', 'chm', 'class', 'cpl', 'dll', 'hlp', 'hta', 'jar', 'ocx', 'pif', 'scr', 'torrent', 'vbe', 'wsf'] }, 'strict file blocking': { block: ['bat', 'chm', 'class', 'cpl', 'dll', 'exe', 'hlp', 'hta', 'jar', 'ocx', 'PE', 'pif', 'scr', 'torrent', 'vbe', 'wsf'] } };
  if (pre[name]) return pre[name].block.includes(type) ? 'block' : 'alert';
  const p = profCfg(R, 'file-blocking', name); if (!p) return null;
  for (const r of p.rules || []) { if (!(r.application || ['any']).some(a => a === 'any' || a === app)) continue; if (!(r['file-type'] || ['any']).some(f => f === 'any' || f === type || (f === 'exe' && type === 'PE'))) continue; if ((r.direction || 'both') === 'upload') continue; return r.action || 'alert'; }
  return null; }

/* ---------- logs and sessions ---------- */
const sport = () => 30000 + (Math.random() * 30000 | 0);
function logTraffic(W, st, x) { const d = fwOf(W); d.rt.logs.traffic.push(x); if (d.rt.logs.traffic.length > 400) d.rt.logs.traffic.splice(0, 100); fwdLog(W, st, 'traffic', x); }
function logThreat(W, st, x) { const d = fwOf(W); d.rt.logs.threat.push(x); if (d.rt.logs.threat.length > 300) d.rt.logs.threat.splice(0, 100); fwdLog(W, st, 'threat', x); }
function logUrl(W, st, x) { const d = fwOf(W); d.rt.logs.url.push(x); if (d.rt.logs.url.length > 300) d.rt.logs.url.splice(0, 100); fwdLog(W, st, 'url', x); }
function fwdLog(W, st, type, x) { const rr = x.rr; if (!rr || !rr['log-setting']) return; const lf = ent(((st.R['log-settings'] || {}).profiles) || [], rr['log-setting']); if (!lf) return;
  for (const m of lf['match-list'] || []) { if (m['log-type'] !== type) continue; for (const s of m['send-syslog'] || []) { const sp = ent((((st.R.shared || {})['log-settings'] || {}).syslog) || [], s); if (!sp) continue;
      for (const sv of sp.server || []) { if (sv.server !== MGMT.syslog) continue; W.env.syslogRx = (W.env.syslogRx || []).concat([{ type, rule: x.rule, profile: rr['log-setting'], when: x.when, port: +(sv.port || 514), transport: sv.transport || 'UDP' }]).slice(-100); } } } }

/* ---------- packet walk ---------- */
// one flow from a lab host, from the Internet or from the firewall itself; returns { ok, code, why, ... }
const R0 = (code, why, extra) => Object.assign({ ok: code === 'ok', code, why: why || '' }, extra || {});
const hosts = W => Object.values(W.devs).filter(d => d.kind === 'pc');
function hostByIp(W, seg, vlan, ip) { return hosts(W).find(h => h.seg === seg && (h.vlan || 0) === (vlan || 0) && h.ip != null && ip2n(h.ip) === ip); }
function svcOpen(tcp, udp, icmp, pkt) { if (pkt.proto === 'icmp') return icmp !== false; if (pkt.proto === 'tcp') return (tcp || []).includes(pkt.dport); return (udp || []).includes(pkt.dport); }
// sending out of a firewall interface: ISP links, the LAN, the DMZ or an IPsec tunnel
function linkSend(W, st, E, nh, pkt, fromFw) {
  if (!E || !E.up) return R0('timeout', 'egress interface is down');
  const env = W.env || {}; const dst = pkt.dst;
  if (E.tun) { const t = Object.values(st.tun).find(x => x.ifn === E.name); if (!t || !t.up) return R0('timeout', 'IPsec tunnel on ' + E.name + ' is not up' + (t && t.why ? ' (' + t.why + ')' : ''));
    const B = env.branch; if (!HQNETS.some(c => { const x = cidr(c); return inNet(pkt.src, x.net, x.len); })) return R0('timeout', 'the branch firewall drops source ' + n2ip(pkt.src) + ' (not an HQ network: is the traffic source-NATed?)');
    const bh = hosts(W).find(h => h.seg === 'branch' && ip2n(h.ip) === dst); if (bh) return svcOpen(bh.tcp, bh.udp, true, pkt) ? R0('ok', '', { ttl: 62, peer: bh.name }) : R0('refused', 'port closed');
    if (B && ip2n(B.inner) === dst) return pkt.proto === 'icmp' ? R0('ok', '', { ttl: 63 }) : R0('timeout', 'no service'); return R0('timeout', 'no host ' + n2ip(dst) + ' at the branch'); }
  const seg = E.seg; if (!seg) return R0('timeout', 'interface not connected');
  if (seg === 'isp1' || seg === 'isp2') { const I = ISP[seg]; const ispd = (env.isp || {})[seg] || {}; const inet = cidr(I.net);
    const hop = nh == null ? dst : nh; if (hop !== ip2n(I.gw) && !(inNet(hop, inet.net, inet.len) && hop === dst && dst === ip2n(I.gw))) return R0('timeout', hop === dst ? 'no host answers at ' + n2ip(dst) + ' on the ' + seg.toUpperCase() + ' link (missing destination NAT?)' : 'next hop ' + n2ip(hop) + ' does not answer ARP on ' + E.name);
    if (!E.ips.some(a => inNet(ip2n(I.gw), a.net, a.len))) return R0('timeout', E.name + ' has no address in ' + I.net);
    if (dst === ip2n(I.gw)) return pkt.proto === 'icmp' ? R0('ok', '', { ttl: 64, hops: [I.gw] }) : R0('refused', '');
    if (ispd.down) return R0('timeout', seg.toUpperCase() + ' is not forwarding traffic (provider outage)');
    if (!inNet(pkt.src, inet.net, inet.len)) return R0('timeout', seg.toUpperCase() + ' drops packets from ' + n2ip(pkt.src) + ': not its customer prefix ' + I.net + (/^10\.|^172\.16\./.test(n2ip(pkt.src)) ? ' (missing source NAT?)' : ' (wrong NAT address for this link)'));
    const h = netHost(n2ip(dst));
    if (!h) { const B = env.branch; if (B && n2ip(dst) === B.peer) return pkt.proto === 'icmp' || pkt.app === 'ike' ? R0('ok', '', { ttl: 60, hops: [I.gw, B.peer] }) : R0('timeout', 'filtered by the branch firewall');
      const other = Object.entries(ISP).find(([k, v]) => k !== seg && inNet(dst, cidr(v.net).net, cidr(v.net).len)); if (other) return R0('timeout', 'hairpin through the Internet back to the firewall is not supported in this lab');
      return R0('timeout', 'no host answers at ' + n2ip(dst)); }
    if (!svcOpen(h.tcp, h.udp, true, pkt)) return pkt.proto === 'tcp' ? R0('refused', '', { ttl: 55 }) : R0('timeout', 'port closed');
    if (h.acl && h.acl[pkt.dport] && n2ip(pkt.src) !== h.acl[pkt.dport]) return R0('timeout', n2ip(dst) + ' accepts port ' + pkt.dport + ' only from ' + h.acl[pkt.dport] + ' (traffic arrived from ' + n2ip(pkt.src) + ')');
    return R0('ok', '', { ttl: 55, hops: [I.gw], net: h }); }
  // LAN or DMZ
  const h = hostByIp(W, seg, E.tag, dst); const hop = nh == null ? dst : nh;
  if (hop !== dst) { const nhHost = hostByIp(W, seg, E.tag, hop); if (!nhHost) return R0('timeout', 'next hop ' + n2ip(hop) + ' does not answer ARP'); }
  if (!h) return R0('timeout', 'no host ' + n2ip(dst) + ' on ' + E.name);
  if (!svcOpen(h.tcp, h.udp, true, pkt)) return pkt.proto === 'tcp' ? R0('refused', '') : R0('timeout', 'port closed');
  // the reply: the host answers directly when the source is in its own subnet, otherwise through its gateway
  const hs = { ip: ip2n(h.ip), len: h.len };
  if (!fromFw && !E.ips.some(a => a.ip === pkt.src) && inNet(pkt.src, hs.ip, hs.len)) return R0('timeout', h.name + ' answers ' + n2ip(pkt.src) + ' directly, bypassing the firewall (asymmetric path)');
  if (!fromFw || !E.ips.some(a => a.ip === pkt.src)) { if (!h.gw || !E.ips.some(a => a.ip === ip2n(h.gw))) return R0('timeout', h.name + ' cannot route the reply: its gateway ' + (h.gw || 'none') + ' is not on ' + E.name); }
  return R0('ok', '', { ttl: 63, peer: h.name });
}
// a packet that reaches a firewall interface
// observers (FortiOS debug flow) see every packet the firewall receives
function fwRecv(W, st, inIf, pkt, ctx) { const r = fwRecv0(W, st, inIf, pkt, ctx); if (P.onFlow) { try { P.onFlow(W, st, inIf, pkt, r); } catch (e) { /* observer errors never break traffic */ } } return r; }
function fwRecv0(W, st, inIf, pkt, ctx) {
  const d = fwOf(W); const ctr = k => { d.rt.ctr[k] = (d.rt.ctr[k] || 0) + 1; };
  if (!inIf.zone) { ctr('flow_rcv_err_nozone'); return R0('timeout', 'firewall drops it: ingress interface ' + inIf.name + ' is not in a zone'); }
  if (!inIf.vr) { ctr('flow_fwd_notvr'); return R0('timeout', 'firewall drops it: ' + inIf.name + ' is not in a virtual router'); }
  const blk = d.rt.blocked[n2ip(pkt.src)]; if (blk && blk.until > Date.now() && blk.zone === inIf.zone) { ctr('flow_dos_blk_global'); return R0('timeout', 'source ' + n2ip(pkt.src) + ' is on the block list (zone protection)'); }
  const owner = st.ifByIp[pkt.dst]; if (owner && owner.vr === inIf.vr) return toSelf(W, st, inIf, owner, pkt);
  const q = { from: inIf.zone, inIf: inIf.name, src: pkt.src, dst: pkt.dst, app: pkt.app, proto: pkt.proto, port: pkt.dport || 0 };
  const vr = st.vrs[inIf.vr];
  let pbf = pbfLookup(W, st, q); if (pbf && pbf.discard) { ctr('flow_pbf_discard'); return R0('timeout', 'discarded by PBF rule ' + pbf.rule); }
  let E, nh; if (pbf) { E = st.ifs[pbf.egress]; nh = pbf.nh; } else { const r = lpm(vr, pkt.dst); if (!r) { ctr('flow_fwd_l3_noroute'); return R0('timeout', 'firewall has no route to ' + n2ip(pkt.dst)); } if (r.disc) return R0('timeout', 'discard route'); E = st.ifs[r.if]; nh = r.nh; }
  if (!E || !E.zone) { ctr('flow_fwd_zonechange'); return R0('timeout', 'egress interface ' + (E ? E.name : '?') + ' is not in a zone'); }
  q.to = E.zone; q.egress = E.name;
  const nat = natLookup(W, st, q); let dst2 = pkt.dst, port2 = pkt.dport, E2 = E, nh2 = nh;
  if (nat && nat.dst != null) { dst2 = nat.dst; if (nat.port) port2 = nat.port; const r2 = lpm(vr, dst2); if (!r2) return R0('timeout', 'no route to translated address ' + n2ip(dst2)); E2 = st.ifs[r2.if]; nh2 = r2.nh; if (!E2 || !E2.zone) return R0('timeout', 'post-NAT egress interface is not in a zone'); }
  const toZ = E2.zone; const R = st.R;
  // decryption and App-ID
  let dec = null, app = pkt.app, decrypted = false; const url = pkt.url;
  if (pkt.tls) { const cats = catsOf(W, R, url ? url.host : null, ''); dec = decLookup(W, st, Object.assign({}, q, { to: toZ, cats })); decrypted = !!(dec && dec.decrypt);
    app = decrypted ? (pkt.inner || 'web-browsing') : (pkt.sniApp || 'ssl'); }
  const cats = url ? catsOf(W, R, url.host, (!pkt.tls || decrypted) ? url.path : '') : ['any'];
  const sec = secLookup(W, st, { from: inIf.zone, to: toZ, src: pkt.src, dst: pkt.dst, app, proto: pkt.proto, port: pkt.dport || 0, cats: url ? cats : ['any'], dec: decrypted });
  const when = P.now(); const sp = pkt.sport || sport();
  const base = { when, app, from: inIf.zone, to: toZ, src: n2ip(pkt.src), dst: n2ip(pkt.dst), sport: sp, dport: pkt.dport || 0, proto: pkt.proto, rule: sec.rule, rr: sec.r, natsrc: '', natdst: '', dec: decrypted ? 'yes' : 'no' };
  const res = { rule: sec.rule, nat: nat ? nat.rule : null, from: inIf.zone, to: toZ, app, decrypted, decRule: dec ? dec.rule : null, cats, egress: E2.name, pbf: pbf ? pbf.rule : null };
  if (sec.action !== 'allow') { ctr('flow_policy_deny'); if (sec.logEnd) logTraffic(W, st, Object.assign(base, { action: sec.action === 'drop' ? 'drop' : sec.action === 'deny' ? 'deny' : sec.action, reason: 'policy-deny' }));
    const reset = /^reset/.test(sec.action); return R0(reset ? 'reset' : 'timeout', 'denied by security rule ' + sec.rule + ' (' + inIf.zone + ' -> ' + toZ + ', ' + app + ')', res); }
  // security profiles
  const pr = profsOf(R, sec.r); res.profiles = pr;
  const inspect = !pkt.tls || decrypted;
  if (pkt.dns && pkt.dns.name === C2) { const a = dnsAction(R, pr.spyware); if (a && a.a !== 'allow') { logThreat(W, st, Object.assign({}, base, { type: 'spyware', name: 'generic:' + C2, id: 109001002, sev: 'medium', action: a.a === 'sinkhole' ? 'sinkhole' : a.a === 'block' ? 'drop' : 'alert' }));
      if (a.a === 'sinkhole') res.sinkhole = a.ip; if (a.a === 'block') return R0('timeout', 'DNS query blocked by anti-spyware', res); } }
  if (url) { const ua = urlAction(R, pr['url-filtering'], cats); res.urlAction = ua;
    if (ua !== 'allow' || pr['url-filtering']) logUrl(W, st, Object.assign({}, base, { url: url.host + ((!pkt.tls || decrypted) ? url.path : ''), cat: cats.join(','), action: ua === 'block' ? 'block-url' : ua === 'continue' ? 'block-continue' : ua === 'override' ? 'block-override' : ua }));
    if (['block', 'continue', 'override'].includes(ua)) { if (sec.logEnd) logTraffic(W, st, Object.assign(base, { action: 'allow', reason: 'threat' }));
      return R0(inspect ? 'blockpage' : 'reset', 'URL ' + url.host + (inspect ? url.path : '') + ' blocked by URL filtering profile ' + pr['url-filtering'] + ' (category ' + cats.filter(c => c !== 'any').join(', ') + ')', Object.assign(res, { page: ua })); } }
  if (url && url.host === C2 && inspect) { const a = threatAction(R, 'spyware', pr.spyware, { sev: 'critical', name: 'Generic C2 Beacon Detection', def: 'reset-both' });
    if (a && a !== 'allow') { logThreat(W, st, Object.assign({}, base, { type: 'spyware', name: 'Generic C2 Beacon Detection', id: 86001, sev: 'critical', action: a })); if (a !== 'alert') return R0(/reset/.test(a) ? 'reset' : 'timeout', 'C2 traffic stopped by anti-spyware profile ' + pr.spyware, res); } }
  if (pkt.exploit && inspect) { const a = threatAction(R, 'vulnerability', pr.vulnerability, { sev: 'critical', host: 'server', name: 'Apache HTTP Server Path Traversal Vulnerability', def: 'reset-both' });
    if (a && a !== 'allow') { logThreat(W, st, Object.assign({}, base, { type: 'vulnerability', name: 'Apache HTTP Server Path Traversal Vulnerability(91714)', id: 91714, sev: 'critical', action: a })); if (a !== 'alert') { res.threat = 'blocked'; return R0(/reset/.test(a) ? 'reset' : 'timeout', 'exploit blocked by vulnerability profile ' + pr.vulnerability, res); } } }
  if (pkt.file && inspect) {
    if (pkt.file === 'eicar') { const a = avAction(R, pr.virus, 'http'); if (a && a !== 'allow') { logThreat(W, st, Object.assign({}, base, { type: 'virus', name: 'Eicar Test File(39040)', id: 39040, sev: 'medium', action: a })); if (a !== 'alert') { res.threat = 'blocked'; return R0(/reset/.test(a) ? 'reset' : 'timeout', 'virus blocked by antivirus profile ' + pr.virus, res); } } }
    const fa = fbAction(R, pr['file-blocking'], app, pkt.file === 'eicar' ? 'txt' : pkt.file); if (fa === 'block' || fa === 'continue') { d.rt.logs.data.push(Object.assign({}, base, { file: pkt.fname, type: pkt.file, action: fa })); return R0('fileblock', 'file ' + pkt.fname + ' blocked by file blocking profile ' + pr['file-blocking'], res); }
  }
  // address translation and delivery
  const src2 = nat && nat.src != null ? nat.src : pkt.src;
  if (nat && nat.src == null && nat.r['source-translation'] && !nat.r['destination-translation']) return R0('timeout', 'NAT rule ' + nat.rule + ' has no usable translated address', res);
  const out = linkSend(W, st, E2, nh2, Object.assign({}, pkt, { src: src2, dst: dst2, dport: port2 }));
  if (out.ok) { const back = lpm(vr, pkt.src); if (!back || (st.ifs[back.if] || {}).zone !== inIf.zone && !(back.local)) Object.assign(out, R0('timeout', 'reply lost: the firewall has no route back to ' + n2ip(pkt.src) + ' through zone ' + inIf.zone)); }
  base.natsrc = src2 !== pkt.src ? n2ip(src2) : ''; base.natdst = dst2 !== pkt.dst ? n2ip(dst2) : '';
  if (sec.logEnd) logTraffic(W, st, Object.assign(base, { action: 'allow', reason: out.ok ? (pkt.proto === 'tcp' ? 'tcp-fin' : 'aged-out') : (out.code === 'refused' ? 'tcp-rst-from-server' : 'aged-out'), bytes: out.ok ? 1200 + (Math.random() * 8000 | 0) : 74 }));
  d.rt.sess.push({ id: d.rt.sid++, app, state: out.ok ? 'ACTIVE' : 'INIT', from: inIf.zone, to: toZ, src: n2ip(pkt.src), sport: sp, dst: n2ip(pkt.dst), dport: pkt.dport || 0, proto: pkt.proto, nsrc: n2ip(src2), nsport: nat && nat.pat ? sport() : sp, ndst: n2ip(dst2), ndport: port2 || 0, rule: sec.rule, dec: decrypted, when: P.now(), egress: E2.name, ingress: inIf.name });
  if (d.rt.sess.length > 60) d.rt.sess.splice(0, 20);
  return Object.assign(out, res, { src2, dst2, hops: [n2ip(ifIp(inIf) || 0)].concat(out.hops || []) });
}
function toSelf(W, st, inIf, owner, pkt) {
  const svc = pkt.proto === 'icmp' ? 'ping' : { 22: 'ssh', 443: 'https', 80: 'http', 23: 'telnet', 161: 'snmp', 6080: 'response-pages', 6081: 'response-pages' }[pkt.dport];
  if (!svc) return R0(pkt.proto === 'tcp' ? 'reset' : 'timeout', 'the firewall does not listen on port ' + pkt.dport);
  if (owner.zone !== inIf.zone) { const sec = secLookup(W, st, { from: inIf.zone, to: owner.zone || '', src: pkt.src, dst: pkt.dst, app: pkt.app, proto: pkt.proto, port: pkt.dport || 0, cats: ['any'] }); if (sec.action !== 'allow') return R0('timeout', 'denied by security rule ' + sec.rule + ' (' + inIf.zone + ' -> ' + owner.zone + ')', { rule: sec.rule }); }
  const mp = owner.mp; if (!mp || mp[svc] !== 'yes') return R0('timeout', 'interface management profile on ' + owner.name + (mp ? ' (' + mp['@name'] + ')' : '') + ' does not allow ' + svc, { self: true });
  const pl = mp['permitted-ip'] || []; if (pl.length && !pl.some(e => { const c = cidr(e['@name']); return c && inNet(pkt.src, c.net, c.len); })) return R0('timeout', n2ip(pkt.src) + ' is not in the permitted IP list of profile ' + mp['@name'], { self: true });
  return R0('ok', '', { self: true, svc, ttl: 64, hops: [n2ip(pkt.dst)] });
}
// a packet from a lab host
function hostSend(W, h, pkt) {
  const st = state(W); if (!h.ip) return R0('nonet', 'connect: Network is unreachable');
  const src = ip2n(h.ip); pkt = Object.assign({}, pkt, { src }); const dst = pkt.dst;
  if (dst === src) return R0('ok', '', { ttl: 64 });
  if (h.seg === 'inet') { // the Internet: the ISP delivers to the firewall's public prefixes
    for (const [k, I] of Object.entries(ISP)) { const c = cidr(I.net); if (!inNet(dst, c.net, c.len)) continue; if (((W.env || {}).isp || {})[k] && W.env.isp[k].down) return R0('timeout', k.toUpperCase() + ' is not forwarding traffic');
      if (dst === ip2n(I.gw)) return pkt.proto === 'icmp' ? R0('ok', '', { ttl: 254 }) : R0('refused', '');
      const E = st.ifs[I.port]; if (!E || !E.up || !E.ips.some(a => inNet(dst, a.net, a.len))) return R0('timeout', 'nothing answers ARP for ' + n2ip(dst) + ' on the ' + k.toUpperCase() + ' segment');
      const own = E.ips.some(a => a.ip === dst); const proxy = !own && rules(st.R, 'nat').some(r => r.disabled !== 'yes' && r['destination-translation'] && addrHit(st.R, r.destination, dst) && !(r.destination || []).includes('any'));
      if (!own && !proxy) return R0('timeout', 'nothing answers ARP for ' + n2ip(dst) + ' (no NAT rule owns this address)');
      return fwRecv(W, st, E, pkt); }
    const n = netHost(n2ip(dst)); if (!n) return R0('timeout', 'no host answers at ' + n2ip(dst)); return svcOpen(n.tcp, n.udp, true, pkt) ? R0('ok', '', { ttl: 57, net: n }) : R0(pkt.proto === 'tcp' ? 'refused' : 'timeout', ''); }
  if (h.seg === 'branch') { const B = (W.env || {}).branch || {}; const bl = cidr(B.lan || '10.2.0.0/24');
    if (inNet(dst, bl.net, bl.len)) { const o = hosts(W).find(x => x.seg === 'branch' && ip2n(x.ip) === dst); if (o) return svcOpen(o.tcp, o.udp, true, pkt) ? R0('ok', '', { ttl: 64 }) : R0('refused', ''); if (dst === ip2n(B.inner)) return R0('ok', '', { ttl: 64 }); return R0('unreach', 'Destination Host Unreachable'); }
    if (HQNETS.some(c => { const x = cidr(c); return inNet(dst, x.net, x.len); })) { const t = Object.values(st.tun).find(x => x.up); if (!t) { const w = Object.values(st.tun)[0]; return R0('timeout', 'the IPsec tunnel to HQ is down' + (w && w.why ? ' (' + w.why + ')' : ' (no tunnel configured at HQ)')); }
      const ti = st.ifs[t.ifn]; return fwRecv(W, st, ti, pkt); }
    const n = netHost(n2ip(dst)); if (!n) return R0('timeout', 'no host answers'); return svcOpen(n.tcp, n.udp, true, pkt) ? R0('ok', '', { ttl: 56, net: n }) : R0('refused', ''); }
  // LAN or DMZ host
  const same = inNet(dst, src, h.len);
  const fwIf = Object.values(st.ifs).find(i => i.seg === h.seg && i.tag === (h.vlan || 0) && i.up && !i.tun);
  if (same) { const o = hostByIp(W, h.seg, h.vlan || 0, dst); if (o) return svcOpen(o.tcp, o.udp, true, pkt) ? R0('ok', '', { ttl: 64 }) : R0('refused', '');
    if (fwIf && fwIf.ips.some(a => a.ip === dst)) return fwRecv(W, st, fwIf, pkt); return R0('unreach', 'Destination Host Unreachable'); }
  if (!h.gw) return R0('nonet', 'connect: Network is unreachable');
  if (!fwIf || !fwIf.ips.some(a => a.ip === ip2n(h.gw))) return R0('unreach', 'Destination Host Unreachable (no answer to ARP for gateway ' + h.gw + ')');
  return fwRecv(W, st, fwIf, pkt);
}
// a packet the firewall itself sends (ping/traceroute with a source address)
function fwSend(W, srcIp, pkt) {
  const st = state(W); const own = st.ifByIp[srcIp]; if (!own) return R0('nonet', 'bind: Cannot assign requested address');
  const r = lpm(st.vrs[own.vr], pkt.dst); if (!r) return R0('unreach', 'Network is unreachable');
  if (r.local) return R0('ok', '', { ttl: 64 }); const E = st.ifs[r.if];
  return linkSend(W, st, E, r.nh, Object.assign({}, pkt, { src: srcIp }), true);
}
P.hostSend = hostSend; P.fwSend = fwSend; P.fwRecv = fwRecv;

/* ---------- DHCP ---------- */
function dhcp(W, h) {
  const st = state(W); const d = fwOf(W);
  const i = Object.values(st.ifs).find(x => x.seg === h.seg && x.tag === (h.vlan || 0) && x.up && !x.tun);
  if (!i) return { ok: false, why: 'no DHCPOFFER received (no firewall interface on VLAN ' + (h.vlan || 0) + ')' };
  if (!i.zone) return { ok: false, why: 'no DHCPOFFER received (' + i.name + ' is not in a zone)' };
  const sv = (ent((((st.R.network || {}).dhcp || {}).interface) || [], i.name) || {}).server;
  if (!sv || sv.mode === 'disabled' || !(sv['ip-pool'] || []).length) return { ok: false, why: 'no DHCPOFFER received (no DHCP server on ' + i.name + ')' };
  const pool = sv['ip-pool'][0]; const r = range(pool) || (() => { const c = cidr(pool); return c && { lo: c.net + 1, hi: ((c.net | ~lm(c.len)) >>> 0) - 1 }; })();
  const res = ent(sv.reserved || [], ''); void res;
  const ip = r.lo; const a = i.ips[0]; const o = sv.option || {};
  const mask = o['subnet-mask'] ? ip2n(o['subnet-mask']) : lm(a.len); let len = 0; for (let b = 31; b >= 0; b--) { if ((mask >>> b) & 1) len++; else break; }
  Object.assign(h, { ip: n2ip(ip), len, gw: o.gateway || null, dns: (o.dns || {}).primary || null, lease: i.name });
  d.rt.leases[i.name] = [{ ip: n2ip(ip), mac: h.mac, host: h.name.toLowerCase(), when: P.now() }];
  return { ok: true, ip: n2ip(ip), srv: n2ip(a.ip), gw: o.gateway, dns: (o.dns || {}).primary, len };
}
P.dhcp = dhcp;

/* ---------- applications on the hosts ---------- */
const parseUrl = u => { const m = String(u).match(/^(?:(https?):\/\/)?([^/:?#]+)(?::(\d+))?([^#]*)$/i); if (!m) return null; const tls = (m[1] || 'http').toLowerCase() === 'https'; return { tls, host: m[2].toLowerCase(), port: m[3] ? +m[3] : tls ? 443 : 80, path: m[4] || '/' }; };
function dnsQuery(W, h, name) {
  if (ip2n(name) != null) return { ip: name };
  if (h.seg === 'inet' || h.seg === 'branch') { const ip = resolveName(W, name); return ip ? { ip } : { nx: true }; }
  if (!h.dns) return { fail: 'no DNS server configured' };
  const r = hostSend(W, h, { dst: ip2n(h.dns), proto: 'udp', dport: 53, app: 'dns', dns: { name } });
  if (!r.ok) return { fail: r.why || 'timeout', r };
  if (r.sinkhole) return { ip: r.sinkhole, sink: true };
  const ip = resolveName(W, name); return ip ? { ip } : { nx: true };
}
function web(W, h, u, opt) {
  const dq = dnsQuery(W, h, u.host); if (!dq.ip) return { err: dq.fail ? 'curl: (6) Could not resolve host: ' + u.host : 'curl: (6) Could not resolve host: ' + u.host, why: dq.fail || 'NXDOMAIN' };
  const dst = ip2n(dq.ip); const n = netHost(dq.ip); const env = W.env || {};
  let file = null, fname = null; if (/eicar(\.com)?(\.txt)?$/i.test(u.path) && /eicar\.org$/.test(u.host)) { file = 'eicar'; fname = u.path.split('/').pop(); } else if (/\.(exe)$/i.test(u.path)) { file = 'PE'; fname = u.path.split('/').pop(); } else if (/\.pdf$/i.test(u.path)) { file = 'pdf'; fname = u.path.split('/').pop(); } else if (/\.zip$/i.test(u.path)) { file = 'zip'; fname = u.path.split('/').pop(); }
  const exploit = /(\.%2e\/|\.\.\/|%2e%2e)/i.test(u.path);
  const sniApp = u.tls ? (Object.entries(APPS).find(([, a]) => a.sni && a.sni.test(u.host)) || [])[0] : null;
  const pkt = { dst, proto: 'tcp', dport: u.port, app: u.tls ? 'ssl' : 'web-browsing', tls: u.tls, url: { host: u.host, path: u.path }, sniApp, inner: sniApp || 'web-browsing', file, fname, exploit };
  if (!u.tls) { if (sniApp) pkt.app = sniApp; const ha = Object.entries(APPS).find(([, a]) => a.sni && a.sni.test(u.host)); if (ha) pkt.app = ha[0]; }
  const r = hostSend(W, h, pkt); r.dns = dq;
  if (r.ok && u.tls && r.decrypted) { const R = state(W).R; const cn = ((((R.shared || {})['ssl-decrypt'] || {})['forward-trust-certificate']) || {}).rsa; const ce = ent((R.shared || {}).certificate || [], cn); r.issuer = cn; if ((!ce || ce.ca !== 'yes') && !opt.k) { r.certErr = true; } }
  if (r.ok) { let body = ''; const isWeb = (env.pub && r.peer === 'WEB');
    if (isWeb) body = exploit ? 'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin' : '<!doctype html><title>' + env.company + ' online shop</title><h1>' + env.company + ' online shop</h1><p>Served by web01 (172.16.1.10)</p>';
    else if (file === 'eicar') body = EICAR; else if (file) body = '[binary content of ' + fname + ', ' + (file === 'PE' ? '1.4 MB' : '312 KB') + ']';
    else if (n && n.test) { const c = urlCatPre(W, u.host, u.path); body = '<!doctype html><title>Palo Alto Networks URL filtering test</title><p>This page is categorized as: ' + c + '</p>'; }
    else if (r.peer && r.peer !== 'WEB') body = '<!doctype html><title>' + r.peer.toLowerCase() + ' intranet</title><h1>Branch intranet</h1>';
    else body = '<!doctype html><title>' + ((n && n.title) || 'Welcome') + '</title><h1>' + ((n && n.title) || 'It works!') + '</h1>';
    r.body = body; }
  return r;
}
P.web = web; P.dnsQuery = dnsQuery; P.parseUrl = parseUrl;
const BLOCKPAGE = (W, h, u, r) => r.page === 'continue' || r.page === 'override' ? '<html><title>Web Page Blocked</title>\nWeb Page Blocked\nThe web page you are trying to visit has been blocked in accordance with company policy.\nUser: ' + h.ip + '\nURL: ' + u.host + u.path + '\nCategory: ' + r.cats.filter(c => c !== 'any').join(', ') + '\nClick "Continue" to proceed to the page.\n</html>'
  : '<html><title>Web Page Blocked</title>\nWeb Page Blocked\nAccess to the web page you were trying to visit has been blocked in accordance with company policy.\nPlease contact your system administrator if you believe this is in error.\nUser: ' + h.ip + '\nURL: ' + u.host + u.path + '\nCategory: ' + r.cats.filter(c => c !== 'any').join(', ') + '\n</html>';

P.hostPrompt = h => (h.user || 'user') + '@' + (h.hn || h.name.toLowerCase()) + ':~$ ';
const ms = () => (Math.random() * 9 + 1).toFixed(1);
function cmdPing(W, h, args) {
  let n = 4; const a = args.slice(); const ci = a.indexOf('-c'); if (ci >= 0) { n = Math.min(10, Math.max(1, +a[ci + 1] || 4)); a.splice(ci, 2); } const tgt = a.find(x => !x.startsWith('-'));
  if (!tgt) return 'ping: usage error: Destination address required';
  const dq = dnsQuery(W, h, tgt); if (!dq.ip) return 'ping: ' + tgt + ': ' + (dq.fail ? 'Temporary failure in name resolution' : 'Name or service not known');
  const r = hostSend(W, h, { dst: ip2n(dq.ip), proto: 'icmp', app: 'ping' }); if (r.code === 'nonet') return 'ping: connect: Network is unreachable';
  const out = ['PING ' + tgt + ' (' + dq.ip + ') 56(84) bytes of data.']; for (let i = 1; i <= n; i++) { if (r.ok) out.push('64 bytes from ' + dq.ip + ': icmp_seq=' + i + ' ttl=' + (r.ttl || 64) + ' time=' + ms() + ' ms'); else if (r.code === 'unreach') out.push('From ' + h.ip + ' icmp_seq=' + i + ' Destination Host Unreachable'); }
  out.push('', '--- ' + tgt + ' ping statistics ---', n + ' packets transmitted, ' + (r.ok ? n : 0) + ' received, ' + (r.ok ? '' : r.code === 'unreach' ? '+' + n + ' errors, ' : '') + (r.ok ? 0 : 100) + '% packet loss, time ' + (n - 1) * 1001 + 'ms');
  return out.join('\n');
}
function cmdCurl(W, h, args) {
  const opt = { k: false, I: false, v: false }; let url = null;
  for (let i = 0; i < args.length; i++) { const a = args[i]; if (a === '-k' || a === '--insecure') opt.k = true; else if (a === '-I' || a === '--head') opt.I = true; else if (a === '-v') opt.v = true; else if (/^-(s|L|sS|sL|Ls)$/.test(a) || a === '--silent') continue; else if (a === '-o' || a === '-m' || a === '--max-time' || a === '-A') i++; else if (!a.startsWith('-')) url = a; }
  if (!url) return "curl: try 'curl --help' or 'curl --manual' for more information";
  const u = parseUrl(url.replace(/^'|'$/g, '')); if (!u) return 'curl: (3) URL using bad/illegal format or missing URL';
  const r = web(W, h, u, opt); if (r.err) return r.err;
  const hp = u.host + ' port ' + u.port;
  if (r.code === 'nonet') return 'curl: (7) Couldn\'t connect to server';
  if (r.code === 'unreach') return 'curl: (7) Failed to connect to ' + hp + ' after 3061 ms: No route to host';
  if (r.code === 'timeout') return 'curl: (28) Failed to connect to ' + hp + ' after 10002 ms: Timeout was reached';
  if (r.code === 'refused') return 'curl: (7) Failed to connect to ' + hp + ' after 2 ms: Connection refused';
  if (r.code === 'reset') return u.tls ? 'curl: (35) OpenSSL SSL_connect: Connection reset by peer in connection to ' + u.host + ':' + u.port : 'curl: (56) Recv failure: Connection reset by peer';
  if (r.code === 'blockpage') return opt.I ? 'HTTP/1.1 503 Service Unavailable\nContent-Type: text/html\nCache-Control: no-cache' : BLOCKPAGE(W, h, u, r);
  if (r.code === 'fileblock') return opt.I ? 'HTTP/1.1 503 Service Unavailable' : '<html><title>File Blocked</title>\nFile Download Blocked\nAccess to the file you were trying to download has been blocked in accordance with company policy.\nFile name: ' + u.path.split('/').pop() + '\n</html>';
  if (r.certErr) return 'curl: (60) SSL certificate problem: unable to get local issuer certificate\nMore details here: https://curl.se/docs/sslcerts.html\n\ncurl failed to verify the legitimacy of the server and therefore could not\nestablish a secure connection to it.';
  if (opt.I) return 'HTTP/1.1 200 OK\nServer: ' + (r.peer === 'WEB' ? 'nginx/1.24.0' : 'ECS (nyb/1D2E)') + '\nContent-Type: ' + (r.body === EICAR ? 'text/plain' : 'text/html; charset=UTF-8') + '\nContent-Length: ' + (r.body || '').length + (r.decrypted ? '\n(TLS: certificate issued by ' + r.issuer + ', the firewall\'s forward trust CA)' : '');
  return (opt.v && u.tls ? '* SSL connection using TLSv1.3\n* Server certificate issuer: ' + (r.decrypted ? 'CN=' + r.issuer : 'CN=R11, O=Let\'s Encrypt') + '\n' : '') + (r.body || '');
}
function cmdLookup(W, h, args, style) {
  const name = args.find(a => !a.startsWith('-') && !a.startsWith('@')); if (!name) return style === 'dig' ? '' : 'Usage: nslookup <name> [server]';
  const srv = h.seg === 'inet' || h.seg === 'branch' ? '127.0.0.53' : h.dns;
  const r = dnsQuery(W, h, name);
  if (r.fail) return style === 'dig' ? ';; communications error to ' + (srv || '?') + '#53: timed out\n;; no servers could be reached' : ';; connection timed out; no servers could be reached';
  if (style === 'dig') return '; <<>> DiG 9.18.18 <<>> ' + name + '\n;; Got answer:\n;; ->>HEADER<<- opcode: QUERY, status: ' + (r.ip ? 'NOERROR' : 'NXDOMAIN') + '\n\n;; ANSWER SECTION:\n' + (r.ip ? name + '.\t\t300\tIN\tA\t' + r.ip : '') + '\n\n;; SERVER: ' + srv + '#53(' + srv + ') (UDP)';
  return 'Server:\t\t' + srv + '\nAddress:\t' + srv + '#53\n\n' + (r.ip ? 'Non-authoritative answer:\nName:\t' + name + '\nAddress: ' + r.ip : '** server can\'t find ' + name + ': NXDOMAIN');
}
function cmdConnect(W, h, host, port, app) {
  const dq = dnsQuery(W, h, host); if (!dq.ip) return { err: 'Could not resolve hostname ' + host + ': Temporary failure in name resolution' };
  return { r: hostSend(W, h, { dst: ip2n(dq.ip), proto: 'tcp', dport: port, app }), ip: dq.ip };
}
const appByPort = (proto, p) => (Object.entries(APPS).find(([k, a]) => !a.sni && a.p.includes(proto + '/' + p)) || [proto === 'udp' ? 'unknown-udp' : 'unknown-tcp'])[0];
function cmdSsh(W, h, args, S) {
  let port = 22; const a = args.slice(); const pi = a.indexOf('-p'); if (pi >= 0) { port = +a[pi + 1] || 22; a.splice(pi, 2); } const t = a.find(x => !x.startsWith('-')); if (!t) return 'usage: ssh [-p port] [user@]hostname';
  const [user, host] = t.includes('@') ? t.split('@') : [h.user || 'user', t];
  const c = cmdConnect(W, h, host, port, 'ssh'); if (c.err) return 'ssh: ' + c.err; const r = c.r;
  if (r.ok) { S.pending = { secret: true, prompt: user + '@' + host + '\'s password: ', fn: () => r.self ? 'Number of failed attempts since last successful login: 0\n\nWelcome ' + user + '. (lab: the firewall CLI is the FW tab)\nConnection to ' + host + ' closed.' : 'Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-112-generic x86_64)\nLast login: ' + new Date().toUTCString() + '\n(lab: interactive remote shells are not simulated)\nConnection to ' + host + ' closed.' }; return ''; }
  if (r.code === 'refused' || r.code === 'reset') return 'ssh: connect to host ' + host + ' port ' + port + ': Connection refused';
  if (r.code === 'unreach' || r.code === 'nonet') return 'ssh: connect to host ' + host + ' port ' + port + ': No route to host';
  return 'ssh: connect to host ' + host + ' port ' + port + ': Connection timed out';
}
function cmdNc(W, h, args) { const a = args.filter(x => !x.startsWith('-')); if (a.length < 2) return 'usage: nc [-zv] host port'; const udp = args.includes('-u') || args.includes('-zu') || args.includes('-uz');
  const port = +a[1]; const dq = dnsQuery(W, h, a[0]); if (!dq.ip) return 'nc: getaddrinfo for host "' + a[0] + '" port ' + port + ': Temporary failure in name resolution';
  const r = hostSend(W, h, { dst: ip2n(dq.ip), proto: udp ? 'udp' : 'tcp', dport: port, app: appByPort(udp ? 'udp' : 'tcp', port) });
  return r.ok ? 'Connection to ' + a[0] + ' (' + dq.ip + ') ' + port + ' port [' + (udp ? 'udp' : 'tcp') + '/*] succeeded!' : 'nc: connect to ' + a[0] + ' (' + dq.ip + ') port ' + port + ' (' + (udp ? 'udp' : 'tcp') + ') failed: ' + (r.code === 'refused' || r.code === 'reset' ? 'Connection refused' : r.code === 'unreach' ? 'No route to host' : 'Connection timed out'); }
function cmdTrace(W, h, args) { const t = args.find(x => !x.startsWith('-')); if (!t) return 'Usage: traceroute host'; const dq = dnsQuery(W, h, t); if (!dq.ip) return t + ': Temporary failure in name resolution';
  const r = hostSend(W, h, { dst: ip2n(dq.ip), proto: 'icmp', app: 'traceroute' }); const out = ['traceroute to ' + t + ' (' + dq.ip + '), 30 hops max, 60 byte packets'];
  const hops = (r.hops || []).filter(x => x && x !== '0.0.0.0'); let i = 1; for (const x of hops) if (x !== dq.ip) out.push(' ' + (i++) + '  ' + x + ' (' + x + ')  ' + ms() + ' ms  ' + ms() + ' ms  ' + ms() + ' ms');
  if (r.ok) out.push(' ' + i + '  ' + dq.ip + ' (' + dq.ip + ')  ' + ms() + ' ms  ' + ms() + ' ms  ' + ms() + ' ms'); else for (let k = 0; k < 3; k++) out.push(' ' + (i++) + '  * * *');
  return out.join('\n'); }
const TOP = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080, 8443];
function cmdNmap(W, h, args) {
  const t = args.filter(x => !x.startsWith('-')).pop(); if (!t) return 'Nmap 7.94 ( https://nmap.org )\nUsage: nmap [Scan Type(s)] [Options] {target specification}';
  const dq = dnsQuery(W, h, t); if (!dq.ip) return 'Failed to resolve "' + t + '".';
  const st = state(W); const d = fwOf(W); const dst = ip2n(dq.ip);
  // zone protection sees the sweep when it enters the firewall from the Internet
  const ent1 = h.seg === 'inet' && Object.values(ISP).some(I => { const c = cidr(I.net); return inNet(dst, c.net, c.len); });
  let zp = null; if (ent1) { const port = Object.values(ISP).find(I => inNet(dst, cidr(I.net).net, cidr(I.net).len)).port; const E = st.ifs[port]; const z = E && E.zone ? st.zones[E.zone] : null; const zpn = z && (z.network || {})['zone-protection-profile']; zp = zpn ? ent((((st.R.network || {}).profiles || {})['zone-protection-profile']) || [], zpn) : null;
    if (zp) { const sc = ent(zp.scan || [], '8001'); if (sc) { const act = Object.keys(sc.action || { alert: {} })[0] || 'alert'; const thr = +(sc.threshold || 100);
      if (1000 > thr) { const bi = (sc.action || {})['block-ip']; logThreat(W, st, { when: P.now(), type: 'scan', name: 'TCP Port scan(8001)', id: 8001, sev: 'critical', action: act === 'block-ip' ? 'block-ip' : act === 'block' ? 'drop' : act, from: E.zone, to: E.zone, src: h.ip, dst: dq.ip, sport: 0, dport: 0, proto: 'tcp', app: 'not-applicable', rule: '' });
        if (act === 'block-ip') d.rt.blocked[h.ip] = { until: Date.now() + 1000 * +((bi && bi.duration) || 120), zone: E.zone, by: zpn }; zp = { act }; } } } }
  const lines = []; let open = 0; for (const p of TOP) { if (zp && (zp.act === 'block' || zp.act === 'block-ip') && p > 25) { continue; } const r = hostSend(W, h, { dst, proto: 'tcp', dport: p, app: 'incomplete' }); if (r.ok) { open++; lines.push(pad(p + '/tcp', 9) + pad('open', 6) + ({ 21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'domain', 80: 'http', 443: 'https', 3389: 'ms-wbt-server', 8080: 'http-proxy', 3306: 'mysql' }[p] || 'unknown')); } }
  return 'Starting Nmap 7.94 ( https://nmap.org ) at ' + P.now() + '\nNmap scan report for ' + t + ' (' + dq.ip + ')\nHost is up (0.012s latency).\n' + (open ? 'Not shown: ' + (1000 - open) + ' filtered tcp ports (no-response)\nPORT     STATE SERVICE\n' + lines.join('\n') : 'All 1000 scanned ports on ' + t + ' are in ignored states.\nNot shown: 1000 filtered tcp ports (no-response)') + '\n\nNmap done: 1 IP address (1 host up) scanned in ' + (zp ? '201.33' : '21.07') + ' seconds';
}
P.nmap = cmdNmap;
P.host = (S, h, line) => {
  const W = h.W || P._W; if (!W) return 'lab error: no network';
  let args = line.trim().split(/\s+/).filter(Boolean); if (!args.length) return ''; if (args[0] === 'sudo') args = args.slice(1); const cmd = args.shift();
  switch (cmd) {
    case 'ping': return cmdPing(W, h, args);
    case 'curl': case 'wget': return cmdCurl(W, h, cmd === 'wget' ? args.concat(['-s']) : args);
    case 'nslookup': return cmdLookup(W, h, args, 'ns'); case 'dig': case 'host': return cmdLookup(W, h, args, 'dig');
    case 'ssh': return cmdSsh(W, h, args, S); case 'nc': case 'ncat': return cmdNc(W, h, args);
    case 'telnet': { const r = cmdConnect(W, h, args[0] || '', +(args[1] || 23), 'telnet'); return r.err ? 'telnet: ' + r.err : r.r.ok ? 'Trying ' + r.ip + '...\nConnected to ' + args[0] + '.\nConnection closed by foreign host.' : 'Trying ' + r.ip + '...\ntelnet: Unable to connect to remote host: ' + (r.r.code === 'refused' ? 'Connection refused' : 'Connection timed out'); }
    case 'traceroute': case 'tracepath': case 'mtr': return cmdTrace(W, h, args);
    case 'nmap': return h.seg === 'inet' ? cmdNmap(W, h, args) : 'nmap: command not found';
    case 'dhclient': { if (!h.dhcp) return 'dhclient: this host uses a static address'; const r = dhcp(W, h); return r.ok ? 'DHCPDISCOVER on eth0 to 255.255.255.255 port 67 interval 3\nDHCPOFFER of ' + r.ip + ' from ' + r.srv + '\nDHCPREQUEST for ' + r.ip + ' on eth0 to 255.255.255.255 port 67\nDHCPACK of ' + r.ip + ' from ' + r.srv + '\nbound to ' + r.ip + ' -- renewal in 43200 seconds.' + (r.gw ? '' : '\n(no router option received: no default route)') + (r.dns ? '' : '\n(no domain-name-servers option received)') : 'DHCPDISCOVER on eth0 to 255.255.255.255 port 67 interval 3\nDHCPDISCOVER on eth0 to 255.255.255.255 port 67 interval 7\nDHCPDISCOVER on eth0 to 255.255.255.255 port 67 interval 12\nNo DHCPOFFERS received.\n(' + r.why + ')'; }
    case 'ip': case 'ifconfig': { if (args[0] === 'route' || args[0] === 'r') return h.ip ? (h.gw ? 'default via ' + h.gw + ' dev eth0 proto ' + (h.dhcp ? 'dhcp' : 'static') + '\n' : '') + n2ip(ip2n(h.ip) & lm(h.len)) + '/' + h.len + ' dev eth0 proto kernel scope link src ' + h.ip : '';
      return '1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n    inet 127.0.0.1/8 scope host lo\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    link/ether ' + h.mac + ' brd ff:ff:ff:ff:ff:ff' + (h.vlan ? ' (access VLAN ' + h.vlan + ')' : '') + (h.ip ? '\n    inet ' + h.ip + '/' + h.len + ' brd ' + n2ip((ip2n(h.ip) | ~lm(h.len)) >>> 0) + ' scope global ' + (h.dhcp ? 'dynamic ' : '') + 'eth0' : ''); }
    case 'cat': if (args[0] === '/etc/resolv.conf') return h.dns ? 'nameserver ' + h.dns : '# no nameservers'; if (args[0] === '/etc/hostname') return h.hn || h.name.toLowerCase(); return 'cat: ' + (args[0] || '') + ': No such file or directory';
    case 'hostname': return h.hn || h.name.toLowerCase(); case 'whoami': return h.user || 'user';
    case 'clear': return ''; case 'exit': case 'logout': return '';
    case 'help': return 'Available commands: ping, curl, wget, nslookup, dig, ssh, nc, telnet, traceroute' + (h.seg === 'inet' ? ', nmap' : '') + (h.dhcp ? ', dhclient' : '') + ', ip a, ip route, cat /etc/resolv.conf, hostname';
    default: return cmd + ': command not found';
  }
};

/* ---------- operational mode ---------- */
const OPT = { configure: {}, exit: {}, quit: {}, ping: { source: { '<ip>': {} }, count: { '<n>': {} }, host: { '<ip>': {} } }, traceroute: { source: { '<ip>': {} }, host: { '<ip>': {} } },
  show: { system: { info: {}, resources: {} }, interface: { all: {}, '<name>': {} }, routing: { route: { type: { static: {}, connect: {}, host: {} } }, summary: {}, fib: {}, 'path-monitor': {} }, session: { all: { filter: { source: {}, destination: {}, application: {}, rule: {} } }, id: { '<id>': {} }, info: {} },
    log: { traffic: {}, threat: {}, url: {}, system: {}, config: {}, data: {} }, running: { 'security-policy': {}, 'nat-policy': {}, 'pbf-policy': {}, 'decryption-policy': {} }, config: { running: {}, candidate: {}, diff: {} }, jobs: { all: {}, id: {} }, arp: { all: {} },
    vpn: { 'ike-sa': {}, 'ipsec-sa': {}, flow: {}, gateway: {}, tunnel: {} }, 'zone-protection': { zone: { '<zone>': {} } }, counter: { global: { filter: { delta: {}, severity: { drop: {} } } } }, dhcp: { server: { lease: { interface: { all: {} } } } }, admins: { all: {} }, clock: {}, 'high-availability': { state: {} }, user: { 'ip-user-mapping': { all: {} } }, 'dos-protection': {} },
  test: { 'security-policy-match': { from: {}, to: {}, source: {}, destination: {}, protocol: {}, 'destination-port': {}, application: {}, category: {} }, 'nat-policy-match': { from: {}, to: {}, source: {}, destination: {}, protocol: {}, 'destination-port': {}, 'to-interface': {} },
    routing: { 'fib-lookup': { 'virtual-router': { '<name>': { ip: {} } } } }, vpn: { 'ike-sa': { gateway: {} }, 'ipsec-sa': { tunnel: {} } }, 'url': { '<url>': {} } },
  request: { certificate: { generate: { 'certificate-name': {}, name: {}, algorithm: { RSA: {} }, 'rsa-nbits': { 2048: {} }, ca: { yes: {}, no: {} } } }, restart: { system: {} } },
  clear: { session: { all: {} }, log: { traffic: {}, threat: {}, url: {} }, vpn: { 'ike-sa': {}, 'ipsec-sa': {} }, counter: { global: {} } },
  set: { cli: { 'config-output-format': { default: {}, set: {}, xml: {}, json: {} }, pager: { on: {}, off: {} }, 'scripting-mode': { on: {}, off: {} } } }, check: { 'pending-changes': {} } };
const OPD = { configure: 'Manipulate software configuration information', show: 'Show operational information', test: 'Test the configuration and runtime behaviour', request: 'Make system-level requests', clear: 'Clear runtime parameters', ping: 'Ping hosts and networks',
  traceroute: 'Print the route packets take to a network host', set: 'Set operational parameters', check: 'Check status', exit: 'Exit this session', quit: 'Exit this session', system: 'Show system information', interface: 'Show interface information', routing: 'Show routing information',
  session: 'Show session information', log: 'Show logs', running: 'Show running policies', config: 'Show configuration', jobs: 'Show job information', arp: 'Show ARP entries', vpn: 'Show/test VPN state', 'zone-protection': 'Show zone protection state', counter: 'Show/clear global counters',
  admins: 'Show logged-in administrators', clock: 'Show the system clock', 'high-availability': 'Show HA state', user: 'Show User-ID mappings', 'dos-protection': 'Show DoS protection state', 'security-policy-match': 'Find the security rule that matches a flow', 'nat-policy-match': 'Find the NAT rule that matches a flow',
  url: 'Look up the category of a URL', certificate: 'Certificate requests', restart: 'Restart the firewall', cli: 'CLI settings', 'pending-changes': 'Are there uncommitted changes?', source: 'Source address', host: 'Destination host', count: 'Number of packets' };
function optWalk(text) { const t = text.trim() === '' ? [] : text.trim().split(/\s+/); const end = /\s$/.test(text) || !text; let node = OPT; const done = end ? t : t.slice(0, -1); const part = end ? '' : t[t.length - 1];
  for (const k of done) { if (node[k]) node = node[k]; else { const ph = Object.keys(node).find(x => x.startsWith('<')); if (ph) node = node[ph]; else if (Object.keys(node).length === 0) return { node: {}, part: '' }; } } return { node, part }; }
P.opHelp = text => { const { node, part } = optWalk(text); const ks = Object.keys(node).filter(k => k.startsWith(part) || k.startsWith('<')); return ks.map(k => (k.startsWith('<') ? '  ' : (Object.keys(node[k]).length ? '> ' : '+ ')) + pad(k, 26) + (OPD[k] || (k.startsWith('<') ? 'Value' : P.desc(k)))).concat(['  <Enter>                    Finish input', '  |                          Pipe through a command']).join('\n'); };
P.opComplete = text => { const { node, part } = optWalk(text); const m = Object.keys(node).filter(k => !k.startsWith('<') && k.startsWith(part)); if (!m.length) return null; let pre = m[0]; for (const k of m) while (!k.startsWith(pre)) pre = pre.slice(0, -1); return text.slice(0, text.length - part.length) + (m.length === 1 ? m[0] + ' ' : pre); };
const kv = (toks, k) => { const i = toks.indexOf(k); return i >= 0 ? toks[i + 1] : undefined; };
const line = '--------------------------------------------------------------------------------';
P.op = (S, f, d, raw, fromCfg) => {
  const W = d.W || P._W; let text = raw.trim(); if (!text) return '';
  let pipe = null; const pm = text.match(/^(.*?)\s*\|\s*(match|except)\s+(.+)$/); if (pm) { text = pm[1]; pipe = { k: pm[2], re: pm[3].replace(/^"|"$/g, '') }; }
  let out = opRun(S, f, d, W, text, fromCfg);
  if (pipe && typeof out === 'string') { const re = pipe.re.toLowerCase(); out = out.split('\n').filter(l => l.toLowerCase().includes(re) === (pipe.k === 'match')).join('\n'); }
  return out;
};
function opRun(S, f, d, W, text, fromCfg) {
  const T = P.tokenize(text).map(t => t.v); const j = T.join(' '); const st = () => state(W);
  if (T[0] === 'configure') { if (fromCfg) return 'Invalid syntax.'; return P.enterCfg(S, f); }
  if (T[0] === 'exit' || T[0] === 'quit') return '';
  if (T[0] === 'commit') return 'Unknown command: commit\n(commit is a configuration-mode command: type "configure" first)';
  if (/^set cli config-output-format (set|default|xml|json)$/.test(j)) { d.rt.cli.fmt = T[3] === 'set' ? 'set' : 'default'; return ''; }
  if (/^set cli (pager|scripting-mode) (on|off)$/.test(j)) return '';
  if (j === 'check pending-changes') return JSON.stringify(d.c) === JSON.stringify(d.run) ? 'no' : 'yes';
  if (j === 'show clock') return new Date().toString().replace(/ GMT.*$/, '');
  if (j === 'show system info') { const R = d.run; const s = ((R.deviceconfig || {}).system) || {}; return ['hostname: ' + P.hostname(d), 'ip-address: ' + MGMT.ip, 'public-ip-address: unknown', 'netmask: 255.255.255.0', 'default-gateway: 192.168.1.254', 'ipv6-address: unknown', 'mac-address: ' + d.mac + ':00', 'time: ' + new Date().toString().replace(/ GMT.*$/, ''), 'uptime: 0 days, 3:12:45', 'family: vm', 'model: PA-VM', 'serial: ' + d.serial, 'vm-mac-base: 7c:89:c3:0a:4e:00', 'vm-cpuid: KVM:A10F0000FFFB8B1F', 'vm-license: VM-300', 'sw-version: 11.1.2', 'global-protect-client-package-version: 6.2.1', 'app-version: 8890-9023', 'av-version: 4987-5506', 'threat-version: 8890-9023', 'wildfire-version: 912345-916012', 'url-filtering-version: 20261218.20012', 'logdb-version: 11.1.2', 'platform-family: vm', 'vpn-disable-mode: off', 'multi-vsys: off', 'operational-mode: normal', 'device-certificate-status: Valid', 'timezone: ' + (s.timezone || 'UTC'), 'dns-primary: ' + (((s['dns-setting'] || {}).servers || {}).primary || 'none')].join('\n'); }
  if (T[0] === 'show' && T[1] === 'interface') return showIf(W, st(), T[2] || 'all');
  if (/^show routing route/.test(j)) return showRoutes(st(), kv(T, 'type'));
  if (j === 'show routing summary') { const s = st(); return Object.values(s.vrs).map(v => 'VIRTUAL ROUTER: ' + v.name + '\n  Route Table:\n    All Routes: ' + v.rt.filter(r => r.type !== 'S' || r.valid).length + '\n    Active Routes: ' + v.rt.filter(r => r.type !== 'S' || r.valid).length + '\n    Static: ' + v.rt.filter(r => r.type === 'S' && r.valid).length + '\n    Connected: ' + v.rt.filter(r => r.type === 'C').length).join('\n\n') || 'no virtual router'; }
  if (j === 'show routing path-monitor') { const s = st(); const e = Object.entries(s.pm); if (!e.length) return 'no static route with path monitoring'; return e.map(([k, v]) => 'static route ' + k + ': ' + (v.up ? 'Up' : 'Down') + '\n' + v.dests.map(x => '  ' + pad(x.name, 16) + pad(x.dst, 18) + 'source ' + pad(x.src || '-', 16) + (x.up ? 'Success' : 'Failed')).join('\n')).join('\n'); }
  if (/^show routing fib/.test(j)) return showRoutes(st(), null, true);
  if (/^test routing fib-lookup/.test(j)) { const s = st(); const vr = kv(T, 'virtual-router'); const ip = kv(T, 'ip'); if (!vr || !ip || ip2n(ip) == null) return 'Invalid syntax.'; const v = s.vrs[vr]; if (!v) return 'Server error : virtual router ' + vr + ' does not exist';
    const r = lpm(v, ip2n(ip)); return line + '\nruntime route lookup\n' + line + '\nvirtual-router:   ' + vr + '\ndestination:      ' + ip + '\nresult:           ' + (r ? '\n     ' + (r.local ? 'local' : r.nh != null ? 'via ' + n2ip(r.nh) + ' interface ' + r.if : 'interface ' + r.if) + ', source ' + n2ip(ifIp(s.ifs[r.if]) || 0) + ', metric ' + r.metric : 'no route found') + '\n' + line; }
  if (/^show session all/.test(j)) return showSess(d, T);
  if (/^show session id \d+$/.test(j)) { const x = d.rt.sess.find(s => s.id === +T[3]); if (!x) return 'Session ' + T[3] + ' is not valid'; return 'Session        ' + x.id + '\n\n        c2s flow:\n                source:      ' + x.src + ' [' + x.from + ']\n                dst:         ' + x.dst + '\n                proto:       ' + ({ tcp: 6, udp: 17, icmp: 1 }[x.proto]) + '\n                sport:       ' + x.sport + '           dport:      ' + x.dport + '\n                state:       ' + x.state + '         type:       FLOW\n\n        s2c flow:\n                source:      ' + x.ndst + ' [' + x.to + ']\n                dst:         ' + x.nsrc + '\n\n        start time                           : ' + x.when + '\n        application                          : ' + x.app + '\n        rule                                 : ' + x.rule + '\n        session to be logged at end          : True\n        layer7 processing                    : enabled\n        session decrypted                    : ' + (x.dec ? 'True' : 'False') + '\n        ingress interface                    : ' + x.ingress + '\n        egress interface                     : ' + x.egress; }
  if (j === 'show session info') return 'Number of sessions supported:   256000\nNumber of active sessions:      ' + d.rt.sess.filter(s => s.state === 'ACTIVE').length + '\nSession table utilization:      0%';
  if (j === 'clear session all') { const n = d.rt.sess.length; d.rt.sess = []; return 'Number of sessions that match filter: ' + n + '\nNumber of sessions cleared: ' + n; }
  if (T[0] === 'show' && T[1] === 'log') return showLog(d, T[2], T.slice(3));
  if (/^clear log (traffic|threat|url)$/.test(j)) { d.rt.logs[T[2]] = []; return ''; }
  if (/^show running (security|nat|pbf|decryption)-policy$/.test(j)) return showRunning(st(), T[2].replace(/-policy$/, ''));
  if (/^show config (running|candidate|diff)/.test(j)) { const which = T[2]; const fmt = d.rt.cli.fmt; if (which === 'diff') { const a = P.fmtSet(d.run), b = P.fmtSet(d.c); const as = new Set(a), bs = new Set(b); return a.filter(x => !bs.has(x)).map(x => '-' + x.slice(3)).concat(b.filter(x => !as.has(x)).map(x => '+' + x.slice(3))).join('\n') || 'no differences'; }
    const cfg = which === 'running' ? d.run : d.c; return fmt === 'set' ? P.fmtSet(cfg).join('\n') : 'config {\n' + P.showCfg(cfg, [], 'default').split('\n').map(l => '  ' + l).join('\n') + '\n}'; }
  if (/^show jobs (all|processed|pending)$/.test(j)) return 'Enqueued              Dequeued           ID  PositionInQ                              Type                         Status Result Completed\n' + '-'.repeat(120) + '\n' + d.rt.jobs.slice().reverse().map(x => pad(x.when, 22) + pad(x.when.slice(11), 19) + pad(String(x.id), 4) + pad('', 41) + pad(x.type, 29) + pad(x.status, 7) + pad(x.result, 7) + '100%').join('\n');
  if (/^show jobs id \d+$/.test(j)) { const x = d.rt.jobs.find(y => y.id === +T[3]); return x ? 'Enqueued: ' + x.when + '\nType: ' + x.type + '\nStatus: ' + x.status + '\nResult: ' + x.result : 'Server error : job ' + T[3] + ' not found'; }
  if (j === 'show arp all') return showArp(W, st());
  if (T[0] === 'show' && T[1] === 'vpn') return showVpn(W, st(), T[2]);
  if (/^test vpn (ike-sa|ipsec-sa)/.test(j)) { const s = st(); const t = Object.values(s.tun); if (!t.length) return 'No tunnel configured'; for (const x of t) P.syslog(d, 'vpn', x.up ? 'informational' : 'high', x.up ? 'IKEv2 IKE SA negotiation is completed as initiator, non-rekey. Established SA: ' + x.local + '[500]-' + x.peer + '[500] gateway ' + x.gw : x.why + ' (gateway ' + (x.gw || '') + ')');
    return 'Start time: ' + new Date().toString().replace(/ GMT.*$/, '') + '\nInitiate ' + t.length + ' ' + (T[2] === 'ike-sa' ? 'IKE' : 'IPsec') + ' SA.'; }
  if (/^clear vpn (ike-sa|ipsec-sa)/.test(j)) return 'Delete IKE SA: Total 1 gateways found. 1 ike sa found.';
  if (/^show zone-protection zone \S+$/.test(j)) return showZp(st(), T[3]);
  if (/^show counter global/.test(j)) { const e = Object.entries(d.rt.ctr); return 'Global counters:\nElapsed time since last sampling: 12.401 seconds\n\nname                                   value     rate severity  category  aspect    description\n' + '-'.repeat(110) + '\n' + (e.map(([k, v]) => pad(k, 39) + pad(String(v), 10) + pad('0', 5) + pad('drop', 10) + pad('flow', 10) + pad('parse', 10) + k.replace(/_/g, ' ')).join('\n') || 'no counters') + '\nTotal counters shown: ' + e.length; }
  if (/^clear counter global$/.test(j)) { d.rt.ctr = {}; return ''; }
  if (/^show dhcp server lease/.test(j)) { const e = Object.entries(d.rt.leases); if (!e.length) return 'No lease'; return e.map(([k, v]) => 'interface: "' + k + '"\nAllocated IPs: ' + v.length + ', Total number of IPs in pool: 101. 0.9901% used\n  ip                mac                 state       duration   lease time\n' + v.map(l => '  ' + pad(l.ip, 18) + pad(l.mac, 20) + pad('committed', 12) + pad('0', 11) + l.when).join('\n')).join('\n'); }
  if (/^show admins/.test(j)) return ' Admin          From             Client Session-start    Idle-for  Session-expiry\n' + '-'.repeat(86) + '\n admin          console          CLI    ' + P.now().slice(5) + '  00:00:00s ' + P.now().slice(5);
  if (j === 'show high-availability state') return 'HA not enabled';
  if (/^show user ip-user-mapping/.test(j)) return 'IP              Vsys   From    User                             IdleTimeout(s) MaxTimeout(s)\n--------------- ------ ------- -------------------------------- -------------- -------------\nTotal: 0 users';
  if (/^test security-policy-match/.test(j)) return testSec(W, st(), T);
  if (/^test nat-policy-match/.test(j)) return testNat(W, st(), T);
  if (/^test url /.test(j)) { const u = parseUrl(T[2] || ''); if (!u) return 'Invalid syntax.'; const s = st(); return u.host + u.path + ' ' + catsOf(W, s.R, u.host, u.path).join(' ') + ' (Base db) expires in 86400 seconds'; }
  if (T[0] === 'ping') return fwPing(W, d, T);
  if (T[0] === 'traceroute') { const src = kv(T, 'source'), host = kv(T, 'host'); if (!host) return 'Invalid syntax.'; if (!src) return 'traceroute to ' + host + ' (' + host + '), 30 hops max\n 1  192.168.1.1 (192.168.1.1)  !N  !N  !N\n(the management interface has no route to this network: use "traceroute source <dataplane IP> host ' + host + '")';
    const ip = ip2n(P.resolveName(W, host) || host); const r = fwSend(W, ip2n(src), { dst: ip, proto: 'udp', dport: 33434, app: 'traceroute' }); return 'traceroute to ' + host + ' (' + n2ip(ip) + '), 30 hops max, 40 byte packets\n' + (r.ok ? (r.hops || []).filter(x => x !== n2ip(ip)).map((x, i) => ' ' + (i + 1) + '  ' + x + '  ' + ms() + ' ms').join('\n') + '\n ' + ((r.hops || []).filter(x => x !== n2ip(ip)).length + 1) + '  ' + n2ip(ip) + '  ' + ms() + ' ms' : ' 1  * * *\n 2  * * *\n 3  * * *'); }
  if (T[0] === 'request' && T[1] === 'certificate' && T[2] === 'generate') { const n = kv(T, 'certificate-name'), cn = kv(T, 'name'); if (!n || !cn) return 'Invalid syntax.\n(request certificate generate certificate-name <name> name <common-name> algorithm RSA rsa-nbits 2048 [ca yes])';
    d.c.shared = d.c.shared || {}; d.c.shared.certificate = (d.c.shared.certificate || []).filter(c => c['@name'] !== n); d.c.shared.certificate.push({ '@name': n, 'common-name': cn, algorithm: kv(T, 'algorithm') || 'RSA', ca: kv(T, 'ca') === 'yes' ? 'yes' : 'no', 'not-valid-after': 'Dec 18 00:00:00 2027 GMT', issuer: kv(T, 'signed-by') || cn, subject: cn });
    return 'Successfully generated certificate ' + n + ' (CN=' + cn + (kv(T, 'ca') === 'yes' ? ', CA' : '') + ').\nThe certificate is in the candidate configuration: commit to apply it.'; }
  if (j === 'request restart system') { const out = P.reload({ d, S }); return out; }
  return T.length ? 'Unknown command: ' + T[0] + (OPT[T[0]] ? ' ' + (T[1] || '') : '') : '';
}
function fwPing(W, d, T) { const src = kv(T, 'source'), host = kv(T, 'host'); const n = +(kv(T, 'count') || 5); if (!host) return 'Invalid syntax.';
  const ipS = P.resolveName(W, host) || host; const ip = ip2n(ipS); if (ip == null) return 'ping: unknown host ' + host;
  const head = 'PING ' + host + ' (' + n2ip(ip) + ') ' + (src ? 'from ' + src + ' ' : '') + '56(84) bytes of data.';
  if (!src) { if (inNet(ip, ip2n('192.168.1.0'), 24)) return head + '\n' + Array.from({ length: n }, (_, i) => '64 bytes from ' + n2ip(ip) + ': icmp_seq=' + (i + 1) + ' ttl=64 time=0.' + (3 + i) + ' ms').join('\n') + '\n\n--- ' + host + ' ping statistics ---\n' + n + ' packets transmitted, ' + n + ' received, 0% packet loss';
    return head + '\n' + Array.from({ length: Math.min(n, 3) }, (_, i) => 'From ' + MGMT.ip + ' icmp_seq=' + (i + 1) + ' Destination Host Unreachable').join('\n') + '\n\n--- ' + host + ' ping statistics ---\n' + n + ' packets transmitted, 0 received, +' + Math.min(n, 3) + ' errors, 100% packet loss\n(ping without "source" uses the management interface ' + MGMT.ip + ', which has no route to this network)'; }
  if (ip2n(src) == null) return 'Invalid syntax.';
  const r = fwSend(W, ip2n(src), { dst: ip, proto: 'icmp', app: 'ping' }); if (r.code === 'nonet') return 'ping: bind: Cannot assign requested address';
  return head + '\n' + (r.ok ? Array.from({ length: n }, (_, i) => '64 bytes from ' + n2ip(ip) + ': icmp_seq=' + (i + 1) + ' ttl=' + (r.ttl || 64) + ' time=' + ms() + ' ms').join('\n') : '') + '\n\n--- ' + host + ' ping statistics ---\n' + n + ' packets transmitted, ' + (r.ok ? n : 0) + ' received, ' + (r.ok ? 0 : 100) + '% packet loss, time ' + (n * 1000 - 3) + 'ms';
}
function showIf(W, s, which) {
  const d = fwOf(W);
  if (which !== 'all') { const i = s.ifs[which]; const phys = P.PORTS.includes(which); if (!i && !phys) return 'Server error : interface ' + which + ' does not exist';
    return line + '\nName: ' + which + ', ID: ' + (16 + P.PORTS.indexOf(which.split('.')[0])) + ', ' + (i && i.tag ? '802.1q tag: ' + i.tag : '') + '\nLink status:\n  Runtime link speed/duplex/state: ' + (segOfPort[which.split('.')[0]] ? '10000/full/up' : 'unknown/unknown/down') + '\n' + line + '\nOperation mode: ' + (i ? 'layer3' : 'none') + '\nVirtual router ' + ((i && i.vr) || 'N/A') + '\nZone: ' + ((i && i.zone) || 'N/A') + ', virtual system: vsys1\nAdjust TCP MSS: no\nInterface IP address: ' + (i && i.ips.length ? i.ips.map(a => n2ip(a.ip) + '/' + a.len).join(', ') : 'N/A') + '\nInterface management profile: ' + ((i && i.mp && i.mp['@name']) || 'N/A') + (i && i.mp ? '\n  ping: ' + (i.mp.ping === 'yes' ? 'yes' : 'no') + '  telnet: ' + (i.mp.telnet === 'yes' ? 'yes' : 'no') + '  ssh: ' + (i.mp.ssh === 'yes' ? 'yes' : 'no') + '  http: ' + (i.mp.http === 'yes' ? 'yes' : 'no') + '  https: ' + (i.mp.https === 'yes' ? 'yes' : 'no') + '\n  snmp: ' + (i.mp.snmp === 'yes' ? 'yes' : 'no') + '  response-pages: ' + (i.mp['response-pages'] === 'yes' ? 'yes' : 'no') + '\n  permitted ip: ' + ((i.mp['permitted-ip'] || []).map(x => x['@name']).join(', ') || 'any') : '') + '\n' + line; }
  const hw = P.PORTS.map((p, k) => pad(p, 24) + pad(String(16 + k), 6) + pad(segOfPort[p] ? '10000/full/up' : 'ukn/ukn/down(autoneg)', 30) + d.mac + ':' + (16 + k).toString(16)).join('\n');
  const lg = Object.values(s.ifs).map(i => pad(i.name, 20) + pad(String(i.tun ? 256 + (+i.name.split('.')[1] || 0) : 16 + P.PORTS.indexOf((i.phys || '').split('.')[0])), 6) + pad('1', 5) + pad(i.zone || 'N/A', 17) + pad(i.vr ? 'vr:' + i.vr : 'N/A', 25) + pad(String(i.tag || 0), 7) + (i.ips.map(a => n2ip(a.ip) + '/' + a.len).join(',') || 'N/A')).join('\n');
  return 'total configured hardware interfaces: 8\n\nname                    id    speed/duplex/state            mac address\n' + line + '\n' + hw + '\n\naggregation groups: 0\n\n\ntotal configured logical interfaces: ' + Object.keys(s.ifs).length + '\n\nname                id    vsys zone             forwarding               tag    address\n------------------- ----- ---- ---------------- ------------------------ ------ ------------------\n' + lg;
}
function showRoutes(s, type, fib) {
  const out = ['flags: A:active, ?:loose, C:connect, H:host, S:static, ~:internal, R:rip, O:ospf, B:bgp,', '       Oi:ospf intra-area, Oo:ospf inter-area, O1:ospf ext-type-1, O2:ospf ext-type-2, E:ecmp, M:multicast', ''];
  for (const v of Object.values(s.vrs)) { out.push('', 'VIRTUAL ROUTER: ' + v.name + ' (id 1)', '  ==========', 'destination                                 nexthop                                 metric flags      age   interface          next-AS');
    const rs = v.rt.filter(r => !type || (type === 'static' && r.type === 'S') || (type === 'connect' && r.type === 'C') || (type === 'host' && r.type === 'H')).filter(r => !fib || r.type !== 'S' || r.valid).sort((a, b) => a.net - b.net || a.len - b.len);
    for (const r of rs) out.push(pad(n2ip(r.net) + '/' + r.len, 44) + pad(r.nh != null ? n2ip(r.nh) : r.type === 'H' ? '0.0.0.0' : r.disc ? 'discard' : n2ip(ifIp(s.ifs[r.if]) || 0), 40) + pad(String(r.metric), 7) + pad((r.type !== 'S' || r.valid ? 'A ' : '? ') + r.type, 11) + pad('', 6) + (r.type === 'H' ? '' : r.if || '') + (r.pm && !r.pm.up ? '   (path monitor: down)' : r.type === 'S' && !r.valid ? '   (next hop unresolved)' : ''));
    out.push('total routes shown: ' + rs.length); }
  return Object.keys(s.vrs).length ? out.join('\n') : 'no virtual router is configured';
}
function showSess(d, T) { const fi = T.indexOf('filter'); let l = d.rt.sess.slice(-40); if (fi >= 0) { const src = kv(T, 'source'), dst = kv(T, 'destination'), app = kv(T, 'application'), rule = kv(T, 'rule'); l = l.filter(x => (!src || x.src === src) && (!dst || x.dst === dst) && (!app || x.app === app) && (!rule || x.rule === rule)); }
  if (!l.length) return 'No Active Sessions';
  return line + '\nID          Application    State   Type Flag  Src[Sport]/Zone/Proto (translated IP[Port])\nVsys                                          Dst[Dport]/Zone (translated IP[Port])\n' + line + '\n' + l.map(x => pad(String(x.id), 12) + pad(x.app, 15) + pad(x.state, 8) + pad('FLOW', 5) + pad(x.nsrc !== x.src ? 'NS' : x.ndst !== x.dst ? 'ND' : '', 6) + x.src + '[' + x.sport + ']/' + x.from + '/' + ({ tcp: 6, udp: 17, icmp: 1 }[x.proto]) + '  (' + x.nsrc + '[' + x.nsport + '])\n' + pad('vsys1', 46) + x.dst + '[' + x.dport + ']/' + x.to + '  (' + x.ndst + '[' + x.ndport + '])').join('\n'); }
function showLog(d, type, f) {
  const L = d.rt.logs[type]; if (!L) return 'Invalid syntax.'; let l = L.slice();
  const flt = []; for (let i = 0; i < f.length; i++) { if (['equal', 'in', 'eq'].includes(f[i + 1])) { flt.push([f[i], f[i + 2]]); i += 2; } }
  const map = { rule: 'rule', src: 'src', dst: 'dst', app: 'app', action: 'action', from: 'from', to: 'to', 'zone.src': 'from', 'zone.dst': 'to', port: 'dport', 'port.dst': 'dport', severity: 'sev', 'threatid': 'id', category: 'cat' };
  for (const [k, v] of flt) { const key = map[k] || k; l = l.filter(x => String(x[key] || '').split(',').includes(String(v)) || String(x[key]) === String(v)); }
  if (f.includes('backward')) l.reverse(); l = l.slice(-30);
  if (!l.length) return 'No logs to display';
  if (type === 'traffic') return 'Time                App             From            Src Port          Source\nRule                Action          To              Dst Port          Destination\n                    Src User        Dst User                          End Reason\n' + '='.repeat(116) + '\n' + l.map(x => pad(x.when, 20) + pad(x.app, 16) + pad(x.from, 16) + pad(String(x.sport), 18) + x.src + (x.natsrc ? ' (nat ' + x.natsrc + ')' : '') + '\n' + pad(x.rule, 20) + pad(x.action, 16) + pad(x.to, 16) + pad(String(x.dport), 18) + x.dst + (x.natdst ? ' (nat ' + x.natdst + ')' : '') + '\n' + pad('', 20) + pad('', 16) + pad('', 34) + (x.reason || '')).join('\n\n');
  if (type === 'threat') return 'Time                Type      From            Src Port   Source\nID                  Action    To              Dst Port   Destination\nSeverity            Name\n' + '='.repeat(100) + '\n' + l.map(x => pad(x.when, 20) + pad(x.type, 10) + pad(x.from, 16) + pad(String(x.sport), 11) + x.src + '\n' + pad(String(x.id), 20) + pad(x.action, 10) + pad(x.to, 16) + pad(String(x.dport), 11) + x.dst + '\n' + pad(x.sev, 20) + x.name + '   rule: ' + (x.rule || '')).join('\n\n');
  if (type === 'url') return 'Time                Action          From            Source\nRule                Category        To              Destination\nURL\n' + '='.repeat(100) + '\n' + l.map(x => pad(x.when, 20) + pad(x.action, 16) + pad(x.from, 16) + x.src + '\n' + pad(x.rule, 20) + pad(x.cat.split(',').filter(c => c !== 'any').join(','), 16) + pad(x.to, 16) + x.dst + '\n' + x.url).join('\n\n');
  if (type === 'data') return l.map(x => x.when + '  ' + x.action + '  ' + x.type + '  ' + x.file + '  ' + x.src + ' -> ' + x.dst + '  rule ' + x.rule).join('\n');
  if (type === 'system') return 'Time                Severity Subtype Object EventID ID Description\n' + '='.repeat(100) + '\n' + l.map(x => pad(x.when, 20) + pad(x.sev, 9) + pad(x.type, 8) + x.msg).join('\n');
  if (type === 'config') return 'Time                Administrator  Host     Command  Result     Path\n' + '='.repeat(100) + '\n' + l.map(x => pad(x.when, 20) + pad('admin', 15) + pad('console', 9) + pad(x.cmd, 9) + pad(x.res, 11) + x.path).join('\n');
  return '';
}
function showRunning(s, which) { const R = s.R;
  if (which === 'security') { const rs = rules(R, 'security'); const out = rs.map(r => '"' + r['@name'] + '; index: ' + (rs.indexOf(r) + 1) + '" {\n        from ' + (r.from || []).join(',') + ';\n        source [ ' + (r.source || []).join(' ') + ' ];\n        to ' + (r.to || []).join(',') + ';\n        destination [ ' + (r.destination || []).join(' ') + ' ];\n        category [ ' + (r.category || ['any']).join(' ') + ' ];\n        application/service [ ' + (r.application || []).join(' ') + ' / ' + (r.service || []).join(' ') + ' ];\n        action ' + (r.action || 'allow') + ';\n        terminal yes;\n        ' + (r.disabled === 'yes' ? 'disabled yes;\n' : '') + '}');
    out.push('"intrazone-default; index: ' + (rs.length + 1) + '" {\n        from any;\n        to any; (intrazone)\n        action ' + ((ent(rules(R, 'default-security-rules'), 'intrazone-default') || {}).action || 'allow') + ';\n}', '"interzone-default; index: ' + (rs.length + 2) + '" {\n        from any;\n        to any; (interzone)\n        action ' + ((ent(rules(R, 'default-security-rules'), 'interzone-default') || {}).action || 'deny') + ';\n}'); return out.join('\n\n'); }
  const fmt = (o, ind) => Object.entries(o).filter(([k]) => k !== '@name').map(([k, v]) => Array.isArray(v) ? ind + k + ' ' + (v.length === 1 && typeof v[0] !== 'object' ? v[0] : '[ ' + v.map(x => typeof x === 'object' ? x['@name'] : x).join(' ') + ' ]') + ';' : v && typeof v === 'object' ? (Object.keys(v).length ? ind + k + ' {\n' + fmt(v, ind + '    ') + '\n' + ind + '}' : ind + k + ';') : ind + k + ' ' + v + ';').join('\n');
  const rs = rules(R, which); if (!rs.length) return 'no ' + which + ' rules'; return rs.map((r, i) => '"' + r['@name'] + '; index: ' + (i + 1) + '" {\n' + fmt(r, '        ') + '\n}').join('\n\n'); }
function showArp(W, s) { const rows = []; for (const i of Object.values(s.ifs)) { if (!i.up || i.tun || i.lo) continue; for (const a of i.ips) { if (i.seg === 'isp1' || i.seg === 'isp2') { const g = ip2n(ISP[i.seg].gw); if (inNet(g, a.net, a.len)) rows.push([i.name, ISP[i.seg].gw, '00:1c:7f:' + (i.seg === 'isp1' ? '4a:01:01' : '4b:02:01'), i.phys, 'c']); }
      for (const h of hosts(W)) if (h.seg === i.seg && (h.vlan || 0) === i.tag && h.ip && inNet(ip2n(h.ip), a.net, a.len)) rows.push([i.name, h.ip, h.mac, i.phys, 'c']); } }
  return 'maximum of entries supported :      2500\ndefault timeout:                    1800 seconds\ntotal ARP entries in table :        ' + rows.length + '\ntotal ARP entries shown :           ' + rows.length + '\nstatus: s - static, c - complete, e - expiring, i - incomplete\n\ninterface         ip address      hw address        port              status   ttl\n' + line + '\n' + rows.map(r => pad(r[0], 18) + pad(r[1], 16) + pad(r[2], 18) + pad(r[3], 18) + pad(r[4], 9) + '1756').join('\n'); }
function showVpn(W, s, which) { const t = Object.values(s.tun); if (!t.length) return 'No IKE gateway or IPsec tunnel is configured';
  if (which === 'ike-sa' || which === 'gateway') return 'IKEv2 SAs\nGateway ID      Peer-Address           Gateway Name           Role SN       Algorithm             Established     Expiration      Xt Child  ST\n----------      ------------           ------------           ---- --       ---------             -----------     ----------      -- -----  --\n' + t.map((x, i) => pad(String(i + 1), 16) + pad(x.peer || '-', 23) + pad(x.gw || '-', 23) + pad('Init', 5) + pad(String(i + 2), 9) + pad(x.ike && x.ike.enc ? 'PSK/' + x.ike.dh.replace('group', 'DH') + '/' + x.ike.enc.replace(/aes-(\d+)-(cbc|gcm)/, 'A$1') + '/' + x.ike.hash.toUpperCase() : '-', 22) + pad(x.up ? P.now().slice(5, 16) : '-', 16) + pad(x.up ? 'in 8 hours' : '-', 16) + pad('0', 3) + pad(x.up ? '1' : '0', 7) + (x.ike && x.ike.enc ? 'Established' : 'Init')).join('\n') + (t.some(x => !x.up) ? '\n\n(last negotiation error: ' + t.filter(x => !x.up).map(x => x.why).join('; ') + ')' : '');
  if (which === 'ipsec-sa') return 'GwID/client IP  TnID   Peer-Address           Tunnel(Gateway)                                Algorithm          SPI(in)  SPI(out) life(Sec/KB)             remain-time(Sec)\n' + '-'.repeat(150) + '\n' + t.filter(x => x.up).map((x, i) => pad(String(i + 1), 17) + pad(String(i + 1), 7) + pad(x.peer, 23) + pad(x.name + '(' + x.gw + ')', 47) + pad('ESP/' + x.esp.enc.replace(/aes-(\d+)-(cbc|gcm)/, 'A$1$2').toUpperCase() + '/' + x.esp.auth.toUpperCase(), 19) + pad(x.spi, 9) + pad((parseInt(x.spi, 16) + 77).toString(16).toUpperCase(), 9) + pad('3600/Unlimited', 25) + '3412').join('\n') + '\n\nShow IPSec SA: Total ' + t.filter(x => x.up).length + ' tunnels found. ' + t.filter(x => x.up).length + ' ipsec sa found.';
  return 'total tunnels configured:                                     ' + t.length + '\nfilter - type IPSec, state any\n\ntotal IPSec tunnel configured:                                ' + t.length + '\ntotal IPSec tunnel shown:                                     ' + t.length + '\n\nname                                         id    state   local-ip        peer-ip         tunnel-i/f\n' + '-'.repeat(101) + '\n' + t.map((x, i) => pad(x.name, 45) + pad(String(i + 1), 6) + pad(x.up ? 'active' : 'init', 8) + pad(x.local || '-', 16) + pad(x.peer || '-', 16) + (x.ifn || '-')).join('\n'); }
function showZp(s, z) { const zo = s.zones[z]; if (!zo) return 'Server error : zone ' + z + ' does not exist'; const n = (zo.network || {})['zone-protection-profile']; if (!n) return 'Zone ' + z + ', vsys vsys1, profile none'; const p = ent((((s.R.network || {}).profiles || {})['zone-protection-profile']) || [], n) || {};
  const fl = p.flood || {}; const syn = fl['tcp-syn'] || {}; const sr = syn['syn-cookies'] || syn.red || {}; const sc = ent(p.scan || [], '8001');
  return line + '\nZone ' + z + ', vsys vsys1, profile ' + n + '\n' + line + '\n    tcp-syn       enabled: ' + (syn.enable === 'yes' ? 'True' : 'False') + ', ' + (syn['syn-cookies'] ? 'syn-cookies' : 'red') + ': alarm-rate ' + (sr['alarm-rate'] || 10000) + ', activate-rate ' + (sr['activate-rate'] || 10000) + ', maximal-rate ' + (sr['maximal-rate'] || 40000) + '\n    icmp          enabled: ' + ((fl.icmp || {}).enable === 'yes' ? 'True' : 'False') + '\n    udp           enabled: ' + ((fl.udp || {}).enable === 'yes' ? 'True' : 'False') + '\n    tcp port scan action: ' + (sc ? Object.keys(sc.action || { alert: 1 })[0] : 'none') + (sc ? ', threshold ' + (sc.threshold || 100) + ' in ' + (sc.interval || 2) + 's' : '') + '\n    discard ip-spoof: ' + (p['discard-ip-spoof'] === 'yes' ? 'True' : 'False'); }
function testSec(W, s, T) { const from = kv(T, 'from'), to = kv(T, 'to'), src = kv(T, 'source'), dst = kv(T, 'destination'), proto = +(kv(T, 'protocol') || 6), port = +(kv(T, 'destination-port') || 0), app = kv(T, 'application') || 'any', cat = kv(T, 'category');
  if (!from || !to || ip2n(src || '') == null || ip2n(dst || '') == null) return 'Invalid syntax.\n(test security-policy-match from <zone> to <zone> source <ip> destination <ip> protocol <n> destination-port <port> [application <app>])';
  const r = secLookup(W, s, { from, to, src: ip2n(src), dst: ip2n(dst), app, proto: proto === 6 ? 'tcp' : proto === 17 ? 'udp' : 'icmp', port, cats: cat ? [cat] : ['any'] }); const rr = r.r || {};
  if (r.def) return '"' + r.rule + '; index: ' + r.idx + '" {\n        from any;\n        to any;\n        action ' + r.action + ';\n}';
  return '"' + r.rule + '; index: ' + r.idx + '" {\n        from ' + (rr.from || []).join(',') + ';\n        source [ ' + (rr.source || []).join(' ') + ' ];\n        source-region none;\n        to ' + (rr.to || []).join(',') + ';\n        destination [ ' + (rr.destination || []).join(' ') + ' ];\n        destination-region none;\n        category [ ' + (rr.category || ['any']).join(' ') + ' ];\n        application/service [ ' + (rr.application || []).join(' ') + ' / ' + (rr.service || []).join(' ') + ' ];\n        action ' + r.action + ';\n        icmp-unreachable: no\n        terminal yes;\n}'; }
function testNat(W, s, T) { const from = kv(T, 'from'), to = kv(T, 'to'), src = kv(T, 'source'), dst = kv(T, 'destination'), proto = +(kv(T, 'protocol') || 6), port = +(kv(T, 'destination-port') || 0);
  if (!from || !to || ip2n(src || '') == null || ip2n(dst || '') == null) return 'Invalid syntax.\n(test nat-policy-match from <zone> to <zone> source <ip> destination <ip> protocol <n> destination-port <port> [to-interface <if>])';
  const r = natLookup(W, s, { from, to, egress: kv(T, 'to-interface') || ((Object.values(s.ifs).find(i => i.zone === to) || {}).name), src: ip2n(src), dst: ip2n(dst), app: 'any', proto: proto === 6 ? 'tcp' : proto === 17 ? 'udp' : 'icmp', port });
  if (!r) return 'no NAT rule matched'; const sp = sport();
  return (r.src != null ? 'Source-NAT: Rule matched: ' + r.rule + '\n' + src + ':' + sp + ' => ' + n2ip(r.src) + ':' + (r.pat ? sport() : sp) + ' (' + proto + ')\n' : '') + (r.dst != null ? 'Destination-NAT: Rule matched: ' + r.rule + '\n' + dst + ':' + port + ' => ' + n2ip(r.dst) + ':' + (r.port || port) + ' (' + proto + ')\n' : '') + (r.src == null && r.dst == null ? 'Rule matched: ' + r.rule + ' (no translation)' : ''); }

P.onCommit = d => { const W = d.W || P._W; if (!W) return; const s = state(W); for (const t of Object.values(s.tun)) P.syslog(d, 'vpn', t.up ? 'informational' : 'high', t.up ? 'IKEv2 IKE SA negotiation is completed as initiator. Established SA: ' + t.local + '[500]-' + t.peer + '[500] gateway ' + t.gw : t.why);
  for (const [k, v] of Object.entries(s.pm)) if (!v.up) P.syslog(d, 'routing', 'critical', 'Path monitor failed for static route ' + k + ': route removed'); };
})();
