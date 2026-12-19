/* NetOps Cert Lab: FortiGate — translation of the FortiOS configuration into the firewall engine (pan2.js),
   FortiOS operational commands (get / diagnose / execute) and debug flow. */
(function () {
'use strict';
const P = window.PAN, F = window.FGT; if (!P || !F) return;
const clone = F.clone, ip2n = F.ip2n, n2ip = F.n2ip, pad = F.pad;
const ENT = (arr, k) => (arr || []).find(e => String(e['@k']) === String(k));
const SAFE = s => String(s).replace(/[^A-Za-z0-9 ._-]/g, '_').slice(0, 60) || 'x';

/* ---------- interface names ---------- */
const PHYS = n => { const m = /^port(\d)$/.exec(n); return m ? 'ethernet1/' + m[1] : null; };
F.ifMap = fc => { const fw = {}, rev = {};
  const ifs = fc['system interface'] || [];
  for (const e of ifs) { const p = PHYS(e['@k']); if (p) { fw[e['@k']] = p; rev[p] = e['@k']; } }
  for (const e of ifs) if ((e.type || 'vlan') === 'vlan' && e.interface && fw[e.interface] && e.vlanid) { const n = fw[e.interface] + '.' + e.vlanid; fw[e['@k']] = n; rev[n] = e['@k']; }
  let lo = 1; for (const e of ifs) if (e.type === 'loopback') { const n = 'loopback.' + (lo++); fw[e['@k']] = n; rev[n] = e['@k']; }
  (fc['vpn ipsec phase1-interface'] || []).forEach((e, i) => { const n = 'tunnel.' + (i + 1); fw[e['@k']] = n; rev[n] = e['@k']; });
  return { fw, rev }; };
F.rev = (d, n) => ((d.ifm || {}).rev || {})[n] || n;

/* ---------- proposals ---------- */
const ENC = { aes128: 'aes-128-cbc', aes192: 'aes-192-cbc', aes256: 'aes-256-cbc', aes128gcm: 'aes-128-gcm', aes256gcm: 'aes-256-gcm', '3des': '3des', des: 'des', chacha20poly1305: 'aes-256-gcm', null: 'null' };
const p1 = list => { const enc = new Set(), hash = new Set(); for (const p of list) { const [e, h] = p.split('-'); enc.add(ENC[e] || e); hash.add((h || 'sha256').replace(/^prf/, '')); } return { encryption: [...enc], hash: [...hash] }; };
const p2 = list => { const enc = new Set(), auth = new Set(); for (const p of list) { const [e, h] = p.split('-'); enc.add(ENC[e] || e); auth.add(h ? h : 'none'); } return { encryption: [...enc], authentication: [...auth] }; };
const DEFP1 = 'aes128-sha256 aes256-sha256 aes128-sha1 aes256-sha1'.split(' '), DEFP2 = 'aes128-sha1 aes256-sha1 aes128-sha256 aes256-sha256 aes128gcm aes256gcm chacha20poly1305'.split(' ');
const listOr = (v, d) => Array.isArray(v) ? v : (v ? String(v).split(' ') : d);

/* ---------- translation ---------- */
const qexp = v => { const m = /^(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?$/.exec(String(v || '5m')); if (!m) return 300; const t = ((+m[1] || 0) * 1440 + (+m[2] || 0) * 60 + (+m[3] || 0)) * 60; return t || 300; };
F.xlate = (d) => {
  const fc = d.fc; const M = F.ifMap(fc); d.ifm = M; const IF = n => M.fw[n];
  const R = { deviceconfig: { system: {} }, 'mgt-config': { users: [] }, network: { interface: { ethernet: [], tunnel: { units: [] }, loopback: { units: [] } }, 'virtual-router': [{ '@name': 'default', interface: [], 'routing-table': { ip: { 'static-route': [] } } }], profiles: { 'interface-management-profile': [], 'zone-protection-profile': [], 'monitor-profile': [] }, ike: { 'crypto-profiles': { 'ike-crypto-profiles': [], 'ipsec-crypto-profiles': [] }, gateway: [] }, tunnel: { ipsec: [] }, dhcp: { interface: [] } },
    zone: [], address: [], 'address-group': [], service: [], 'service-group': [], profiles: { virus: [], spyware: [], vulnerability: [], 'url-filtering': [], 'custom-url-category': [] },
    rulebase: { security: { rules: [] }, nat: { rules: [] }, pbf: { rules: [] }, decryption: { rules: [] }, 'default-security-rules': { rules: [{ '@name': 'intrazone-default', action: 'deny', 'log-end': 'no' }, { '@name': 'interzone-default', action: 'deny', 'log-end': 'no' }] } },
    'log-settings': { profiles: [] }, shared: { 'log-settings': { syslog: [] }, certificate: [], 'ssl-decrypt': {} } };
  const g = fc['system global'] || {}; const sys = R.deviceconfig.system;
  sys.hostname = g.hostname || 'FortiGate-VM64'; if (g.timezone) sys.timezone = g.timezone;
  const dns = fc['system dns'] || {}; sys['dns-setting'] = { servers: { primary: dns.primary || '96.45.45.45', secondary: dns.secondary || '96.45.46.46' } };
  const ntp = fc['system ntp'] || {}; if (ntp.ntpsync !== 'disable' && ntp.type === 'custom' && (ntp.ntpserver || [])[0]) sys['ntp-servers'] = { 'primary-ntp-server': { 'ntp-server-address': ntp.ntpserver[0].server } };
  // admins and password policy
  const acc = n => ENT(fc['system accprofile'], n) || {};
  for (const a of fc['system admin'] || []) { const p = a.accprofile === 'super_admin' ? { superuser: 'yes' } : Object.entries(acc(a.accprofile)).filter(([k]) => k.endsWith('grp') || k === 'wifi').every(([, v]) => v !== 'read-write') ? { superreader: 'yes' } : { deviceadmin: [{ '@name': 'localhost.localdomain' }] };
    R['mgt-config'].users.push({ '@name': a['@k'], phash: String(a.password || '').replace(/^ENC /, ''), permissions: { 'role-based': p } }); }
  const pp = fc['system password-policy'] || {}; if (pp.status === 'enable') R['mgt-config']['password-complexity'] = { enabled: 'yes', 'minimum-length': pp['minimum-length'] || '8', 'minimum-uppercase-letters': pp['min-upper-case-letter'] || '0', 'minimum-lowercase-letters': pp['min-lower-case-letter'] || '0', 'minimum-numeric-letters': pp['min-number'] || '0', 'minimum-special-characters': pp['min-non-alphanumeric'] || '0' };
  // zones: a FortiGate interface is its own zone unless it is a member of a system zone or the SD-WAN zone
  const sd = fc['system sdwan'] || {}; const sdOn = sd.status === 'enable';
  const zmap = {}; for (const z of fc['system zone'] || []) for (const m of z.interface || []) zmap[m] = z['@k'];
  if (sdOn) for (const m of sd.members || []) if (m.interface && m.status !== 'disable') zmap[m.interface] = m.zone || 'virtual-wan-link';
  const zoneOf = n => zmap[n] || n; F.zoneOf = zoneOf;
  const zones = {}; const addZ = (z, pn) => { (zones[z] = zones[z] || []).push(pn); };
  // trusted hosts restrict management access only when every administrator has one
  const admins = fc['system admin'] || []; const th = []; let allT = admins.length > 0;
  for (const a of admins) { const t = ['trusthost1', 'trusthost2', 'trusthost3'].map(k => F.ipm(a[k])).filter(x => x && !(x.ip === 0 && x.len === 0)); if (!t.length) allT = false; th.push(...t.map(x => n2ip(x.ip & (x.len ? (0xffffffff << (32 - x.len)) >>> 0 : 0)) + '/' + x.len)); }
  const eth = {}; const vr = R.network['virtual-router'][0];
  const mgmtProf = (e) => { const aa = e.allowaccess || []; if (!aa.length) return null; const n = 'aa-' + SAFE(e['@k']); const p = { '@name': n }; for (const k of ['ping', 'https', 'ssh', 'http', 'telnet', 'snmp']) if (aa.includes(k)) p[k] = 'yes'; if (allT && th.length) p['permitted-ip'] = [...new Set(th)].map(x => ({ '@name': x })); R.network.profiles['interface-management-profile'].push(p); return n; };
  for (const e of fc['system interface'] || []) {
    const pn = IF(e['@k']); if (!pn || e['@k'] === 'mgmt') continue; const ipm = F.ipm(e.ip); const hasIp = ipm && ipm.ip !== 0;
    const body = {}; if (hasIp && (e.mode || 'static') === 'static') body.ip = [{ '@name': ipm.cidr }]; const mp = mgmtProf(e); if (mp) body['interface-management-profile'] = mp; if (e.mtu) body.mtu = e.mtu;
    if (e.type === 'loopback') { R.network.interface.loopback.units.push(Object.assign({ '@name': pn }, body)); }
    else if ((e.type || 'vlan') === 'vlan') { const par = pn.split('.')[0]; const pe = eth[par] = eth[par] || { '@name': par, layer3: {} }; (pe.layer3.units = pe.layer3.units || []).push(Object.assign({ '@name': pn, tag: String(e.vlanid) }, body)); if (e.status === 'down') { /* a disabled VLAN interface carries no traffic */ pe.layer3.units.pop(); continue; } }
    else { const pe = eth[pn] = eth[pn] || { '@name': pn, layer3: {} }; Object.assign(pe.layer3, body); if (e.status === 'down') pe['link-state'] = 'down'; }
    if (hasIp || e.type === 'loopback') { vr.interface.push(pn); addZ(zoneOf(e['@k']), pn); }
  }
  R.network.interface.ethernet = Object.values(eth);
  // IPsec (route-based, phase1-interface + phase2-interface)
  const p2s = fc['vpn ipsec phase2-interface'] || [];
  (fc['vpn ipsec phase1-interface'] || []).forEach(ph => { const tn = IF(ph['@k']); R.network.interface.tunnel.units.push({ '@name': tn }); vr.interface.push(tn); addZ(zoneOf(ph['@k']), tn);
    const ikp = Object.assign({ '@name': 'p1-' + SAFE(ph['@k']) }, p1(listOr(ph.proposal, DEFP1)), { 'dh-group': listOr(ph.dhgrp, ['14', '5']).map(x => 'group' + x) }); R.network.ike['crypto-profiles']['ike-crypto-profiles'].push(ikp);
    const ver = String(ph['ike-version'] || '1') === '2' ? 'ikev2' : 'ikev1';
    R.network.ike.gateway.push({ '@name': 'gw-' + SAFE(ph['@k']), authentication: { 'pre-shared-key': { key: F.decPsk(ph.psksecret) } }, protocol: { version: ver, [ver]: { 'ike-crypto-profile': ikp['@name'] } }, 'local-address': { interface: IF(ph.interface) || '' }, 'peer-address': { ip: ph['remote-gw'] || '' } });
    const mine = p2s.filter(x => x.phase1name === ph['@k']); const p2e = mine[0] || {};
    const ipp = { '@name': 'p2-' + SAFE(ph['@k']), esp: p2(listOr(p2e.proposal, DEFP2)), 'dh-group': p2e.pfs === 'disable' ? 'no-pfs' : 'group' + listOr(p2e.dhgrp, ['14', '5'])[0] }; R.network.ike['crypto-profiles']['ipsec-crypto-profiles'].push(ipp);
    const t = { '@name': SAFE(ph['@k']), 'auto-key': { 'ike-gateway': [{ '@name': 'gw-' + SAFE(ph['@k']) }], 'ipsec-crypto-profile': ipp['@name'] }, 'tunnel-interface': tn };
    if (!mine.length) t.disabled = 'yes';
    const px = mine.filter(x => x['src-subnet'] || x['dst-subnet']).map((x, i) => ({ '@name': 'p2-' + (i + 1), local: (F.ipm(x['src-subnet'] || '0.0.0.0 0.0.0.0') || {}).cidr || '0.0.0.0/0', remote: (F.ipm(x['dst-subnet'] || '0.0.0.0 0.0.0.0') || {}).cidr || '0.0.0.0/0' }));
    if (px.length) t['auto-key']['proxy-id'] = px;
    R.network.tunnel.ipsec.push(t); });
  for (const [z, m] of Object.entries(zones)) R.zone.push({ '@name': z, network: { layer3: m } });
  // DoS policies -> zone protection
  for (const dp of fc['firewall DoS-policy'] || []) { if (dp.status === 'disable' || !dp.interface) continue; const zn = zoneOf(dp.interface); const z = R.zone.find(x => x['@name'] === zn); if (!z) continue;
    const an = n => ENT(dp.anomaly, n) || {}; const prof = { '@name': 'dos-' + dp['@k'] }; const syn = an('tcp_syn_flood'), scan = an('tcp_port_scan');
    if (syn.status === 'enable' && syn.action === 'block') { const thr = String(syn.threshold || 2000); prof.flood = { 'tcp-syn': { enable: 'yes', red: { 'alarm-rate': thr, 'activate-rate': thr, 'maximal-rate': String(+thr * 4) } } }; }
    if (scan.status === 'enable' && scan.action === 'block') prof.scan = [{ '@name': '8001', action: scan.quarantine === 'attacker' ? { 'block-ip': { 'track-by': 'source', duration: String(qexp(scan['quarantine-expiry'])) } } : { block: {} }, interval: '2', threshold: String(scan.threshold || 1000) }];
    R.network.profiles['zone-protection-profile'].push(prof); z.network['zone-protection-profile'] = prof['@name']; }
  // routes
  const srt = vr['routing-table'].ip['static-route']; const hcs = sd['health-check'] || [];
  const pmFor = (mid, ifn) => { const hc = hcs.find(h => (h['update-static-route'] || 'enable') === 'enable' && (!(h.members || []).length || (h.members || []).map(String).includes(String(mid))) && (h.server || [])[0]); if (!hc) return null;
    return { enable: 'yes', 'failure-condition': 'any', 'monitor-destinations': [{ '@name': SAFE(hc['@k']), enable: 'yes', source: ifn, destination: hc.server[0], interval: '3', count: String(hc.failtime || 5) }] }; };
  for (const r of fc['router static'] || []) { if (r.status === 'disable') continue; const dst = (F.ipm(r.dst || '0.0.0.0 0.0.0.0') || {}).cidr || '0.0.0.0/0'; const ad = String(r.distance || 10);
    if (r['sdwan-zone'] && (r['sdwan-zone'] || []).length) { if (!sdOn) continue; for (const m of sd.members || []) { if (m.status === 'disable' || !(r['sdwan-zone'] || []).includes(m.zone || 'virtual-wan-link') || !IF(m.interface)) continue;
        const e = { '@name': 'sd-' + r['@k'] + '-' + m['@k'], destination: dst, interface: IF(m.interface), 'admin-dist': ad, metric: String(m.priority || 1) }; if (m.gateway && m.gateway !== '0.0.0.0') e.nexthop = { 'ip-address': m.gateway }; const pm = pmFor(m['@k'], IF(m.interface)); if (pm) e['path-monitor'] = pm; srt.push(e); } continue; }
    const e = { '@name': 'r' + r['@k'], destination: dst, 'admin-dist': ad, metric: String(r.priority || 1) };
    if (r.blackhole === 'enable') e.nexthop = { discard: {} }; else { if (r.device && IF(r.device)) e.interface = IF(r.device); if (r.gateway && r.gateway !== '0.0.0.0') e.nexthop = { 'ip-address': r.gateway }; }
    srt.push(e); }
  // addresses
  const addrs = new Set(); for (const a of fc['firewall address'] || []) { const k = a['@k']; if (k === 'all' || k === 'none' || k === 'FIREWALL_AUTH_PORTAL_ADDRESS') continue; const o = { '@name': SAFE(k) }; const t = a.type || 'ipmask';
    if (t === 'ipmask') { const m = F.ipm(a.subnet || '0.0.0.0 0.0.0.0'); o['ip-netmask'] = m ? m.cidr : '0.0.0.0/0'; } else if (t === 'iprange') o['ip-range'] = (a['start-ip'] || '0.0.0.0') + '-' + (a['end-ip'] || '0.0.0.0'); else if (t === 'fqdn') o.fqdn = a.fqdn || ''; else continue;
    R.address.push(o); addrs.add(k); }
  for (const v of fc['firewall vip'] || []) { R.address.push({ '@name': 'vip-' + SAFE(v['@k']), 'ip-netmask': String(v.extip || '0.0.0.0').split('-')[0] + '/32' }); }
  for (const gr of fc['firewall addrgrp'] || []) { const mem = (gr.member || []).filter(m => m !== 'all' && m !== 'none').map(SAFE); if (mem.length) R['address-group'].push({ '@name': SAFE(gr['@k']), static: mem }); }
  const addrList = l => { const v = l || []; if (!v.length || v.includes('all')) return ['any']; return v.map(x => ENT(fc['firewall vip'], x) ? 'vip-' + SAFE(x) : SAFE(x)); };
  // services
  const svcCache = {};
  const svc = (name, seen) => { if (svcCache[name]) return svcCache[name]; seen = seen || new Set(); if (seen.has(name)) return { pan: [], icmp: false, all: false }; seen.add(name);
    const grp = ENT(fc['firewall service group'], name); if (grp) { const out = { pan: [], icmp: false, all: false }; for (const m of grp.member || []) { const s = svc(m, seen); out.pan.push(...s.pan); out.icmp = out.icmp || s.icmp; out.all = out.all || s.all; } return (svcCache[name] = out); }
    const s = ENT(fc['firewall service custom'], name) || {}; const proto = s.protocol || 'TCP/UDP/SCTP'; const out = { pan: [], icmp: false, all: false };
    if (proto === 'IP' || proto === 'ALL') { out.all = +(s['protocol-number'] || 0) === 0; return (svcCache[name] = out); }
    if (proto === 'ICMP' || proto === 'ICMP6') { out.icmp = true; return (svcCache[name] = out); }
    for (const [k, pr] of [['tcp-portrange', 'tcp'], ['udp-portrange', 'udp']]) { const v = s[k]; if (!v) continue; const ports = String(v).split(' ').map(r => r.split(':')[0]).join(','); const pn = 'fs-' + SAFE(name) + '-' + pr; if (!R.service.find(x => x['@name'] === pn)) R.service.push({ '@name': pn, protocol: { [pr]: { port: ports } } }); out.pan.push(pn); }
    return (svcCache[name] = out); };
  // security profiles
  const avName = n => { if (!n) return null; const p = ENT(fc['antivirus profile'], n); if (!p) return null; const pn = 'fav-' + SAFE(n); if (!R.profiles.virus.find(x => x['@name'] === pn)) { const dec = []; for (const pr of ['http', 'ftp', 'smtp', 'imap', 'pop3']) { const a = ((p[pr] || {})['av-scan']) || 'disable'; dec.push({ '@name': pr, action: a === 'block' ? 'reset-both' : a === 'monitor' ? 'alert' : 'allow', 'wildfire-action': 'allow' }); } dec.push({ '@name': 'smb', action: (((p.cifs || {})['av-scan']) || 'disable') === 'block' ? 'reset-both' : 'allow' }); R.profiles.virus.push({ '@name': pn, decoder: dec }); } return pn; };
  const wfName = n => { if (!n) return null; const p = ENT(fc['webfilter profile'], n); if (!p) return null; const pn = 'fwf-' + SAFE(n); if (R.profiles['url-filtering'].find(x => x['@name'] === pn)) return pn;
    const block = new Set(), alert = new Set(), allow = new Set(); for (const f of (((p['ftgd-wf'] || {}).filters) || [])) { const c = F.WFCAT[+f.category]; if (!c) continue; const a = f.action || 'monitor'; (a === 'block' || a === 'authenticate' ? block : a === 'warning' ? block : alert).add(c[1]); }
    const ut = ENT(fc['webfilter urlfilter'], ((p.web || {})['urlfilter-table']) || '-'); if (ut) { const bl = [], al = []; for (const en of ut.entries || []) { if (en.status === 'disable' || !en.url) continue; const u = String(en.url).replace(/^https?:\/\//, ''); (en.action === 'block' ? bl : al).push(u); }
      if (bl.length) { const cn = 'fuf-' + ut['@k'] + '-block'; R.profiles['custom-url-category'].push({ '@name': cn, list: bl, type: 'URL List' }); block.add(cn); }
      if (al.length) { const cn = 'fuf-' + ut['@k'] + '-allow'; R.profiles['custom-url-category'].push({ '@name': cn, list: al, type: 'URL List' }); allow.add(cn); } }
    const o = { '@name': pn }; if (block.size) o.block = [...block]; if (alert.size) o.alert = [...alert]; if (allow.size) o.allow = [...allow]; R.profiles['url-filtering'].push(o); return pn; };
  const ipsName = n => { if (!n) return null; const p = ENT(fc['ips sensor'], n); if (!p) return null; if (n === 'default') return 'default'; const pn = 'fips-' + SAFE(n); if (!R.profiles.vulnerability.find(x => x['@name'] === pn)) {
      const rules = (p.entries || []).map((e, i) => { const act = e.action || 'default'; return { '@name': 'e' + (i + 1), severity: e.severity && e.severity.length ? e.severity : ['any'], action: act === 'block' ? { 'reset-both': {} } : act === 'reset' ? { 'reset-both': {} } : act === 'pass' ? { allow: {} } : { default: {} } }; });
      R.profiles.vulnerability.push({ '@name': pn, rules }); } return pn; };
  const dnsName = n => { if (!n) return null; const p = ENT(fc['dnsfilter profile'], n); if (!p || p['block-botnet'] !== 'enable') return null; const pn = 'fdns-' + SAFE(n); if (!R.profiles.spyware.find(x => x['@name'] === pn)) R.profiles.spyware.push({ '@name': pn, 'botnet-domains': { lists: [{ '@name': 'default-paloalto-dns', action: (p['block-action'] || 'redirect') === 'redirect' ? { sinkhole: {} } : { block: {} } }], sinkhole: { 'ipv4-address': '208.91.112.55' } } }); return pn; };
  const appBlocks = n => { const p = ENT(fc['application list'], n); if (!p) return []; const apps = new Set(); for (const e of p.entries || []) { if ((e.action || 'block') === 'pass') continue; for (const a of e.application || []) { const x = F.APPID[a]; if (x) apps.add(x[1]); } for (const c of e.category || []) { const x = F.APPCAT[c]; if (x) x[1].forEach(a => apps.add(a)); } } return [...apps]; };
  // syslog
  const sl = fc['log syslogd setting'] || {}; let logProf = null;
  if (sl.status === 'enable' && sl.server) { R.shared['log-settings'].syslog.push({ '@name': 'fgt-syslog', server: [{ '@name': 's1', server: sl.server, transport: (sl.mode || 'udp') === 'udp' ? 'UDP' : 'TCP', port: String(sl.port || 514), format: 'BSD', facility: 'LOG_' + String(sl.facility || 'local7').toUpperCase() }] });
    const flt = fc['log syslogd filter'] || {}; const ml = []; if (flt['forward-traffic'] !== 'disable') ml.push({ '@name': 'traffic', 'log-type': 'traffic', 'send-syslog': ['fgt-syslog'] }); ml.push({ '@name': 'threat', 'log-type': 'threat', 'send-syslog': ['fgt-syslog'] }, { '@name': 'url', 'log-type': 'url', 'send-syslog': ['fgt-syslog'] });
    R['log-settings'].profiles.push({ '@name': 'fgt-log', 'match-list': ml }); logProf = 'fgt-log'; }
  // certificates
  for (const c of fc['vpn certificate local'] || []) R.shared.certificate.push({ '@name': c['@k'], 'common-name': c.cn || c['@k'], ca: c.ca ? 'yes' : 'no', algorithm: 'RSA' });
  // policies
  const sec = R.rulebase.security.rules, nat = R.rulebase.nat.rules, dnat = [], dec = R.rulebase.decryption.rules;
  const zl = l => { const v = l || []; if (v.includes('any')) return ['any']; return [...new Set(v.map(zoneOf))]; };
  const egressOf = z => Object.entries(zmap).filter(([, zz]) => zz === z).map(([n]) => n).concat(zmap[z] ? [] : [z]).filter(n => IF(n));
  const zoneOfIp = ip => { const n = ip2n(ip); for (const e of fc['system interface'] || []) { const m = F.ipm(e.ip); if (m && m.ip && m.len && ((n ^ m.ip) >>> (32 - m.len)) === 0) return zoneOf(e['@k']); } const def = (fc['router static'] || []).find(r => !r.dst || r.dst === '0.0.0.0 0.0.0.0'); return def && def.device ? zoneOf(def.device) : (def && sdOn ? (((sd.members || [])[0] || {}).zone || 'virtual-wan-link') : null); };
  for (const p of fc['firewall policy'] || []) {
    if (p.status === 'disable') continue; const id = p['@k']; const nm = 'p' + id;
    const from = zl(p.srcintf), to = zl(p.dstintf), src = addrList(p.srcaddr), dst = addrList(p.dstaddr);
    if ((p.srcaddr || []).includes('none') || (p.dstaddr || []).includes('none')) continue;
    const acc = (p.action || 'deny') === 'accept' || p.action === 'ipsec';
    const S0 = { pan: [], icmp: false, all: false }; for (const s of p.service || []) { const x = svc(s); S0.pan.push(...x.pan); S0.icmp = S0.icmp || x.icmp; S0.all = S0.all || x.all; }
    const base = { from, to, source: src, destination: dst, 'source-user': ['any'], category: ['any'], action: acc ? 'allow' : 'deny', 'log-end': p.logtraffic === 'all' || (!acc && p.logtraffic !== 'disable' && p.logtraffic === 'all') ? 'yes' : 'no', description: 'policy ' + id + (p.name ? ' ' + p.name : '') };
    if (p.logtraffic === 'all' && p['logtraffic-start'] === 'enable') base['log-start'] = 'yes';
    if (logProf && p.logtraffic !== 'disable') base['log-setting'] = logProf;
    const utm = acc && p['utm-status'] === 'enable';
    if (utm) { const pr = {}; const a = avName(p['av-profile']), w = wfName(p['webfilter-profile']), i = ipsName(p['ips-sensor']), dn = dnsName(p['dnsfilter-profile']);
      if (a) pr.virus = [a]; if (w) pr['url-filtering'] = [w]; if (i) pr.vulnerability = [i]; if (dn) pr.spyware = [dn]; if (Object.keys(pr).length) base['profile-setting'] = { profiles: pr };
      const blocked = p['application-list'] ? appBlocks(p['application-list']) : []; if (blocked.length) sec.push(Object.assign({}, base, { '@name': nm + '-appctl', application: blocked, service: ['any'], action: 'reset-both', 'log-end': 'yes', 'profile-setting': undefined }));
      const ssl = ENT(fc['firewall ssl-ssh-profile'], p['ssl-ssh-profile'] || 'no-inspection'); if (ssl && ((ssl.https || {}).status || 'deep-inspection') === 'deep-inspection' && ssl['@k'] !== 'certificate-inspection') { const ex = (ssl['ssl-exempt'] || []).filter(e => (e.type || 'fortiguard-category') === 'fortiguard-category' && F.WFCAT[+e['fortiguard-category']]).map(e => F.WFCAT[+e['fortiguard-category']][1]);
        if (ex.length) dec.push({ '@name': nm + '-ssl-exempt', from, to, source: src, destination: dst, 'source-user': ['any'], category: [...new Set(ex)], service: ['any'], action: 'no-decrypt', type: { 'ssl-forward-proxy': {} } });
        dec.push({ '@name': nm + '-ssl', from, to, source: src, destination: dst, 'source-user': ['any'], category: ['any'], service: ['any'], action: 'decrypt', type: { 'ssl-forward-proxy': {} } }); R.shared['ssl-decrypt']['forward-trust-certificate'] = { rsa: ssl.caname || 'Fortinet_CA_SSL' }; } }
    const pfv = (p.dstaddr || []).map(x => ENT(fc['firewall vip'], x)).filter(v => v && v.portforward === 'enable' && v.extport);
    if (pfv.length) { const cov = port => S0.all || (p.service || []).some(sn => { const flat = (n, seen) => { seen = seen || new Set(); if (seen.has(n)) return []; seen.add(n); const g2 = ENT(fc['firewall service group'], n); if (g2) return [].concat(...(g2.member || []).map(m => flat(m, seen))); return [ENT(fc['firewall service custom'], n) || {}]; };
        return flat(sn).some(sv => String(sv['tcp-portrange'] || '').split(' ').concat(String(sv['udp-portrange'] || '').split(' ')).some(r => { const [lo, hi] = r.split(':')[0].split('-').map(Number); return lo && port >= lo && port <= (hi || lo); })); });
      const svs = pfv.filter(v => cov(+String(v.mappedport || v.extport).split('-')[0])).map(v => { const sn = 'vip-' + SAFE(v['@k']) + '-svc'; if (!R.service.find(x => x['@name'] === sn)) R.service.push({ '@name': sn, protocol: { [v.protocol === 'udp' ? 'udp' : 'tcp']: { port: v.extport } } }); return sn; });
      if (svs.length) sec.push(Object.assign({}, base, { '@name': nm, application: ['any'], service: svs })); }
    else if (S0.all) sec.push(Object.assign({}, base, { '@name': nm, application: ['any'], service: ['any'] }));
    else { if (S0.pan.length) sec.push(Object.assign({}, base, { '@name': nm, application: ['any'], service: [...new Set(S0.pan)] })); if (S0.icmp) sec.push(Object.assign({}, base, { '@name': S0.pan.length ? nm + '-icmp' : nm, application: ['ping', 'icmp', 'traceroute'], service: ['any'] })); }
    for (const r of sec) if (r['profile-setting'] === undefined) delete r['profile-setting'];
    if (!acc) continue;
    // NAT: VIP destination NAT (with optional source NAT) and policy source NAT
    const vips = (p.dstaddr || []).map(x => ENT(fc['firewall vip'], x)).filter(Boolean);
    const snat = egIf => { if (p.nat !== 'enable') return null; if (p.ippool === 'enable' && (p.poolname || [])[0]) { const pl = ENT(fc['firewall ippool'], p.poolname[0]); if (pl) return { 'dynamic-ip-and-port': { 'translated-address': [pl.startip + (pl.endip && pl.endip !== pl.startip ? '-' + pl.endip : '')] } }; } return { 'dynamic-ip-and-port': { 'interface-address': { interface: IF(egIf) } } }; };
    const egs = [].concat(...to.map(z => z === 'any' ? Object.keys(M.fw).filter(n => F.ipm((ENT(fc['system interface'], n) || {}).ip)) : egressOf(z)));
    for (const v of vips) { const extZ = v.extintf && v.extintf !== 'any' ? zoneOf(v.extintf) : zoneOfIp(String(v.extip || '').split('-')[0]); if (!extZ) continue;
      const r = { '@name': 'vip-' + SAFE(v['@k']) + '-' + id, from, to: [extZ], source: src, destination: ['vip-' + SAFE(v['@k'])], service: 'any', 'destination-translation': { 'translated-address': String((v.mappedip || [])[0] || '').split('-')[0] } };
      if (v.portforward === 'enable' && v.extport) { const sn = 'vip-' + SAFE(v['@k']) + '-svc'; if (!R.service.find(x => x['@name'] === sn)) R.service.push({ '@name': sn, protocol: { [v.protocol === 'udp' ? 'udp' : 'tcp']: { port: v.extport } } }); r.service = sn; if (v.mappedport) r['destination-translation']['translated-port'] = String(v.mappedport).split('-')[0]; }
      const sn = snat(egs[0]); if (sn && egs[0]) r['source-translation'] = sn; dnat.push(r); }
    if (p.nat === 'enable' && !vips.length) egs.forEach((eg, i) => { const r = { '@name': nm + '-snat' + (egs.length > 1 ? '-' + (i + 1) : ''), from, to: [zoneOf(eg)], 'to-interface': IF(eg), source: src, destination: dst, service: 'any', 'source-translation': snat(eg) }; nat.push(r); });
  }
  R.rulebase.nat.rules = dnat.concat(nat);
  for (const z of fc['system zone'] || []) if ((z.intrazone || 'deny') === 'allow') sec.push({ '@name': 'zone-' + SAFE(z['@k']) + '-intrazone', from: [z['@k']], to: [z['@k']], source: ['any'], destination: ['any'], 'source-user': ['any'], category: ['any'], application: ['any'], service: ['any'], action: 'allow', 'rule-type': 'intrazone', 'log-end': 'no' });
  // SD-WAN rules -> policy-based forwarding with health monitoring
  if (sdOn) for (const s of sd.service || []) { if (s.status === 'disable') continue; const pm = (s['priority-members'] || []).map(id => ENT(sd.members, id)).filter(m => m && IF(m.interface)); if (!pm.length) continue; const m = pm[0];
    const hc = (s['health-check'] || [])[0] ? ENT(hcs, s['health-check'][0]) : null; const fz = R.zone.map(z => z['@name']).filter(z => z !== (m.zone || 'virtual-wan-link'));
    const r = { '@name': 'sdwan-' + s['@k'], from: { zone: fz }, source: addrList(s.src), destination: addrList(s.dst), application: ['any'], service: ['any'], action: { forward: { 'egress-interface': IF(m.interface) } } };
    if (m.gateway && m.gateway !== '0.0.0.0') r.action.forward.nexthop = { 'ip-address': m.gateway };
    if (hc && (hc.server || [])[0]) r.action.forward.monitor = { 'ip-address': hc.server[0], 'disable-if-unreachable': 'yes' };
    if (+(s.protocol || 0) && (s['start-port'] || s['end-port'])) { const pr = +s.protocol === 17 ? 'udp' : 'tcp'; const sn = 'sdwan-' + s['@k'] + '-svc'; R.service.push({ '@name': sn, protocol: { [pr]: { port: (s['start-port'] || '1') + (s['end-port'] && s['end-port'] !== s['start-port'] ? '-' + s['end-port'] : '') } } }); r.service = [sn]; }
    R.rulebase.pbf.rules.push(r); }
  // DHCP servers
  for (const ds of fc['system dhcp server'] || []) { if (ds.status === 'disable' || !IF(ds.interface)) continue; const rng = (ds['ip-range'] || []).map(r => r['start-ip'] + '-' + r['end-ip']); if (!rng.length) continue;
    const opt = { gateway: ds['default-gateway'] || '0.0.0.0', 'subnet-mask': ds.netmask || '255.255.255.0', lease: { timeout: String(Math.round((+ds['lease-time'] || 604800) / 60)) } };
    const dsv = ds['dns-service'] || 'specify'; if (dsv === 'specify' && ds['dns-server1'] && ds['dns-server1'] !== '0.0.0.0') opt.dns = { primary: ds['dns-server1'] }; else if (dsv === 'default') opt.dns = { primary: (fc['system dns'] || {}).primary || '96.45.45.45' }; else if (dsv === 'local') opt.dns = { primary: ds['default-gateway'] };
    R.network.dhcp.interface.push({ '@name': IF(ds.interface), server: { mode: 'enabled', 'ip-pool': rng, option: opt } }); }
  return R;
};
F.apply = d => { const R = F.xlate(d); d.run = R; d.c = clone(R); d.ver = (d.ver || 0) + 1; try { if (P.onCommit && d.W) P.onCommit(d); } catch (e) { /* events only */ } };
F.onChange = d => { F.apply(d); d.rt.cfgLog = (d.rt.cfgLog || 0) + 1; };

/* ---------- devices ---------- */
F.makeFgt = (name) => { const d = P.makeFw(name, '00:0c:29:4f:1a'); d.fgt = true; d.model = 'FortiGate-VM64'; d.serial = 'FGVM04TM24' + String(100000 + (Math.random() * 899999 | 0)); d.fc = F.factory(); d.run = {}; d.c = {}; return d; };
F.reloadDev = d => { if (d.kind === 'pc') return; d.rt.boots = (d.rt.boots || 0) + 1; d.rt.sess = []; d.rt.blocked = {}; d.rt.dbg = null; F.apply(d); P.syslog && P.syslog(d, 'general', 'informational', 'System is started.'); };
F.reload = x => { const d = x.d; F.reloadDev(d); if (x.S) { x.S.stack = [{ d, mode: 'top', cx: [] }]; x.S.pending = null; }
  return '\nThe system is going down NOW !!\n\nPlease stand by while rebooting the system.\nRestarting system.\n\nFortiGate-VM64 (' + P.now().split(' ')[0] + ')\nver:0004000e\nSystem is starting...\n' + F.banner(d); };
F.ser = P.ser; F.cloneW = P.cloneW; F.solText = P.solText;
F.revive = s => { const W = P.revive(s); for (const d of Object.values(W.devs)) if (d.fgt) F.ifMap && (d.ifm = F.ifMap(d.fc)); return W; };

/* ---------- operational commands ---------- */
const W0 = d => d.W || P._W;
const st = d => P.state(W0(d));
const fifname = (d, n) => F.rev(d, n);
const VER = 'v7.4.4,build2662,240514 (GA.F)';
const two = n => String(n).padStart(2, '0');
const fdate = () => { const t = new Date(); return { date: t.getFullYear() + '-' + two(t.getMonth() + 1) + '-' + two(t.getDate()), time: two(t.getHours()) + ':' + two(t.getMinutes()) + ':' + two(t.getSeconds()) }; };
const polOf = rule => { const m = /^p(\d+)/.exec(rule || ''); return m ? m[1] : '0'; };
function routes(d, all) { const s = st(d); const v = s.vrs.default; if (!v) return 'Routing table for VRF=0'; const out = ['Codes: K - kernel, C - connected, S - static, R - RIP, B - BGP', '       O - OSPF, IA - OSPF inter area', '       N1 - OSPF NSSA external type 1, N2 - OSPF NSSA external type 2', '       E1 - OSPF external type 1, E2 - OSPF external type 2', '       i - IS-IS, L1 - IS-IS level-1, L2 - IS-IS level-2, ia - IS-IS inter area', '       V - BGP VPNv4', '       * - candidate default', '', 'Routing table for VRF=0'];
  const rt = v.rt.filter(r => r.type !== 'H').slice().sort((a, b) => (a.net - b.net) || (a.len - b.len) || (a.ad - b.ad));
  const best = {}; for (const r of rt) { if (r.type === 'S' && !r.valid) continue; const k = r.net + '/' + r.len; if (!best[k] || r.ad < best[k].ad || (r.ad === best[k].ad && r.metric < best[k].metric)) best[k] = r; }
  for (const r of rt) { const k = r.net + '/' + r.len; const act = best[k] === r || (best[k] && r.type === 'S' && r.valid && r.ad === best[k].ad && r.metric === best[k].metric);
    if (!all && !act) continue; const pre = r.len === 0 ? '*' : ' ';
    const ifn = fifname(d, r.if || '');
    if (r.type === 'C') out.push('C       ' + n2ip(r.net) + '/' + r.len + ' is directly connected, ' + ifn);
    else out.push((all && (!act || (r.type === 'S' && !r.valid)) ? 'S    ' : 'S' + pre + '   ') + ' ' + n2ip(r.net) + '/' + r.len + ' [' + r.ad + '/0] ' + (r.disc ? 'is a summary, Null' : (r.nh != null ? 'via ' + n2ip(r.nh) + ', ' : 'is directly connected, ') + ifn) + (r.nh != null ? ', [' + r.metric + '/0]' : '') + (all && r.type === 'S' && !r.valid ? ' inactive' : '')); }
  return out.join('\n'); }
function ifList(d) { const s = st(d); const out = [];
  for (const e of d.fc['system interface'] || []) { const pn = (d.ifm || {}).fw ? d.ifm.fw[e['@k']] : null; const i = pn ? s.ifs[pn] : null; const m = F.ipm(e.ip) || { a: '0.0.0.0' };
    out.push('== [ ' + e['@k'] + ' ]\nname: ' + e['@k'] + '   mode: ' + (e.mode || 'static') + '    ip: ' + (e.ip || '0.0.0.0 0.0.0.0') + '   status: ' + (e.status || 'up') + '    netbios-forward: disable    type: ' + (e.type || 'vlan') + '   netflow-sampler: disable    sflow-sampler: disable    src-check: enable    explicit-web-proxy: disable    explicit-ftp-proxy: disable    proxy-captive-portal: disable    mtu-override: disable    wccp: disable    drop-overlapped-fragment: disable    drop-fragment: disable' + (e['@k'] === 'mgmt' ? '' : '\n    link: ' + (i ? (i.up ? 'up' : 'down') : (e.type === 'physical' && ['port1', 'port2', 'port3', 'port4'].includes(e['@k']) ? 'up' : 'down'))) + '    allowaccess: ' + ((e.allowaccess || []).join(' ') || 'none')); void m; }
  return out.join('\n'); }
function tunnels(d, mode) { const s = st(d); const out = [];
  for (const ph of d.fc['vpn ipsec phase1-interface'] || []) { const t = s.tun[SAFE(ph['@k'])] || { up: false, why: 'no phase2' };
    if (mode === 'summary') out.push("'" + ph['@k'] + "' " + (ph['remote-gw'] || '0.0.0.0') + ':0  selectors(total,up): ' + Math.max(1, (d.fc['vpn ipsec phase2-interface'] || []).filter(x => x.phase1name === ph['@k']).length) + '/' + (t.up ? 1 : 0) + '  rx(pkt,err): ' + (t.up ? '84/0' : '0/0') + '  tx(pkt,err): ' + (t.up ? '86/0' : '0/' + (t.up ? 0 : 3)));
    else if (mode === 'ike') { out.push('vd: root/0\nname: ' + ph['@k'] + '\nversion: ' + (ph['ike-version'] || '1') + '\ninterface: ' + (ph.interface || '') + ' ' + (t.local || '') + '\naddr: ' + (t.local || '0.0.0.0') + ':500 -> ' + (ph['remote-gw'] || '0.0.0.0') + ':500\n' + (t.ike ? 'created: 120s ago\nIKE SA: created 1/1  established 1/1  time 20/20/20 ms\nIPsec SA: created ' + (t.up ? '1/1  established 1/1' : '1/1  established 0/0') + '\n\n  id/spi: 4 a3b1c2d4e5f60718/9a8b7c6d5e4f3021\n  direction: initiator\n  status: established 120-120s ago = 20ms\n  proposal: ' + t.ike.enc + '-' + t.ike.hash + '\n  DH group: ' + String(t.ike.dh).replace('group', '') : 'IKE SA: created 1/3  established 0/0\n  negotiation failed: ' + (t.why || 'timeout'))); }
    else { const p2 = (d.fc['vpn ipsec phase2-interface'] || []).find(x => x.phase1name === ph['@k']) || {}; out.push('list all ipsec tunnel in vd 0\n------------------------------------------------------\nname=' + ph['@k'] + ' ver=' + (ph['ike-version'] || '1') + ' serial=1 ' + (t.local || '0.0.0.0') + ':0->' + (ph['remote-gw'] || '0.0.0.0') + ':0 nexthop=0.0.0.0\nbound_if=' + (d.ifm.fw[ph.interface] ? 4 : 0) + ' lgwy=static/1 tun=intf mode=auto/1 encap=none/552 options[0228]=npu frag-rfc  run_state=0 role=primary accept_traffic=1 overlay_id=0\n\nproxyid_num=1 child_num=0 refcnt=' + (t.up ? 4 : 3) + ' ilast=0 olast=0 ad=/0\nstat: rxp=' + (t.up ? 84 : 0) + ' txp=' + (t.up ? 86 : 0) + ' rxb=' + (t.up ? 10080 : 0) + ' txb=' + (t.up ? 7224 : 0) + '\ndpd: mode=on-demand on=1 idle=20000ms retry=3 count=0 seqno=0\nnatt: mode=none draft=0 interval=0 remote_port=0\nproxyid=' + (p2['@k'] || ph['@k']) + ' proto=0 sa=' + (t.up ? 1 : 0) + ' ref=2 serial=1\n  src: 0:' + ((F.ipm(p2['src-subnet'] || '0.0.0.0 0.0.0.0') || {}).cidr || '0.0.0.0/0') + ':0\n  dst: 0:' + ((F.ipm(p2['dst-subnet'] || '0.0.0.0 0.0.0.0') || {}).cidr || '0.0.0.0/0') + ':0' + (t.up ? '\n  SA:  ref=3 options=10226 type=00 soft=0 mtu=1438 expire=42900/0B replaywin=2048\n       seqno=57 esp=' + ((t.ike || {}).enc || 'aes') + ' key=32 auth=sha256' : '\n  (no SA: ' + (t.why || 'negotiation failed') + ')')); } }
  return out.join('\n') || ''; }
function sessions(d) { const l = d.rt.sess.slice(-20); if (!l.length) return 'total session 0'; return l.map(x => 'session info: proto=' + (x.proto === 'tcp' ? 6 : x.proto === 'udp' ? 17 : 1) + ' proto_state=' + (x.state === 'ACTIVE' ? '01' : '00') + ' duration=' + (5 + (x.id % 50)) + ' expire=' + (3600 - (x.id % 300)) + ' timeout=3600 flags=00000000 socktype=0 sockport=0 av_idx=0 use=3\norigin-shaper=\nreply-shaper=\nper_ip_shaper=\nclass_id=0 ha_id=0 policy_dir=0 tunnel=/ vlan_cos=0/255\nstate=may_dirty npu\nstatistic(bytes/packets/allow_err): org=1120/14/1 reply=8800/12/1 tuples=2\norgin->sink: org pre->post, reply pre->post dev=' + x.from + '->' + x.to + '\nhook=' + (x.nsrc && x.nsrc !== x.src ? 'post dir=org act=snat ' + x.src + ':' + x.sport + '->' + x.dst + ':' + x.dport + '(' + x.nsrc + ':' + x.nsport + ')' : 'pre dir=org act=noop ' + x.src + ':' + x.sport + '->' + x.dst + ':' + x.dport + '(0.0.0.0:0)') + '\npolicy_id=' + polOf(x.rule || '') + ' pol_uuid_idx=' + (14 + (+polOf(x.rule || '') || 0)) + ' auth_info=0 chk_client_info=0 vd=0\nserial=' + x.id.toString(16).padStart(8, '0') + ' tos=ff/ff app_list=0 app=0 url_cat=0').join('\n\n') + '\ntotal session ' + l.length; }
const SVCN = { 'web-browsing': 'HTTP', ssl: 'HTTPS', dns: 'DNS', ping: 'PING', icmp: 'PING', ssh: 'SSH', telnet: 'TELNET', ntp: 'NTP', smtp: 'SMTP', ftp: 'FTP', 'ms-rdp': 'RDP', traceroute: 'TRACEROUTE', 'facebook-base': 'HTTPS', 'youtube-base': 'HTTPS', bittorrent: 'tcp/6881' };
const LOGCAT = { 0: 'traffic', 1: 'event', 2: 'virus', 3: 'webfilter', 4: 'ips', 10: 'app-ctrl', 15: 'dns', traffic: 'traffic', event: 'event', virus: 'virus', webfilter: 'webfilter', ips: 'ips', 'app-ctrl': 'app-ctrl', dns: 'dns', utm: 'utm' };
function logDisplay(d) { const cat = (d.rt.logf || {}).cat || 'traffic'; const t = fdate(); const L = d.rt.logs; let rows = [];
  const pid = r => polOf(r || ''); const fi = z => z;
  if (cat === 'traffic') rows = L.traffic.slice(-20).map((x, i) => 'date=' + t.date + ' time=' + x.when.split(' ').pop() + ' eventtime=' + (Date.now() * 1000 + i) + ' tz="+0400" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=' + x.src + ' srcport=' + x.sport + ' srcintf="' + fi(x.from) + '" srcintfrole="undefined" dstip=' + x.dst + ' dstport=' + x.dport + ' dstintf="' + fi(x.to) + '" dstintfrole="undefined" sessionid=' + (41200 + i) + ' proto=' + (x.proto === 'tcp' ? 6 : x.proto === 'udp' ? 17 : 1) + ' action="' + (x.action === 'allow' ? (x.proto === 'tcp' ? 'close' : 'accept') : 'deny') + '" policyid=' + pid(x.rule) + ' policytype="policy" service="' + (SVCN[x.app] || (x.proto + '/' + x.dport).toUpperCase()) + '" trandisp="' + (x.natsrc ? 'snat" transip=' + x.natsrc : 'noop"') + ' duration=' + (2 + i % 9) + ' sentbyte=' + (x.bytes || 0) + ' rcvdbyte=' + ((x.bytes || 0) * 3) + (x.action !== 'allow' ? ' msg="' + (pid(x.rule) === '0' ? 'Denied by forward policy check (policy 0)' : 'Denied by forward policy check (policy ' + pid(x.rule) + ')') + '"' : ''));
  else if (cat === 'webfilter' || cat === 'utm') rows = L.url.slice(-20).map((x, i) => 'date=' + t.date + ' time=' + x.when.split(' ').pop() + ' logid="0316013056" type="utm" subtype="webfilter" eventtype="ftgd_blk" level="warning" vd="root" policyid=' + pid(x.rule) + ' srcip=' + x.src + ' dstip=' + x.dst + ' hostname="' + String(x.url).split('/')[0] + '" action="' + (x.action === 'block-url' || x.action === 'block' ? 'blocked' : 'passthrough') + '" url="' + x.url + '" catdesc="' + (x.cat || '').split(',')[0] + '" sessionid=' + (51000 + i));
  if (cat === 'virus' || cat === 'ips' || cat === 'utm' || cat === 'dns' || cat === 'app-ctrl') rows = rows.concat(L.threat.slice(-20).filter(x => cat === 'utm' || (cat === 'virus' ? x.type === 'virus' : cat === 'ips' ? (x.type === 'vulnerability' || x.type === 'scan' || x.type === 'flood') : cat === 'dns' ? x.type === 'spyware' : false)).map((x, i) => 'date=' + t.date + ' time=' + x.when.split(' ').pop() + ' logid="' + (x.type === 'virus' ? '0211008192' : x.type === 'spyware' ? '1501054802' : x.type === 'scan' || x.type === 'flood' ? '0720018432' : '0419016384') + '" type="' + (x.type === 'scan' || x.type === 'flood' ? 'anomaly' : 'utm') + '" subtype="' + (x.type === 'virus' ? 'virus' : x.type === 'spyware' ? 'dns-query' : x.type === 'scan' || x.type === 'flood' ? 'anomaly' : 'ips') + '" level="alert" vd="root" srcip=' + x.src + ' dstip=' + x.dst + ' srcintf="' + x.from + '" dstintf="' + (x.to || '') + '" policyid=' + pid(x.rule) + ' action="' + (/allow|alert/.test(x.action) ? 'detected' : 'dropped') + '" ' + (x.type === 'virus' ? 'virus="' + x.name + '"' : 'attack="' + x.name + '"') + ' attackid=' + x.id + ' severity="' + x.sev + '" sessionid=' + (61000 + i)));
  if (cat === 'event') rows = L.system.slice(-20).map(x => 'date=' + t.date + ' time=' + x.when.split(' ').pop() + ' logid="0100032001" type="event" subtype="system" level="' + x.sev + '" vd="root" logdesc="' + x.msg + '"');
  return rows.length ? rows.map((r, i) => (i + 1) + ': ' + r).join('\n\n') + '\n\n' + rows.length + ' logs found.\n' + rows.length + ' logs returned.' : '0 logs found.'; }
function ping(S, d, T) { const W = W0(d); const tgt = T[0]; const dst = ip2n(tgt); if (dst == null) { const r = P.dnsQuery ? null : null; void r; return 'Unable to resolve hostname.'; }
  const s = st(d); const o = d.rt.pingopt || {}; let src = o.source ? ip2n(o.source) : null;
  if (src == null) { const r = P.lpm(s.vrs.default, dst); if (!r) return 'PING ' + tgt + ' (' + tgt + '): 56 data bytes\nsendto failed\n\n--- ' + tgt + ' ping statistics ---\n5 packets transmitted, 0 packets received, 100% packet loss'; const i = s.ifs[r.if]; src = i && i.ips[0] ? i.ips[0].ip : null; }
  const n = +(o.count || 5); const res = src == null ? { ok: false } : P.fwSend(W, src, { dst, proto: 'icmp', app: 'ping' });
  const out = ['PING ' + tgt + ' (' + tgt + '): 56 data bytes']; const ms = []; for (let i = 0; i < n; i++) { if (res.ok) { const t = (3 + Math.random() * 12).toFixed(1); ms.push(+t); out.push('64 bytes from ' + tgt + ': icmp_seq=' + i + ' ttl=' + (res.ttl || 58) + ' time=' + t + ' ms'); } }
  out.push('', '--- ' + tgt + ' ping statistics ---', n + ' packets transmitted, ' + (res.ok ? n : 0) + ' packets received, ' + (res.ok ? 0 : 100) + '% packet loss'); if (res.ok) out.push('round-trip min/avg/max = ' + Math.min(...ms).toFixed(1) + '/' + (ms.reduce((a, b) => a + b, 0) / ms.length).toFixed(1) + '/' + Math.max(...ms).toFixed(1) + ' ms');
  return out.join('\n'); }
const OPS = {
  get: { system: { status: {}, interface: { physical: {} }, arp: {}, performance: { status: {} }, 'ha': { status: {} } }, router: { info: { 'routing-table': { all: {}, database: {}, details: {} } } }, vpn: { ipsec: { tunnel: { summary: {} } } }, webfilter: { categories: {} }, application: { name: { status: {} } } },
  diagnose: { sys: { session: { list: {}, clear: {}, filter: { clear: {}, src: {}, dst: {}, dport: {}, policy: {} } }, sdwan: { 'health-check': {}, member: {}, service: {} }, 'link-monitor': { status: {} } }, vpn: { tunnel: { list: {} }, ike: { gateway: { list: {} } } },
    debug: { flow: { filter: { addr: {}, saddr: {}, daddr: {}, port: {}, proto: {}, clear: {} }, show: { 'function-name': { enable: {}, disable: {} }, 'iprope': { enable: {} } }, trace: { start: {}, stop: {} } }, enable: {}, disable: {}, reset: {}, 'console': { timestamp: { enable: {} } } },
    sniffer: { packet: {} }, ips: { anomaly: { list: {} } }, firewall: { iprope: { list: {} } } },
  execute: { ping: {}, 'ping-options': { source: {}, 'repeat-count': {}, reset: {} }, traceroute: {}, reboot: {}, log: { filter: { category: {}, reset: {} }, display: {} } }
};
const ODESC = { get: 'Get dynamic and system information.', diagnose: 'Diagnose facility.', execute: 'Execute static commands.', system: 'System.', router: 'Router.', vpn: 'VPN.', status: 'System status.', interface: 'Interface.', 'routing-table': 'Show routing table information.', session: 'Session.', debug: 'Debug.', flow: 'Trace packet flow in kernel.', filter: 'Set filter for trace.', trace: 'Start/stop trace.', ping: 'PING command.', 'ping-options': 'Ping options.', traceroute: 'Traceroute {IP|hostname}.', reboot: 'Reboot the FortiGate unit.', log: 'Log.', sniffer: 'Sniffer.', sdwan: 'SD-WAN.', tunnel: 'Tunnel.', ipsec: 'IPsec.' };
F.opChoices = T => { let node = OPS; for (const t of T) { if (node[t]) node = node[t]; else return [{ hint: '<value>', desc: '' }]; } const ks = Object.keys(node); return ks.length ? ks.map(k => [k, ODESC[k] || '']) : [{ hint: '<Enter>', desc: '' }]; };
F.getChoices = sofar => { let node = OPS.get; for (const t of sofar) { if (node[t]) node = node[t]; else return null; } if (!sofar.length) return null; return Object.keys(node).map(k => [k, ODESC[k] || '']); };
F.op = (S, f, d, line) => {
  const T = P.tokenize(line).map(t => t.v); const j = T.join(' ');
  if (T[0] === 'exit') return '';
  if (j === 'get system status') { const g = d.fc['system global'] || {}; return 'Version: FortiGate-VM64 ' + VER + '\nFirmware Signature: certified\nVirus-DB: 92.08514(2026-12-18 03:31)\nExtended DB: 92.08514(2026-12-18 03:30)\nIPS-DB: 27.00898(2026-12-17 19:48)\nIPS-ETDB: 0.00000(2001-01-01 00:00)\nAPP-DB: 27.00898(2026-12-17 19:48)\nINDUSTRIAL-DB: 27.00898(2026-12-17 19:48)\nSerial-Number: ' + d.serial + '\nLicense Status: Valid\nVM Resources: 2 CPU/2 allowed, 4013 MB RAM\nLog hard disk: Available\nHostname: ' + (g.hostname || 'FortiGate-VM64') + '\nPrivate Encryption: Disable\nOperation Mode: NAT\nCurrent virtual domain: root\nMax number of virtual domains: 1\nVirtual domains status: 1 in NAT mode, 0 in TP mode\nVirtual domain configuration: disable\nFIPS-CC mode: disable\nCurrent HA mode: standalone\nBranch point: 2662\nRelease Version Information: GA\nFortiOS x86-64: Yes\nSystem time: ' + new Date().toString().slice(0, 24) + '\nLast reboot reason: warm reboot'; }
  if (/^get system interface( physical)?$/.test(j)) return ifList(d);
  if (/^get router info routing-table( all)?$/.test(j)) return routes(d, false);
  if (j === 'get router info routing-table database') return routes(d, true);
  if (j === 'get system arp') { const s = st(d); return 'Address           Age(min)   Hardware Addr      Interface\n' + Object.values(s.ifs).filter(i => i.ips[0]).map(i => pad(n2ip(i.ips[0].ip & (0xffffffff << (32 - i.ips[0].len)) | 1), 18) + pad('0', 11) + pad('00:50:56:' + (i.name.length * 7 % 99).toString().padStart(2, '0') + ':1c:0' + (i.name.length % 9), 19) + fifname(d, i.name)).join('\n'); }
  if (j === 'get system performance status') return 'CPU states: 1% user 1% system 0% nice 98% idle 0% iowait 0% irq 0% softirq\nMemory: 4110304k total, 1430024k used (34.8%), 2423448k free (59.0%), 256832k freeable (6.2%)\nAverage network usage: 211 / 198 kbps in 1 minute\nAverage sessions: ' + d.rt.sess.length + ' sessions in 1 minute\nUptime: 0 days,  3 hours,  12 minutes';
  if (j === 'get system ha status') return 'HA Health Status: OK\nModel: FortiGate-VM64\nMode: standalone';
  if (j === 'get vpn ipsec tunnel summary') return tunnels(d, 'summary') || '';
  if (j === 'diagnose vpn tunnel list') return tunnels(d, 'list') || 'list all ipsec tunnel in vd 0';
  if (j === 'diagnose vpn ike gateway list') return tunnels(d, 'ike') || '';
  if (j === 'get webfilter categories') return Object.entries(F.WFCAT).map(([k, v]) => pad(k, 5) + v[0]).join('\n');
  if (j === 'get application name status') return Object.entries(F.APPID).map(([k, v]) => 'app-name: "' + v[0] + '"\nid: ' + k + '\ncategory: "' + (Object.values(F.APPCAT).find(c => c[1].includes(v[1])) || ['General.Interest'])[0] + '"').join('\n\n');
  if (/^diagnose sys session list/.test(j)) return sessions(d);
  if (/^diagnose sys session filter/.test(j)) return '';
  if (j === 'diagnose sys session clear') { d.rt.sess = []; return ''; }
  if (/^diagnose sys sdwan (health-check|member|service)$/.test(j) || j === 'diagnose sys link-monitor status') { const s = st(d); const sd = d.fc['system sdwan'] || {}; if (sd.status !== 'enable') return 'SD-WAN is disabled.';
    if (T[3] === 'member') return (sd.members || []).map(m => 'Member(' + m['@k'] + '): interface: ' + m.interface + ', flags=0x0 , gateway: ' + (m.gateway || '0.0.0.0') + ', priority: ' + (m.priority || 1) + ' 1024, weight: ' + (m.weight || 1)).join('\n');
    if (T[3] === 'service') return (sd.service || []).map(r => 'Service(' + r['@k'] + '): Address Mode(IPV4) flags=0x200 use-shortcut-sla\n  Gen(1), TOS(0x0/0x0), Protocol(' + (r.protocol || 0) + ': ' + (r['start-port'] || 1) + '->' + (r['end-port'] || 65535) + '), Mode(' + (r.mode || 'manual') + ')\n  Members(' + (r['priority-members'] || []).length + '):\n' + (r['priority-members'] || []).map((id, i) => '    ' + (i + 1) + ': Seq_num(' + id + ' ' + ((ENT(sd.members, id) || {}).interface || '') + ')').join('\n')).join('\n') || 'No SD-WAN rules.';
    return (sd['health-check'] || []).map(h => 'Health Check(' + h['@k'] + '):\n' + (sd.members || []).filter(m => !(h.members || []).length || (h.members || []).map(String).includes(String(m['@k']))).map(m => { const pm = Object.entries(s.pm).find(([k]) => k.startsWith('default/sd-') && k.endsWith('-' + m['@k'])); const up = pm ? pm[1].up : true; return 'Seq(' + m['@k'] + ' ' + m.interface + '): state(' + (up ? 'alive' : 'dead') + '), packet-loss(' + (up ? '0.000' : '100.000') + '%) latency(' + (up ? (4 + +m['@k']).toFixed(3) : '0.000') + '), jitter(' + (up ? '0.112' : '0.000') + ') sla_map=0x' + (up ? '1' : '0'); }).join('\n')).join('\n') || 'No health-check is configured.'; }
  if (T[0] === 'diagnose' && T[1] === 'debug') { const dbg = d.rt.dbg = d.rt.dbg || { f: {}, n: 0, on: false };
    if (j === 'diagnose debug enable') { dbg.on = true; return ''; } if (j === 'diagnose debug disable') { dbg.on = false; return ''; } if (j === 'diagnose debug reset') { d.rt.dbg = { f: {}, n: 0, on: false }; return ''; }
    if (T[2] === 'console') return '';
    if (T[2] === 'flow') { if (T[3] === 'filter') { if (T[4] === 'clear') { dbg.f = {}; return ''; } if (['addr', 'saddr', 'daddr'].includes(T[4]) && ip2n(T[5]) != null) { dbg.f[T[4]] = T[5]; return ''; } if (T[4] === 'port' && /^\d+$/.test(T[5] || '')) { dbg.f.port = +T[5]; return ''; } if (T[4] === 'proto' && /^\d+$/.test(T[5] || '')) { dbg.f.proto = +T[5]; return ''; } return 'Command fail. Return code -1'; }
      if (T[3] === 'show') return ''; if (T[3] === 'trace' && T[4] === 'start') { dbg.n = +(T[5] || 10); return ''; } if (T[3] === 'trace' && T[4] === 'stop') { dbg.n = 0; return ''; } }
    return "command parse error before '" + (T[2] || '') + "'\nCommand fail. Return code -61"; }
  if (T[0] === 'diagnose' && T[1] === 'sniffer' && T[2] === 'packet') { const ifn = T[3] || 'any'; const flt = (T[4] || '').replace(/^'|'$/g, ''); const vb = +(T[5] || 1); const cnt = +(T[6] || 10);
    const m = /host\s+(\d+\.\d+\.\d+\.\d+)/.exec(flt); const pm = /port\s+(\d+)/.exec(flt); const pr = /\b(icmp|tcp|udp)\b/.exec(flt);
    const fl = (d.rt.flows || []).filter(x => (!m || x.src === m[1] || x.dst === m[1] || x.nsrc === m[1]) && (!pm || +pm[1] === x.dport) && (!pr || pr[1] === x.proto) && (ifn === 'any' || x.inIf === ifn || x.outIf === ifn)).slice(-cnt);
    const lines = []; let t0 = 0.1; for (const x of fl) { const ifs = vb >= 4 ? ' ' + x.inIf + ' in ' : ' '; const pk = x.proto === 'icmp' ? x.src + ' -> ' + x.dst + ': icmp: echo request' : x.src + '.' + x.sport + ' -> ' + x.dst + '.' + x.dport + ': ' + (x.proto === 'tcp' ? 'syn ' + (1000000 + x.sport * 7) : 'udp 48');
      lines.push(t0.toFixed(6) + ifs + pk); t0 += 0.000312; if (x.ok) { if (x.outIf) lines.push(t0.toFixed(6) + (vb >= 4 ? ' ' + x.outIf + ' out ' : ' ') + (x.nsrc && x.nsrc !== x.src ? pk.replace(x.src, x.nsrc) : pk)); t0 += 0.0121; const rp = x.proto === 'icmp' ? x.dst + ' -> ' + x.src + ': icmp: echo reply' : x.dst + '.' + x.dport + ' -> ' + x.src + '.' + x.sport + ': ' + (x.proto === 'tcp' ? 'syn ' + (2000000 + x.dport) + ' ack ' + (1000001 + x.sport * 7) : 'udp 96'); lines.push(t0.toFixed(6) + (vb >= 4 ? ' ' + x.inIf + ' out ' : ' ') + rp); t0 += 0.4; } }
    return "interfaces=[" + ifn + "]\nfilters=[" + flt + "]\n" + lines.join('\n') + '\n' + (lines.length ? '' : '') + lines.length + ' packets received by filter\n0 packets dropped by kernel'; }
  if (j === 'diagnose ips anomaly list') { const b = Object.entries(d.rt.blocked || {}); return 'list nids meter:\n' + (b.length ? b.map(([ip, x]) => 'id=tcp_port_scan      ip=' + ip + ' dos_id=1 exp=' + Math.max(0, Math.round((x.until - Date.now()) / 1000)) + ' pps=0 freq=0').join('\n') : '') + '\ntotal # of nids meters: ' + b.length + '.'; }
  if (j === 'diagnose firewall iprope list') return (d.fc['firewall policy'] || []).map(p => 'policy index=' + p['@k'] + ' uuid_idx=' + (14 + +p['@k']) + ' action=' + (p.action === 'accept' ? 'accept' : 'deny') + '\nflag (' + (p.nat === 'enable' ? '8050108' : '8010008') + '): ' + (p.nat === 'enable' ? 'f_p nat ' : '') + 'auth master pol_stats\nschedule(' + (p.schedule || 'always') + ')\ncos_fwd=255  cos_rev=255\ngroup=00100004 av=00004e20 au=00000000 split=00000000\nhost=0 chk_client_info=0x0 app_list=0 ips_view=0\nmisc=0\nzone(' + (p.srcintf || []).length + '): ' + (p.srcintf || []).join(' ') + ' -> zone(' + (p.dstintf || []).length + '): ' + (p.dstintf || []).join(' ')).join('\n\n');
  if (T[0] === 'execute') {
    if (T[1] === 'ping') { if (!T[2]) return 'Command fail. Return code -1'; return ping(S, d, T.slice(2)); }
    if (T[1] === 'ping-options') { const o = d.rt.pingopt = d.rt.pingopt || {}; if (T[2] === 'source' && ip2n(T[3]) != null) { o.source = T[3]; return ''; } if (T[2] === 'repeat-count' && /^\d+$/.test(T[3] || '')) { o.count = +T[3]; return ''; } if (T[2] === 'reset') { d.rt.pingopt = {}; return ''; } return 'Command fail. Return code -1'; }
    if (T[1] === 'traceroute') { const tgt = T[2]; const dst = ip2n(tgt); if (dst == null) return 'traceroute: unknown host'; const s = st(d); const r = P.lpm(s.vrs.default, dst); const res = r ? P.fwSend(W0(d), (s.ifs[r.if].ips[0] || {}).ip, { dst, proto: 'icmp', app: 'traceroute' }) : { ok: false };
      return 'traceroute to ' + tgt + ' (' + tgt + '), 32 hops max, 3 probe packets per hop, 84 byte packets\n 1  ' + (r && r.nh != null ? n2ip(r.nh) : tgt) + '  1.102 ms  0.881 ms  0.920 ms\n' + (res.ok ? ' 2  ' + tgt + '  ' + (4 + Math.random() * 8).toFixed(3) + ' ms  5.214 ms  5.001 ms' : ' 2  * * *\n 3  * * *'); }
    if (T[1] === 'reboot') { S.pending = { prompt: 'This operation will reboot the system !\nDo you want to continue? (y/n)', fn: a => { if (!/^y/i.test(a)) return ''; const o = F.reload({ d, S }); return o; } }; return ''; }
    if (T[1] === 'log' && T[2] === 'filter' && T[3] === 'category') { const c = LOGCAT[T[4]]; if (!c) return 'Command fail. Return code -1'; d.rt.logf = { cat: c }; return ''; }
    if (T[1] === 'log' && T[2] === 'filter' && T[3] === 'reset') { d.rt.logf = {}; return ''; }
    if (T[1] === 'log' && T[2] === 'display') return logDisplay(d);
  }
  return "command parse error before '" + (T[T.length > 1 ? 1 : 0] || '') + "'\nCommand fail. Return code -61";
};

/* ---------- debug flow and packet capture ---------- */
P.onFlow = (W, s, inIf, pkt, r) => {
  const d = W.devs.FW; if (!d || !d.fgt) return; const rv = n => F.rev(d, n);
  const x = { src: n2ip(pkt.src), dst: n2ip(pkt.dst), sport: 30000 + (pkt.dst % 30000), dport: pkt.dport || 0, proto: pkt.proto, inIf: rv(inIf.name), outIf: r && r.egress ? rv(r.egress) : '', ok: !!(r && r.ok), rule: r && r.rule, nsrc: '' };
  d.rt.flows = (d.rt.flows || []).concat([x]).slice(-60);
  const g = d.rt.dbg; if (!g || !g.on || !(g.n > 0)) return; const f = g.f || {};
  if (f.addr && f.addr !== x.src && f.addr !== x.dst) return; if (f.saddr && f.saddr !== x.src) return; if (f.daddr && f.daddr !== x.dst) return; if (f.port && f.port !== x.dport) return;
  const pr = x.proto === 'tcp' ? 6 : x.proto === 'udp' ? 17 : 1; if (f.proto && f.proto !== pr) return;
  g.n--; g.id = (g.id || 0) + 1; const T = 'id=65308 trace_id=' + g.id + ' func=';
  const L = [T + 'print_pkt_detail line=5845 msg="vd-root:0 received a packet(proto=' + pr + ', ' + x.src + (pr === 1 ? ':' + (pkt.src % 65535) + '->' + x.dst + ':2048' : ':' + x.sport + '->' + x.dst + ':' + x.dport) + ') tun_id=0.0.0.0 from ' + x.inIf + '. ' + (pr === 1 ? 'type=8, code=0, id=' + (pkt.src % 65535) + ', seq=1.' : pr === 6 ? 'flag [S], seq 3570118402, ack 0, win 64240' : '') + '"',
    T + 'init_ip_session_common line=6024 msg="allocate a new session-0000' + (41000 + g.id).toString(16) + '"'];
  const why = (r && r.why) || '';
  if (/no route/.test(why)) L.push(T + 'vf_ip_route_input_common line=2612 msg="reverse path check fail, drop"', T + 'ip_session_handle_no_dst line=6110 msg="trace"');
  else { const s2 = P.state(W); const rt = P.lpm(s2.vrs.default, pkt.dst); if (rt) L.push(T + 'vf_ip_route_input_common line=2612 msg="find a route: flag=' + (rt.type === 'C' ? '04000000' : '00000000') + ' gw-' + (rt.nh != null ? n2ip(rt.nh) : x.dst) + ' via ' + rv(rt.if) + '"');
    if (r && r.ok) { L.push(T + 'fw_forward_handler line=930 msg="Allowed by Policy-' + polOf(r.rule) + ':' + (r.nat ? ' SNAT' : '') + '"'); if (r.nat) { const ei = (s2.ifs[r.egress] || {}).ips || []; L.push(T + '__ip_session_run_tuple line=3528 msg="SNAT ' + x.src + '->' + (ei[0] ? n2ip(ei[0].ip) : '0.0.0.0') + ':' + (60000 + g.id) + '"'); } }
    else if (/security rule|policy/.test(why) || (r && r.rule)) L.push(T + 'fw_forward_handler line=783 msg="Denied by forward policy check (policy ' + polOf(r && r.rule) + ')"');
    else if (why) L.push(T + 'ip_session_handle line=4410 msg="' + why.replace(/"/g, "'") + '"'); }
  d.rt.logBuf = (d.rt.logBuf || []).concat(L);
};
})();
