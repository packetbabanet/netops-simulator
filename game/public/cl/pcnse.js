/* NetOps Cert Lab: Palo Alto Networks PCNSE practice lab on the PAN-OS simulator.
   Original practice tasks built from the public PCNSE exam blueprint (no real exam content).
   Every task is graded functionally: the firewall is rebooted (candidate = running) and real traffic is pushed through it. */
(function () {
'use strict';
const P = window.PAN; if (!P || !P.web) return;
const pick = a => a[Math.random() * a.length | 0];
const shuffle = a => { a = a.slice(); for (let i = a.length - 1; i > 0; i--) { const j = Math.random() * (i + 1) | 0; [a[i], a[j]] = [a[j], a[i]]; } return a; };
const { ip2n } = P;

/* ---------- values ---------- */
const RX = { name: /^[A-Za-z][A-Za-z0-9_-]{2,30}$/, zone: /^[A-Za-z][A-Za-z0-9_-]{1,14}$/, host: /^[A-Za-z][A-Za-z0-9-]{2,30}$/, user: /^[a-z][a-z0-9]{2,11}$/, key: /^[A-Za-z0-9]{8,32}$/ };
const ok = (re, v) => v != null && (typeof re === 'function' ? re(v) : re.test(String(v)));
const take = (o, k, re, def) => ok(re, (o || {})[k]) ? String(o[k]) : def;
const TZ = ['Asia/Baku', 'Europe/Istanbul', 'Europe/Berlin', 'Europe/London', 'Asia/Dubai', 'America/New_York', 'Asia/Tbilisi'];
const KEY = () => Array.from({ length: 14 }, () => 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'[Math.random() * 55 | 0]).join('');
const pwOk = p => typeof p === 'string' && p.length >= 12 && p.length <= 32 && /[A-Z]/.test(p) && /[a-z]/.test(p) && /\d/.test(p) && /[^A-Za-z0-9]/.test(p) && !/\s|"/.test(p);
P.pcnseValues = vals => { const v = id => (vals || {})[id] || {};
  const used = new Set(); const uniq = (x, alt) => { let n = x; if (used.has(n.toLowerCase()) && alt) n = alt.find(a => !used.has(a.toLowerCase())) || n; let i = 2; while (used.has(n.toLowerCase())) n = x + i++; used.add(n.toLowerCase()); return n; };
  const co = pick(['azertel', 'caspian', 'silkway', 'qafqaz', 'absheron', 'netcom', 'goycha']);
  const zIn = uniq(take(v('base'), 'zin', RX.zone, pick(['trust', 'inside', 'LAN'])), ['trust', 'inside']), zOut = uniq(take(v('base'), 'zout', RX.zone, pick(['untrust', 'outside', 'internet'])), ['untrust', 'outside']), zDmz = uniq(take(v('base'), 'zdmz', RX.zone, pick(['dmz', 'DMZ', 'servers'])), ['dmz', 'servers']);
  const tagv = +(v('guest').tag || 0); const gTag = tagv >= 2 && tagv <= 250 && tagv !== 1 ? tagv : pick([20, 30, 40, 50, 60, 70, 80]);
  const G = { co, pub: '203.0.113.' + pick([10, 20, 25, 40, 50, 80]), zIn, zOut, zDmz,
    snat: uniq(take(v('snat'), 'rule', RX.name, pick(['SNAT-OUT', 'NAT-INTERNET', 'PAT-LAN']))), out: uniq(take(v('outrule'), 'rule', RX.name, pick(['Allow-Outbound', 'LAN-to-Internet', 'Users-Web']))),
    dnat: uniq(take(v('dnat'), 'rule', RX.name, pick(['DNAT-WEB', 'Inbound-Web', 'Publish-Shop']))), uturn: uniq(take(v('uturn'), 'rule', RX.name, pick(['U-TURN-WEB', 'Hairpin-Shop', 'UTURN']))),
    dmzr: uniq(take(v('dmzout'), 'rule', RX.name, pick(['DMZ-Updates', 'DMZ-Outbound', 'Servers-Out']))), pg: uniq(take(v('profiles'), 'group', RX.name, pick(['PG-Outbound', 'Best-Practice', 'SEC-Default']))),
    urlp: uniq(take(v('profiles'), 'url', RX.name, pick(['URL-Corp', 'URL-Standard', 'Web-Filter']))), asp: uniq(take(v('profiles'), 'as', RX.name, pick(['AS-Sinkhole', 'Spyware-Strict', 'AS-Corp']))),
    cat: uniq(take(v('customurl'), 'cat', RX.name, pick(['Blocked-Sites', 'No-FileShare', 'Corp-Deny']))), cuRule: uniq(pick(['Block-Custom-URL', 'Deny-Blocked-Sites', 'URL-Deny'])),
    app: uniq(take(v('appblock'), 'rule', RX.name, pick(['Block-Social', 'Deny-Facebook', 'No-Social']))), yt: uniq(pick(['Allow-YouTube', 'Video-Allowed', 'YouTube-OK'])),
    gTag, gZone: uniq(take(v('guest'), 'zone', RX.zone, pick(['guest', 'GUEST', 'visitors']))), gRule: uniq(pick(['Guest-Internet', 'Guest-Web', 'Visitors-Out'])),
    psk: take(v('vpn'), 'psk', RX.key, KEY()), vZone: uniq(take(v('vpn'), 'zone', RX.zone, pick(['vpn', 'branch', 'S2S']))), gw: uniq(pick(['GW-Branch', 'IKE-Branch', 'Branch-GW'])), tun: uniq(pick(['TUN-Branch', 'IPSec-Branch', 'Branch-Tunnel'])),
    ikeP: uniq(pick(['IKE-Branch', 'IKE-AES256', 'IKE-P1'])), ipsP: uniq(pick(['IPSEC-Branch', 'IPSEC-GCM', 'ESP-P2'])), vRule: uniq(pick(['HQ-Branch', 'Site-to-Site', 'Branch-VPN'])), tunN: pick([1, 10, 11, 20]),
    pbf: uniq(take(v('pbf'), 'rule', RX.name, pick(['PBF-Partner', 'Partner-via-ISP2', 'PBF-SSH']))), pRule: uniq(pick(['Partner-SSH', 'Allow-Partner', 'SSH-Partner'])),
    zp: uniq(take(v('zoneprot'), 'name', RX.name, pick(['ZP-Internet', 'ZP-Untrust', 'Edge-Protect']))), sl: uniq(take(v('logging'), 'name', RX.name, pick(['SIEM', 'Syslog-SOC', 'LOG-SRV']))), lf: uniq(pick(['LF-SIEM', 'Forward-SOC', 'LogFwd'])),
    fac: pick(['LOG_LOCAL0', 'LOG_LOCAL4', 'LOG_LOCAL6', 'LOG_LOCAL7']), host: take(v('system'), 'host', RX.host, co + '-fw01'), tz: TZ.includes(v('system').tz) ? v('system').tz : pick(TZ),
    user: take(v('admin'), 'user', RX.user, pick(['auditor', 'soc', 'readonly', 'noc'])), apw: pwOk(v('admin').pw) ? v('admin').pw : pick(['Netops#', 'Audit!', 'Read@Only-']) + (1000 + Math.random() * 8999 | 0) + 'xQ7',
    cert: uniq(take(v('decrypt'), 'cert', RX.name, pick(['Forward-Trust-CA', 'FWD-CA', 'Decrypt-CA']))), dec: uniq(take(v('decrypt'), 'rule', RX.name, pick(['Decrypt-Outbound', 'SSL-Decrypt', 'DEC-Users']))), nodec: uniq(pick(['No-Decrypt-Finance', 'Exclude-Banking', 'NoDec-Fin'])),
    vp: uniq(take(v('inprot'), 'name', RX.name, pick(['VP-Servers', 'Protect-Web', 'IPS-Inbound']))), mp: uniq(take(v('mgmtprof'), 'name', RX.name, pick(['Allow-Mgmt-LAN', 'MP-Inside', 'Ping-SSH-HTTPS']))),
    blk: shuffle(['gambling', 'adult', 'hacking', 'weapons']).slice(0, 2) };
  G.pubName = 'shop.' + G.co + '.az';
  G.br = { peer: '198.51.100.2', hq: '203.0.113.2', lan: '10.2.0.0/24', inner: '10.2.0.1', psk: G.psk, ike: { enc: pick(['aes-256-cbc', 'aes-128-cbc']), hash: pick(['sha256', 'sha384']), dh: pick(['group14', 'group19', 'group20']) } };
  const ee = pick(['aes-256-gcm', 'aes-128-gcm', 'aes-256-cbc']); G.br.esp = { enc: ee, auth: /gcm/.test(ee) ? 'none' : 'sha256', dh: pick(['group14', 'group19', 'group20']) };
  return G; };

/* ---------- world ---------- */
const pc = (name, o) => Object.assign({ name, kind: 'pc', rt: { boots: 0 }, user: 'user', mac: '00:50:79:66:68:' + (10 + Math.random() * 80 | 0), tcp: [], udp: [], len: 24 }, o);
P.pcnseWorld = G => {
  const W = { ver: 0, devs: { FW: P.makeFw('FW', '00:1b:17:00:01') },
    env: { company: G.co.charAt(0).toUpperCase() + G.co.slice(1), pub: { name: G.pubName, ip: G.pub }, branch: G.br, isp: { isp1: { down: false }, isp2: { down: false } }, syslogRx: [], guestTag: G.gTag } };
  W.devs.CLIENT = pc('CLIENT', { seg: 'lan', ip: '10.1.1.10', gw: '10.1.1.1', dns: '8.8.8.8', hn: 'ws-' + G.co + '-017', user: 'aysel' });
  W.devs.GUEST = pc('GUEST', { seg: 'lan', vlan: G.gTag, ip: null, gw: null, dns: null, dhcp: true, hn: 'guest-laptop', user: 'guest' });
  W.devs.WEB = pc('WEB', { seg: 'dmz', ip: '172.16.1.10', gw: '172.16.1.1', dns: '8.8.8.8', tcp: [22, 80, 443], hn: 'web01', user: 'deploy' });
  W.devs.INTERNET = pc('INTERNET', { seg: 'inet', ip: '198.51.100.50', gw: '198.51.100.1', dns: null, hn: 'kali', user: 'tester' });
  W.devs.BRANCH = pc('BRANCH', { seg: 'branch', ip: '10.2.0.10', gw: '10.2.0.1', dns: null, tcp: [22, 80], hn: 'branch-srv', user: 'ops' });
  return P.attach(W);
};
function applyFw(W, lines, G) {
  const d = W.devs.FW; const S = P.session(d); P.run(S, 'configure'); const errs = [];
  for (const raw of lines) { const l = raw.trim(); if (!l || l.startsWith('#')) continue;
    const o = String(P.run(S, l) || ''); if (S.pending) { P.run(S, G.apw); P.run(S, G.apw); }
    if (/^(Invalid|Unknown|Server error|Validation Error)|Commit failed|does not exist/m.test(o)) errs.push(l + ' => ' + o.split('\n').filter(Boolean).slice(-2).join(' | ')); }
  if (P.top(S).mode === 'cfg') { const o = P.commit(d, []); if (/Commit failed/.test(o)) errs.push('commit => ' + o.replace(/\s+/g, ' ')); }
  return errs;
}
P.pcnseApply = applyFw;
const BOOT = () => ({ deviceconfig: { system: { 'ip-address': '192.168.1.1', netmask: '255.255.255.0', 'default-gateway': '192.168.1.254' } },
  'mgt-config': { users: [{ '@name': 'admin', phash: P.hashPw('NetOps-lab-admin1'), permissions: { 'role-based': { superuser: 'yes' } } }] } });

/* ---------- traffic helpers for the checks ---------- */
const H = (W, n) => W.devs[n];
const web = (W, n, url, k) => { const u = P.parseUrl(url); const r = P.web(W, H(W, n), u, { k: !!k }); r.good = r.ok && !r.err && !r.certErr && r.code === 'ok'; return r; };
const ping = (W, n, ip) => P.hostSend(W, H(W, n), { dst: ip2n(ip), proto: 'icmp', app: 'ping' });
const tcp = (W, n, ip, port, app) => P.hostSend(W, H(W, n), { dst: ip2n(ip), proto: 'tcp', dport: port, app });
const why = r => (r.err || r.why || r.code || '').replace(/^curl: \(\d+\) /, '');
const all = (...xs) => { for (const x of xs) if (!x[0]) return x; return [true, '']; };
const yes = (c, m) => [!!c, m];
const rule = (W, rb, n) => P.ent(((((W.devs.FW.run.rulebase || {})[rb]) || {}).rules) || [], n);
const rIdx = (W, rb, n) => (((((W.devs.FW.run.rulebase || {})[rb]) || {}).rules) || []).findIndex(r => r['@name'] === n);
const R = W => W.devs.FW.run;

/* ---------- tasks ---------- */
const T = {};
const E1 = 'ethernet1/1', E2 = 'ethernet1/2', E3 = 'ethernet1/3', E4 = 'ethernet1/4';
T.base = { w: 6, topic: 'Interfaces, zones and virtual router',
  text: G => 'Bring the firewall onto the network. Layer-3 interfaces: ' + E1 + ' 203.0.113.2/24 in zone ' + G.zOut + ', ' + E2 + ' 10.1.1.1/24 in zone ' + G.zIn + ', ' + E3 + ' 172.16.1.1/24 in zone ' + G.zDmz + '.\nAll three belong to virtual router "default", which has a static default route (0.0.0.0/0) to ISP1 at 203.0.113.1. Commit.',
  sol: G => ({ FW: ['set network interface ethernet ' + E1 + ' layer3 ip 203.0.113.2/24', 'set network interface ethernet ' + E2 + ' layer3 ip 10.1.1.1/24', 'set network interface ethernet ' + E3 + ' layer3 ip 172.16.1.1/24',
    'set zone ' + G.zOut + ' network layer3 ' + E1, 'set zone ' + G.zIn + ' network layer3 ' + E2, 'set zone ' + G.zDmz + ' network layer3 ' + E3,
    'set network virtual-router default interface [ ' + E1 + ' ' + E2 + ' ' + E3 + ' ]', 'set network virtual-router default routing-table ip static-route Default-ISP1 destination 0.0.0.0/0 nexthop ip-address 203.0.113.1', 'commit'] }),
  check: (W, G) => { const s = P.state(W); const z = n => (s.ifs[n] || {}).zone; const f = P.fwSend(W, ip2n('203.0.113.2'), { dst: ip2n('8.8.8.8'), proto: 'icmp', app: 'ping' });
    return all(yes(z(E1) === G.zOut && z(E2) === G.zIn && z(E3) === G.zDmz, 'interface/zone mapping is wrong (' + [E1, E2, E3].map(n => n + '=' + (z(n) || 'none')).join(', ') + ')'),
      yes([E1, E2, E3].every(n => s.ifs[n] && s.ifs[n].vr === 'default'), 'not every interface is in virtual router default'),
      yes(s.ifs[E2] && s.ifs[E2].ips.some(a => a.ip === ip2n('10.1.1.1') && a.len === 24) && s.ifs[E3] && s.ifs[E3].ips.some(a => a.ip === ip2n('172.16.1.1') && a.len === 24), 'interface addresses are wrong'),
      yes(f.ok, 'ping source 203.0.113.2 host 8.8.8.8 fails: ' + why(f))); } };
T.mgmtprof = { w: 4, topic: 'Interface management profile',
  text: G => 'Create interface management profile ' + G.mp + ' that allows only ping, SSH and HTTPS, and only from 10.1.1.0/24. Apply it to ' + E2 + '.\nCLIENT must be able to ping 10.1.1.1 and reach SSH/HTTPS on it; nothing on the Internet side may reach the firewall\'s management services.',
  sol: G => ({ FW: ['set network profiles interface-management-profile ' + G.mp + ' ping yes ssh yes https yes', 'set network profiles interface-management-profile ' + G.mp + ' permitted-ip 10.1.1.0/24', 'set network interface ethernet ' + E2 + ' layer3 interface-management-profile ' + G.mp, 'commit'] }),
  check: (W, G) => { const a = ping(W, 'CLIENT', '10.1.1.1'), b = tcp(W, 'CLIENT', '10.1.1.1', 22, 'ssh'), c = tcp(W, 'CLIENT', '10.1.1.1', 443, 'ssl'), d = tcp(W, 'CLIENT', '10.1.1.1', 23, 'telnet'), e = tcp(W, 'INTERNET', '203.0.113.2', 443, 'ssl'), f = tcp(W, 'INTERNET', '203.0.113.2', 22, 'ssh');
    const mp = P.ent(((((R(W).network || {}).profiles || {})['interface-management-profile']) || []), G.mp) || {};
    return all(yes(a.ok, 'CLIENT cannot ping 10.1.1.1: ' + why(a)), yes(b.ok && c.ok, 'CLIENT cannot reach SSH/HTTPS on 10.1.1.1: ' + why(b.ok ? c : b)), yes(!d.ok && mp.http !== 'yes' && mp.telnet !== 'yes', 'profile allows more than ping, SSH and HTTPS'),
      yes((mp['permitted-ip'] || []).some(x => x['@name'] === '10.1.1.0/24'), 'permitted IP 10.1.1.0/24 is missing in ' + G.mp), yes(!e.ok && !f.ok, 'the Internet can reach management services on 203.0.113.2')); } };
T.snat = { w: 5, topic: 'Source NAT (dynamic IP and port)',
  text: G => 'Create NAT rule ' + G.snat + ': traffic from zone ' + G.zIn + ' to zone ' + G.zOut + ' is translated to the address of ' + E1 + ' (dynamic IP and port / interface address).',
  sol: G => ({ FW: ['set rulebase nat rules ' + G.snat + ' from ' + G.zIn + ' to ' + G.zOut + ' source any destination any service any', 'set rulebase nat rules ' + G.snat + ' source-translation dynamic-ip-and-port interface-address interface ' + E1, 'commit'] }),
  check: (W, G) => { const s = P.state(W); const n = P.natLookup(W, s, { from: G.zIn, to: G.zOut, egress: E1, src: ip2n('10.1.1.10'), dst: ip2n('93.184.216.34'), app: 'web-browsing', proto: 'tcp', port: 80 });
    return all(yes(n, 'no NAT rule matches ' + G.zIn + ' -> ' + G.zOut), yes(n && n.rule === G.snat, 'traffic matches NAT rule ' + (n && n.rule) + ', not ' + G.snat), yes(n && n.src === ip2n('203.0.113.2') && n.pat, G.snat + ' does not translate to the ' + E1 + ' address with port translation')); } };
T.outrule = { w: 6, topic: 'Security policy with App-ID',
  text: G => 'Create security rule ' + G.out + ' from ' + G.zIn + ' to ' + G.zOut + ' that allows only the applications web-browsing, ssl, dns and ping, using service application-default.\nCLIENT must be able to browse (HTTP/HTTPS), resolve names and ping 8.8.8.8; anything else (for example SSH to ssh.example.org) must stay blocked.',
  sol: G => ({ FW: ['set rulebase security rules ' + G.out + ' from ' + G.zIn + ' to ' + G.zOut + ' source any destination any', 'set rulebase security rules ' + G.out + ' application [ web-browsing ssl dns ping ] service application-default action allow', 'commit'] }),
  check: (W, G) => { const r = rule(W, 'security', G.out) || {}; const a = web(W, 'CLIENT', 'http://www.example.com/'), b = web(W, 'CLIENT', 'https://www.example.com/'), c = ping(W, 'CLIENT', '8.8.8.8'), d = tcp(W, 'CLIENT', '93.184.216.34', 22, 'ssh'), e = tcp(W, 'CLIENT', '93.184.216.34', 8080, 'web-browsing');
    return all(yes(rule(W, 'security', G.out), 'security rule ' + G.out + ' does not exist'), yes((r.service || []).includes('application-default') && ['web-browsing', 'ssl', 'dns', 'ping'].every(x => (r.application || []).includes(x)), G.out + ' must list web-browsing, ssl, dns and ping with service application-default'),
      yes(a.good, 'CLIENT: curl http://www.example.com fails: ' + why(a)), yes(b.good, 'CLIENT: curl https://www.example.com fails: ' + why(b)), yes(c.ok, 'CLIENT cannot ping 8.8.8.8: ' + why(c)), yes(/denied by security rule/.test(d.why) && /denied by security rule/.test(e.why), 'the firewall lets through services that are not allowed (SSH, or HTTP on port 8080)')); } };
T.dnat = { w: 6, topic: 'Destination NAT for a DMZ server',
  text: G => 'Publish the web server WEB (172.16.1.10) on public address ' + G.pub + ' (DNS name ' + G.pubName + '). Create address objects WEB-PRIV (172.16.1.10/32) and WEB-PUB (' + G.pub + '/32), NAT rule ' + G.dnat + '\nand a security rule that allows only web-browsing and ssl (application-default) from ' + G.zOut + ' to the server. SSH to the server from the Internet must stay closed.',
  sol: G => ({ FW: ['set address WEB-PRIV ip-netmask 172.16.1.10/32', 'set address WEB-PUB ip-netmask ' + G.pub + '/32', 'set rulebase nat rules ' + G.dnat + ' from ' + G.zOut + ' to ' + G.zOut + ' source any destination WEB-PUB service any destination-translation translated-address WEB-PRIV',
    '# security uses the pre-NAT destination address and the post-NAT zone', 'set rulebase security rules ' + G.dnat + '-Allow from ' + G.zOut + ' to ' + G.zDmz + ' source any destination WEB-PUB application [ web-browsing ssl ] service application-default action allow', 'commit'] }),
  check: (W, G) => { const a = web(W, 'INTERNET', 'http://' + G.pubName + '/'), b = web(W, 'INTERNET', 'https://' + G.pubName + '/'), c = tcp(W, 'INTERNET', G.pub, 22, 'ssh');
    const o = P.ent(R(W).address, 'WEB-PRIV') || {}, p = P.ent(R(W).address, 'WEB-PUB') || {};
    return all(yes(/^172\.16\.1\.10(\/32)?$/.test(o['ip-netmask'] || '') && new RegExp('^' + G.pub.replace(/\./g, '\\.') + '(/32)?$').test(p['ip-netmask'] || ''), 'address objects WEB-PRIV / WEB-PUB are missing or wrong'), yes(rule(W, 'nat', G.dnat), 'NAT rule ' + G.dnat + ' does not exist'),
      yes(a.good && /online shop/.test(a.body || ''), 'INTERNET: curl http://' + G.pubName + ' fails: ' + why(a)), yes(b.good, 'INTERNET: curl https://' + G.pubName + ' fails: ' + why(b)), yes(!c.ok, 'SSH to ' + G.pub + ' is open from the Internet')); } };
T.uturn = { w: 4, topic: 'U-turn NAT', needs: ['dnat'],
  text: G => 'Internal users on ' + G.zIn + ' must also open http://' + G.pubName + ' (it resolves to the public address ' + G.pub + ').\nAdd NAT rule ' + G.uturn + ' and the security rule needed for it; watch the NAT rule order.',
  sol: G => ({ FW: ['set rulebase nat rules ' + G.uturn + ' from ' + G.zIn + ' to ' + G.zOut + ' source any destination WEB-PUB service any destination-translation translated-address WEB-PRIV', 'move rulebase nat rules ' + G.uturn + ' top',
    'set rulebase security rules ' + G.uturn + '-Allow from ' + G.zIn + ' to ' + G.zDmz + ' source any destination WEB-PUB application [ web-browsing ssl ] service application-default action allow', 'commit'] }),
  check: (W, G) => { const a = web(W, 'CLIENT', 'http://' + G.pubName + '/'), b = web(W, 'INTERNET', 'http://' + G.pubName + '/');
    return all(yes(a.good && /online shop/.test(a.body || ''), 'CLIENT: curl http://' + G.pubName + ' fails: ' + why(a)), yes(b.good, 'publishing from the Internet broke: ' + why(b))); } };
T.dmzout = { w: 4, topic: 'DMZ outbound access',
  text: G => 'WEB in the DMZ needs Internet access for updates: allow web-browsing, ssl, dns and ntp from ' + G.zDmz + ' to ' + G.zOut + ' with security rule ' + G.dmzr + ' (application-default)\nand source NAT to the ' + E1 + ' address. The DMZ must not be able to open SSH to the Internet.',
  sol: G => ({ FW: ['set rulebase nat rules ' + G.dmzr + '-NAT from ' + G.zDmz + ' to ' + G.zOut + ' source any destination any service any source-translation dynamic-ip-and-port interface-address interface ' + E1,
    'set rulebase security rules ' + G.dmzr + ' from ' + G.zDmz + ' to ' + G.zOut + ' source any destination any application [ web-browsing ssl dns ntp ] service application-default action allow', 'commit'] }),
  check: (W, G) => { const a = web(W, 'WEB', 'http://www.example.com/'), b = web(W, 'WEB', 'https://news.example.net/'), c = tcp(W, 'WEB', '198.51.100.22', 22, 'ssh');
    return all(yes(rule(W, 'security', G.dmzr), 'security rule ' + G.dmzr + ' does not exist'), yes(a.good && b.good, 'WEB cannot reach the Internet: ' + why(a.good ? b : a)), yes(!c.ok, 'WEB can open SSH to the Internet')); } };
T.profiles = { w: 7, topic: 'Content-ID security profiles',
  text: G => 'Protect outbound traffic: create URL filtering profile ' + G.urlp + ' that blocks the categories malware, phishing, command-and-control, ' + G.blk.join(' and ') + ',\nanti-spyware profile ' + G.asp + ' that blocks critical/high/medium threats and sinkholes DNS queries for malicious domains (default Palo Alto sinkhole),\nand profile group ' + G.pg + ' with antivirus "default", vulnerability "strict", ' + G.asp + ' and ' + G.urlp + '. Attach the group to rule ' + G.out + '.\nTest: http://www.eicar.org/download/eicar.com must be blocked, nslookup ' + 'update.c2-beacon.example must return the sinkhole address.', needs: ['outrule'],
  sol: G => ({ FW: ['set profiles url-filtering ' + G.urlp + ' block [ malware phishing command-and-control ' + G.blk.join(' ') + ' ]',
    'set profiles spyware ' + G.asp + ' rules Block-Severe severity [ critical high medium ] action reset-both', 'set profiles spyware ' + G.asp + ' botnet-domains lists default-paloalto-dns action sinkhole', 'set profiles spyware ' + G.asp + ' botnet-domains sinkhole ipv4-address pan-sinkhole-default-ip',
    'set profile-group ' + G.pg + ' virus default vulnerability strict spyware ' + G.asp + ' url-filtering ' + G.urlp, 'set rulebase security rules ' + G.out + ' profile-setting group ' + G.pg, 'commit'] }),
  check: (W, G) => { const a = web(W, 'CLIENT', 'http://www.eicar.org/download/eicar.com'), b = P.dnsQuery(W, H(W, 'CLIENT'), 'update.c2-beacon.example'), c = web(W, 'CLIENT', 'http://urlfiltering.paloaltonetworks.com/test-malware'), d = web(W, 'CLIENT', 'http://urlfiltering.paloaltonetworks.com/test-' + G.blk[1]), e = web(W, 'CLIENT', 'http://news.example.net/');
    const u = P.ent(((R(W).profiles || {})['url-filtering']) || [], G.urlp) || {}; const g = P.ent(R(W)['profile-group'] || [], G.pg) || {};
    return all(yes(((rule(W, 'security', G.out) || {})['profile-setting'] || {}).group && rule(W, 'security', G.out)['profile-setting'].group[0] === G.pg, 'profile group ' + G.pg + ' is not attached to ' + G.out),
      yes((g.virus || [])[0] && (g.vulnerability || [])[0] === 'strict' && (g.spyware || [])[0] === G.asp && (g['url-filtering'] || [])[0] === G.urlp, 'profile group ' + G.pg + ' does not contain the required profiles'),
      yes(['malware', 'phishing', 'command-and-control'].concat(G.blk).every(x => (u.block || []).includes(x)), G.urlp + ' does not block every required category'),
      yes(!a.good, 'the EICAR test file was downloaded (antivirus not applied)'), yes(b.ip === '72.5.65.111', 'DNS query for update.c2-beacon.example was not sinkholed (answer: ' + (b.ip || b.fail || 'NXDOMAIN') + ')'),
      yes(!c.good && !d.good, 'URL filtering did not block a ' + (c.good ? 'malware' : 'blocked-category') + ' test page'), yes(e.good, 'normal browsing (news.example.net) is broken: ' + why(e))); } };
T.customurl = { w: 4, topic: 'Custom URL category',
  text: G => 'Create custom URL category ' + G.cat + ' (URL List) containing files.example.net and *.example.biz. Block it for ' + G.zIn + ' users with security rule ' + G.cuRule + '\n(category ' + G.cat + ', services service-http and service-https, action deny) evaluated before ' + G.out + '. Other web sites must keep working.',
  sol: G => ({ FW: ['set profiles custom-url-category ' + G.cat + ' type "URL List" list [ files.example.net *.example.biz ]', 'set rulebase security rules ' + G.cuRule + ' from ' + G.zIn + ' to ' + G.zOut + ' source any destination any category ' + G.cat + ' application any service [ service-http service-https ] action deny',
    'move rulebase security rules ' + G.cuRule + ' before ' + G.out, 'commit'] }),
  check: (W, G) => { const a = web(W, 'CLIENT', 'http://files.example.net/report.pdf'), b = web(W, 'CLIENT', 'https://files.example.net/'), c = web(W, 'CLIENT', 'http://casino.example.biz/'), d = web(W, 'CLIENT', 'http://news.example.net/');
    return all(yes(rule(W, 'security', G.cuRule) && (rule(W, 'security', G.cuRule).category || []).includes(G.cat), 'rule ' + G.cuRule + ' with category ' + G.cat + ' does not exist'), yes(!a.good && !b.good && !c.good, 'a site in ' + G.cat + ' is still reachable'), yes(d.good, 'other web sites are blocked too: ' + why(d))); } };
T.appblock = { w: 4, topic: 'App-ID application control',
  text: G => 'Allow YouTube (youtube-base) for ' + G.zIn + ' users with rule ' + G.yt + ', and explicitly block Facebook (facebook-base) with rule ' + G.app + ' (action reset-client, log at session end).\nBoth rules use application-default and must be evaluated before ' + G.out + '.',
  sol: G => ({ FW: ['set rulebase security rules ' + G.app + ' from ' + G.zIn + ' to ' + G.zOut + ' source any destination any application facebook-base service application-default action reset-client log-end yes', 'move rulebase security rules ' + G.app + ' top',
    'set rulebase security rules ' + G.yt + ' from ' + G.zIn + ' to ' + G.zOut + ' source any destination any application youtube-base service application-default action allow', 'move rulebase security rules ' + G.yt + ' after ' + G.app, 'commit'] }),
  check: (W, G) => { const a = web(W, 'CLIENT', 'https://www.youtube.com/'), b = web(W, 'CLIENT', 'https://www.facebook.com/'); const r = rule(W, 'security', G.app) || {};
    return all(yes(a.good, 'CLIENT cannot open YouTube: ' + why(a)), yes(!b.good && b.rule === G.app, 'Facebook is not stopped by rule ' + G.app + (b.rule ? ' (matched ' + b.rule + ')' : '')), yes(r.action === 'reset-client', G.app + ' must use action reset-client')); } };
T.guest = { w: 7, topic: 'Subinterface, DHCP server and guest zone',
  text: G => 'Guests are on VLAN ' + G.gTag + ' (tagged on ' + E2 + '). Create subinterface ' + E2 + '.' + G.gTag + ' (tag ' + G.gTag + ', 10.1.' + G.gTag + '.1/24) in new zone ' + G.gZone + ' and VR default.\nRun a DHCP server on it: pool 10.1.' + G.gTag + '.100-10.1.' + G.gTag + '.200, gateway 10.1.' + G.gTag + '.1, DNS 8.8.8.8. Guests get web-browsing, ssl and dns to the Internet only (rule ' + G.gRule + ', with source NAT);\nthey must not reach anything in ' + G.zIn + '. Test from GUEST with: dhclient',
  sol: G => ({ FW: ['set network interface ethernet ' + E2 + ' layer3 units ' + E2 + '.' + G.gTag + ' tag ' + G.gTag + ' ip 10.1.' + G.gTag + '.1/24', 'set zone ' + G.gZone + ' network layer3 ' + E2 + '.' + G.gTag, 'set network virtual-router default interface ' + E2 + '.' + G.gTag,
    'set network dhcp interface ' + E2 + '.' + G.gTag + ' server mode enabled ip-pool 10.1.' + G.gTag + '.100-10.1.' + G.gTag + '.200', 'set network dhcp interface ' + E2 + '.' + G.gTag + ' server option gateway 10.1.' + G.gTag + '.1 subnet-mask 255.255.255.0 dns primary 8.8.8.8',
    'set rulebase nat rules ' + G.gRule + '-NAT from ' + G.gZone + ' to ' + G.zOut + ' source any destination any service any source-translation dynamic-ip-and-port interface-address interface ' + E1,
    'set rulebase security rules ' + G.gRule + ' from ' + G.gZone + ' to ' + G.zOut + ' source any destination any application [ web-browsing ssl dns ] service application-default action allow', 'commit'], GUEST: ['dhclient', 'curl http://www.example.com'] }),
  check: (W, G) => { const g = H(W, 'GUEST'); g.ip = null; g.gw = null; g.dns = null; const d = P.dhcp(W, g); if (!d.ok) return [false, 'GUEST gets no DHCP lease: ' + d.why];
    const a = web(W, 'GUEST', 'http://www.example.com/'), b = ping(W, 'GUEST', '10.1.1.10'), c = tcp(W, 'GUEST', '10.1.1.1', 22, 'ssh'), e = tcp(W, 'GUEST', '198.51.100.22', 22, 'ssh');
    return all(yes(/^10\.1\./.test(d.ip) && d.gw === '10.1.' + G.gTag + '.1' && d.dns === '8.8.8.8', 'DHCP lease is wrong (ip ' + d.ip + ', gateway ' + (d.gw || 'none') + ', dns ' + (d.dns || 'none') + ')'), yes((P.state(W).ifs[E2 + '.' + G.gTag] || {}).zone === G.gZone, 'subinterface is not in zone ' + G.gZone),
      yes(a.good, 'GUEST cannot browse: ' + why(a)), yes(!b.ok && !c.ok, 'GUEST can reach the ' + G.zIn + ' network'), yes(!e.ok, 'GUEST can use applications other than web/dns')); } };
T.vpn = { w: 8, topic: 'Site-to-site IPsec VPN (IKEv2)',
  text: G => 'Build a route-based IKEv2 VPN to the branch firewall 198.51.100.2 (branch LAN ' + G.br.lan + ', HQ peer address 203.0.113.2 on ' + E1 + ', pre-shared key ' + G.psk + ').\nThe branch uses IKE ' + G.br.ike.enc + '/' + G.br.ike.hash + '/' + G.br.ike.dh + ' and ESP ' + G.br.esp.enc + (G.br.esp.auth !== 'none' ? '/' + G.br.esp.auth : '') + ' with PFS ' + G.br.esp.dh + '. Use crypto profiles ' + G.ikeP + ' / ' + G.ipsP + ', gateway ' + G.gw + ', tunnel ' + G.tun + ',\ninterface tunnel.' + G.tunN + ' in zone ' + G.vZone + ' and a static route. Allow all traffic between ' + G.zIn + ' and ' + G.vZone + ' in both directions (rule ' + G.vRule + ') without NAT.',
  sol: G => ({ FW: ['set network interface tunnel units tunnel.' + G.tunN, 'set zone ' + G.vZone + ' network layer3 tunnel.' + G.tunN, 'set network virtual-router default interface tunnel.' + G.tunN,
    'set network ike crypto-profiles ike-crypto-profiles ' + G.ikeP + ' encryption ' + G.br.ike.enc + ' hash ' + G.br.ike.hash + ' dh-group ' + G.br.ike.dh,
    'set network ike crypto-profiles ipsec-crypto-profiles ' + G.ipsP + ' esp encryption ' + G.br.esp.enc + ' authentication ' + G.br.esp.auth, 'set network ike crypto-profiles ipsec-crypto-profiles ' + G.ipsP + ' dh-group ' + G.br.esp.dh,
    'set network ike gateway ' + G.gw + ' protocol version ikev2 ikev2 ike-crypto-profile ' + G.ikeP, 'set network ike gateway ' + G.gw + ' local-address interface ' + E1 + ' ip 203.0.113.2/24', 'set network ike gateway ' + G.gw + ' peer-address ip 198.51.100.2',
    'set network ike gateway ' + G.gw + ' authentication pre-shared-key key ' + G.psk, 'set network tunnel ipsec ' + G.tun + ' auto-key ike-gateway ' + G.gw + ' ipsec-crypto-profile ' + G.ipsP, 'set network tunnel ipsec ' + G.tun + ' tunnel-interface tunnel.' + G.tunN,
    'set network virtual-router default routing-table ip static-route Branch-LAN destination ' + G.br.lan + ' interface tunnel.' + G.tunN,
    'set rulebase security rules ' + G.vRule + ' from [ ' + G.zIn + ' ' + G.vZone + ' ] to [ ' + G.zIn + ' ' + G.vZone + ' ] source any destination any application any service any action allow', 'commit'] }),
  check: (W, G) => { const s = P.state(W); const t = Object.values(s.tun)[0]; const a = ping(W, 'CLIENT', '10.2.0.10'), b = ping(W, 'BRANCH', '10.1.1.10'), c = web(W, 'CLIENT', 'http://10.2.0.10/');
    return all(yes(t, 'no IPsec tunnel is configured'), yes(t && t.up, 'the tunnel is down: ' + (t && t.why)), yes(a.ok, 'CLIENT cannot ping 10.2.0.10: ' + why(a)), yes(b.ok, 'BRANCH cannot ping 10.1.1.10: ' + why(b)), yes(c.good, 'CLIENT cannot open http://10.2.0.10: ' + why(c))); } };
T.ispfail = { w: 7, topic: 'Dual ISP with path monitoring',
  text: G => 'Add ISP2: ' + E4 + ' 192.0.2.2/24 in zone ' + G.zOut + ' and VR default, gateway 192.0.2.1. Keep ISP1 as the primary default route but enable path monitoring on it (destination 8.8.8.8,\nsource 203.0.113.2, condition any); add a floating backup default route via 192.0.2.1 (metric 50). Make source NAT pick the right address per egress interface (use to-interface).\nWhen ISP1 stops forwarding, LAN users must keep working through ISP2.',
  sol: G => ({ FW: ['set network interface ethernet ' + E4 + ' layer3 ip 192.0.2.2/24', 'set zone ' + G.zOut + ' network layer3 ' + E4, 'set network virtual-router default interface ' + E4,
    'set network virtual-router default routing-table ip static-route Default-ISP1 path-monitor enable yes failure-condition any', 'set network virtual-router default routing-table ip static-route Default-ISP1 path-monitor monitor-destinations GOOGLE source 203.0.113.2/24 destination 8.8.8.8',
    'set network virtual-router default routing-table ip static-route Default-ISP2 destination 0.0.0.0/0 nexthop ip-address 192.0.2.1 metric 50',
    'set rulebase nat rules ' + G.snat + ' to-interface ' + E1, 'set rulebase nat rules ' + G.snat + '-ISP2 from ' + G.zIn + ' to ' + G.zOut + ' to-interface ' + E4 + ' source any destination any service any source-translation dynamic-ip-and-port interface-address interface ' + E4, 'commit'] }),
  check: (W, G) => { const a = web(W, 'CLIENT', 'http://www.example.com/'); if (!a.good) return [false, 'with both ISPs up, CLIENT cannot browse: ' + why(a)]; if (a.egress !== E1) return [false, 'with both ISPs up traffic leaves ' + a.egress + ' instead of ISP1'];
    W.env.isp.isp1.down = true; W.ver++; const s = P.state(W); const pm = Object.values(s.pm)[0]; const b = web(W, 'CLIENT', 'http://www.example.com/');
    return all(yes(pm, 'no static route has path monitoring'), yes(pm && !pm.up, 'path monitoring did not detect the ISP1 outage'), yes(b.good, 'after the ISP1 outage CLIENT cannot browse: ' + why(b)), yes(b.egress === E4, 'after the outage traffic does not use ' + E4)); } };
T.pbf = { w: 5, topic: 'Policy-based forwarding', needs: ['ispfail'],
  text: G => 'The partner gateway ssh.example.org (198.51.100.22) only accepts SSH from our ISP2 address 192.0.2.2. With PBF rule ' + G.pbf + ', send ' + G.zIn + ' traffic for 198.51.100.22 out of ' + E4 + ' (next hop 192.0.2.1),\nand allow it with security rule ' + G.pRule + ' (application ssh, application-default). All other Internet traffic keeps using ISP1.',
  sol: G => ({ FW: ['set rulebase pbf rules ' + G.pbf + ' from zone ' + G.zIn + ' source any destination 198.51.100.22 application any service any', 'set rulebase pbf rules ' + G.pbf + ' action forward egress-interface ' + E4 + ' nexthop ip-address 192.0.2.1',
    'set rulebase security rules ' + G.pRule + ' from ' + G.zIn + ' to ' + G.zOut + ' source any destination 198.51.100.22 application ssh service application-default action allow', 'commit'] }),
  check: (W, G) => { const a = tcp(W, 'CLIENT', '198.51.100.22', 22, 'ssh'), b = web(W, 'CLIENT', 'http://www.example.com/');
    return all(yes(a.ok, 'CLIENT cannot SSH to ssh.example.org: ' + why(a)), yes(a.pbf === G.pbf, 'the SSH session is not forwarded by PBF rule ' + G.pbf), yes(b.good && b.egress === E1, 'other traffic does not use ISP1 any more')); } };
T.zoneprot = { w: 5, topic: 'Zone protection',
  text: G => 'Create zone protection profile ' + G.zp + ' and apply it to zone ' + G.zOut + ': SYN flood protection with SYN cookies (alarm 10000, activate 10000, maximal 40000 per second)\nand TCP port scan protection (8001) that blocks the scanning source IP for 300 seconds. Test from INTERNET: nmap 203.0.113.2',
  sol: G => ({ FW: ['set network profiles zone-protection-profile ' + G.zp + ' flood tcp-syn enable yes syn-cookies alarm-rate 10000 activate-rate 10000 maximal-rate 40000',
    'set network profiles zone-protection-profile ' + G.zp + ' scan 8001 action block-ip track-by source duration 300', 'set network profiles zone-protection-profile ' + G.zp + ' scan 8001 interval 2 threshold 100', 'set zone ' + G.zOut + ' network zone-protection-profile ' + G.zp, 'commit'], INTERNET: ['nmap 203.0.113.2'] }),
  check: (W, G) => { const zp = P.ent(((((R(W).network || {}).profiles || {})['zone-protection-profile']) || []), G.zp) || {}; const syn = ((zp.flood || {})['tcp-syn']) || {};
    P.nmap(W, H(W, 'INTERNET'), ['203.0.113.2']); const t = W.devs.FW.rt.logs.threat.find(x => x.type === 'scan'); const bl = W.devs.FW.rt.blocked['198.51.100.50'];
    return all(yes(((P.ent(R(W).zone || [], G.zOut) || {}).network || {})['zone-protection-profile'] === G.zp, G.zp + ' is not applied to zone ' + G.zOut), yes(syn.enable === 'yes' && syn['syn-cookies'] && +syn['syn-cookies']['activate-rate'] === 10000 && +syn['syn-cookies']['maximal-rate'] === 40000, 'SYN cookies are not configured as required'),
      yes(t, 'the port scan was not detected'), yes(bl && bl.until - Date.now() > 250000, 'the scanning source was not blocked for 300 seconds')); } };
T.logging = { w: 5, topic: 'Log forwarding to syslog',
  text: G => 'Send logs to the SIEM at 192.168.1.50 (UDP 514, BSD format, facility ' + G.fac + ') through syslog server profile ' + G.sl + '. Create log forwarding profile ' + G.lf + ' that forwards traffic and threat logs,\nattach it to rule ' + G.out + ', and make the interzone-default rule log denied sessions at session end.',
  sol: G => ({ FW: ['set shared log-settings syslog ' + G.sl + ' server SIEM1 server 192.168.1.50 transport UDP port 514 format BSD facility ' + G.fac,
    'set log-settings profiles ' + G.lf + ' match-list Traffic log-type traffic send-syslog ' + G.sl, 'set log-settings profiles ' + G.lf + ' match-list Threat log-type threat send-syslog ' + G.sl,
    'set rulebase security rules ' + G.out + ' log-setting ' + G.lf, 'set rulebase default-security-rules rules interzone-default action deny log-end yes', 'commit'] }),
  check: (W, G) => { const sp = P.ent(((((R(W).shared || {})['log-settings'] || {}).syslog) || []), G.sl) || {}; const sv = (sp.server || [])[0] || {}; const lf = P.ent(((R(W)['log-settings'] || {}).profiles) || [], G.lf) || {};
    web(W, 'CLIENT', 'http://www.example.com/'); const den = tcp(W, 'CLIENT', '198.51.100.22', 23, 'telnet'); void den; const rx = W.env.syslogRx || [];
    const dl = W.devs.FW.rt.logs.traffic.some(x => x.rule === 'interzone-default');
    return all(yes(sv.server === '192.168.1.50' && (sv.transport || 'UDP') === 'UDP' && +(sv.port || 514) === 514 && sv.facility === G.fac, 'syslog profile ' + G.sl + ' is missing or wrong'), yes((lf['match-list'] || []).some(m => m['log-type'] === 'threat' && (m['send-syslog'] || []).includes(G.sl)), G.lf + ' does not forward threat logs'),
      yes(rx.some(x => x.type === 'traffic' && x.profile === G.lf), 'traffic logs of ' + G.out + ' do not reach the SIEM'), yes(dl, 'the interzone-default rule does not log denied sessions')); } };
T.system = { w: 3, topic: 'Device settings',
  text: G => 'Set hostname ' + G.host + ', time zone ' + G.tz + ', DNS servers 8.8.8.8 (primary) and 9.9.9.9 (secondary), NTP server pool.ntp.org and the login banner "Authorized access only". Commit.',
  sol: G => ({ FW: ['set deviceconfig system hostname ' + G.host + ' timezone ' + G.tz, 'set deviceconfig system dns-setting servers primary 8.8.8.8 secondary 9.9.9.9', 'set deviceconfig system ntp-servers primary-ntp-server ntp-server-address pool.ntp.org', 'set deviceconfig system login-banner "Authorized access only"', 'commit'] }),
  check: (W, G) => { const s = (((R(W).deviceconfig || {}).system) || {}); const dn = ((s['dns-setting'] || {}).servers) || {};
    return all(yes(s.hostname === G.host, 'hostname is ' + (s.hostname || 'PA-VM')), yes(s.timezone === G.tz, 'time zone is ' + (s.timezone || 'not set')), yes(dn.primary === '8.8.8.8' && dn.secondary === '9.9.9.9', 'DNS servers are wrong'),
      yes((((s['ntp-servers'] || {})['primary-ntp-server']) || {})['ntp-server-address'] === 'pool.ntp.org', 'NTP server is wrong'), yes(/authorized access only/i.test(s['login-banner'] || ''), 'login banner is missing')); } };
T.admin = { w: 4, topic: 'Administrators and password policy',
  text: G => 'Enforce a password policy: minimum length 12 with at least 1 uppercase, 1 lowercase, 1 number and 1 special character. Then create read-only administrator ' + G.user + '\n(role superreader) with password ' + G.apw + '. Commit.',
  sol: G => ({ FW: ['set mgt-config password-complexity enabled yes minimum-length 12 minimum-uppercase-letters 1 minimum-lowercase-letters 1 minimum-numeric-letters 1 minimum-special-characters 1', 'set mgt-config users ' + G.user + ' permissions role-based superreader yes',
    'set mgt-config users ' + G.user + ' password', '#   Enter password   : ' + G.apw, '#   Confirm password : ' + G.apw, 'commit'] }),
  check: (W, G) => { const pc = (R(W)['mgt-config'] || {})['password-complexity'] || {}; const u = P.ent(((R(W)['mgt-config'] || {}).users) || [], G.user) || {};
    return all(yes(pc.enabled === 'yes' && +pc['minimum-length'] >= 12 && +pc['minimum-uppercase-letters'] >= 1 && +pc['minimum-lowercase-letters'] >= 1 && +pc['minimum-numeric-letters'] >= 1 && +pc['minimum-special-characters'] >= 1, 'password complexity is not enforced as required'),
      yes(u.phash, 'administrator ' + G.user + ' does not exist'), yes(((u.permissions || {})['role-based'] || {}).superreader === 'yes', G.user + ' is not a superreader'), yes(u.phash === P.hashPw(G.apw), 'the password of ' + G.user + ' is not ' + G.apw)); } };
T.decrypt = { w: 7, topic: 'SSL forward proxy decryption', needs: ['outrule'],
  text: G => 'Generate a self-signed CA certificate ' + G.cert + ' (CN "' + G.co + ' Forward Trust CA", RSA 2048) and use it as forward trust certificate (clients already trust it).\nDecrypt ' + G.zIn + ' -> ' + G.zOut + ' HTTPS with decryption rule ' + G.dec + ', but never decrypt the financial-services category (rule ' + G.nodec + ', evaluated first).',
  sol: G => ({ FW: ['run request certificate generate certificate-name ' + G.cert + ' name "' + G.co + ' Forward Trust CA" algorithm RSA rsa-nbits 2048 ca yes', 'set shared ssl-decrypt forward-trust-certificate rsa ' + G.cert,
    'set rulebase decryption rules ' + G.nodec + ' from ' + G.zIn + ' to ' + G.zOut + ' source any destination any category financial-services action no-decrypt type ssl-forward-proxy',
    'set rulebase decryption rules ' + G.dec + ' from ' + G.zIn + ' to ' + G.zOut + ' source any destination any category any action decrypt type ssl-forward-proxy', 'commit'] }),
  check: (W, G) => { const c = P.ent(((R(W).shared || {}).certificate) || [], G.cert) || {}; const a = web(W, 'CLIENT', 'https://news.example.net/'), b = web(W, 'CLIENT', 'https://ibank.example.org/');
    return all(yes(c.ca === 'yes', 'certificate ' + G.cert + ' is missing or is not a CA certificate'), yes(a.good && a.decrypted, 'HTTPS to news.example.net is not decrypted' + (a.good ? '' : ': ' + why(a))), yes(b.good && !b.decrypted, 'online banking (financial-services) is ' + (b.good ? 'decrypted' : 'broken: ' + why(b)))); } };
T.inprot = { w: 5, topic: 'Inbound threat prevention', needs: ['dnat'],
  text: G => 'Protect the published web server: create vulnerability protection profile ' + G.vp + ' that resets both sides for critical, high and medium server-side threats\nand attach it to the security rule that allows Internet traffic to WEB. Test from INTERNET: curl "http://' + G.pubName + '/cgi-bin/.%2e/.%2e/etc/passwd"',
  sol: G => ({ FW: ['set profiles vulnerability ' + G.vp + ' rules Server-Severe severity [ critical high medium ] host server action reset-both', 'set rulebase security rules ' + G.dnat + '-Allow profile-setting profiles vulnerability ' + G.vp, 'commit'] }),
  check: (W, G) => { const a = web(W, 'INTERNET', 'http://' + G.pubName + '/cgi-bin/.%2e/.%2e/etc/passwd'), b = web(W, 'INTERNET', 'http://' + G.pubName + '/');
    return all(yes(!a.good, 'the path traversal attack reached the server (/etc/passwd leaked)'), yes(a.code === 'reset', 'the attack was not reset by the vulnerability profile'), yes(b.good, 'normal access to the server is broken: ' + why(b)), yes(W.devs.FW.rt.logs.threat.some(x => x.type === 'vulnerability' && x.action === 'reset-both'), 'no reset-both vulnerability log was written')); } };
const ORDER = ['base', 'system', 'admin', 'mgmtprof', 'snat', 'outrule', 'dnat', 'uturn', 'dmzout', 'profiles', 'customurl', 'appblock', 'guest', 'vpn', 'ispfail', 'pbf', 'zoneprot', 'logging', 'decrypt', 'inprot'];
const MUST = ['base', 'snat', 'outrule'];
P.PCNSE = { T, ORDER, MUST };

/* ---------- build and grade ---------- */
const solOf = (id, G) => T[id].sol(G);
P.buildPcnse = plan => {
  plan = plan || {}; const vals = plan.vals || {}; const n0 = plan.n || (12 + Math.random() * 4 | 0);
  let ids = (plan.ids || []).filter(id => T[id]); for (const m of MUST) if (!ids.includes(m)) ids.push(m);
  const rest = shuffle(ORDER.filter(x => !ids.includes(x))); while (ids.length < n0 && rest.length) ids.push(rest.shift());
  // a task that builds on another one brings it along
  for (let k = 0; k < 3; k++) for (const id of ids.slice()) for (const n of T[id].needs || []) if (!ids.includes(n)) ids.push(n);
  ids = ORDER.filter(x => ids.includes(x));
  const G = P.pcnseValues(vals); G.ids = ids; const W = P.pcnseWorld(G); const fw = W.devs.FW;
  fw.c = BOOT(); fw.run = P.clone(fw.c); fw.ver = 1;
  fw.rt.logs = { traffic: [], threat: [], url: [], system: [], config: [], data: [] }; fw.rt.jobs = []; fw.rt.sess = []; fw.rt.ctr = {};
  const wsum = ids.reduce((s, id) => s + T[id].w, 0); let left = 100; const tasks = [];
  ids.forEach((id, i) => { const pts = i === ids.length - 1 ? left : Math.round(T[id].w * 100 / wsum); left -= pts; tasks.push({ id, node: Object.keys(T[id].sol(G)).join(', '), pts, text: T[id].text(G) }); });
  return { exam: 'pcnse', W, G, tasks, intro: plan.intro || '', pass: 80, total: 100, minutes: 150 };
};
P.gradePcnse = L => {
  const W0 = P.cloneW(L.W); const fw = W0.devs.FW; const uncommitted = JSON.stringify(fw.c) !== JSON.stringify(fw.run);
  P.reloadDev(fw); W0.ver++; for (const k of Object.keys(W0.env.isp)) W0.env.isp[k].down = false; W0.env.syslogRx = [];
  const res = L.tasks.map(t => { const tp = T[t.id]; const W = P.cloneW(W0); let r; try { r = tp.check(W, L.G); } catch (e) { r = [false, 'check error: ' + e.message]; }
    let why = r[1]; if (!r[0] && uncommitted) why += ' — note: the candidate configuration had uncommitted changes, which were lost at the reboot (commit)';
    return { id: t.id, pts: t.pts, ok: !!r[0], why, topic: tp.topic, sol: P.solText(solOf(t.id, L.G)) }; });
  const score = res.reduce((s, r) => s + (r.ok ? r.pts : 0), 0); return { res, score, pass: score >= L.pass };
};
P.pcnseSol = (id, G) => solOf(id, G);
P.pcnseEnv = G => `FW (PA-VM, PAN-OS 11.1) · mgmt 192.168.1.1 · log in as admin (CLI: configure / set / commit; "?" for help, Tab completes)
  ethernet1/1 -> ISP1 203.0.113.0/24, gateway 203.0.113.1, our address 203.0.113.2
  ethernet1/2 -> LAN 10.1.1.0/24 (CLIENT 10.1.1.10, gateway 10.1.1.1) · guest VLAN ${G.gTag} tagged on the same port (GUEST uses DHCP)
  ethernet1/3 -> DMZ 172.16.1.0/24 (WEB 172.16.1.10, gateway 172.16.1.1: http, https, ssh)
  ethernet1/4 -> ISP2 192.0.2.0/24, gateway 192.0.2.1, our address 192.0.2.2
Public web: ${G.pubName} -> ${G.pub} · Internet test host INTERNET 198.51.100.50 · DNS 8.8.8.8
Branch: firewall 198.51.100.2, LAN ${G.br.lan} (BRANCH 10.2.0.10) · SIEM 192.168.1.50 on the management network
Test sites: www.example.com, news.example.net, www.eicar.org, urlfiltering.paloaltonetworks.com/test-<category>, files.example.net, ibank.example.org, ssh.example.org`;
})();
