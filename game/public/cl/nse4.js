/* NetOps Cert Lab: Fortinet NSE4 (FortiGate Security / Infrastructure) practice lab on the FortiOS simulator.
   Original practice tasks built from the public NSE4 FortiOS 7.4 exam objectives (no real exam content).
   Every task is graded functionally: the FortiGate is rebooted and real traffic is pushed through it. */
(function () {
'use strict';
const P = window.PAN, F = window.FGT; if (!P || !F || !F.xlate) return;
const pick = a => a[Math.random() * a.length | 0];
const shuffle = a => { a = a.slice(); for (let i = a.length - 1; i > 0; i--) { const j = Math.random() * (i + 1) | 0; [a[i], a[j]] = [a[j], a[i]]; } return a; };
const { ip2n } = P;
const ENT = (arr, k) => (arr || []).find(e => String(e['@k']) === String(k));

/* ---------- values ---------- */
const RX = { name: /^[A-Za-z][A-Za-z0-9_-]{2,30}$/, host: /^[A-Za-z][A-Za-z0-9-]{2,30}$/, user: /^[a-z][a-z0-9]{2,11}$/, key: /^[A-Za-z0-9]{8,32}$/ };
const ok = (re, v) => v != null && re.test(String(v));
const take = (o, k, re, def) => ok(re, (o || {})[k]) ? String(o[k]) : def;
const KEY = () => Array.from({ length: 14 }, () => 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'[Math.random() * 55 | 0]).join('');
const pwOk = p => typeof p === 'string' && p.length >= 12 && p.length <= 32 && /[A-Z]/.test(p) && /[a-z]/.test(p) && /\d/.test(p) && /[^A-Za-z0-9]/.test(p) && !/\s|"|'|\\/.test(p);
const FENC = { 'aes-128-cbc': 'aes128', 'aes-256-cbc': 'aes256', 'aes-128-gcm': 'aes128gcm', 'aes-256-gcm': 'aes256gcm' };
const BLK = { gambling: 11, adult: 14, hacking: 3, weapons: 16 };
F.nse4Values = vals => { const v = id => (vals || {})[id] || {};
  const G = P.pcnseValues({}); // shared world values (company, public IP, branch VPN parameters, guest VLAN)
  const used = new Set(); const uniq = (x, alt) => { let n = x; if (used.has(n.toLowerCase()) && alt) n = alt.find(a => !used.has(a.toLowerCase())) || n; let i = 2; while (used.has(n.toLowerCase())) n = x + i++; used.add(n.toLowerCase()); return n; };
  const tagv = +(v('guest').tag || 0); if (tagv >= 2 && tagv <= 250) G.gTag = tagv;
  Object.assign(G, {
    lan: uniq(take(v('outpol'), 'addr', RX.name, pick(['LAN-NET', 'Inside-Subnet', 'Users-10.1.1']))), out: uniq(take(v('outpol'), 'name', RX.name, pick(['LAN-to-WAN', 'Users-Internet', 'Outbound-Web']))),
    vip: uniq(take(v('vip'), 'name', RX.name, pick(['VIP-WEB', 'Shop-VIP', 'Publish-Web']))), inPol: uniq(take(v('vip'), 'policy', RX.name, pick(['WAN-to-Web', 'Inbound-Shop', 'Publish-HTTP']))),
    dmzPol: uniq(take(v('dmzout'), 'name', RX.name, pick(['DMZ-Updates', 'DMZ-to-WAN', 'Servers-Out']))),
    av: uniq(take(v('utm'), 'av', RX.name, pick(['AV-Corp', 'AV-Block', 'Antivirus-HTTP']))), wf: uniq(take(v('utm'), 'wf', RX.name, pick(['WF-Corp', 'Web-Standard', 'WF-Users']))), dns: uniq(take(v('utm'), 'dns', RX.name, pick(['DNS-Botnet', 'DNSF-Corp', 'DNS-Secure']))),
    uf: 1 + (Math.random() * 8 | 0), ufName: uniq(pick(['Blocked-URLs', 'Static-Deny', 'URL-Blocklist'])), al: uniq(take(v('appctl'), 'name', RX.name, pick(['APP-NoSocial', 'AppCtl-Corp', 'Block-Social']))),
    gIf: uniq(take(v('guest'), 'name', /^[A-Za-z][A-Za-z0-9_-]{2,14}$/, pick(['guest-vlan', 'vl-guest', 'visitors']))), gPol: uniq(pick(['Guest-Internet', 'Guest-Web', 'Visitors-Out'])),
    p1: uniq(take(v('vpn'), 'name', /^[A-Za-z][A-Za-z0-9_-]{2,14}$/, pick(['to-branch', 'HQ-BR1', 'vpn-branch']))), vpnIn: uniq(pick(['Branch-to-LAN', 'VPN-In', 'BR-to-HQ'])), vpnOut: uniq(pick(['LAN-to-Branch', 'VPN-Out', 'HQ-to-BR'])),
    hc: uniq(take(v('sdwan'), 'hc', RX.name, pick(['HC-Google', 'Ping-8888', 'SLA-DNS']))), sdr: uniq(take(v('sdwrule'), 'name', RX.name, pick(['Partner-SSH-ISP2', 'SSH-via-ISP2', 'Partner-Route']))), partner: uniq(pick(['Partner-GW', 'SSH-Partner', 'partner-host'])),
    pPol: uniq(pick(['Partner-SSH', 'Allow-Partner', 'SSH-Partner'])),
    dosPol: 1 + (Math.random() * 5 | 0), ssl: uniq(take(v('ssl'), 'name', RX.name, pick(['Deep-Corp', 'SSL-Deep', 'Inspect-Users']))), ips: uniq(take(v('ips'), 'name', RX.name, pick(['IPS-Servers', 'Protect-Web', 'IPS-Inbound']))),
    fac: pick(['local0', 'local4', 'local6', 'local7']), host: take(v('system'), 'host', RX.host, G.co + '-fgt01'),
    user: take(v('admin'), 'user', RX.user, pick(['auditor', 'soc', 'readonly', 'noc'])), apw: pwOk(v('admin').pw) ? v('admin').pw : pick(['Netops#', 'Audit!', 'Read@Only-']) + (1000 + Math.random() * 8999 | 0) + 'xQ7z',
    ro: uniq(pick(['read_only', 'ro-auditor', 'Monitor-Only'])), minLen: pick([10, 12, 14]) });
  G.minLen = Math.min(G.minLen, G.apw.length); G.blkCat = BLK[G.blk[0]]; G.blkName = F.WFCAT[G.blkCat][0];
  G.p1Prop = FENC[G.br.ike.enc] + '-' + G.br.ike.hash; G.p1Dh = G.br.ike.dh.replace('group', '');
  G.p2Prop = /gcm/.test(G.br.esp.enc) ? FENC[G.br.esp.enc] : FENC[G.br.esp.enc] + '-' + G.br.esp.auth; G.p2Dh = G.br.esp.dh.replace('group', '');
  return G; };

/* ---------- world ---------- */
F.nse4World = G => { const W = P.pcnseWorld(G); const fw = F.makeFgt('FW'); W.devs.FW = fw; P.attach(W); fw.fc['system global'].hostname = 'FortiGate-VM64'; F.apply(fw); return W; };
function applyFgt(W, lines) {
  const d = W.devs.FW; const S = F.session(d); const errs = [];
  const fix = l => l.replace(/<id of the port1 default route>/, () => { const r = (d.fc['router static'] || []).find(x => x.device === 'port1' && (!x.dst || x.dst === '0.0.0.0 0.0.0.0')); return r ? r['@k'] : '0'; })
    .replace(/<id of ([^>]+)>/, (m, n) => { const p = (d.fc['firewall policy'] || []).find(x => x.name === n); return p ? p['@k'] : '0'; });
  for (const raw0 of lines) { const raw = fix(raw0); const l = raw.trim(); if (!l || l.startsWith('#')) continue; const o = String(F.run(S, l) || '');
    if (/Command fail|parse error|not found|MUST be set/i.test(o)) errs.push(l + ' => ' + o.split('\n').filter(Boolean).slice(-2).join(' | ')); }
  return errs; }
F.nse4Apply = applyFgt;

/* ---------- traffic helpers ---------- */
const H = (W, n) => W.devs[n];
const web = (W, n, url, k) => { const u = P.parseUrl(url); const r = P.web(W, H(W, n), u, { k: !!k }); r.good = r.ok && !r.err && !r.certErr && r.code === 'ok'; return r; };
const ping = (W, n, ip) => P.hostSend(W, H(W, n), { dst: ip2n(ip), proto: 'icmp', app: 'ping' });
const tcp = (W, n, ip, port, app) => P.hostSend(W, H(W, n), { dst: ip2n(ip), proto: 'tcp', dport: port, app });
const why = r => (r.err || r.why || r.code || '').replace(/^curl: \(\d+\) /, '').replace(/security rule (intrazone|interzone)-default/g, 'the implicit deny policy (policy 0)').replace(/security rule p(\d+)[\w-]*/g, 'policy $1').replace(/ethernet1\/(\d)\.(\d+)/g, 'VLAN $2 on port$1').replace(/ethernet1\/(\d)/g, 'port$1').replace(/tunnel\.\d+/g, 'the IPsec tunnel');
const all = (...xs) => { for (const x of xs) if (!x[0]) return x; return [true, '']; };
const yes = (c, m) => [!!c, m];
const FC = W => W.devs.FW.fc;
const pol = (W, name) => (FC(W)['firewall policy'] || []).find(p => p.name === name);
const E1 = 'ethernet1/1', E4 = 'ethernet1/4';

/* ---------- tasks ---------- */
const T = {};
// policies of the selected tasks that reference port1 (they must move to the SD-WAN zone)
const P1POL = G => { const ids = G.ids || []; const out = [[G.out, 'dstintf']]; if (ids.includes('vip')) out.push([G.inPol, 'srcintf']); if (ids.includes('dmzout')) out.push([G.dmzPol, 'dstintf']); if (ids.includes('guest')) out.push([G.gPol, 'dstintf']); return out.filter(([n]) => n); };
T.base = { w: 6, topic: 'Interfaces, administrative access and default route',
  text: G => 'Bring the FortiGate onto the network: port1 (role wan) 203.0.113.2/24, port2 (role lan) 10.1.1.1/24, port3 (role dmz) 172.16.1.1/24.\nAdd a static default route through ISP1 (gateway 203.0.113.1, device port1).',
  sol: G => ({ FW: ['config system interface', 'edit port1', 'set ip 203.0.113.2 255.255.255.0', 'set role wan', 'next', 'edit port2', 'set ip 10.1.1.1 255.255.255.0', 'set role lan', 'next', 'edit port3', 'set ip 172.16.1.1 255.255.255.0', 'set role dmz', 'next', 'end',
    'config router static', 'edit 0', 'set gateway 203.0.113.1', 'set device port1', 'next', 'end'] }),
  check: (W, G) => { const s = P.state(W); const f = P.fwSend(W, ip2n('203.0.113.2'), { dst: ip2n('8.8.8.8'), proto: 'icmp', app: 'ping' }); const ifa = n => (F.ipm((ENT(FC(W)['system interface'], n) || {}).ip) || {}).cidr;
    return all(yes(ifa('port1') === '203.0.113.2/24' && ifa('port2') === '10.1.1.1/24' && ifa('port3') === '172.16.1.1/24', 'interface addresses are wrong (port1 ' + (ifa('port1') || 'none') + ', port2 ' + (ifa('port2') || 'none') + ', port3 ' + (ifa('port3') || 'none') + ')'),
      yes(((s.vrs.default || {}).rt || []).some(r => r.len === 0 && r.type === 'S' && r.valid), 'there is no working default route'), yes(f.ok, 'execute ping 8.8.8.8 fails: ' + why(f))); } };
T.mgmt = { w: 4, topic: 'Administrative access per interface',
  text: G => 'Administrative access: allow only PING, HTTPS and SSH on port2 (LAN). port1 (WAN) must answer PING only; nothing on the Internet may reach HTTPS, SSH, HTTP or Telnet on the FortiGate.',
  sol: G => ({ FW: ['config system interface', 'edit port2', 'set allowaccess ping https ssh', 'next', 'edit port1', 'set allowaccess ping', 'next', 'end'] }),
  check: (W, G) => { const a = ping(W, 'CLIENT', '10.1.1.1'), b = tcp(W, 'CLIENT', '10.1.1.1', 22, 'ssh'), c = tcp(W, 'CLIENT', '10.1.1.1', 443, 'ssl'), d = tcp(W, 'CLIENT', '10.1.1.1', 23, 'telnet'), e = tcp(W, 'INTERNET', '203.0.113.2', 443, 'ssl'), f = tcp(W, 'INTERNET', '203.0.113.2', 22, 'ssh'), g = ping(W, 'INTERNET', '203.0.113.2');
    return all(yes(a.ok, 'CLIENT cannot ping 10.1.1.1: ' + why(a)), yes(b.ok && c.ok, 'CLIENT cannot reach SSH/HTTPS on 10.1.1.1: ' + why(b.ok ? c : b)), yes(!d.ok, 'port2 allows more than PING, HTTPS and SSH'),
      yes(!e.ok && !f.ok, 'the Internet can reach administrative services on 203.0.113.2'), yes(g.ok, 'port1 does not answer PING: ' + why(g))); } };
T.system = { w: 3, topic: 'System settings',
  text: G => 'Set the hostname to ' + G.host + ' and the timezone to ' + G.tz + '. Use DNS servers 8.8.8.8 (primary) and 8.8.4.4 (secondary).',
  sol: G => ({ FW: ['config system global', 'set hostname ' + G.host, 'set timezone ' + G.tz, 'end', 'config system dns', 'set primary 8.8.8.8', 'set secondary 8.8.4.4', 'end'] }),
  check: (W, G) => { const g = FC(W)['system global'] || {}, d = FC(W)['system dns'] || {};
    return all(yes(g.hostname === G.host, 'hostname is ' + (g.hostname || 'FortiGate-VM64') + ', not ' + G.host), yes(g.timezone === G.tz, 'timezone is not ' + G.tz), yes(d.primary === '8.8.8.8' && d.secondary === '8.8.4.4', 'DNS servers are not 8.8.8.8 / 8.8.4.4')); } };
T.admin = { w: 5, topic: 'Administrators, access profiles and password policy',
  text: G => 'Create access profile ' + G.ro + ' that gives read access to every permission group and write access to none.\nCreate administrator ' + G.user + ' with that profile, password ' + G.apw + ', allowed to log in only from 10.1.1.0/24 (trusted host).\nEnable a password policy for administrator passwords: minimum length ' + G.minLen + ', at least 1 upper-case, 1 lower-case, 1 number and 1 non-alphanumeric character.',
  sol: G => ({ FW: ['config system accprofile', 'edit ' + G.ro, ...['secfabgrp', 'ftviewgrp', 'authgrp', 'sysgrp', 'netgrp', 'loggrp', 'fwgrp', 'vpngrp', 'utmgrp', 'wanoptgrp', 'wifi'].map(x => 'set ' + x + ' read'), 'next', 'end',
    'config system password-policy', 'set status enable', 'set minimum-length ' + G.minLen, 'set min-lower-case-letter 1', 'set min-upper-case-letter 1', 'set min-non-alphanumeric 1', 'set min-number 1', 'end',
    'config system admin', 'edit ' + G.user, 'set accprofile ' + G.ro, 'set password ' + G.apw, 'set trusthost1 10.1.1.0 255.255.255.0', 'next', 'end'] }),
  check: (W, G) => { const fc = FC(W); const p = ENT(fc['system accprofile'], G.ro) || {}; const u = ENT(fc['system admin'], G.user) || {}; const pp = fc['system password-policy'] || {}; const th = F.ipm(u.trusthost1) || {};
    const grps = ['secfabgrp', 'ftviewgrp', 'authgrp', 'sysgrp', 'netgrp', 'loggrp', 'fwgrp', 'vpngrp', 'utmgrp', 'wanoptgrp', 'wifi'];
    return all(yes(ENT(fc['system accprofile'], G.ro), 'access profile ' + G.ro + ' does not exist'), yes(grps.every(k => p[k] === 'read'), G.ro + ' must give read (not none, not read-write) on every group'),
      yes(ENT(fc['system admin'], G.user) && u.accprofile === G.ro, 'administrator ' + G.user + ' does not exist or does not use ' + G.ro), yes(u.password === 'ENC ' + P.hashPw(G.apw), 'the password of ' + G.user + ' is wrong'),
      yes(th.cidr === '10.1.1.0/24', G.user + ' is not limited to trusted host 10.1.1.0/24'),
      yes(pp.status === 'enable' && +pp['minimum-length'] === G.minLen && +pp['min-upper-case-letter'] >= 1 && +pp['min-lower-case-letter'] >= 1 && +pp['min-number'] >= 1 && +pp['min-non-alphanumeric'] >= 1, 'the password policy is missing or does not match')); } };
T.outpol = { w: 7, topic: 'Firewall policy with source NAT',
  text: G => 'Create address object ' + G.lan + ' for 10.1.1.0/24. Create firewall policy "' + G.out + '" from port2 to port1: source ' + G.lan + ', destination all, services HTTP, HTTPS, DNS and PING only, action accept,\nNAT enabled (outgoing interface address) and logging of all sessions.\nCLIENT must be able to browse, resolve names and ping 8.8.8.8; SSH to the Internet must stay blocked.',
  sol: G => ({ FW: ['config firewall address', 'edit ' + G.lan, 'set subnet 10.1.1.0 255.255.255.0', 'next', 'end', 'config firewall policy', 'edit 0', 'set name ' + G.out, 'set srcintf port2', 'set dstintf port1', 'set srcaddr ' + G.lan, 'set dstaddr all',
    'set service HTTP HTTPS DNS PING', 'set action accept', 'set schedule always', 'set nat enable', 'set logtraffic all', 'next', 'end'] }),
  check: (W, G) => { const p = pol(W, G.out); const a = ENT(FC(W)['firewall address'], G.lan) || {}; const w1 = web(W, 'CLIENT', 'http://www.example.com/'), w2 = web(W, 'CLIENT', 'https://www.example.com/'), c = ping(W, 'CLIENT', '8.8.8.8'), d = tcp(W, 'CLIENT', '93.184.216.34', 22, 'ssh');
    const tl = H(W, 'FW').rt.logs.traffic.filter(x => x.src === '10.1.1.10' && x.action === 'allow');
    return all(yes(p, 'policy "' + G.out + '" does not exist'), yes((F.ipm(a.subnet) || {}).cidr === '10.1.1.0/24', 'address ' + G.lan + ' is missing or not 10.1.1.0/24'), yes(p && (p.srcaddr || []).includes(G.lan), '"' + G.out + '" does not use source ' + G.lan),
      yes(p && p.nat === 'enable', '"' + G.out + '" has no NAT'), yes(p && p.logtraffic === 'all', '"' + G.out + '" does not log all sessions'),
      yes(w1.good && w2.good, 'CLIENT cannot browse: ' + why(w1.good ? w2 : w1)), yes(c.ok, 'CLIENT cannot ping 8.8.8.8: ' + why(c)), yes(!d.ok && /denied by/.test(d.why || ''), 'SSH to the Internet is allowed'),
      yes(tl.length && tl.every(x => x.natsrc === '203.0.113.2' || /^192\.0\.2\./.test(x.natsrc || '')), 'traffic is not translated to the port1 address')); } };
T.vip = { w: 6, topic: 'Virtual IP (destination NAT)', needs: ['outpol'],
  text: G => 'Publish the DMZ web server: create virtual IP ' + G.vip + ' that maps ' + G.pub + ' (external interface port1) to 172.16.1.10.\nCreate policy "' + G.inPol + '" from port1 to port3 that allows only HTTP and HTTPS to ' + G.vip + '. ' + G.pubName + ' resolves to ' + G.pub + '.',
  sol: G => ({ FW: ['config firewall vip', 'edit ' + G.vip, 'set extip ' + G.pub, 'set extintf port1', 'set mappedip 172.16.1.10', 'next', 'end', 'config firewall policy', 'edit 0', 'set name ' + G.inPol, 'set srcintf port1', 'set dstintf port3', 'set srcaddr all', 'set dstaddr ' + G.vip,
    'set service HTTP HTTPS', 'set action accept', 'set schedule always', 'next', 'end'] }),
  check: (W, G) => { const a = web(W, 'INTERNET', 'http://' + G.pubName + '/'), b = web(W, 'INTERNET', 'https://' + G.pubName + '/', true), c = tcp(W, 'INTERNET', G.pub, 22, 'ssh'); const v = ENT(FC(W)['firewall vip'], G.vip) || {};
    return all(yes(v.extip === G.pub && (v.mappedip || [])[0] === '172.16.1.10', 'virtual IP ' + G.vip + ' is missing or wrong'), yes(pol(W, G.inPol), 'policy "' + G.inPol + '" does not exist'),
      yes(a.good, 'INTERNET cannot open http://' + G.pubName + ': ' + why(a)), yes(b.ok && !b.err, 'INTERNET cannot open https://' + G.pubName + ': ' + why(b)), yes(!c.ok, 'SSH to the web server is reachable from the Internet')); } };
T.dmzout = { w: 4, topic: 'Outbound policy for servers', needs: ['outpol'],
  text: G => 'Create policy "' + G.dmzPol + '" from port3 to port1 so the DMZ servers can download updates: HTTP, HTTPS, DNS and NTP only, with NAT. Nothing else from the DMZ may reach the Internet or the LAN.',
  sol: G => ({ FW: ['config firewall policy', 'edit 0', 'set name ' + G.dmzPol, 'set srcintf port3', 'set dstintf port1', 'set srcaddr all', 'set dstaddr all', 'set service HTTP HTTPS DNS NTP', 'set action accept', 'set schedule always', 'set nat enable', 'next', 'end'] }),
  check: (W, G) => { const a = web(W, 'WEB', 'http://www.example.com/'), b = web(W, 'WEB', 'https://www.example.com/'), c = tcp(W, 'WEB', '93.184.216.34', 22, 'ssh'), d = ping(W, 'WEB', '10.1.1.10');
    return all(yes(pol(W, G.dmzPol), 'policy "' + G.dmzPol + '" does not exist'), yes(a.good && b.good, 'WEB cannot download updates: ' + why(a.good ? b : a)), yes(!c.ok, 'the DMZ can use SSH to the Internet'), yes(!d.ok, 'the DMZ can reach the LAN')); } };
T.utm = { w: 8, topic: 'Security profiles: antivirus, web filter, DNS filter', needs: ['outpol'],
  text: G => 'Protect "' + G.out + '": antivirus profile ' + G.av + ' blocks viruses in HTTP; web filter profile ' + G.wf + ' blocks the FortiGuard categories Malicious Websites, Phishing and ' + G.blkName + ';\nDNS filter profile ' + G.dns + ' blocks botnet C&C domains (redirect to the block portal). Apply all three to the policy with SSL inspection profile certificate-inspection.\nTest pages: http://www.eicar.org/download/eicar.com, http://wftest.example.org/test-' + G.blk[0] + ', DNS name update.c2-beacon.example.',
  sol: G => ({ FW: ['config antivirus profile', 'edit ' + G.av, 'config http', 'set av-scan block', 'end', 'next', 'end',
    'config webfilter profile', 'edit ' + G.wf, 'config ftgd-wf', 'config filters', 'edit 1', 'set category 26', 'set action block', 'next', 'edit 2', 'set category 61', 'set action block', 'next', 'edit 3', 'set category ' + G.blkCat, 'set action block', 'next', 'end', 'end', 'next', 'end',
    'config dnsfilter profile', 'edit ' + G.dns, 'set block-botnet enable', 'next', 'end',
    'config firewall policy', 'edit ' + '<id of ' + G.out + '>', 'set utm-status enable', 'set ssl-ssh-profile certificate-inspection', 'set av-profile ' + G.av, 'set webfilter-profile ' + G.wf, 'set dnsfilter-profile ' + G.dns, 'next', 'end'] }),
  check: (W, G) => { const p = pol(W, G.out) || {}; const a = web(W, 'CLIENT', 'http://www.eicar.org/download/eicar.com'), b = P.dnsQuery(W, H(W, 'CLIENT'), 'update.c2-beacon.example'), c = web(W, 'CLIENT', 'http://wftest.example.org/test-malware'), d = web(W, 'CLIENT', 'http://wftest.example.org/test-' + G.blk[0]), e = web(W, 'CLIENT', 'http://news.example.net/');
    const wf = ENT(FC(W)['webfilter profile'], G.wf) || {}; const flt = (((wf['ftgd-wf'] || {}).filters) || []).filter(f => f.action === 'block').map(f => +f.category);
    return all(yes(p['utm-status'] === 'enable' && p['av-profile'] === G.av && p['webfilter-profile'] === G.wf && p['dnsfilter-profile'] === G.dns, 'the three profiles are not all applied to "' + G.out + '" (utm-status enable)'),
      yes([26, 61, G.blkCat].every(x => flt.includes(x)), G.wf + ' does not block every required category'), yes(!a.good, 'the EICAR test file was downloaded'), yes(b.ip === '208.91.112.55', 'the botnet domain was not redirected (answer: ' + (b.ip || b.fail || 'NXDOMAIN') + ')'),
      yes(!c.good && !d.good, 'blocked categories are still reachable'), yes(e.good, 'normal browsing is broken: ' + why(e))); } };
T.urlfilter = { w: 4, topic: 'Static URL filter', needs: ['utm'],
  text: G => 'In web filter profile ' + G.wf + ' enable a static URL filter: URL filter list ' + G.uf + ' (name ' + G.ufName + ') blocks the wildcard URL *.example.biz and the simple URL files.example.net. Other sites stay reachable.',
  sol: G => ({ FW: ['config webfilter urlfilter', 'edit ' + G.uf, 'set name ' + G.ufName, 'config entries', 'edit 1', 'set url *.example.biz', 'set type wildcard', 'set action block', 'next', 'edit 2', 'set url files.example.net', 'set type simple', 'set action block', 'next', 'end', 'next', 'end',
    'config webfilter profile', 'edit ' + G.wf, 'config web', 'set urlfilter-table ' + G.uf, 'end', 'next', 'end'] }),
  check: (W, G) => { const a = web(W, 'CLIENT', 'http://files.example.net/report.pdf'), b = web(W, 'CLIENT', 'http://casino.example.biz/'), c = web(W, 'CLIENT', 'http://news.example.net/'); const u = ENT(FC(W)['webfilter urlfilter'], G.uf) || {};
    return all(yes(u.name === G.ufName, 'URL filter list ' + G.uf + ' (' + G.ufName + ') does not exist'), yes(!a.good, 'files.example.net is still reachable'), yes(!b.good, 'casino.example.biz is still reachable'), yes(c.good, 'news.example.net is blocked: ' + why(c))); } };
T.appctl = { w: 5, topic: 'Application control', needs: ['outpol'],
  text: G => 'Create application control sensor ' + G.al + ' that blocks the Social.Media category but allows Video/Audio. Apply it to "' + G.out + '". facebook.com must be blocked, youtube.com must keep working.',
  sol: G => ({ FW: ['config application list', 'edit ' + G.al, 'config entries', 'edit 1', 'set category 23', 'set action block', 'next', 'edit 2', 'set category 5', 'set action pass', 'next', 'end', 'next', 'end',
    'config firewall policy', 'edit <id of ' + G.out + '>', 'set utm-status enable', 'set ssl-ssh-profile certificate-inspection', 'set application-list ' + G.al, 'next', 'end'] }),
  check: (W, G) => { const a = web(W, 'CLIENT', 'https://www.facebook.com/'), b = web(W, 'CLIENT', 'https://www.youtube.com/'); const p = pol(W, G.out) || {};
    return all(yes(p['application-list'] === G.al && p['utm-status'] === 'enable', G.al + ' is not applied to "' + G.out + '"'), yes(!a.good, 'facebook.com is not blocked'), yes(b.good, 'youtube.com is blocked: ' + why(b))); } };
T.guest = { w: 7, topic: 'VLAN interface, DHCP server and guest policy',
  text: G => 'Guests use VLAN ' + G.gTag + ' on port2. Create VLAN interface ' + G.gIf + ' (10.1.' + G.gTag + '.1/24) with a DHCP server: range 10.1.' + G.gTag + '.100-10.1.' + G.gTag + '.200, gateway 10.1.' + G.gTag + '.1, DNS 8.8.8.8.\nPolicy "' + G.gPol + '" lets guests browse (HTTP, HTTPS, DNS) through port1 with NAT; guests must not reach the LAN or the FortiGate SSH.',
  sol: G => ({ FW: ['config system interface', 'edit ' + G.gIf, 'set vdom root', 'set interface port2', 'set vlanid ' + G.gTag, 'set ip 10.1.' + G.gTag + '.1 255.255.255.0', 'set allowaccess ping', 'set role lan', 'next', 'end',
    'config system dhcp server', 'edit 0', 'set interface ' + G.gIf, 'set default-gateway 10.1.' + G.gTag + '.1', 'set netmask 255.255.255.0', 'set dns-service specify', 'set dns-server1 8.8.8.8', 'config ip-range', 'edit 1', 'set start-ip 10.1.' + G.gTag + '.100', 'set end-ip 10.1.' + G.gTag + '.200', 'next', 'end', 'next', 'end',
    'config firewall policy', 'edit 0', 'set name ' + G.gPol, 'set srcintf ' + G.gIf, 'set dstintf port1', 'set srcaddr all', 'set dstaddr all', 'set service HTTP HTTPS DNS', 'set action accept', 'set schedule always', 'set nat enable', 'next', 'end'], GUEST: ['dhclient', 'curl http://www.example.com'] }),
  check: (W, G) => { const g = H(W, 'GUEST'); g.ip = null; g.gw = null; g.dns = null; const d = P.dhcp(W, g); if (!d.ok) return [false, 'GUEST gets no DHCP lease: ' + d.why];
    const a = web(W, 'GUEST', 'http://www.example.com/'), b = ping(W, 'GUEST', '10.1.1.10'), c = tcp(W, 'GUEST', '10.1.' + G.gTag + '.1', 22, 'ssh'), e = tcp(W, 'GUEST', '93.184.216.34', 22, 'ssh');
    return all(yes(new RegExp('^10\\.1\\.' + G.gTag + '\\.(1\\d\\d|200)$').test(d.ip) && d.gw === '10.1.' + G.gTag + '.1' && d.dns === '8.8.8.8', 'the DHCP lease is wrong (ip ' + d.ip + ', gateway ' + (d.gw || 'none') + ', dns ' + (d.dns || 'none') + ')'),
      yes(a.good, 'GUEST cannot browse: ' + why(a)), yes(!b.ok, 'GUEST can reach the LAN'), yes(!c.ok, 'GUEST can reach SSH on the FortiGate'), yes(!e.ok && /denied by/.test(e.why || ''), 'guests can use services other than HTTP, HTTPS and DNS')); } };
T.vpn = { w: 8, topic: 'Route-based IPsec VPN (IKEv2)', needs: ['outpol'],
  text: G => 'Build a route-based site-to-site VPN ' + G.p1 + ' to the branch FortiGate 198.51.100.2 over port1. IKE version 2, pre-shared key ' + G.psk + '.\nPhase 1: proposal ' + G.p1Prop + ', DH group ' + G.p1Dh + '. Phase 2 (' + G.p1 + '): local 10.1.1.0/24, remote ' + G.br.lan + ', proposal ' + G.p2Prop + ', PFS DH group ' + G.p2Dh + '.\nRoute ' + G.br.lan + ' into the tunnel and allow all traffic both ways with policies "' + G.vpnOut + '" and "' + G.vpnIn + '" (no NAT).',
  sol: G => ({ FW: ['config vpn ipsec phase1-interface', 'edit ' + G.p1, 'set interface port1', 'set ike-version 2', 'set peertype any', 'set net-device disable', 'set proposal ' + G.p1Prop, 'set dhgrp ' + G.p1Dh, 'set remote-gw 198.51.100.2', 'set psksecret ' + G.psk, 'next', 'end',
    'config vpn ipsec phase2-interface', 'edit ' + G.p1, 'set phase1name ' + G.p1, 'set proposal ' + G.p2Prop, 'set dhgrp ' + G.p2Dh, 'set src-subnet 10.1.1.0 255.255.255.0', 'set dst-subnet ' + G.br.lan.replace('/24', ' 255.255.255.0'), 'next', 'end',
    'config router static', 'edit 0', 'set dst ' + G.br.lan.replace('/24', ' 255.255.255.0'), 'set device ' + G.p1, 'next', 'end',
    'config firewall policy', 'edit 0', 'set name ' + G.vpnOut, 'set srcintf port2', 'set dstintf ' + G.p1, 'set srcaddr all', 'set dstaddr all', 'set service ALL', 'set action accept', 'set schedule always', 'next',
    'edit 0', 'set name ' + G.vpnIn, 'set srcintf ' + G.p1, 'set dstintf port2', 'set srcaddr all', 'set dstaddr all', 'set service ALL', 'set action accept', 'set schedule always', 'next', 'end'] }),
  check: (W, G) => { const s = P.state(W); const t = Object.values(s.tun)[0]; const a = ping(W, 'CLIENT', '10.2.0.10'), b = ping(W, 'BRANCH', '10.1.1.10'), c = web(W, 'CLIENT', 'http://10.2.0.10/');
    return all(yes(t, 'no IPsec tunnel is configured'), yes(t && t.up, 'the tunnel is down: ' + (t && t.why)), yes(a.ok, 'CLIENT cannot ping 10.2.0.10: ' + why(a)), yes(b.ok, 'BRANCH cannot ping 10.1.1.10: ' + why(b)), yes(c.good, 'CLIENT cannot open http://10.2.0.10: ' + why(c))); } };
T.sdwan = { w: 8, topic: 'SD-WAN with performance SLA', needs: ['outpol'],
  text: G => 'Add ISP2 on port4: 192.0.2.2/24, gateway 192.0.2.1. Put port1 (gateway 203.0.113.1, priority 1) and port4 (gateway 192.0.2.1, priority 10) into SD-WAN zone virtual-wan-link.\nPerformance SLA ' + G.hc + ' pings 8.8.8.8 over both members. Replace the port1 default route with an SD-WAN route and move every policy that uses port1 to virtual-wan-link.\nWhile ISP1 is up, Internet traffic leaves port1; when ISP1 fails it must fail over to port4.\n(FortiOS does not let you add an interface to SD-WAN while a policy or static route still references it.)',
  sol: G => ({ FW: ['config system interface', 'edit port4', 'set ip 192.0.2.2 255.255.255.0', 'set role wan', 'next', 'end', 'config router static', 'delete <id of the port1 default route>', 'end', 'config firewall policy', ...P1POL(G).flatMap(([n, k]) => ['edit <id of ' + n + '>', 'set ' + k + ' any', 'next']), 'end',
    'config system sdwan', 'set status enable', 'config members', 'edit 1', 'set interface port1', 'set gateway 203.0.113.1', 'set priority 1', 'next', 'edit 2', 'set interface port4', 'set gateway 192.0.2.1', 'set priority 10', 'next', 'end',
    'config health-check', 'edit ' + G.hc, 'set server 8.8.8.8', 'set members 1 2', 'next', 'end', 'end',
    'config router static', 'edit 0', 'set sdwan-zone virtual-wan-link', 'next', 'end', 'config firewall policy', ...P1POL(G).flatMap(([n, k]) => ['edit <id of ' + n + '>', 'set ' + k + ' virtual-wan-link', 'next']), 'end'] }),
  check: (W, G) => { const a = web(W, 'CLIENT', 'http://www.example.com/'); if (!a.good) return [false, 'with both ISPs up, CLIENT cannot browse: ' + why(a)]; if (a.egress !== E1) return [false, 'with both ISPs up traffic leaves ' + a.egress.replace('ethernet1/', 'port') + ' instead of port1'];
    const sd = FC(W)['system sdwan'] || {}; W.env.isp.isp1.down = true; W.ver++; const s = P.state(W); const pm = Object.values(s.pm); const b = web(W, 'CLIENT', 'http://www.example.com/');
    return all(yes(sd.status === 'enable' && ENT(sd['health-check'], G.hc), 'SD-WAN or performance SLA ' + G.hc + ' is missing'), yes(pm.some(x => !x.up), 'the performance SLA did not detect the ISP1 outage'), yes(b.good, 'after the ISP1 outage CLIENT cannot browse: ' + why(b)), yes(b.egress === E4, 'after the outage traffic does not use port4')); } };
T.sdwrule = { w: 5, topic: 'SD-WAN rule', needs: ['sdwan'],
  text: G => 'The partner gateway ssh.example.org (198.51.100.22) accepts SSH only from our ISP2 address 192.0.2.2. Create address ' + G.partner + ' (198.51.100.22/32) and SD-WAN rule ' + G.sdr + ' that sends TCP/22 to ' + G.partner + ' over port4 only.\nAllow it with policy "' + G.pPol + '" (port2 to virtual-wan-link, service SSH, NAT). All other Internet traffic keeps using port1.',
  sol: G => ({ FW: ['config firewall address', 'edit ' + G.partner, 'set subnet 198.51.100.22 255.255.255.255', 'next', 'end', 'config system sdwan', 'config service', 'edit 0', 'set name ' + G.sdr, 'set dst ' + G.partner, 'set protocol 6', 'set start-port 22', 'set end-port 22', 'set priority-members 2', 'next', 'end', 'end',
    'config firewall policy', 'edit 0', 'set name ' + G.pPol, 'set srcintf port2', 'set dstintf virtual-wan-link', 'set srcaddr all', 'set dstaddr ' + G.partner, 'set service SSH', 'set action accept', 'set schedule always', 'set nat enable', 'next', 'end'] }),
  check: (W, G) => { const a = tcp(W, 'CLIENT', '198.51.100.22', 22, 'ssh'), b = web(W, 'CLIENT', 'http://www.example.com/');
    return all(yes(a.ok, 'CLIENT cannot SSH to ssh.example.org: ' + why(a)), yes(a.egress === E4, 'the SSH session does not leave port4'), yes(b.good && b.egress === E1, 'other traffic does not use port1 any more')); } };
T.dos = { w: 5, topic: 'DoS policy',
  text: G => 'Create DoS policy ' + G.dosPol + ' on port1 (all sources, destinations and services): block tcp_syn_flood above 2000 packets/s, and block tcp_port_scan above 500 with quarantine of the attacker for 5 minutes. Both anomalies log.',
  sol: G => ({ FW: ['config firewall DoS-policy', 'edit ' + G.dosPol, 'set interface port1', 'set srcaddr all', 'set dstaddr all', 'set service ALL', 'config anomaly', 'edit tcp_syn_flood', 'set status enable', 'set log enable', 'set action block', 'set threshold 2000', 'next',
    'edit tcp_port_scan', 'set status enable', 'set log enable', 'set action block', 'set quarantine attacker', 'set quarantine-expiry 5m', 'set threshold 500', 'next', 'end', 'next', 'end'], INTERNET: ['nmap 203.0.113.2'] }),
  check: (W, G) => { const dp = ENT(FC(W)['firewall DoS-policy'], G.dosPol) || {}; const an = n => ENT(dp.anomaly, n) || {}; const syn = an('tcp_syn_flood');
    P.nmap(W, H(W, 'INTERNET'), ['203.0.113.2']); const t = H(W, 'FW').rt.logs.threat.find(x => x.type === 'scan'); const bl = H(W, 'FW').rt.blocked['198.51.100.50'];
    return all(yes(dp.interface === 'port1', 'DoS policy ' + G.dosPol + ' on port1 does not exist'), yes(syn.status === 'enable' && syn.action === 'block' && +syn.threshold === 2000, 'tcp_syn_flood is not blocked at 2000'),
      yes(t, 'the port scan was not detected'), yes(bl && bl.until - Date.now() > 250000, 'the scanning source was not quarantined for 5 minutes')); } };
T.logging = { w: 4, topic: 'Remote logging', needs: ['outpol'],
  text: G => 'Send logs to the SIEM 192.168.1.50 with syslog over UDP 514, facility ' + G.fac + '. Forwarded traffic must be included. "' + G.out + '" already logs all sessions; those logs must reach the SIEM.',
  sol: G => ({ FW: ['config log syslogd setting', 'set status enable', 'set server 192.168.1.50', 'set mode udp', 'set port 514', 'set facility ' + G.fac, 'end', 'config log syslogd filter', 'set forward-traffic enable', 'end'] }),
  check: (W, G) => { const sl = FC(W)['log syslogd setting'] || {}; web(W, 'CLIENT', 'http://www.example.com/'); const rx = W.env.syslogRx || [];
    return all(yes(sl.status === 'enable' && sl.server === '192.168.1.50' && (sl.mode || 'udp') === 'udp' && +(sl.port || 514) === 514 && (sl.facility || 'local7') === G.fac, 'the syslog setting is missing or wrong'), yes(rx.some(x => x.type === 'traffic'), 'traffic logs do not reach the SIEM')); } };
T.ssl = { w: 7, topic: 'Full SSL inspection with exemptions', needs: ['outpol'],
  text: G => 'Create SSL/SSH inspection profile ' + G.ssl + ' with deep inspection that re-signs with CA certificate Fortinet_CA_SSL and exempts the FortiGuard category Finance and Banking.\nApply it to "' + G.out + '" (security profiles enabled). HTTPS to news.example.net must be inspected; online banking (ibank.example.org) must not be. The LAN clients already trust Fortinet_CA_SSL.',
  sol: G => ({ FW: ['config firewall ssl-ssh-profile', 'edit ' + G.ssl, 'set caname Fortinet_CA_SSL', 'config https', 'set ports 443', 'set status deep-inspection', 'end', 'config ssl-exempt', 'edit 1', 'set fortiguard-category 31', 'next', 'end', 'next', 'end',
    'config firewall policy', 'edit <id of ' + G.out + '>', 'set utm-status enable', 'set ssl-ssh-profile ' + G.ssl, 'next', 'end'] }),
  check: (W, G) => { const a = web(W, 'CLIENT', 'https://news.example.net/'), b = web(W, 'CLIENT', 'https://ibank.example.org/'); const p = pol(W, G.out) || {};
    return all(yes(p['ssl-ssh-profile'] === G.ssl && p['utm-status'] === 'enable', G.ssl + ' is not applied to "' + G.out + '"'), yes(a.good && a.decrypted, 'HTTPS to news.example.net is not inspected' + (a.good ? '' : ': ' + why(a))), yes(b.good && !b.decrypted, 'online banking is ' + (b.good ? 'inspected' : 'broken: ' + why(b)))); } };
T.ips = { w: 5, topic: 'IPS for a published server', needs: ['vip'],
  text: G => 'Create IPS sensor ' + G.ips + ' that blocks all critical and high severity signatures, and apply it to "' + G.inPol + '".\nA path-traversal attack against http://' + G.pubName + '/ must be blocked and logged; normal access must keep working.',
  sol: G => ({ FW: ['config ips sensor', 'edit ' + G.ips, 'config entries', 'edit 1', 'set severity high critical', 'set status enable', 'set action block', 'next', 'end', 'next', 'end',
    'config firewall policy', 'edit <id of ' + G.inPol + '>', 'set utm-status enable', 'set ips-sensor ' + G.ips, 'next', 'end'] }),
  check: (W, G) => { const a = web(W, 'INTERNET', 'http://' + G.pubName + '/cgi-bin/.%2e/.%2e/etc/passwd'), b = web(W, 'INTERNET', 'http://' + G.pubName + '/');
    return all(yes(!a.good, 'the path traversal attack reached the server'), yes(b.good, 'normal access to the server is broken: ' + why(b)), yes(H(W, 'FW').rt.logs.threat.some(x => x.type === 'vulnerability' && x.action !== 'alert' && x.action !== 'allow'), 'no blocking IPS log was written')); } };
const ORDER = ['base', 'mgmt', 'system', 'admin', 'outpol', 'vip', 'dmzout', 'utm', 'urlfilter', 'appctl', 'guest', 'vpn', 'sdwan', 'sdwrule', 'dos', 'logging', 'ssl', 'ips'];
const MUST = ['base', 'outpol'];
F.NSE4 = { T, ORDER, MUST };

/* ---------- build and grade ---------- */
F.buildNse4 = plan => {
  plan = plan || {}; const vals = plan.vals || {}; const n0 = plan.n || (12 + Math.random() * 4 | 0);
  let ids = (plan.ids || []).filter(id => T[id]); for (const m of MUST) if (!ids.includes(m)) ids.push(m);
  const rest = shuffle(ORDER.filter(x => !ids.includes(x))); while (ids.length < n0 && rest.length) ids.push(rest.shift());
  for (let k = 0; k < 3; k++) for (const id of ids.slice()) for (const n of T[id].needs || []) if (!ids.includes(n)) ids.push(n);
  ids = ORDER.filter(x => ids.includes(x));
  const G = F.nse4Values(vals); G.ids = ids; const W = F.nse4World(G);
  const wsum = ids.reduce((s, id) => s + T[id].w, 0); let left = 100; const tasks = [];
  ids.forEach((id, i) => { const pts = i === ids.length - 1 ? left : Math.round(T[id].w * 100 / wsum); left -= pts; tasks.push({ id, node: Object.keys(T[id].sol(G)).join(', '), pts, text: T[id].text(G) }); });
  return { exam: 'nse4', W, G, tasks, intro: plan.intro || '', pass: 80, total: 100, minutes: 150 };
};
F.gradeNse4 = (L, open) => {
  const W0 = P.cloneW(L.W); const fw = W0.devs.FW; F.reloadDev(fw); W0.ver++; for (const k of Object.keys(W0.env.isp)) W0.env.isp[k].down = false; W0.env.syslogRx = [];
  const res = L.tasks.map(t => { const tp = T[t.id]; const W = P.cloneW(W0); let r; try { r = tp.check(W, L.G); } catch (e) { r = [false, 'check error: ' + e.message]; }
    let why = r[1]; if (!r[0] && open) why += ' — note: a config block in the FW console was left open (no "end"); FortiOS discards those changes';
    return { id: t.id, pts: t.pts, ok: !!r[0], why, topic: tp.topic, sol: P.solText(T[t.id].sol(L.G)) }; });
  const score = res.reduce((s, r) => s + (r.ok ? r.pts : 0), 0); return { res, score, pass: score >= L.pass };
};
F.nse4Sol = (id, G) => T[id].sol(G);
F.nse4Env = G => `FW (FortiGate-VM64, FortiOS 7.4) · log in as admin (CLI: config / edit / set / next / end; "?" for help, Tab completes) · Web UI tab = FortiOS GUI
  port1 -> ISP1 203.0.113.0/24, gateway 203.0.113.1, our address 203.0.113.2
  port2 -> LAN 10.1.1.0/24 (CLIENT 10.1.1.10, gateway 10.1.1.1) · guest VLAN ${G.gTag} tagged on the same port (GUEST uses DHCP)
  port3 -> DMZ 172.16.1.0/24 (WEB 172.16.1.10, gateway 172.16.1.1: http, https, ssh)
  port4 -> ISP2 192.0.2.0/24, gateway 192.0.2.1, our address 192.0.2.2
Public web: ${G.pubName} -> ${G.pub} · Internet test host INTERNET 198.51.100.50 · DNS 8.8.8.8
Branch: FortiGate 198.51.100.2, LAN ${G.br.lan} (BRANCH 10.2.0.10) · SIEM 192.168.1.50
Test sites: www.example.com, news.example.net, www.eicar.org, wftest.example.org/test-<category>, files.example.net, casino.example.biz, ibank.example.org, ssh.example.org`;
})();
