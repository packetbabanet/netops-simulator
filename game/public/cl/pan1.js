/* NetOps Cert Lab: PAN-OS firewall simulator, part 1.
   Configuration schema, candidate/running configuration, the configure-mode CLI (set, delete, edit, show, move, rename),
   commit with validation, help (?) and completion (Tab), and the console session API used by certlab.js. */
(function () {
'use strict';
const P = window.PAN = window.PAN || {};

/* ---------- addresses ---------- */
const ip2n = s => { const m = String(s).match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/); if (!m) return null; const a = m.slice(1).map(Number); if (a.some(x => x > 255)) return null; return ((a[0] << 24) | (a[1] << 16) | (a[2] << 8) | a[3]) >>> 0; };
const n2ip = n => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
const lmask = l => l === 0 ? 0 : (0xffffffff << (32 - l)) >>> 0;
const cidr = s => { const m = String(s == null ? '' : s).match(/^([\d.]+)(?:\/(\d{1,2}))?$/); if (!m) return null; const n = ip2n(m[1]); const l = m[2] == null ? 32 : +m[2]; if (n == null || l > 32) return null; return { ip: n, len: l, net: (n & lmask(l)) >>> 0 }; };
const inNet = (ip, net, len) => ((ip & lmask(len)) >>> 0) === ((net & lmask(len)) >>> 0);
const range = s => { const m = String(s).match(/^([\d.]+)-([\d.]+)$/); if (!m) return null; const a = ip2n(m[1]), b = ip2n(m[2]); return a == null || b == null || a > b ? null : { lo: a, hi: b }; };
Object.assign(P, { ip2n, n2ip, lmask, cidr, inNet, range });
const clone = o => JSON.parse(JSON.stringify(o));
P.clone = clone;

/* ---------- schema ---------- */
// c: container, l: list of named entries, v: value, m: member list, e: empty flag. "one" lists children that exclude each other.
const C = (k, one) => ({ t: 'c', k, one }), L = (key, k, one) => ({ t: 'l', key, k: k || {}, one }), V = v => ({ t: 'v', v }), M = v => ({ t: 'm', v }), E = () => ({ t: 'e' });
const YN = ['yes', 'no'];
const SEV = ['any', 'critical', 'high', 'medium', 'low', 'informational'];
const TACT = () => C({ default: E(), allow: E(), alert: E(), drop: E(), 'reset-client': E(), 'reset-server': E(), 'reset-both': E(), 'block-ip': C({ 'track-by': V(['source', 'source-and-destination']), duration: V('int') }) }, true);
const AVACT = ['default', 'allow', 'alert', 'drop', 'reset-client', 'reset-server', 'reset-both'];
const IKEENC = ['des', '3des', 'aes-128-cbc', 'aes-192-cbc', 'aes-256-cbc', 'aes-128-gcm', 'aes-256-gcm'];
const ESPENC = ['des', '3des', 'aes-128-cbc', 'aes-192-cbc', 'aes-256-cbc', 'aes-128-ccm', 'aes-128-gcm', 'aes-256-gcm', 'null'];
const HASH = ['md5', 'sha1', 'sha256', 'sha384', 'sha512', 'non-auth'];
const DH = ['group1', 'group2', 'group5', 'group14', 'group15', 'group16', 'group19', 'group20', 'group21'];
const LIFE = () => C({ seconds: V('int'), minutes: V('int'), hours: V('int'), days: V('int') }, true);
const RATES = () => C({ 'alarm-rate': V('int'), 'activate-rate': V('int'), 'maximal-rate': V('int') });
const FLOOD = () => C({ enable: V(YN), red: RATES() });
const PROFS = () => C({ group: M('name'), profiles: C({ virus: M('name'), spyware: M('name'), vulnerability: M('name'), 'url-filtering': M('name'), 'file-blocking': M('name'), 'wildfire-analysis': M('name') }) }, true);
const SECACT = ['allow', 'deny', 'drop', 'reset-client', 'reset-server', 'reset-both'];
const COLORS = Array.from({ length: 42 }, (_, i) => 'color' + (i + 1));
const FAC = ['LOG_USER', 'LOG_LOCAL0', 'LOG_LOCAL1', 'LOG_LOCAL2', 'LOG_LOCAL3', 'LOG_LOCAL4', 'LOG_LOCAL5', 'LOG_LOCAL6', 'LOG_LOCAL7'];
const RULECOMMON = { disabled: V(YN), description: V('str'), tag: M('name') };
const ROOT = C({
  deviceconfig: C({
    system: C({ hostname: V('host'), domain: V('str'), timezone: V('str'), 'login-banner': V('str'), 'ip-address': V('ip'), netmask: V('ip'), 'default-gateway': V('ip'),
      'dns-setting': C({ servers: C({ primary: V('ip'), secondary: V('ip') }) }),
      'ntp-servers': C({ 'primary-ntp-server': C({ 'ntp-server-address': V('str') }), 'secondary-ntp-server': C({ 'ntp-server-address': V('str') }) }),
      service: C({ 'disable-telnet': V(YN), 'disable-http': V(YN), 'disable-https': V(YN), 'disable-ssh': V(YN), 'disable-icmp': V(YN), 'disable-snmp': V(YN) }),
      'permitted-ip': L('cidr') }),
    setting: C({ management: C({ 'idle-timeout': V('int') }), config: C({ 'rematch-sessions': V(YN) }) }) }),
  'mgt-config': C({
    users: L('user', { password: V('pwprompt'), phash: V('str'), permissions: C({ 'role-based': C({ superuser: V(YN), superreader: V(YN), deviceadmin: L('str'), devicereader: L('str'), custom: C({ profile: V('name') }) }, true) }) }),
    'password-complexity': C({ enabled: V(YN), 'minimum-length': V('int'), 'minimum-uppercase-letters': V('int'), 'minimum-lowercase-letters': V('int'), 'minimum-numeric-letters': V('int'), 'minimum-special-characters': V('int'), 'password-history-count': V('int'), 'block-username-inclusion': V(YN), 'password-change-period-block': V('int') }) }),
  network: C({
    interface: C({
      ethernet: L('eth', { layer3: C({ ip: L('cidr'), 'interface-management-profile': V('name'), mtu: V('int'), 'adjust-tcp-mss': C({ enable: V(YN) }), 'dhcp-client': C({ enable: V(YN) }),
        units: L('sub', { tag: V('int'), ip: L('cidr'), 'interface-management-profile': V('name'), mtu: V('int'), comment: V('str') }) }), comment: V('str'), 'link-state': V(['auto', 'up', 'down']) }),
      tunnel: C({ units: L('tun', { ip: L('cidr'), 'interface-management-profile': V('name'), mtu: V('int'), comment: V('str') }) }),
      loopback: C({ units: L('lo', { ip: L('cidr'), 'interface-management-profile': V('name'), comment: V('str') }) }) }),
    'virtual-router': L('name', { interface: M('ifname'),
      'routing-table': C({ ip: C({ 'static-route': L('name', { destination: V('cidr'), nexthop: C({ 'ip-address': V('ip'), discard: E(), 'next-vr': V('name') }, true), interface: V('ifname'), metric: V('int'), 'admin-dist': V('int'),
        'path-monitor': C({ enable: V(YN), 'failure-condition': V(['any', 'all']), 'hold-time': V('int'), 'monitor-destinations': L('name', { enable: V(YN), source: V('str'), destination: V('ip'), interval: V('int'), count: V('int') }) }) }) }) }) }),
    profiles: C({
      'interface-management-profile': L('name', { ping: V(YN), ssh: V(YN), https: V(YN), http: V(YN), telnet: V(YN), snmp: V(YN), 'response-pages': V(YN), 'userid-service': V(YN), 'http-ocsp': V(YN), 'permitted-ip': L('cidr') }),
      'zone-protection-profile': L('name', { description: V('str'),
        flood: C({ 'tcp-syn': C({ enable: V(YN), red: RATES(), 'syn-cookies': RATES() }, ['red', 'syn-cookies']), udp: FLOOD(), icmp: FLOOD(), icmpv6: FLOOD(), 'other-ip': FLOOD() }),
        scan: L(['8001', '8002', '8003'], { action: C({ allow: E(), alert: E(), block: E(), 'block-ip': C({ 'track-by': V(['source', 'source-and-destination']), duration: V('int') }) }, true), interval: V('int'), threshold: V('int') }),
        'discard-ip-spoof': V(YN), 'discard-ip-frag': V(YN), 'discard-icmp-ping-zero-id': V(YN), 'discard-icmp-large-packet': V(YN), 'discard-strict-source-routing': V(YN), 'discard-loose-source-routing': V(YN), 'discard-malformed-option': V(YN), 'discard-unknown-option': V(YN), 'discard-overlapping-tcp-segment-mismatch': V(YN) }),
      'monitor-profile': L('name', { interval: V('int'), threshold: V('int'), action: V(['wait-recover', 'fail-over']) }) }),
    ike: C({
      'crypto-profiles': C({ 'ike-crypto-profiles': L('name', { encryption: M(IKEENC), hash: M(HASH), 'dh-group': M(DH), lifetime: LIFE(), 'authentication-multiple': V('int') }),
        'ipsec-crypto-profiles': L('name', { esp: C({ encryption: M(ESPENC), authentication: M(['none', 'md5', 'sha1', 'sha256', 'sha384', 'sha512']) }), 'dh-group': V(['no-pfs', ...DH]), lifetime: LIFE() }) }),
      gateway: L('name', { authentication: C({ 'pre-shared-key': C({ key: V('secret') }) }),
        protocol: C({ version: V(['ikev1', 'ikev2', 'ikev2-preferred']), ikev1: C({ 'ike-crypto-profile': V('name'), 'exchange-mode': V(['auto', 'main', 'aggressive']), dpd: C({ enable: V(YN), interval: V('int'), retry: V('int') }) }), ikev2: C({ 'ike-crypto-profile': V('name'), dpd: C({ enable: V(YN), interval: V('int') }) }) }),
        'local-address': C({ interface: V('ifname'), ip: V('str') }), 'peer-address': C({ ip: V('str'), dynamic: E() }, true),
        'local-id': C({ id: V('str'), type: V(['ipaddr', 'fqdn', 'ufqdn', 'keyid']) }), 'peer-id': C({ id: V('str'), type: V(['ipaddr', 'fqdn', 'ufqdn', 'keyid']) }),
        'protocol-common': C({ 'nat-traversal': C({ enable: V(YN) }), 'passive-mode': V(YN), fragmentation: C({ enable: V(YN) }) }), disabled: V(YN), comment: V('str') }) }),
    tunnel: C({ ipsec: L('name', { 'auto-key': C({ 'ike-gateway': L('name'), 'ipsec-crypto-profile': V('name'), 'proxy-id': L('name', { local: V('cidr'), remote: V('cidr'), protocol: C({ any: E() }) }) }),
      'tunnel-interface': V('ifname'), 'tunnel-monitor': C({ enable: V(YN), 'destination-ip': V('ip'), 'tunnel-monitor-profile': V('name') }), 'anti-replay': V(YN), disabled: V(YN), comment: V('str') }) }),
    dhcp: C({ interface: L('ifname', { server: C({ mode: V(['enabled', 'disabled', 'auto']), 'ip-pool': M('pool'), 'probe-ip': V(YN),
      option: C({ gateway: V('ip'), 'subnet-mask': V('ip'), lease: C({ timeout: V('int'), unlimited: E() }, true), dns: C({ primary: V('ip'), secondary: V('ip') }), 'dns-suffix': V('str'), ntp: C({ primary: V('ip') }) }),
      reserved: L('ip', { mac: V('str'), description: V('str') }) }) }) }) }),
  zone: L('name', { network: C({ layer3: M('ifname'), 'zone-protection-profile': V('name'), 'log-setting': V('name'), 'enable-packet-buffer-protection': V(YN) }), 'enable-user-identification': V(YN) }),
  address: L('name', { 'ip-netmask': V('cidr'), 'ip-range': V('range'), fqdn: V('str'), description: V('str'), tag: M('name') }, ['ip-netmask', 'ip-range', 'fqdn']),
  'address-group': L('name', { static: M('name'), dynamic: C({ filter: V('str') }), description: V('str'), tag: M('name') }, ['static', 'dynamic']),
  service: L('name', { protocol: C({ tcp: C({ port: V('ports'), 'source-port': V('ports') }), udp: C({ port: V('ports'), 'source-port': V('ports') }) }, true), description: V('str'), tag: M('name') }),
  'service-group': L('name', { members: M('name'), tag: M('name') }),
  'application-group': L('name', { members: M('str') }),
  tag: L('name', { color: V(COLORS), comments: V('str') }),
  profiles: C({
    virus: L('name', { description: V('str'), decoder: L(['ftp', 'http', 'http2', 'imap', 'pop3', 'smb', 'smtp'], { action: V(AVACT), 'wildfire-action': V(AVACT) }) }),
    spyware: L('name', { description: V('str'), rules: L('name', { 'threat-name': V('str'), category: V('str'), severity: M(SEV), action: TACT(), 'packet-capture': V(['disable', 'single-packet', 'extended-capture']) }),
      'botnet-domains': C({ lists: L('name', { action: C({ alert: E(), allow: E(), block: E(), sinkhole: E() }, true), 'packet-capture': V(['disable', 'single-packet', 'extended-capture']) }), sinkhole: C({ 'ipv4-address': V('str'), 'ipv6-address': V('str') }) }) }),
    vulnerability: L('name', { description: V('str'), rules: L('name', { 'threat-name': V('str'), 'vendor-id': M('str'), cve: M('str'), host: V(['any', 'client', 'server']), category: V('str'), severity: M(SEV), action: TACT(), 'packet-capture': V(['disable', 'single-packet', 'extended-capture']) }) }),
    'url-filtering': L('name', { description: V('str'), block: M('str'), alert: M('str'), allow: M('str'), continue: M('str'), override: M('str'), 'log-container-page-only': V(YN), 'safe-search-enforcement': V(YN) }),
    'custom-url-category': L('name', { list: M('str'), type: V(['URL List', 'Category Match']), description: V('str') }),
    'file-blocking': L('name', { description: V('str'), rules: L('name', { application: M('str'), 'file-type': M('str'), direction: V(['upload', 'download', 'both']), action: V(['alert', 'block', 'continue']) }) }),
    'wildfire-analysis': L('name', { description: V('str'), rules: L('name', { application: M('str'), 'file-type': M('str'), direction: V(['upload', 'download', 'both']), analysis: V(['public-cloud', 'private-cloud']) }) }),
    decryption: L('name', { 'ssl-forward-proxy': C({ 'block-expired-certificate': V(YN), 'block-untrusted-issuer': V(YN), 'block-unknown-cert': V(YN), 'block-timeout-cert': V(YN) }) }) }),
  'profile-group': L('name', { virus: M('name'), spyware: M('name'), vulnerability: M('name'), 'url-filtering': M('name'), 'file-blocking': M('name'), 'wildfire-analysis': M('name') }),
  rulebase: C({
    security: C({ rules: L('name', Object.assign({ from: M('name'), to: M('name'), source: M('addr'), destination: M('addr'), 'source-user': M('str'), category: M('str'), application: M('str'), service: M('str'), 'source-hip': M('str'), 'destination-hip': M('str'),
      action: V(SECACT), 'log-start': V(YN), 'log-end': V(YN), 'log-setting': V('name'), 'profile-setting': PROFS(), 'negate-source': V(YN), 'negate-destination': V(YN), 'rule-type': V(['universal', 'intrazone', 'interzone']), schedule: V('name'), 'icmp-unreachable': V(YN) }, RULECOMMON)) }),
    nat: C({ rules: L('name', Object.assign({ from: M('name'), to: M('name'), source: M('addr'), destination: M('addr'), service: V('str'), 'to-interface': V('str'), 'nat-type': V(['ipv4', 'nat64', 'nptv6']),
      'source-translation': C({ 'dynamic-ip-and-port': C({ 'interface-address': C({ interface: V('ifname'), ip: V('str') }), 'translated-address': M('addr') }, true), 'dynamic-ip': C({ 'translated-address': M('addr') }), 'static-ip': C({ 'translated-address': V('str'), 'bi-directional': V(YN) }) }, true),
      'destination-translation': C({ 'translated-address': V('str'), 'translated-port': V('int') }) }, RULECOMMON)) }),
    pbf: C({ rules: L('name', Object.assign({ from: C({ zone: M('name'), interface: M('ifname') }, true), source: M('addr'), destination: M('addr'), 'source-user': M('str'), application: M('str'), service: M('str'),
      action: C({ forward: C({ 'egress-interface': V('ifname'), nexthop: C({ 'ip-address': V('ip') }), monitor: C({ profile: V('name'), 'ip-address': V('ip'), 'disable-if-unreachable': V(YN) }) }), discard: E(), 'no-pbf': E() }, true),
      'enforce-symmetric-return': C({ enabled: V(YN) }) }, RULECOMMON)) }),
    decryption: C({ rules: L('name', Object.assign({ from: M('name'), to: M('name'), source: M('addr'), destination: M('addr'), 'source-user': M('str'), category: M('str'), service: M('str'), action: V(['decrypt', 'no-decrypt']),
      type: C({ 'ssl-forward-proxy': E(), 'ssl-inbound-inspection': V('name') }, true), profile: V('name') }, RULECOMMON)) }),
    'default-security-rules': C({ rules: L(['intrazone-default', 'interzone-default'], { action: V(SECACT), 'log-start': V(YN), 'log-end': V(YN), 'log-setting': V('name'), 'profile-setting': PROFS() }) }) }),
  'log-settings': C({ profiles: L('name', { description: V('str'), 'match-list': L('name', { 'log-type': V(['traffic', 'threat', 'url', 'wildfire', 'data', 'tunnel', 'auth', 'decryption']), filter: V('str'), 'send-syslog': M('name'), 'send-to-panorama': V(YN) }) }) }),
  shared: C({
    'log-settings': C({ syslog: L('name', { server: L('name', { server: V('str'), transport: V(['UDP', 'TCP', 'SSL']), port: V('int'), format: V(['BSD', 'IETF']), facility: V(FAC) }) }) }),
    certificate: L('name', { 'common-name': V('str'), algorithm: V('str'), ca: V(YN), 'not-valid-after': V('str'), 'issuer': V('str'), 'subject': V('str') }),
    'ssl-decrypt': C({ 'forward-trust-certificate': C({ rsa: V('name'), ecdsa: V('name') }), 'forward-untrust-certificate': C({ rsa: V('name'), ecdsa: V('name') }) }) })
});
P.ROOT = ROOT;

/* ---------- value checks ---------- */
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}$/;
const TYPES = {
  str: v => v.length <= 1023 ? null : 'too long', name: v => NAME_RE.test(v) ? null : 'invalid name (letters, digits, space, ".", "_", "-"; up to 63 characters)',
  host: v => /^[A-Za-z0-9][A-Za-z0-9._-]{0,30}$/.test(v) ? null : 'invalid host name', user: v => /^[A-Za-z_][A-Za-z0-9_.-]{0,30}$/.test(v) ? null : 'invalid user name',
  int: v => /^\d{1,9}$/.test(v) ? null : 'expected a number', ip: v => ip2n(v) != null ? null : 'is not a valid IPv4 address',
  cidr: v => cidr(v) ? null : 'is not a valid IP address/netmask', range: v => range(v) ? null : 'is not a valid IP range (a.b.c.d-e.f.g.h)',
  pool: v => range(v) || cidr(v) ? null : 'is not a valid IP pool (range or netmask)', addr: v => v.length <= 63 ? null : 'too long', secret: v => v.length >= 1 && v.length <= 255 ? null : 'invalid key',
  ports: v => /^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$/.test(v) && v.split(/[,-]/).every(x => +x >= 0 && +x <= 65535) ? null : 'is not a valid port list (80, 80-90, 80,443)',
  ifname: v => /^(ethernet1\/\d{1,2}(\.\d{1,4})?|tunnel(\.\d{1,4})?|loopback(\.\d{1,4})?|vlan(\.\d{1,4})?|ae\d(\.\d{1,4})?)$/.test(v) ? null : 'is not a valid interface name',
  eth: v => /^ethernet1\/[1-8]$/.test(v) ? null : 'is not an interface of this firewall (ethernet1/1 - ethernet1/8)',
  sub: v => /^ethernet1\/[1-8]\.\d{1,4}$/.test(v) && +v.split('.')[1] >= 1 && +v.split('.')[1] <= 9999 ? null : 'is not a valid subinterface (ethernet1/N.1-9999)',
  tun: v => /^tunnel\.\d{1,4}$/.test(v) && +v.split('.')[1] >= 1 ? null : 'is not a valid tunnel interface (tunnel.1-9999)', lo: v => /^loopback\.\d{1,4}$/.test(v) && +v.split('.')[1] >= 1 ? null : 'is not a valid loopback interface'
};
const check = (type, v) => { if (Array.isArray(type)) return type.includes(v) ? null : 'is not one of: ' + type.join(', '); const f = TYPES[type]; return f ? f(v) : null; };

/* ---------- tokens ---------- */
function tokenize(line) {
  const out = []; let i = 0; const s = line;
  while (i < s.length) { const ch = s[i]; if (/\s/.test(ch)) { i++; continue; }
    if (ch === '"' || ch === "'") { let j = i + 1, v = ''; while (j < s.length && s[j] !== ch) v += s[j++]; out.push({ v, q: true, open: j >= s.length }); i = j + 1; continue; }
    if (ch === '[' || ch === ']') { out.push({ v: ch, b: true }); i++; continue; }
    let j = i, v = ''; while (j < s.length && !/[\s\[\]"]/.test(s[j])) v += s[j++]; out.push({ v }); i = j; }
  return out;
}
// a value always stays one CLI token: control characters and quotes are dropped before quoting
const q = v => { const x = String(v).replace(/[\x00-\x1f\x7f"]/g, ''); return /[\s;{}\[\]]/.test(x) || x === '' ? '"' + x + '"' : x; };

/* ---------- tree access ---------- */
const ent = (arr, n) => (arr || []).find(e => e['@name'] === n);
P.ent = ent;
const getPath = (root, path) => { let o = root; for (const k of path) { if (o == null) return undefined; if (Array.isArray(o)) o = ent(o, k); else o = o[k]; } return o; };
P.get = getPath;
const entSchema = l => ({ t: 'c', k: l.k, one: l.one, list: l });
function schemaAt(path) { let s = ROOT; const out = [s]; for (let i = 0; i < path.length; i++) { const k = path[i]; if (s.t === 'l') { s = entSchema(s); out.push(s); continue; } if (s.t !== 'c' || !s.k[k]) return null; s = s.k[k]; out.push(s); } return { s, chain: out }; }

// walks a set command; returns {err} or {data}; with probe it reports what the last token is expected to be
function walk(base, path, toks, opt) {
  opt = opt || {}; const data = opt.dry ? clone(base) : base;
  const stack = [];
  // normalise: path tokens that are entry names
  const fixed = []; { stack.push({ sch: ROOT, obj: data });
    for (let i = 0; i < path.length; i++) { const f = stack[stack.length - 1]; const k = path[i]; const ch = f.sch.k[k];
      if (!ch || (ch.t !== 'c' && ch.t !== 'l')) return { err: 'bad edit path' };
      if (ch.t === 'c') { f.obj[k] = f.obj[k] || {}; stack.push({ sch: ch, obj: f.obj[k] }); fixed.push(k); continue; }
      const n = path[i + 1]; if (n == null) return { err: 'bad edit path' }; f.obj[k] = f.obj[k] || []; let e = ent(f.obj[k], n); if (!e) { e = { '@name': n }; f.obj[k].push(e); }
      stack.push({ sch: entSchema(ch), obj: e }); fixed.push(k, n); i++; } }
  const baseLen = stack.length; let i = 0; const T = toks;
  const setOne = (f, k) => { const one = f.sch.one; if (!one) return; const grp = one === true ? Object.keys(f.sch.k) : (one.includes(k) ? one : null); if (!grp) return; for (const o of grp) if (o !== k) delete f.obj[o]; };
  while (i < T.length) {
    const tok = T[i]; const last = i === T.length - 1;
    if (tok.b) return { err: 'Invalid syntax.' };
    let j = stack.length - 1, ch = null;
    for (; j >= (i === 0 ? stack.length - 1 : baseLen - 1); j--) { const f = stack[j]; if (f.sch.t === 'c' && f.sch.k[tok.v]) { ch = f.sch.k[tok.v]; break; } }
    if (!ch) { if (opt.probe && last) return { probe: { kind: 'key', frame: stack[stack.length - 1], partial: tok.v, stack, baseLen } }; return { err: 'Unknown command: ' + tok.v }; }
    if (opt.probe && last && !opt.complete) { /* the user is still typing a keyword */ }
    if (opt.probe && last) return { probe: { kind: 'key', frame: stack[stack.length - 1], partial: tok.v, stack, baseLen } };
    stack.length = j + 1; const f = stack[j]; const k = tok.v; i++;
    if (ch.t === 'c') { setOne(f, k); f.obj[k] = f.obj[k] || {}; stack.push({ sch: ch, obj: f.obj[k], key: k }); continue; }
    if (ch.t === 'e') { setOne(f, k); f.obj[k] = {}; continue; }
    if (ch.t === 'l') {
      if (i >= T.length) { if (opt.probe) return { probe: { kind: 'entry', sch: ch, obj: f.obj[k] || [], partial: null, key: k } }; return { err: 'Invalid syntax.' }; }
      const nt = T[i]; if (opt.probe && i === T.length - 1) return { probe: { kind: 'entry', sch: ch, obj: f.obj[k] || [], partial: nt.v, key: k } };
      if (nt.b) return { err: 'Invalid syntax.' };
      const kt = ch.key; const er = Array.isArray(kt) ? (kt.includes(nt.v) ? null : nt.v + ' is not one of: ' + kt.join(', ')) : kt === 'sub' ? (check('sub', nt.v) ? nt.v + ' ' + check('sub', nt.v) : !nt.v.startsWith(f.obj['@name'] + '.') && f.obj['@name'] ? nt.v + ' does not belong to ' + f.obj['@name'] : null) : (check(kt === 'str' ? 'str' : kt, nt.v) ? nt.v + ' ' + check(kt, nt.v) : null);
      if (er) return { err: 'Invalid syntax: ' + er };
      setOne(f, k); f.obj[k] = f.obj[k] || []; let e = ent(f.obj[k], nt.v); if (!e) { e = { '@name': nt.v }; f.obj[k].push(e); }
      stack.push({ sch: entSchema(ch), obj: e, key: k }); i++; continue; }
    if (ch.t === 'v') {
      if (ch.v === 'pwprompt') { if (opt.probe && i >= T.length) return { probe: { kind: 'end', frame: f } }; if (i < T.length) return { err: 'Invalid syntax.' }; return { data, pw: { obj: f.obj } }; }
      if (i >= T.length) { if (opt.probe) return { probe: { kind: 'value', sch: ch, partial: null, key: k } }; return { err: 'Invalid syntax.' }; }
      const nt = T[i]; if (opt.probe && i === T.length - 1) return { probe: { kind: 'value', sch: ch, partial: nt.v, key: k } };
      if (nt.b) return { err: 'Invalid syntax.' };
      const er = check(ch.v, nt.v); if (er) return { err: 'Invalid syntax: "' + nt.v + '" ' + er };
      setOne(f, k); f.obj[k] = nt.v; i++; continue; }
    if (ch.t === 'm') {
      if (i >= T.length) { if (opt.probe) return { probe: { kind: 'value', sch: ch, partial: null, key: k } }; return { err: 'Invalid syntax.' }; }
      let vals = []; if (T[i].v === '[' && T[i].b) { i++; while (i < T.length && !(T[i].b && T[i].v === ']')) { if (opt.probe && i === T.length - 1) return { probe: { kind: 'value', sch: ch, partial: T[i].v, key: k } }; vals.push(T[i].v); i++; } if (i >= T.length) { if (opt.probe) return { probe: { kind: 'value', sch: ch, partial: null, key: k } }; return { err: 'Invalid syntax: missing "]"' }; } i++; }
      else { if (opt.probe && i === T.length - 1) return { probe: { kind: 'value', sch: ch, partial: T[i].v, key: k } }; vals = [T[i].v]; i++; }
      for (const v of vals) { const er = check(ch.v, v); if (er) return { err: 'Invalid syntax: "' + v + '" ' + er }; }
      setOne(f, k); const arr = f.obj[k] = Array.isArray(f.obj[k]) ? f.obj[k] : []; for (const v of vals) if (!arr.includes(v)) arr.push(v); continue; }
  }
  if (opt.probe) return { probe: { kind: 'key', frame: stack[stack.length - 1], partial: null, stack, baseLen, done: true } };
  return { data };
}
// prune empty entries created by walking an edit path that was then abandoned is not needed: PAN-OS keeps empty nodes too.

function del(root, path, toks) {
  const all = path.concat(toks.map(t => t.v)); if (!all.length) return 'Invalid syntax.';
  let s = ROOT, o = root, parent = null, pkey = null; const vals = toks.filter(t => t.b).length ? null : null; void vals;
  const T = all.filter(x => x !== '[' && x !== ']');
  for (let i = 0; i < T.length; i++) { const k = T[i];
    if (s.t === 'c') { const ch = s.k[k]; if (!ch) return 'Unknown command: ' + k; if (o == null || o[k] === undefined) return null;
      if (i === T.length - 1) { delete o[k]; return null; }
      if (ch.t === 'm') { const rm = T.slice(i + 1); o[k] = o[k].filter(x => !rm.includes(x)); if (!o[k].length) delete o[k]; return null; }
      if (ch.t === 'v' || ch.t === 'e') { if (String(o[k]) === T[i + 1]) delete o[k]; return null; }
      if (ch.t === 'l') { const n = T[i + 1]; const arr = o[k]; const e = ent(arr, n); if (!e) return null; if (i + 1 === T.length - 1) { o[k] = arr.filter(x => x !== e); if (!o[k].length) delete o[k]; return null; } s = entSchema(ch); parent = o; pkey = k; o = e; i++; continue; }
      parent = o; pkey = k; s = ch; o = o[k]; continue; }
    return 'Invalid syntax.'; }
  void parent; void pkey; return null;
}

/* ---------- show ---------- */
function keysOf(sch, obj) { const ks = Object.keys(obj).filter(k => k !== '@name'); if (!sch || sch.t !== 'c') return ks; const order = Object.keys(sch.k); return ks.sort((a, b) => { const x = order.indexOf(a), y = order.indexOf(b); return (x < 0 ? 999 : x) - (y < 0 ? 999 : y); }); }
function fmtBody(sch, obj, ind) {
  const out = [];
  for (const k of keysOf(sch, obj)) { const ch = sch && sch.k ? sch.k[k] : null; const v = obj[k];
    if (!ch) continue;
    if (ch.t === 'v') { if (ch.v === 'pwprompt') continue; out.push(ind + k + ' ' + q(v) + ';'); }
    else if (ch.t === 'e') out.push(ind + k + ';');
    else if (ch.t === 'm') out.push(ind + k + (v.length === 1 ? ' ' + q(v[0]) : ' [ ' + v.map(q).join(' ') + ' ]') + ';');
    else if (ch.t === 'c') { const b = fmtBody(ch, v, ind + '  '); out.push(...(b.length ? [ind + k + ' {', ...b, ind + '}'] : [ind + k + ';'])); }
    else if (ch.t === 'l') { out.push(ind + k + ' {'); for (const e of v) out.push(...fmtEnt(ch, e, ind + '  ')); out.push(ind + '}'); } }
  return out;
}
function fmtEnt(ch, e, ind) { const b = fmtBody(entSchema(ch), e, ind + '  '); return b.length ? [ind + q(e['@name']) + ' {', ...b, ind + '}'] : [ind + q(e['@name']) + ';']; }
function fmtSet(sch, obj, pre, out) {
  for (const k of keysOf(sch, obj)) { const ch = sch && sch.k ? sch.k[k] : null; const v = obj[k]; if (!ch) continue; const p = pre + ' ' + k;
    if (ch.t === 'v') { if (ch.v !== 'pwprompt') out.push(p + ' ' + q(v)); }
    else if (ch.t === 'e') out.push(p);
    else if (ch.t === 'm') out.push(p + (v.length === 1 ? ' ' + q(v[0]) : ' [ ' + v.map(q).join(' ') + ' ]'));
    else if (ch.t === 'c') { const n = out.length; fmtSet(ch, v, p, out); if (out.length === n) out.push(p); }
    else if (ch.t === 'l') for (const e of v) { const n = out.length; fmtSet(entSchema(ch), e, p + ' ' + q(e['@name']), out); if (out.length === n) out.push(p + ' ' + q(e['@name'])); } }
  return out;
}
P.fmtSet = (cfg) => fmtSet(ROOT, cfg, 'set', []);
function showCfg(cfg, path, fmt) {
  const r = schemaAt(path); if (!r) return 'Invalid syntax.';
  const o = getPath(cfg, path); if (o === undefined) return '';
  if (fmt === 'set') { const pre = 'set' + (path.length ? ' ' + path.map(q).join(' ') : ''); const s = r.s.t === 'l' ? null : r.s; if (r.s.t === 'c') return fmtSet(r.s, o, pre, []).join('\n'); if (r.s.t === 'l') return (o || []).map(e => fmtSet(entSchema(r.s), e, pre + ' ' + q(e['@name']), [])).flat().join('\n'); void s; }
  if (!path.length) return fmtBody(ROOT, cfg, '').join('\n');
  const k = path[path.length - 1]; const parentS = r.chain[r.chain.length - 2];
  if (parentS && parentS.t === 'l') { return fmtEnt(parentS, o, '').join('\n'); }
  if (r.s.t === 'c') { const b = fmtBody(r.s, o, '  '); return (b.length ? [k + ' {', ...b, '}'] : [k + ';']).join('\n'); }
  if (r.s.t === 'l') { return [k + ' {', ...o.map(e => fmtEnt(r.s, e, '  ')).flat(), '}'].join('\n'); }
  if (r.s.t === 'm') return k + (o.length === 1 ? ' ' + q(o[0]) : ' [ ' + o.map(q).join(' ') + ' ]') + ';';
  return k + ' ' + q(o) + ';';
}
P.showCfg = showCfg;

/* ---------- world and devices ---------- */
const PORTS = Array.from({ length: 8 }, (_, i) => 'ethernet1/' + (i + 1));
P.PORTS = PORTS;
P.makeFw = (name, mac) => ({ name, kind: 'fw', model: 'PA-VM', serial: '0079' + String(100000000 + (Math.random() * 899999999 | 0)), mac: mac || '00:50:56:8a:3c', c: {}, run: {}, rt: { boots: 0, logBuf: [], jobs: [], job: 1, logs: { traffic: [], threat: [], url: [], system: [], config: [], data: [] }, sess: [], sid: 41200, ctr: {}, cli: { fmt: 'default' }, leases: {}, blocked: {} } });
P.hostname = d => ((((d.run || {}).deviceconfig || {}).system || {}).hostname) || 'PA-VM';
P.attach = W => { for (const d of Object.values(W.devs)) Object.defineProperty(d, 'W', { value: W, enumerable: false, configurable: true }); return W; };
P.ser = W => JSON.stringify(W);
P.revive = s => P.attach(typeof s === 'string' ? JSON.parse(s) : clone(s));
P.cloneW = W => P.attach(clone(W));
P.solText = sol => { const out = []; for (const [d, lines] of Object.entries(sol)) { out.push('### ' + d); out.push(...lines); out.push(''); } return out; };

/* ---------- console sessions ---------- */
P.session = d => ({ home: d.name, pending: null, stack: [{ d, mode: d.kind === 'pc' ? 'pc' : 'user', ctx: d.kind === 'pc' ? null : { path: [] } }] });
P.top = S => S.stack[S.stack.length - 1];
P.banner = d => d.kind === 'pc' ? (d.os || 'Ubuntu 22.04.4 LTS') + ' ' + d.name.toLowerCase() + ' tty1\n\n' : '\nPA-VM login: admin\nPassword:\n\nNumber of failed attempts since last successful login: 0\n\n';
P.prompt = S => { const f = P.top(S); if (S.pending) return S.pending.prompt; const d = f.d;
  if (d.kind === 'pc') return P.hostPrompt ? P.hostPrompt(d) : d.name.toLowerCase() + ':~$ ';
  const h = 'admin@' + P.hostname(d);
  if (f.mode === 'cfg') return '\n[edit' + (f.ctx.path.length ? ' ' + f.ctx.path.map(q).join(' ') : '') + ']\n' + h + '# ';
  return h + '> '; };
const hashPw = pw => { let h = 0x811c9dc5; for (const c of pw) { h ^= c.charCodeAt(0); h = Math.imul(h, 16777619) >>> 0; } return '$5$' + (h.toString(36) + 'netops').slice(0, 8) + '$' + btoa(pw.split('').reverse().join('') + 'salt').replace(/=+$/, ''); };
P.hashPw = hashPw;
P.checkPw = (d, pw) => { const pc = (d.c['mgt-config'] || {})['password-complexity'] || {}; if (pc.enabled !== 'yes') return null; const need = (k, re, what) => +pc[k] > 0 && (pw.match(re) || []).length < +pc[k] ? 'Password must contain at least ' + pc[k] + ' ' + what : null;
  return (+pc['minimum-length'] > 0 && pw.length < +pc['minimum-length'] ? 'Password must be at least ' + pc['minimum-length'] + ' characters long' : null) || need('minimum-uppercase-letters', /[A-Z]/g, 'uppercase letter(s)') || need('minimum-lowercase-letters', /[a-z]/g, 'lowercase letter(s)') || need('minimum-numeric-letters', /\d/g, 'numeric character(s)') || need('minimum-special-characters', /[^A-Za-z0-9]/g, 'special character(s)'); };

P.run = (S, line, o) => {
  const f = P.top(S); const d = f.d;
  if (S.pending) { const p = S.pending; S.pending = null; return p.fn(line); }
  if (d.kind === 'pc') return P.host ? P.host(S, d, line) : '';
  if (f.mode === 'cfg') return cfgCmd(S, f, d, line);
  return P.op ? P.op(S, f, d, line) : '';
};
P.enterCfg = (S, f) => { f.mode = 'cfg'; f.ctx = { path: [] }; return 'Entering configuration mode'; };

function cfgCmd(S, f, d, line) {
  const T = tokenize(line); if (!T.length) return '';
  if (T.some(t => t.open)) return 'Invalid syntax: unterminated quote';
  const cmd = T[0].v, rest = T.slice(1);
  const path = f.ctx.path;
  switch (cmd) {
    case 'set': {
      if (!rest.length) return 'Invalid syntax.';
      const r = walk(d.c, path, rest, { dry: true }); if (r.err) return r.err;
      if (r.pw) { const target = r.pw; void target; const user = rest.map(t => t.v); const uix = (path.concat(user)).indexOf('users'); const uname = (path.concat(user))[uix + 1];
        S.pending = { secret: true, prompt: 'Enter password   : ', fn: a => { S.pending = { secret: true, prompt: 'Confirm password : ', fn: b => { if (a !== b) return 'Passwords do not match'; const er = P.checkPw(d, a); if (er) return er; const r2 = walk(d.c, path, rest.slice(0, -1), {}); void r2; const u = ent(((d.c['mgt-config'] || {}).users) || [], uname); if (u) { u.phash = hashPw(a); delete u.password; } return ''; } }; return ''; } };
        d.c = r.data; const u = ent(((d.c['mgt-config'] || {}).users) || [], uname); if (u) delete u.password; return ''; }
      d.c = r.data; return ''; }
    case 'delete': { if (!rest.length) return 'Invalid syntax.'; const c2 = clone(d.c); const er = del(c2, path, rest); if (er) return er; d.c = c2; return ''; }
    case 'edit': { if (!rest.length) return 'Invalid syntax.'; const np = path.concat(rest.map(t => t.v)); const r = schemaAt(np); if (!r || (r.s.t !== 'c' && !(r.chain[r.chain.length - 2] || {}).t === 'l')) return 'Invalid syntax.';
      if (r.s.t === 'l' || r.s.t === 'v' || r.s.t === 'm' || r.s.t === 'e') return 'Invalid syntax.';
      const w = walk(d.c, np, [], { dry: true }); if (w.err) return 'Invalid syntax.'; d.c = w.data; f.ctx.path = np; return ''; }
    case 'up': { if (!path.length) return ''; const p2 = path.slice(0, -1); const r = schemaAt(p2); f.ctx.path = r && r.chain[r.chain.length - 1].t === 'l' ? p2.slice(0, -1) : p2; return ''; }
    case 'top': f.ctx.path = []; return '';
    case 'exit': case 'quit': if (path.length) { f.ctx.path = []; return ''; } f.mode = 'user'; f.ctx = { path: [] }; return 'Exiting configuration mode';
    case 'show': { const p2 = path.concat(rest.map(t => t.v)); if (rest.length && !schemaAt(p2)) return 'Invalid syntax.'; return showCfg(d.c, p2, d.rt.cli.fmt); }
    case 'commit': return P.commit(d, rest.map(t => t.v));
    case 'validate': { const r = validate(d, d.c); return 'Validate job ' + (d.rt.job++) + ' is in progress. Use Ctrl+C to return to command prompt\n...100%\n' + (r.errs.length ? 'Validation Error:\n' + r.errs.map(e => ' ' + e).join('\n') + '\nValidation failed' : (r.warns.length ? r.warns.map(w => 'Warning: ' + w).join('\n') + '\n' : '') + 'Configuration is valid'); }
    case 'revert': if (rest[0] && rest[0].v === 'config') { d.c = clone(d.run); return 'Revert job ' + (d.rt.job++) + ' is in progress\nCandidate configuration reverted to the running configuration'; } return 'Invalid syntax.';
    case 'run': return P.op ? P.op(S, { d, mode: 'user', ctx: { path: [] } }, d, line.replace(/^\s*run\s+/, ''), true) : '';
    case 'move': {
      const ix = rest.findIndex(t => ['top', 'bottom', 'before', 'after'].includes(t.v)); if (ix < 1) return 'Invalid syntax.';
      const p2 = path.concat(rest.slice(0, ix).map(t => t.v)); const name = p2[p2.length - 1]; const arr = getPath(d.c, p2.slice(0, -1)); if (!Array.isArray(arr)) return 'Invalid syntax.'; const e = ent(arr, name); if (!e) return name + ' does not exist';
      const where = rest[ix].v, ref = rest[ix + 1] && rest[ix + 1].v; const a2 = arr.filter(x => x !== e);
      if (where === 'top') a2.unshift(e); else if (where === 'bottom') a2.push(e); else { const ri = a2.findIndex(x => x['@name'] === ref); if (ri < 0) return (ref || '') + ' does not exist'; a2.splice(where === 'before' ? ri : ri + 1, 0, e); }
      arr.length = 0; arr.push(...a2); return ''; }
    case 'rename': { const ix = rest.findIndex(t => t.v === 'to'); if (ix < 1 || !rest[ix + 1]) return 'Invalid syntax.'; const p2 = path.concat(rest.slice(0, ix).map(t => t.v)); const arr = getPath(d.c, p2.slice(0, -1)); const e = Array.isArray(arr) && ent(arr, p2[p2.length - 1]); if (!e) return 'Invalid syntax.'; const nn = rest[ix + 1].v; if (!NAME_RE.test(nn)) return 'Invalid syntax: invalid name'; if (ent(arr, nn)) return nn + ' already exists'; e['@name'] = nn; return ''; }
    case 'check': if (rest[0] && rest[0].v === 'pending-changes') return JSON.stringify(d.c) === JSON.stringify(d.run) ? 'no' : 'yes'; return 'Unknown command: check';
    case 'save': case 'load': return 'Server error : this lab saves through commit only';
    default: return 'Unknown command: ' + cmd;
  }
}

/* ---------- commit and validation ---------- */
const PRE = { virus: ['default'], spyware: ['default', 'strict'], vulnerability: ['default', 'strict'], 'url-filtering': ['default'], 'file-blocking': ['basic file blocking', 'strict file blocking'], 'wildfire-analysis': ['default'], decryption: ['default'],
  'ike-crypto-profiles': ['default', 'Suite-B-GCM-128', 'Suite-B-GCM-256'], 'ipsec-crypto-profiles': ['default', 'Suite-B-GCM-128', 'Suite-B-GCM-256'], 'monitor-profile': ['default'] };
P.PRE = PRE;
const names = arr => (arr || []).map(e => e['@name']);
P.ifList = cfg => { const n = (cfg.network || {}).interface || {}; const out = [];
  for (const e of n.ethernet || []) { if (e.layer3) { out.push({ name: e['@name'], cfg: e.layer3, phys: e['@name'] }); for (const u of e.layer3.units || []) out.push({ name: u['@name'], cfg: u, sub: true, phys: e['@name'], tag: u.tag }); } }
  for (const u of ((n.tunnel || {}).units) || []) out.push({ name: u['@name'], cfg: u, tun: true });
  for (const u of ((n.loopback || {}).units) || []) out.push({ name: u['@name'], cfg: u, lo: true });
  return out; };
function validate(d, c) {
  const errs = [], warns = []; const E1 = (p, m) => errs.push(p + ' ' + m);
  const ifs = P.ifList(c); const ifn = new Set(ifs.map(x => x.name)); const z = c.zone || [];
  const prof = (t, n) => names(((c.profiles || {})[t])).includes(n) || (PRE[t] || []).includes(n);
  const addrNames = new Set(names(c.address).concat(names(c['address-group'])));
  const okAddr = v => v === 'any' || cidr(v) || range(v) || addrNames.has(v);
  const svcNames = new Set(names(c.service).concat(names(c['service-group']), ['any', 'application-default', 'service-http', 'service-https']));
  const appOk = v => v === 'any' || (P.APPS && P.APPS[v]) || names(c['application-group']).includes(v);
  const catOk = v => v === 'any' || (P.CATS && P.CATS.includes(v)) || names(((c.profiles || {})['custom-url-category'])).includes(v);
  const zoneOk = v => v === 'any' || names(z).includes(v);
  // interfaces
  for (const x of ifs) { if (x.sub && (x.tag == null || x.tag === '')) E1('network -> interface -> ' + x.name, "'tag' is missing (a layer3 subinterface needs an 802.1Q tag)");
    const mp = x.cfg['interface-management-profile']; if (mp && !names(((c.network || {}).profiles || {})['interface-management-profile']).includes(mp)) E1('network -> interface -> ' + x.name + ' -> interface-management-profile', "'" + mp + "' is not a valid reference"); }
  const tags = {}; for (const x of ifs.filter(x => x.sub)) { const k = x.phys + '#' + x.tag; if (tags[k]) E1('network -> interface -> ' + x.name, 'tag ' + x.tag + ' is already used by ' + tags[k]); tags[k] = x.name; }
  // zones
  const seen = {};
  for (const e of z) { for (const m of (((e.network || {}).layer3) || [])) { if (!ifn.has(m)) E1('zone -> ' + e['@name'] + ' -> network -> layer3', "'" + m + "' is not a valid reference"); else if (seen[m]) E1('zone -> ' + e['@name'], m + ' is already in use (zone ' + seen[m] + ')'); else seen[m] = e['@name']; }
    const zp = (e.network || {})['zone-protection-profile']; if (zp && !names(((c.network || {}).profiles || {})['zone-protection-profile']).includes(zp)) E1('zone -> ' + e['@name'] + ' -> network -> zone-protection-profile', "'" + zp + "' is not a valid reference"); }
  // virtual routers
  const inVr = {};
  for (const v of ((c.network || {})['virtual-router']) || []) { for (const m of v.interface || []) { if (!ifn.has(m)) E1('network -> virtual-router -> ' + v['@name'] + ' -> interface', "'" + m + "' is not a valid reference"); else if (inVr[m]) E1('network -> virtual-router -> ' + v['@name'], m + ' is already in virtual router ' + inVr[m]); else inVr[m] = v['@name']; }
    for (const r of (((((v['routing-table'] || {}).ip) || {})['static-route']) || [])) { const p = 'network -> virtual-router -> ' + v['@name'] + ' -> routing-table -> ip -> static-route -> ' + r['@name'];
      if (!r.destination) E1(p, "'destination' is missing"); if (r.interface && !ifn.has(r.interface)) E1(p + ' -> interface', "'" + r.interface + "' is not a valid reference"); if (r.interface && ifn.has(r.interface) && !(v.interface || []).includes(r.interface)) E1(p + ' -> interface', r.interface + ' is not in virtual router ' + v['@name']);
      if (!r.nexthop && !r.interface) E1(p, 'needs a next hop or an interface'); } }
  for (const x of ifs) if (seen[x.name] && !inVr[x.name] && !x.lo) warns.push(x.name + ' is in zone ' + seen[x.name] + ' but in no virtual router: it will not route traffic');
  const ips = []; for (const x of ifs) for (const a of x.cfg.ip || []) { const p = cidr(a['@name']); if (!p) continue; for (const y of ips) if (y.vr === (inVr[x.name] || '') && y.n !== x.name && inNet(p.ip, y.p.net, Math.min(p.len, y.p.len)) && !(x.tun || y.tun) && (inVr[x.name])) E1('network -> interface -> ' + x.name, a['@name'] + ' overlaps with ' + y.n + ' ' + y.a); ips.push({ n: x.name, a: a['@name'], p, vr: inVr[x.name] || '', tun: x.tun }); }
  // objects
  for (const a of c.address || []) if (!a['ip-netmask'] && !a['ip-range'] && !a.fqdn) E1('address -> ' + a['@name'], 'needs ip-netmask, ip-range or fqdn');
  for (const g of c['address-group'] || []) for (const m of g.static || []) if (!addrNames.has(m) || m === g['@name']) E1('address-group -> ' + g['@name'] + ' -> static', "'" + m + "' is not a valid reference");
  for (const s of c.service || []) { const p = s.protocol || {}; const k = p.tcp ? 'tcp' : p.udp ? 'udp' : null; if (!k || !p[k].port) E1('service -> ' + s['@name'], 'needs protocol tcp or udp with a port'); }
  for (const g of c['service-group'] || []) for (const m of g.members || []) if (!names(c.service).concat(names(c['service-group'])).includes(m) && !['service-http', 'service-https'].includes(m)) E1('service-group -> ' + g['@name'] + ' -> members', "'" + m + "' is not a valid reference");
  for (const g of c['application-group'] || []) for (const m of g.members || []) if (!(P.APPS && P.APPS[m])) E1('application-group -> ' + g['@name'] + ' -> members', "'" + m + "' is not a valid application");
  const tagNames = new Set(names(c.tag));
  const pf = (p, ps) => { if (!ps) return; for (const g of ps.group || []) if (!names(c['profile-group']).includes(g)) E1(p + ' -> profile-setting -> group', "'" + g + "' is not a valid reference");
    for (const [t, l] of Object.entries(ps.profiles || {})) for (const n of l) if (!prof(t, n)) E1(p + ' -> profile-setting -> profiles -> ' + t, "'" + n + "' is not a valid reference"); };
  const lfOk = n => names(((c['log-settings'] || {}).profiles)).includes(n);
  // security rules
  for (const r of ((((c.rulebase || {}).security || {}).rules) || [])) { const p = 'rulebase -> security -> rules -> ' + r['@name'];
    for (const k of ['from', 'to', 'source', 'destination', 'application', 'service']) if (!r[k] || !r[k].length) E1(p, "'" + k + "' is missing");
    for (const k of ['from', 'to']) for (const v of r[k] || []) if (!zoneOk(v)) E1(p + ' -> ' + k, "'" + v + "' is not a valid reference");
    for (const k of ['source', 'destination']) for (const v of r[k] || []) if (!okAddr(v)) E1(p + ' -> ' + k, "'" + v + "' is not a valid reference");
    for (const v of r.application || []) if (!appOk(v)) E1(p + ' -> application', "'" + v + "' is not a valid reference");
    for (const v of r.service || []) if (!svcNames.has(v)) E1(p + ' -> service', "'" + v + "' is not a valid reference");
    for (const v of r.category || []) if (!catOk(v)) E1(p + ' -> category', "'" + v + "' is not a valid reference");
    for (const k of ['application', 'service', 'source', 'destination', 'from', 'to', 'category']) if ((r[k] || []).includes('any') && r[k].length > 1) E1(p + ' -> ' + k, "'any' cannot be combined with other members");
    for (const v of r.tag || []) if (!tagNames.has(v)) E1(p + ' -> tag', "'" + v + "' is not a valid reference");
    if (r['log-setting'] && !lfOk(r['log-setting'])) E1(p + ' -> log-setting', "'" + r['log-setting'] + "' is not a valid reference");
    pf(p, r['profile-setting']); }
  for (const r of (((((c.rulebase || {})['default-security-rules'] || {}).rules) || []))) { const p = 'rulebase -> default-security-rules -> rules -> ' + r['@name']; if (r['log-setting'] && !lfOk(r['log-setting'])) E1(p + ' -> log-setting', "'" + r['log-setting'] + "' is not a valid reference"); pf(p, r['profile-setting']); }
  // nat rules
  for (const r of ((((c.rulebase || {}).nat || {}).rules) || [])) { const p = 'rulebase -> nat -> rules -> ' + r['@name'];
    for (const k of ['from', 'to', 'source', 'destination']) if (!r[k] || !r[k].length) E1(p, "'" + k + "' is missing");
    for (const k of ['from', 'to']) for (const v of r[k] || []) if (!zoneOk(v)) E1(p + ' -> ' + k, "'" + v + "' is not a valid reference");
    if ((r.to || []).length > 1) E1(p + ' -> to', 'a NAT rule takes a single destination zone');
    for (const k of ['source', 'destination']) for (const v of r[k] || []) if (!okAddr(v)) E1(p + ' -> ' + k, "'" + v + "' is not a valid reference");
    if (r.service && !svcNames.has(r.service) || r.service === 'application-default') E1(p + ' -> service', "'" + r.service + "' is not a valid reference");
    if (r['to-interface'] && r['to-interface'] !== 'any' && !ifn.has(r['to-interface'])) E1(p + ' -> to-interface', "'" + r['to-interface'] + "' is not a valid reference");
    const st = r['source-translation'] || {}; const dip = st['dynamic-ip-and-port'];
    if (dip && dip['interface-address']) { const ia = dip['interface-address']; const x = ifs.find(y => y.name === ia.interface); if (!x) E1(p + ' -> source-translation -> dynamic-ip-and-port -> interface-address -> interface', "'" + ia.interface + "' is not a valid reference"); else if (!(x.cfg.ip || []).length) E1(p + ' -> source-translation', ia.interface + ' has no IP address'); else if (ia.ip && !(x.cfg.ip || []).some(a => a['@name'] === ia.ip)) E1(p + ' -> source-translation -> dynamic-ip-and-port -> interface-address -> ip', "'" + ia.ip + "' is not an address of " + ia.interface); }
    if (dip && !dip['interface-address'] && !(dip['translated-address'] || []).length) E1(p + ' -> source-translation -> dynamic-ip-and-port', 'needs interface-address or translated-address');
    for (const v of ((dip || {})['translated-address'] || []).concat(((st['dynamic-ip'] || {})['translated-address']) || [])) if (!okAddr(v)) E1(p + ' -> source-translation', "'" + v + "' is not a valid reference");
    const dt = r['destination-translation']; if (dt) { if (!dt['translated-address']) E1(p + ' -> destination-translation', "'translated-address' is missing"); else if (!okAddr(dt['translated-address']) || dt['translated-address'] === 'any') E1(p + ' -> destination-translation -> translated-address', "'" + dt['translated-address'] + "' is not a valid reference"); } }
  // pbf
  for (const r of ((((c.rulebase || {}).pbf || {}).rules) || [])) { const p = 'rulebase -> pbf -> rules -> ' + r['@name']; const fr = r.from || {};
    if (!(fr.zone || []).length && !(fr.interface || []).length) E1(p, "'from' is missing"); for (const v of fr.zone || []) if (!zoneOk(v) || v === 'any') E1(p + ' -> from -> zone', "'" + v + "' is not a valid reference");
    for (const k of ['source', 'destination']) { if (!(r[k] || []).length) E1(p, "'" + k + "' is missing"); for (const v of r[k] || []) if (!okAddr(v)) E1(p + ' -> ' + k, "'" + v + "' is not a valid reference"); }
    for (const v of r.application || []) if (!appOk(v)) E1(p + ' -> application', "'" + v + "' is not a valid reference"); for (const v of r.service || []) if (!svcNames.has(v) || v === 'application-default') E1(p + ' -> service', "'" + v + "' is not a valid reference");
    const fw = ((r.action || {}).forward); if (!r.action) E1(p, "'action' is missing"); if (fw) { if (!fw['egress-interface'] || !ifn.has(fw['egress-interface'])) E1(p + ' -> action -> forward -> egress-interface', "'" + (fw['egress-interface'] || '') + "' is not a valid reference"); } }
  // decryption
  const decs = ((((c.rulebase || {}).decryption || {}).rules) || []);
  for (const r of decs) { const p = 'rulebase -> decryption -> rules -> ' + r['@name']; for (const k of ['from', 'to', 'source', 'destination']) if (!(r[k] || []).length) E1(p, "'" + k + "' is missing");
    for (const k of ['from', 'to']) for (const v of r[k] || []) if (!zoneOk(v)) E1(p + ' -> ' + k, "'" + v + "' is not a valid reference"); for (const v of r.category || []) if (!catOk(v)) E1(p + ' -> category', "'" + v + "' is not a valid reference");
    if (r.profile && !prof('decryption', r.profile)) E1(p + ' -> profile', "'" + r.profile + "' is not a valid reference"); if ((r.action || 'no-decrypt') === 'decrypt' && !r.type) E1(p, "'type' is missing"); }
  if (decs.some(r => r.action === 'decrypt' && r.type && r.type['ssl-forward-proxy'] && r.disabled !== 'yes')) { const ft = ((((c.shared || {})['ssl-decrypt'] || {})['forward-trust-certificate']) || {}).rsa; if (!ft) E1('shared -> ssl-decrypt', 'forward-trust-certificate is not configured (needed by SSL forward proxy)'); else if (!names((c.shared || {}).certificate).includes(ft)) E1('shared -> ssl-decrypt -> forward-trust-certificate -> rsa', "'" + ft + "' is not a valid reference"); }
  // profiles
  for (const g of c['profile-group'] || []) for (const t of ['virus', 'spyware', 'vulnerability', 'url-filtering', 'file-blocking', 'wildfire-analysis']) for (const n of g[t] || []) if (!prof(t, n)) E1('profile-group -> ' + g['@name'] + ' -> ' + t, "'" + n + "' is not a valid reference");
  for (const u of (((c.profiles || {})['url-filtering']) || [])) for (const k of ['block', 'alert', 'allow', 'continue', 'override']) for (const v of u[k] || []) if (!catOk(v) || v === 'any') E1('profiles -> url-filtering -> ' + u['@name'] + ' -> ' + k, "'" + v + "' is not a valid category");
  for (const u of (((c.profiles || {})['custom-url-category']) || [])) if (!(u.list || []).length) warns.push('custom URL category ' + u['@name'] + ' has no entries');
  for (const zp of ((((c.network || {}).profiles || {})['zone-protection-profile']) || [])) { const s = ((zp.flood || {})['tcp-syn'] || {}); const r = s['syn-cookies'] || s.red; if (r && +r['alarm-rate'] > +r['activate-rate'] && r['activate-rate'] != null) E1('network -> profiles -> zone-protection-profile -> ' + zp['@name'], 'alarm-rate must not be higher than activate-rate'); if (r && +r['activate-rate'] > +r['maximal-rate'] && r['maximal-rate'] != null) E1('network -> profiles -> zone-protection-profile -> ' + zp['@name'], 'activate-rate must not be higher than maximal-rate'); }
  // ike and ipsec
  const ikeP = names(((((c.network || {}).ike || {})['crypto-profiles'] || {})['ike-crypto-profiles'])).concat(PRE['ike-crypto-profiles']);
  const ipsP = names(((((c.network || {}).ike || {})['crypto-profiles'] || {})['ipsec-crypto-profiles'])).concat(PRE['ipsec-crypto-profiles']);
  const gws = (((c.network || {}).ike || {}).gateway) || [];
  for (const g of gws) { const p = 'network -> ike -> gateway -> ' + g['@name']; const pr = g.protocol || {}; const v = pr.version || 'ikev1';
    if (!(((g.authentication || {})['pre-shared-key'] || {}).key)) E1(p + ' -> authentication', 'pre-shared-key is missing');
    const la = g['local-address'] || {}; if (!la.interface) E1(p + ' -> local-address', "'interface' is missing"); else if (!ifn.has(la.interface)) E1(p + ' -> local-address -> interface', "'" + la.interface + "' is not a valid reference");
    if (!g['peer-address']) E1(p, "'peer-address' is missing");
    for (const k of ['ikev1', 'ikev2']) { const cp = (pr[k] || {})['ike-crypto-profile']; if (cp && !ikeP.includes(cp)) E1(p + ' -> protocol -> ' + k + ' -> ike-crypto-profile', "'" + cp + "' is not a valid reference"); } void v; }
  for (const t of (((c.network || {}).tunnel || {}).ipsec) || []) { const p = 'network -> tunnel -> ipsec -> ' + t['@name']; const ak = t['auto-key'] || {};
    for (const g of ak['ike-gateway'] || []) if (!names(gws).includes(g['@name'])) E1(p + ' -> auto-key -> ike-gateway', "'" + g['@name'] + "' is not a valid reference");
    if (!(ak['ike-gateway'] || []).length) E1(p + ' -> auto-key', "'ike-gateway' is missing");
    if (ak['ipsec-crypto-profile'] && !ipsP.includes(ak['ipsec-crypto-profile'])) E1(p + ' -> auto-key -> ipsec-crypto-profile', "'" + ak['ipsec-crypto-profile'] + "' is not a valid reference");
    if (!t['tunnel-interface']) E1(p, "'tunnel-interface' is missing"); else if (!ifn.has(t['tunnel-interface']) || !/^tunnel\./.test(t['tunnel-interface'])) E1(p + ' -> tunnel-interface', "'" + t['tunnel-interface'] + "' is not a valid reference"); }
  // dhcp
  for (const x of ((((c.network || {}).dhcp || {}).interface) || [])) { const p = 'network -> dhcp -> interface -> ' + x['@name']; const ii = ifs.find(y => y.name === x['@name']); if (!ii) { E1(p, "'" + x['@name'] + "' is not a valid reference"); continue; }
    const net = (ii.cfg.ip || []).map(a => cidr(a['@name'])).filter(Boolean)[0]; const sv = x.server || {}; if (!net) E1(p, x['@name'] + ' has no IP address');
    for (const pl of sv['ip-pool'] || []) { const r = range(pl) || (cidr(pl) && { lo: cidr(pl).net, hi: (cidr(pl).net | ~lmask(cidr(pl).len)) >>> 0 }); if (net && r && !(inNet(r.lo, net.net, net.len) && inNet(r.hi, net.net, net.len))) E1(p + ' -> server -> ip-pool', pl + ' is outside the interface subnet'); }
    if (sv.mode !== 'disabled' && !(sv['ip-pool'] || []).length) E1(p + ' -> server', "'ip-pool' is missing"); }
  // logging and admins
  const sys = names((((c.shared || {})['log-settings'] || {}).syslog));
  for (const s of (((c.shared || {})['log-settings'] || {}).syslog) || []) for (const sv of s.server || []) if (!sv.server) E1('shared -> log-settings -> syslog -> ' + s['@name'] + ' -> server -> ' + sv['@name'], "'server' is missing");
  for (const l of ((c['log-settings'] || {}).profiles) || []) for (const m of l['match-list'] || []) { if (!m['log-type']) E1('log-settings -> profiles -> ' + l['@name'] + ' -> match-list -> ' + m['@name'], "'log-type' is missing"); for (const s of m['send-syslog'] || []) if (!sys.includes(s)) E1('log-settings -> profiles -> ' + l['@name'] + ' -> match-list -> ' + m['@name'] + ' -> send-syslog', "'" + s + "' is not a valid reference"); }
  for (const u of ((c['mgt-config'] || {}).users) || []) { if (!u.phash) E1('mgt-config -> users -> ' + u['@name'], 'has no password'); if (!((u.permissions || {})['role-based'])) E1('mgt-config -> users -> ' + u['@name'], "'permissions' is missing"); }
  if (!(((c['mgt-config'] || {}).users) || []).some(u => u['@name'] === 'admin')) E1('mgt-config -> users', "the 'admin' account cannot be deleted");
  return { errs, warns };
}
P.validate = validate;
P.commit = (d, args) => {
  if (JSON.stringify(d.c) === JSON.stringify(d.run) && !(args || []).includes('force')) return 'There are no changes to commit.';
  const id = d.rt.job++; const r = validate(d, d.c); const when = P.now ? P.now() : new Date().toISOString();
  const head = '\nCommit job ' + id + ' is in progress. Use Ctrl+C to return to command prompt\n';
  d.rt.jobs.push({ id, type: 'Commit', status: 'FIN', result: r.errs.length ? 'FAIL' : 'OK', when });
  if (r.errs.length) { P.syslog && P.syslog(d, 'general', 'high', 'Commit job ' + id + ' failed'); return head + '...0%....25%\nValidation Error:\n' + r.errs.map(e => ' ' + e).join('\n') + '\nCommit failed'; }
  const before = P.fmtSet(d.run), after = P.fmtSet(d.c); const bs = new Set(before), as = new Set(after);
  for (const l of after) if (!bs.has(l)) d.rt.logs.config.push({ when, cmd: 'set', path: l.replace(/^set /, ''), res: 'Succeeded' });
  for (const l of before) if (!as.has(l)) d.rt.logs.config.push({ when, cmd: 'delete', path: l.replace(/^set /, ''), res: 'Succeeded' });
  d.rt.logs.config = d.rt.logs.config.slice(-200);
  d.run = clone(d.c); d.ver = (d.ver || 0) + 1; if (P.onCommit) P.onCommit(d);
  P.syslog && P.syslog(d, 'general', 'informational', 'Commit job ' + id + ' succeeded by admin');
  return head + '...0%.....25%.....55%......98%..........99%.......100%\n' + (r.warns.length ? r.warns.map(w => 'Warning: ' + w + '\n(Module: device)').join('\n') + '\n' : '') + 'Configuration committed successfully';
};
P.reloadDev = d => { if (d.kind === 'pc') return; d.c = clone(d.run); d.rt.boots = (d.rt.boots || 0) + 1; d.rt.sess = []; d.rt.blocked = {}; d.ver = (d.ver || 0) + 1; P.syslog && P.syslog(d, 'general', 'informational', 'The system is starting up.'); };
P.reload = x => { const d = x.d; P.reloadDev(d); if (x.S) { x.S.stack = [{ d, mode: 'user', ctx: { path: [] } }]; x.S.pending = null; }
  return '\nBroadcast message from root (pts/0):\nThe system is going down for reboot NOW!\n\n[  OK  ] Stopped PAN-OS management server.\n[  OK  ] Reached target Reboot.\n\nPA-VM booting ... PAN-OS 11.1.2\nAuto-commit of the running configuration ... done\n' + P.banner(d); };

/* ---------- help and completion ---------- */
// short help texts in the style of the PAN-OS CLI
const DESC = { deviceconfig: 'Device configuration', 'mgt-config': 'Management configuration', network: 'Network configuration', zone: 'Security zones', address: 'Address objects', 'address-group': 'Address groups', service: 'Service objects', 'service-group': 'Service groups',
  'application-group': 'Application groups', tag: 'Tags', profiles: 'Security profiles', 'profile-group': 'Security profile groups', rulebase: 'Policy rulebases', 'log-settings': 'Log forwarding settings', shared: 'Shared objects and settings',
  system: 'System parameters', hostname: 'Firewall host name', timezone: 'Time zone', 'dns-setting': 'DNS servers', 'ntp-servers': 'NTP servers', 'login-banner': 'Banner shown at login', users: 'Administrators', 'password-complexity': 'Password policy',
  interface: 'Interfaces', ethernet: 'Ethernet interfaces', tunnel: 'Tunnel interfaces / IPsec tunnels', loopback: 'Loopback interfaces', layer3: 'Layer-3 interface settings', units: 'Logical subinterfaces', ip: 'IP address', tag: 'VLAN tag / object tag', 'interface-management-profile': 'Management services allowed on the interface',
  'virtual-router': 'Virtual routers', 'routing-table': 'Routing table', 'static-route': 'Static routes', destination: 'Destination', nexthop: 'Next hop', metric: 'Route metric', 'admin-dist': 'Administrative distance', 'path-monitor': 'Static route path monitoring', 'monitor-destinations': 'Path monitor destinations',
  'zone-protection-profile': 'Zone protection profiles', flood: 'Flood protection', scan: 'Reconnaissance protection', ike: 'IKE settings', 'crypto-profiles': 'IKE/IPsec crypto profiles', gateway: 'IKE gateways', ipsec: 'IPsec tunnels', 'auto-key': 'IKE auto key', 'proxy-id': 'Proxy IDs', 'tunnel-interface': 'Tunnel interface of the IPsec tunnel',
  dhcp: 'DHCP server and relay', server: 'Server settings', 'ip-pool': 'Address pool', option: 'DHCP options', security: 'Security policy', nat: 'NAT policy', pbf: 'Policy-based forwarding', decryption: 'Decryption policy / profiles', 'default-security-rules': 'Predefined intrazone/interzone rules',
  rules: 'Rules', from: 'Source zones', to: 'Destination zones', source: 'Source addresses', 'source-user': 'Source users', application: 'Applications', category: 'URL categories', action: 'Action', 'log-start': 'Log at session start', 'log-end': 'Log at session end', 'log-setting': 'Log forwarding profile',
  'profile-setting': 'Security profiles of the rule', 'source-translation': 'Source address translation', 'destination-translation': 'Destination address translation', 'to-interface': 'Egress interface (NAT)', 'translated-address': 'Translated address', virus: 'Antivirus profiles', spyware: 'Anti-spyware profiles',
  vulnerability: 'Vulnerability protection profiles', 'url-filtering': 'URL filtering profiles', 'custom-url-category': 'Custom URL categories', 'file-blocking': 'File blocking profiles', 'wildfire-analysis': 'WildFire analysis profiles', 'botnet-domains': 'DNS policies / sinkhole', syslog: 'Syslog server profiles',
  certificate: 'Certificates', 'ssl-decrypt': 'Decryption certificates', disabled: 'Disable the object', description: 'Description' };
P.desc = (k, ch) => DESC[k] || (ch && ch.t === 'v' ? 'Value' : ch && ch.t === 'm' ? 'Members (one or a [ list ])' : ch && ch.t === 'e' ? 'Flag' : k.replace(/-/g, ' '));
const CFGCMDS = { set: 'Set a parameter', delete: 'Delete a parameter', edit: 'Edit a sub-tree', show: 'Show candidate configuration', commit: 'Commit the candidate configuration', validate: 'Validate the candidate configuration', revert: 'Revert the candidate configuration to the running one', run: 'Run an operational-mode command', move: 'Move a rule', rename: 'Rename an entry', up: 'Go up one level', top: 'Go to the top level', exit: 'Leave configuration mode', quit: 'Leave configuration mode', check: 'Check for pending changes' };
const pad = (s, n) => (s + ' '.repeat(n)).slice(0, Math.max(n, s.length + 1));
const typeHint = v => Array.isArray(v) ? null : ({ str: '<value>', name: '<name>', host: '<value>  host name', user: '<value>', int: '<0-4294967295>', ip: '<ip>  IPv4 address', cidr: '<ip/netmask>  e.g. 10.1.1.1/24', range: '<ip-range>  a.b.c.d-e.f.g.h', pool: '<ip-range|ip/netmask>', addr: '<value>  address object, group, ip, ip/netmask, range or any', secret: '<value>', ports: '<value>  port, range or list', ifname: '<interface>', eth: '<ethernet1/1-ethernet1/8>' }[v] || '<value>');
function cfgProbe(d, f, text) { const T = tokenize(text); const endsSpace = /\s$/.test(text) || text === '';
  if (!T.length || (T.length === 1 && !endsSpace)) return { cmds: true, partial: T.length ? T[0].v : '' };
  const cmd = T[0].v; let rest = T.slice(1); if (!['set', 'delete', 'edit', 'show'].includes(cmd)) return { none: true };
  if (endsSpace) rest = rest.concat([{ v: '' }]);
  const r = walk(d.c, f.ctx.path, rest, { dry: true, probe: true }); return r; }
function choices(pr, d) {
  if (!pr) return []; const p = pr.probe; if (!p) return [];
  if (p.kind === 'key') { const out = []; const seen = new Set(); const st = p.stack || [p.frame]; const lo = p.done ? st.length - 1 : Math.max(0, (p.baseLen || 1) - 1);
    for (let j = st.length - 1; j >= lo && j >= 0; j--) { const f = st[j]; if (!f.sch || f.sch.t !== 'c') continue; for (const [k, ch] of Object.entries(f.sch.k)) if (!seen.has(k)) { seen.add(k); out.push({ k, ch }); } if (j < st.length - 1 && j < (p.baseLen || 1)) break; }
    return out; }
  if (p.kind === 'entry') { const ex = (p.obj || []).map(e => ({ k: e['@name'] })); const kt = p.sch.key; return Array.isArray(kt) ? kt.map(k => ({ k })) : kt === 'eth' ? P.PORTS.map(k => ({ k })) : ex.concat([{ k: '<name>', hint: true }]); }
  if (p.kind === 'value') { const v = p.sch.v; if (Array.isArray(v)) return v.map(k => ({ k })); if (v === 'ifname') return P.ifList(d.c).map(x => ({ k: x.name })).concat([{ k: typeHint(v), hint: true }]); return [{ k: typeHint(v), hint: true }]; }
  return [];
}
P.help = (mode, text, priv, S) => {
  const f = P.top(S); const d = f.d; text = text.replace(/\?$/, '');
  if (f.mode !== 'cfg') return P.opHelp ? P.opHelp(text) : '';
  const pr = cfgProbe(d, f, text);
  if (pr.cmds) return Object.entries(CFGCMDS).filter(([k]) => k.startsWith(pr.partial)).map(([k, v]) => '  ' + pad(k, 22) + v).join('\n');
  if (pr.err) return pr.err; if (pr.none) return '  <Enter>                Finish input';
  const part = (pr.probe && pr.probe.partial) || ''; const list = choices(pr, d).filter(x => x.hint || x.k.startsWith(part));
  const lines = list.map(x => x.hint ? '  ' + x.k : (x.ch ? (x.ch.t === 'c' || x.ch.t === 'l' ? '> ' : '+ ') : '  ') + pad(x.k, 26) + P.desc(x.k, x.ch));
  if (pr.probe && pr.probe.kind === 'key') lines.push('  <Enter>                    Finish input');
  return lines.join('\n') || '  <Enter>                    Finish input';
};
P.complete = (mode, text, priv, S) => {
  const f = P.top(S); const d = f.d;
  if (f.mode !== 'cfg') return P.opComplete ? P.opComplete(text) : null;
  const pr = cfgProbe(d, f, text); let list, part;
  if (pr.cmds) { part = pr.partial; list = Object.keys(CFGCMDS); }
  else { if (!pr.probe) return null; part = pr.probe.partial || ''; list = choices(pr, d).filter(x => !x.hint).map(x => x.k); }
  const m = list.filter(k => k.startsWith(part)); if (!m.length) return null;
  let pre = m[0]; for (const k of m) while (!k.startsWith(pre)) pre = pre.slice(0, -1);
  const base = part ? text.slice(0, text.length - part.length) : text;
  return base + (m.length === 1 ? q(m[0]) + ' ' : pre);
};
P.tokenize = tokenize; P.pad = pad; P.q = q;
// GUI support: run configuration lines on the candidate as one transaction
P.schemaAt = schemaAt; P.entSchema = entSchema; P.check = check; P.NAME_RE = NAME_RE;
P.cfgRun = (d, line) => cfgCmd({ pending: null }, { d, mode: 'cfg', ctx: { path: [] } }, d, line);
P.cfgApply = (d, lines) => { const bak = clone(d.c); for (const ln of lines) { const S = { pending: null }; const out = cfgCmd(S, { d, mode: 'cfg', ctx: { path: [] } }, d, ln); if (out || S.pending) { d.c = bak; return (out || 'interactive command') + '\n  (' + ln + ')'; } } return null; };
})();
