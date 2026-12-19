/* NetOps Cert Lab: FortiOS 7.4 style CLI (FortiGate-VM) — configuration schema, factory defaults and the config/edit/set CLI.
   The configuration is translated (fgt2.js) into the firewall engine of pan2.js, so traffic is really evaluated. */
(function () {
'use strict';
const P = window.PAN; if (!P) return;
const F = window.FGT = {};
const clone = o => JSON.parse(JSON.stringify(o));
F.clone = clone;
const ip2n = s => { const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(s)); if (!m) return null; const a = m.slice(1).map(Number); if (a.some(x => x > 255)) return null; return ((a[0] << 24) | (a[1] << 16) | (a[2] << 8) | a[3]) >>> 0; };
const n2ip = n => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
const len2mask = l => n2ip(l === 0 ? 0 : (0xffffffff << (32 - l)) >>> 0);
const mask2len = m => { const n = ip2n(m); if (n == null) return null; let l = 0; while (l < 32 && (n & (0x80000000 >>> l))) l++; return ((l === 0 ? 0 : (0xffffffff << (32 - l)) >>> 0) === n) ? l : null; };
F.ip2n = ip2n; F.n2ip = n2ip; F.mask2len = mask2len; F.len2mask = len2mask;
// "a.b.c.d m.m.m.m" -> {ip, len}
F.ipm = v => { if (!v) return null; const [a, m] = String(v).split(' '); const ip = ip2n(a), len = mask2len(m); return ip == null || len == null ? null : { ip, len, a, cidr: a + '/' + len }; };

/* ---------- schema ---------- */
// attribute spec: type[:choices][=default] — str, name, ip, ipmask, int[:a-b], en, e:a|b, m:a|b (multi), ref:path[,path], mref:path[,path], mstr, pw
const T = (key, a, sub, x) => Object.assign({ t: 'tbl', key, a, sub: sub || {} }, x || {});
const S = (a, sub, x) => Object.assign({ t: 'sgl', a, sub: sub || {} }, x || {});
const ACC = 'e:none|read|read-write=none';
const IFR = 'system interface,system zone,sdwan-zone,phase1';
const ADDR = 'firewall address,firewall addrgrp', SVC = 'firewall service custom,firewall service group';
const P1PROP = 'm:aes128-sha256|aes256-sha256|aes128-sha1|aes256-sha1|aes128gcm-prfsha256|aes256gcm-prfsha384|chacha20poly1305-prfsha256|aes128-sha384|aes256-sha384|aes128-sha512|aes256-sha512|3des-sha256|des-sha1';
const P2PROP = 'm:aes128-sha1|aes256-sha1|aes128-sha256|aes256-sha256|aes128-sha384|aes256-sha384|aes128-sha512|aes256-sha512|aes128gcm|aes256gcm|chacha20poly1305|3des-sha256|des-sha1|null-sha256';
const DH = 'm:1|2|5|14|15|16|17|18|19|20|21|27|28|29|30|31|32';
const AV = S({ 'av-scan': 'e:disable|block|monitor=disable', 'outbreak-prevention': 'e:disable|block|monitor=disable', quarantine: 'en=disable' });
const SCH = {
  'system global': S({ hostname: 'host=FortiGate-VM64', alias: 'str', timezone: 'tz=UTC', admintimeout: 'int:1-480=5', 'admin-sport': 'int:1-65535=443', 'admin-ssh-port': 'int:1-65535=22', 'admin-https-redirect': 'en=enable', 'pre-login-banner': 'en=disable', 'post-login-banner': 'en=disable', 'admin-lockout-threshold': 'int:1-10=3', 'admin-lockout-duration': 'int:1-2147483647=60', 'gui-theme': 'e:jade|neutrino|mariner|graphite|melongene|retro|dark-matter|onyx|eclipse=jade' }),
  'system interface': T('name', { vdom: 'str=root', mode: 'e:static|dhcp=static', ip: 'ipmask=0.0.0.0 0.0.0.0', allowaccess: 'm:ping|https|ssh|http|telnet|snmp|fgfm|radius-acct|probe-response|fabric|ftm|speed-test', type: 'e:physical|vlan|loopback|tunnel|aggregate=vlan', role: 'e:lan|wan|dmz|undefined=undefined', alias: 'str', description: 'str', status: 'e:up|down=up', interface: 'ref:system interface', vlanid: 'int:1-4094', 'device-identification': 'en=disable', mtu: 'int:68-9216=1500', 'remote-ip': 'ipmask' }),
  'system zone': T('name', { interface: 'mref:system interface', intrazone: 'e:allow|deny=deny', description: 'str' }),
  'system dns': S({ primary: 'ip=96.45.45.45', secondary: 'ip=96.45.46.46', protocol: 'm:cleartext|dot|doh=cleartext', domain: 'mstr' }),
  'system ntp': S({ ntpsync: 'en=enable', type: 'e:fortiguard|custom=fortiguard', syncinterval: 'int:1-1440=60', 'server-mode': 'en=disable' }, { ntpserver: T('id', { server: 'str' }) }),
  'system admin': T('name', { accprofile: 'ref:system accprofile', password: 'pw', trusthost1: 'ipmask=0.0.0.0 0.0.0.0', trusthost2: 'ipmask=0.0.0.0 0.0.0.0', trusthost3: 'ipmask=0.0.0.0 0.0.0.0', vdom: 'str=root', comments: 'str', 'two-factor': 'e:disable|fortitoken|email|sms=disable' }),
  'system accprofile': T('name', { secfabgrp: ACC, ftviewgrp: ACC, authgrp: ACC, sysgrp: ACC, netgrp: ACC, loggrp: ACC, fwgrp: ACC, vpngrp: ACC, utmgrp: ACC, wanoptgrp: ACC, wifi: ACC, comments: 'str' }),
  'system password-policy': S({ status: 'en=disable', 'apply-to': 'm:admin-password|ipsec-preshared-key=admin-password', 'minimum-length': 'int:8-128=8', 'min-lower-case-letter': 'int:0-128=0', 'min-upper-case-letter': 'int:0-128=0', 'min-non-alphanumeric': 'int:0-128=0', 'min-number': 'int:0-128=0', 'expire-status': 'en=disable', 'expire-day': 'int:1-999=90', 'reuse-password': 'en=enable' }),
  'system dhcp server': T('id', { status: 'en=enable', 'lease-time': 'int:300-8640000=604800', 'dns-service': 'e:local|default|specify=specify', 'dns-server1': 'ip=0.0.0.0', 'dns-server2': 'ip=0.0.0.0', domain: 'str', 'default-gateway': 'ip=0.0.0.0', netmask: 'ip=0.0.0.0', interface: 'ref:system interface', 'ntp-service': 'e:local|default|specify=specify', 'ntp-server1': 'ip=0.0.0.0' },
    { 'ip-range': T('id', { 'start-ip': 'ip=0.0.0.0', 'end-ip': 'ip=0.0.0.0' }), 'reserved-address': T('id', { ip: 'ip=0.0.0.0', mac: 'str=00:00:00:00:00:00', description: 'str' }) }),
  'system sdwan': S({ status: 'en=disable', 'load-balance-mode': 'e:source-ip-based|weight-based|usage-based|source-dest-ip-based|measured-volume-based=source-ip-based' },
    { zone: T('name', { 'service-sla-tie-break': 'e:cfg-order|fib-best-match|input-device=cfg-order' }),
      members: T('id', { interface: 'ref:system interface', zone: 'str=virtual-wan-link', gateway: 'ip=0.0.0.0', priority: 'int:1-65535=1', weight: 'int:1-255=1', cost: 'int:0-4294967295=0', status: 'en=enable', comment: 'str' }),
      'health-check': T('name', { server: 'mstr', protocol: 'e:ping|tcp-echo|udp-echo|http|twamp|dns|tcp-connect=ping', interval: 'int:20-3600000=500', failtime: 'int:1-3600=5', recoverytime: 'int:1-3600=5', members: 'mint', 'update-static-route': 'en=enable' }, { sla: T('id', { 'latency-threshold': 'int:0-10000000=5', 'jitter-threshold': 'int:0-10000000=5', 'packetloss-threshold': 'int:0-100=0' }) }),
      service: T('id', { name: 'str', mode: 'e:auto|manual|priority|sla|load-balance=manual', dst: 'mref:' + ADDR, src: 'mref:' + ADDR, protocol: 'int:0-255=0', 'start-port': 'int:0-65535=1', 'end-port': 'int:0-65535=65535', 'priority-members': 'mint', 'health-check': 'mstr', status: 'en=enable' }) }),
  'router static': T('id', { status: 'en=enable', dst: 'ipmask=0.0.0.0 0.0.0.0', gateway: 'ip=0.0.0.0', distance: 'int:1-255=10', priority: 'int:1-65535=1', device: 'ref:system interface,phase1', blackhole: 'en=disable', 'sdwan-zone': 'mstr', comment: 'str' }),
  'firewall address': T('name', { type: 'e:ipmask|iprange|fqdn|geography|wildcard=ipmask', subnet: 'ipmask=0.0.0.0 0.0.0.0', 'start-ip': 'ip=0.0.0.0', 'end-ip': 'ip=0.0.0.0', fqdn: 'str', country: 'str', 'associated-interface': 'ref:system interface,system zone', comment: 'str', color: 'int:0-32=0' }),
  'firewall addrgrp': T('name', { member: 'mref:' + ADDR, comment: 'str', color: 'int:0-32=0' }),
  'firewall service custom': T('name', { protocol: 'e:TCP/UDP/SCTP|ICMP|ICMP6|IP|ALL=TCP/UDP/SCTP', 'tcp-portrange': 'ports', 'udp-portrange': 'ports', 'sctp-portrange': 'ports', icmptype: 'int:0-255', 'protocol-number': 'int:0-254=0', category: 'str', comment: 'str', color: 'int:0-32=0' }),
  'firewall service group': T('name', { member: 'mref:' + SVC, comment: 'str', color: 'int:0-32=0' }),
  'firewall schedule recurring': T('name', { start: 'str=00:00', end: 'str=00:00', day: 'm:sunday|monday|tuesday|wednesday|thursday|friday|saturday|none=none' }),
  'firewall vip': T('name', { comment: 'str', type: 'e:static-nat|load-balance|server-load-balance|dns-translation|fqdn|access-proxy=static-nat', extip: 'iprange=0.0.0.0', mappedip: 'mrange', extintf: 'ref:system interface,any=any', 'arp-reply': 'en=enable', portforward: 'en=disable', protocol: 'e:tcp|udp|sctp|icmp=tcp', extport: 'portr', mappedport: 'portr', color: 'int:0-32=0' }),
  'firewall ippool': T('name', { type: 'e:overload|one-to-one|fixed-port-range|port-block-allocation=overload', startip: 'ip=0.0.0.0', endip: 'ip=0.0.0.0', 'arp-reply': 'en=enable', comments: 'str' }),
  'firewall policy': T('id', { status: 'en=enable', name: 'str', srcintf: 'mref:' + IFR + ',any', dstintf: 'mref:' + IFR + ',any', action: 'e:accept|deny|ipsec=deny', srcaddr: 'mref:' + ADDR, dstaddr: 'mref:' + ADDR + ',firewall vip', schedule: 'ref:firewall schedule recurring=always', service: 'mref:' + SVC,
    'inspection-mode': 'e:flow|proxy=flow', 'utm-status': 'en=disable', 'profile-type': 'e:single|group=single', 'ssl-ssh-profile': 'ref:firewall ssl-ssh-profile=no-inspection', 'av-profile': 'ref:antivirus profile', 'webfilter-profile': 'ref:webfilter profile', 'dnsfilter-profile': 'ref:dnsfilter profile', 'ips-sensor': 'ref:ips sensor', 'application-list': 'ref:application list',
    logtraffic: 'e:all|utm|disable=utm', 'logtraffic-start': 'en=disable', nat: 'en=disable', ippool: 'en=disable', poolname: 'mref:firewall ippool', 'match-vip': 'en=enable', comments: 'str' }, null, { order: true }),
  'firewall DoS-policy': T('id', { status: 'en=enable', name: 'str', comments: 'str', interface: 'ref:system interface', srcaddr: 'mref:' + ADDR, dstaddr: 'mref:' + ADDR, service: 'mref:' + SVC },
    { anomaly: T('name', { status: 'en=disable', log: 'en=disable', action: 'e:pass|block|proxy=pass', quarantine: 'e:none|attacker=none', 'quarantine-expiry': 'str=5m', threshold: 'int:1-2147483647' }, null, { fixed: ['tcp_syn_flood', 'tcp_port_scan', 'tcp_src_session', 'tcp_dst_session', 'udp_flood', 'udp_scan', 'udp_src_session', 'udp_dst_session', 'icmp_flood', 'icmp_sweep', 'icmp_src_session', 'icmp_dst_session', 'ip_src_session', 'ip_dst_session', 'sctp_flood', 'sctp_scan'] }) }),
  'firewall ssl-ssh-profile': T('name', { comment: 'str', 'server-cert-mode': 'e:re-sign|replace=re-sign', caname: 'ref:vpn certificate local=Fortinet_CA_SSL', 'untrusted-caname': 'ref:vpn certificate local=Fortinet_CA_Untrusted' },
    { https: S({ ports: 'mint=443', status: 'e:disable|certificate-inspection|deep-inspection=deep-inspection', 'cert-validation-timeout': 'e:allow|block|ignore=allow', 'expired-server-cert': 'e:allow|block|ignore=block', 'untrusted-server-cert': 'e:allow|block|ignore=allow' }), ssl: S({ 'inspect-all': 'e:disable|certificate-inspection|deep-inspection=disable' }), 'ssl-exempt': T('id', { type: 'e:fortiguard-category|address|wildcard-fqdn|regex=fortiguard-category', 'fortiguard-category': 'int:0-255', 'wildcard-fqdn': 'str', address: 'ref:firewall address' }) }),
  'vpn certificate local': T('name', { comments: 'str' }, null, { ro: true }),
  'antivirus profile': T('name', { comment: 'str', 'feature-set': 'e:flow|proxy=flow', 'av-virus-log': 'en=enable' }, { http: AV, ftp: AV, imap: AV, pop3: AV, smtp: AV, cifs: AV }),
  'webfilter profile': T('name', { comment: 'str', 'feature-set': 'e:flow|proxy=flow', options: 'm:activexfilter|cookiefilter|javafilter|block-invalid-url|jscript|js|vbs|unknown|intrinsic|wf-referer|wf-cookie|per-user-bal', 'log-all-url': 'en=disable', 'web-content-log': 'en=enable' },
    { web: S({ 'urlfilter-table': 'int:0-4294967295=0', 'safe-search': 'm:url|header', 'blocklist': 'en=disable' }), 'ftgd-wf': S({ options: 'm:error-allow|rate-server-ip|connect-request-bypass|ftgd-disable' }, { filters: T('id', { category: 'int:0-255', action: 'e:block|authenticate|monitor|warning=monitor', log: 'en=enable' }) }) }),
  'webfilter urlfilter': T('id', { name: 'str', comment: 'str' }, { entries: T('id', { url: 'str', type: 'e:simple|regex|wildcard=simple', action: 'e:exempt|block|allow|monitor=exempt', status: 'en=enable' }) }),
  'application list': T('name', { comment: 'str', 'deep-app-inspection': 'en=enable', 'unknown-application-action': 'e:pass|block=pass', 'other-application-action': 'e:pass|block=pass' }, { entries: T('id', { category: 'mint', application: 'mint', action: 'e:pass|block|reset=block', log: 'en=enable' }) }),
  'ips sensor': T('name', { comment: 'str', 'block-malicious-url': 'en=disable', 'extended-log': 'en=disable' }, { entries: T('id', { severity: 'm:info|low|medium|high|critical', location: 'm:server|client', os: 'm:Windows|Linux|BSD|MacOS|Other', rule: 'mint', status: 'e:disable|enable|default=default', action: 'e:pass|block|reset|default=default', log: 'en=enable', 'log-packet': 'en=disable' }) }),
  'dnsfilter profile': T('name', { comment: 'str', 'block-botnet': 'en=disable', 'block-action': 'e:block|redirect|block-sevrfail=redirect', 'redirect-portal': 'ip=0.0.0.0', 'log-all-domain': 'en=disable', 'safe-search': 'en=disable' }, { 'ftgd-dns': S({ options: 'm:error-allow|ftgd-disable' }, { filters: T('id', { category: 'int:0-255', action: 'e:block|monitor=monitor', log: 'en=enable' }) }) }),
  'vpn ipsec phase1-interface': T('name', { type: 'e:static|dynamic|ddns=static', interface: 'ref:system interface', 'ike-version': 'e:1|2=1', 'local-gw': 'ip=0.0.0.0', 'remote-gw': 'ip=0.0.0.0', peertype: 'e:any|one|dialup|peer|peergrp=any', 'net-device': 'en=disable', proposal: P1PROP + '=aes128-sha256 aes256-sha256 aes128-sha1 aes256-sha1', dhgrp: DH + '=14 5', psksecret: 'pw', keylife: 'int:120-172800=86400', dpd: 'e:disable|on-idle|on-demand=on-demand', 'dpd-retryinterval': 'int:1-3600=20', nattraversal: 'e:enable|disable|forced=enable', 'add-route': 'en=enable', mode: 'e:aggressive|main=main', localid: 'str', comments: 'str' }),
  'vpn ipsec phase2-interface': T('name', { phase1name: 'ref:vpn ipsec phase1-interface', proposal: P2PROP + '=aes128-sha1 aes256-sha1 aes128-sha256 aes256-sha256 aes128gcm aes256gcm chacha20poly1305', pfs: 'en=enable', dhgrp: DH + '=14 5', replay: 'en=enable', keepalive: 'en=disable', 'auto-negotiate': 'en=disable', keylifeseconds: 'int:120-172800=43200', 'src-subnet': 'ipmask=0.0.0.0 0.0.0.0', 'dst-subnet': 'ipmask=0.0.0.0 0.0.0.0', comments: 'str' }),
  'log syslogd setting': S({ status: 'en=disable', server: 'str', mode: 'e:udp|legacy-reliable|reliable=udp', port: 'int:0-65535=514', facility: 'e:kernel|user|mail|daemon|auth|syslog|lpr|news|uucp|cron|authpriv|ftp|ntp|audit|alert|clock|local0|local1|local2|local3|local4|local5|local6|local7=local7', 'source-ip': 'str', format: 'e:default|csv|cef|rfc5424|json=default', priority: 'e:default|low=default' }),
  'log syslogd filter': S({ severity: 'e:emergency|alert|critical|error|warning|notification|information|debug=information', 'forward-traffic': 'en=enable', 'local-traffic': 'en=enable', 'multicast-traffic': 'en=enable', anomaly: 'en=enable', voip: 'en=enable' })
};
F.SCH = SCH;
const DESC = { system: 'Configure system.', firewall: 'Configure firewall.', router: 'Configure router.', vpn: 'Configure VPN.', log: 'Configure log.', webfilter: 'Configure Web filter.', antivirus: 'Configure AntiVirus.', application: 'Configure application control.', ips: 'Configure IPS.', dnsfilter: 'Configure DNS domain filters.',
  'system global': 'Configure global attributes.', 'system interface': 'Configure interfaces.', 'system zone': 'Configure zones.', 'system dns': 'Configure DNS.', 'system ntp': 'Configure system NTP information.', 'system admin': 'Configure admin users.', 'system accprofile': 'Configure access profiles for system administrators.',
  'system password-policy': 'Configure password policy for locally defined administrator passwords and IPsec VPN pre-shared keys.', 'system dhcp server': 'Configure DHCP servers.', 'system sdwan': 'Configure redundant Internet connections with multiple outbound links and health-check profiles.', 'router static': 'Configure IPv4 static routing tables.',
  'firewall address': 'Configure IPv4 addresses.', 'firewall addrgrp': 'Configure IPv4 address groups.', 'firewall service custom': 'Configure custom services.', 'firewall service group': 'Configure service groups.', 'firewall schedule recurring': 'Recurring schedule configuration.', 'firewall vip': 'Configure virtual IP for IPv4.', 'firewall ippool': 'Configure IPv4 IP pools.',
  'firewall policy': 'Configure IPv4/IPv6 policies.', 'firewall DoS-policy': 'Configure IPv4 DoS policies.', 'firewall ssl-ssh-profile': 'Configure SSL/SSH protocol options.', 'vpn certificate local': 'Local keys and certificates.', 'antivirus profile': 'Configure AntiVirus profiles.', 'webfilter profile': 'Configure Web filter profiles.', 'webfilter urlfilter': 'Configure URL filter lists.',
  'application list': 'Configure application control lists.', 'ips sensor': 'Configure IPS sensor.', 'dnsfilter profile': 'Configure DNS domain filter profile.', 'vpn ipsec phase1-interface': 'Configure VPN remote gateway.', 'vpn ipsec phase2-interface': 'Configure VPN autokey tunnel.', 'log syslogd setting': 'Global settings for remote syslog server.', 'log syslogd filter': 'Filters for remote system server.' };
const ADESC = { name: 'Name.', srcintf: 'Incoming (ingress) interface.', dstintf: 'Outgoing (egress) interface.', srcaddr: 'Source IPv4 address and address group names.', dstaddr: 'Destination IPv4 address and address group names.', action: 'Policy action (accept/deny/ipsec).', service: 'Service and service group names.', schedule: 'Schedule name.', nat: 'Enable/disable source NAT.',
  'utm-status': 'Enable to add one or more security profiles (AV, IPS, etc.) to the firewall policy.', logtraffic: 'Enable or disable logging. Log all sessions or security profile sessions.', ip: 'Interface IPv4 address and subnet mask, syntax: X.X.X.X/24.', allowaccess: 'Permitted types of management access to this interface.', role: 'Interface role.', vlanid: 'VLAN ID (1 - 4094).',
  interface: 'Interface name.', type: 'Type.', dst: 'Destination IP and mask for this route.', gateway: 'Gateway IP for this route.', device: 'Gateway out interface or tunnel.', distance: 'Administrative distance (1 - 255).', subnet: 'IP address and subnet mask of address.', hostname: 'FortiGate unit\'s hostname.', timezone: 'Timezone database name.', password: 'Admin user password.',
  accprofile: 'Access profile for this administrator.', trusthost1: 'Any IPv4 address or subnet address and netmask from which the administrator can connect to the FortiGate unit.', psksecret: 'Pre-shared secret for PSK authentication (ASCII string or hexadecimal encoded with a leading 0x).', 'remote-gw': 'Remote VPN gateway.', proposal: 'Phase1 proposal.', dhgrp: 'DH group.', 'ike-version': 'IKE protocol version.',
  'src-subnet': 'Local proxy ID subnet.', 'dst-subnet': 'Remote proxy ID subnet.', phase1name: 'Phase 1 determines the options required for phase 2.', extip: 'IP address or address range on the external interface that you want to map to an address or address range on the destination network.', mappedip: 'IP address or address range on the destination network to which the external IP address is mapped.', extintf: 'Interface connected to the source network that receives the packets that will be forwarded to the destination network.',
  portforward: 'Enable/disable port forwarding.', extport: 'Incoming port number range that you want to map to a port number range on the destination network.', mappedport: 'Port number range on the destination network to which the external port number range is mapped.', status: 'Enable or disable this policy.', comments: 'Comment.', comment: 'Comment.' };
F.DESC = DESC; F.ADESC = ADESC;
const parseSpec = sp => { const i = sp.indexOf('='); const def = i >= 0 ? sp.slice(i + 1) : undefined; const body = i >= 0 ? sp.slice(0, i) : sp; const c = body.indexOf(':'); const ty = c >= 0 ? body.slice(0, c) : body; const arg = c >= 0 ? body.slice(c + 1) : ''; return { ty, arg, def, ch: (ty === 'e' || ty === 'm') ? arg.split('|') : null, refs: (ty === 'ref' || ty === 'mref') ? arg.split(',') : null, multi: ['m', 'mref', 'mstr', 'mint', 'mrange'].includes(ty) }; };
const SPC = {}; const spec = (sp) => SPC[sp] || (SPC[sp] = parseSpec(sp));
F.spec = spec;
const ENV = { 'en': ['enable', 'disable'] };

/* ---------- factory defaults ---------- */
const svc = (name, tcp, udp, extra) => Object.assign({ '@k': name }, tcp ? { 'tcp-portrange': tcp } : {}, udp ? { 'udp-portrange': udp } : {}, extra || {});
F.factory = () => ({
  'system global': { hostname: 'FortiGate-VM64' },
  'system interface': ['port1', 'port2', 'port3', 'port4', 'port5', 'port6', 'port7', 'port8'].map(n => ({ '@k': n, vdom: 'root', type: 'physical' })).concat([{ '@k': 'mgmt', vdom: 'root', ip: '192.168.1.99 255.255.255.0', allowaccess: ['ping', 'https', 'ssh'], type: 'physical', role: 'lan', description: 'out-of-band management' }]),
  'system zone': [], 'system dns': {}, 'system ntp': {},
  'system admin': [{ '@k': 'admin', accprofile: 'super_admin', vdom: 'root', password: 'ENC ' + P.hashPw('NetOps-lab-admin1') }],
  'system accprofile': [{ '@k': 'prof_admin', secfabgrp: 'read-write', ftviewgrp: 'read-write', authgrp: 'read-write', sysgrp: 'read-write', netgrp: 'read-write', loggrp: 'read-write', fwgrp: 'read-write', vpngrp: 'read-write', utmgrp: 'read-write', wanoptgrp: 'read-write', wifi: 'read-write' }, { '@k': 'super_admin', ro: 1, secfabgrp: 'read-write', ftviewgrp: 'read-write', authgrp: 'read-write', sysgrp: 'read-write', netgrp: 'read-write', loggrp: 'read-write', fwgrp: 'read-write', vpngrp: 'read-write', utmgrp: 'read-write', wanoptgrp: 'read-write', wifi: 'read-write' }],
  'system password-policy': {}, 'system dhcp server': [], 'system sdwan': { zone: [{ '@k': 'virtual-wan-link' }] }, 'router static': [],
  'firewall address': [{ '@k': 'all', ro: 1 }, { '@k': 'none', subnet: '0.0.0.0 255.255.255.255', ro: 1 }, { '@k': 'FIREWALL_AUTH_PORTAL_ADDRESS', ro: 1, subnet: '0.0.0.0 255.255.255.255' }],
  'firewall addrgrp': [],
  'firewall service custom': [svc('ALL', null, null, { protocol: 'IP', category: 'General' }), svc('ALL_TCP', '1-65535', null, { category: 'General' }), svc('ALL_UDP', null, '1-65535', { category: 'General' }), svc('ALL_ICMP', null, null, { protocol: 'ICMP', category: 'General' }),
    svc('HTTP', '80', null, { category: 'Web Access' }), svc('HTTPS', '443', null, { category: 'Web Access' }), svc('DNS', '53', '53', { category: 'Network Services' }), svc('PING', null, null, { protocol: 'ICMP', icmptype: '8', category: 'Network Services' }), svc('SSH', '22', null, { category: 'Remote Access' }), svc('TELNET', '23', null, { category: 'Remote Access' }),
    svc('NTP', '123', '123', { category: 'Network Services' }), svc('SMTP', '25', null, { category: 'Email' }), svc('FTP', '21', null, { category: 'File Access' }), svc('RDP', '3389', null, { category: 'Remote Access' }), svc('SNMP', '161-162', '161-162', { category: 'Network Services' }), svc('SYSLOG', null, '514', { category: 'Network Services' }), svc('MYSQL', '3306', null, { category: 'General' }), svc('TRACEROUTE', null, '33434-33535', { category: 'Network Services' })].map(x => Object.assign(x, { ro: 1 })),
  'firewall service group': [{ '@k': 'Web Access', member: ['DNS', 'HTTP', 'HTTPS'], ro: 1 }, { '@k': 'Email Access', member: ['DNS', 'SMTP'], ro: 1 }],
  'firewall schedule recurring': [{ '@k': 'always', day: ['sunday', 'monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday'], ro: 1 }, { '@k': 'none', day: ['none'], ro: 1 }],
  'firewall vip': [], 'firewall ippool': [], 'firewall policy': [], 'firewall DoS-policy': [],
  'firewall ssl-ssh-profile': [{ '@k': 'certificate-inspection', https: { status: 'certificate-inspection' }, ro: 1 }, { '@k': 'deep-inspection', https: { status: 'deep-inspection' }, ro: 1 }, { '@k': 'no-inspection', https: { status: 'disable' }, ro: 1 }, { '@k': 'custom-deep-inspection', https: { status: 'deep-inspection' }, comment: 'Customizable deep inspection profile.' }],
  'vpn certificate local': [{ '@k': 'Fortinet_CA_SSL', ca: 1, cn: 'FortiGate CA', ro: 1 }, { '@k': 'Fortinet_CA_Untrusted', ca: 1, cn: 'Fortinet Untrusted CA', ro: 1 }, { '@k': 'Fortinet_SSL', cn: 'FortiGate', ro: 1 }],
  'antivirus profile': [{ '@k': 'default', comment: 'Scan files and block viruses.', http: { 'av-scan': 'block' }, ftp: { 'av-scan': 'block' }, imap: { 'av-scan': 'block' }, pop3: { 'av-scan': 'block' }, smtp: { 'av-scan': 'block' }, cifs: { 'av-scan': 'block' } }],
  'webfilter profile': [{ '@k': 'default', comment: 'Default web filtering.', 'ftgd-wf': { filters: [{ '@k': '1', category: '26', action: 'block' }, { '@k': '2', category: '61', action: 'block' }, { '@k': '3', category: '86', action: 'block' }, { '@k': '4', category: '88', action: 'block' }] } }, { '@k': 'monitor-all', comment: 'Monitor and log all visited URLs, flow-based.', 'ftgd-wf': { filters: [] } }],
  'webfilter urlfilter': [],
  'application list': [{ '@k': 'default', comment: 'Monitor all applications.', entries: [{ '@k': '1', action: 'pass' }] }, { '@k': 'block-high-risk', entries: [{ '@k': '1', category: ['2', '6'], action: 'block' }] }],
  'ips sensor': [{ '@k': 'default', comment: 'Prevent critical attacks.', entries: [{ '@k': '1', severity: ['medium', 'high', 'critical'] }] }, { '@k': 'high_security', comment: 'Blocks all Critical/High/Medium and some Low severity vulnerabilities', entries: [{ '@k': '1', severity: ['medium', 'high', 'critical'], status: 'enable', action: 'block' }, { '@k': '2', severity: ['low'] }] }, { '@k': 'protect_client', entries: [{ '@k': '1', location: ['client'] }] }, { '@k': 'protect_server', entries: [{ '@k': '1', location: ['server'] }] }],
  'dnsfilter profile': [{ '@k': 'default', comment: 'Default dns filtering.', 'ftgd-dns': { filters: [] } }],
  'vpn ipsec phase1-interface': [], 'vpn ipsec phase2-interface': [],
  'log syslogd setting': {}, 'log syslogd filter': {}
});
F.isRo = e => !!(e && e.ro);

/* ---------- FortiGuard categories (subset used by the lab) ---------- */
F.WFCAT = { 1: ['Drug Abuse', 'abused-drugs'], 2: ['Alternative Beliefs', 'philosophy-and-political-advocacy'], 3: ['Hacking', 'hacking'], 4: ['Illegal or Unethical', 'questionable'], 5: ['Discrimination', 'questionable'], 6: ['Explicit Violence', 'extremism'], 7: ['Abortion', 'abortion'], 8: ['Other Adult Materials', 'adult'], 11: ['Gambling', 'gambling'], 12: ['Extremist Groups', 'extremism'],
  13: ['Nudity and Risque', 'nudity'], 14: ['Pornography', 'adult'], 15: ['Dating', 'dating'], 16: ['Weapons (Sales)', 'weapons'], 17: ['Advertising', 'web-advertisements'], 19: ['Freeware and Software Downloads', 'computer-and-internet-info'], 20: ['Games', 'games'], 23: ['Web-based Email', 'web-based-email'], 24: ['File Sharing and Storage', 'online-storage-and-backup'], 25: ['Streaming Media and Download', 'streaming-media'],
  26: ['Malicious Websites', 'malware'], 28: ['Entertainment', 'entertainment-and-arts'], 29: ['Arts and Culture', 'entertainment-and-arts'], 31: ['Finance and Banking', 'financial-services'], 33: ['Health and Wellness', 'health-and-medicine'], 34: ['Job Search', 'job-search'], 36: ['News and Media', 'news'], 37: ['Social Networking', 'social-networking'], 41: ['Search Engines and Portals', 'search-engines'], 42: ['Shopping', 'shopping'],
  44: ['Sports', 'sports'], 47: ['Travel', 'travel'], 49: ['Business', 'business-and-economy'], 52: ['Information Technology', 'computer-and-internet-info'], 59: ['Proxy Avoidance', 'proxy-avoidance-and-anonymizers'], 61: ['Phishing', 'phishing'], 63: ['Alcohol', 'alcohol-and-tobacco'], 64: ['Tobacco', 'alcohol-and-tobacco'], 67: ['Peer-to-peer File Sharing', 'peer-to-peer'], 72: ['Peer-to-peer File Sharing', 'peer-to-peer'],
  75: ['Internet Telephony', 'internet-communications-and-telephony'], 76: ['Instant Messaging', 'internet-communications-and-telephony'], 81: ['Cryptocurrency', 'cryptocurrency'], 83: ['Newly Observed Domain', 'newly-registered-domain'], 86: ['Spam URLs', 'questionable'], 88: ['Dynamic DNS', 'dynamic-dns'], 90: ['Newly Registered Domain', 'newly-registered-domain'], 93: ['Child Sexual Abuse', 'adult'], 94: ['Unrated', 'unknown'], 95: ['Artificial Intelligence Technology', 'artificial-intelligence'] };
F.APPCAT = { 2: ['P2P', ['bittorrent']], 5: ['Video/Audio', ['youtube-base']], 6: ['Proxy', []], 23: ['Social.Media', ['facebook-base']], 15: ['Network.Service', ['dns', 'ntp', 'snmp', 'syslog']], 21: ['Remote.Access', ['ssh', 'telnet', 'ms-rdp']] };
F.APPID = { 15832: ['Facebook', 'facebook-base'], 31077: ['YouTube', 'youtube-base'], 16520: ['BitTorrent', 'bittorrent'], 16060: ['SSH', 'ssh'], 16091: ['Telnet', 'telnet'], 15896: ['RDP', 'ms-rdp'], 16195: ['FTP', 'ftp'], 15893: ['HTTP.BROWSER', 'web-browsing'], 16354: ['SSL', 'ssl'], 16195.5: ['', ''] };
delete F.APPID[16195.5];

/* ---------- value parsing ---------- */
const NAME = /^[^"\\]{1,79}$/;
const TZ = new Set(['UTC', 'GMT', 'Asia/Baku', 'Asia/Tbilisi', 'Asia/Yerevan', 'Asia/Dubai', 'Asia/Tehran', 'Asia/Tashkent', 'Asia/Almaty', 'Asia/Tokyo', 'Asia/Singapore', 'Europe/Istanbul', 'Europe/London', 'Europe/Berlin', 'Europe/Paris', 'Europe/Moscow', 'Europe/Kiev', 'Europe/Kyiv', 'Europe/Warsaw', 'Europe/Rome', 'Europe/Madrid', 'America/New_York', 'America/Chicago', 'America/Los_Angeles', 'Australia/Sydney']);
F.TZ = [...TZ];
const portOk = r => /^\d{1,5}(-\d{1,5})?(:\d{1,5}(-\d{1,5})?)?$/.test(r) && r.split(/[-:]/).every(x => +x <= 65535);
// returns {v} or {err:'bad token'}; tokens is the array of value tokens
function parseVal(sp, toks, d, attr) {
  const s = spec(sp); const bad = t => ({ err: t });
  if (!toks.length) return bad('');
  const one = () => toks.length === 1 ? toks[0] : null;
  switch (s.ty) {
    case 'str': if (toks.length > 1) return bad(toks[1]); return toks[0].length > 1023 ? bad(toks[0]) : { v: toks[0] };
    case 'host': { const v = one(); return v && /^[A-Za-z0-9][A-Za-z0-9._-]{0,34}$/.test(v) ? { v } : bad(toks[toks.length > 1 ? 1 : 0]); }
    case 'tz': { const v = one(); return v && TZ.has(v) ? { v } : bad(toks[0]); }
    case 'int': { const v = one(); if (!v || !/^\d+$/.test(v)) return bad(toks[0]); if (s.arg) { const [a, b] = s.arg.split('-').map(Number); if (+v < a || +v > b) return bad(v); } return { v }; }
    case 'en': { const v = one(); return v === 'enable' || v === 'disable' ? { v } : bad(toks[0]); }
    case 'e': { const v = one(); return v && s.ch.includes(v) ? { v } : bad(toks[0]); }
    case 'm': { for (const t of toks) if (!s.ch.includes(t)) return bad(t); return { v: [...new Set(toks)] }; }
    case 'ip': { const v = one(); return v && ip2n(v) != null ? { v } : bad(toks[0]); }
    case 'iprange': { const v = one(); const ok = v && v.split('-').length <= 2 && v.split('-').every(x => ip2n(x) != null); return ok ? { v } : bad(toks[0]); }
    case 'mrange': { for (const t of toks) if (!(t.split('-').length <= 2 && t.split('-').every(x => ip2n(x) != null))) return bad(t); return { v: toks.slice() }; }
    case 'ipmask': {
      if (toks.length === 1) { const m = /^(\d+\.\d+\.\d+\.\d+)\/(\d{1,2})$/.exec(toks[0]); if (m && ip2n(m[1]) != null && +m[2] <= 32) return { v: m[1] + ' ' + len2mask(+m[2]) }; if (ip2n(toks[0]) != null && attr !== 'ip') return { v: toks[0] + ' 255.255.255.255' }; return bad(toks[0]); }
      if (toks.length === 2) { if (ip2n(toks[0]) == null) return bad(toks[0]); if (mask2len(toks[1]) == null) return bad(toks[1]); return { v: toks[0] + ' ' + toks[1] }; }
      return bad(toks[2]); }
    case 'ports': { for (const t of toks) if (!portOk(t)) return bad(t); return { v: toks.join(' ') }; }
    case 'portr': { const v = one(); return v && /^\d{1,5}(-\d{1,5})?$/.test(v) && v.split('-').every(x => +x >= 1 && +x <= 65535) ? { v } : bad(toks[0]); }
    case 'mint': { for (const t of toks) if (!/^\d+$/.test(t)) return bad(t); return { v: [...new Set(toks)] }; }
    case 'mstr': return { v: toks.slice() };
    case 'pw': { if (toks[0] === 'ENC' && toks[1]) return { v: 'ENC ' + toks[1], enc: true }; const v = one(); if (!v) return bad(toks[1]); return { v, plain: true }; }
    case 'ref': { const v = one(); if (!v) return bad(toks[1]); return refOk(d, s.refs, v) ? { v } : { err: v, ds: true }; }
    case 'mref': { for (const t of toks) if (!refOk(d, s.refs, t)) return { err: t, ds: true }; return { v: [...new Set(toks)] }; }
  }
  return { v: toks.join(' ') };
}
const refNames = (d, refs) => { const out = []; const fc = d.fc;
  for (const r of refs) {
    if (r === 'any') out.push('any');
    else if (r === 'sdwan-zone') { if ((fc['system sdwan'] || {}).status === 'enable' || ((fc['system sdwan'] || {}).zone || []).length) out.push(...(((fc['system sdwan'] || {}).zone) || [{ '@k': 'virtual-wan-link' }]).map(z => z['@k'])); }
    else if (r === 'phase1') out.push(...(fc['vpn ipsec phase1-interface'] || []).map(e => e['@k']));
    else if (Array.isArray(fc[r])) out.push(...fc[r].map(e => e['@k']));
  }
  // sdwan member interfaces cannot be used directly in policies
  return out; };
F.refNames = refNames;
const refOk = (d, refs, v) => refNames(d, refs).includes(v);

/* ---------- show / get formatting ---------- */
const isDef = (sp, v) => { const s = spec(sp); if (s.def === undefined) return false; return s.multi ? (Array.isArray(v) ? v.join(' ') : v) === s.def : String(v) === s.def; };
const QT = new Set(['str', 'host', 'tz', 'ref', 'mref', 'mstr']);
const fmtVal = (sp, v) => { const s = spec(sp); const arr = Array.isArray(v) ? v : [v];
  if (s.ty === 'pw') return String(v).startsWith('ENC ') ? v : 'ENC ' + v;
  if (QT.has(s.ty)) return arr.map(x => '"' + x + '"').join(' ');
  return arr.join(' '); };
F.fmtVal = fmtVal;
function showNode(sch, obj, ind, full, out) {
  for (const [k, sp] of Object.entries(sch.a)) { const v = obj[k]; if (v === undefined) { if (full && spec(sp).def !== undefined) out.push(ind + 'set ' + k + ' ' + fmtVal(sp, spec(sp).multi ? spec(sp).def.split(' ') : spec(sp).def)); continue; } if (!full && isDef(sp, v)) continue; out.push(ind + 'set ' + k + ' ' + fmtVal(sp, v)); }
  for (const [k, ss] of Object.entries(sch.sub || {})) { const v = obj[k]; if (v === undefined && !full) continue;
    if (ss.t === 'sgl') { const inner = []; showNode(ss, v || {}, ind + '    ', full, inner); if (!inner.length && !full) continue; out.push(ind + 'config ' + k, ...inner, ind + 'end'); }
    else { const arr = v || []; if (!arr.length && !full) continue; out.push(ind + 'config ' + k); for (const e of arr) showEnt(ss, e, ind + '    ', full, out); out.push(ind + 'end'); } }
  return out;
}
const kq = (sch, k) => sch.key === 'id' ? k : '"' + k + '"';
function showEnt(sch, e, ind, full, out) { out.push(ind + 'edit ' + kq(sch, e['@k'])); showNode(sch, e, ind + '    ', full, out); out.push(ind + 'next'); }
F.showPath = (d, path, key, full) => { const sch = SCH[path]; const v = d.fc[path]; const out = ['config ' + path];
  if (sch.t === 'sgl') showNode(sch, v || {}, '    ', full, out);
  else for (const e of (v || [])) { if (key != null && e['@k'] !== key) continue; showEnt(sch, e, '    ', full, out); }
  out.push('end'); return out.join('\n'); };
F.showAll = (d, full) => Object.keys(SCH).filter(p => !SCH[p].ro).map(p => { const s = F.showPath(d, p, null, full); return s.split('\n').length > 2 || full ? s : null; }).filter(Boolean).join('\n');
const pad = (s, n) => (s + ' '.repeat(n)).slice(0, Math.max(n, s.length + 1));
F.pad = pad;
function getNode(sch, obj, key) { const out = []; if (key != null) out.push(pad(sch.key, 22) + ': ' + key);
  for (const [k, sp] of Object.entries(sch.a)) { const s = spec(sp); let v = obj[k]; if (v === undefined) v = s.def !== undefined ? (s.multi ? s.def : s.def) : (s.multi ? '' : ''); if (Array.isArray(v)) v = (QT.has(s.ty) ? v.map(x => '"' + x + '"') : v).join(' '); if (s.ty === 'pw' && v) v = '*'; out.push(pad(k, 22) + ': ' + v); }
  for (const [k, ss] of Object.entries(sch.sub || {})) out.push(pad(k, 22) + ': ' + (ss.t === 'tbl' ? (obj[k] || []).map(e => kq(ss, e['@k'])).join(' ') : '') + (ss.t === 'sgl' ? '' : ''));
  return out.join('\n'); }

/* ---------- validation of an entry at next/end ---------- */
const MUST = { 'firewall policy': ['srcintf', 'dstintf', 'srcaddr', 'dstaddr', 'service'], 'vpn ipsec phase1-interface': ['interface', 'psksecret'], 'vpn ipsec phase2-interface': ['phase1name'], 'system dhcp server': ['interface'], 'firewall vip': ['extip', 'mappedip'], 'firewall DoS-policy': ['interface'] };
function checkEnt(d, path, e, tbl) {
  for (const k of MUST[path] || []) if (e[k] === undefined || (Array.isArray(e[k]) && !e[k].length)) return "Attribute '" + k + "' MUST be set.\nCommand fail. Return code 1";
  if (path === 'firewall policy') {
    for (const k of ['srcaddr', 'dstaddr']) { const v = e[k] || []; if (v.includes('all') && v.length > 1) return "entry 'all' cannot be used with other addresses\nCommand fail. Return code -1"; }
    if ((e.srcintf || []).some(x => (e.dstintf || []).includes(x)) && !(e.srcintf || []).includes('any') && false) return '';
  }
  if (path === 'system interface') {
    if ((e.type || 'vlan') === 'vlan' && (!e.interface || !e.vlanid)) return "Attribute '" + (!e.interface ? 'interface' : 'vlanid') + "' MUST be set.\nCommand fail. Return code 1";
    const me = F.ipm(e.ip); if (me && me.ip) { for (const o of tbl) { if (o['@k'] === e['@k']) continue; const x = F.ipm(o.ip); if (!x || !x.ip) continue; const l = Math.min(me.len, x.len); const m = l === 0 ? 0 : (0xffffffff << (32 - l)) >>> 0; if (((me.ip & m) >>> 0) === ((x.ip & m) >>> 0)) return 'This IP subnet overlaps with that of interface ' + o['@k'] + '.\nobject set operator error, -54 discard the setting\nCommand fail. Return code -54'; } }
    if ((e.type || 'vlan') === 'vlan') { const dup = tbl.find(o => o['@k'] !== e['@k'] && (o.type || 'vlan') === 'vlan' && o.interface === e.interface && String(o.vlanid) === String(e.vlanid)); if (dup) return 'VLAN ID ' + e.vlanid + ' is already used on ' + e.interface + ' by ' + dup['@k'] + '.\nCommand fail. Return code -15'; }
  }
  if (path === 'firewall address' && (e.type || 'ipmask') === 'iprange' && (!e['start-ip'] || !e['end-ip'])) return "Attribute 'start-ip' MUST be set.\nCommand fail. Return code 1";
  if (path === 'firewall address' && e.type === 'fqdn' && !e.fqdn) return "Attribute 'fqdn' MUST be set.\nCommand fail. Return code 1";
  if (path === 'firewall service custom' && (e.protocol || 'TCP/UDP/SCTP') === 'TCP/UDP/SCTP' && !e['tcp-portrange'] && !e['udp-portrange'] && !e['sctp-portrange']) return 'Please set one of tcp-portrange, udp-portrange or sctp-portrange.\nCommand fail. Return code 1';
  if (path === 'vpn ipsec phase1-interface' && (e.type || 'static') === 'static' && (!e['remote-gw'] || e['remote-gw'] === '0.0.0.0')) return "Attribute 'remote-gw' MUST be set.\nCommand fail. Return code 1";
  if (path === 'members' && e.interface) { const pol = (d.fc['firewall policy'] || []).find(p => (p.srcintf || []).includes(e.interface) || (p.dstintf || []).includes(e.interface)); const rt = (d.fc['router static'] || []).find(r => r.device === e.interface);
    if (pol || rt) return 'Interface ' + e.interface + ' is used by ' + (pol ? 'firewall policy ' + pol['@k'] : 'static route ' + rt['@k']) + '. Remove the reference before adding it to SD-WAN.\nCommand fail. Return code -23'; }
  if (path === 'system admin' && !e.accprofile) return "Attribute 'accprofile' MUST be set.\nCommand fail. Return code 1";
  return null;
}
// where is an entry referenced from (for delete)?
function usedBy(d, path, key) {
  const fc = d.fc; let n = 0; const seen = (v) => Array.isArray(v) ? v.includes(key) : v === key;
  for (const [p, sch] of Object.entries(SCH)) { if (sch.t !== 'tbl') { const o = fc[p] || {}; for (const [a, sp] of Object.entries(sch.a)) { const s = spec(sp); if (s.refs && s.refs.some(r => r === path || (r === 'phase1' && path === 'vpn ipsec phase1-interface')) && seen(o[a])) n++; } continue; }
    for (const e of fc[p] || []) for (const [a, sp] of Object.entries(sch.a)) { const s = spec(sp); if (s.refs && s.refs.some(r => r === path || (r === 'phase1' && path === 'vpn ipsec phase1-interface') || (r === IFR && path === 'system interface')) && seen(e[a])) n++; } }
  if (path === 'system interface') { const sd = fc['system sdwan'] || {}; for (const m of sd.members || []) if (m.interface === key) n++; for (const e of fc['system interface'] || []) if (e.interface === key) n++; }
  return n;
}

/* ---------- sessions and the CLI ---------- */
F.session = d => ({ home: d.name, pending: null, stack: [{ d, mode: d.kind === 'pc' ? 'pc' : 'top', cx: [] }] });
F.top = S => S.stack[S.stack.length - 1];
F.hostname = d => ((d.fc || {})['system global'] || {}).hostname || 'FortiGate-VM64';
F.banner = d => d.kind === 'pc' ? (d.os || 'Ubuntu 22.04.4 LTS') + ' ' + d.name.toLowerCase() + ' tty1\n\n' : '\n' + F.hostname(d) + ' login: admin\nPassword: \nWelcome!\n\n';
const frameName = x => x.k === 'ent' ? String(x.key) : x.sub || x.path.split(' ').pop();
F.prompt = S => { if (S.pending) return S.pending.prompt; const f = F.top(S); const d = f.d;
  if (d.kind === 'pc') return P.hostPrompt ? P.hostPrompt(d) : d.name.toLowerCase() + ':~$ ';
  const x = f.cx[f.cx.length - 1]; return F.hostname(d) + (x ? ' (' + frameName(x) + ')' : '') + ' # '; };
const tok = line => P.tokenize(line).map(t => t.v);
const ERRP = t => "command parse error before '" + t + "'\nCommand fail. Return code -61";
const ERRV = (t, ds) => (ds ? 'entry not found in datasource\n\n' : '') + "value parse error before '" + t + "'\nCommand fail. Return code " + (ds ? '-3' : '-651');
// find the configuration path at the start of the tokens: "firewall policy", "vpn ipsec phase1-interface", ...
const pathOf = T => { for (let n = Math.min(4, T.length); n >= 1; n--) { const p = T.slice(0, n).join(' '); if (SCH[p]) return { p, rest: T.slice(n) }; } return null; };
F.pathOf = pathOf;
const tblArr = x => x.arr();
const commitTop = d => { F.onChange && F.onChange(d); };
const entKeyOk = (sch, k) => sch.key === 'id' ? /^\d{1,10}$/.test(k) : NAME.test(k) && k.length <= (sch === SCH['system interface'] ? 15 : 79);

F.run = (S, line) => {
  const f = F.top(S); const d = f.d;
  if (S.pending) { const p = S.pending; S.pending = null; return p.fn(line); }
  if (d.kind === 'pc') return P.host ? P.host(S, d, line) : '';
  const T = tok(line); if (!T.length) return '';
  if (P.tokenize(line).some(t => t.open)) return ERRP(T[T.length - 1]);
  const x = f.cx[f.cx.length - 1];
  if (!x) return topCmd(S, f, d, T, line);
  return cfgCmd(S, f, d, x, T, line);
};
function topCmd(S, f, d, T, line) {
  const c = T[0];
  if (c === 'config') { const r = pathOf(T.slice(1)); if (!r || r.rest.length) return ERRP(r ? r.rest[0] : (T[1] || '')); const sch = SCH[r.p]; if (sch.ro) return ERRP(T[T.length - 1]);
    if (sch.t === 'tbl') f.cx.push({ k: 'tbl', path: r.p, sch, top: true, arr: () => d.fc[r.p] = d.fc[r.p] || [] });
    else f.cx.push({ k: 'sgl', path: r.p, sch, top: true, obj: clone(d.fc[r.p] || {}) });
    return ''; }
  if (c === 'show') { const full = T[1] === 'full-configuration'; const R = T.slice(full ? 2 : 1); if (!R.length) return F.showAll(d, full); const r = pathOf(R); if (!r) return ERRP(R[0]); if (r.rest.length > 1) return ERRP(r.rest[1]); return F.showPath(d, r.p, r.rest[0], full); }
  if (c === 'exit') return F.op ? F.op(S, f, d, line) : '';
  return F.op ? F.op(S, f, d, line) : ERRP(c);
}
function cfgCmd(S, f, d, x, T, line) {
  const c = T[0]; const R = T.slice(1);
  const popTop = () => { f.cx.pop(); };
  if (c === 'show' || c === 'get') {
    if (c === 'show' && !R.length || (c === 'show' && R[0] === 'full-configuration' && R.length === 1)) { const full = R[0] === 'full-configuration'; const out = [];
      if (x.k === 'ent') { showEnt(x.sch, x.obj, '', full, out); return out.join('\n'); }
      if (x.k === 'sgl') { out.push('config ' + (x.sub || x.path)); showNode(x.sch, x.obj, '    ', full, out); out.push('end'); return out.join('\n'); }
      out.push('config ' + (x.sub || x.path)); for (const e of tblArr(x)) showEnt(x.sch, e, '    ', full, out); out.push('end'); return out.join('\n'); }
    if (c === 'get' && !R.length) { if (x.k === 'ent') return getNode(x.sch, x.obj, x.key); if (x.k === 'sgl') return getNode(x.sch, x.obj); return tblArr(x).map(e => '== [ ' + e['@k'] + ' ]\n' + x.sch.key + ': ' + e['@k']).join('\n'); }
    if (c === 'get' && x.k === 'tbl' && R.length === 1) { const e = tblArr(x).find(o => String(o['@k']) === R[0]); return e ? getNode(x.sch, e, e['@k']) : ERRP(R[0]); }
    return topCmd(S, f, d, T, line); }
  if (x.k === 'tbl') {
    const arr = tblArr(x); const find = k => arr.find(e => String(e['@k']) === String(k));
    switch (c) {
      case 'edit': { if (R.length !== 1) return ERRP(R[1] || ''); let k = R[0]; if (!entKeyOk(x.sch, k)) return ERRV(k);
        if (x.sch.fixed && !x.sch.fixed.includes(k)) return ERRV(k, true);
        if (x.sch.key === 'id' && +k === 0) { k = String(arr.reduce((m, e) => Math.max(m, +e['@k'] || 0), 0) + 1); }
        const e = find(k); if (e && e.ro && x.path !== 'system accprofile' && x.path !== 'firewall address') { /* predefined entries can be viewed */ }
        let msg = ''; if (!e && !x.sch.fixed) msg = "new entry '" + k + "' added";
        if (!e && x.path === 'system interface') { /* new virtual interface */ }
        f.cx.push({ k: 'ent', sch: x.sch, path: x.path, sub: x.sub, key: k, isNew: !e, obj: clone(e || { '@k': k }), parent: x, top: x.top });
        return msg; }
      case 'delete': { if (R.length !== 1) return ERRP(R[1] || ''); const e = find(R[0]); if (!e) return 'entry not found in datasource\n\nvalue parse error before \'' + R[0] + "'\nCommand fail. Return code -3";
        if (e.ro || (x.path === 'system interface' && e.type === 'physical')) return 'Permission denied: entry is read-only or a physical interface.\nCommand fail. Return code -37';
        if (x.top) { const n = usedBy(d, x.path, e['@k']); if (n) return 'The entry is used by other ' + n + ' entries\nCommand fail. Return code -23'; }
        arr.splice(arr.indexOf(e), 1); if (x.top) commitTop(d); return ''; }
      case 'purge': { if (x.top) return 'This operation will clear all table entries!\nDo you want to continue? (y/n)y\n' + (() => { const keep = arr.filter(e => e.ro || e.type === 'physical' || (x.top && usedBy(d, x.path, e['@k']))); arr.length = 0; arr.push(...keep); commitTop(d); return ''; })(); arr.length = 0; return ''; }
      case 'rename': { if (R.length !== 3 || R[1] !== 'to') return ERRP(R[1] || ''); const e = find(R[0]); if (!e) return ERRV(R[0], true); if (find(R[2])) return 'entry already exists\nCommand fail. Return code -5'; if (x.top && usedBy(d, x.path, e['@k'])) return 'The entry is used by other entries and cannot be renamed here.\nCommand fail. Return code -23'; e['@k'] = R[2]; if (x.top) commitTop(d); return ''; }
      case 'clone': { if (R.length !== 3 || R[1] !== 'to') return ERRP(R[1] || ''); const e = find(R[0]); if (!e) return ERRV(R[0], true); if (find(R[2])) return 'entry already exists\nCommand fail. Return code -5'; const n = clone(e); n['@k'] = R[2]; delete n.ro; arr.push(n); if (x.top) commitTop(d); return ''; }
      case 'move': { if (R.length !== 3 || !['before', 'after'].includes(R[1])) return ERRP(R[1] || ''); const e = find(R[0]), r = find(R[2]); if (!e) return ERRV(R[0], true); if (!r) return ERRV(R[2], true); arr.splice(arr.indexOf(e), 1); arr.splice(arr.indexOf(r) + (R[1] === 'after' ? 1 : 0), 0, e); if (x.top) commitTop(d); return ''; }
      case 'end': popTop(); return '';
      case 'abort': popTop(); return '';
      case 'next': return '';
      default: return ERRP(c);
    } }
  // entry or single
  const o = x.obj; const sch = x.sch;
  const save = () => { // write an entry into its table
    const arr = x.parent.arr(); const er = checkEnt(d, x.path && !x.sub ? x.path : (x.sub || ''), o, arr); if (er) return er;
    if (x.path === 'system admin' && !x.sub && o['@pwPlain'] !== undefined) delete o['@pwPlain'];
    const i = arr.findIndex(e => String(e['@k']) === String(x.key)); if (i >= 0) arr[i] = o; else arr.push(o); f.cx.pop(); if (x.top) commitTop(d); return null; };
  switch (c) {
    case 'set': case 'append': {
      if (!R.length) return ERRP('');
      const a = R[0]; const sp = sch.a[a]; if (!sp) return ERRP(a);
      const s = spec(sp); let vals = R.slice(1);
      if (!vals.length) return ERRV('');
      if (c === 'append' && !s.multi) return ERRP(a);
      const r = parseVal(sp, vals, d, a); if (r.err !== undefined) return ERRV(r.err, r.ds);
      if (s.ty === 'pw' && r.plain) { const er = pwPolicy(d, x.path, r.v); if (er) return er; o[a] = 'ENC ' + (x.path === 'system admin' ? P.hashPw(r.v) : F.encPsk(r.v)); return ''; }
      if (c === 'append') { const cur = Array.isArray(o[a]) ? o[a] : (o[a] ? String(o[a]).split(' ') : []); o[a] = [...new Set(cur.concat(r.v))]; return ''; }
      if (s.ty === 'ports') { o[a] = r.v; return ''; }
      if (x.path === 'firewall policy' && (a === 'srcaddr' || a === 'dstaddr' || a === 'service') && r.v.length > 1 && (r.v.includes('all') || r.v.includes('ALL'))) { /* FortiOS allows it but warns */ }
      o[a] = r.v; return ''; }
    case 'unselect': { const a = R[0]; const sp = sch.a[a]; if (!sp || !spec(sp).multi) return ERRP(a || ''); if (!Array.isArray(o[a])) return ''; o[a] = o[a].filter(v => !R.slice(1).includes(v)); if (!o[a].length) delete o[a]; return ''; }
    case 'unset': { const a = R[0]; if (!a || !sch.a[a]) return ERRP(a || ''); delete o[a]; return ''; }
    case 'config': { const sub = R[0]; const ss = (sch.sub || {})[sub]; if (!ss || R.length > 1) return ERRP(R[R.length - 1] || '');
      if (ss.t === 'tbl') { const host = o; f.cx.push({ k: 'tbl', sch: ss, sub, path: x.path, arr: () => host[sub] = host[sub] || [], top: false });
        if (ss.fixed) { const a = host[sub] = host[sub] || []; for (const n of ss.fixed) if (!a.find(e => e['@k'] === n)) a.push({ '@k': n }); } }
      else { o[sub] = o[sub] || {}; f.cx.push({ k: 'sgl', sch: ss, sub, path: x.path, obj: o[sub], top: false }); }
      return ''; }
    case 'next': if (x.k !== 'ent') return ERRP('next'); { const er = save(); return er || ''; }
    case 'end': {
      if (x.k === 'ent') { const er = save(); if (er) return er; const t = f.cx[f.cx.length - 1]; if (t && t.k === 'tbl') f.cx.pop(); return ''; }
      if (x.top) { d.fc[x.path] = o; f.cx.pop(); commitTop(d); return ''; }
      f.cx.pop(); return ''; }
    case 'abort': { f.cx.pop(); if (x.k === 'ent') { const t = f.cx[f.cx.length - 1]; if (t && t.k === 'tbl' && t.top) f.cx.pop(); } return ''; }
    case 'rename': case 'edit': case 'delete': case 'move': case 'clone': case 'purge': return ERRP(c);
    default: return ERRP(c);
  }
}
F.encPsk = v => 'SH2' + btoa(String(v).split('').reverse().join('') + '#fgt').replace(/=+$/, '');
F.decPsk = v => { try { const s = String(v || '').replace(/^ENC /, ''); if (!s.startsWith('SH2')) return s; const b64 = s.slice(3); const r = atob(b64 + '='.repeat((4 - b64.length % 4) % 4)); return r.replace(/#fgt$/, '').split('').reverse().join(''); } catch (e) { return ''; } };
function pwPolicy(d, path, pw) {
  const pp = d.fc['system password-policy'] || {}; if (pp.status !== 'enable') return null;
  const to = pp['apply-to'] || ['admin-password']; if (path === 'system admin' && !to.includes('admin-password')) return null; if (path !== 'system admin' && !to.includes('ipsec-preshared-key')) return null;
  const need = (k, re, what) => +pp[k] > 0 && (pw.match(re) || []).length < +pp[k] ? 'Password must contain at least ' + pp[k] + ' ' + what + '.' : null;
  const m = (+pp['minimum-length'] || 8) > pw.length ? 'Password must be at least ' + (pp['minimum-length'] || 8) + ' characters long.' : null;
  const e = m || need('min-upper-case-letter', /[A-Z]/g, 'upper case letter(s)') || need('min-lower-case-letter', /[a-z]/g, 'lower case letter(s)') || need('min-number', /\d/g, 'number(s)') || need('min-non-alphanumeric', /[^A-Za-z0-9]/g, 'non-alphanumeric character(s)');
  return e ? e + '\nCommand fail. Return code -1' : null;
}
F.pwPolicy = pwPolicy;

/* ---------- context help and completion ---------- */
const TOPH = [['config', 'Configure object.'], ['get', 'Get dynamic and system information.'], ['show', 'Show configuration.'], ['diagnose', 'Diagnose facility.'], ['execute', 'Execute static commands.'], ['alias', 'Execute alias commands.'], ['exit', 'Exit the CLI.']];
const TBLH = [['delete', 'Delete an entry.'], ['edit', 'Add new entry/edit existing entry.'], ['end', 'End and save last config.'], ['get', 'Get dynamic and system information.'], ['move', 'Move an entry.'], ['purge', 'Clear all table entries.'], ['rename', 'Rename an entry.'], ['clone', 'Clone an entry.'], ['show', 'Show configuration.']];
const ENTH = [['abort', 'End and discard last config.'], ['append', 'Append value.'], ['config', 'Configure object.'], ['end', 'End and save last config.'], ['get', 'Get dynamic and system information.'], ['next', 'Configure next table entry.'], ['set', 'Modify value.'], ['show', 'Show configuration.'], ['unselect', 'Remove values.'], ['unset', 'Set to default value.']];
const lines = rows => rows.map(([k, v]) => pad(k, 22) + v).join('\n');
// choices for the token at index i of a command (returns [[word, desc]] or a value hint)
function choices(d, f, T, i) {
  const x = f.cx[f.cx.length - 1];
  if (i === 0) { if (!x) return TOPH; if (x.k === 'tbl') return TBLH; return ENTH.filter(([k]) => k !== 'next' || x.k === 'ent').filter(([k]) => k !== 'config' || Object.keys(x.sch.sub || {}).length); }
  const c = T[0];
  if ((c === 'config' && !x) || c === 'show' || (c === 'get' && !x)) {
    const sofar = T.slice(1, i).filter(t => t !== 'full-configuration'); const pre = sofar.join(' ');
    const out = new Map(); if (c === 'show' && i === 1) out.set('full-configuration', 'Show full configuration.');
    if (c === 'get') { const o = F.getChoices ? F.getChoices(sofar) : null; if (o) return o; }
    for (const p of Object.keys(SCH)) { const w = p.split(' '); if (pre && !p.startsWith(pre + ' ')) continue; if (pre === p) continue; const nx = w[sofar.length]; if (!nx) continue; const full = w.slice(0, sofar.length + 1).join(' '); out.set(nx, DESC[full] || DESC[nx] || 'Configure ' + nx + '.'); }
    if (!out.size && pre && SCH[pre] && SCH[pre].t === 'tbl' && c === 'show') return (d.fc[pre] || []).map(e => [String(e['@k']), '']);
    return [...out.entries()]; }
  if (c === 'config' && x) { return i === 1 ? Object.keys(x.sch.sub || {}).map(k => [k, 'Configure ' + k + '.']) : []; }
  if (c === 'diagnose' || c === 'execute' || (c === 'get' && x)) return F.opChoices ? F.opChoices(T.slice(0, i)) : [];
  if (x && x.k === 'tbl' && ['edit', 'delete', 'rename', 'move', 'clone'].includes(c)) { if ((c === 'rename' || c === 'clone') && i === 2) return [['to', '']]; if (c === 'move' && i === 2) return [['before', 'Move before.'], ['after', 'Move after.']];
    const ex = tblArr(x).map(e => [String(e['@k']), '']); return c === 'edit' ? [{ hint: '<' + x.sch.key + '>', desc: x.sch.key === 'id' ? 'Please input an integer value (0 - 4294967295). 0 = next free id.' : 'please input string value' }, ...ex] : ex; }
  if (x && x.k !== 'tbl' && ['set', 'unset', 'append', 'unselect'].includes(c)) {
    if (i === 1) return Object.keys(x.sch.a).filter(a => c !== 'append' && c !== 'unselect' || spec(x.sch.a[a]).multi).map(a => [a, ADESC[a] || DESCA(a)]);
    const sp = x.sch.a[T[1]]; if (!sp) return []; const s = spec(sp);
    if (c === 'unselect') return (x.obj[T[1]] || []).map(v => [v, '']);
    if (s.ty === 'en') return [['enable', 'Enable setting.'], ['disable', 'Disable setting.']];
    if (s.ch) return s.ch.map(v => [v, '']);
    if (s.refs) return [...new Set(refNames(d, s.refs))].map(v => [v, '']);
    if (s.ty === 'tz') return F.TZ.map(v => [v, '']);
    const H = { ip: ['<class_ip>', 'Please input IP address.'], ipmask: ['<class_ip&net_netmask>', 'Please input ip address and netmask.'], int: ['<integer>', 'Please input integer value' + (s.arg ? ' (' + s.arg.replace('-', ' - ') + ').' : '.')], str: ['<string>', 'please input string value'], host: ['<string>', 'please input string value'], pw: ['<password>', 'please input password value'], ports: ['<portrange>', 'dstport_low[-dstport_high:srcport_low-srcport_high]'], portr: ['<port>', 'port_low[-port_high]'], iprange: ['<ip-range>', 'x.x.x.x[-x.x.x.x]'], mrange: ['<ip-range>', 'x.x.x.x[-x.x.x.x]'], mint: ['<integer>', 'Please input integer values.'], mstr: ['<string>', 'please input string value'] }[s.ty] || ['<value>', ''];
    return [{ hint: H[0], desc: H[1] }];
  }
  return [];
}
const DESCA = a => lab(a) + '.';
const lab = k => k.replace(/-/g, ' ').replace(/^\w/, c => c.toUpperCase());
F.help = (S, text) => { const f = F.top(S); const T = tok(text); const end = /\s$/.test(text) || text === ''; const i = end ? T.length : T.length - 1; const part = end ? '' : T[T.length - 1];
  const ch = choices(f.d, f, T, i); const rows = ch.filter(c => Array.isArray(c) ? c[0].startsWith(part) : true).map(c => Array.isArray(c) ? [c[0], c[1]] : [c.hint, c.desc]);
  return rows.length ? lines(rows) : (i === 0 ? '' : '<Enter>'); };
F.complete = (S, text) => { const f = F.top(S); const T = tok(text); const end = /\s$/.test(text) || text === ''; if (end) return null; const i = T.length - 1; const part = T[i];
  const m = choices(f.d, f, T, i).filter(c => Array.isArray(c) && c[0].startsWith(part)).map(c => c[0]); if (!m.length) return null;
  let pre = m[0]; for (const k of m) while (!k.startsWith(pre)) pre = pre.slice(0, -1);
  const base = text.slice(0, text.length - part.length); const q = v => /\s/.test(v) ? '"' + v + '"' : v; return base + (m.length === 1 ? q(m[0]) + ' ' : pre); };
})();
