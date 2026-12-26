/* NetOps Cert Lab: Cisco IOS simulator, part 2 (exec, global configuration and every sub-mode). */
(function () {
'use strict';
const I = window.IOS, def = I.def, { ip2n, n2ip, mlen, wlen, v6p, v6n } = I;
const W = d => d.W;
const bump = d => { if (d.W) d.W.ver = (d.W.ver || 0) + 1; };
const IFS = x => (x.f.ctx || []).map(n => x.d.c.ifs[n]).filter(Boolean);
const BAD = "% Invalid input detected at '^' marker.";
const isSw = d => d.kind === 'switch', isR = d => d.kind === 'router';

/* ---------- exec ---------- */
def('exec', 'enable', x => { const c = x.d.c; if (x.f.mode === 'priv') return ''; const pw = c.enSecret || c.enPw;
  if (!pw) { if (x.S.stack.length > 1) return '% No password set'; x.f.mode = 'priv'; return ''; }
  let tries = 0; const ask = () => { x.S.pending = { prompt: 'Password: ', secret: true, cb: p => { if (p === pw) { x.f.mode = 'priv'; return ''; } if (++tries >= 3) return '% Bad secrets\n'; ask(); return ''; } }; }; ask(); return ''; });
def('exec', 'disable', x => { x.f.mode = 'user'; return ''; });
for (const w of ['exit', 'logout', 'quit']) def('exec', w, x => I.leave(x.S, x.io));
def('exec', 'configure terminal', x => { x.f.mode = 'config'; x.f.ctx = null; return 'Enter configuration commands, one per line.  End with CNTL/Z.'; }, true);
def('exec', 'configure', x => { x.S.pending = { prompt: 'Configuring from terminal, memory, or network [terminal]? ', cb: a => { if (a.trim() && !'terminal'.startsWith(a.trim().toLowerCase())) return BAD + '\n'; x.f.mode = 'config'; return 'Enter configuration commands, one per line.  End with CNTL/Z.\n'; } }; return ''; }, true);
def('exec', 'show <rest>', (x, v) => I.show(x, v[0]));
def('exec', 'ping <w>', (x, v) => I.ping(x, v[0]));
def('exec', 'ping {ip|ipv6} <w>', (x, v) => I.ping(x, v[1]));
def('exec', 'ping <w> source <if>', (x, v) => I.ping(x, v[0], v[1]));
def('exec', 'traceroute <w>', (x, v) => I.trace(x, v[0]));
def('exec', 'ssh -l <w> <w>', (x, v) => I.ssh(x, v[0], v[1]));
def('exec', 'ssh -v 2 -l <w> <w>', (x, v) => I.ssh(x, v[0], v[1]));
def('exec', 'telnet <w>', (x, v) => I.telnet(x, v[0]));
const wr = x => { I.save(x.d); return 'Building configuration...\n[OK]'; };
def('exec', 'write memory', wr, true); def('exec', 'write', wr, true);
def('exec', 'copy running-config startup-config', x => { x.S.pending = { prompt: 'Destination filename [startup-config]? ', cb: () => wr(x) + '\n' }; return ''; }, true);
def('exec', 'copy startup-config running-config', x => { if (!x.d.s) return '%Error opening nvram:/startup-config (No such file or directory)'; const keep = I.clone(x.d.s); Object.assign(x.d.c, keep); bump(x.d); return 'Destination filename [running-config]? \n' + 'xxxx bytes copied in 0.100 secs'; }, true);
def('exec', 'erase startup-config', x => { x.S.pending = { prompt: 'Erasing the nvram filesystem will remove all configuration files! Continue? [confirm]', cb: a => { if (a.trim() && !/^y/i.test(a.trim())) return ''; x.d.s = null; return '[OK]\nErase of nvram: complete\n'; } }; return ''; }, true);
def('exec', 'write erase', x => { x.d.s = null; return 'Erasing the nvram filesystem will remove all configuration files! Continue? [confirm]\n[OK]\nErase of nvram: complete'; }, true);
def('exec', 'reload', x => { const d = x.d; const go = () => { x.S.pending = { prompt: 'Proceed with reload? [confirm]', cb: a => { if (a.trim() && !/^y/i.test(a.trim())) return ''; return I.reload(x) + '\n'; } }; };
  if (JSON.stringify(d.c) !== JSON.stringify(d.s)) { x.S.pending = { prompt: '\nSystem configuration has been modified. Save? [yes/no]: ', cb: a => { if (/^y/i.test(a.trim())) I.save(d); else if (!/^n/i.test(a.trim())) return '% Please answer \'yes\' or \'no\'.\n'; go(); return ''; } }; return ''; }
  go(); return ''; }, true);
def('exec', 'clear ip ospf process', x => { x.S.pending = { prompt: 'Reset ALL OSPF processes? [no]: ', cb: a => { if (/^y/i.test(a.trim())) { x.d.rt.rid = {}; bump(x.d); } return ''; } }; return ''; }, true);
def('exec', 'clear ip nat translation *', x => { x.d.rt.nat = []; return ''; }, true);
def('exec', 'clear arp-cache', x => { x.d.rt.arp = {}; return ''; }, true);
def('exec', 'terminal length <n>', () => ''); def('exec', 'terminal monitor', () => '');
def('exec', 'clock set <rest>', () => '', true);
def('exec', 'debug <rest>', () => '% Debugging is disabled in this lab; use show commands.', true);
def('exec', 'undebug all', () => 'All possible debugging has been turned off', true);

/* ---------- global configuration ---------- */
const cfg = (spec, f) => def('config', spec, f);
cfg('exit', x => { x.f.mode = 'priv'; I.log(x.d, '%SYS-5-CONFIG_I: Configured from console by console'); return ''; });
cfg('hostname <w>', (x, v) => { if (x.neg) { x.d.c.host = isR(x.d) ? 'Router' : 'Switch'; return ''; } if (!/^[A-Za-z][A-Za-z0-9-]{0,62}$/.test(v[0])) return '% Hostname contains one or more illegal characters.'; x.d.c.host = v[0]; return ''; });
cfg('enable secret <w>', (x, v) => { x.d.c.enSecret = x.neg ? null : v[0]; return ''; });
cfg('enable secret 0 <w>', (x, v) => { x.d.c.enSecret = x.neg ? null : v[1]; return ''; });
cfg('enable secret', x => { if (!x.neg) return '% Incomplete command.'; x.d.c.enSecret = null; return ''; });
cfg('enable password <w>', (x, v) => { x.d.c.enPw = x.neg ? null : v[0]; return x.d.c.enSecret && !x.neg ? 'The enable password you have chosen is the same as your enable secret.\nThis is not recommended.  Re-enter the enable password.'.slice(0, 0) : ''; });
cfg('service password-encryption', x => { x.d.c.spe = !x.neg; return ''; });
cfg('banner motd <rest>', (x, v) => { if (x.neg) { x.d.c.banner = null; return ''; } const s = v[0]; const dl = s[0]; const rest = s.slice(1); const end = rest.indexOf(dl);
  if (end >= 0) { x.d.c.banner = rest.slice(0, end); return ''; } const buf = [rest]; const more = () => { x.S.pending = { prompt: '', cb: l => { const k = l.indexOf(dl); if (k >= 0) { buf.push(l.slice(0, k)); x.d.c.banner = buf.join('\n'); return ''; } buf.push(l); more(); return ''; } }; };
  more(); return 'Enter TEXT message.  End with the character \'' + dl + '\'.'; });
cfg('username <w> privilege <n> secret <w>', (x, v) => { if (x.neg) { delete x.d.c.users[v[0]]; return ''; } x.d.c.users[v[0]] = { priv: +v[1], secret: v[2] }; return ''; });
cfg('username <w> secret <w>', (x, v) => { if (x.neg) { delete x.d.c.users[v[0]]; return ''; } x.d.c.users[v[0]] = { priv: null, secret: v[1] }; return ''; });
cfg('username <w> privilege <n> password <w>', (x, v) => { x.d.c.users[v[0]] = { priv: +v[1], pw: v[2] }; return ''; });
cfg('username <w> password <w>', (x, v) => { x.d.c.users[v[0]] = { priv: null, pw: v[1] }; return ''; });
cfg('username <w>', (x, v) => { if (x.neg) { delete x.d.c.users[v[0]]; return ''; } return '% Incomplete command.'; });
const dom = (x, v) => { x.d.c.domain = x.neg ? null : v[0]; return ''; };
cfg('ip domain-name <w>', dom); cfg('ip domain name <w>', dom);
cfg('ip domain-lookup', x => { x.d.c.lookup = !x.neg; return ''; }); cfg('ip domain lookup', x => { x.d.c.lookup = !x.neg; return ''; });
const genKeys = (x, bits) => { const c = x.d.c; if (/^(Router|Switch)$/.test(c.host)) return '% Please define a hostname other than ' + c.host + '.'; if (!c.domain) return '% Please define a domain-name first.';
  bits = +bits; if (!(bits >= 360 && bits <= 4096)) return '% Invalid modulus. Range 360 - 4096'; c.keys = bits; x.d.rt.keys = bits; bump(x.d);
  return 'The name for the keys will be: ' + c.host + '.' + c.domain + '\n\n% The key modulus size is ' + bits + ' bits\n% Generating ' + bits + ' bit RSA keys, keys will be non-exportable...\n[OK] (elapsed time was 1 seconds)\n\n' + I.stamp() + '%SSH-5-ENABLED: SSH 1.99 has been enabled'; };
cfg('crypto key generate rsa', x => { const c = x.d.c; if (/^(Router|Switch)$/.test(c.host) || !c.domain) return genKeys(x, 1024);
  x.S.pending = { prompt: 'The name for the keys will be: ' + c.host + '.' + c.domain + '\nChoose the size of the key modulus in the range of 360 to 4096 for your\n  General Purpose Keys. Choosing a key modulus greater than 512 may take\n  a few minutes.\n\nHow many bits in the modulus [1024]: ', cb: a => genKeys(x, a.trim() || 1024).replace(/^The name[^\n]*\n\n/, '') + '\n' }; return ''; });
cfg('crypto key generate rsa general-keys', x => I.parse('config', 'crypto key generate rsa', true).spec.f(x, []));
cfg('crypto key generate rsa modulus <n>', (x, v) => genKeys(x, v[0]));
cfg('crypto key generate rsa general-keys modulus <n>', (x, v) => genKeys(x, v[0]));
cfg('crypto key zeroize rsa', x => { x.d.c.keys = null; x.d.rt.keys = null; return '% All keys will be removed.\n% All router certs issued using these keys will also be removed.'; });
cfg('ip ssh version {1|2}', (x, v) => { if (x.neg) { x.d.c.sshVer = null; return ''; } if (v[0] === '2' && !(x.d.c.keys >= 768)) return 'Please create RSA keys to enable SSH (and of atleast 768 bits for SSH v2).'; x.d.c.sshVer = v[0]; return ''; });
cfg('ip ssh time-out <n>', () => ''); cfg('ip ssh authentication-retries <n>', () => '');
cfg('ip routing', x => { if (isR(x.d)) return ''; x.d.c.ipRouting = !x.neg; bump(x.d); return ''; });
cfg('ipv6 unicast-routing', x => { x.d.c.v6Routing = !x.neg; bump(x.d); return ''; });
cfg('ip default-gateway <ip>', (x, v) => { x.d.c.defGw = x.neg ? null : v[0]; return ''; });
const addRoute = (x, net, mask, nh, intf, ad) => { const c = x.d.c; if (mlen(mask) < 0) return '%Inconsistent address and mask'; if ((ip2n(net) & I.lmask(mlen(mask))) >>> 0 !== ip2n(net)) return '%Inconsistent address and mask';
  const key = r => !r.vrf && r.net === net && r.mask === mask && (r.nh || null) === (nh || null) && (r.intf || null) === (intf || null);
  c.routes = c.routes.filter(r => !key(r)); if (!x.neg) c.routes.push({ net, mask, nh: nh || null, intf: intf || null, ad: ad ? +ad : null }); bump(x.d); return ''; };
cfg('ip route <ip> <mask> <ip>', (x, v) => addRoute(x, v[0], v[1], v[2]));
cfg('ip route <ip> <mask> <ip> <n>', (x, v) => addRoute(x, v[0], v[1], v[2], null, v[3]));
cfg('ip route <ip> <mask> <if>', (x, v) => x.d.c.ifs[v[2]] || v[2] === 'Null0' ? addRoute(x, v[0], v[1], null, v[2]) : BAD);
cfg('ip route <ip> <mask> <if> <n>', (x, v) => x.d.c.ifs[v[2]] ? addRoute(x, v[0], v[1], null, v[2], v[3]) : BAD);
cfg('ip route <ip> <mask> <if> <ip>', (x, v) => x.d.c.ifs[v[2]] ? addRoute(x, v[0], v[1], v[3], v[2]) : BAD);
cfg('ip route <ip> <mask> <if> <ip> <n>', (x, v) => x.d.c.ifs[v[2]] ? addRoute(x, v[0], v[1], v[3], v[2], v[4]) : BAD);
const addR6 = (x, pfx, nh, intf, ad) => { const p = v6p(pfx); if (!p) return BAD; const c = x.d.c; const norm = I.v6s(p.n & I.v6mask(p.len)) + '/' + p.len; const k = r => r.pfx === norm && (r.nh || null) === (nh || null) && (r.intf || null) === (intf || null);
  c.routes6 = c.routes6.filter(r => !k(r)); if (!x.neg) { if (!c.v6Routing && isR(x.d)) {} c.routes6.push({ pfx: norm, nh: nh ? I.v6s(v6n(nh)) : null, intf: intf || null, ad: ad ? +ad : null }); } bump(x.d); return ''; };
cfg('ipv6 route <v6p> <v6>', (x, v) => addR6(x, v[0], v[1]));
cfg('ipv6 route <v6p> <v6> <n>', (x, v) => addR6(x, v[0], v[1], null, v[2]));
cfg('ipv6 route <v6p> <if>', (x, v) => x.d.c.ifs[v[1]] ? addR6(x, v[0], null, v[1]) : BAD);
cfg('ipv6 route <v6p> <if> <v6>', (x, v) => x.d.c.ifs[v[1]] ? addR6(x, v[0], v[2], v[1]) : BAD);
cfg('ipv6 route <v6p> <if> <v6> <n>', (x, v) => x.d.c.ifs[v[1]] ? addR6(x, v[0], v[2], v[1], v[3]) : BAD);
const enterIf = (x, names, mode) => { const c = x.d.c;
  for (const n of names) if (!c.ifs[n]) {
    const par = I.parent(n);
    if (par && isR(x.d) && c.ifs[par]) { c.ifs[n] = I.newIf(x.d, n); c.ifs[n].shut = false; }
    else if (/^(Loopback|Tunnel)\d+$/.test(n) && (isR(x.d) || x.d.c.ipRouting)) { c.ifs[n] = I.newIf(x.d, n); c.ifs[n].shut = false; I.log(x.d, '%LINEPROTO-5-UPDOWN: Line protocol on Interface ' + n + ', changed state to up'); }
    else if (/^Port-channel\d+$/.test(n) && isSw(x.d)) c.ifs[n] = I.newIf(x.d, n);
    else if (/^Vlan\d+$/.test(n) && isSw(x.d)) { c.ifs[n] = I.newIf(x.d, n); c.ifs[n].shut = false; }
    else return BAD; }
  if (x.neg) { for (const n of names) { if (I.parent(n) || /^(Loopback|Port-channel|Vlan|Tunnel)/.test(n) && n !== 'Vlan1') delete c.ifs[n]; } bump(x.d); return ''; }
  x.f.mode = mode || (names.length > 1 ? 'range' : I.parent(names[0]) ? 'subif' : 'if'); x.f.ctx = names; bump(x.d); return ''; };
I.enterIf = enterIf;
cfg('interface <if>', (x, v) => enterIf(x, [v[0]]));
cfg('interface range <rest>', (x, v) => { const names = [], parts = v[0].split(','); if (parts.length > 5) return BAD;
  for (const part of parts) { const m = part.trim().match(/^([a-zA-Z-]+)\s*((?:\d+\/)*)(\d+)\s*(?:-\s*(?:([a-zA-Z-]+)\s*((?:\d+\/)*))?(\d+))?$/); if (!m) return BAD;
   const a = +m[3], b = m[6] != null ? +m[6] : a; if (b < a) return BAD;
   if (m[4]) { const s0 = I.ifn(m[1] + (m[2] || '') + a), e0 = I.ifn(m[4] + (m[5] || '') + b); if (!s0 || !e0 || s0.replace(/[\d\/.]+$/, '') !== e0.replace(/[\d\/.]+$/, '') || (m[2] || '') !== (m[5] || '')) return BAD; }
   for (let k = a; k <= b; k++) { const n = I.ifn(m[1] + (m[2] || '') + k); if (!n || !x.d.c.ifs[n]) return BAD; if (!names.includes(n)) names.push(n); } }
  return names.length ? enterIf(x, names, 'range') : BAD; });
cfg('router ospf <n>', (x, v) => { const c = x.d.c; if (x.neg) { delete c.ospf[v[0]]; for (const f of Object.values(c.ifs)) if (f.ospf.pid == v[0]) { f.ospf.pid = null; f.ospf.area = null; } bump(x.d); return ''; }
  if (!c.ipRouting) return '% IP routing not enabled'; c.ospf[v[0]] = c.ospf[v[0]] || { rid: null, nets: [], pas: [], nopas: [], pasDef: false, dio: null, ref: null, redis: [] }; x.f.mode = 'router'; x.f.ctx = v[0]; bump(x.d); return ''; });
cfg('ipv6 router ospf <n>', (x, v) => { x.d.c.ospf6[v[0]] = x.d.c.ospf6[v[0]] || { rid: null }; if (x.neg) delete x.d.c.ospf6[v[0]]; else { x.f.mode = 'rv6'; x.f.ctx = v[0]; } bump(x.d); return ''; });
cfg('line con 0', x => { x.f.mode = 'line'; x.f.ctx = 'con'; return ''; });
cfg('line console 0', x => { x.f.mode = 'line'; x.f.ctx = 'con'; return ''; });
cfg('line vty <n> <n>', (x, v) => { if (+v[0] !== 0 || +v[1] > 15) return '% Lab: use line vty 0 4 or line vty 0 15'; x.d.c.lines.vty.last = Math.max(x.d.c.lines.vty.last, +v[1]); x.f.mode = 'line'; x.f.ctx = 'vty'; return ''; });
cfg('vlan <w>', (x, v) => { if (!isSw(x.d)) return BAD; const l = I.vlist(v[0]); if (!l) return '% Invalid VLAN list'; const c = x.d.c;
  if (x.neg) { for (const id of l) { if (id === 1) return '%Default VLAN 1 may not be deleted.'; delete c.vlans[id]; } bump(x.d); return ''; }
  for (const id of l) c.vlans[id] = c.vlans[id] || { name: 'VLAN' + String(id).padStart(4, '0') }; x.f.mode = 'vlan'; x.f.ctx = l; bump(x.d); return ''; });
cfg('spanning-tree mode {pvst|rapid-pvst|mst}', (x, v) => { if (!isSw(x.d)) return BAD; x.d.c.stpMode = x.neg ? 'pvst' : v[0]; bump(x.d); return ''; });
cfg('spanning-tree vlan <w> priority <n>', (x, v) => { if (!isSw(x.d)) return BAD; const l = I.vlist(v[0]); if (!l) return BAD; if (!x.neg && (+v[1] % 4096 || +v[1] > 61440)) return '% Bridge Priority must be in increments of 4096.\n% Allowed values are:\n  0     4096  8192  12288 16384 20480 24576 28672\n  32768 36864 40960 45056 49152 53248 57344 61440'; for (const id of l) { if (x.neg) delete x.d.c.stpPrio[id]; else x.d.c.stpPrio[id] = +v[1]; } bump(x.d); return ''; });
cfg('spanning-tree vlan <w> root {primary|secondary}', (x, v) => { if (!isSw(x.d)) return BAD; const l = I.vlist(v[0]); if (!l) return BAD;
  for (const id of l) { if (x.neg) { delete x.d.c.stpPrio[id]; continue; } if (v[1] === 'secondary') { x.d.c.stpPrio[id] = 28672; continue; } const st = I.state(x.d.W); const root = st.stpRoot[id]; let p = 24576; if (root && root.dev !== x.d.name && root.prio - id <= 24576) p = Math.max(0, Math.floor((root.prio - id - 1) / 4096) * 4096); x.d.c.stpPrio[id] = p; } bump(x.d); return ''; });
cfg('spanning-tree portfast default', x => { x.d.c.pfDefault = !x.neg; bump(x.d); return '%Warning: this command enables portfast by default on all interfaces. You\n should now disable portfast explicitly on switched ports leading to hubs,\n switches and bridges as they may create temporary bridging loops.'; });
cfg('spanning-tree portfast edge default', x => { x.d.c.pfDefault = !x.neg; bump(x.d); return ''; });
cfg('spanning-tree portfast bpduguard default', x => { x.d.c.bgDefault = !x.neg; bump(x.d); return ''; });
cfg('spanning-tree portfast edge bpduguard default', x => { x.d.c.bgDefault = !x.neg; bump(x.d); return ''; });
cfg('ip dhcp excluded-address <ip>', (x, v) => { const c = x.d.c; c.dhcpEx = c.dhcpEx.filter(e => !(e[0] === v[0] && !e[1])); if (!x.neg) c.dhcpEx.push([v[0], null]); bump(x.d); return ''; });
cfg('ip dhcp excluded-address <ip> <ip>', (x, v) => { const c = x.d.c; if (ip2n(v[1]) < ip2n(v[0])) return '% Invalid address range'; c.dhcpEx = c.dhcpEx.filter(e => !(e[0] === v[0] && e[1] === v[1])); if (!x.neg) c.dhcpEx.push([v[0], v[1]]); bump(x.d); return ''; });
cfg('ip dhcp pool <w>', (x, v) => { const c = x.d.c; if (x.neg) { delete c.pools[v[0]]; bump(x.d); return ''; } c.pools[v[0]] = c.pools[v[0]] || { net: null, mask: null, gw: null, dns: null, domain: null }; x.f.mode = 'dhcp'; x.f.ctx = v[0]; return ''; });
cfg('ip nat inside source list <w> interface <if> overload', (x, v) => { const c = x.d.c; c.nat = c.nat.filter(n => n.acl !== v[0]); if (!x.neg) c.nat.push({ acl: v[0], intf: v[1], ovl: true }); bump(x.d); return ''; });
cfg('ip nat inside source list <w> interface <if>', (x, v) => { const c = x.d.c; c.nat = c.nat.filter(n => n.acl !== v[0]); if (!x.neg) c.nat.push({ acl: v[0], intf: v[1], ovl: false }); bump(x.d); return ''; });
cfg('ip nat inside source static <ip> <ip>', (x, v) => { const c = x.d.c; c.natStatic = c.natStatic.filter(s => s[0] !== v[0]); if (!x.neg) c.natStatic.push([v[0], v[1]]); bump(x.d); return ''; });
cfg('access-list <n> <rest>', (x, v) => { const n = +v[0]; if (!((n >= 1 && n <= 99) || (n >= 100 && n <= 199) || (n >= 1300 && n <= 1999) || (n >= 2000 && n <= 2699))) return BAD; const c = x.d.c; const type = n < 100 || n >= 1300 && n < 2000 ? 'std' : 'ext';
  if (x.neg) { delete c.acls[v[0]]; bump(x.d); return ''; } const r = I.aclParse(type, v[1]); if (r.err) return r.err; const a = c.acls[v[0]] = c.acls[v[0]] || { type, rules: [] }; r.seq = (a.rules.length ? a.rules[a.rules.length - 1].seq : 0) + 10; a.rules.push(r); bump(x.d); return ''; });
cfg('access-list <n>', (x, v) => { if (!x.neg) return '% Incomplete command.'; delete x.d.c.acls[v[0]]; bump(x.d); return ''; });
cfg('ip access-list {standard|extended} <w>', (x, v) => { const c = x.d.c; const type = v[0] === 'standard' ? 'std' : 'ext'; if (x.neg) { delete c.acls[v[1]]; bump(x.d); return ''; }
  if (c.acls[v[1]] && c.acls[v[1]].type !== type) return '% Access-list type conflicts with prior definition'; c.acls[v[1]] = c.acls[v[1]] || { type, rules: [] }; x.f.mode = type; x.f.ctx = v[1]; return ''; });
cfg('ntp server <ip>', (x, v) => { const c = x.d.c; c.ntp = c.ntp.filter(n => n !== v[0]); if (!x.neg) c.ntp.push(v[0]); bump(x.d); return ''; });
cfg('logging host <ip>', (x, v) => { const c = x.d.c; c.logHosts = c.logHosts.filter(n => n !== v[0]); if (!x.neg) c.logHosts.push(v[0]); return ''; });
cfg('logging <ip>', (x, v) => { const c = x.d.c; c.logHosts = c.logHosts.filter(n => n !== v[0]); if (!x.neg) c.logHosts.push(v[0]); return ''; });
cfg('logging trap {debugging|informational|notifications|warnings|errors}', () => '');
cfg('cdp run', x => { x.d.c.cdp = !x.neg; bump(x.d); return ''; });
cfg('lldp run', x => { x.d.c.lldp = !x.neg; bump(x.d); return ''; });
cfg('clock timezone <w> <n>', () => '');
cfg('no ip http server', () => '');

/* ---------- interface ---------- */
for (const m of ['if', 'subif', 'range']) {
  const ic = (spec, f) => def(m, spec, f);
  ic('exit', x => { x.f.mode = 'config'; x.f.ctx = null; return ''; });
  ic('interface <if>', (x, v) => enterIf(x, [v[0]]));
  ic('description <rest>', (x, v) => { IFS(x).forEach(f => f.desc = x.neg ? '' : v[0]); return ''; });
  ic('shutdown', x => { IFS(x).forEach(f => f.shut = !x.neg); bump(x.d); return ''; });
  ic('ip address <ip> <mask>', (x, v) => { const d = x.d; if (x.f.ctx.some(n => isSw(d) && !/^Vlan|^Loopback/.test(n) && d.c.ifs[n].sw)) return BAD;
    if (x.neg) { IFS(x).forEach(f => { f.ip = null; f.sec = []; f.dhcp = false; }); bump(d); return ''; }
    const len = mlen(v[1]); if (len < 0) return 'Bad mask 0x' + (ip2n(v[1]) >>> 0).toString(16).toUpperCase() + ' for address ' + v[0];
    if (len < 31 && ((ip2n(v[0]) & ~I.lmask(len)) >>> 0 === 0 || ((ip2n(v[0]) | ~I.lmask(len)) >>> 0) === ip2n(v[0]) >>> 0) && len < 32) return 'Bad mask /' + len + ' for address ' + v[0];
    for (const [n, f] of Object.entries(d.c.ifs)) if (f.ip && !x.f.ctx.includes(n) && (I.inNet(v[0], f.ip[0], Math.min(len, mlen(f.ip[1]))))) return '% ' + n.replace(/\d.*$/, '') + n.match(/\d.*$/)[0] + ' overlaps with ' + n;
    IFS(x).forEach(f => { f.ip = [v[0], v[1]]; f.dhcp = false; }); bump(d); return ''; });
  ic('ip address <ip> <mask> secondary', (x, v) => { IFS(x).forEach(f => { f.sec = f.sec.filter(s => s[0] !== v[0]); if (!x.neg) f.sec.push([v[0], v[1]]); }); bump(x.d); return ''; });
  ic('ip address dhcp', x => { IFS(x).forEach(f => { f.dhcp = !x.neg; if (!x.neg) f.ip = null; }); bump(x.d); return ''; });
  ic('ip address', x => { if (!x.neg) return '% Incomplete command.'; IFS(x).forEach(f => { f.ip = null; f.sec = []; f.dhcp = false; }); bump(x.d); return ''; });
  ic('ipv6 address <v6p>', (x, v) => { const p = v6p(v[0]); const s = I.v6s(p.n) + '/' + p.len; IFS(x).forEach(f => { f.v6 = f.v6.filter(a => a.toUpperCase() !== s.toUpperCase()); if (!x.neg) f.v6.push(s); }); bump(x.d); return ''; });
  ic('ipv6 address <v6> link-local', (x, v) => { IFS(x).forEach(f => { f.v6 = f.v6.filter(a => !/link-local/.test(a)); if (!x.neg) f.v6.push(I.v6s(v6n(v[0])) + ' link-local'); }); bump(x.d); return ''; });
  ic('ipv6 address <v6p> eui-64', (x, v) => { const p = v6p(v[0]); IFS(x).forEach(f => { const s = I.v6s(p.n) + '/' + p.len + ' eui-64'; f.v6 = f.v6.filter(a => a !== s); if (!x.neg) f.v6.push(s); }); bump(x.d); return ''; });
  ic('ipv6 enable', x => { IFS(x).forEach(f => f.v6en = !x.neg); bump(x.d); return ''; });
  ic('ipv6 ospf <n> area <n>', (x, v) => { IFS(x).forEach(f => f.ospf6 = x.neg ? null : { pid: +v[0], area: +v[1] }); bump(x.d); return ''; });
  ic('encapsulation dot1q <n>', (x, v) => { if (!x.f.ctx.every(I.parent)) return BAD; IFS(x).forEach(f => { f.enc = x.neg ? null : +v[0]; f.native = false; }); bump(x.d); return ''; });
  ic('encapsulation dot1q <n> native', (x, v) => { if (!x.f.ctx.every(I.parent)) return BAD; IFS(x).forEach(f => { f.enc = x.neg ? null : +v[0]; f.native = !x.neg; }); bump(x.d); return ''; });
  const swOnly = (x, fn) => { if (!isSw(x.d) || IFS(x).some(f => !f.sw)) return BAD; IFS(x).forEach(fn); bump(x.d); syncPo(x); return ''; };
  ic('switchport mode {access|trunk}', (x, v) => swOnly(x, f => f.sw.mode = x.neg ? 'auto' : v[0]));
  ic('switchport mode dynamic {auto|desirable}', (x, v) => swOnly(x, f => f.sw.mode = x.neg ? 'auto' : v[0]));
  ic('switchport access vlan <n>', (x, v) => { const id = +v[0]; if (!x.neg && (id < 1 || id > 4094)) return BAD; let msg = ''; if (!x.neg && !x.d.c.vlans[id]) { x.d.c.vlans[id] = { name: 'VLAN' + String(id).padStart(4, '0') }; msg = '% Access VLAN does not exist. Creating vlan ' + id; } return swOnly(x, f => f.sw.access = x.neg ? 1 : id) || msg; });
  ic('switchport trunk native vlan <n>', (x, v) => swOnly(x, f => f.sw.native = x.neg ? 1 : +v[0]));
  ic('switchport trunk encapsulation dot1q', x => swOnly(x, () => {}));
  ic('switchport trunk allowed vlan <w>', (x, v) => { const s = v[0].toLowerCase(); if (s === 'all') return swOnly(x, f => f.sw.allowed = 'all'); if (s === 'none') return swOnly(x, f => f.sw.allowed = []); const l = I.vlist(v[0]); if (!l) return BAD; return swOnly(x, f => f.sw.allowed = x.neg ? 'all' : l); });
  ic('switchport trunk allowed vlan {add|remove|except} <w>', (x, v) => { const l = I.vlist(v[1]); if (!l) return BAD; const all = Array.from({ length: 4094 }, (_, i) => i + 1);
    return swOnly(x, f => { const cur = f.sw.allowed === 'all' ? all : f.sw.allowed; if (v[0] === 'add') f.sw.allowed = [...new Set([...cur, ...l])].sort((a, b) => a - b); else if (v[0] === 'remove') f.sw.allowed = cur.filter(y => !l.includes(y)); else f.sw.allowed = all.filter(y => !l.includes(y)); if (f.sw.allowed.length === 4094) f.sw.allowed = 'all'; }); });
  ic('switchport nonegotiate', x => swOnly(x, f => f.sw.nonego = !x.neg));
  ic('switchport voice vlan <n>', (x, v) => swOnly(x, f => f.sw.voice = x.neg ? null : +v[0]));
  ic('switchport', x => { if (!isSw(x.d)) return BAD; if (x.neg) { if (!x.d.c.ipRouting && false) return ''; IFS(x).forEach(f => { f.sw = null; }); } else IFS(x).forEach(f => { f.sw = f.sw || { mode: 'auto', access: 1, native: 1, allowed: 'all', nonego: false, voice: null }; }); bump(x.d); return ''; });
  ic('switchport port-security', x => swOnly(x, f => { if (x.neg) { f.ps = null; return; } if (f.sw.mode !== 'access' && f.sw.mode !== 'trunk') throw { msg: 'Command rejected: ' + x.f.ctx[0] + ' is a dynamic port.' }; f.ps = f.ps || { max: 1, viol: 'shutdown', sticky: false, macs: [] }; }));
  ic('switchport port-security maximum <n>', (x, v) => swOnly(x, f => { f.ps = f.ps || { max: 1, viol: 'shutdown', sticky: false, macs: [], off: true }; f.ps.max = x.neg ? 1 : +v[0]; }));
  ic('switchport port-security violation {protect|restrict|shutdown}', (x, v) => swOnly(x, f => { f.ps = f.ps || { max: 1, viol: 'shutdown', sticky: false, macs: [], off: true }; f.ps.viol = x.neg ? 'shutdown' : v[0]; }));
  ic('switchport port-security mac-address sticky', x => swOnly(x, f => { f.ps = f.ps || { max: 1, viol: 'shutdown', sticky: false, macs: [], off: true }; f.ps.sticky = !x.neg; }));
  ic('switchport port-security mac-address <w>', (x, v) => swOnly(x, f => { f.ps = f.ps || { max: 1, viol: 'shutdown', sticky: false, macs: [], off: true }; f.ps.macs = f.ps.macs.filter(m => m !== v[0].toLowerCase()); if (!x.neg) f.ps.macs.push(v[0].toLowerCase()); }));
  ic('spanning-tree portfast', x => { if (!isSw(x.d)) return BAD; IFS(x).forEach(f => f.pf = !x.neg); bump(x.d); return x.neg ? '' : '%Warning: portfast should only be enabled on ports connected to a single\n host. Connecting hubs, concentrators, switches, bridges, etc... to this\n interface  when portfast is enabled, can cause temporary bridging loops.\n Use with CAUTION\n'; });
  ic('spanning-tree portfast edge', x => { if (!isSw(x.d)) return BAD; IFS(x).forEach(f => f.pf = !x.neg); bump(x.d); return ''; });
  ic('spanning-tree portfast trunk', x => { if (!isSw(x.d)) return BAD; IFS(x).forEach(f => f.pf = !x.neg); bump(x.d); return ''; });
  ic('spanning-tree bpduguard {enable|disable}', (x, v) => { if (!isSw(x.d)) return BAD; IFS(x).forEach(f => f.bg = !x.neg && v[0] === 'enable'); bump(x.d); return ''; });
  ic('channel-group <n> mode {active|passive|on|desirable|auto}', (x, v) => { if (!isSw(x.d)) return BAD; const c = x.d.c; const po = 'Port-channel' + v[0]; let msg = '';
    if (x.neg) { IFS(x).forEach(f => f.ch = null); bump(x.d); return ''; }
    const other = Object.values(c.ifs).find(f => f.ch && f.ch.grp === +v[0]); if (other && (['active', 'passive'].includes(other.ch.mode) !== ['active', 'passive'].includes(v[1]) || (other.ch.mode === 'on') !== (v[1] === 'on'))) return 'Command rejected (Port-channel' + v[0] + ', ' + x.f.ctx[0] + '): Invalid etherchnl mode of the interface';
    if (!c.ifs[po]) { c.ifs[po] = I.newIf(x.d, po); c.ifs[po].sw = I.clone(IFS(x)[0].sw); msg = 'Creating a port-channel interface Port-channel ' + v[0]; }
    IFS(x).forEach(f => { f.ch = { grp: +v[0], mode: v[1] }; f.sw = I.clone(c.ifs[po].sw); }); bump(x.d); return msg; });
  ic('ip ospf <n> area <n>', (x, v) => { if (!x.d.c.ospf[v[0]] && !x.neg) x.d.c.ospf[v[0]] = { rid: null, nets: [], pas: [], nopas: [], pasDef: false, dio: null, ref: null, redis: [] }; IFS(x).forEach(f => { f.ospf.pid = x.neg ? null : +v[0]; f.ospf.area = x.neg ? null : +v[1]; }); bump(x.d); return ''; });
  ic('ip ospf network {point-to-point|broadcast}', (x, v) => { IFS(x).forEach(f => f.ospf.net = x.neg ? null : v[0]); bump(x.d); return ''; });
  ic('ip ospf priority <n>', (x, v) => { if (+v[0] > 255) return BAD; IFS(x).forEach(f => f.ospf.prio = x.neg ? null : +v[0]); bump(x.d); return ''; });
  ic('ip ospf cost <n>', (x, v) => { IFS(x).forEach(f => f.ospf.cost = x.neg ? null : +v[0]); bump(x.d); return ''; });
  ic('ip ospf hello-interval <n>', (x, v) => { IFS(x).forEach(f => f.ospf.hello = x.neg ? null : +v[0]); bump(x.d); return ''; });
  ic('ip ospf dead-interval <n>', (x, v) => { IFS(x).forEach(f => f.ospf.dead = x.neg ? null : +v[0]); bump(x.d); return ''; });
  ic('ip nat {inside|outside}', (x, v) => { IFS(x).forEach(f => f.nat = x.neg ? null : v[0]); bump(x.d); return ''; });
  ic('ip access-group <w> {in|out}', (x, v) => { IFS(x).forEach(f => f.acl[v[1]] = x.neg ? null : v[0]); bump(x.d); return ''; });
  ic('ip helper-address <ip>', (x, v) => { IFS(x).forEach(f => { f.helper = f.helper.filter(h => h !== v[0]); if (!x.neg) f.helper.push(v[0]); }); bump(x.d); return ''; });
  ic('standby version {1|2}', () => '');
  ic('standby <n> ip <ip>', (x, v) => { IFS(x).forEach(f => { f.hsrp[v[0]] = f.hsrp[v[0]] || {}; f.hsrp[v[0]].ip = x.neg ? null : v[1]; }); bump(x.d); return ''; });
  ic('standby <n> priority <n>', (x, v) => { IFS(x).forEach(f => { f.hsrp[v[0]] = f.hsrp[v[0]] || {}; f.hsrp[v[0]].prio = x.neg ? null : +v[1]; }); bump(x.d); return ''; });
  ic('standby <n> preempt', (x, v) => { IFS(x).forEach(f => { f.hsrp[v[0]] = f.hsrp[v[0]] || {}; f.hsrp[v[0]].pre = !x.neg; }); bump(x.d); return ''; });
  ic('cdp enable', x => { IFS(x).forEach(f => f.cdp = !x.neg); bump(x.d); return ''; });
  ic('lldp {transmit|receive}', () => '');
  ic('bandwidth <n>', (x, v) => { IFS(x).forEach(f => f.bw = x.neg ? null : +v[0]); bump(x.d); return ''; });
  ic('speed {10|100|1000|auto}', (x, v) => { IFS(x).forEach(f => f.speed = v[0]); return ''; });
  ic('duplex {full|half|auto}', (x, v) => { IFS(x).forEach(f => f.duplex = v[0]); return ''; });
  ic('negotiation auto', () => '');
}
// settings on a Port-channel go to its member ports, as on a real switch
function syncPo(x) { const c = x.d.c; for (const n of x.f.ctx || []) { const m = n.match(/^Port-channel(\d+)$/); if (!m) continue; for (const f of Object.values(c.ifs)) if (f.ch && f.ch.grp === +m[1]) f.sw = I.clone(c.ifs[n].sw); } }

/* ---------- router ospf ---------- */
const rc = (spec, f) => def('router', spec, f);
const O = x => x.d.c.ospf[x.f.ctx];
rc('exit', x => { x.f.mode = 'config'; x.f.ctx = null; return ''; });
rc('router-id <ip>', (x, v) => { const o = O(x); o.rid = x.neg ? null : v[0]; bump(x.d); const act = x.d.rt.rid[x.f.ctx]; return act && act !== v[0] && !x.neg ? '% OSPF: Reload or use "clear ip ospf process" command, for this to take effect' : ''; });
rc('network <ip> <wild> area <n>', (x, v) => { const o = O(x); if (wlen(v[1]) < 0 && !x.neg) { /* IOS accepts discontiguous wildcards; the lab keeps to contiguous ones */ return '% Lab: use a contiguous wildcard mask such as 0.0.0.255'; }
  o.nets = o.nets.filter(n => !(n[0] === v[0] && n[1] === v[1])); if (!x.neg) o.nets.push([v[0], v[1], +v[2]]); bump(x.d); return ''; });
rc('passive-interface <if>', (x, v) => { const o = O(x); if (o.pasDef) { o.nopas = o.nopas.filter(n => n !== v[0]); if (x.neg) o.nopas.push(v[0]); } else { o.pas = o.pas.filter(n => n !== v[0]); if (!x.neg) o.pas.push(v[0]); } bump(x.d); return ''; });
rc('passive-interface default', x => { const o = O(x); o.pasDef = !x.neg; o.pas = []; o.nopas = []; bump(x.d); return ''; });
rc('default-information originate', x => { O(x).dio = x.neg ? null : 'yes'; bump(x.d); return ''; });
rc('default-information originate always', x => { O(x).dio = x.neg ? null : 'always'; bump(x.d); return ''; });
rc('auto-cost reference-bandwidth <n>', (x, v) => { O(x).ref = x.neg ? null : +v[0]; bump(x.d); return '% OSPF: Reference bandwidth is changed.\n        Please ensure reference bandwidth is consistent across all routers.'; });
rc('redistribute {static|connected}', (x, v) => { const o = O(x); o.redis = (o.redis || []).filter(r => r !== v[0]); if (!x.neg) o.redis.push(v[0]); bump(x.d); return ''; });
rc('redistribute {static|connected} subnets', (x, v) => { const o = O(x); o.redis = (o.redis || []).filter(r => r !== v[0]); if (!x.neg) o.redis.push(v[0]); bump(x.d); return ''; });
rc('log-adjacency-changes', () => '');
def('rv6', 'exit', x => { x.f.mode = 'config'; x.f.ctx = null; return ''; });
def('rv6', 'router-id <ip>', (x, v) => { x.d.c.ospf6[x.f.ctx].rid = x.neg ? null : v[0]; bump(x.d); return ''; });

/* ---------- line ---------- */
const lc = (spec, f) => def('line', spec, f);
const LN = x => x.d.c.lines[x.f.ctx];
lc('exit', x => { x.f.mode = 'config'; x.f.ctx = null; return ''; });
lc('password <w>', (x, v) => { LN(x).pw = x.neg ? null : v[0]; return ''; });
lc('password 0 <w>', (x, v) => { LN(x).pw = x.neg ? null : v[1]; return ''; });
lc('login', x => { const l = LN(x); l.login = !x.neg; l.local = false; return !x.neg && !l.pw ? '% Login disabled on line ' + (x.f.ctx === 'con' ? 0 : 2) + ', until \'password\' is set' : ''; });
lc('login local', x => { const l = LN(x); l.local = !x.neg; if (!x.neg) l.login = true; return ''; });
lc('transport input {ssh|telnet|all|none}', (x, v) => { if (x.f.ctx !== 'vty') return BAD; LN(x).transport = x.neg ? 'all' : v[0]; return ''; });
lc('transport input ssh telnet', x => { LN(x).transport = 'ssh telnet'; return ''; }); lc('transport input telnet ssh', x => { LN(x).transport = 'telnet ssh'; return ''; });
lc('access-class <w> in', (x, v) => { if (x.f.ctx !== 'vty') return BAD; LN(x).acl = x.neg ? null : v[0]; bump(x.d); return ''; });
lc('logging synchronous', x => { LN(x).sync = !x.neg; return ''; });
lc('exec-timeout <n> <n>', () => ''); lc('exec-timeout <n>', () => ''); lc('history size <n>', () => '');
lc('line vty <n> <n>', (x, v) => { x.f.ctx = 'vty'; return ''; }); lc('line con 0', x => { x.f.ctx = 'con'; return ''; });

/* ---------- vlan ---------- */
def('vlan', 'exit', x => { x.f.mode = 'config'; x.f.ctx = null; return ''; });
def('vlan', 'name <w>', (x, v) => { for (const id of x.f.ctx) x.d.c.vlans[id].name = x.neg ? 'VLAN' + String(id).padStart(4, '0') : v[0]; return ''; });
def('vlan', 'vlan <w>', (x, v) => I.parse('config', 'vlan ' + v[0], true).spec.f(x, v));

/* ---------- dhcp pool ---------- */
const dc = (spec, f) => def('dhcp', spec, f);
const PL = x => x.d.c.pools[x.f.ctx];
dc('exit', x => { x.f.mode = 'config'; x.f.ctx = null; return ''; });
dc('network <ip> <mask>', (x, v) => { if (mlen(v[1]) < 0) return '% Invalid mask'; PL(x).net = x.neg ? null : v[0]; PL(x).mask = x.neg ? null : v[1]; bump(x.d); return ''; });
dc('network <ip> <w>', (x, v) => { const m = v[1].match(/^\/(\d+)$/); if (!m) return BAD; PL(x).net = v[0]; PL(x).mask = n2ip(I.lmask(+m[1])); bump(x.d); return ''; });
dc('default-router <ip>', (x, v) => { PL(x).gw = x.neg ? null : v[0]; bump(x.d); return ''; });
dc('dns-server <rest>', (x, v) => { const l = v[0].split(/\s+/); if (l.some(a => ip2n(a) == null)) return BAD; PL(x).dns = x.neg ? null : l; return ''; });
dc('domain-name <w>', (x, v) => { PL(x).domain = x.neg ? null : v[0]; return ''; });
dc('lease <rest>', () => '');

/* ---------- named ACLs ---------- */
for (const t of ['std', 'ext']) {
  def(t, 'exit', x => { x.f.mode = 'config'; x.f.ctx = null; return ''; });
  const add = (x, seq, body) => { const a = x.d.c.acls[x.f.ctx]; if (x.neg && seq != null && !body) { a.rules = a.rules.filter(r => r.seq !== +seq); bump(x.d); return ''; }
    const r = I.aclParse(t, body); if (r.err) return r.err; if (x.neg) { a.rules = a.rules.filter(q => I.aclLine(q) !== I.aclLine(r)); bump(x.d); return ''; }
    r.seq = seq != null ? +seq : (a.rules.length ? a.rules[a.rules.length - 1].seq : 0) + 10; if (a.rules.some(q => q.seq === r.seq)) return '% Duplicate sequence number'; a.rules.push(r); a.rules.sort((p, q) => p.seq - q.seq); bump(x.d); return ''; };
  def(t, '{permit|deny} <rest>', (x, v) => add(x, null, v[0] + ' ' + v[1]));
  def(t, '<n> {permit|deny} <rest>', (x, v) => add(x, v[0], v[1] + ' ' + v[2]));
  def(t, 'remark <rest>', (x, v) => { const a = x.d.c.acls[x.f.ctx]; a.rules.push({ remark: v[0], seq: (a.rules.length ? a.rules[a.rules.length - 1].seq : 0) + 10 }); return ''; });
  def(t, '<n>', (x, v) => x.neg ? add(x, v[0], null) : '% Incomplete command.');
}
const PORTS = { www: 80, http: 80, https: 443, telnet: 23, ssh: 22, ftp: 21, 'ftp-data': 20, smtp: 25, domain: 53, tftp: 69, snmp: 161, ntp: 123, bootps: 67, bootpc: 68, pop3: 110, syslog: 514 };
I.PORTS = PORTS;
// "permit 10.1.1.0 0.0.0.255", "deny tcp host 1.1.1.1 any eq 80 log"
I.aclParse = (type, s) => {
  const t = String(s).trim().split(/\s+/); let i = 0; const r = { act: t[i++] }; if (!/^(permit|deny)$/.test(r.act)) return { err: BAD };
  const addr = () => { if (t[i] === 'any') { i++; return 'any'; } if (t[i] === 'host') { i++; if (ip2n(t[i]) == null) throw 0; return 'host ' + t[i++]; } if (ip2n(t[i]) == null) throw 0; const a = t[i++];
    if (t[i] && ip2n(t[i]) != null) { const w = t[i++]; if (w === '0.0.0.0') return 'host ' + a; return a + ' ' + w; } if (type === 'std') return 'host ' + a; throw 0; };
  const port = () => { if (/^(eq|neq|gt|lt)$/.test(t[i])) { const op = t[i++]; const p = t[i++]; if (!p) throw 0; return op + ' ' + p; } if (t[i] === 'range') { i++; const a = t[i++], b = t[i++]; if (!b) throw 0; return 'range ' + a + ' ' + b; } return null; };
  try {
    if (type === 'std') { r.src = addr(); r.dst = null; }
    else { r.proto = t[i++]; if (!/^(ip|tcp|udp|icmp|ospf|esp|gre|ahp|eigrp)$/.test(r.proto || '')) return { err: BAD }; r.src = addr(); if (/tcp|udp/.test(r.proto)) r.sport = port(); r.dst = addr(); if (/tcp|udp/.test(r.proto)) r.dport = port(); if (r.proto === 'icmp' && t[i] && /^(echo|echo-reply|unreachable|time-exceeded)$/.test(t[i])) r.dport = t[i++]; if (t[i] === 'established') { r.est = true; i++; } }
    if (t[i] === 'log') { r.log = true; i++; } if (i < t.length) return { err: BAD };
  } catch (e) { return { err: BAD }; }
  return r;
};
// first matching entry decides; an ACL that does not exist permits everything (as in IOS)
I.aclCheck = (d, name, p) => { const a = d.c.acls[name]; if (!a) return { ok: true }; const am = (spec, ip) => spec === 'any' || (spec.startsWith('host ') ? spec.slice(5) === ip : (() => { const [n, w] = spec.split(' '); const m = ~ip2n(w) >>> 0; return ((ip2n(ip) & m) >>> 0) === ((ip2n(n) & m) >>> 0); })());
  const pm = (spec, port) => { if (!spec) return true; const [op, a, b] = spec.split(' '); const v = q => PORTS[q] != null ? PORTS[q] : +q; if (port == null) return false; if (op === 'eq') return port === v(a); if (op === 'neq') return port !== v(a); if (op === 'gt') return port > v(a); if (op === 'lt') return port < v(a); return port >= v(a) && port <= v(b); };
  for (const r of a.rules) { if (r.remark != null) continue; if (!am(r.src, p.src)) continue;
    if (a.type === 'ext') { if (r.proto !== 'ip' && r.proto !== p.proto) continue; if (!am(r.dst, p.dst)) continue; if (r.proto !== 'icmp' && (!pm(r.sport, p.sport) || !pm(r.dport, p.dport))) continue; if (r.proto === 'icmp' && r.dport && r.dport !== (p.icmp || 'echo')) continue; if (r.est && !p.reply) continue; }
    r.hits = (r.hits || 0) + 1; return { ok: r.act === 'permit', rule: r }; }
  return { ok: false, implicit: true }; };
})();
