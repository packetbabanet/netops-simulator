/* NetOps Cert Lab: FortiOS 7.4 style web GUI for the FortiGate simulator.
   Every change made in the GUI is turned into FortiOS CLI commands and run through the same CLI engine (fgt1.js),
   so the GUI and the console share one configuration and the same validation. */
(function () {
'use strict';
const P = window.PAN, F = window.FGT; if (!P || !F || !F.SCH) return;
const SCH = F.SCH, spec = F.spec, clone = F.clone;
const h = (tag, attrs, ...kids) => { const e = document.createElement(tag);
  if (attrs) for (const [k, v] of Object.entries(attrs)) { if (v == null || v === false) continue; if (k === 'class') e.className = v; else if (k === 'text') e.textContent = v; else if (k.startsWith('on')) e.addEventListener(k.slice(2), v); else e.setAttribute(k, v === true ? '' : v); }
  for (const k of kids.flat()) if (k != null && k !== false) e.append(k.nodeType ? k : String(k)); return e; };
const UP = { ip: 'IP', dns: 'DNS', ntp: 'NTP', mtu: 'MTU', tcp: 'TCP', udp: 'UDP', icmp: 'ICMP', ssl: 'SSL', ssh: 'SSH', nat: 'NAT', dhcp: 'DHCP', av: 'AV', ips: 'IPS', utm: 'UTM', vip: 'VIP', ike: 'IKE', dpd: 'DPD', pfs: 'PFS', psksecret: 'Pre-shared Key', dhgrp: 'Diffie-Hellman Groups', vlanid: 'VLAN ID', ippool: 'IP Pool', dst: 'Destination', src: 'Source', srcintf: 'Incoming Interface', dstintf: 'Outgoing Interface', srcaddr: 'Source', dstaddr: 'Destination', extip: 'External IP Address/Range', mappedip: 'Map to IPv4 Address/Range', extintf: 'Interface', extport: 'External Service Port', mappedport: 'Map to Port', allowaccess: 'Administrative Access', accprofile: 'Administrator Profile', logtraffic: 'Log Allowed Traffic', 'remote-gw': 'Remote Gateway', 'ike-version': 'IKE Version', phase1name: 'Phase 1', 'src-subnet': 'Local Address', 'dst-subnet': 'Remote Address', fqdn: 'FQDN', url: 'URL', id: 'ID', sla: 'SLA', cn: 'CN', poolname: 'IP Pool Name', caname: 'CA Certificate', 'av-scan': 'Antivirus Scan', 'block-botnet': 'Redirect botnet C&C requests to Block Portal', 'urlfilter-table': 'URL Filter Table', 'sdwan-zone': 'SD-WAN Zone', 'priority-members': 'Interface Preference', 'health-check': 'Performance SLA', trusthost1: 'Trusted Host 1', trusthost2: 'Trusted Host 2', trusthost3: 'Trusted Host 3' };
const lab = k => UP[k] || String(k).split('-').map(w => UP[w] || (w.charAt(0).toUpperCase() + w.slice(1))).join(' ');

/* ---------- navigation ---------- */
const NAV = [
  ['Dashboard', [['Status', 'dash'], ['Routing Monitor', 'op:get router info routing-table all'], ['IPsec Monitor', 'op:diagnose vpn tunnel list'], ['SD-WAN Monitor', 'op:diagnose sys sdwan health-check'], ['Sessions', 'op:diagnose sys session list']]],
  ['Network', [['Interfaces', 'system interface'], ['DNS', 'system dns'], ['SD-WAN', 'system sdwan'], ['Static Routes', 'router static'], ['DHCP Servers', 'system dhcp server'], ['Zones', 'system zone']]],
  ['Policy & Objects', [['Firewall Policy', 'firewall policy'], ['Addresses', 'firewall address'], ['Address Groups', 'firewall addrgrp'], ['Services', 'firewall service custom'], ['Service Groups', 'firewall service group'], ['Schedules', 'firewall schedule recurring'], ['Virtual IPs', 'firewall vip'], ['IP Pools', 'firewall ippool'], ['DoS Policy', 'firewall DoS-policy']]],
  ['Security Profiles', [['AntiVirus', 'antivirus profile'], ['Web Filter', 'webfilter profile'], ['URL Filter Lists', 'webfilter urlfilter'], ['DNS Filter', 'dnsfilter profile'], ['Application Control', 'application list'], ['Intrusion Prevention', 'ips sensor'], ['SSL/SSH Inspection', 'firewall ssl-ssh-profile']]],
  ['VPN', [['IPsec Tunnels (Phase 1)', 'vpn ipsec phase1-interface'], ['IPsec Phase 2', 'vpn ipsec phase2-interface']]],
  ['System', [['Administrators', 'system admin'], ['Admin Profiles', 'system accprofile'], ['Settings', 'system global'], ['Password Policy', 'system password-policy'], ['NTP', 'system ntp'], ['Certificates', 'vpn certificate local']]],
  ['Log & Report', [['Forward Traffic', 'log:traffic'], ['Security Events', 'log:threat'], ['Web Filter Log', 'log:url'], ['System Events', 'log:system'], ['Log Settings', 'system:log']]]
];
const COLS = {
  'system interface': ['@k', 'type', 'ip', 'allowaccess', 'role', 'status'], 'router static': ['@k', 'dst', 'gateway', 'device', 'sdwan-zone', 'distance', 'priority', 'status'],
  'firewall policy': ['@k', 'name', 'srcintf', 'dstintf', 'srcaddr', 'dstaddr', 'schedule', 'service', 'action', 'nat', 'utm-status', 'logtraffic', 'status'],
  'firewall address': ['@k', 'type', 'subnet', 'fqdn', 'comment'], 'firewall addrgrp': ['@k', 'member'], 'firewall service custom': ['@k', 'protocol', 'tcp-portrange', 'udp-portrange', 'category'], 'firewall service group': ['@k', 'member'],
  'firewall vip': ['@k', 'extintf', 'extip', 'mappedip', 'portforward', 'extport', 'mappedport'], 'firewall ippool': ['@k', 'type', 'startip', 'endip'], 'firewall DoS-policy': ['@k', 'name', 'interface', 'srcaddr', 'dstaddr', 'service', 'status'],
  'vpn ipsec phase1-interface': ['@k', 'interface', 'remote-gw', 'ike-version', 'proposal', 'dhgrp'], 'vpn ipsec phase2-interface': ['@k', 'phase1name', 'src-subnet', 'dst-subnet', 'proposal', 'pfs'],
  'system admin': ['@k', 'accprofile', 'trusthost1', 'two-factor'], 'system dhcp server': ['@k', 'interface', 'default-gateway', 'netmask', 'dns-server1', 'status'], 'webfilter urlfilter': ['@k', 'name', 'comment'],
  'vpn certificate local': ['@k', 'cn', 'ca'] };
const ROLE = { lan: 'LAN', wan: 'WAN', dmz: 'DMZ', undefined: 'Undefined' };
// the firewall policy page as FortiOS 7.4 lays it out: main settings, then option sections
const PROF = ['av-profile', 'webfilter-profile', 'dnsfilter-profile', 'application-list', 'ips-sensor', 'ssl-ssh-profile'];
const PSEC = [[null, ['name', 'srcintf', 'dstintf', 'srcaddr', 'dstaddr', 'schedule', 'service', 'action', 'inspection-mode']], ['Firewall / Network Options', ['nat', 'ippool', 'poolname', 'fixedport']],
  ['Security Profiles', PROF], ['Logging Options', ['logtraffic', 'logtraffic-start']], [null, ['comments', 'status']]];
const PLAB = { srcintf: 'Incoming Interface', dstintf: 'Outgoing Interface', status: 'Enable this policy', comments: 'Comments', ippool: 'IP Pool Configuration', poolname: 'IP Pool', fixedport: 'Preserve Source Port', 'av-profile': 'AntiVirus', 'webfilter-profile': 'Web Filter', 'dnsfilter-profile': 'DNS Filter', 'application-list': 'Application Control', 'ips-sensor': 'IPS', 'ssl-ssh-profile': 'SSL Inspection', 'logtraffic-start': 'Generate Logs when Session Starts', logtraffic: 'Log Allowed Traffic' };
const LISTH = { 'firewall policy': { srcintf: 'From', dstintf: 'To', srcaddr: 'Source', dstaddr: 'Destination', 'utm-status': 'Security Profiles', logtraffic: 'Log' } };
function policyForm(d, sch, o) { const used = new Set(PSEC.flatMap(x => x[1]).concat(['utm-status', 'profile-type']));
  const rest = Object.keys(sch.a).filter(k => !used.has(k));
  return PSEC.concat(rest.length ? [['Advanced', rest]] : []).map(([t, ks]) => { const f = form(d, 'firewall policy', sch, o, ks, true, PLAB); return t ? h('div', { class: 'fg-sec' }, h('div', { class: 'fg-sh' }, t), f) : f; }); }
const FIELDS = { 'system interface': ['type', 'interface', 'vlanid', 'role', 'mode', 'ip', 'allowaccess', 'alias', 'description', 'status', 'mtu'],
  'firewall policy': ['name', 'srcintf', 'dstintf', 'srcaddr', 'dstaddr', 'schedule', 'service', 'action', 'nat', 'ippool', 'poolname', 'utm-status', 'inspection-mode', 'ssl-ssh-profile', 'av-profile', 'webfilter-profile', 'dnsfilter-profile', 'application-list', 'ips-sensor', 'logtraffic', 'logtraffic-start', 'comments', 'status'] };

/* ---------- small widgets ---------- */
const SEG = { accept: '✔ ACCEPT', deny: '⊘ DENY', ipsec: '🔒 IPsec', flow: 'Flow-based', proxy: 'Proxy-based', single: 'Single', group: 'Group', static: 'Static', dhcp: 'DHCP', manual: 'Manual', lan: 'LAN', wan: 'WAN', dmz: 'DMZ', undefined: 'Undefined' };
const catOpts = () => Object.entries(F.WFCAT).map(([k, v]) => [k, k + ' – ' + v[0]]);
const SPECIAL = { 'webfilter profile/ftgd-wf/filters.category': 'wfcat', 'firewall ssl-ssh-profile/ssl-exempt.fortiguard-category': 'wfcat', 'dnsfilter profile/ftgd-dns/filters.category': 'wfcat', 'application list/entries.category': 'appcat', 'application list/entries.application': 'appid' };
function valToStr(sp, v) { if (v == null) return ''; return Array.isArray(v) ? v.join(' ') : String(v); }
function widget(d, path, k, sp, val, onSet) {
  const s = spec(sp); const sk = SPECIAL[path + '.' + k];
  if (sk === 'wfcat') { const sel = h('select', { onchange: e => onSet(e.target.value || undefined) }, h('option', { value: '' }, '—'), catOpts().map(([v, t]) => h('option', { value: v, selected: String(val) === v }, t))); return sel; }
  if (sk === 'appcat' || sk === 'appid') { const src = sk === 'appcat' ? Object.entries(F.APPCAT).map(([v, x]) => [v, x[0]]) : Object.entries(F.APPID).map(([v, x]) => [v, x[0]]); const cur = new Set((Array.isArray(val) ? val : val ? [val] : []).map(String));
    return h('div', { class: 'fg-chk' }, src.map(([v, t]) => h('label', null, h('input', { type: 'checkbox', checked: cur.has(v), onchange: e => { e.target.checked ? cur.add(v) : cur.delete(v); onSet(cur.size ? [...cur] : undefined); } }), ' ' + t))); }
  if (s.ty === 'en') { const on = (val === undefined ? s.def : val) === 'enable'; return h('label', { class: 'fg-tog' }, h('input', { type: 'checkbox', checked: on, onchange: e => onSet(e.target.checked ? 'enable' : 'disable') }), h('span', null, '')); }
  if (s.ty === 'e' && s.ch.length <= 3) { let cur = val === undefined ? s.def : val; const box = h('div', { class: 'fg-seg' });
    const draw = () => box.replaceChildren(...s.ch.map(c => h('button', { type: 'button', class: (c === cur ? 'on ' : '') + 'v-' + c, onclick: () => { cur = c; onSet(c); draw(); } }, SEG[c] || c.charAt(0).toUpperCase() + c.slice(1)))); draw(); return box; }
  if (s.ty === 'e') return h('select', { onchange: e => onSet(e.target.value) }, s.ch.map(c => h('option', { value: c, selected: (val === undefined ? s.def : val) === c }, c)));
  if (s.ty === 'm') { const cur = new Set(Array.isArray(val) ? val : val ? String(val).split(' ') : (s.def ? s.def.split(' ') : [])); return h('div', { class: 'fg-chk' }, s.ch.map(c => h('label', null, h('input', { type: 'checkbox', checked: cur.has(c), onchange: e => { e.target.checked ? cur.add(c) : cur.delete(c); onSet(cur.size ? s.ch.filter(x => cur.has(x)) : undefined); } }), ' ' + c))); }
  if (s.ty === 'ref') { const names = F.refNames(d, s.refs); return h('select', { onchange: e => onSet(e.target.value || undefined) }, h('option', { value: '' }, '—'), names.map(n => h('option', { value: n, selected: (val === undefined ? s.def : val) === n }, n))); }
  if (s.ty === 'mref') { const names = F.refNames(d, s.refs); const cur = (Array.isArray(val) ? val : val ? [val] : []).slice(); const box = h('div', { class: 'fg-mem' });
    const draw = () => { box.replaceChildren(...cur.map((n, i) => h('span', { class: 'fg-chip' }, n, h('button', { type: 'button', title: 'remove', onclick: () => { cur.splice(i, 1); onSet(cur.length ? cur.slice() : undefined); draw(); } }, '×'))),
      h('select', { class: 'fg-add', onchange: e => { const v = e.target.value; if (v && !cur.includes(v)) { cur.push(v); onSet(cur.slice()); draw(); } } }, h('option', { value: '' }, '+'), names.filter(n => !cur.includes(n)).map(n => h('option', { value: n }, n)))); };
    draw(); return box; }
  if (s.ty === 'pw') return h('input', { type: 'password', placeholder: val ? '•••••• (unchanged)' : '', autocomplete: 'new-password', oninput: e => onSet(e.target.value ? { plain: e.target.value } : val) });
  const ph = s.ty === 'ipmask' ? 'a.b.c.d/len or a.b.c.d m.m.m.m' : s.ty === 'ip' ? 'a.b.c.d' : s.def || '';
  return h('input', { type: 'text', value: valToStr(sp, val), placeholder: ph, oninput: e => { const t = e.target.value.trim(); onSet(t === '' ? undefined : s.multi ? t.split(/\s+/) : t); } });
}

/* ---------- CLI generation ---------- */
// values typed in the GUI must stay one CLI token: control characters and quotes never reach the CLI engine
const clean = x => String(x).replace(/[\x00-\x1f\x7f]/g, ' ').trim();
const qv = x => { const v = clean(x); return /^[A-Za-z0-9._:\/*-]+$/.test(v) ? v : '"' + v.replace(/["\\]/g, '') + '"'; };
function setLine(sp, k, v) { const s = spec(sp);
  if (s.ty === 'pw') return v && v.plain ? 'set ' + k + ' ' + qv(v.plain) : null;
  if (s.ty === 'ipmask' || s.ty === 'iprange') return 'set ' + k + ' ' + clean(v).replace(/[^0-9A-Fa-f.:\/ -]/g, '');
  if (Array.isArray(v)) return 'set ' + k + ' ' + v.map(qv).join(' ');
  return 'set ' + k + ' ' + qv(v); }
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
function diffNode(sch, a, b, out) {
  for (const [k, sp] of Object.entries(sch.a)) { const x = (a || {})[k], y = (b || {})[k]; if (same(x, y) && !(y && y.plain)) continue; if (y === undefined) { out.push('unset ' + k); continue; } const l = setLine(sp, k, y); if (l) out.push(l); }
  for (const [k, ss] of Object.entries(sch.sub || {})) { const x = (a || {})[k], y = (b || {})[k]; if (same(x, y)) continue;
    if (ss.t === 'sgl') { const inner = []; diffNode(ss, x || {}, y || {}, inner); if (inner.length) out.push('config ' + k, ...inner, 'end'); }
    else { const inner = []; const xa = x || [], ya = y || []; for (const e of xa) if (!ya.some(z => String(z['@k']) === String(e['@k']))) inner.push('delete ' + qv(e['@k']));
      for (const e of ya) { const old = xa.find(z => String(z['@k']) === String(e['@k'])); if (old && same(old, e)) continue; const body = []; diffNode(ss, old || {}, e, body); inner.push('edit ' + qv(e['@k']), ...body, 'next'); }
      if (inner.length) out.push('config ' + k, ...inner, 'end'); } }
  return out; }
F.guiLines = (path, oldE, newE) => { const sch = SCH[path]; if (sch.t === 'sgl') { const b = diffNode(sch, oldE || {}, newE, []); return b.length ? ['config ' + path, ...b, 'end'] : []; }
  const b = diffNode(sch, oldE || {}, newE, []); return ['config ' + path, 'edit ' + qv(newE['@k']), ...b, 'next', 'end']; };
// runs CLI lines; on any error the configuration is restored and the error returned
F.cfgApply = (d, lines) => { const bak = clone(d.fc); const S = F.session(d);
  for (const l of lines) { const o = String(F.run(S, l) || ''); if (/Command fail|parse error|MUST be set|entry not found|Invalid/i.test(o)) { d.fc = bak; F.apply(d); return o.trim() + '\n  (' + l + ')'; } }
  if (S.stack.length > 1 || F.top(S).cx.length) { d.fc = bak; F.apply(d); return 'the configuration block was not closed'; }
  return null; };

/* ---------- modal ---------- */
let host = null;
function modal(title, body, buttons, wide) {
  const bg = h('div', { class: 'fg-modal-bg' }); const err = h('pre', { class: 'fg-err' }); const close = () => bg.remove();
  const bar = h('div', { class: 'fg-mbtn' }, err, buttons.map(([t, fn, pri]) => h('button', { type: 'button', class: pri ? 'pri' : '', onclick: () => { const r = fn(close); if (typeof r === 'string') err.textContent = r; } }, t)));
  const m = h('div', { class: 'fg-modal' + (wide ? ' wide' : '') }, h('div', { class: 'fg-mt' }, title, h('button', { type: 'button', class: 'fg-mx', onclick: close }, '✕')), h('div', { class: 'fg-mb' }, body), bar);
  bg.append(m); (host || document.body).append(bg); const f = m.querySelector('input,select'); if (f) setTimeout(() => f.focus(), 0); return { close, err }; }

/* ---------- generic form for a schema node ---------- */
function form(d, path, sch, obj, keys, noSub, labs) {
  const rows = []; const ks = keys ? keys.filter(k => sch.a[k]) : Object.keys(sch.a);
  for (const k of ks) { const sp = sch.a[k]; rows.push(h('div', { class: 'fg-row' }, h('label', null, (labs && labs[k]) || lab(k)), widget(d, path, k, sp, obj[k], v => { if (v === undefined) delete obj[k]; else obj[k] = v; }))); }
  for (const [k, ss] of Object.entries(noSub ? {} : sch.sub || {})) { const sub = path + '/' + k;
    if (ss.t === 'sgl') { obj[k] = obj[k] || {}; rows.push(h('fieldset', { class: 'fg-fs' }, h('legend', null, lab(k)), form(d, sub, ss, obj[k]))); }
    else rows.push(h('fieldset', { class: 'fg-fs' }, h('legend', null, lab(k)), subTable(d, sub, ss, obj, k))); }
  return h('div', { class: 'fg-form' }, rows); }
function subTable(d, path, ss, parent, k) {
  const box = h('div'); const draw = () => { const arr = parent[k] || []; const cols = Object.keys(ss.a).slice(0, 5);
    box.replaceChildren(h('table', { class: 'fg-t' }, h('tr', null, h('th', null, ss.key === 'id' ? 'ID' : 'Name'), cols.map(c => h('th', null, lab(c))), h('th', null, '')),
      arr.map((e, i) => h('tr', null, h('td', null, String(e['@k'])), cols.map(c => h('td', null, valToStr(ss.a[c], e[c]))), h('td', null, h('button', { type: 'button', onclick: () => edit(e, i) }, 'Edit'), ' ', h('button', { type: 'button', onclick: () => { arr.splice(i, 1); if (!arr.length) delete parent[k]; draw(); } }, 'Delete'))))),
      h('button', { type: 'button', class: 'fg-small', onclick: () => edit(null, -1) }, '+ Create New')); };
  const edit = (e, i) => { const arr = parent[k] = parent[k] || []; const fixed = ss.fixed; const o = e ? clone(e) : { '@k': ss.key === 'id' ? String(arr.reduce((m, x) => Math.max(m, +x['@k'] || 0), 0) + 1) : '' };
    const keyIn = ss.key === 'id' ? h('input', { type: 'text', value: o['@k'], disabled: !!e }) : fixed ? h('select', { disabled: !!e }, fixed.map(f => h('option', { value: f, selected: o['@k'] === f }, f))) : h('input', { type: 'text', value: o['@k'], disabled: !!e });
    modal((e ? 'Edit ' : 'New ') + lab(path.split('/').pop()), [h('div', { class: 'fg-row' }, h('label', null, ss.key === 'id' ? 'ID' : 'Name'), keyIn), form(d, path, ss, o)], [['OK', close => { o['@k'] = e ? e['@k'] : keyIn.value.trim(); if (!o['@k']) return 'a name is required'; if (!e && arr.some(x => String(x['@k']) === o['@k'])) return o['@k'] + ' already exists'; if (e) arr[i] = o; else arr.push(o); draw(); close(); }, true], ['Cancel', close => close()]]); };
  draw(); return box; }

/* ---------- pages ---------- */
function opPage(d, cmd) { const S = F.session(d); return h('div', { class: 'fg-page' }, h('div', { class: 'fg-bar' }, h('span', { class: 'fg-cli' }, '# ' + cmd)), h('pre', { class: 'fg-pre' }, F.op(S, F.top(S), d, cmd) || '(empty)')); }
function dash(d) { const S = F.session(d); const st = F.op(S, F.top(S), d, 'get system status'); const ifs = (d.fc['system interface'] || []).filter(e => e['@k'] !== 'mgmt');
  const pick = k => ((new RegExp('^' + k + ': (.*)$', 'm').exec(st) || [])[1] || '');
  const ps = P.state(d.W || P._W);
  const card = (t, ...b) => h('div', { class: 'fg-card' }, h('div', { class: 'fg-ct' }, t), ...b);
  return h('div', { class: 'fg-page fg-dash' },
    card('System Information', h('table', { class: 'fg-kv' }, [['Hostname', F.hostname(d)], ['Serial Number', pick('Serial-Number')], ['Firmware', 'v7.4.4 build2662 (GA)'], ['Mode', 'NAT'], ['System Time', new Date().toLocaleString()], ['Uptime', '00:03:12:' + String(10 + (d.rt.boots || 0)).slice(-2)]].map(([a, b]) => h('tr', null, h('th', null, a), h('td', null, b))))),
    card('Licenses', h('div', { class: 'fg-lic' }, ['FortiCare Support', 'Firmware & General Updates', 'Intrusion Prevention', 'Antivirus', 'Web Filtering'].map(x => h('div', null, h('i', { class: 'ok' }, '●'), ' ' + x)))),
    card('Network Interfaces', h('div', { class: 'fg-ports' }, ifs.filter(e => e.type === 'physical').map(e => { const pn = (d.ifm || {}).fw ? d.ifm.fw[e['@k']] : null; const up = pn && ps.ifs[pn] && ps.ifs[pn].up;
      return h('div', { class: 'fg-port ' + (up ? 'up' : 'dn'), title: e['@k'] + ' ' + (e.ip || '') }, h('b', null, e['@k'].replace('port', '')), h('small', null, e['@k'])); }))),
    card('Sessions', h('div', { class: 'fg-big' }, String(d.rt.sess.length))),
    card('Security Events', h('div', { class: 'fg-big' }, String(d.rt.logs.threat.length))),
    card('Forward Traffic Logs', h('div', { class: 'fg-big' }, String(d.rt.logs.traffic.length)))); }
function logPage(d, kind, draw) { const st = logPage.f = logPage.f || {}; const L = (d.rt.logs[kind] || []).slice().reverse(); const f = st[kind] || '';
  const COL = { traffic: [['Date/Time', 'when'], ['Source', 'src'], ['Destination', 'dst'], ['Dst Port', 'dport'], ['Application', 'app'], ['Result', x => x.action === 'allow' ? '✓ Accept' : '✗ Deny'], ['Policy ID', x => (/^p(\d+)/.exec(x.rule || '') || [0, '0 (implicit deny)'])[1]], ['NAT', 'natsrc'], ['Bytes', 'bytes']],
    threat: [['Date/Time', 'when'], ['Type', 'type'], ['Threat', 'name'], ['Severity', 'sev'], ['Source', 'src'], ['Destination', 'dst'], ['Action', x => /allow|alert/.test(x.action) ? 'detected' : 'blocked'], ['Policy ID', x => (/^p(\d+)/.exec(x.rule || '') || [0, ''])[1]]],
    url: [['Date/Time', 'when'], ['Source', 'src'], ['URL', 'url'], ['Category', 'cat'], ['Action', x => /block/.test(x.action) ? 'blocked' : 'passthrough']], system: [['Date/Time', 'when'], ['Level', 'sev'], ['Message', 'msg']] }[kind];
  const val = (x, c) => typeof c[1] === 'function' ? c[1](x) : x[c[1]] == null ? '' : String(x[c[1]]);
  const rows = L.filter(x => !f || COL.some(c => val(x, c).toLowerCase().includes(f.toLowerCase()))).slice(0, 200);
  return h('div', { class: 'fg-page' }, h('div', { class: 'fg-bar' }, h('input', { type: 'search', placeholder: 'Search', value: f, onchange: e => { st[kind] = e.target.value; draw(); } }), h('button', { type: 'button', onclick: draw }, '⟳ Refresh'), h('span', { class: 'fg-cnt' }, rows.length + ' / ' + L.length)),
    h('table', { class: 'fg-t' }, h('tr', null, COL.map(c => h('th', null, c[0]))), rows.map(x => h('tr', null, COL.map(c => h('td', null, val(x, c))))))); }
function sglPage(d, paths, refresh, toast) { const objs = paths.map(p => clone(d.fc[p] || {}));
  return h('div', { class: 'fg-page' }, paths.map((p, i) => h('fieldset', { class: 'fg-fs big' }, h('legend', null, F.DESC[p] || p), form(d, p, SCH[p], objs[i]))),
    h('div', { class: 'fg-bar' }, h('button', { type: 'button', class: 'pri', onclick: () => { const lines = [].concat(...paths.map((p, i) => F.guiLines(p, d.fc[p] || {}, objs[i]))); if (!lines.length) return toast('No changes'); const e = F.cfgApply(d, lines); if (e) return toast(e, true); toast('Configuration saved'); refresh(); } }, 'Apply'))); }
function listPage(d, path, refresh, toast) { const sch = SCH[path]; const arr = d.fc[path] || []; const cols = COLS[path] || ['@k'].concat(Object.keys(sch.a).slice(0, 5)); let sel = null; const ro = !!sch.ro;
  const del = e => modal('Confirm', h('p', null, 'Are you sure you want to delete ' + e['@k'] + '?'), [['OK', close => { const err = F.cfgApply(d, ['config ' + path, 'delete ' + qv(e['@k']), 'end']); if (err) return err; close(); toast('Deleted ' + e['@k']); refresh(); }, true], ['Cancel', close => close()]]);
  const mv = (e, dir) => { const i = arr.indexOf(e); const o = arr[i + dir]; if (!o) return; const err = F.cfgApply(d, ['config ' + path, 'move ' + qv(e['@k']) + ' ' + (dir < 0 ? 'before' : 'after') + ' ' + qv(o['@k']), 'end']); if (err) toast(err, true); else refresh(); };
  const open = (e, cloneOf) => { const o = e ? clone(e) : cloneOf ? Object.assign(clone(cloneOf), { '@k': '' }) : {}; if (!e && sch.key === 'id') o['@k'] = String(arr.reduce((m, x) => Math.max(m, +x['@k'] || 0), 0) + 1);
    if (!e && path === 'system interface') Object.assign(o, { type: 'vlan', vdom: 'root' }); if (!e && path === 'firewall policy') Object.assign(o, { srcaddr: ['all'], dstaddr: ['all'], service: ['ALL'], schedule: 'always', action: 'accept' });
    const keyIn = h('input', { type: 'text', value: o['@k'] || '', disabled: !!e || sch.key === 'id' });
    const body = [h('div', { class: 'fg-row' }, h('label', null, sch.key === 'id' ? 'ID' : 'Name'), keyIn), path === 'firewall policy' ? h('div', null, policyForm(d, sch, o)) : form(d, path, sch, o, FIELDS[path] ? FIELDS[path].concat(Object.keys(sch.a).filter(k => !FIELDS[path].includes(k))) : null)];
    modal((e ? 'Edit ' : 'New ') + (NAVNAME[path] || path), body, [['OK', close => { o['@k'] = e ? e['@k'] : keyIn.value.trim(); if (!o['@k']) return 'Name is required';
      if (!e && arr.some(x => String(x['@k']) === o['@k'])) return 'An entry named ' + o['@k'] + ' already exists';
      if (path === 'firewall policy') { const anyP = PROF.some(k => o[k] && !(k === 'ssl-ssh-profile' && o[k] === 'no-inspection')); if (anyP) o['utm-status'] = 'enable'; else if (o['utm-status'] === 'enable') o['utm-status'] = 'disable'; }
      const err = F.cfgApply(d, F.guiLines(path, e, o)); if (err) return err; close(); toast((e ? 'Saved ' : 'Created ') + o['@k']); refresh(); }, true], ['Cancel', close => close()]], true); };
  const fmt = (e, c) => { if (c === '@k') return String(e['@k']); const sp = sch.a[c]; let v = e[c]; if (v === undefined && sp) v = spec(sp).def; if (c === 'ip' && v) { const m = F.ipm(v); return m ? m.cidr : v; } if (c === 'role') return ROLE[v] || v || ''; if (v === undefined) return ''; return Array.isArray(v) ? v.join(', ') : String(v); };
  const isRo = e => ro || F.isRo(e) || (path === 'system interface' && (e.type === 'physical'));
  const LH = LISTH[path] || {}; const pol = path === 'firewall policy';
  const cell = (e, c) => { if (pol) { if (c === 'action') { const v = e.action || 'deny'; return h('span', { class: 'fg-act v-' + v }, SEG[v] || v); }
      if (c === 'nat') return e.nat === 'enable' ? h('span', { class: 'fg-ok' }, '✔ NAT') : 'Disabled';
      if (c === 'utm-status') { const ps = PROF.map(k => e[k]).filter(v => v && v !== 'no-inspection'); return e['utm-status'] === 'enable' && ps.length ? ps.join(', ') : 'no-inspection'; }
      if (c === 'logtraffic') return ({ all: 'All', utm: 'UTM', disable: 'Disabled' })[e.logtraffic || 'utm'] || e.logtraffic; }
    return fmt(e, c); };
  const tbl = h('table', { class: 'fg-t sel' }, h('tr', null, cols.map(c => h('th', null, c === '@k' ? (sch.key === 'id' ? 'ID' : 'Name') : LH[c] || lab(c)))),
    arr.map(e => { const tr = h('tr', { class: (e.status === 'disable' ? 'off ' : '') + (F.isRo(e) ? 'ro' : ''), onclick: () => { sel = e; tbl.querySelectorAll('tr.on').forEach(x => x.classList.remove('on')); tr.classList.add('on'); }, ondblclick: () => { if (!ro) open(e); } }, cols.map(c => h('td', null, cell(e, c)))); return tr; }),
    pol ? h('tr', { class: 'fg-impl', title: 'Implicit deny: traffic that matches no policy is dropped' }, cols.map(c => h('td', null, ({ '@k': '0', name: 'Implicit Deny', srcintf: 'any', dstintf: 'any', srcaddr: 'all', dstaddr: 'all', schedule: 'always', service: 'ALL', action: h('span', { class: 'fg-act v-deny' }, '⊘ DENY'), logtraffic: 'Disabled' })[c] || ''))) : null);
  const need = fn => () => { if (!sel) return toast('Select an entry first', true); fn(sel); };
  return h('div', { class: 'fg-page' }, h('div', { class: 'fg-bar' }, ro ? null : [h('button', { type: 'button', class: 'pri', onclick: () => open(null) }, '+ Create New'), h('button', { type: 'button', onclick: need(e => open(e)) }, '✎ Edit'), h('button', { type: 'button', onclick: need(e => open(null, e)) }, '⧉ Clone'), h('button', { type: 'button', onclick: need(e => isRo(e) && path !== 'system interface' ? toast('This entry is read-only', true) : del(e)) }, '🗑 Delete')],
    sch.order ? [h('button', { type: 'button', onclick: need(e => mv(e, -1)) }, '▲'), h('button', { type: 'button', onclick: need(e => mv(e, 1)) }, '▼')] : null, h('span', { class: 'fg-cnt' }, arr.length + ' entries')), tbl); }
const NAVNAME = {}; for (const [, items] of NAV) for (const [n, p] of items) NAVNAME[p] = n;

/* ---------- main ---------- */
F.gui = (el, d, onChange) => {
  host = el; const st = el._fg = el._fg || { page: 'dash', open: { Dashboard: true, Network: true, 'Policy & Objects': true } };
  let msg = null;
  const toast = (t, bad) => { msg = { t, bad }; draw(); };
  const refresh = () => { onChange && onChange(); draw(); };
  const draw = () => { let page;
    try { const p = st.page; if (p === 'dash') page = dash(d); else if (p.startsWith('op:')) page = opPage(d, p.slice(3)); else if (p.startsWith('log:')) page = logPage(d, p.slice(4), draw);
      else if (p === 'system:log') page = sglPage(d, ['log syslogd setting', 'log syslogd filter'], refresh, toast); else if (SCH[p] && SCH[p].t === 'sgl') page = sglPage(d, [p], refresh, toast); else page = listPage(d, p, refresh, toast); }
    catch (e) { page = h('pre', { class: 'fg-pre' }, 'GUI error: ' + e.message); }
    const nav = h('div', { class: 'fg-nav' }, h('div', { class: 'fg-dev' }, h('b', null, F.hostname(d)), h('small', null, 'FortiGate-VM64 v7.4.4')),
      NAV.map(([g, items]) => h('div', { class: 'fg-grp' + (st.open[g] ? ' open' : '') }, h('div', { class: 'fg-gh', onclick: () => { st.open[g] = !st.open[g]; draw(); } }, g, h('span', null, st.open[g] ? '▾' : '▸')),
        st.open[g] ? items.map(([n, p]) => h('div', { class: 'fg-it' + (st.page === p ? ' on' : ''), onclick: () => { st.page = p; msg = null; draw(); } }, n)) : null)));
    const head = h('div', { class: 'fg-head' }, h('span', { class: 'fg-logo' }, 'F', h('i', null, 'ORTINET')), h('span', { class: 'fg-title' }, NAVNAME[st.page] || (st.page === 'dash' ? 'Status' : st.page)), h('span', { class: 'fg-user' }, 'admin ▾'));
    const main = h('div', { class: 'fg-main' }, head, msg ? h('pre', { class: 'fg-toast' + (msg.bad ? ' bad' : '') }, msg.t) : null, page);
    const root = h('div', { class: 'fgui' }, nav, main); const old = el.querySelector('.fgui'); if (old) old.replaceWith(root); else el.append(root); };
  draw(); return { draw };
};
F.guiCss = `
.fgui{display:flex;height:100%;font:13px/1.35 "Segoe UI",Roboto,Arial,sans-serif;color:#24323d;background:#eef1f3}
.fgui button,.fg-modal button{border-radius:2px;border:1px solid #b9c3cb;background:#fff;color:#24323d;padding:4px 10px;cursor:pointer;font:inherit}
.fgui button.pri,.fg-modal button.pri{background:#3e8e6e;border-color:#337a5e;color:#fff}
.fg-nav{width:215px;flex:none;background:#1f2b33;color:#c9d3da;overflow:auto}
.fg-dev{padding:12px;border-bottom:1px solid #33434e;display:flex;flex-direction:column}.fg-dev b{color:#fff}.fg-dev small{color:#8aa0ae}
.fg-gh{padding:8px 12px;font-weight:600;cursor:pointer;display:flex;justify-content:space-between;color:#e3e9ee}.fg-gh:hover{background:#2a3843}
.fg-it{padding:5px 12px 5px 26px;cursor:pointer;color:#b4c2cc}.fg-it:hover{background:#2a3843}.fg-it.on{background:#3e8e6e;color:#fff}
.fg-main{flex:1;display:flex;flex-direction:column;min-width:0}
.fg-head{display:flex;align-items:center;gap:14px;background:#2c3a44;color:#fff;padding:6px 12px}.fg-logo{font-weight:800;letter-spacing:1px;color:#ee3124}.fg-logo i{font-style:normal;color:#fff;font-weight:600}.fg-title{font-weight:600;flex:1}.fg-user{color:#c9d3da}
.fg-page{flex:1;overflow:auto;padding:10px 12px}
.fg-bar{display:flex;gap:6px;align-items:center;margin-bottom:8px;flex-wrap:wrap}.fg-cnt{margin-left:auto;color:#6b7c88}.fg-cli{font-family:Consolas,monospace;color:#3e8e6e}
.fg-t{border-collapse:collapse;width:100%;background:#fff}.fg-t th{background:#e3e8ec;text-align:left;padding:5px 7px;border:1px solid #d3dbe0;font-weight:600;white-space:nowrap}.fg-t td{padding:4px 7px;border:1px solid #e3e8ec;vertical-align:top}
.fg-t.sel tr:hover td{background:#f1f7f4}.fg-t tr.on td{background:#d5ece1}.fg-t tr.off td{color:#9aa7b0}.fg-t tr.ro td:first-child::after{content:" 🔒";font-size:10px}
.fg-pre{background:#0f171c;color:#d7e3ea;padding:10px;font:12px/1.35 Consolas,monospace;white-space:pre-wrap;margin:0;border-radius:3px}
.fg-toast{margin:8px 12px 0;padding:6px 10px;background:#e1f3ea;border:1px solid #9fd1b8;white-space:pre-wrap;font:12px Consolas,monospace}.fg-toast.bad{background:#fdecea;border-color:#f1aaa3;color:#8a1f15}
.fg-dash{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:10px;align-content:start}
.fg-card{background:#fff;border:1px solid #d3dbe0;border-radius:3px;padding:8px 10px}.fg-ct{font-weight:600;margin-bottom:6px;color:#2c3a44}
.fg-kv th{text-align:left;color:#6b7c88;font-weight:400;padding:2px 10px 2px 0}.fg-big{font-size:30px;font-weight:300;color:#3e8e6e}.fg-lic .ok{color:#3e8e6e;font-style:normal}
.fg-ports{display:flex;gap:4px;flex-wrap:wrap}.fg-port{width:44px;height:40px;border-radius:3px;display:flex;flex-direction:column;align-items:center;justify-content:center;color:#fff}.fg-port.up{background:#3e8e6e}.fg-port.dn{background:#8a98a2}.fg-port small{font-size:9px}
.fg-modal-bg{position:absolute;inset:0;background:rgba(15,23,28,.45);display:flex;align-items:flex-start;justify-content:center;z-index:50;overflow:auto;padding:24px 8px}
.fg-modal{background:#fff;min-width:420px;max-width:640px;width:100%;border-radius:3px;box-shadow:0 8px 30px rgba(0,0,0,.35);color:#24323d;font:13px "Segoe UI",Roboto,Arial,sans-serif}.fg-modal.wide{max-width:780px}
.fg-mt{background:#2c3a44;color:#fff;padding:8px 12px;font-weight:600;display:flex;justify-content:space-between}.fg-modal .fg-mx{background:none;border:0;color:#fff;padding:0 4px}
.fg-mb{padding:10px 14px;max-height:62vh;overflow:auto}.fg-mbtn{display:flex;gap:6px;justify-content:flex-end;align-items:flex-start;padding:8px 12px;border-top:1px solid #e3e8ec}
.fg-err{flex:1;color:#b3261e;margin:0;white-space:pre-wrap;font:12px Consolas,monospace}
.fg-row{display:grid;grid-template-columns:190px 1fr;gap:8px;align-items:center;padding:3px 0}.fg-row>label{color:#46565f}
.fg-row input[type=text],.fg-row input[type=password],.fg-row select,.fg-bar input{border:1px solid #b9c3cb;border-radius:2px;padding:4px 6px;font:inherit;background:#fff;color:#24323d;min-width:0}
.fg-fs{border:1px solid #d3dbe0;margin:8px 0;padding:6px 10px}.fg-fs legend{font-weight:600;padding:0 4px}.fg-fs.big{background:#fff}
.fg-chk{display:flex;flex-wrap:wrap;gap:4px 12px}.fg-chk label{white-space:nowrap}
.fg-mem{display:flex;flex-wrap:wrap;gap:4px;align-items:center}.fg-chip{background:#e3efe9;border:1px solid #a9d2bf;border-radius:10px;padding:1px 4px 1px 8px}.fg-mem .fg-chip button{border:0;background:none;padding:0 3px;color:#5c6b75}.fg-mem select.fg-add{width:auto}
.fg-tog{display:inline-flex;align-items:center}.fg-tog input{appearance:none;-webkit-appearance:none;width:34px;height:18px;border-radius:9px;background:#b9c3cb;position:relative;cursor:pointer;margin:0;transition:background .15s}
.fg-tog input::after{content:"";position:absolute;top:2px;left:2px;width:14px;height:14px;border-radius:50%;background:#fff;transition:left .15s;box-shadow:0 1px 2px rgba(0,0,0,.3)}.fg-tog input:checked{background:#3e8e6e}.fg-tog input:checked::after{left:18px}
.fgui,.fg-modal{color-scheme:light}.fg-chk input{accent-color:#3e8e6e}
.fg-seg{display:inline-flex}.fgui .fg-seg button,.fg-modal .fg-seg button{border-radius:0;margin-left:-1px;padding:4px 14px;background:#fff}.fg-seg button:first-child{border-radius:2px 0 0 2px}.fg-seg button:last-child{border-radius:0 2px 2px 0}
.fgui .fg-seg button.on,.fg-modal .fg-seg button.on{background:#3e8e6e;border-color:#337a5e;color:#fff}.fgui .fg-seg button.on.v-deny,.fg-modal .fg-seg button.on.v-deny{background:#c0392b;border-color:#a93226}
.fg-sec{margin:10px 0 4px}.fg-sh{font-weight:600;color:#2c3a44;border-bottom:1px solid #d3dbe0;padding:4px 0;margin-bottom:4px}
.fg-act{font-weight:600}.fg-act.v-accept{color:#2e7d57}.fg-act.v-deny{color:#c0392b}.fg-act.v-ipsec{color:#2c6aa0}.fg-ok{color:#2e7d57}
.fg-t tr.fg-impl td{background:#f6f7f8;color:#6b7c88;font-style:italic}
.fg-small{margin-top:4px;font-size:12px}
`;
})();
