/* NetOps Cert Lab: PAN-OS style web interface for the firewall simulator.
   The GUI edits the same candidate configuration as the CLI: every change becomes configure-mode
   set/delete lines that run through the CLI engine (same validation), and only Commit makes it live. */
(function () {
'use strict';
const P = window.PAN; if (!P) return;
const clone = P.clone;
const N = a => (a || []).map(e => e['@name']);
const q = P.q;
const h = (tag, attrs, ...kids) => { const e = document.createElement(tag);
  if (attrs) for (const [k, v] of Object.entries(attrs)) { if (v == null || v === false) continue; if (k === 'class') e.className = v; else if (k === 'text') e.textContent = v; else if (k.startsWith('on')) e.addEventListener(k.slice(2), v); else e.setAttribute(k, v === true ? '' : v); }
  for (const k of kids.flat()) if (k != null && k !== false) e.append(k.nodeType ? k : String(k)); return e; };
const UP = { ip: 'IP', ike: 'IKE', ipsec: 'IPSec', dh: 'DH', url: 'URL', dns: 'DNS', ntp: 'NTP', mtu: 'MTU', tcp: 'TCP', udp: 'UDP', icmp: 'ICMP', icmpv6: 'ICMPv6', ssl: 'SSL', pbf: 'PBF', nat: 'NAT', dhcp: 'DHCP', mss: 'MSS', esp: 'ESP', http: 'HTTP', https: 'HTTPS', ssh: 'SSH', snmp: 'SNMP', id: 'ID', ca: 'CA', rsa: 'RSA', ecdsa: 'ECDSA', ocsp: 'OCSP', hip: 'HIP', dpd: 'DPD', av: 'AV', ipv4: 'IPv4', ipv6: 'IPv6', userid: 'User-ID', vpn: 'VPN', cve: 'CVE' };
const lab = k => String(k).split('-').map(w => UP[w] || (w.charAt(0).toUpperCase() + w.slice(1))).join(' ');

/* ---------- value suggestions ---------- */
function sugg(k, ps, d) {
  const c = d.c || {}; const nw = c.network || {}; const pr = c.profiles || {}; const np = nw.profiles || {};
  const zones = N(c.zone), ifs = P.ifList(c).map(x => x.name), addrs = N(c.address).concat(N(c['address-group']));
  const custom = N(pr['custom-url-category']); const cats = (P.CATS || []).concat(custom);
  const apps = Object.keys(P.APPS || {}).concat(N(c['application-group']));
  const prof = t => N(pr[t]).concat((P.PRE || {})[t] || []);
  switch (k) {
    case 'from': case 'to': return ps.includes('pbf') ? [] : ['any'].concat(zones);
    case 'zone': return zones;
    case 'source': case 'destination': return ps.includes('monitor-destinations') ? [] : ['any'].concat(addrs);
    case 'translated-address': return addrs;
    case 'application': return ['any'].concat(apps);
    case 'members': return ps.includes('service-group') ? N(c.service) : ps.includes('application-group') ? Object.keys(P.APPS || {}) : [];
    case 'static': return addrs;
    case 'service': return ['application-default', 'any', 'service-http', 'service-https'].concat(N(c.service), N(c['service-group']));
    case 'category': return ps.includes('rules') && !ps.includes('profiles') ? ['any'].concat(cats) : [];
    case 'block': case 'alert': case 'allow': case 'continue': case 'override': return cats;
    case 'tag': return N(c.tag);
    case 'layer3': case 'interface': case 'egress-interface': case 'tunnel-interface': return ifs;
    case 'interface-management-profile': return N(np['interface-management-profile']);
    case 'zone-protection-profile': return N(np['zone-protection-profile']);
    case 'log-setting': return N((c['log-settings'] || {}).profiles);
    case 'ike-crypto-profile': return N(((nw.ike || {})['crypto-profiles'] || {})['ike-crypto-profiles']).concat(P.PRE['ike-crypto-profiles']);
    case 'ipsec-crypto-profile': return N(((nw.ike || {})['crypto-profiles'] || {})['ipsec-crypto-profiles']).concat(P.PRE['ipsec-crypto-profiles']);
    case 'tunnel-monitor-profile': return N(np['monitor-profile']).concat(P.PRE['monitor-profile']);
    case 'send-syslog': return N((((c.shared || {})['log-settings'] || {}).syslog));
    case 'group': return N(c['profile-group']);
    case 'virus': case 'spyware': case 'vulnerability': case 'url-filtering': case 'file-blocking': case 'wildfire-analysis': return prof(k);
    case 'profile': return ps.includes('decryption') ? prof('decryption') : N(np['monitor-profile']).concat(P.PRE['monitor-profile']);
    case 'rsa': case 'ecdsa': case 'ssl-inbound-inspection': return N((c.shared || {}).certificate);
    case 'next-vr': return N(nw['virtual-router']);
    case 'source-user': return ['any', 'known-user', 'unknown'];
    case 'file-type': return ['any', 'pe', 'exe', 'dll', 'pdf', 'msoffice', 'zip', 'rar', '7z', 'jar', 'flash', 'script', 'bat'];
    case 'threat-name': case 'category ': return ['any'];
    case 'timezone': return ['UTC', 'Asia/Baku', 'Europe/Istanbul', 'Europe/London', 'Europe/Berlin', 'Europe/Moscow', 'Asia/Dubai', 'Asia/Tbilisi', 'America/New_York', 'America/Los_Angeles', 'Asia/Tokyo'];
    case 'log-type': return [];
    default: return [];
  }
}
let dlN = 0;
const withList = (inp, list) => { if (!list || !list.length) return inp; const id = 'pgdl' + (++dlN); inp.setAttribute('list', id); return [inp, h('datalist', { id }, [...new Set(list)].map(v => h('option', { value: v })))]; };

/* ---------- interface helpers (zone and virtual-router membership live outside the interface) ---------- */
const zoneOf = (c, n) => ((c.zone || []).find(z => (((z.network || {}).layer3) || []).includes(n)) || {})['@name'] || '';
const vrOf = (c, n) => ((((c.network || {})['virtual-router']) || []).find(v => (v.interface || []).includes(n)) || {})['@name'] || '';
const IFSCH = new Set();
(() => { const n = P.ROOT.k.network.k.interface.k; IFSCH.add(n.ethernet.k); IFSCH.add(n.ethernet.k.layer3.k.units.k); IFSCH.add(n.tunnel.k.units.k); IFSCH.add(n.loopback.k.units.k); })();

/* ---------- forms built from the configuration schema ---------- */
const YN = v => Array.isArray(v) && v.length === 2 && v[0] === 'yes' && v[1] === 'no';
function members(arr, set, list, ph, title) {
  const anyOK = list.includes('any'); const svc = list.includes('application-default');
  const box = h('div', { class: 'pg-lp' }); const marked = new Set(); let adding = false;
  const draw = () => { box.innerHTML = ''; const cur = arr(); const mode = svc ? (cur.length === 1 && (cur[0] === 'any' || cur[0] === 'application-default') ? cur[0] : 'select') : (anyOK && cur.length === 1 && cur[0] === 'any' ? 'any' : 'select');
    if (svc) { const s = h('select', { class: 'pg-lpsel' }, ['any', 'application-default', 'select'].map(v => h('option', { value: v }, v))); s.value = mode;
      s.addEventListener('change', () => { set(s.value === 'select' ? [] : [s.value]); marked.clear(); draw(); }); box.append(s); }
    else if (anyOK) { const cb = h('input', { type: 'checkbox' }); cb.checked = mode === 'any'; cb.addEventListener('change', () => { set(cb.checked ? ['any'] : []); marked.clear(); draw(); });
      box.append(h('label', { class: 'pg-any' }, cb, ' Any')); }
    const off = mode !== 'select'; const items = off ? [] : cur;
    const all = h('input', { type: 'checkbox', disabled: off || !items.length }); all.checked = !!items.length && items.every(v => marked.has(v));
    all.addEventListener('change', () => { for (const v of items) all.checked ? marked.add(v) : marked.delete(v); draw(); });
    const grid = h('div', { class: 'pg-lpg' + (off ? ' off' : '') }, h('div', { class: 'pg-lph' }, all, ' ' + String(title || '').toUpperCase() + (items.length ? ' (' + items.length + ')' : '')),
      items.map(v => { const c = h('input', { type: 'checkbox' }); c.checked = marked.has(v); c.addEventListener('change', () => { c.checked ? marked.add(v) : marked.delete(v); all.checked = items.every(x => marked.has(x)); draw(); });
        return h('label', { class: 'pg-lpr' }, c, ' ' + v); }));
    if (adding && !off) { const inp = h('input', { placeholder: ph || 'select or type', class: 'pg-lpin' });
      const add = () => { if (!adding) return; const vs = inp.value.split(',').map(x => x.trim()).filter(Boolean); adding = false; if (vs.length) { const a = arr().filter(x => x !== 'any' && x !== 'application-default'); for (const v of vs) if (!a.includes(v)) a.push(v); set(a); } draw(); };
      inp.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); add(); } else if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); adding = false; draw(); } });
      inp.addEventListener('change', () => { if (list.includes(inp.value)) add(); }); inp.addEventListener('blur', () => setTimeout(() => { if (inp.isConnected) add(); }, 150));
      grid.append(h('div', { class: 'pg-lpr' }, withList(inp, list.filter(x => x !== 'any' && x !== 'application-default' && !items.includes(x))))); setTimeout(() => inp.focus(), 0); }
    box.append(grid, h('div', { class: 'pg-lpb' },
      h('button', { type: 'button', disabled: off, onclick: () => { adding = true; draw(); } }, '⊕ Add'),
      h('button', { type: 'button', disabled: off || !items.some(v => marked.has(v)), onclick: () => { set(arr().filter(v => !marked.has(v))); marked.clear(); draw(); } }, '⊖ Delete'))); };
  draw(); return box;
}
function field(k, ch, obj, d, ps, orig) {
  const row = (ctl, cls) => h('div', { class: 'pg-row' + (cls ? ' ' + cls : '') }, h('label', null, lab(k)), h('div', { class: 'pg-ctl' }, ctl));
  if (ch.t === 'v') {
    if (ch.v === 'pwprompt') {
      const a = h('input', { type: 'password', autocomplete: 'new-password', oninput: e => { obj['@pw'] = e.target.value; } });
      const b = h('input', { type: 'password', autocomplete: 'new-password', oninput: e => { obj['@pw2'] = e.target.value; } });
      return [row(a), h('div', { class: 'pg-row' }, h('label', null, 'Confirm Password'), h('div', { class: 'pg-ctl' }, b))];
    }
    if (YN(ch.v)) { const cb = h('input', { type: 'checkbox' }); cb.checked = obj[k] === 'yes'; const had = orig && orig[k] !== undefined;
      cb.addEventListener('change', () => { if (cb.checked) obj[k] = 'yes'; else if (had || obj[k] === 'yes') obj[k] = 'no'; else delete obj[k]; });
      return row(cb, 'pg-cb'); }
    if (Array.isArray(ch.v)) { const s = h('select', null, h('option', { value: '' }, ({ 'rule-type': 'universal (default)', 'nat-type': 'ipv4 (default)' })[k] || 'None'), ch.v.map(v => h('option', { value: v }, v))); s.value = obj[k] || '';
      s.addEventListener('change', () => { if (s.value) obj[k] = s.value; else delete obj[k]; }); return row(s); }
    const inp = h('input', { value: obj[k] == null ? '' : obj[k], placeholder: { ip: 'x.x.x.x', cidr: 'x.x.x.x/nn', int: 'number', ports: '80,443 or 1000-2000', range: 'a.b.c.d-e.f.g.h', secret: '', ifname: 'ethernet1/1' }[ch.v] || '' });
    if (ch.v === 'secret') inp.type = 'password';
    inp.addEventListener('input', () => { const v = inp.value.trim(); if (v) obj[k] = v; else delete obj[k]; });
    return row(withList(inp, sugg(k, ps, d)));
  }
  if (ch.t === 'e') { const cb = h('input', { type: 'checkbox' }); cb.checked = obj[k] !== undefined; cb.addEventListener('change', () => { if (cb.checked) obj[k] = {}; else delete obj[k]; }); return row(cb, 'pg-cb'); }
  if (ch.t === 'm') return row(members(() => obj[k] || [], a => { if (a.length) obj[k] = a; else delete obj[k]; }, sugg(k, ps, d), ch.v === 'addr' || ch.v === 'name' ? 'name or value' : '', lab(k)), 'pg-top-al');
  if (ch.t === 'c') { obj[k] = obj[k] || {}; return h('fieldset', { class: 'pg-fs' }, h('legend', null, lab(k)), fields(ch, obj[k], d, ps + ' ' + k, orig && orig[k])); }
  if (ch.t === 'l') {
    if (!Object.keys(ch.k).length) return row(members(() => (obj[k] || []).map(e => e['@name']), a => { if (a.length) obj[k] = a.map(n => ({ '@name': n })); else delete obj[k]; }, sugg(k, ps, d), Array.isArray(ch.key) ? ch.key.join(' / ') : ch.key, lab(k)), 'pg-top-al');
    return h('fieldset', { class: 'pg-fs' }, h('legend', null, lab(k)), subTable(ch, obj, k, d, ps + ' ' + k));
  }
  return null;
}
function fields(sch, obj, d, ps, orig, only) {
  const box = h('div', { class: 'pg-fields' });
  const ks = (only || Object.keys(sch.k)).filter(k => sch.k[k] && k !== 'phash');
  const grp = sch.one === true ? Object.keys(sch.k) : Array.isArray(sch.one) ? sch.one : null;
  let gDone = false;
  if (IFSCH.has(sch.k) && !only) box.append(ifExtra(obj, d));
  for (const k of ks) {
    if (grp && grp.includes(k)) { if (gDone) continue; gDone = true; box.append(choice(sch, obj, d, ps, grp.filter(x => ks.includes(x)), orig)); continue; }
    box.append(...[].concat(field(k, sch.k[k], obj, d, ps, orig) || []));
  }
  return box;
}
function choice(sch, obj, d, ps, grp, orig) {
  const cur = grp.find(g => obj[g] !== undefined) || '';
  const s = h('select', null, h('option', { value: '' }, 'None'), grp.map(g => h('option', { value: g }, lab(g)))); s.value = cur;
  const body = h('div', { class: 'pg-choice' });
  const draw = () => { body.innerHTML = ''; const g = s.value; if (!g) return; const ch = sch.k[g];
    if (ch.t === 'c') { obj[g] = obj[g] || {}; body.append(fields(ch, obj[g], d, ps + ' ' + g, orig && orig[g])); }
    else if (ch.t !== 'e') body.append(...[].concat(field(g, ch, obj, d, ps, orig) || [])); };
  s.addEventListener('change', () => { for (const g of grp) delete obj[g]; const g = s.value; if (g) { const ch = sch.k[g]; obj[g] = ch.t === 'c' || ch.t === 'e' ? {} : ch.t === 'm' || ch.t === 'l' ? [] : ''; if (ch.t === 'v' || ch.t === 'm' || ch.t === 'l') delete obj[g]; } draw(); });
  draw();
  return h('div', { class: 'pg-grp' }, h('div', { class: 'pg-row' }, h('label', null, grp.length === Object.keys(sch.k).length ? 'Type' : grp.map(lab).join(' / ')), h('div', { class: 'pg-ctl' }, s)), body);
}
function ifExtra(obj, d) {
  const n = obj['@name']; if (!n) return '';
  if (obj['@zone'] === undefined) obj['@zone'] = zoneOf(d.c, n);
  if (obj['@vr'] === undefined) obj['@vr'] = vrOf(d.c, n);
  const z = h('select', null, h('option', { value: '' }, 'None'), N(d.c.zone).map(v => h('option', { value: v }, v))); z.value = obj['@zone'];
  const v = h('select', null, h('option', { value: '' }, 'None'), N(((d.c.network || {})['virtual-router'])).map(x => h('option', { value: x }, x))); v.value = obj['@vr'];
  z.addEventListener('change', () => { obj['@zone'] = z.value; }); v.addEventListener('change', () => { obj['@vr'] = v.value; });
  return h('fieldset', { class: 'pg-fs' }, h('legend', null, 'Config'), h('div', { class: 'pg-row' }, h('label', null, 'Virtual Router'), h('div', { class: 'pg-ctl' }, v)), h('div', { class: 'pg-row' }, h('label', null, 'Security Zone'), h('div', { class: 'pg-ctl' }, z)));
}
// a list inside an entry (static routes, proxy IDs, profile rules, decoders, monitor destinations ...)
function subTable(ch, obj, k, d, ps) {
  const box = h('div', { class: 'pg-sub' });
  const es = P.entSchema(ch);
  const fixed = Array.isArray(ch.key) ? ch.key : null;
  const draw = () => { box.innerHTML = '';
    const arr = obj[k] || []; const rows = fixed ? fixed.map(n => P.ent(arr, n) || { '@name': n, '@ghost': 1 }) : arr;
    const t = h('table', { class: 'pg-tbl sm' }, h('tr', null, h('th', null, 'Name'), h('th', null, 'Settings'), h('th', null, '')));
    for (const e of rows) t.append(h('tr', { class: e['@ghost'] ? 'ghost' : '' }, h('td', null, h('a', { href: '#', onclick: ev => { ev.preventDefault(); edit(e); } }, e['@name'])), h('td', { class: 'pg-sum' }, summary(es, e)),
      h('td', null, fixed ? '' : h('button', { type: 'button', class: 'pg-x', title: 'delete', onclick: () => { obj[k] = arr.filter(x => x !== e); if (!obj[k].length) delete obj[k]; draw(); } }, '✕'))));
    box.append(t);
    if (!fixed) box.append(h('button', { type: 'button', class: 'pg-btn', onclick: () => edit(null) }, '+ Add'));
  };
  const edit = e => { const was = e && !e['@ghost'] ? e : null; const w = clone(e || { '@name': '' }); delete w['@ghost'];
    entryModal(lab(k), es, w, d, ps, was, fixed ? 'fixed' : 'name', ch.key, () => {
      const arr = obj[k] = obj[k] || []; if (!was && P.ent(arr, w['@name'])) return w['@name'] + ' already exists';
      if (was) arr[arr.indexOf(was)] = w; else arr.push(w); draw(); return null; }); };
  draw(); return box;
}
const leaf = (sch, o, pre, out) => { if (!o || typeof o !== 'object') return;
  for (const k of Object.keys(o)) { if (k.startsWith('@')) continue; const ch = sch && sch.k && sch.k[k]; const v = o[k]; const p = pre ? pre + '.' + k : k;
    if (!ch) continue; if (ch.t === 'v') out.push(k + ': ' + (ch.v === 'secret' || ch.v === 'pwprompt' ? '••••' : v)); else if (ch.t === 'e') out.push(k); else if (ch.t === 'm') out.push(k + ': ' + v.join(', '));
    else if (ch.t === 'c') leaf(ch, v, p, out); else if (ch.t === 'l') out.push(k + ': ' + v.map(e => e['@name']).join(', ')); } };
const summary = (sch, o) => { const out = []; leaf(sch, o, '', out); const s = out.join('; '); return s.length > 160 ? s.slice(0, 157) + '…' : s; };

/* ---------- serialising a form back into configure-mode lines ---------- */
function prune(sch, o, orig, extra) {
  for (const k of Object.keys(o)) {
    if (k === '@zone' || k === '@vr') continue; if (k === '@pw' || k === '@pw2' || k === '@ghost') { continue; }
    const ch = sch.k[k]; if (!ch) continue; const v = o[k];
    if (ch.t === 'c') { prune(ch, v, orig && orig[k], extra); if (!Object.keys(v).length && !(orig && orig[k] !== undefined)) delete o[k]; }
    else if (ch.t === 'l') { for (const e of v) prune(P.entSchema(ch), e, orig && P.ent(orig[k], e['@name']), extra); if (!v.length) delete o[k]; }
    else if (ch.t === 'm' && !v.length) delete o[k];
  }
  if (o['@zone'] !== undefined || o['@vr'] !== undefined) extra.push({ n: o['@name'], zone: o['@zone'], vr: o['@vr'] });
  if (o['@pw'] !== undefined || o['@pw2'] !== undefined) extra.push({ pw: o['@pw'] || '', pw2: o['@pw2'] || '', n: o['@name'] });
  for (const k of ['@zone', '@vr', '@pw', '@pw2', '@ghost']) delete o[k];
}
// object for a full configuration tree that contains only `obj` at `path` (lists end the path)
const wrap = (path, obj) => { const root = {}; let o = root; for (let i = 0; i < path.length - 1; i++) o = o[path[i]] = {}; o[path[path.length - 1]] = obj; return root; };
const qp = path => path.map(q).join(' ');
function linesFor(d, path, isList, name, obj, origObj) {
  const extra = [];
  const sch = isList ? P.entSchema(P.schemaAt(path).s) : P.schemaAt(path).s;
  prune(sch, obj, origObj, extra);
  const L = [];
  if (isList) { if (origObj) L.push('delete ' + qp(path) + ' ' + q(origObj['@name'])); }
  else L.push('delete ' + qp(path));
  const set = P.fmtSet(wrap(path, isList ? [obj] : obj));
  if (isList && !set.length) set.push('set ' + qp(path) + ' ' + q(name));
  L.push(...set);
  const after = [];
  for (const x of extra) {
    if (x.pw !== undefined) { if (x.pw !== x.pw2) return { err: 'Passwords do not match' }; if (x.pw) { const er = P.checkPw(d, x.pw); if (er) return { err: er }; after.push('set mgt-config users ' + q(x.n) + ' phash ' + P.hashPw(x.pw)); } }
    else { const oz = zoneOf(d.c, x.n), ov = vrOf(d.c, x.n); const nn = x.n;
      if (x.zone !== oz) { if (oz) after.push('delete zone ' + q(oz) + ' network layer3 ' + q(nn)); if (x.zone) after.push('set zone ' + q(x.zone) + ' network layer3 ' + q(nn)); }
      if (x.vr !== ov) { if (ov) after.push('delete network virtual-router ' + q(ov) + ' interface ' + q(nn)); if (x.vr) after.push('set network virtual-router ' + q(x.vr) + ' interface ' + q(nn)); } }
  }
  if (path.join('/') === 'mgt-config/users' && !origObj && !after.some(l => / phash /.test(l)) && !obj.phash) return { err: 'Password is required for a new administrator' };
  return { lines: L.concat(after) };
}

/* ---------- modal windows ---------- */
let host = null;
const msgBox = (title, text) => modal(title, h('pre', { class: 'pg-log' }, text), [['OK', close => close(), true]]);
const askBox = (title, text, yes) => modal(title, h('p', null, text), [['Yes', close => { close(); yes(); }, true], ['No', close => close()]]);
function modal(title, body, buttons, wide) {
  const bg = h('div', { class: 'pg-modal-bg' }); const err = h('div', { class: 'pg-err' });
  const close = () => bg.remove();
  const bar = h('div', { class: 'pg-mbtn' }, err, buttons.map(([t, fn, pri]) => h('button', { type: 'button', class: pri ? 'pri' : '', onclick: () => { const r = fn(close); if (typeof r === 'string') { err.textContent = r; } } }, t)));
  const m = h('div', { class: 'pg-modal' + (wide ? ' wide' : '') }, h('div', { class: 'pg-mt' }, title, h('button', { type: 'button', class: 'pg-mx', onclick: close }, '✕')), h('div', { class: 'pg-mb' }, body), bar);
  bg.append(m); (host || document.body).append(bg);
  const f = m.querySelector('input,select'); if (f) setTimeout(() => f.focus(), 0);
  return { close, err };
}
const TABS = {
  'rulebase/security/rules': [['General', ['description', 'tag', 'rule-type', 'disabled']], ['Source', ['from', 'source', 'negate-source', 'source-user', 'source-hip']], ['Destination', ['to', 'destination', 'negate-destination', 'destination-hip']], ['Application', ['application']], ['Service/URL Category', ['service', 'category']], ['Actions', ['action', 'icmp-unreachable', 'profile-setting', 'log-start', 'log-end', 'log-setting', 'schedule']]],
  'rulebase/nat/rules': [['General', ['description', 'tag', 'nat-type', 'disabled']], ['Original Packet', ['from', 'to', 'to-interface', 'service', 'source', 'destination']], ['Translated Packet', ['source-translation', 'destination-translation']]],
  'rulebase/pbf/rules': [['General', ['description', 'tag', 'disabled']], ['Source', ['from', 'source', 'source-user']], ['Destination/Application/Service', ['destination', 'application', 'service']], ['Forwarding', ['action', 'enforce-symmetric-return']]],
  'rulebase/decryption/rules': [['General', ['description', 'tag', 'disabled']], ['Source', ['from', 'source', 'source-user']], ['Destination', ['to', 'destination']], ['Service/URL Category', ['service', 'category']], ['Options', ['action', 'type', 'profile']]],
  'network/ike/gateway': [['General', ['protocol', 'local-address', 'peer-address', 'authentication', 'local-id', 'peer-id', 'disabled', 'comment']], ['Advanced Options', ['protocol-common']]],
  'network/tunnel/ipsec': [['General', ['tunnel-interface', 'auto-key', 'anti-replay', 'disabled', 'comment']], ['Tunnel Monitor', ['tunnel-monitor']]],
  'network/virtual-router': [['Router Settings', ['interface']], ['Static Routes', ['routing-table']]]
};
function entryModal(title, sch, w, d, ps, orig, nameMode, keyType, ok, tabKey) {
  const body = h('div', { class: 'pg-form' });
  if (nameMode === 'name') { const nm = h('input', { value: w['@name'] || '', placeholder: typeof keyType === 'string' ? keyType : 'name' }); nm.addEventListener('input', () => { w['@name'] = nm.value.trim(); });
    body.append(h('div', { class: 'pg-row' }, h('label', null, 'Name'), h('div', { class: 'pg-ctl' }, Array.isArray(keyType) ? (() => { const s = h('select', null, h('option', { value: '' }, ''), keyType.map(v => h('option', { value: v }, v))); s.value = w['@name'] || ''; s.addEventListener('change', () => { w['@name'] = s.value; }); return s; })() : nm))); }
  else body.append(h('div', { class: 'pg-row' }, h('label', null, 'Name'), h('div', { class: 'pg-ctl' }, h('b', null, w['@name']))));
  const tabs = TABS[tabKey];
  if (tabs) {
    const used = new Set(tabs.flatMap(t => t[1])); const rest = Object.keys(sch.k).filter(k => !used.has(k) && k !== 'phash');
    const all = tabs.map(t => t[0] === 'General' ? [t[0], t[1].concat(rest)] : t);
    const bar = h('div', { class: 'pg-tabs' }); const pane = h('div');
    const show = i => { bar.querySelectorAll('button').forEach((b, j) => b.classList.toggle('on', i === j)); pane.innerHTML = ''; pane.append(fields(sch, w, d, ps, orig, all[i][1])); };
    all.forEach((t, i) => bar.append(h('button', { type: 'button', onclick: () => show(i) }, t[0])));
    if (IFSCH.has(sch.k)) body.append(ifExtra(w, d));
    body.append(bar, pane); show(0);
  } else body.append(fields(sch, w, d, ps, orig));
  modal(title, body, [['OK', close => { if (!w['@name']) return 'Name is required'; if (nameMode === 'name' && typeof keyType === 'string' && P.check(keyType === 'name' ? 'name' : keyType, w['@name'])) return '"' + w['@name'] + '" ' + P.check(keyType, w['@name']); const r = ok(); if (r) return r; close(); return null; }, true], ['Cancel', close => { close(); }]], true);
}

/* ---------- pages ---------- */
const gp = (o, p) => p.split('.').reduce((a, k) => a == null ? a : a[k], o);
const J = a => Array.isArray(a) ? a.join(', ') : (a == null ? '' : String(a));
const anyJ = a => J(a) || 'any';
const SEC = [['Name', e => e['@name']], ['Tags', e => J(e.tag)], ['Type', e => e['rule-type'] || 'universal'], ['Source Zone', e => anyJ(e.from)], ['Source Address', e => (e['negate-source'] === 'yes' ? 'NOT ' : '') + anyJ(e.source)], ['Source User', e => anyJ(e['source-user'])],
  ['Destination Zone', e => anyJ(e.to)], ['Destination Address', e => (e['negate-destination'] === 'yes' ? 'NOT ' : '') + anyJ(e.destination)], ['Application', e => anyJ(e.application)], ['Service', e => anyJ(e.service)], ['URL Category', e => anyJ(e.category)],
  ['Action', e => { const a = e.action || ''; return a ? h('span', { class: 'pg-act ' + (a === 'allow' ? 'ok' : 'no') }, (a === 'allow' ? '✔ ' : '⊘ ') + a) : ''; }], ['Profile', e => { const p = e['profile-setting'] || {}; return p.group ? 'group: ' + J(p.group) : p.profiles ? Object.entries(p.profiles).map(([k, v]) => k + ':' + J(v)).join(' ') : 'none'; }], ['Options', e => [e['log-start'] === 'yes' ? 'log-start' : '', e['log-end'] === 'no' ? 'no log-end' : '', e['log-setting'] ? 'fwd:' + e['log-setting'] : ''].filter(Boolean).join(' ')]];
const NATC = [['Name', e => e['@name']], ['Source Zone', e => anyJ(e.from)], ['Destination Zone', e => anyJ(e.to)], ['Destination Interface', e => e['to-interface'] || 'any'], ['Source Address', e => anyJ(e.source)], ['Destination Address', e => anyJ(e.destination)], ['Service', e => e.service || 'any'],
  ['Source Translation', e => { const s = e['source-translation'] || {}; const k = Object.keys(s)[0]; if (!k) return 'none'; const v = s[k] || {}; return k + ' ' + (v['interface-address'] ? (v['interface-address'].interface || '') + ' ' + (v['interface-address'].ip || '') : J(v['translated-address'])) + (v['bi-directional'] === 'yes' ? ' (bi-dir)' : ''); }],
  ['Destination Translation', e => { const t = e['destination-translation']; return t ? (t['translated-address'] || '') + (t['translated-port'] ? ':' + t['translated-port'] : '') : 'none'; }]];
const PBFC = [['Name', e => e['@name']], ['Source Zone/Interface', e => { const f = e.from || {}; return f.zone ? 'zone ' + J(f.zone) : f.interface ? 'if ' + J(f.interface) : ''; }], ['Source Address', e => anyJ(e.source)], ['Destination Address', e => anyJ(e.destination)], ['Application', e => anyJ(e.application)], ['Service', e => anyJ(e.service)],
  ['Action', e => { const a = e.action || {}; if (a.forward) return 'forward ' + (a.forward['egress-interface'] || '') + (a.forward.nexthop ? ' via ' + a.forward.nexthop['ip-address'] : '') + (a.forward.monitor ? ' (monitor ' + (a.forward.monitor['ip-address'] || '') + ')' : ''); return Object.keys(a)[0] || ''; }]];
const DECC = [['Name', e => e['@name']], ['Source Zone', e => anyJ(e.from)], ['Source Address', e => anyJ(e.source)], ['Destination Zone', e => anyJ(e.to)], ['Destination Address', e => anyJ(e.destination)], ['URL Category', e => anyJ(e.category)], ['Action', e => e.action || ''], ['Type', e => Object.keys(e.type || {})[0] || ''], ['Profile', e => e.profile || 'none']];
const IFC = (d) => [['Interface', e => e['@name']], ['Interface Type', e => e.layer3 || e['@sub'] || !/^ethernet/.test(e['@name']) ? 'Layer3' : ''], ['Management Profile', e => (e.layer3 || e)['interface-management-profile'] || ''], ['IP Address', e => { const l = e.layer3 || e; return (l['dhcp-client'] || {}).enable === 'yes' ? 'Dynamic-DHCP Client' : N(l.ip).join(', ') || 'none'; }],
  ['Virtual Router', e => vrOf(d.c, e['@name']) || 'none'], ['Tag', e => e.tag || 'Untagged'], ['Security Zone', e => zoneOf(d.c, e['@name']) || 'none'], ['Comment', e => e.comment || '']];
const PAGES = {
  Dashboard: [['General Information', { dash: true }]],
  Monitor: [['Traffic', { op: 'show log traffic' }], ['Threat', { op: 'show log threat' }], ['URL Filtering', { op: 'show log url' }], ['Data Filtering', { op: 'show log data' }], ['System', { op: 'show log system' }], ['Configuration', { op: 'show log config' }], ['Session Browser', { op: 'show session all' }], ['IPSec Tunnels', { op: 'show vpn tunnel' }]],
  Policies: [['Security', { path: 'rulebase/security/rules', cols: SEC, rules: true, defaults: true }], ['NAT', { path: 'rulebase/nat/rules', cols: NATC, rules: true }], ['Policy Based Forwarding', { path: 'rulebase/pbf/rules', cols: PBFC, rules: true }], ['Decryption', { path: 'rulebase/decryption/rules', cols: DECC, rules: true }]],
  Objects: [['Addresses', { path: 'address', cols: [['Name', e => e['@name']], ['Type', e => ['ip-netmask', 'ip-range', 'fqdn'].find(k => e[k]) || ''], ['Address', e => e['ip-netmask'] || e['ip-range'] || e.fqdn || ''], ['Tags', e => J(e.tag)], ['Description', e => e.description || '']] }],
    ['Address Groups', { path: 'address-group' }], ['Application Groups', { path: 'application-group' }], ['Services', { path: 'service', cols: [['Name', e => e['@name']], ['Protocol', e => Object.keys(e.protocol || {})[0] || ''], ['Destination Port', e => { const p = e.protocol || {}; const k = Object.keys(p)[0]; return k ? p[k].port || '' : ''; }], ['Description', e => e.description || '']] }],
    ['Service Groups', { path: 'service-group' }], ['Tags', { path: 'tag' }], ['Custom URL Category', { path: 'profiles/custom-url-category' }],
    ['— Security Profiles', null], ['Antivirus', { path: 'profiles/virus' }], ['Anti-Spyware', { path: 'profiles/spyware' }], ['Vulnerability Protection', { path: 'profiles/vulnerability' }], ['URL Filtering', { path: 'profiles/url-filtering' }], ['File Blocking', { path: 'profiles/file-blocking' }], ['WildFire Analysis', { path: 'profiles/wildfire-analysis' }], ['Decryption Profile', { path: 'profiles/decryption' }],
    ['Security Profile Groups', { path: 'profile-group' }], ['Log Forwarding', { path: 'log-settings/profiles' }]],
  Network: [['Interfaces', { ifs: true }], ['Tunnel Interfaces', { path: 'network/interface/tunnel/units', cols: null, ifcols: true }], ['Loopback Interfaces', { path: 'network/interface/loopback/units', ifcols: true }], ['Zones', { path: 'zone', cols: [['Name', e => e['@name']], ['Type', () => 'layer3'], ['Interfaces', e => J(gp(e, 'network.layer3'))], ['Zone Protection Profile', e => gp(e, 'network.zone-protection-profile') || 'none'], ['Log Setting', e => gp(e, 'network.log-setting') || 'none'], ['User-ID', e => e['enable-user-identification'] === 'yes' ? '✔' : '']] }],
    ['Virtual Routers', { path: 'network/virtual-router', cols: [['Name', e => e['@name']], ['Interfaces', e => J(e.interface)], ['Static Routes', e => N(gp(e, 'routing-table.ip.static-route')).join(', ')]] }],
    ['IPSec Tunnels', { path: 'network/tunnel/ipsec' }], ['DHCP', { path: 'network/dhcp/interface' }],
    ['— Network Profiles', null], ['IKE Gateways', { path: 'network/ike/gateway' }], ['IPSec Crypto', { path: 'network/ike/crypto-profiles/ipsec-crypto-profiles', pre: 'ipsec-crypto-profiles' }], ['IKE Crypto', { path: 'network/ike/crypto-profiles/ike-crypto-profiles', pre: 'ike-crypto-profiles' }], ['Monitor', { path: 'network/profiles/monitor-profile', pre: 'monitor-profile' }],
    ['Interface Mgmt', { path: 'network/profiles/interface-management-profile' }], ['Zone Protection', { path: 'network/profiles/zone-protection-profile' }]],
  Device: [['Setup', { form: 'deviceconfig/system' }], ['Session Settings', { form: 'deviceconfig/setting' }], ['Administrators', { path: 'mgt-config/users', cols: [['Name', e => e['@name']], ['Role', e => { const r = gp(e, 'permissions.role-based') || {}; return Object.keys(r)[0] || ''; }], ['Password', e => e.phash ? '••••••••' : '(not set)']] }],
    ['Password Profiles', { form: 'mgt-config/password-complexity', title: 'Minimum Password Complexity' }], ['Certificates', { path: 'shared/certificate', certs: true, cols: [['Name', e => e['@name']], ['Subject', e => e.subject || ('CN = ' + (e['common-name'] || ''))], ['Issuer', e => e.issuer || ''], ['CA', e => e.ca === 'yes' ? '✔' : ''], ['Algorithm', e => e.algorithm || ''], ['Expires', e => e['not-valid-after'] || '']] }],
    ['SSL Decryption Settings', { form: 'shared/ssl-decrypt', title: 'SSL Decryption (Forward Trust / Untrust certificate)' }], ['Syslog', { path: 'shared/log-settings/syslog' }]]
};

const TITLE = { 'rulebase/security/rules': 'Security Policy Rule', 'rulebase/nat/rules': 'NAT Policy Rule', 'rulebase/pbf/rules': 'Policy Based Forwarding Rule', 'rulebase/decryption/rules': 'Decryption Policy Rule', address: 'Address', 'address-group': 'Address Group', service: 'Service', zone: 'Zone', 'network/ike/gateway': 'IKE Gateway', 'network/tunnel/ipsec': 'IPSec Tunnel', 'network/virtual-router': 'Virtual Router', 'mgt-config/users': 'Administrator' };
// defaults of a new entry, as the PAN-OS web interface fills them in
const ANY = ['any'];
const NEWDEF = {
  'rulebase/security/rules': { source: ANY, 'source-user': ANY, destination: ANY, application: ANY, service: ['application-default'], category: ANY, action: 'allow' },
  'rulebase/nat/rules': { source: ANY, destination: ANY, service: 'any' },
  'rulebase/pbf/rules': { source: ANY, destination: ANY, application: ANY, service: ANY },
  'rulebase/decryption/rules': { source: ANY, destination: ANY, category: ANY, service: ANY }
};
/* ---------- the GUI itself ---------- */
const state = new WeakMap();
P.gui = (el, d, onChange) => {
  host = el;
  const st = state.get(d) || { top: 'Dashboard', page: 0, sel: null };
  state.set(d, st);
  const changed = () => { onChange && onChange(); draw(); };
  const pending = () => JSON.stringify(d.c) !== JSON.stringify(d.run);
  const opRun = cmd => { const S = P.session(d); try { return P.op(S, P.top(S), d, cmd) || ''; } catch (e) { return 'error: ' + e.message; } };
  const apply = lines => { const er = P.cfgApply(d, lines); if (er) return er; changed(); return null; };

  let ui = null;
  function draw() {
    const tops = h('div', { class: 'pg-top' }, h('span', { class: 'pg-logo' }, 'PA-VM'), Object.keys(PAGES).map(k => h('button', { type: 'button', class: k === st.top ? 'on' : '', onclick: () => { st.top = k; st.page = 0; st.sel = null; draw(); } }, k)), h('span', { class: 'pg-sp' }),
      h('button', { type: 'button', class: 'pg-commit' + (pending() ? ' pend' : ''), title: pending() ? 'Candidate configuration has uncommitted changes' : 'No pending changes', onclick: commitDlg }, (pending() ? '● ' : '') + 'Commit'),
      h('button', { type: 'button', class: 'pg-cfg', onclick: configMenu }, 'Config ▾'));
    const pages = PAGES[st.top];
    const nav = h('div', { class: 'pg-nav' }, pages.map(([n, def], i) => def ? h('a', { href: '#', class: i === st.page ? 'on' : '', onclick: ev => { ev.preventDefault(); st.page = i; st.sel = null; draw(); } }, n) : h('div', { class: 'pg-navh' }, n.replace(/^— /, ''))));
    const main = h('div', { class: 'pg-main' });
    const [pn, def] = pages[st.page] || pages[0];
    main.append(h('div', { class: 'pg-h' }, h('b', null, pn), h('span', { class: 'pg-host' }, P.hostname(d) + (pending() ? ' · candidate config (not committed)' : ''))));
    if (def.dash) main.append(dash());
    else if (def.op) main.append(opPage(def.op));
    else if (def.form) main.append(formPage(def));
    else if (def.ifs) main.append(ifPage());
    else main.append(listPage(def));
    const nu = h('div', { class: 'pgui' }, tops, h('div', { class: 'pg-body' }, nav, main));
    if (ui && ui.parentNode === el) ui.replaceWith(nu); else { el.innerHTML = ''; el.append(nu); } ui = nu;
  }
  function dash() {
    const w = (t, ...b) => h('div', { class: 'pg-w' }, h('div', { class: 'pg-wt' }, t, h('button', { type: 'button', class: 'pg-wr', title: 'Refresh', onclick: draw }, '⟳')), ...b);
    const pre = cmd => h('pre', null, opRun(cmd));
    const kv = txt => { const o = {}; for (const l of String(txt).split('\n')) { const m = /^\s*([^:]+?):\s*(.*)$/.exec(l); if (m) o[m[1].trim()] = m[2]; } return o; };
    const tbl = rows => h('table', { class: 'pg-kv' }, rows.filter(r => r[1] != null && r[1] !== '').map(([a, b]) => h('tr', null, h('th', null, a), h('td', null, b))));
    const si = kv(opRun('show system info')); const ss = kv(opRun('show session info'));
    const ifs = String(opRun('show interface all')).split('\n').map(l => /^(ethernet\S+)\s+\d+\s+(\S+)/.exec(l)).filter(Boolean);
    const sess = +(ss['Number of active sessions'] || 0);
    const bar = (t, pct) => h('div', { class: 'pg-res' }, h('span', null, t), h('div', { class: 'pg-resb' }, h('i', { style: 'width:' + Math.max(1, Math.min(100, pct)) + '%' })), h('b', null, pct + '%'));
    return h('div', { class: 'pg-dash' },
      w('General Information', tbl([['Device Name', si.hostname], ['MGT IP Address', si['ip-address']], ['MGT Netmask', si.netmask], ['MGT Default Gateway', si['default-gateway']], ['MGT MAC Address', si['mac-address']], ['Model', si.model], ['Serial #', si.serial], ['Software Version', si['sw-version']], ['GlobalProtect Agent', si['global-protect-client-package-version']], ['Application Version', si['app-version']], ['Threat Version', si['threat-version']], ['Antivirus Version', si['av-version']], ['URL Filtering Version', si['url-filtering-version']], ['WildFire Version', si['wildfire-version']], ['Time', si.time], ['Uptime', si.uptime]])),
      h('div', { class: 'pg-wcol' },
        w('Interfaces', h('div', { class: 'pg-ports' }, ifs.map(m => h('div', { class: 'pg-port ' + (/\/up$/.test(m[2]) ? 'up' : 'dn'), title: m[1] + ' ' + m[2] }, m[1].replace('ethernet', '')))), h('div', { class: 'pg-leg' }, h('i', { class: 'up' }), ' up ', h('i', { class: 'dn' }), ' down')),
        w('System Resources', bar('Management CPU', 2 + (sess % 5)), bar('Data Plane CPU', Math.min(95, sess)), bar('Session Count: ' + sess + ' / ' + (ss['Number of sessions supported'] || '256000'), Math.round(sess / 2560)))),
      w('Config Logs', pre('show log config')), w('System Logs', pre('show log system')), w('Jobs', pre('show jobs all')));
  }
  function opPage(cmd) {
    const flt = h('input', { placeholder: 'filter (text match)', value: st.flt || '' });
    const pre = h('pre', { class: 'pg-log' });
    const run = () => { st.flt = flt.value; pre.textContent = opRun(cmd + (flt.value.trim() ? ' | match "' + flt.value.trim() + '"' : '')); };
    flt.addEventListener('keydown', e => { if (e.key === 'Enter') run(); });
    run();
    return h('div', null, h('div', { class: 'pg-bar' }, flt, h('button', { type: 'button', onclick: run }, '→ Apply'), h('button', { type: 'button', onclick: () => { flt.value = ''; run(); } }, '⟳ Refresh')), pre);
  }
  function formPage(def) {
    const path = def.form.split('/'); const sch = P.schemaAt(path).s; const orig = P.get(d.c, path); const w = clone(orig || {});
    const body = h('div', { class: 'pg-form pg-inline' }, h('div', { class: 'pg-wt' }, def.title || lab(path[path.length - 1])), fields(sch, w, d, path.join(' '), orig));
    const msg = h('span', { class: 'pg-err' });
    body.append(h('div', { class: 'pg-bar' }, h('button', { type: 'button', class: 'pri', onclick: () => { const r = linesFor(d, path, false, null, w, orig); if (r.err) { msg.textContent = r.err; return; } const er = apply(r.lines); if (er) msg.textContent = er; } }, 'OK'), h('button', { type: 'button', onclick: draw }, 'Cancel'), msg));
    return body;
  }
  function selectable(tr, name) { tr.classList.toggle('sel', st.sel === name); tr.addEventListener('click', ev => { if (ev.target.closest('a')) return; st.sel = st.sel === name ? null : name; draw(); }); return tr; }
  function listPage(def) {
    const path = def.path.split('/'); const lsch = P.schemaAt(path).s; const es = P.entSchema(lsch); const arr = P.get(d.c, path) || [];
    const pre = def.pre ? (P.PRE[def.pre] || []) : [];
    const cols = def.cols || (def.ifcols ? IFC(d) : [['Name', e => e['@name']], ['Settings', e => summary(es, e)]]);
    const grp = def.cols === SEC; const GH = { 'Source Zone': 'Zone', 'Source Address': 'Address', 'Source User': 'User', 'Destination Zone': 'Zone', 'Destination Address': 'Address' };
    const t = h('table', { class: 'pg-tbl' + (grp ? ' pg-grp' : '') }, grp ? h('tr', { class: 'pg-gh' }, h('th', { colspan: 4 }, ''), h('th', { colspan: 3 }, 'Source'), h('th', { colspan: 2 }, 'Destination'), h('th', { colspan: cols.length - 8 }, '')) : null,
      h('tr', null, def.rules ? h('th', null, '') : null, cols.map(c => h('th', null, grp ? GH[c[0]] || c[0] : c[0]))));
    arr.forEach((e, i) => t.append(selectable(h('tr', { class: e.disabled === 'yes' ? 'dis' : '' }, def.rules ? h('td', { class: 'pg-n' }, String(i + 1)) : null, cols.map((c, j) => h('td', null, j === 0 ? h('a', { href: '#', onclick: ev => { ev.preventDefault(); openEntry(def, path, e); } }, c[1](e)) : c[1](e)))), e['@name'])));
    for (const n of pre) if (!P.ent(arr, n)) t.append(h('tr', { class: 'ghost' }, cols.map((c, j) => h('td', null, j === 0 ? n + ' (predefined)' : ''))));
    if (def.defaults) { const dr = P.get(d.c, ['rulebase', 'default-security-rules', 'rules']) || [];
      for (const n of ['intrazone-default', 'interzone-default']) { const e = P.ent(dr, n) || { '@name': n }; const act = e.action || (n === 'intrazone-default' ? 'allow' : 'deny');
        t.append(h('tr', { class: 'pg-def' }, h('td', { class: 'pg-n' }, '—'), cols.map((c, j) => h('td', null, j === 0 ? h('a', { href: '#', onclick: ev => { ev.preventDefault(); openDefault(n); } }, n) : c[0] === 'Action' ? h('span', { class: 'pg-act ' + (act === 'allow' ? 'ok' : 'no') }, (act === 'allow' ? '✔ ' : '⊘ ') + act) : c[0] === 'Type' ? n.replace('-default', '') : c[0] === 'Options' ? (e['log-end'] === 'yes' ? 'log-end' : '') : c[0] === 'Profile' ? (e['profile-setting'] ? 'set' : 'none') : 'any')))); } }
    const sel = st.sel && P.ent(arr, st.sel);
    const bar = h('div', { class: 'pg-bar' },
      h('button', { type: 'button', onclick: () => openEntry(def, path, null) }, '＋ Add'),
      h('button', { type: 'button', disabled: !sel, onclick: () => { askBox('Delete', 'Are you sure you want to delete ' + st.sel + '?', () => { const er = apply(['delete ' + qp(path) + ' ' + q(st.sel)]); if (er) msgBox('Error', er); else st.sel = null; }); } }, '− Delete'),
      h('button', { type: 'button', disabled: !sel, onclick: () => { let n = st.sel + '-1', i = 1; while (P.ent(arr, n)) n = st.sel + '-' + (++i); const c = clone(sel); c['@name'] = n; const r = linesFor(d, path, true, n, c, null); const er = r.err || apply(r.lines); if (er) msgBox('Error', er); else { st.sel = n; draw(); } } }, '⧉ Clone'),
      def.rules ? [h('button', { type: 'button', disabled: !sel, onclick: () => { const er = apply(['set ' + qp(path) + ' ' + q(st.sel) + ' disabled ' + (sel.disabled === 'yes' ? 'no' : 'yes')]); if (er) msgBox('Error', er); } }, sel && sel.disabled === 'yes' ? 'Enable' : 'Disable'),
        ...[['Top', 'top'], ['Up', 'up'], ['Down', 'down'], ['Bottom', 'bottom']].map(([t2, w]) => h('button', { type: 'button', disabled: !sel, onclick: () => move(path, arr, w) }, 'Move ' + t2))] : null,
      def.certs ? h('button', { type: 'button', onclick: genCert }, '✚ Generate') : null);
    return h('div', null, bar, h('div', { class: 'pg-tw' }, t));
  }
  function move(path, arr, w) {
    const i = arr.findIndex(e => e['@name'] === st.sel); let line;
    if (w === 'top' || w === 'bottom') line = 'move ' + qp(path) + ' ' + q(st.sel) + ' ' + w;
    else if (w === 'up') { if (i < 1) return; line = 'move ' + qp(path) + ' ' + q(st.sel) + ' before ' + q(arr[i - 1]['@name']); }
    else { if (i >= arr.length - 1) return; line = 'move ' + qp(path) + ' ' + q(st.sel) + ' after ' + q(arr[i + 1]['@name']); }
    const er = apply([line]); if (er) msgBox('Error', er);
  }
  function openEntry(def, path, e, fixedName) {
    const lsch = P.schemaAt(path).s; const es = P.entSchema(lsch); const w = clone(e || Object.assign({ '@name': fixedName || '' }, NEWDEF[path.join('/')] || {}));
    const arr = P.get(d.c, path) || []; const idx = e ? arr.indexOf(e) : -1;
    entryModal(TITLE[path.join('/')] || (e ? '' : 'New ') + (PAGES[st.top][st.page] || [''])[0], es, w, d, path.join(' '), e, fixedName ? 'fixed' : 'name', lsch.key, () => {
      if ((!e || w['@name'] !== e['@name']) && P.ent(arr, w['@name'])) return w['@name'] + ' already exists';
      const r = linesFor(d, path, true, w['@name'], w, e); if (r.err) return r.err;
      const L = r.lines.slice();
      if (e && def && def.rules) { const nx = arr[idx + 1]; L.push(nx ? 'move ' + qp(path) + ' ' + q(w['@name']) + ' before ' + q(nx['@name']) : 'move ' + qp(path) + ' ' + q(w['@name']) + ' bottom'); }
      if (e && w['@name'] !== e['@name'] && path.join('/') !== 'mgt-config/users') { /* references are not renamed automatically: same as a delete and add */ }
      const er = apply(L); if (!er) st.sel = w['@name']; return er; }, path.join('/'));
  }
  function openDefault(n) {
    const path = ['rulebase', 'default-security-rules', 'rules']; const arr = P.get(d.c, path) || []; const e = P.ent(arr, n);
    const es = P.entSchema(P.schemaAt(path).s); const w = clone(e || { '@name': n });
    entryModal('Default rule ' + n, es, w, d, path.join(' '), e, 'fixed', null, () => { const r = linesFor(d, path, true, n, w, e); if (r.err) return r.err; return apply(r.lines); });
  }
  function ifPage() {
    const path = ['network', 'interface', 'ethernet']; const arr = P.get(d.c, path) || []; const cols = IFC(d);
    const t = h('table', { class: 'pg-tbl' }, h('tr', null, cols.map(c => h('th', null, c[0]))));
    for (const p of P.PORTS) { const e = P.ent(arr, p) || { '@name': p };
      t.append(selectable(h('tr', { class: P.ent(arr, p) ? '' : 'ghost' }, cols.map((c, j) => h('td', null, j === 0 ? h('a', { href: '#', onclick: ev => { ev.preventDefault(); editEth(p); } }, p) : c[1](e)))), p));
      for (const u of ((e.layer3 || {}).units) || []) { const ue = Object.assign({ '@sub': 1 }, u);
        t.append(selectable(h('tr', { class: 'pg-subrow' }, cols.map((c, j) => h('td', null, j === 0 ? h('a', { href: '#', onclick: ev => { ev.preventDefault(); editSub(p, u['@name']); } }, '  ' + u['@name']) : c[1](ue)))), u['@name'])); } }
    const selEth = st.sel && /^ethernet1\/\d$/.test(st.sel) ? st.sel : st.sel && st.sel.includes('.') ? st.sel.split('.')[0] : null;
    const isSub = st.sel && st.sel.includes('.');
    const bar = h('div', { class: 'pg-bar' },
      h('button', { type: 'button', disabled: !selEth || !(P.ent(arr, selEth) || {}).layer3, title: 'select a Layer3 interface first', onclick: () => editSub(selEth, null) }, '＋ Add Subinterface'),
      h('button', { type: 'button', disabled: !st.sel || !P.ent(arr, selEth || ''), onclick: () => { askBox('Delete', 'Are you sure you want to delete ' + st.sel + '?', () => { const er = apply(isSub ? ['delete network interface ethernet ' + q(selEth) + ' layer3 units ' + q(st.sel)] : ['delete network interface ethernet ' + q(st.sel)]); if (er) msgBox('Error', er); else st.sel = null; }); } }, '− Delete'));
    return h('div', null, bar, h('div', { class: 'pg-tw' }, t), h('div', { class: 'pg-note' }, 'Interface Type: choose Layer3 to use the port as a routed interface. Zone and virtual router membership are set in the interface window (Config section).'));
  }
  function editEth(p) {
    const path = ['network', 'interface', 'ethernet']; const arr = P.get(d.c, path) || []; const e = P.ent(arr, p);
    const es = P.entSchema(P.schemaAt(path).s); const w = clone(e || { '@name': p });
    const body = h('div', { class: 'pg-form' }); const typ = h('select', null, h('option', { value: '' }, 'None'), h('option', { value: 'layer3' }, 'Layer3')); typ.value = w.layer3 ? 'layer3' : '';
    const pane = h('div');
    const drawP = () => { pane.innerHTML = ''; if (typ.value === 'layer3') { w.layer3 = w.layer3 || {}; const l3 = P.schemaAt(path.concat([p, 'layer3'])).s;
        pane.append(ifExtra(w, d), fields(l3, w.layer3, d, 'network interface ethernet layer3', e && e.layer3, Object.keys(l3.k).filter(k => k !== 'units'))); }
      pane.append(fields(es, w, d, 'network interface ethernet', e, ['comment', 'link-state'])); };
    typ.addEventListener('change', () => { if (!typ.value) delete w.layer3; drawP(); });
    body.append(h('div', { class: 'pg-row' }, h('label', null, 'Interface Name'), h('div', { class: 'pg-ctl' }, h('b', null, p))), h('div', { class: 'pg-row' }, h('label', null, 'Interface Type'), h('div', { class: 'pg-ctl' }, typ)), pane); drawP();
    modal('Ethernet Interface', body, [['OK', close => { if (!typ.value) { delete w['@zone']; delete w['@vr']; } const r = linesFor(d, path, true, p, w, e); if (r.err) return r.err; if (!typ.value && e) { const z = zoneOf(d.c, p), v = vrOf(d.c, p); if (z) r.lines.push('delete zone ' + q(z) + ' network layer3 ' + p); if (v) r.lines.push('delete network virtual-router ' + q(v) + ' interface ' + p); } const er = apply(r.lines); if (er) return er; close(); return null; }, true], ['Cancel', close => close()]], true);
  }
  function editSub(p, sub) {
    const path = ['network', 'interface', 'ethernet']; const arr = P.get(d.c, path) || []; const e = P.ent(arr, p); if (!e || !e.layer3) return;
    const usch = P.entSchema(P.schemaAt(path.concat([p, 'layer3', 'units'])).s); const units = e.layer3.units || []; const u = sub ? P.ent(units, sub) : null;
    const w = clone(u || { '@name': p + '.' });
    entryModal('Layer3 Subinterface', usch, w, d, 'network interface ethernet layer3 units', u, sub ? 'fixed' : 'name', 'sub', () => {
      if (!sub && P.ent(units, w['@name'])) return w['@name'] + ' already exists';
      if (!w['@name'].startsWith(p + '.')) return w['@name'] + ' does not belong to ' + p;
      const pw = clone(e); pw.layer3.units = (pw.layer3.units || []).filter(x => x['@name'] !== (sub || '')); pw.layer3.units.push(w);
      const r = linesFor(d, path, true, p, pw, e); if (r.err) return r.err; const er = apply(r.lines); if (!er) st.sel = w['@name']; return er; });
  }
  function genCert() {
    const n = h('input'), cn = h('input'), ca = h('input', { type: 'checkbox' });
    const row = (l, c) => h('div', { class: 'pg-row' }, h('label', null, l), h('div', { class: 'pg-ctl' }, c));
    modal('Generate Certificate', h('div', { class: 'pg-form' }, row('Certificate Name', n), row('Common Name', cn), row('Signed By', h('i', null, '(self-signed)')), row('Certificate Authority', ca), row('Algorithm', 'RSA 2048')), [['Generate', close => {
      if (!n.value.trim() || !cn.value.trim()) return 'Certificate Name and Common Name are required';
      const out = opRun('request certificate generate certificate-name ' + q(n.value.trim()) + ' name ' + q(cn.value.trim()) + ' algorithm RSA rsa-nbits 2048' + (ca.checked ? ' ca yes' : ''));
      if (/invalid|error|unknown/i.test(out)) return out; close(); changed(); modal('Generate Certificate', h('pre', null, out), [['Close', c => c()]]); return null; }, true], ['Cancel', close => close()]]);
  }
  function commitDlg() {
    const out = h('pre', { class: 'pg-log' }, pending() ? 'Commit the candidate configuration to make it the running configuration.\nUse "Preview Changes" to see what will change.' : 'There are no changes to commit.');
    const m = modal('Commit', out, [
      ['Preview Changes', () => { out.textContent = opRun('show config diff') || '(no differences)'; return null; }],
      ['Validate Commit', () => { out.textContent = P.cfgRun(d, 'validate'); return null; }],
      ['Commit', () => { out.textContent = P.commit(d, []); onChange && onChange(); draw(); m.err.textContent = ''; return null; }, true],
      ['Close', close => close()]], true);
  }
  function configMenu() {
    const out = h('pre', { class: 'pg-log' }, 'Revert Changes: discard every candidate change and load the running configuration again.');
    modal('Config', out, [['Revert Changes', () => { if (!pending()) { out.textContent = 'There are no changes to revert.'; return null; } out.textContent = P.cfgRun(d, 'revert config'); changed(); return null; }], ['Show running config (set)', () => { out.textContent = P.fmtSet(d.run).join('\n') || '(empty)'; return null; }], ['Close', close => close()]], true);
  }
  draw();
};

/* ---------- styles ---------- */
P.guiCss = `
.pgui button,.pg-modal button{border-radius:3px;border:1px solid #b7c2cf;background:#fff;color:#1d2733;padding:4px 10px}
.pgui button:hover,.pg-modal button:hover{border-color:#2c6fb0}
.pgui{display:flex;flex-direction:column;height:100%;min-height:0;background:#eef1f5;color:#1d2733;font:13px/1.35 system-ui,-apple-system,'Segoe UI',Roboto,Arial,sans-serif}
.pgui button{font:inherit;cursor:pointer}
.pg-top{display:flex;align-items:center;gap:2px;background:#1f3a5a;padding:0 8px;min-height:38px;flex-wrap:wrap}
.pg-top>button{background:transparent;border:0;border-radius:0;color:#cfe0f2;padding:10px 12px;border-bottom:3px solid transparent}
.pg-top>button.on{color:#fff;border-bottom-color:#f0a030;background:rgba(255,255,255,.06)}
.pg-logo{color:#fff;font-weight:700;margin-right:14px;letter-spacing:.5px}
.pg-sp{flex:1}
.pg-top .pg-commit{background:#2c5a86;color:#fff;border-radius:3px;padding:6px 14px;margin:4px}
.pg-top .pg-commit.pend{background:#e08a1e}
.pg-top .pg-cfg{color:#cfe0f2}
.pg-body{flex:1;display:flex;min-height:0}
.pg-nav{width:190px;flex:none;background:#fff;border-right:1px solid #d0d7e0;overflow:auto;padding:6px 0}
.pg-nav a{display:block;padding:6px 14px;color:#1d2733;text-decoration:none;border-left:3px solid transparent}
.pg-nav a.on{background:#e3edf8;border-left-color:#2c6fb0;font-weight:600}
.pg-nav a:hover{background:#f1f5fa}
.pg-navh{padding:10px 14px 4px;color:#6b7a8c;font-size:11px;text-transform:uppercase;letter-spacing:.5px}
.pg-main{flex:1;overflow:auto;padding:10px 14px;min-width:0}
.pg-h{display:flex;align-items:baseline;gap:12px;margin-bottom:8px}.pg-h b{font-size:16px}.pg-host{color:#6b7a8c;font-size:12px}
.pg-bar{display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin:6px 0}
.pg-bar button,.pg-mbtn button,.pg-btn,.pg-tabs button,.pg-add button{background:#fff;border:1px solid #b7c2cf;border-radius:3px;padding:4px 10px;color:#1d2733}
.pg-bar button:disabled{opacity:.45;cursor:default}
.pgui button.pri,.pg-modal button.pri{background:#2c6fb0;border-color:#2c6fb0;color:#fff}
.pg-tw{overflow:auto;background:#fff;border:1px solid #d0d7e0}
.pg-tbl{border-collapse:collapse;width:100%;font-size:12.5px}
.pg-tbl th{background:#e9eef4;text-align:left;padding:5px 8px;border-bottom:1px solid #cdd6e0;white-space:nowrap;font-weight:600}
.pg-tbl td{padding:5px 8px;border-bottom:1px solid #edf0f4;vertical-align:top}
.pg-tbl tr.sel td{background:#d8e8fa}.pg-tbl tr.dis td{color:#9aa6b4;font-style:italic}.pg-tbl tr.ghost td{color:#8c98a6}
.pg-tbl tr.pg-def td{background:#f6f7f9;color:#4a5866}.pg-tbl tr.pg-subrow td:first-child{padding-left:22px}
.pg-tbl a{color:#1f63a8;text-decoration:none}.pg-tbl a:hover{text-decoration:underline}
.pg-tbl.sm{font-size:12px}.pg-n{color:#8c98a6;width:22px}.pg-sum{color:#4a5866;max-width:520px}
.pgui .pg-x,.pg-modal .pg-x{background:none;border:0;color:#b23b3b}
.pg-note{color:#6b7a8c;font-size:12px;margin-top:8px}
.pg-dash{display:grid;grid-template-columns:repeat(auto-fit,minmax(420px,1fr));gap:10px}
.pg-w{background:#fff;border:1px solid #d0d7e0}.pg-wt{background:#e9eef4;padding:6px 10px;font-weight:600}
.pg-w pre,.pg-log{margin:0;padding:8px 10px;font:12px/1.4 ui-monospace,Consolas,monospace;white-space:pre-wrap;word-break:break-word;background:#fff;max-height:60vh;overflow:auto}
.pg-log{border:1px solid #d0d7e0;min-height:120px}
.pg-bar input{border:1px solid #b7c2cf;border-radius:3px;padding:4px 8px;min-width:260px}
.pg-modal-bg{position:absolute;inset:0;background:rgba(20,30,45,.45);display:flex;align-items:flex-start;justify-content:center;z-index:50;padding-top:4vh}
.pg-modal{background:#fff;color:#1d2733;width:560px;max-width:96%;max-height:88vh;display:flex;flex-direction:column;box-shadow:0 10px 40px rgba(0,0,0,.35);border-radius:4px;font:13px/1.35 system-ui,-apple-system,'Segoe UI',Roboto,Arial,sans-serif}
.pg-modal.wide{width:780px}
.pg-mt{background:#1f3a5a;color:#fff;padding:8px 12px;font-weight:600;display:flex;justify-content:space-between;align-items:center;border-radius:4px 4px 0 0}
.pg-modal .pg-mx{background:none;border:0;color:#fff;font-size:15px;cursor:pointer}
.pg-mb{padding:10px 14px;overflow:auto;flex:1}
.pg-mbtn{display:flex;gap:6px;justify-content:flex-end;align-items:center;padding:8px 12px;border-top:1px solid #e1e6ec;flex-wrap:wrap}
.pg-err{color:#b23b3b;margin-right:auto;white-space:pre-wrap;font-size:12px;flex:1}
.pg-row{display:flex;gap:10px;align-items:flex-start;padding:3px 0}
.pg-row>label{width:190px;flex:none;color:#3d4b5a;padding-top:4px}
.pg-ctl{flex:1;min-width:0}
.pg-ctl input:not([type=checkbox]),.pg-ctl select{width:100%;max-width:340px;border:1px solid #b7c2cf;border-radius:3px;padding:4px 6px;font:inherit;background:#fff;color:#1d2733;box-sizing:border-box}
.pg-row.pg-cb input{margin-top:6px}
.pg-fs{border:1px solid #d5dce5;border-radius:3px;margin:6px 0;padding:4px 10px 6px}
.pg-fs legend{color:#2c5a86;font-weight:600;padding:0 4px}
.pg-grp{border-left:3px solid #dce6f2;padding-left:8px;margin:4px 0}
.pg-mem{display:flex;flex-wrap:wrap;gap:4px;align-items:center}
.pg-lp{display:flex;flex-direction:column;gap:4px;max-width:420px}.pg-any{display:inline-flex;gap:4px;align-items:center;font-weight:600}.pg-lpsel{max-width:220px}
.pg-lpg{border:1px solid #c3ccd7;background:#fff;min-height:90px;max-height:170px;overflow:auto}.pg-lpg.off{background:#f1f3f6;color:#9aa6b4}
.pg-lph{background:#e9eef4;padding:4px 6px;font-size:11px;font-weight:600;letter-spacing:.3px;border-bottom:1px solid #c3ccd7;display:flex;gap:4px;align-items:center;position:sticky;top:0}
.pg-lpr{display:flex;gap:6px;align-items:center;padding:3px 6px;border-bottom:1px solid #eef1f5}.pg-lpr:hover{background:#f1f5fa}.pg-lpin{flex:1}
.pg-lpb{display:flex;gap:6px}.pg-lpb button{font-size:12px;padding:2px 8px}.pg-lpb button:disabled{opacity:.45}
.pg-row.pg-top-al{align-items:flex-start}
.pg-kv{border-collapse:collapse;width:100%}.pg-kv th{text-align:left;font-weight:400;color:#4a5866;padding:3px 10px;width:45%;border-bottom:1px solid #f0f2f5}.pg-kv td{padding:3px 10px;border-bottom:1px solid #f0f2f5}
.pg-wt{display:flex;justify-content:space-between;align-items:center}.pgui .pg-wr{border:0;background:none;padding:0 4px;color:#5a6b7d}
.pg-wcol{display:flex;flex-direction:column;gap:10px}
.pg-ports{display:flex;gap:4px;flex-wrap:wrap;padding:10px}.pg-port{width:42px;height:30px;display:flex;align-items:center;justify-content:center;font-size:11px;border-radius:2px;color:#fff}.pg-port.up{background:#3c9a3c}.pg-port.dn{background:#c94a3c}
.pg-leg{padding:0 10px 8px;font-size:11px;color:#6b7a8c}.pg-leg i{display:inline-block;width:10px;height:10px;border-radius:2px;vertical-align:middle}.pg-leg i.up{background:#3c9a3c}.pg-leg i.dn{background:#c94a3c}
.pg-res{display:grid;grid-template-columns:200px 1fr 40px;gap:8px;align-items:center;padding:6px 10px}.pg-resb{height:10px;background:#e9eef4;border-radius:2px;overflow:hidden}.pg-resb i{display:block;height:100%;background:#2c6fb0}
.pg-tbl.pg-grp tr.pg-gh th{text-align:center;background:#dfe6ee;border-bottom:0;font-size:11px;text-transform:uppercase;letter-spacing:.4px;color:#4a5866}
.pgui,.pg-modal{color-scheme:light}.pgui input[type=checkbox],.pg-modal input[type=checkbox]{accent-color:#2c6fb0}
.pg-act{font-weight:600}.pg-act.ok{color:#2e8b2e}.pg-act.no{color:#c0392b}
.pg-chip{background:#e3edf8;border:1px solid #bcd0e6;border-radius:12px;padding:1px 4px 1px 9px;display:inline-flex;align-items:center;gap:2px}
.pg-mem .pg-chip button{background:none;border:0;color:#5a6b7d;cursor:pointer;padding:0 4px}
.pg-add{display:inline-flex;gap:4px}.pg-add input{width:170px!important}
.pg-tabs{display:flex;gap:2px;border-bottom:1px solid #cdd6e0;margin:8px 0 6px;flex-wrap:wrap}
.pg-tabs button{border-radius:3px 3px 0 0;border-bottom:0;background:#eef1f5}
.pg-tabs button.on{background:#fff;border-color:#9fb3c8;font-weight:600}
.pg-inline{background:#fff;border:1px solid #d0d7e0;padding:0 0 8px}.pg-inline>.pg-fields,.pg-inline>.pg-bar{padding:4px 12px}
.pg-sub .pg-btn{margin-top:4px}
`;
})();
