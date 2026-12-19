/* NetOps Cert Lab: Ansible engine, part 1 (YAML, Jinja2, INI, vault cipher).
   Enough of each language for EX294-style work: block and flow YAML with YAML 1.1 scalars,
   Jinja2 expressions, filters, tests, if/for/set blocks, and a vault file format. */
(function () {
'use strict';
const A = window.ANS = window.ANS || {};

/* ---------- errors ---------- */
class AErr extends Error { constructor(msg, kind) { super(msg); this.kind = kind || 'error'; } }
A.AErr = AErr;
A.LIM = { range: 20000, str: 2000000, loop: 2000, retries: 200, depth: 30 };
const UNDEF = { __undef: true, toString() { throw new AErr("'" + (this.name || 'variable') + "' is undefined", 'undef'); } };
const undef = (name, owner) => Object.assign(Object.create(UNDEF), { name, owner });
const isU = v => v != null && typeof v === 'object' && v.__undef === true;
A.isU = isU; A.undef = undef;

/* ---------- YAML ---------- */
const BOOL_T = /^(true|True|TRUE|yes|Yes|YES|on|On|ON)$/, BOOL_F = /^(false|False|FALSE|no|No|NO|off|Off|OFF)$/;
function scalar(s) {
  if (s === '' || s === '~' || /^(null|Null|NULL)$/.test(s)) return null;
  if (BOOL_T.test(s)) return true; if (BOOL_F.test(s)) return false;
  if (/^0[0-7]+$/.test(s)) return parseInt(s, 8);
  if (/^0o[0-7]+$/.test(s)) return parseInt(s.slice(2), 8);
  if (/^[-+]?(0|[1-9]\d*)$/.test(s)) return Number(s);
  if (/^[-+]?(\d+\.\d*|\.\d+)([eE][-+]?\d+)?$/.test(s)) return Number(s);
  return s;
}
// strip a " #comment" that is outside quotes
function stripC(s) {
  let q = null;
  for (let i = 0; i < s.length; i++) { const c = s[i];
    if (q) { if (c === '\\' && q === '"') { i++; continue; } if (c === q) q = null; continue; }
    if (c === '"' || c === "'") { if (i === 0 || /[\s:[{,]/.test(s[i - 1])) q = c; continue; }
    if (c === '#' && (i === 0 || /\s/.test(s[i - 1]))) return s.slice(0, i).replace(/\s+$/, ''); }
  return s.replace(/\s+$/, '');
}
function unq(s, err) {
  if (s[0] === "'") { if (!/'$/.test(s) || s.length < 2) err('found unexpected end of stream while scanning a quoted scalar'); return s.slice(1, -1).replace(/''/g, "'"); }
  if (!/"$/.test(s) || s.length < 2) err('found unexpected end of stream while scanning a quoted scalar');
  return s.slice(1, -1).replace(/\\(["\\/bfnrt]|u[0-9a-fA-F]{4})/g, (m, c) => ({ '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' }[c] || String.fromCharCode(parseInt(c.slice(1), 16))));
}
// key: value split (the key may be quoted); returns null when the line is not a mapping entry
function splitKey(t) {
  let m;
  if ((m = t.match(/^"((?:[^"\\]|\\.)*)"\s*:(?:\s+|$)(.*)$/)) || (m = t.match(/^'((?:[^']|'')*)'\s*:(?:\s+|$)(.*)$/))) return [m[1], m[2]];
  if (/^[[{"'|>&*!%@`]/.test(t) && !/^!/.test(t)) return null;
  m = t.match(/^([^#]*?[^\s#]|[^\s#:]):(?:\s+(.*)|$)/); if (!m) return null;
  if (/^-\s/.test(t)) return null;
  return [m[1].trim(), (m[2] || '').trim()];
}
A.yaml = function (src, file) {
  file = file || '<string>';
  const raw = String(src).replace(/\r/g, '').split('\n');
  const L = [];
  for (let i = 0; i < raw.length; i++) { const r = raw[i]; if (/^\s*(#.*)?$/.test(r)) continue; if (/^(---|\.\.\.)(\s.*)?$/.test(r)) { if (r.startsWith('...')) break; if (L.length) break; continue; }
    const ind = r.match(/^ */)[0].length; if (r[ind] === '\t') throw yerr("found character '\\t' that cannot start any token", i, ind);
    L.push({ ind, t: r.slice(ind), ln: i }); }
  let p = 0;
  function yerr(msg, ln, col) { const line = raw[ln] || ''; return new AErr('Syntax Error while loading YAML.\n  ' + msg + '\n\nThe error appears to be in \'' + file + "': line " + (ln + 1) + ', column ' + ((col || 0) + 1) + ', but may\nbe elsewhere in the file depending on the exact syntax problem.\n\nThe offending line appears to be:\n\n' + (raw[ln - 1] != null ? raw[ln - 1] + '\n' : '') + line + '\n' + ' '.repeat(col || 0) + '^ here', 'yaml'); }
  function blockScalar(head, parentInd, ln) {
    const lit = head[0] === '|', chomp = head.includes('-') ? '-' : head.includes('+') ? '+' : '';
    const startLn = ln + 1; let j = startLn, ind = null; const out = [];
    for (; j < raw.length; j++) { const r = raw[j]; if (/^\s*$/.test(r)) { out.push(''); continue; } const k = r.match(/^ */)[0].length; if (k <= parentInd) break; if (ind == null) ind = k; if (k < ind) break; out.push(r.slice(ind)); }
    while (p < L.length && L[p].ln < j) p++;
    while (out.length && out[out.length - 1] === '' && j <= raw.length) { out.pop(); }
    let s;
    if (lit) s = out.join('\n');
    else { s = ''; let prevBlank = false; out.forEach((l, i) => { if (l === '') { s += '\n'; prevBlank = true; } else if (/^\s/.test(l)) { s += (i ? '\n' : '') + l; prevBlank = false; } else { s += (i && !prevBlank && !s.endsWith('\n') ? ' ' : '') + l; prevBlank = false; } }); }
    return chomp === '-' ? s : s + (s ? '\n' : '');
  }
  function inline(v, ln, col) {
    v = stripC(v); if (v === '') return null;
    const err = m => { throw yerr(m, ln, col); };
    if (v[0] === '"' || v[0] === "'") { const end = v[0] === '"' ? v.search(/(?<!\\)"(?=\s*$)/) : v.lastIndexOf("'"); if (end < 1) err('found unexpected end of stream while scanning a quoted scalar'); if (v.slice(end + 1).trim()) err('did not find expected key'); return unq(v, err); }
    if (v.startsWith('{{')) throw yerr('found unacceptable key (unhashable type)\n\nWe could be wrong, but this one looks like it might be an issue with\nmissing quotes. Always quote template expression brackets when they\nstart a value. For instance:\n\n    with_items:\n      - {{ foo }}\n\nShould be written as:\n\n    with_items:\n      - "{{ foo }}"', ln, col);
    if (v[0] === '[' || v[0] === '{') { const r = flow(v, 0, err); if (v.slice(r[1]).trim()) err('did not find expected node content'); return r[0]; }
    if (v[0] === '&' || v[0] === '*') err('anchors and aliases are not supported in this lab');
    if (/^(\||>)[-+]?\d*$/.test(v)) return null; // handled by the caller
    if (/:\s/.test(v) && !/^https?:/.test(v)) err('mapping values are not allowed in this context');
    return scalar(v);
  }
  function flow(s, i, err) {
    const ws = () => { while (i < s.length && /\s/.test(s[i])) i++; };
    const tok = (stop) => { ws(); if (s[i] === '"' || s[i] === "'") { const q = s[i]; let j = i + 1; for (; j < s.length; j++) { if (q === '"' && s[j] === '\\') { j++; continue; } if (s[j] === q) { if (q === "'" && s[j + 1] === "'") { j++; continue; } break; } } const v = unq(s.slice(i, j + 1), err); i = j + 1; return v; }
      if (s[i] === '[' || s[i] === '{') { const r = flow(s, i, err); i = r[1]; return r[0]; }
      let j = i; while (j < s.length && !stop.includes(s[j]) && !(s[j] === ':' && /[\s,}\]]/.test(s[j + 1] || ' ') && stop.includes('}'))) j++; const v = s.slice(i, j).trim(); i = j; return scalar(v); };
    if (s[i] === '[') { i++; const out = []; ws(); if (s[i] === ']') return [out, i + 1];
      for (;;) { out.push(tok(',]')); ws(); if (s[i] === ',') { i++; ws(); if (s[i] === ']') return [out, i + 1]; continue; } if (s[i] === ']') return [out, i + 1]; err("did not find expected ',' or ']'"); } }
    i++; const o = {}; ws(); if (s[i] === '}') return [o, i + 1];
    for (;;) { const k = tok(':,}'); ws(); let v = null; if (s[i] === ':') { i++; v = tok(',}'); } o[k] = v; ws(); if (s[i] === ',') { i++; ws(); if (s[i] === '}') return [o, i + 1]; continue; } if (s[i] === '}') return [o, i + 1]; err("did not find expected ',' or '}'"); }
  }
  function value(rest, ind, ln, col, ownInd) {
    // rest: text after "key:" or "- "; ownInd: indent the nested block must exceed
    let tag = null; let m;
    if ((m = rest.match(/^!(\S+)\s*(.*)$/))) { tag = m[1]; rest = m[2]; }
    if (/^[|>][-+]?\d*\s*(#.*)?$/.test(rest)) { const s = blockScalar(rest.trim(), ownInd, ln); return tag === 'vault' ? { __vault: s.trim() } : s; }
    if (rest === '' || /^#/.test(rest)) {
      if (p < L.length && L[p].ind > ownInd) return node(L[p].ind);
      if (p < L.length && L[p].ind === ownInd && /^-(\s|$)/.test(L[p].t) && ownInd === ind) return seq(ownInd);
      return null; }
    const v = inline(rest, ln, col);
    if (p < L.length && L[p].ind > ownInd && typeof v === 'string' && !/^[[{"']/.test(rest)) { // multi-line plain scalar
      let s = v; while (p < L.length && L[p].ind > ownInd) { s += ' ' + stripC(L[p].t).trim(); p++; } return s; }
    if (p < L.length && L[p].ind > ownInd) { const x = L[p]; throw yerr('mapping values are not allowed in this context', x.ln, x.ind); }
    return v;
  }
  function map(ind) {
    const o = {};
    while (p < L.length && L[p].ind === ind) {
      const x = L[p]; if (/^-(\s|$)/.test(x.t)) break;
      const kv = splitKey(x.t); if (!kv) throw yerr("could not find expected ':'", x.ln, x.ind + x.t.length);
      p++; const [k, rest] = kv;
      if (!('__ln' in o)) Object.defineProperty(o, '__ln', { value: x.ln, enumerable: false });
      o[k] = value(rest, ind, x.ln, x.ind + x.t.indexOf(rest), ind);
    }
    if (p < L.length && L[p].ind > ind) { const x = L[p]; throw yerr('did not find expected key', x.ln, x.ind); }
    return o;
  }
  function seq(ind) {
    const a = [];
    while (p < L.length && L[p].ind === ind && /^-(\s|$)/.test(L[p].t)) {
      const x = L[p]; const rest = x.t.replace(/^-\s*/, ''); const off = x.t.length - rest.length;
      if (rest === '' || /^#/.test(rest)) { p++; a.push(p < L.length && L[p].ind > ind ? node(L[p].ind) : null); continue; }
      if (/^-(\s|$)/.test(rest)) { x.ind = ind + off; x.t = rest; a.push(seq(ind + off)); continue; }
      if (splitKey(rest) && !/^[[{"']/.test(rest.trim()) || /^["'][^"']*["']\s*:(\s|$)/.test(rest)) { x.ind = ind + off; x.t = rest; a.push(map(ind + off)); continue; }
      p++; a.push(value(rest, ind, x.ln, ind + off, ind + off - 1));
    }
    if (p < L.length && L[p].ind > ind) { const x = L[p]; throw yerr("did not find expected '-' indicator", x.ln, x.ind); }
    return a;
  }
  function node(ind) {
    const x = L[p]; if (!x) return null;
    if (/^-(\s|$)/.test(x.t)) return seq(x.ind);
    if (splitKey(x.t) && !/^[[{]/.test(x.t)) return map(x.ind);
    p++;
    if (/^[|>]/.test(x.t)) return blockScalar(x.t.trim(), x.ind - 1, x.ln);
    let s = x.t; const v = inline(s, x.ln, x.ind);
    if (typeof v === 'string') { while (p < L.length && L[p].ind >= ind && !splitKey(L[p].t)) { s += ' ' + stripC(L[p].t).trim(); p++; } return scalar(stripC(s)); }
    return v;
  }
  if (!L.length) return null;
  const out = node(L[0].ind);
  if (p < L.length) { const x = L[p]; throw yerr(x.ind < L[0].ind ? 'did not find expected key' : 'expected <document start>, but found another block', x.ln, x.ind); }
  return out;
};
// dump plain data as YAML (to_yaml, to_nice_yaml, ansible-inventory --list -y)
A.dumpYaml = function (v, ind = 0) {
  const sp = ' '.repeat(ind);
  const sc = x => x == null ? 'null' : typeof x === 'string' ? (x === '' || /^[\s\-?:,[\]{}#&*!|>'"%@`]|[:#]\s|\s$|^(true|false|yes|no|null|~|\d[\d.]*)$/i.test(x) || x.includes('\n') ? JSON.stringify(x) : x) : String(x);
  if (Array.isArray(v)) return v.length ? v.map(x => x && typeof x === 'object' && !Array.isArray(x) && Object.keys(x).length ? sp + '- ' + A.dumpYaml(x, ind + 2).replace(/^\s+/, '') : sp + '- ' + (x && typeof x === 'object' ? A.dumpYaml(x, ind + 2).replace(/^\s+/, '\n' + ' '.repeat(ind + 2)) : sc(x))).join('\n') : sp + '[]';
  if (v && typeof v === 'object') { const k = Object.keys(v); if (!k.length) return sp + '{}'; return k.map(key => { const x = v[key]; if (x && typeof x === 'object' && (Array.isArray(x) ? x.length : Object.keys(x).length)) return sp + key + ':\n' + A.dumpYaml(x, ind + (Array.isArray(x) ? 0 : 2)); return sp + key + ': ' + (x && typeof x === 'object' ? (Array.isArray(x) ? '[]' : '{}') : sc(x)); }).join('\n'); }
  return sp + sc(v);
};

/* ---------- INI (ansible.cfg, inventory) ---------- */
A.ini = function (src) {
  const out = { _order: [] }; let cur = null;
  for (const l0 of String(src || '').split('\n')) { const l = l0.replace(/\s[;#].*$/, '').trim(); if (!l || /^[;#]/.test(l)) continue;
    const m = l.match(/^\[([^\]]+)\]$/); if (m) { cur = m[1].trim(); if (!out[cur]) { out[cur] = { _lines: [] }; out._order.push(cur); } continue; }
    if (!cur) { cur = '_top'; if (!out[cur]) { out[cur] = { _lines: [] }; out._order.push(cur); } }
    out[cur]._lines.push(l); const kv = l.match(/^([^=\s]+)\s*=\s*(.*)$/); if (kv) out[cur][kv[1].trim()] = kv[2].trim(); }
  return out;
};

/* ---------- Jinja2 ---------- */
// tokenizer for expressions
function lex(s) {
  const T = []; let i = 0;
  while (i < s.length) { const c = s[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === '"' || c === "'") { let j = i + 1, v = ''; while (j < s.length && s[j] !== c) { if (s[j] === '\\') { j++; v += { n: '\n', t: '\t' }[s[j]] || s[j]; } else v += s[j]; j++; } if (j >= s.length) throw new AErr('template error while templating string: unexpected end of template'); T.push({ t: 's', v }); i = j + 1; continue; }
    let m = s.slice(i).match(/^\d+(\.\d+)?/); if (m) { T.push({ t: 'n', v: Number(m[0]) }); i += m[0].length; continue; }
    m = s.slice(i).match(/^[A-Za-z_][\w]*/); if (m) { T.push({ t: 'id', v: m[0] }); i += m[0].length; continue; }
    m = s.slice(i).match(/^(\/\/|\*\*|==|!=|<=|>=|[-+*/%~|.,:()[\]{}<>=])/); if (m) { T.push({ t: 'op', v: m[0] }); i += m[0].length; continue; }
    throw new AErr("template error while templating string: unexpected char '" + c + "'"); }
  return T;
}
function parseExpr(src) {
  const T = lex(src); let i = 0;
  const pk = (v, t) => T[i] && (v == null || T[i].v === v) && (t == null || T[i].t === t);
  const eat = (v, t) => { if (!pk(v, t)) throw new AErr('template error while templating string: expected token \'' + (v || t) + "', got '" + (T[i] ? T[i].v : 'end of statement block') + "'. String: {{ " + src + ' }}'); return T[i++]; };
  const isKw = w => pk(w, 'id');
  function cond() { let a = or(); if (isKw('if')) { i++; const c = or(); let b = { k: 'lit', v: undef('else') }; if (isKw('else')) { i++; b = cond(); } return { k: 'if', c, a, b }; } return a; }
  function or() { let a = and(); while (isKw('or')) { i++; a = { k: 'or', a, b: and() }; } return a; }
  function and() { let a = not(); while (isKw('and')) { i++; a = { k: 'and', a, b: not() }; } return a; }
  function not() { if (isKw('not')) { i++; return { k: 'not', a: not() }; } return cmp(); }
  function cmp() { let a = add();
    for (;;) { if (pk(null, 'op') && /^(==|!=|<|>|<=|>=)$/.test(T[i].v)) { const op = T[i++].v; a = { k: 'cmp', op, a, b: add() }; continue; }
      if (isKw('in')) { i++; a = { k: 'in', a, b: add() }; continue; }
      if (isKw('not') && T[i + 1] && T[i + 1].v === 'in') { i += 2; a = { k: 'not', a: { k: 'in', a, b: add() } }; continue; }
      if (isKw('is')) { i++; let neg = false; if (isKw('not')) { i++; neg = true; } const name = eat(null, 'id').v; const args = []; if (pk('(')) { i++; while (!pk(')')) { args.push(cond()); if (pk(',')) i++; } i++; } else if (T[i] && (T[i].t === 's' || T[i].t === 'n')) args.push({ k: 'lit', v: T[i++].v }); a = { k: 'test', name, a, args, neg }; continue; }
      return a; } }
  function add() { let a = mul(); while (pk(null, 'op') && /^[-+~]$/.test(T[i].v)) { const op = T[i++].v; a = { k: 'bin', op, a, b: mul() }; } return a; }
  function mul() { let a = unary(); while (pk(null, 'op') && /^(\*|\/|\/\/|%)$/.test(T[i].v)) { const op = T[i++].v; a = { k: 'bin', op, a, b: unary() }; } return a; }
  function unary() { if (pk('-')) { i++; return { k: 'neg', a: unary() }; } return filt(); }
  function filt() { let a = post(); while (pk('|')) { i++; const name = eat(null, 'id').v; const args = []; const kw = {}; if (pk('(')) { i++; while (!pk(')')) { if (T[i].t === 'id' && T[i + 1] && T[i + 1].v === '=') { const k = T[i].v; i += 2; kw[k] = cond(); } else args.push(cond()); if (pk(',')) i++; else if (!pk(')')) eat(')'); } i++; } a = { k: 'filter', name, a, args, kw }; } return a; }
  function post() { let a = prim();
    for (;;) { if (pk('.')) { i++; const n = eat(null, 'id'); a = { k: 'attr', a, n: n.v }; continue; }
      if (pk('[')) { i++; const ix = cond(); eat(']'); a = { k: 'idx', a, ix }; continue; }
      if (pk('(')) { i++; const args = []; const kw = {}; while (!pk(')')) { if (T[i].t === 'id' && T[i + 1] && T[i + 1].v === '=') { const k = T[i].v; i += 2; kw[k] = cond(); } else args.push(cond()); if (pk(',')) i++; else if (!pk(')')) eat(')'); } i++; a = { k: 'call', f: a, args, kw }; continue; }
      return a; } }
  function prim() { const x = T[i]; if (!x) throw new AErr('template error while templating string: unexpected end of template. String: {{ ' + src + ' }}');
    if (x.t === 's' || x.t === 'n') { i++; return { k: 'lit', v: x.v }; }
    if (x.t === 'id') { i++; if (/^(true|True)$/.test(x.v)) return { k: 'lit', v: true }; if (/^(false|False)$/.test(x.v)) return { k: 'lit', v: false }; if (/^(none|None)$/.test(x.v)) return { k: 'lit', v: null }; return { k: 'var', n: x.v }; }
    if (x.v === '(') { i++; const e = cond(); eat(')'); return e; }
    if (x.v === '[') { i++; const items = []; while (!pk(']')) { items.push(cond()); if (pk(',')) i++; else if (!pk(']')) eat(']'); } i++; return { k: 'list', items }; }
    if (x.v === '{') { i++; const items = []; while (!pk('}')) { const k = cond(); eat(':'); items.push([k, cond()]); if (pk(',')) i++; else if (!pk('}')) eat('}'); } i++; return { k: 'dict', items }; }
    throw new AErr("template error while templating string: unexpected '" + x.v + "'. String: {{ " + src + ' }}'); }
  const e = cond(); if (i < T.length) throw new AErr("template error while templating string: expected token 'end of print statement', got '" + T[i].v + "'. String: {{ " + src + ' }}');
  return e;
}
const truthy = v => !(v == null || v === false || v === 0 || v === '' || isU(v) || (Array.isArray(v) && !v.length) || (typeof v === 'object' && !Array.isArray(v) && !isU(v) && !Object.keys(v).length));
A.truthy = truthy;
const str = v => { if (isU(v)) return String(v); if (v == null) return 'None'; if (v === true) return 'True'; if (v === false) return 'False'; if (typeof v === 'object') return pyRepr(v); return String(v); };
A.str = str;
function pyRepr(v) { if (v == null) return 'None'; if (v === true) return 'True'; if (v === false) return 'False'; if (typeof v === 'string') return "'" + v.replace(/\\/g, '\\\\').replace(/'/g, "\\'").replace(/\n/g, '\\n') + "'"; if (Array.isArray(v)) return '[' + v.map(pyRepr).join(', ') + ']'; if (typeof v === 'object') return '{' + Object.entries(v).map(([k, x]) => pyRepr(k) + ': ' + pyRepr(x)).join(', ') + '}'; return String(v); }
A.pyRepr = pyRepr;
const tname = v => v == null ? 'NoneType' : Array.isArray(v) ? 'list' : typeof v === 'object' ? 'dict' : typeof v === 'string' ? 'str' : typeof v === 'number' ? (Number.isInteger(v) ? 'int' : 'float') : 'bool';
function getAttr(o, k, label) {
  if (isU(o)) return undef(o.name || label, o.owner);
  if (o != null && typeof o === 'object' && Object.prototype.hasOwnProperty.call(o, k)) return o[k];
  if (Array.isArray(o) && /^\d+$/.test(String(k))) return o[+k] === undefined ? undef(label) : o[+k];
  if (typeof o === 'string' && /^\d+$/.test(String(k))) return o[+k];
  return undef(label, (o != null && typeof o === 'object' ? (Array.isArray(o) ? 'list' : 'dict') : tname(o)) + " object' has no attribute '" + k);
}
// password_hash keeps the clear text inside so the simulated login can check it; it looks like a SHA-512 crypt string
const B64 = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
A.mkHash = (pw, salt) => { salt = salt || Array.from({ length: 16 }, () => B64[Math.random() * 64 | 0]).join('');
  const bytes = Array.from(new TextEncoder().encode(String(pw))).slice(0, 63); let body = B64[bytes.length];
  bytes.forEach((b0, i) => { const b = b0 ^ salt.charCodeAt(i % salt.length); body += B64[b >> 2] + B64[((b & 3) << 4) | (i % 16)]; });
  let k = 0; while (body.length < 86) { body += B64[(k * 7 + salt.charCodeAt(k % salt.length) * 3) % 64]; k++; }
  return '$6$' + salt + '$' + body; };
A.unHash = h => { const m = /^\$6\$([^$]+)\$(.+)$/.exec(h || ''); if (!m) return null; const salt = m[1], body = m[2]; const len = B64.indexOf(body[0]); if (len < 0 || body.length < 1 + 2 * len) return null; const bytes = [];
  for (let i = 0; i < len; i++) { const a = B64.indexOf(body[1 + 2 * i]), b = B64.indexOf(body[2 + 2 * i]); if (a < 0 || b < 0 || (b & 15) !== (i % 16)) return null; bytes.push(((a << 2) | (b >> 4)) ^ salt.charCodeAt(i % salt.length)); }
  try { return new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array(bytes)); } catch (e) { return null; } };

const FILTERS = {
  default: (v, d = '', b = false) => isU(v) || (b && !truthy(v)) ? d : v, d: (v, d = '', b = false) => FILTERS.default(v, d, b),
  mandatory: v => { if (isU(v)) throw new AErr('Mandatory variable ' + "'" + (v.name || '') + "' not defined."); return v; },
  lower: v => str(v).toLowerCase(), upper: v => str(v).toUpperCase(), capitalize: v => { const s = str(v); return s.charAt(0).toUpperCase() + s.slice(1).toLowerCase(); },
  title: v => str(v).replace(/\w\S*/g, w => w[0].toUpperCase() + w.slice(1).toLowerCase()), trim: v => str(v).trim(),
  int: (v, d = 0) => { const x = parseInt(str(v), 10); return Number.isNaN(x) ? d : x; }, float: (v, d = 0) => { const x = parseFloat(str(v)); return Number.isNaN(x) ? d : x; },
  string: v => str(v), bool: v => typeof v === 'boolean' ? v : BOOL_T.test(str(v)) || str(v) === '1',
  length: v => isU(v) ? 0 : (Array.isArray(v) || typeof v === 'string') ? v.length : v && typeof v === 'object' ? Object.keys(v).length : 0, count: v => FILTERS.length(v),
  join: (v, sep = '') => (Array.isArray(v) ? v : []).map(str).join(sep), first: v => (Array.isArray(v) || typeof v === 'string') ? v[0] : undef('first'), last: v => (Array.isArray(v) || typeof v === 'string') ? v[v.length - 1] : undef('last'),
  list: v => Array.isArray(v) ? v : typeof v === 'string' ? v.split('') : v && typeof v === 'object' ? Object.keys(v) : [], sort: v => (Array.isArray(v) ? v.slice() : []).sort((a, b) => a > b ? 1 : a < b ? -1 : 0),
  unique: v => [...new Set(Array.isArray(v) ? v : [])], reverse: v => Array.isArray(v) ? v.slice().reverse() : str(v).split('').reverse().join(''),
  replace: (v, a, b) => str(v).split(str(a)).join(str(b)), split: (v, sep) => sep == null ? str(v).trim().split(/\s+/) : str(v).split(str(sep)),
  regex_replace: (v, re, rep = '') => str(v).replace(new RegExp(re, 'g'), str(rep).replace(/\\(\d)/g, '$$$1')), regex_search: (v, re) => { const m = str(v).match(new RegExp(re)); return m ? m[0] : null; },
  password_hash: (v, alg = 'sha512', salt) => { if (!/^sha512$/.test(str(alg))) throw new AErr('password_hash: the lab supports sha512'); return A.mkHash(str(v), salt && !isU(salt) ? str(salt).slice(0, 16) : undefined); },
  to_json: v => JSON.stringify(v), to_nice_json: v => JSON.stringify(v, null, 4), from_json: v => JSON.parse(str(v)), to_yaml: v => A.dumpYaml(v) + '\n', to_nice_yaml: v => A.dumpYaml(v) + '\n', from_yaml: v => A.yaml(str(v)),
  dict2items: (v, kn = 'key', vn = 'value') => Object.entries(v || {}).map(([k, x]) => ({ [kn]: k, [vn]: x })), items2dict: (v, kn = 'key', vn = 'value') => Object.fromEntries((v || []).map(x => [x[kn], x[vn]])),
  map: (v, f, ...a) => (v || []).map(x => typeof f === 'string' && FILTERS[f] ? FILTERS[f](x, ...a) : x), selectattr: (v, k, test = 'defined', val) => (v || []).filter(x => runTest(test, getAttr(x, k, k), [val])),
  rejectattr: (v, k, test = 'defined', val) => (v || []).filter(x => !runTest(test, getAttr(x, k, k), [val])), select: (v, test = 'truthy', val) => (v || []).filter(x => test === 'truthy' ? truthy(x) : runTest(test, x, [val])), reject: (v, test = 'truthy', val) => (v || []).filter(x => !(test === 'truthy' ? truthy(x) : runTest(test, x, [val]))),
  b64encode: v => btoa(unescape(encodeURIComponent(str(v)))), b64decode: v => decodeURIComponent(escape(atob(str(v)))), quote: v => "'" + str(v).replace(/'/g, "'\"'\"'") + "'",
  basename: v => str(v).split('/').pop(), dirname: v => str(v).replace(/\/[^/]*$/, ''), ternary: (v, a, b) => truthy(v) ? a : b,
  combine: (...a) => { const v = a.shift(); return Object.assign({}, v, ...a.filter(x => x && typeof x === 'object' && !Array.isArray(x))); },
  difference: (a, b) => (a || []).filter(x => !(b || []).includes(x)), union: (a, b) => [...new Set([...(a || []), ...(b || [])])], intersect: (a, b) => (a || []).filter(x => (b || []).includes(x)),
  min: v => Math.min(...(v || [])), max: v => Math.max(...(v || [])), sum: v => (v || []).reduce((s, x) => s + Number(x), 0), round: (v, p = 0) => Number(Number(v).toFixed(p)), abs: v => Math.abs(Number(v)),
  center: (v, w = 80) => { const s = str(v); const l = Math.max(0, w - s.length); return ' '.repeat(l >> 1) + s + ' '.repeat(l - (l >> 1)); }, indent: (v, w = 4) => str(v).replace(/\n/g, '\n' + ' '.repeat(w)),
  human_readable: v => { let x = Number(v); const u = ['Bytes', 'KB', 'MB', 'GB', 'TB']; let k = 0; while (x >= 1024 && k < 4) { x /= 1024; k++; } return x.toFixed(2) + ' ' + u[k]; },
  type_debug: v => tname(v), flatten: v => (v || []).flat(Infinity), zip: (a, b) => (a || []).map((x, i) => [x, (b || [])[i]]), product: (a, b) => (a || []).flatMap(x => (b || []).map(y => [x, y])),
  wordcount: v => str(v).trim().split(/\s+/).filter(Boolean).length, random: v => Array.isArray(v) ? v[Math.random() * v.length | 0] : Math.random() * Number(v) | 0, comment: v => str(v).split('\n').map(l => '# ' + l).join('\n'),
  hash: (v, alg = 'sha1') => { let h = 2166136261; for (const c of str(v)) h = Math.imul(h ^ c.charCodeAt(0), 16777619); return (h >>> 0).toString(16).padStart(8, '0').repeat(alg === 'md5' ? 4 : 5); }
};
A.FILTERS = FILTERS;
function runTest(name, v, args) {
  switch (name) {
    case 'defined': return !isU(v); case 'undefined': return isU(v); case 'none': return v === null; case 'string': return typeof v === 'string';
    case 'number': return typeof v === 'number'; case 'integer': return Number.isInteger(v); case 'mapping': return v != null && typeof v === 'object' && !Array.isArray(v) && !isU(v);
    case 'iterable': case 'sequence': return Array.isArray(v) || typeof v === 'string'; case 'boolean': return typeof v === 'boolean'; case 'true': return v === true; case 'false': return v === false;
    case 'equalto': case 'eq': case '==': return v == args[0]; case 'ne': case '!=': return v != args[0]; case 'lt': return v < args[0]; case 'gt': return v > args[0]; case 'le': return v <= args[0]; case 'ge': return v >= args[0];
    case 'in': return (args[0] || []).includes(v); case 'match': return new RegExp('^(?:' + args[0] + ')').test(str(v)); case 'search': return new RegExp(args[0]).test(str(v)); case 'regex': return new RegExp(args[0]).test(str(v));
    case 'odd': return v % 2 === 1; case 'even': return v % 2 === 0; case 'divisibleby': return v % args[0] === 0; case 'lower': return str(v) === str(v).toLowerCase(); case 'upper': return str(v) === str(v).toUpperCase();
    case 'failed': return !!(v && v.failed); case 'succeeded': case 'success': return !!(v && !v.failed); case 'changed': return !!(v && v.changed); case 'skipped': return !!(v && v.skipped);
    case 'exists': return !!(A.cur && A.cur.ctl && A.cur.ctl.fs[str(v)]); case 'subset': return (v || []).every(x => (args[0] || []).includes(x)); case 'superset': return (args[0] || []).every(x => (v || []).includes(x));
    default: throw new AErr("template error while templating string: no test named '" + name + "'");
  }
}
function ev(e, V) {
  switch (e.k) {
    case 'lit': return e.v;
    case 'var': return (e.n in V && V[e.n] !== undefined) ? V[e.n] : (A.GLOBALS[e.n] || undef(e.n));
    case 'attr': { const o = ev(e.a, V); return getAttr(o, e.n, e.n); }
    case 'idx': { const o = ev(e.a, V); const k = ev(e.ix, V); return getAttr(o, k, String(k)); }
    case 'list': return e.items.map(x => ev(x, V));
    case 'dict': return Object.fromEntries(e.items.map(([k, v]) => [str(ev(k, V)), ev(v, V)]));
    case 'if': return truthy(ev(e.c, V)) ? ev(e.a, V) : ev(e.b, V);
    case 'or': { const a = ev(e.a, V); return truthy(a) ? a : ev(e.b, V); }
    case 'and': { const a = ev(e.a, V); return truthy(a) ? ev(e.b, V) : a; }
    case 'not': return !truthy(ev(e.a, V));
    case 'neg': return -Number(ev(e.a, V));
    case 'cmp': { const a = ev(e.a, V), b = ev(e.b, V); if (isU(a)) String(a); if (isU(b)) String(b);
      switch (e.op) { case '==': return JSON.stringify(a) === JSON.stringify(b) || a == b && typeof a !== 'object'; case '!=': return !(JSON.stringify(a) === JSON.stringify(b) || a == b && typeof a !== 'object'); case '<': return a < b; case '>': return a > b; case '<=': return a <= b; default: return a >= b; } }
    case 'in': { const a = ev(e.a, V), b = ev(e.b, V); if (isU(b)) String(b); if (typeof b === 'string') return b.includes(str(a)); if (Array.isArray(b)) return b.some(x => x === a || (typeof x !== 'object' && x == a)); if (b && typeof b === 'object') return Object.prototype.hasOwnProperty.call(b, a); return false; }
    case 'test': { const a = ev(e.a, V); const r = runTest(e.name, a, e.args.map(x => ev(x, V))); return e.neg ? !r : r; }
    case 'bin': { const a = ev(e.a, V), b = ev(e.b, V); if (e.op !== '~') { if (isU(a)) String(a); if (isU(b)) String(b); }
      switch (e.op) { case '+': if (Array.isArray(a) && Array.isArray(b)) return a.concat(b); if (typeof a === 'number' && typeof b === 'number') return a + b; if (typeof a === 'string' && typeof b === 'string') return a + b; throw new AErr("Unexpected templating type error occurred on ({{ ... }}): unsupported operand type(s) for +: '" + tname(a) + "' and '" + tname(b) + "'");
        case '-': return a - b; case '*': if (typeof a === 'string') { if (a.length * Math.max(0, b) > A.LIM.str) throw new AErr('the string would be too long for the lab'); return a.repeat(Math.max(0, b | 0)); } return a * b; case '/': return a / b; case '//': return Math.floor(a / b); case '%': return a % b; default: return str(a) + str(b); } }
    case 'filter': { const f = FILTERS[e.name]; if (!f) throw new AErr("template error while templating string: Could not load \"" + e.name + "\": 'Invalid plugin FQCN (" + e.name + "): unable to locate collection'"); const a = ev(e.a, V); const args = e.args.map(x => ev(x, V));
      if (e.name === 'map' && e.kw.attribute) return (a || []).map(x => getAttr(x, ev(e.kw.attribute, V), ''));
      if (e.name === 'password_hash' && e.kw.salt) args[1] = ev(e.kw.salt, V);
      if (!/^(default|d|mandatory|length|count)$/.test(e.name) && isU(a)) String(a);
      return f(a, ...args); }
    case 'call': { const fn = e.f.k === 'var' ? e.f.n : null; const args = e.args.map(x => ev(x, V));
      if (fn === 'lookup' || fn === 'query' || fn === 'q') { const r = A.lookup(args[0], args.slice(1), V); return fn === 'lookup' ? (Array.isArray(r) ? r.join(',') : r) : (Array.isArray(r) ? r : [r]); }
      if (fn === 'range') { const [a0, b0, s0] = args.length === 1 ? [0, args[0], 1] : [args[0], args[1], args[2] || 1]; if (!s0 || Math.abs((b0 - a0) / s0) > A.LIM.range) throw new AErr('range() too big: the lab allows at most ' + A.LIM.range + ' items'); const r = []; for (let k = a0; s0 > 0 ? k < b0 : k > b0; k += s0) r.push(k); return r; }
      if (e.f.k === 'attr') { const o = ev(e.f.a, V); const m = e.f.n;
        if (typeof o === 'string') { if (m === 'split') return args.length ? o.split(args[0]) : o.trim().split(/\s+/); if (m === 'upper') return o.toUpperCase(); if (m === 'lower') return o.toLowerCase(); if (m === 'strip') return o.trim(); if (m === 'startswith') return o.startsWith(args[0]); if (m === 'endswith') return o.endsWith(args[0]); if (m === 'replace') return o.split(args[0]).join(args[1]); if (m === 'format') return o.replace(/\{\}/g, () => str(args.shift())); }
        if (o && typeof o === 'object' && !Array.isArray(o)) { if (m === 'items') return Object.entries(o); if (m === 'keys') return Object.keys(o); if (m === 'values') return Object.values(o); if (m === 'get') return Object.prototype.hasOwnProperty.call(o, args[0]) ? o[args[0]] : (args[1] === undefined ? null : args[1]); }
        if (Array.isArray(o) && m === 'index') return o.indexOf(args[0]); }
      throw new AErr("template error while templating string: '" + (fn || 'object') + "' is undefined"); }
  }
  throw new AErr('template error');
}
A.GLOBALS = {};
A.lookup = () => { throw new AErr('lookup is not available here'); };
A.evalExpr = (src, V) => ev(parseExpr(src), V);
// whole template: {{ }}, {% if/elif/else/endif for/endfor set %}, {# #}, with "-" whitespace control
function tparse(src) {
  const re = /(\{\{-?|\{%-?|\{#)([\s\S]*?)(-?\}\}|-?%\}|#\})/g; const out = []; let last = 0, m;
  while ((m = re.exec(src))) { let txt = src.slice(last, m.index); if (m[1].endsWith('-')) txt = txt.replace(/\s+$/, ''); if (out.length && out[out.length - 1].trimNext) txt = txt.replace(/^\s+/, '');
    if (txt) out.push({ k: 'txt', v: txt });
    const tag = { k: m[1][1] === '{' ? 'expr' : m[1][1] === '%' ? 'stmt' : 'com', v: m[2].trim(), trimNext: m[3].startsWith('-') };
    if (tag.k === 'stmt' && out.length && out[out.length - 1].k === 'txt' && !m[1].endsWith('-')) { /* jinja keeps text (trim_blocks off) but ansible templates use trim_blocks=True */ }
    if (tag.k === 'stmt') tag.trimBlock = true; out.push(tag); last = re.lastIndex; }
  let tail = src.slice(last); if (out.length && out[out.length - 1].trimNext) tail = tail.replace(/^\s+/, ''); if (tail) out.push({ k: 'txt', v: tail });
  // trim_blocks: the newline after a block tag is removed
  for (let i = 0; i < out.length; i++) if (out[i].trimBlock && out[i + 1] && out[i + 1].k === 'txt') out[i + 1].v = out[i + 1].v.replace(/^\n/, '');
  let i = 0;
  function body(ends) { const nodes = [];
    while (i < out.length) { const x = out[i];
      if (x.k === 'stmt') { const w = x.v.split(/\s+/)[0]; if (ends.includes(w)) return nodes; i++;
        if (w === 'if') { const br = [{ c: parseExpr(x.v.slice(2)), b: body(['elif', 'else', 'endif']) }]; let els = null;
          for (;;) { const y = out[i]; if (!y) throw new AErr("template error while templating string: Unexpected end of template. Jinja was looking for the following tags: 'elif' or 'else' or 'endif'."); const yw = y.v.split(/\s+/)[0]; i++; if (yw === 'elif') br.push({ c: parseExpr(y.v.slice(4)), b: body(['elif', 'else', 'endif']) }); else if (yw === 'else') els = body(['endif']); else break; }
          nodes.push({ k: 'if', br, els }); continue; }
        if (w === 'for') { const m2 = x.v.match(/^for\s+(\w+)(?:\s*,\s*(\w+))?\s+in\s+([\s\S]+?)(?:\s+if\s+([\s\S]+))?$/); if (!m2) throw new AErr('template error while templating string: bad for loop: {% ' + x.v + ' %}'); const b = body(['endfor', 'else']); let els = null; const y = out[i]; if (!y) throw new AErr("template error while templating string: Unexpected end of template. Jinja was looking for the following tags: 'endfor' or 'else'."); i++; if (y.v.startsWith('else')) { els = body(['endfor']); i++; }
          nodes.push({ k: 'for', a: m2[1], b2: m2[2], it: parseExpr(m2[3]), cond: m2[4] ? parseExpr(m2[4]) : null, b, els }); continue; }
        if (w === 'set') { const m2 = x.v.match(/^set\s+(\w+)\s*=\s*([\s\S]+)$/); if (!m2) throw new AErr('template error: bad set'); nodes.push({ k: 'set', n: m2[1], e: parseExpr(m2[2]) }); continue; }
        throw new AErr("template error while templating string: Encountered unknown tag '" + w + "'."); }
      i++; if (x.k === 'txt') nodes.push(x); else if (x.k === 'expr') nodes.push({ k: 'expr', e: parseExpr(x.v), src: x.v }); }
    if (ends.length) throw new AErr("template error while templating string: Unexpected end of template. Jinja was looking for the following tags: '" + ends.join("' or '") + "'.");
    return nodes; }
  return body([]);
}
function trender(nodes, V) { let s = '';
  for (const x of nodes) {
    if (x.k === 'txt') s += x.v;
    else if (x.k === 'expr') { const v = ev(x.e, V); s += str(v); }
    else if (x.k === 'if') { const b = x.br.find(y => truthy(ev(y.c, V))); if (b) s += trender(b.b, V); else if (x.els) s += trender(x.els, V); }
    else if (x.k === 'set') V[x.n] = ev(x.e, V);
    else if (x.k === 'for') { let it = ev(x.it, V); if (Array.isArray(it) && it.length > A.LIM.range) throw new AErr('the loop is too long for the lab'); if (A.__steps && Array.isArray(it) && (A.__steps += it.length) > 200000) throw new AErr('the template does too much work for the lab (nested loops)'); if (isU(it)) String(it); if (it && typeof it === 'object' && !Array.isArray(it)) it = x.b2 ? Object.entries(it) : Object.keys(it); if (typeof it === 'string') it = it.split('');
      const V2 = Object.create(V); const items = (it || []).filter(v => { if (!x.cond) return true; const V3 = Object.create(V); V3[x.a] = v; return truthy(ev(x.cond, V3)); });
      items.forEach((v, k) => { if (x.b2) { V2[x.a] = v[0]; V2[x.b2] = v[1]; } else V2[x.a] = v; V2.loop = { index: k + 1, index0: k, first: k === 0, last: k === items.length - 1, length: items.length, revindex: items.length - k }; s += trender(x.b, V2); });
      if (!items.length && x.els) s += trender(x.els, V); } }
  return s; }
const TC = new Map();
A.render = function (src, V) {
  if (typeof src !== 'string' || !/\{[{%#]/.test(src)) return src;
  const one = src.match(/^\s*\{\{([\s\S]*?)\}\}\s*$/); if (one && !one[1].includes('}}')) { const v = ev(parseExpr(one[1].replace(/^-|-$/g, '').trim()), V); if (isU(v)) String(v); return v; }
  let t = TC.get(src); if (!t) { t = tparse(src); if (TC.size > 500) TC.clear(); TC.set(src, t); }
  return trender(t, Object.create(V));
};
A.renderText = (src, V) => { const t = tparse(src); const top = !A.__steps; if (top) A.__steps = 1; try { return trender(t, Object.create(V)); } finally { if (top) A.__steps = 0; } };
// render every string inside a structure
A.deep = function (v, V) { if (typeof v === 'string') return A.render(v, V); if (Array.isArray(v)) return v.map(x => A.deep(x, V)); if (v && typeof v === 'object' && !v.__vault) { const o = {}; for (const [k, x] of Object.entries(v)) o[k] = A.deep(x, V); return o; } return v; };
A.cond = function (c, V) { if (typeof c === 'boolean') return c; if (c == null) return true; let s = String(c).trim(); const warn = /\{\{|\{%/.test(s); if (warn) { s = s.replace(/^\{\{\s*|\s*\}\}$/g, ''); }
  const r = ev(parseExpr(s), V); if (isU(r)) String(r); return { v: truthy(r), warn }; };

/* ---------- vault ---------- */
// $ANSIBLE_VAULT;1.1;AES256 followed by hex lines, like the real format; the cipher is a keyed stream (lab only)
function kstream(pw, salt, n) { const out = new Uint8Array(n); let h = 2166136261 ^ salt; for (const c of pw) h = Math.imul(h ^ c.charCodeAt(0), 16777619);
  for (let i = 0; i < n; i++) { h ^= h << 13; h ^= h >>> 17; h ^= h << 5; out[i] = (h >>> (i % 3 * 8)) & 255; } return out; }
function mac(pw, salt, data) { let h = 0x811c9dc5 ^ salt; for (const c of pw) h = Math.imul(h ^ c.charCodeAt(0), 16777619); for (const b of data) h = Math.imul(h ^ b, 16777619); return (h >>> 0).toString(16).padStart(8, '0'); }
A.vaultEncrypt = (text, pw, id) => { const data = new TextEncoder().encode(text); const salt = Math.random() * 0xffffffff >>> 0; const ks = kstream(pw, salt, data.length); const enc = data.map((b, i) => b ^ ks[i]);
  const hex = salt.toString(16).padStart(8, '0') + mac(pw, salt, data) + Array.from(enc, b => b.toString(16).padStart(2, '0')).join('');
  const body = Array.from(new TextEncoder().encode(hex), b => b.toString(16).padStart(2, '0')).join('').match(/.{1,80}/g).join('\n');
  return '$ANSIBLE_VAULT;' + (id ? '1.2;AES256;' + id : '1.1;AES256') + '\n' + body + '\n'; };
A.isVault = t => /^\$ANSIBLE_VAULT;1\.[12];AES256/.test(String(t || '').trim());
A.vaultDecrypt = (t, pw) => { const lines = String(t).trim().split('\n'); if (!A.isVault(lines[0])) return null; const hexhex = lines.slice(1).join('').replace(/\s/g, '');
  let hex = ''; try { for (let i = 0; i < hexhex.length; i += 2) hex += String.fromCharCode(parseInt(hexhex.slice(i, i + 2), 16)); } catch (e) { return null; }
  const salt = parseInt(hex.slice(0, 8), 16), m = hex.slice(8, 16), enc = hex.slice(16).match(/.{2}/g) || []; const ks = kstream(pw, salt, enc.length);
  const data = new Uint8Array(enc.map((x, i) => parseInt(x, 16) ^ ks[i])); if (mac(pw, salt, data) !== m) return null;
  try { return new TextDecoder().decode(data); } catch (e) { return null; } };
})();
