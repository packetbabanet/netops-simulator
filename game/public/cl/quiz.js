/* NetOps Cert Lab: written test engine (multiple choice and multi-select), data-driven.
   A bank is window.CLQ_BANKS[id] = { name, n, minutes, pass (percent), topics: { key: {az,en,ru} }, q: [...] }.
   A question: { t: topic, m: 1 when several answers are right, q: text, o: [options], a: [right option indexes], x: explanation }.
   Texts are {az,en,ru} objects or plain strings (commands, code). Each attempt draws a random subset spread over the
   topics, shuffles the options, and grades at the end with an explanation for every question.
   Rendering uses textContent / esc only, and listeners are attached in code (CSP: no inline handlers). */
(function () {
'use strict';
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const tx = (v, l) => v == null ? '' : typeof v === 'string' ? v : (v[l] || v.en || v.az || '');
const shuffle = (a, rnd) => { a = a.slice(); for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(rnd() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; };
const S = {
  az: { q: 'Sual', of: '/', multi: 'Bir neçə düzgün cavab seç', single: 'Bir cavab seç', prev: '← Əvvəlki', next: 'Növbəti →', finish: 'Testi bitir', left: 'cavabsız', confirm: 'Testi bitirib nəticəyə baxılsın? Cavabsız suallar: %n', score: 'Nəticə', right: 'Düzgün', yours: 'Sənin cavabın', none: '(cavab yoxdur)', expl: 'İzah', topic: 'Mövzu', byTopic: 'Mövzular üzrə', flag: 'İşarələ', flagged: 'işarəli', review: 'Yalnız səhvləri göstər', all: 'Hamısını göstər' },
  en: { q: 'Question', of: '/', multi: 'Choose all correct answers', single: 'Choose one answer', prev: '← Previous', next: 'Next →', finish: 'Finish test', left: 'unanswered', confirm: 'Finish the test and see the result? Unanswered questions: %n', score: 'Result', right: 'Correct', yours: 'Your answer', none: '(no answer)', expl: 'Explanation', topic: 'Topic', byTopic: 'By topic', flag: 'Flag', flagged: 'flagged', review: 'Show only mistakes', all: 'Show all' },
  ru: { q: 'Вопрос', of: '/', multi: 'Выберите все правильные ответы', single: 'Выберите один ответ', prev: '← Назад', next: 'Далее →', finish: 'Завершить тест', left: 'без ответа', confirm: 'Завершить тест и посмотреть результат? Вопросов без ответа: %n', score: 'Результат', right: 'Правильно', yours: 'Ваш ответ', none: '(нет ответа)', expl: 'Пояснение', topic: 'Тема', byTopic: 'По темам', flag: 'Отметить', flagged: 'отмечено', review: 'Только ошибки', all: 'Показать все' }
};
const CLQ = { seq: 0 };
// draw an attempt: about n questions, spread over the topics, options shuffled; keeps only indexes so it can be saved as JSON
CLQ.build = (bank, n, rnd) => {
  rnd = rnd || Math.random; n = Math.min(n || bank.n || 40, bank.q.length);
  const by = {}; bank.q.forEach((q, i) => (by[q.t] = by[q.t] || []).push(i));
  const keys = shuffle(Object.keys(by), rnd); for (const k of keys) by[k] = shuffle(by[k], rnd);
  const pick = []; while (pick.length < n) { let any = false; for (const k of keys) { if (pick.length >= n) break; if (by[k].length) { pick.push(by[k].shift()); any = true; } } if (!any) break; }
  return shuffle(pick, rnd).map(i => ({ i, o: shuffle(bank.q[i].o.map((_, k) => k), rnd), sel: [], fl: 0 }));
};
const same = (a, b) => a.length === b.length && a.every(x => b.includes(x));
// grading: one point per question; a multi-select question counts only when the chosen set is exactly right
CLQ.grade = (bank, items) => {
  const res = items.map(it => { const q = bank.q[it.i]; return { i: it.i, t: q.t, ok: same(it.sel.slice().sort(), q.a.slice().sort()), sel: it.sel.slice() }; });
  const score = res.filter(r => r.ok).length; const pct = items.length ? Math.round(score * 100 / items.length) : 0;
  const top = {}; for (const r of res) { const x = top[r.t] = top[r.t] || { n: 0, ok: 0 }; x.n++; if (r.ok) x.ok++; }
  return { res, score, total: items.length, pct, pass: pct >= (bank.pass || 70), top };
};
CLQ.validate = bank => { const bad = []; bank.q.forEach((q, i) => { const L = ['az', 'en', 'ru'];
  if (!bank.topics[q.t]) bad.push(i + ': topic ' + q.t); if (!Array.isArray(q.o) || q.o.length < 3) bad.push(i + ': options');
  if (!q.a.length || q.a.some(x => x < 0 || x >= q.o.length)) bad.push(i + ': answer'); if (!q.m && q.a.length !== 1) bad.push(i + ': single with ' + q.a.length + ' answers'); if (q.m && q.a.length < 2) bad.push(i + ': multi with one answer');
  for (const l of L) { if (!tx(q.q, l) || typeof q.q === 'string') bad.push(i + ': q.' + l); if (!tx(q.x, l) || typeof q.x === 'string') bad.push(i + ': x.' + l); q.o.forEach((o, k) => { if (!tx(o, l)) bad.push(i + ': o' + k + '.' + l); }); }
  if (new Set(q.o.map(o => tx(o, 'en'))).size !== q.o.length) bad.push(i + ': duplicate options'); }); return bad; };

/* ---------- UI: run(root, opts) — opts: { bank, lang, mode, state, onSave(state), onDone(G, state), onExit(), timerTick } ---------- */
// a saved attempt comes from localStorage: accept it only when every field has the expected shape
CLQ.okState = (bank, st) => { const int = x => Number.isInteger(x); if (!st || typeof st !== 'object' || !Array.isArray(st.items) || !st.items.length || !int(st.cur) || st.cur < 0 || st.cur >= st.items.length || !['exam', 'practice'].includes(st.mode) || typeof st.endAt !== 'number' || typeof st.started !== 'number') return false;
  return st.items.every(x => { const q = x && int(x.i) && bank.q[x.i]; if (!q || !Array.isArray(x.o) || !Array.isArray(x.sel) || (x.fl !== 0 && x.fl !== 1)) return false; const n = q.o.length;
    return x.o.length === n && x.o.every(int) && new Set(x.o).size === n && x.o.every(k => k >= 0 && k < n) && x.sel.every(k => int(k) && k >= 0 && k < n) && new Set(x.sel).size === x.sel.length && (q.m || x.sel.length <= 1); }); };
// only one attempt is live at a time: a newer run, or leaving the test (CLQ.stop), silences the old one and its timer
let live = 0, liveTm = null;
CLQ.stop = () => { live = 0; clearInterval(liveTm); liveTm = null; };
CLQ.run = (root, o) => {
  CLQ.stop(); const me = ++CLQ.seq; live = me;
  const B = o.bank, l = o.lang, t = k => (S[l] || S.en)[k]; const st = o.state; let tm = null; let showBad = false; let over = false;
  const alive = () => live === me && !over;
  const answered = () => st.items.filter(x => x.sel.length).length;
  const view = () => {
    const it = st.items[st.cur], q = B.q[it.i];
    root.innerHTML = `<div class="top"><b>Cert<i>Lab</i></b><span>${esc(o.title)} · ${esc(o.modeName)}</span><span class="sp"></span>${st.endAt ? '<span class="tm" data-tm></span>' : ''}<button class="pri" data-fin>${esc(t('finish'))}</button><button data-exit>${esc(o.exitName)}</button></div>
    <div class="home"><div class="qz"><div class="qnav">${st.items.map((x, k) => `<button data-j="${k}" class="${k === st.cur ? 'on ' : ''}${x.sel.length ? 'an ' : ''}${x.fl ? 'fl' : ''}">${k + 1}</button>`).join('')}</div>
    <div class="qhd"><b>${esc(t('q'))} ${st.cur + 1} ${t('of')} ${st.items.length}</b><span class="qt">${esc(tx(B.topics[q.t], l))}</span><span class="sp"></span><small>${answered()} / ${st.items.length} · ${st.items.length - answered()} ${esc(t('left'))}</small></div>
    <div class="qq"></div><div class="qhint">${esc(q.m ? t('multi') : t('single'))}</div>
    <div class="qo">${it.o.map((k, n) => `<label class="${it.sel.includes(k) ? 'on' : ''}"><input type="${q.m ? 'checkbox' : 'radio'}" name="qo" value="${k}"${it.sel.includes(k) ? ' checked' : ''}><span class="ql">${String.fromCharCode(65 + n)}</span><span class="qv"></span></label>`).join('')}</div>
    <div class="qbar"><button data-p${st.cur ? '' : ' disabled'}>${esc(t('prev'))}</button><button data-fl class="${it.fl ? 'on' : ''}">⚑ ${esc(t('flag'))}</button><span class="sp"></span><button class="pri" data-n${st.cur < st.items.length - 1 ? '' : ' disabled'}>${esc(t('next'))}</button></div></div></div>`;
    root.querySelector('.qq').textContent = tx(q.q, l);
    root.querySelectorAll('.qo .qv').forEach((el, n) => { el.textContent = tx(q.o[it.o[n]], l); });
    root.querySelectorAll('.qo input').forEach(inp => inp.addEventListener('change', () => { const k = +inp.value;
      if (q.m) it.sel = inp.checked ? it.sel.concat(k) : it.sel.filter(x => x !== k); else it.sel = [k];
      root.querySelectorAll('.qo label').forEach(lb => lb.classList.toggle('on', lb.querySelector('input').checked)); const nb = root.querySelector(`[data-j="${st.cur}"]`); nb.classList.toggle('an', it.sel.length > 0); o.onSave(st); }));
    root.querySelectorAll('[data-j]').forEach(b => b.addEventListener('click', () => { st.cur = +b.dataset.j; o.onSave(st); view(); }));
    root.querySelector('[data-p]').addEventListener('click', () => { if (st.cur) { st.cur--; o.onSave(st); view(); } });
    root.querySelector('[data-n]').addEventListener('click', () => { if (st.cur < st.items.length - 1) { st.cur++; o.onSave(st); view(); } });
    root.querySelector('[data-fl]').addEventListener('click', () => { it.fl = it.fl ? 0 : 1; o.onSave(st); view(); });
    root.querySelector('[data-fin]').addEventListener('click', () => { if (confirm(t('confirm').replace('%n', st.items.length - answered()))) done(); });
    root.querySelector('[data-exit]').addEventListener('click', () => { if (confirm(o.exitQ)) { CLQ.stop(); o.onSave(st, true); o.onExit(); } });
    tick();
  };
  const tick = () => { if (!alive()) { clearInterval(tm); return; } const el = root.querySelector('[data-tm]'); if (!el || !st.endAt) return; const ms = st.endAt - Date.now(); if (ms <= 0) { clearInterval(tm); alert(o.timeUp); done(); return; }
    const m = Math.floor(ms / 60000), s = Math.floor(ms / 1000) % 60; el.textContent = Math.floor(m / 60) + ':' + String(m % 60).padStart(2, '0') + ':' + String(s).padStart(2, '0'); };
  const done = () => { if (!alive()) return; over = true; clearInterval(tm); if (live === me) { clearInterval(liveTm); liveTm = null; } const G = CLQ.grade(B, st.items); o.onDone(G, st); result(G); };
  const result = G => {
    const rows = G.res.map((r, n) => { const q = B.q[r.i], it = st.items[n]; return { r, q, it, n }; }).filter(x => !showBad || !x.r.ok);
    root.innerHTML = `<div class="top"><b>Cert<i>Lab</i></b><span>${esc(o.title)} · ${esc(t('score'))}</span><span class="sp"></span><button data-back>${esc(o.backName)}</button></div>
    <div class="home"><div class="qz"><div class="big"><b>${G.score} / ${G.total}</b> <span style="color:var(--mut)">(${G.pct}%)</span> <span class="pf ${G.pass ? 'p' : 'f'}">${esc(G.pass ? o.passed : o.failed)}</span> <span style="color:var(--mut)">${esc(o.passName)}: ${B.pass}%</span></div>
    <h3>${esc(t('byTopic'))}</h3><table class="qtop">${Object.entries(G.top).map(([k, v]) => `<tr><td>${esc(tx(B.topics[k], l))}</td><td><b>${v.ok}</b>/${v.n}</td><td><div class="qbarp"><i style="width:${Math.round(v.ok * 100 / v.n)}%"></i></div></td></tr>`).join('')}</table>
    <div class="qbar"><button data-rv>${esc(showBad ? t('all') : t('review'))}</button><span class="sp"></span>${o.againName ? `<button class="pri" data-again>${esc(o.againName)}</button>` : ''}</div>
    <div class="qres">${rows.map(({ r, q, it, n }) => `<div class="qr ${r.ok ? 'ok' : 'bad'}"><h4>${r.ok ? '✅' : '❌'} ${esc(t('q'))} ${n + 1} <span class="qt">${esc(tx(B.topics[q.t], l))}</span></h4><p data-qq="${n}"></p>
      <ul>${it.o.map(k => `<li class="${q.a.includes(k) ? 'r' : ''}${r.sel.includes(k) && !q.a.includes(k) ? ' w' : ''}">${q.a.includes(k) ? '✔' : r.sel.includes(k) ? '✘' : '·'} <span data-qo="${n}:${k}"></span></li>`).join('')}</ul>
      ${r.sel.length ? '' : `<div class="qno">${esc(t('none'))}</div>`}<div class="qx"><b>${esc(t('expl'))}:</b> <span data-qx="${n}"></span></div></div>`).join('')}</div></div></div>`;
    for (const { q, n } of rows) { root.querySelector(`[data-qq="${n}"]`).textContent = tx(q.q, l); root.querySelector(`[data-qx="${n}"]`).textContent = tx(q.x, l); }
    root.querySelectorAll('[data-qo]').forEach(el => { const [n, k] = el.dataset.qo.split(':').map(Number); el.textContent = tx(B.q[st.items[n].i].o[k], l); });
    root.querySelector('[data-back]').addEventListener('click', () => { CLQ.stop(); o.onExit(); });
    root.querySelector('[data-rv]').addEventListener('click', () => { showBad = !showBad; result(G); });
    const ag = root.querySelector('[data-again]'); if (ag) ag.addEventListener('click', () => o.onAgain());
  };
  if (st.endAt) liveTm = tm = setInterval(tick, 1000); view();
  return { stop: () => clearInterval(tm) };
};
CLQ.css = `.qz{max-width:880px;margin:0 auto}.qnav{display:flex;flex-wrap:wrap;gap:4px;margin-bottom:14px}.qnav button{min-width:34px;padding:4px 6px;font-size:12px}.qnav button.an{background:#1f3b2c;border-color:#2f6b49}.qnav button.fl{box-shadow:inset 0 -3px 0 var(--gold)}.qnav button.on{outline:2px solid var(--acc,#4aa3ff)}
.qhd{display:flex;gap:10px;align-items:center;margin-bottom:10px}.qt{font-size:12px;color:var(--mut);border:1px solid #33415a;border-radius:10px;padding:1px 8px}.qq{font-size:16px;line-height:1.5;white-space:pre-wrap;margin:6px 0 6px}.qhint{color:var(--mut);font-size:12px;margin-bottom:10px}
.qo label{display:flex;gap:10px;align-items:flex-start;border:1px solid #2a3547;border-radius:8px;padding:10px 12px;margin-bottom:8px;cursor:pointer}.qo label.on{border-color:var(--acc,#4aa3ff);background:#16263b}.qo input{margin-top:3px}.ql{font-weight:700;color:var(--mut);min-width:16px}.qv{white-space:pre-wrap;font-family:inherit}
.qbar{display:flex;gap:8px;align-items:center;margin-top:12px}.qbar .sp{flex:1}.qbar button.on{border-color:var(--gold);color:var(--gold)}.qtop td{padding:3px 10px 3px 0}.qbarp{width:160px;height:8px;background:#26303f;border-radius:4px;overflow:hidden}.qbarp i{display:block;height:100%;background:#3fb27f}
.qres{margin-top:14px}.qr{border:1px solid #2a3547;border-radius:8px;padding:10px 14px;margin-bottom:10px}.qr.bad{border-color:#6b3030}.qr h4{margin:0 0 6px}.qr p{white-space:pre-wrap;margin:0 0 6px}.qr ul{list-style:none;padding:0;margin:0 0 6px}.qr li{padding:2px 0;white-space:pre-wrap}.qr li.r{color:#6fdc9f}.qr li.w{color:#ff8f8f}.qno{color:#ffb38f;font-size:12px}.qx{color:#c9d3e0;font-size:13px;margin-top:4px}`;
window.CLQ = CLQ; window.CLQ_BANKS = window.CLQ_BANKS || {};
})();
