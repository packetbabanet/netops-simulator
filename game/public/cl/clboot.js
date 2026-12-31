/* NetOps Cert Lab loader: the exam engines (~2.5 MB) load only when the player opens Cert Lab.
   Same-origin <script src> elements, so the CSP (script-src 'self') is unchanged.
   ans1.js (YAML/Jinja) stays in index.html: the game's DevOps track (dvo.js) needs it. */
(function () {
'use strict';
const FILES = ['rhel1.js?v=20261225a', 'rhel2.js?v=20261218c', 'rhel3.js?v=20261225a', 'rhel4.js?v=20261218c', 'rhcsa.js?v=20261218c',
  'ans2.js?v=20261225a', 'ans3.js?v=20261225a', 'rhce.js?v=20261225a',
  'ios1.js?v=20261219b', 'ios2.js?v=20261226a', 'ios3.js?v=20261220a', 'ios4.js?v=20261220a', 'ccna.js?v=20261220a', 'ccnp.js?v=20261220a',
  'pan1.js?v=20261226a', 'pan2.js?v=20261223a', 'pangui.js?v=20261226a', 'pcnse.js?v=20261221c',
  'fgt1.js?v=20261223a', 'fgt2.js?v=20261223a', 'fgtgui.js?v=20261226a', 'nse4.js?v=20261223a',
  'devops.js?v=20261231b', 'quiz.js?v=20261231b', 'qbank-devops.js?v=20261231b', 'certlab.js?v=20261231b'];
const TITLE = { az: 'Sertifikat laboratoriyası', en: 'Certification lab', ru: 'Сертификационная лаборатория' };
const FAIL = { az: 'Cert Lab yüklənmədi. Şəbəkəni yoxlayıb yenidən cəhd edin.', en: 'Cert Lab failed to load. Check the connection and try again.', ru: 'Cert Lab не загрузился. Проверьте соединение и попробуйте снова.' };
const lang = () => (['az', 'en', 'ru'].includes(window.LANG) ? window.LANG : 'az');
let loading = null;
function load() {
  if (loading) return loading;
  loading = FILES.reduce((p, f) => p.then(() => new Promise((ok, bad) => {
    const s = document.createElement('script');
    s.src = 'cl/' + f; s.async = false;
    s.onload = ok; s.onerror = () => bad(new Error(f));
    document.head.appendChild(s);
  })), Promise.resolve());
  loading.catch(() => { loading = null; });
  return loading;
}
function hud() {
  const h = document.querySelector('header.hud'); if (!h || document.getElementById('clBtn')) return;
  const b = document.createElement('button'); b.className = 'ib'; b.id = 'clBtn'; b.textContent = 'Cert Lab'; b.title = TITLE[lang()];
  b.style.cssText = 'border-color:#ff6b4a;color:#ffd36b;font-weight:600';
  b.onclick = () => {
    if (window.CertLab) { window.CertLab.open(); return; }
    b.disabled = true; b.textContent = 'Cert Lab…';
    load().then(() => { b.disabled = false; b.textContent = 'Cert Lab'; if (window.CertLab) { b.onclick = window.CertLab.open; window.CertLab.open(); } })
      .catch(() => { b.disabled = false; b.textContent = 'Cert Lab'; b.title = FAIL[lang()]; alert(FAIL[lang()]); });
  };
  h.insertBefore(b, document.getElementById('lang'));
}
window.CLBOOT = { load };
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', hud); else hud();
})();
