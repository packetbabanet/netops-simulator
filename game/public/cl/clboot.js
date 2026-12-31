/* NetOps Cert Lab loader: the exam engines (~2.5 MB) load only when the player opens Cert Lab.
   Same-origin <script src> elements, so the CSP (script-src 'self') is unchanged.
   ans1.js (YAML/Jinja) stays in index.html: the game's DevOps track (dvo.js) needs it. */
(function () {
'use strict';
/* One version for all engines: the ?v= of this file in index.html. Bump it whenever any engine below changes. */
const VER = ((document.currentScript && document.currentScript.src.match(/[?&]v=([^&]+)/)) || [])[1] || '0';
const FILES = ['rhel1.js', 'rhel2.js', 'rhel3.js', 'rhel4.js', 'rhcsa.js', 'ans2.js', 'ans3.js', 'rhce.js', 'ios1.js', 'ios2.js', 'ios3.js', 'ios4.js', 'ccna.js', 'ccnp.js', 'pan1.js', 'pan2.js', 'pangui.js', 'pcnse.js', 'fgt1.js', 'fgt2.js', 'fgtgui.js', 'nse4.js', 'devops.js', 'quiz.js', 'qbank-devops.js', 'certlab.js'];
const TITLE = { az: 'Sertifikat laboratoriyası', en: 'Certification lab', ru: 'Сертификационная лаборатория' };
const FAIL = { az: 'Cert Lab yüklənmədi. Şəbəkəni yoxlayıb yenidən cəhd edin.', en: 'Cert Lab failed to load. Check the connection and try again.', ru: 'Cert Lab не загрузился. Проверьте соединение и попробуйте снова.' };
const lang = () => (['az', 'en', 'ru'].includes(window.LANG) ? window.LANG : 'az');
let loading = null;
const done = new Set(); /* files already executed: a retry after a failure skips them */
function load() {
  if (loading) return loading;
  loading = FILES.reduce((p, f) => p.then(() => done.has(f) ? null : new Promise((ok, bad) => {
    const s = document.createElement('script');
    s.src = 'cl/' + f + '?v=' + VER; s.async = false;
    s.onload = () => { done.add(f); ok(); }; s.onerror = () => { s.remove(); bad(new Error(f)); };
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
