// Visitor statistics: one small request per page / screen (no cookie). See lib/traffic.js.
// Views wait for the first scroll / pointer / key / touch (i: 1), or go with i: 0 when the page is hidden or after
// 15 s without any (i: 0 alone only marks the visitor "suspect", never bot); later views carry the current i. w and z are bot signals (navigator.webdriver, zero screen size).
(function () {
  let last = '', first = true, ready = false, act = 0;
  const q = [], EV = ['pointerdown', 'pointermove', 'keydown', 'scroll', 'wheel', 'touchstart'];
  function post(path) {
    const body = { p: path, l: navigator.language || '', i: act, w: navigator.webdriver ? 1 : 0, z: screen.width && screen.height ? 0 : 1 };
    if (first) { body.r = document.referrer || ''; first = false; }
    try {
      fetch('/api/hit', { method: 'POST', keepalive: true, credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-NetOps': '1' }, body: JSON.stringify(body) }).catch(function () {});
    } catch (e) { /* statistics never break the page */ }
  }
  function go() { ready = true; while (q.length) post(q.shift()); }
  function onAct() { act = 1; EV.forEach(function (e) { removeEventListener(e, onAct, true); }); if (!ready) go(); }
  EV.forEach(function (e) { addEventListener(e, onAct, { capture: true, passive: true }); });
  addEventListener('pagehide', function () { if (!ready) go(); });
  document.addEventListener('visibilitychange', function () { if (document.visibilityState === 'hidden' && !ready) go(); });
  setTimeout(function () { if (!ready && document.visibilityState === 'visible') go(); }, 15000);
  window.NHIT = function (path) {
    if (!path || path === last) return;
    last = path;
    q.push(path);
    if (ready) go();
  };
  window.NHIT('/');
})();
