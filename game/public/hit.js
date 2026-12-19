// Visitor statistics: one small request per page / screen (no cookie). See lib/traffic.js.
(function () {
  let last = '', first = true;
  window.NHIT = function (path) {
    if (!path || path === last) return;
    last = path;
    const body = { p: path, l: navigator.language || '' };
    if (first) { body.r = document.referrer || ''; first = false; }
    try {
      fetch('/api/hit', { method: 'POST', keepalive: true, credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-NetOps': '1' }, body: JSON.stringify(body) }).catch(function () {});
    } catch (e) { /* statistics never break the page */ }
  };
  window.NHIT('/');
})();
