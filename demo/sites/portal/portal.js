/*
 * Demo portal: the links in index.html default to port 8787; when the server runs on
 * another port (npm run demo -- --port 9000), point them at the current port instead.
 * Only the href attribute is changed; the host comes from the static data-demo-host.
 */
(() => {
  'use strict';
  const port = location.port;
  if (!port) return;
  for (const link of document.querySelectorAll('a[data-demo-host]')) {
    const host = link.getAttribute('data-demo-host');
    if (/^[a-z0-9.-]+\.localhost$/.test(host)) link.setAttribute('href', `http://${host}:${port}/`);
  }
})();
