// The production pages.dev address (netops-rok.pages.dev) is a public copy of the game that skips
// the zone's security rules. Send it to the real domain. Preview builds (test.netops-rok.pages.dev,
// <hash>.netops-rok.pages.dev), localhost and every other host pass through unchanged.
const PAGES_DEV = 'netops-rok.pages.dev';
const CANONICAL = 'https://netops.packetbaba.com';

export async function onRequest({ request, next }) {
  const url = new URL(request.url);
  if (url.hostname === PAGES_DEV) {
    return new Response(null, {
      status: 301,
      headers: {
        Location: CANONICAL + url.pathname + url.search,
        'Cache-Control': 'public, max-age=86400',
        'X-Robots-Tag': 'noindex',
      },
    });
  }
  return next();
}
