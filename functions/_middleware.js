/* Security headers for every response. For the library page it also gives each load a fresh random nonce,
   so the page's own inline scripts run and anything injected by an attacker does not. */

const CONNECT = [
  "'self'",
  'https://cdnjs.cloudflare.com',          /* the PDF reader's files */
  'https://translate.googleapis.com',      /* browser fallback translators and speech */
  'https://lingva.ml',
  'https://api.dictionaryapi.dev',         /* dictionary */
  'https://en.wiktionary.org',
  'https://api.datamuse.com',
  'https://accounts.google.com',           /* Google sign-in */
  'https://www.googleapis.com',
  'https://appleid.apple.com',             /* Apple sign-in */
].join(' ');

function policy(nonce) {
  return [
    "default-src 'self'",
    "script-src 'self' 'nonce-" + nonce + "' 'wasm-unsafe-eval' https://cdnjs.cloudflare.com https://accounts.google.com https://appleid.cdn-apple.com",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com data:",
    "img-src 'self' data: blob:",
    "media-src 'self' blob:",
    'connect-src ' + CONNECT,
    "worker-src 'self' blob: https://cdnjs.cloudflare.com",
    'frame-src https://accounts.google.com https://appleid.apple.com',
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    'upgrade-insecure-requests',
  ].join('; ');
}

function randomNonce() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

/* Headers that apply to every response, pages and data alike. */
const COMMON = {
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=(), fullscreen=(self)',
  'Cross-Origin-Opener-Policy': 'same-origin-allow-popups',   /* lets the Google sign-in pop-up report back */
};

export async function onRequest(context) {
  const res = await context.next();
  const type = res.headers.get('Content-Type') || '';
  const headers = new Headers(res.headers);
  for (const [k, v] of Object.entries(COMMON)) headers.set(k, v);
  headers.delete('X-Powered-By');
  headers.delete('Server');

  if (!type.includes('text/html')) {
    return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
  }

  const nonce = randomNonce();
  let html = await res.text();
  /* Give every inline script the nonce. Scripts that load a file need no nonce: the policy names their host. */
  html = html.replace(/<script(?![^>]*\ssrc=)([^>]*)>/gi, (m, attrs) => '<script nonce="' + nonce + '"' + attrs + '>');
  headers.set('Content-Security-Policy', policy(nonce));
  headers.set('Cache-Control', 'no-cache');
  headers.delete('Content-Length');
  return new Response(html, { status: res.status, statusText: res.statusText, headers });
}
