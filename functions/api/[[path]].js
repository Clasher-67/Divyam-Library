/* Divyam Library API. Runs as a Cloudflare Pages Function at /api/*, so the site and the API share one
   address and the session cookies work without extra setup.
   Needs: a D1 database bound as DB (see schema.sql) and a secret named OPERATOR_KEY (the operator's key).
   Optional secrets: RESEND_API_KEY and MAIL_FROM (email), GOOGLE_CLIENT_ID, GOOGLE_TRANSLATE_KEY,
   MYMEMORY_EMAIL, LIBRETRANSLATE_URL, LIBRETRANSLATE_KEY. Keys are read here only and never sent to the browser. */

const PBKDF2_ROUNDS = 100000;          /* the most the Workers runtime allows for PBKDF2 */
const SESSION_DAYS = 14;               /* a reader stays signed in for two weeks at most */
const OPERATOR_HOURS = 12;             /* operator mode ends after 12 hours */
const LOCK_FAILS = 5;                  /* failed log-ins before a pause */
const LOCK_MS = 15 * 60 * 1000;        /* the pause: 15 minutes */
const MIN_AGE = 13;                    /* the youngest age that can create an account */
const MAX_AGE = 120;
const TERMS_VERSION = '2026-12-04';    /* the version of the Terms and Privacy Policy that people agree to */
const VERIFY_MINUTES = 5;              /* a confirmation link works for 5 minutes */
const VERIFY_SENDS = 3;                /* 3 confirmation emails in a row ... */
const VERIFY_COOLDOWN_MS = 2 * 60 * 1000; /* ... then a 2 minute wait */
const RESET_MINUTES = 2;               /* a password reset link works for 2 minutes */
const RESET_WAIT_MS = 60 * 1000;       /* wait 60 seconds after a reset email before asking for another */
const RESET_MAX = 3;                   /* at most 3 reset emails ... */
const RESET_WINDOW_MS = 60 * 60 * 1000; /* ... in any hour */
const JSON_MAX_BYTES = 64 * 1024;      /* the largest JSON body the API reads */
const USER_COOKIE = '__Host-dl_user';
const OP_COOKIE = '__Host-dl_op';
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const DUMMY_HASH = 'pbkdf2$' + PBKDF2_ROUNDS + '$' + '00'.repeat(16) + '$' + '00'.repeat(32);
const WF_MSG = 'This text uses a word that is not allowed on Divyam Library. Change the wording and try again.';
const enc = new TextEncoder();

/* ---------- small helpers ---------- */
function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: Object.assign({ 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }, extra),
  });
}
function fail(status, error, extra = {}) { return json({ error }, status, extra); }
function hex(buf) { return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join(''); }
function fromHex(h) { const a = new Uint8Array(h.length / 2); for (let i = 0; i < a.length; i++) a[i] = parseInt(h.substr(i * 2, 2), 16); return a; }
function randomHex(n) { const a = new Uint8Array(n); crypto.getRandomValues(a); return hex(a); }
async function sha256Hex(text) { return hex(await crypto.subtle.digest('SHA-256', enc.encode(text))); }
/* Constant-time comparison: the time taken does not reveal how much of the text matched. */
function sameText(a, b) {
  a = String(a); b = String(b);
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
function secondsLeft(untilMs) { return Math.max(1, Math.ceil((untilMs - Date.now()) / 1000)); }
function minutesText(seconds) {
  if (seconds < 90) return seconds + ' seconds';
  return Math.ceil(seconds / 60) + ' minutes';
}

/* Reads a JSON body. Bodies over 64 KB are refused, and only JSON is accepted. */
async function readJson(request) {
  if (!(request.headers.get('Content-Type') || '').includes('application/json')) return null;
  const len = Number(request.headers.get('Content-Length') || 0);
  if (len > JSON_MAX_BYTES) return { tooLarge: true };
  let text;
  try { text = await request.text(); } catch (e) { return null; }
  if (text.length > JSON_MAX_BYTES) return { tooLarge: true };
  try { const b = JSON.parse(text); return b && typeof b === 'object' && !Array.isArray(b) ? b : null; } catch (e) { return null; }
}
const TOO_LARGE = 'That request is too large.';
function cleanName(n) { return String(n || '').trim().replace(/\s+/g, ' '); }

/* Only the library's own pages may change data: a write from another website is refused. */
function sameSiteWrite(request) {
  if (request.method === 'GET' || request.method === 'HEAD') return true;
  const origin = request.headers.get('Origin');
  if (origin !== null && origin !== new URL(request.url).origin) return false;
  const site = request.headers.get('Sec-Fetch-Site');
  if (site !== null && site !== 'same-origin' && site !== 'none') return false;
  return true;
}

/* ---------- rate limits: counted per action and per visitor. The visitor's address is stored only as a hash. ---------- */
async function rateLimit(env, request, action, limit, windowMs) {
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const bucket = (await sha256Hex((env.OPERATOR_KEY || 'divyam-library') + '|' + action + '|' + ip)).slice(0, 40);
  const now = Date.now();
  const row = await env.DB.prepare('SELECT window_start, hits FROM rate_limits WHERE bucket = ?').bind(bucket).first();
  const fresh = !row || now - row.window_start >= windowMs;
  const start = fresh ? now : row.window_start;
  const hits = (fresh ? 0 : row.hits) + 1;
  await env.DB.prepare(
    'INSERT INTO rate_limits (bucket, window_start, hits) VALUES (?, ?, ?) ON CONFLICT(bucket) DO UPDATE SET window_start = excluded.window_start, hits = excluded.hits'
  ).bind(bucket, start, hits).run();
  if (Math.random() < 0.02) {          /* now and then, tidy up old counters */
    await env.DB.prepare('DELETE FROM rate_limits WHERE window_start < ?').bind(now - 2 * 86400000).run();
  }
  if (hits > limit) {
    const wait = secondsLeft(start + windowMs);
    return fail(429, 'Too many requests. Wait ' + minutesText(wait) + ' and try again.', { 'Retry-After': String(wait) });
  }
  return null;
}

/* ---------- passwords ---------- */
async function pbkdf2(password, saltBytes, rounds) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: saltBytes, iterations: rounds }, key, 256);
  return hex(bits);
}
async function hashPassword(password) {
  const salt = randomHex(16);
  return 'pbkdf2$' + PBKDF2_ROUNDS + '$' + salt + '$' + (await pbkdf2(password, fromHex(salt), PBKDF2_ROUNDS));
}
async function checkPassword(password, stored) {
  const [, rounds, salt, want] = String(stored).split('$');
  const got = await pbkdf2(password, fromHex(salt || ''), Number(rounds) || PBKDF2_ROUNDS);
  return sameText(got, want || '');
}

/* ---------- cookies and sessions ----------
   The cookies use the __Host- prefix: browsers only accept them over HTTPS, for this exact address, with Path=/.
   HttpOnly keeps them away from page scripts. The user cookie is SameSite=Lax (it still works when you arrive from
   an email link); the operator cookie is SameSite=Strict. Only a hash of each session token is stored. */
function getCookie(request, name) {
  const part = (request.headers.get('Cookie') || '').split(/;\s*/).find(c => c.startsWith(name + '='));
  return part ? part.slice(name.length + 1) : '';
}
function setCookie(name, value, maxAge, sameSite) {
  return name + '=' + value + '; Path=/; HttpOnly; Secure; SameSite=' + sameSite + '; Max-Age=' + maxAge;
}
async function startSession(env, kind, userId) {
  const now = Date.now();
  await env.DB.prepare('DELETE FROM sessions WHERE expires_at < ?').bind(now).run();
  const token = randomHex(32);
  const hours = kind === 'op' ? OPERATOR_HOURS : SESSION_DAYS * 24;
  await env.DB.prepare('INSERT INTO sessions (token_hash, kind, user_id, expires_at) VALUES (?, ?, ?, ?)')
    .bind(await sha256Hex(token), kind, userId, now + hours * 3600000).run();
  return kind === 'op'
    ? setCookie(OP_COOKIE, token, hours * 3600, 'Strict')
    : setCookie(USER_COOKIE, token, hours * 3600, 'Lax');
}
async function endSession(env, request, kind) {
  const name = kind === 'op' ? OP_COOKIE : USER_COOKIE;
  const token = getCookie(request, name);
  if (token) await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ? AND kind = ?').bind(await sha256Hex(token), kind).run();
  return setCookie(name, '', 0, kind === 'op' ? 'Strict' : 'Lax');
}
async function currentUser(env, request) {
  const token = getCookie(request, USER_COOKIE);
  if (!token) return null;
  const row = await env.DB.prepare(
    "SELECT u.id, u.name, u.email, s.expires_at FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.kind = 'user'"
  ).bind(await sha256Hex(token)).first();
  return row && row.expires_at >= Date.now() ? row : null;
}
async function isOperator(env, request) {
  const token = getCookie(request, OP_COOKIE);
  if (!token) return false;
  const row = await env.DB.prepare("SELECT expires_at FROM sessions WHERE token_hash = ? AND kind = 'op'").bind(await sha256Hex(token)).first();
  return !!row && row.expires_at >= Date.now();
}

/* ---------- account payload shared by sign-up, log-in and /me ---------- */
async function accountFor(env, u) {
  const sub = await env.DB.prepare('SELECT plan, price, created_at FROM subscriptions WHERE user_id = ?').bind(u.id).first();
  const reviewed = !!(await env.DB.prepare('SELECT id FROM reviews WHERE user_id = ?').bind(u.id).first());
  return {
    user: { name: u.name, email: u.email, reviewed },
    subscription: sub ? { plan: sub.plan, price: sub.price, email: u.email, at: sub.created_at } : null,
  };
}

/* ---------- word filter (same rules as the page: whole words and phrases, case and accents ignored) ---------- */
function wfTokens(s) {
  return String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().split(/[^\p{L}\p{M}\p{N}]+/u).filter(Boolean);
}
function wfPhrase(s) { return wfTokens(s).join(' '); }
async function blockedPhrases(env) {
  const r = await env.DB.prepare('SELECT phrase FROM blocked_words').all();
  return r.results.map(x => x.phrase);
}
function hasBlocked(text, phrases) {
  const t = ' ' + wfTokens(text).join(' ') + ' ';
  return phrases.some(p => p && t.indexOf(' ' + p + ' ') > -1);
}

/* ---------- handlers ---------- */
async function me(env, request) {
  const u = await currentUser(env, request);
  const op = await isOperator(env, request);
  if (!u) return json({ user: null, subscription: null, operator: op });
  return json(Object.assign(await accountFor(env, u), { operator: op }));
}

/* Only accept an address that can really receive mail: not an example, test or throwaway address,
   and a domain that has mail servers. */
const NOT_REAL_EMAIL = 'Enter a real email address that you can open. Example, test and temporary addresses are not accepted.';
const BLOCKED_EMAIL_DOMAINS = ['example.com', 'example.org', 'example.net', 'localhost', 'invalid', 'test',
  'mailinator.com', 'guerrillamail.com', '10minutemail.com', 'tempmail.com', 'temp-mail.org', 'yopmail.com',
  'trashmail.com', 'throwawaymail.com', 'sharklasers.com', 'getnada.com', 'maildrop.cc', 'fakeinbox.com',
  'dispostable.com', 'mailnesia.com'];
async function checkRealEmail(email) {
  const domain = email.split('@')[1] || '';
  const tld = domain.split('.').pop();
  if (['test', 'example', 'invalid', 'localhost'].includes(tld)) return false;
  if (BLOCKED_EMAIL_DOMAINS.some(d => domain === d || domain.endsWith('.' + d))) return false;
  /* The domain must have mail servers (MX records). The lookup goes over DNS-over-HTTPS. */
  try {
    const r = await fetch('https://cloudflare-dns.com/dns-query?name=' + encodeURIComponent(domain) + '&type=MX',
      { headers: { Accept: 'application/dns-json' } });
    if (!r.ok) return true;          /* if the lookup itself fails, do not block the reader */
    const d = await r.json();
    if (d.Status === 3) return false; /* NXDOMAIN: the domain does not exist */
    if (d.Status !== 0) return true;  /* lookup trouble: do not block the reader */
    return Array.isArray(d.Answer) && d.Answer.some(a => a.type === 15);
  } catch (e) {
    return true;
  }
}

/* Age and agreement are checked here for every new account. The age is used only to check the minimum age:
   it is not stored. The agreement is stored with the date and the version of the documents. */
function ageAndAgreement(b) {
  const age = Number(b.age);
  if (!Number.isInteger(age) || age < 1 || age > MAX_AGE) return { error: 'Choose your age on the wheel.' };
  if (age < MIN_AGE) return { error: 'You must be ' + MIN_AGE + ' or older to create an account.' };
  if (b.terms !== true) return { error: 'Tick the box to agree to the Terms of Service and Privacy Policy.' };
  return { ok: true };
}
async function recordAgreement(env, userId) {
  const now = Date.now();
  await env.DB.batch([
    env.DB.prepare('INSERT INTO consents (user_id, document, version, accepted_at) VALUES (?, ?, ?, ?) ON CONFLICT(user_id, document) DO UPDATE SET version = excluded.version, accepted_at = excluded.accepted_at').bind(userId, 'terms', TERMS_VERSION, now),
    env.DB.prepare('INSERT INTO consents (user_id, document, version, accepted_at) VALUES (?, ?, ?, ?) ON CONFLICT(user_id, document) DO UPDATE SET version = excluded.version, accepted_at = excluded.accepted_at').bind(userId, 'privacy', TERMS_VERSION, now),
  ]);
}

async function signup(env, request) {
  const limited = await rateLimit(env, request, 'signup', 5, 15 * 60 * 1000);
  if (limited) return limited;
  const b = await readJson(request);
  if (b && b.tooLarge) return fail(413, TOO_LARGE);
  if (!b) return fail(400, 'Send the form again.');
  const name = cleanName(b.name), email = String(b.email || '').trim().toLowerCase(), pass = String(b.password || '');
  if (name.length < 2 || name.length > 60) return fail(422, 'Enter your name (2 to 60 characters).');
  if (!EMAIL.test(email) || email.length > 254) return fail(422, 'Enter a valid email address.');
  const ac = ageAndAgreement(b);
  if (ac.error) return fail(422, ac.error);
  if (!(await checkRealEmail(email))) return fail(422, NOT_REAL_EMAIL);
  if (pass.length < 8 || pass.length > 200) return fail(422, 'Use a password of at least 8 characters.');
  if (pass.toLowerCase() === email) return fail(422, 'Choose a password that is different from your email address.');
  if (await env.DB.prepare('SELECT id FROM users WHERE email = ?').bind(email).first()) {
    return fail(409, 'An account with this email already exists. Log in instead.');
  }
  try {
    await env.DB.prepare('INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)')
      .bind(name, email, await hashPassword(pass), Date.now()).run();
  } catch (e) {
    if (/UNIQUE/i.test(String(e.message))) return fail(409, 'An account with this email already exists. Log in instead.');
    throw e;
  }
  const row = await env.DB.prepare('SELECT id, name, email FROM users WHERE email = ?').bind(email).first();
  await recordAgreement(env, row.id);
  await verifySlot(env, row.id);                       /* the first confirmation email counts as the first of three */
  const sent = await sendConfirmation(env, request, row.id, name, email);
  if (!sent) {
    await env.DB.batch([
      env.DB.prepare('DELETE FROM pending_verifications WHERE user_id = ?').bind(row.id),
      env.DB.prepare('DELETE FROM mail_limits WHERE user_id = ?').bind(row.id),
      env.DB.prepare('DELETE FROM consents WHERE user_id = ?').bind(row.id),
      env.DB.prepare('DELETE FROM users WHERE id = ?').bind(row.id),
    ]);
    return fail(503, 'We could not send the confirmation email right now. Please try again in a few minutes.');
  }
  /* No log-in yet: the reader confirms the email first. */
  return json({ pending: true, email }, 201);
}

async function login(env, request) {
  const limited = await rateLimit(env, request, 'login', 20, 15 * 60 * 1000);
  if (limited) return limited;
  const b = await readJson(request);
  if (b && b.tooLarge) return fail(413, TOO_LARGE);
  if (!b) return fail(400, 'Send the form again.');
  const email = String(b.email || '').trim().toLowerCase(), pass = String(b.password || '');
  if (!EMAIL.test(email) || !pass) return fail(422, 'Enter your email and password.');
  const key = 'e:' + await sha256Hex(email);
  const lock = await env.DB.prepare('SELECT fails, locked_until FROM login_attempts WHERE email = ?').bind(key).first();
  if (lock && lock.locked_until > Date.now()) return fail(429, 'Too many failed attempts. Try again in a few minutes.');
  const row = await env.DB.prepare('SELECT id, name, email, password_hash FROM users WHERE email = ?').bind(email).first();
  const ok = (await checkPassword(pass, row ? row.password_hash : DUMMY_HASH)) && !!row;
  if (!ok) {
    const fails = (lock ? lock.fails : 0) + 1;
    const lockedUntil = fails >= LOCK_FAILS ? Date.now() + LOCK_MS : 0;
    await env.DB.prepare(
      'INSERT INTO login_attempts (email, fails, locked_until) VALUES (?, ?, ?) ON CONFLICT(email) DO UPDATE SET fails = excluded.fails, locked_until = excluded.locked_until'
    ).bind(key, lockedUntil ? 0 : fails, lockedUntil).run();
    return fail(401, 'Email or password is not right.');
  }
  const waiting = await env.DB.prepare('SELECT user_id FROM pending_verifications WHERE user_id = ?').bind(row.id).first();
  if (waiting) {
    return json({ error: 'Confirm your email first. Open the link we sent you, or ask for a new one.', unverified: true }, 403);
  }
  await env.DB.prepare('DELETE FROM login_attempts WHERE email = ?').bind(key).run();
  const cookie = await startSession(env, 'user', row.id);
  return json(Object.assign(await accountFor(env, row), { operator: false }), 200, { 'Set-Cookie': cookie });
}

/* Google sign-in: the page sends the Google access token; the server asks Google who it belongs to
   and only then signs the reader in. No client secret is needed for this flow.
   A brand-new Google account must also give its age and agree to the terms, like any other sign-up. */
async function googleLogin(env, request) {
  const limited = await rateLimit(env, request, 'google', 20, 15 * 60 * 1000);
  if (limited) return limited;
  const b = await readJson(request);
  if (b && b.tooLarge) return fail(413, TOO_LARGE);
  const token = b && typeof b.accessToken === 'string' ? b.accessToken : '';
  if (!token || token.length > 2048) return fail(400, 'Google sign-in did not send a valid token. Please try again.');
  let g;
  try {
    const r = await fetch('https://www.googleapis.com/oauth2/v3/userinfo', { headers: { Authorization: 'Bearer ' + token } });
    if (!r.ok) return fail(401, 'Google could not confirm your sign-in. Please try again.');
    g = await r.json();
  } catch (e) {
    return fail(502, 'Could not reach Google. Please try again.');
  }
  const email = String(g.email || '').trim().toLowerCase();
  if (!EMAIL.test(email) || email.length > 254 || g.email_verified !== true) {
    return fail(401, 'Google did not confirm a verified email address for this account.');
  }
  let row = await env.DB.prepare('SELECT id, name, email FROM users WHERE email = ?').bind(email).first();
  if (!row) {
    const ac = ageAndAgreement(b || {});
    if (ac.error) return fail(428, 'Choose your age and agree to the terms first, then continue with Google.', { 'X-Needs-Signup': '1' });
    let name = cleanName(g.name).slice(0, 60);
    if (name.length < 2) name = 'Reader';
    /* Google accounts have no password. This marker can never match a password check. */
    try {
      await env.DB.prepare('INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)')
        .bind(name, email, 'external$google', Date.now()).run();
    } catch (e) {
      if (!/UNIQUE/i.test(String(e.message))) throw e;
    }
    row = await env.DB.prepare('SELECT id, name, email FROM users WHERE email = ?').bind(email).first();
    await recordAgreement(env, row.id);
  }
  /* Google has confirmed this email, so any pending confirmation for the account is no longer needed. */
  await env.DB.prepare('DELETE FROM pending_verifications WHERE user_id = ?').bind(row.id).run();
  const cookie = await startSession(env, 'user', row.id);
  return json(Object.assign(await accountFor(env, row), { operator: false }), 200, { 'Set-Cookie': cookie });
}

/* ---------- email limits ----------
   mail_limits keeps, per account and kind ('verify' or 'reset'), how many emails were sent in the current
   window and when the next one may go. */
async function mailState(env, userId, kind) {
  return env.DB.prepare('SELECT window_start, sends, next_at FROM mail_limits WHERE user_id = ? AND kind = ?').bind(userId, kind).first();
}
async function saveMailState(env, userId, kind, windowStart, sends, nextAt) {
  await env.DB.prepare(
    'INSERT INTO mail_limits (user_id, kind, window_start, sends, next_at) VALUES (?, ?, ?, ?, ?) ' +
    'ON CONFLICT(user_id, kind) DO UPDATE SET window_start = excluded.window_start, sends = excluded.sends, next_at = excluded.next_at'
  ).bind(userId, kind, windowStart, sends, nextAt).run();
}
/* Confirmation email: three emails in a row, then a 2 minute wait before the next three. */
async function verifySlot(env, userId) {
  const now = Date.now();
  const s = await mailState(env, userId, 'verify');
  let sends = s ? s.sends : 0, nextAt = s ? s.next_at : 0;
  if (nextAt && nextAt <= now) { sends = 0; nextAt = 0; }   /* the wait is over: a new set of three starts */
  if (nextAt > now) return { wait: secondsLeft(nextAt) };
  sends += 1;
  nextAt = sends >= VERIFY_SENDS ? now + VERIFY_COOLDOWN_MS : 0;
  await saveMailState(env, userId, 'verify', now, sends, nextAt);
  return { ok: true };
}
/* Password reset email: one a minute, and at most three in an hour. */
async function resetSlot(env, userId) {
  const now = Date.now();
  const s = await mailState(env, userId, 'reset');
  let windowStart = s ? s.window_start : now, sends = s ? s.sends : 0, nextAt = s ? s.next_at : 0;
  if (now - windowStart >= RESET_WINDOW_MS) { windowStart = now; sends = 0; }
  if (nextAt > now) return { wait: secondsLeft(nextAt) };
  if (sends >= RESET_MAX) return { wait: secondsLeft(windowStart + RESET_WINDOW_MS) };
  sends += 1;
  await saveMailState(env, userId, 'reset', windowStart, sends, now + RESET_WAIT_MS);
  return { ok: true };
}

/* ---------- email confirmation (sent through Resend; needs RESEND_API_KEY and MAIL_FROM secrets) ---------- */
function htmlEscape(s) {
  return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
async function sendConfirmation(env, request, userId, name, email) {
  if (!env.RESEND_API_KEY || !env.MAIL_FROM) return false;
  const token = randomHex(32);
  const now = Date.now();
  await env.DB.prepare(
    'INSERT INTO pending_verifications (user_id, token_hash, expires_at, sent_at) VALUES (?, ?, ?, ?) ' +
    'ON CONFLICT(user_id) DO UPDATE SET token_hash = excluded.token_hash, expires_at = excluded.expires_at, sent_at = excluded.sent_at'
  ).bind(userId, await sha256Hex(token), now + VERIFY_MINUTES * 60000, now).run();
  const link = new URL(request.url).origin + '/api/verify?token=' + token;
  const text = 'Hello ' + name + ',\n\nConfirm your email address to finish creating your Divyam Library account:\n' + link +
    '\n\nThe link works for ' + VERIFY_MINUTES + ' minutes. If you did not sign up, you can ignore this email.';
  const html = '<p>Hello ' + htmlEscape(name) + ',</p>' +
    '<p>Confirm your email address to finish creating your Divyam Library account:</p>' +
    '<p><a href="' + htmlEscape(link) + '">Confirm my email</a></p>' +
    '<p>The link works for ' + VERIFY_MINUTES + ' minutes. If you did not sign up, you can ignore this email.</p>';
  return sendMail(env, email, 'Confirm your Divyam Library account', text, html);
}
async function verifyEmail(env, request) {
  const url = new URL(request.url);
  const token = url.searchParams.get('token') || '';
  let result = '0';
  if (/^[a-f0-9]{64}$/.test(token)) {
    const row = await env.DB.prepare('SELECT user_id, expires_at FROM pending_verifications WHERE token_hash = ?')
      .bind(await sha256Hex(token)).first();
    if (row && row.expires_at >= Date.now()) {
      await env.DB.prepare('DELETE FROM pending_verifications WHERE user_id = ?').bind(row.user_id).run();
      await env.DB.prepare('DELETE FROM mail_limits WHERE user_id = ?').bind(row.user_id).run();
      result = '1';
    }
  }
  return new Response(null, { status: 302, headers: { Location: url.origin + '/?verified=' + result, 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' } });
}
async function resendConfirmation(env, request) {
  const limited = await rateLimit(env, request, 'verify-resend', 10, 15 * 60 * 1000);
  if (limited) return limited;
  const b = await readJson(request);
  if (b && b.tooLarge) return fail(413, TOO_LARGE);
  if (!b) return fail(400, 'Send the form again.');
  const email = String(b.email || '').trim().toLowerCase(), pass = String(b.password || '');
  if (!EMAIL.test(email) || !pass) return fail(422, 'Enter your email and password.');
  const row = await env.DB.prepare('SELECT id, name, email, password_hash FROM users WHERE email = ?').bind(email).first();
  const ok = (await checkPassword(pass, row ? row.password_hash : DUMMY_HASH)) && !!row;
  if (!ok) return fail(401, 'Email or password is not right.');
  const p = await env.DB.prepare('SELECT user_id FROM pending_verifications WHERE user_id = ?').bind(row.id).first();
  if (!p) return fail(400, 'This account is already confirmed. Log in instead.');
  const slot = await verifySlot(env, row.id);
  if (slot.wait) {
    return fail(429, 'You have asked for three links in a row. Wait ' + minutesText(slot.wait) + ', then ask again.', { 'Retry-After': String(slot.wait) });
  }
  if (!(await sendConfirmation(env, request, row.id, row.name, row.email))) {
    return fail(503, 'We could not send the email right now. Please try again later.');
  }
  return json({ ok: true });
}

/* ---------- operator: account list and deletion ---------- */
async function operatorUsers(env, request) {
  if (!(await isOperator(env, request))) return fail(403, 'Operator mode is needed for this.');
  const r = await env.DB.prepare(
    'SELECT u.id, u.name, u.email, u.created_at, ' +
    '(SELECT COUNT(*) FROM reviews rv WHERE rv.user_id = u.id) AS reviews, ' +
    '(SELECT COUNT(*) FROM subscriptions s WHERE s.user_id = u.id) AS subs, ' +
    '(SELECT COUNT(*) FROM pending_verifications p WHERE p.user_id = u.id) AS pending ' +
    'FROM users u ORDER BY u.created_at DESC LIMIT 500'
  ).all();
  return json({
    users: r.results.map(u => ({
      id: u.id, name: u.name, email: u.email, joined: u.created_at,
      reviewed: u.reviews > 0, subscribed: u.subs > 0, verified: u.pending === 0,
    })),
  });
}
async function operatorDeleteUser(env, request, id) {
  if (!(await isOperator(env, request))) return fail(403, 'Operator mode is needed for this.');
  const u = await env.DB.prepare('SELECT email FROM users WHERE id = ?').bind(id).first();
  if (!u) return fail(404, 'That account no longer exists.');
  await env.DB.batch([
    env.DB.prepare("DELETE FROM sessions WHERE user_id = ? AND kind = 'user'").bind(id),
    env.DB.prepare('DELETE FROM reviews WHERE user_id = ?').bind(id),
    env.DB.prepare('DELETE FROM subscriptions WHERE user_id = ?').bind(id),
    env.DB.prepare('DELETE FROM pending_verifications WHERE user_id = ?').bind(id),
    env.DB.prepare('DELETE FROM password_resets WHERE user_id = ?').bind(id),
    env.DB.prepare('DELETE FROM mail_limits WHERE user_id = ?').bind(id),
    env.DB.prepare('DELETE FROM consents WHERE user_id = ?').bind(id),
    env.DB.prepare('DELETE FROM login_attempts WHERE email = ?').bind('e:' + await sha256Hex(u.email)),
    env.DB.prepare('DELETE FROM users WHERE id = ?').bind(id),
  ]);
  return json({ ok: true });
}

/* ---------- shared library: book files in R2 (binding BOOKS), details in D1 (table books) ---------- */
const BOOK_MAX_BYTES = 95 * 1024 * 1024; /* v39: Cloudflare accepts up to 100 MB per request on the free plan; the rest is form overhead */
async function listBooks(env) {
  const r = await env.DB.prepare(
    'SELECT id, title, author, category, pages, size, description, cover, created_at FROM books ORDER BY created_at DESC LIMIT 300'
  ).all();
  return json({
    books: r.results.map(b => ({
      id: b.id, title: b.title, author: b.author, category: b.category, pages: b.pages,
      size: b.size, description: b.description, cover: b.cover, addedAt: b.created_at,
    })),
  });
}
async function uploadBook(env, request) {
  if (!(await isOperator(env, request))) return fail(403, 'Only the operator can add books to the library.');
  const limited = await rateLimit(env, request, 'upload', 20, 60 * 60 * 1000);
  if (limited) return limited;
  if (!env.BOOKS) return fail(500, 'The book storage is not connected yet. Bind the R2 bucket as BOOKS.');
  let form;
  try { form = await request.formData(); } catch (e) { return fail(400, 'The upload could not be read. Try again.'); }
  const file = form.get('pdf');
  if (!file || typeof file.arrayBuffer !== 'function') return fail(400, 'Choose a PDF file.');
  if (file.size > BOOK_MAX_BYTES) return fail(413, 'This PDF is larger than 95 MB.');
  let meta = {};
  try { meta = JSON.parse(String(form.get('meta') || '{}')) || {}; } catch (e) { return fail(400, 'The book details could not be read.'); }
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (bytes.length < 5 || String.fromCharCode(bytes[0], bytes[1], bytes[2], bytes[3], bytes[4]) !== '%PDF-') {
    return fail(422, 'This file is not a PDF.');
  }
  const title = String(meta.title || '').trim().slice(0, 200) || 'Untitled';
  const author = String(meta.author || '').trim().slice(0, 120);
  const category = String(meta.category || 'other').slice(0, 40);
  const pages = Math.max(0, Math.min(100000, Math.round(Number(meta.pages) || 0)));
  const description = String(meta.description || '').slice(0, 2000);
  const cover = typeof meta.cover === 'string' && meta.cover.startsWith('data:image/jpeg') && meta.cover.length < 300000 ? meta.cover : null;
  const id = randomHex(8);
  const key = 'books/' + id + '.pdf';
  await env.BOOKS.put(key, bytes, { httpMetadata: { contentType: 'application/pdf' } });
  await env.DB.prepare(
    'INSERT INTO books (id, title, author, category, pages, size, description, cover, r2_key, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
  ).bind(id, title, author, category, pages, bytes.length, description, cover, key, Date.now()).run();
  return json({ id }, 201);
}
async function bookFile(env, request, id) {
  /* Anyone can open a book to read it in the browser. Saving the file needs a signed-in reader. */
  const download = new URL(request.url).searchParams.get('download') === '1';
  if (download && !(await currentUser(env, request)) && !(await isOperator(env, request))) {
    return fail(401, 'Log in or sign up to download this book.');
  }
  if (!env.BOOKS) return fail(500, 'The book storage is not connected yet.');
  const row = await env.DB.prepare('SELECT title, r2_key FROM books WHERE id = ?').bind(id).first();
  if (!row) return fail(404, 'This book is no longer in the library.');
  const obj = await env.BOOKS.get(row.r2_key);
  if (!obj) return fail(404, 'The file for this book is missing.');
  const safe = row.title.replace(/[^\w .()-]+/g, '_').replace(/\s+/g, ' ').trim().slice(0, 100) || 'book';
  return new Response(obj.body, {
    headers: {
      'Content-Type': 'application/pdf',
      'Content-Length': String(obj.size),
      'Content-Disposition': (download ? 'attachment' : 'inline') + '; filename="' + safe + '.pdf"',
      'Cache-Control': 'private, no-store',
      'X-Content-Type-Options': 'nosniff',
      /* A book file is data, not a web page: it cannot run scripts or load anything. */
      'Content-Security-Policy': "default-src 'none'; sandbox",
    },
  });
}
async function deleteBook(env, request, id) {
  if (!(await isOperator(env, request))) return fail(403, 'Only the operator can remove books from the library.');
  const row = await env.DB.prepare('SELECT r2_key FROM books WHERE id = ?').bind(id).first();
  if (!row) return fail(404, 'That book is no longer in the library.');
  if (env.BOOKS) await env.BOOKS.delete(row.r2_key);
  await env.DB.prepare('DELETE FROM books WHERE id = ?').bind(id).run();
  return json({ ok: true });
}

async function logout(env, request) {
  return json({ ok: true }, 200, { 'Set-Cookie': await endSession(env, request, 'user') });
}

async function subscribe(env, request) {
  const limited = await rateLimit(env, request, 'subscribe', 20, 60 * 60 * 1000);
  if (limited) return limited;
  const u = await currentUser(env, request);
  if (!u) return fail(401, 'Log in or sign up to subscribe. Guest visitors cannot subscribe.');
  const b = await readJson(request);
  if (b && b.tooLarge) return fail(413, TOO_LARGE);
  if (!b || b.agree !== true) return fail(422, 'Tick the box to agree to the Terms of Service and Privacy Policy.');
  /* The plan does not need its own copy of the email: it is read from the account. */
  await env.DB.prepare('INSERT INTO subscriptions (user_id, plan, price, email, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(user_id) DO NOTHING')
    .bind(u.id, 'free', 0, '', Date.now()).run();
  return json(await accountFor(env, u));
}

async function unsubscribe(env, request) {
  const u = await currentUser(env, request);
  if (!u) return fail(401, 'Log in to change your subscription.');
  await env.DB.prepare('DELETE FROM subscriptions WHERE user_id = ?').bind(u.id).run();
  return json(await accountFor(env, u));
}

async function operatorLogin(env, request) {
  const limited = await rateLimit(env, request, 'operator', 10, 15 * 60 * 1000);
  if (limited) return limited;
  const b = await readJson(request);
  if (b && b.tooLarge) return fail(413, TOO_LARGE);
  if (!b) return fail(400, 'Send the form again.');
  if (!env.OPERATOR_KEY) return fail(500, 'The operator key is not set on the server yet.');
  const lock = await env.DB.prepare("SELECT fails, locked_until FROM login_attempts WHERE email = 'operator'").first();
  if (lock && lock.locked_until > Date.now()) return fail(429, 'Too many attempts. Try again in 15 minutes.');
  /* Only hashes are compared, so the key itself is never held in memory longer than this check. */
  const ok = sameText(await sha256Hex(String(b.key || '')), await sha256Hex(env.OPERATOR_KEY));
  if (!ok) {
    const fails = (lock ? lock.fails : 0) + 1;
    const lockedUntil = fails >= LOCK_FAILS ? Date.now() + LOCK_MS : 0;
    await env.DB.prepare(
      "INSERT INTO login_attempts (email, fails, locked_until) VALUES ('operator', ?, ?) ON CONFLICT(email) DO UPDATE SET fails = excluded.fails, locked_until = excluded.locked_until"
    ).bind(lockedUntil ? 0 : fails, lockedUntil).run();
    return fail(401, 'That key is not correct.');
  }
  await env.DB.prepare("DELETE FROM login_attempts WHERE email = 'operator'").run();
  return json({ operator: true }, 200, { 'Set-Cookie': await startSession(env, 'op', null) });
}

async function operatorLogout(env, request) {
  return json({ operator: false }, 200, { 'Set-Cookie': await endSession(env, request, 'op') });
}

function reviewInput(b) {
  const rating = Number(b.rating), text = String(b.text || '').trim();
  if (!Number.isInteger(rating) || rating < 1 || rating > 5) return { error: 'Choose a rating from one to five stars.' };
  if (text.length < 10) return { error: 'Write a sentence or two, so other readers know what you think.' };
  if (text.length > 500) return { error: 'Keep the review under 500 characters.' };
  return { rating, text };
}

async function listReviews(env, request) {
  const u = await currentUser(env, request);
  const r = await env.DB.prepare('SELECT id, user_id, name, rating, text, created_at, updated_at FROM reviews ORDER BY created_at DESC LIMIT 200').all();
  return json({
    reviews: r.results.map(x => ({
      id: x.id, name: x.name, rating: x.rating, text: x.text, at: x.created_at,
      edited: x.updated_at > x.created_at, mine: !!u && x.user_id === u.id,
    })),
  });
}

async function addReview(env, request) {
  const limited = await rateLimit(env, request, 'review', 10, 60 * 60 * 1000);
  if (limited) return limited;
  const u = await currentUser(env, request);
  if (!u) return fail(401, 'Log in or sign up to review the library.');
  const b = await readJson(request);
  if (b && b.tooLarge) return fail(413, TOO_LARGE);
  if (!b) return fail(400, 'Send the form again.');
  /* A review shows the reader's name to everyone, so the reader must agree to that first. */
  if (b.showName !== true) return fail(422, 'Tick the box to agree that your name and review can be shown to other readers.');
  const v = reviewInput(b);
  if (v.error) return fail(422, v.error);
  if (hasBlocked(v.text, await blockedPhrases(env))) return fail(422, WF_MSG);
  if (await env.DB.prepare('SELECT id FROM reviews WHERE user_id = ?').bind(u.id).first()) {
    return fail(409, 'You have already reviewed the library.');
  }
  const id = randomHex(8), now = Date.now();
  try {
    await env.DB.prepare('INSERT INTO reviews (id, user_id, name, rating, text, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
      .bind(id, u.id, u.name, v.rating, v.text, now, now).run();
  } catch (e) {
    if (/UNIQUE/i.test(String(e.message))) return fail(409, 'You have already reviewed the library.');
    throw e;
  }
  return json({ id }, 201);
}

async function editReview(env, request, id) {
  if (!(await isOperator(env, request))) return fail(403, 'Only the operator can edit reviews.');
  const b = await readJson(request);
  if (b && b.tooLarge) return fail(413, TOO_LARGE);
  if (!b) return fail(400, 'Send the form again.');
  const v = reviewInput(b);
  if (v.error) return fail(422, v.error);
  if (hasBlocked(v.text, await blockedPhrases(env))) return fail(422, WF_MSG);
  if (!(await env.DB.prepare('SELECT id FROM reviews WHERE id = ?').bind(id).first())) return fail(404, 'That review no longer exists.');
  await env.DB.prepare('UPDATE reviews SET rating = ?, text = ?, updated_at = ? WHERE id = ?').bind(v.rating, v.text, Date.now(), id).run();
  return json({ ok: true });
}

async function deleteReview(env, request, id) {
  if (!(await isOperator(env, request))) return fail(403, 'Only the operator can remove reviews.');
  await env.DB.prepare('DELETE FROM reviews WHERE id = ?').bind(id).run();
  return json({ ok: true });
}

async function listWords(env) {
  const r = await env.DB.prepare('SELECT phrase FROM blocked_words ORDER BY phrase').all();
  return json({ words: r.results.map(x => x.phrase) });
}

async function addWord(env, request) {
  if (!(await isOperator(env, request))) return fail(403, 'Only the operator can change the word filter.');
  const b = await readJson(request);
  if (b && b.tooLarge) return fail(413, TOO_LARGE);
  if (!b) return fail(400, 'Send the form again.');
  const p = wfPhrase(b.word);
  if (!p || p.length > 40) return fail(422, 'Enter a word or phrase of up to 40 characters.');
  if (await env.DB.prepare('SELECT phrase FROM blocked_words WHERE phrase = ?').bind(p).first()) return fail(409, 'That word is already in the filter.');
  await env.DB.prepare('INSERT INTO blocked_words (phrase) VALUES (?)').bind(p).run();
  return listWords(env);
}

async function removeWord(env, request) {
  if (!(await isOperator(env, request))) return fail(403, 'Only the operator can change the word filter.');
  const b = await readJson(request);
  if (b && b.tooLarge) return fail(413, TOO_LARGE);
  if (!b) return fail(400, 'Send the form again.');
  await env.DB.prepare('DELETE FROM blocked_words WHERE phrase = ?').bind(wfPhrase(b.word)).run();
  return listWords(env);
}

/* Site text that every visitor reads: the policies and the business details. Only the operator can change it.
   Policies are plain text. The business details are a small set of named fields. */
const CONTENT_KEYS = ['privacy', 'terms', 'cookies', 'business', 'designs'];
const BUSINESS_FIELDS = {
  legalName: 120, tradingName: 120, owner: 120, address: 300, email: 120, phone: 40,
  registration: 80, tax: 40, hours: 120, country: 60,
};
function cleanBusiness(raw) {
  let obj;
  try { obj = JSON.parse(raw); } catch (e) { return { error: 'The business details could not be read.' }; }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return { error: 'The business details could not be read.' };
  const out = {};
  for (const key of Object.keys(BUSINESS_FIELDS)) {
    const value = String(obj[key] == null ? '' : obj[key]).trim().replace(/\s+/g, ' ');
    if (value.length > BUSINESS_FIELDS[key]) return { error: 'Keep "' + key + '" under ' + BUSINESS_FIELDS[key] + ' characters.' };
    if (/[<>]/.test(value)) return { error: 'Remove the < and > characters from the business details.' };
    out[key] = value;
  }
  if (out.email && !EMAIL.test(out.email)) return { error: 'Enter a valid contact email address.' };
  return { value: JSON.stringify(out) };
}
/* The operator's design settings for the Designs panel: the order of the looks, which ones are hidden from
   readers, their names and their light and dark colours. Stored as one JSON text under the key "designs".
   Classic follows the colour wheel, so it keeps its colours, and it cannot be hidden. */
const DESIGN_ID = /^[a-z][a-z-]{2,29}$/;
const DESIGN_TOKENS = ['bg', 'panel', 'text', 'muted', 'accent'];
const DESIGN_PAIRS = [['text', 'bg'], ['text', 'panel'], ['muted', 'bg'], ['muted', 'panel'], ['accent', 'bg'], ['accent', 'panel']];
function designLum(hex) {
  const c = [1, 3, 5].map(i => { const v = parseInt(hex.substr(i, 2), 16) / 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); });
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
}
function designRatio(a, b) {
  const x = designLum(a), y = designLum(b);
  return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
}
function cleanDesigns(raw) {
  const bad = { error: 'The design settings could not be read.' };
  let obj;
  try { obj = JSON.parse(raw); } catch (e) { return bad; }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return bad;
  if (!Array.isArray(obj.order) || obj.order.length > 60) return bad;
  const order = [], seen = new Set();
  for (const id of obj.order) {
    if (typeof id !== 'string' || !DESIGN_ID.test(id) || seen.has(id)) return bad;
    seen.add(id); order.push(id);
  }
  const hidden = [];
  for (const id of (Array.isArray(obj.hidden) ? obj.hidden : [])) {
    if (!seen.has(id)) return bad;
    if (id === 'classic') return { error: 'Divyam classic cannot be hidden, because it is the look readers fall back to.' };
    if (!hidden.includes(id)) hidden.push(id);
  }
  const names = {};
  if (obj.names && typeof obj.names === 'object' && !Array.isArray(obj.names)) {
    for (const id of Object.keys(obj.names)) {
      if (!seen.has(id)) return bad;
      const name = String(obj.names[id] == null ? '' : obj.names[id]).trim().replace(/\s+/g, ' ');
      if (!name || name.length > 40) return { error: 'Keep each look name between 1 and 40 characters.' };
      if (/[<>]/.test(name)) return { error: 'Remove the < and > characters from the look names.' };
      names[id] = name;
    }
  }
  const colours = {};
  if (obj.colours && typeof obj.colours === 'object' && !Array.isArray(obj.colours)) {
    for (const id of Object.keys(obj.colours)) {
      if (!seen.has(id)) return bad;
      if (id === 'classic') return { error: 'Divyam classic follows the colour wheel, so its colours cannot be edited here.' };
      const set = obj.colours[id];
      const out = {};
      for (const mode of ['light', 'dark']) {
        const p = set && set[mode];
        if (!p || typeof p !== 'object') return bad;
        out[mode] = {};
        for (const t of DESIGN_TOKENS) {
          const v = p[t];
          if (typeof v !== 'string' || !/^#[0-9a-fA-F]{6}$/.test(v)) return { error: 'Colours must be written as six-digit hex values, such as #1a2b3c.' };
          out[mode][t] = v.toLowerCase();
        }
        for (const [a, b] of DESIGN_PAIRS) {
          if (designRatio(out[mode][a], out[mode][b]) < 4.5) {
            return { error: 'The ' + mode + ' colours for "' + id + '" are too close: text needs a contrast of at least 4.5 to 1.' };
          }
        }
      }
      colours[id] = out;
    }
  }
  return { value: JSON.stringify({ order, hidden, names, colours }) };
}
async function getContent(env) {
  const r = await env.DB.prepare('SELECT key, body, updated_at FROM site_text').all();
  const content = {}, updated = {};
  r.results.forEach(x => { content[x.key] = x.body; updated[x.key] = x.updated_at; });
  return json({ content, updated });
}

async function putContent(env, request, key) {
  if (!CONTENT_KEYS.includes(key)) return fail(404, 'Not found.');
  if (!(await isOperator(env, request))) return fail(403, 'Only the operator can edit this page.');
  const b = await readJson(request);
  if (b && b.tooLarge) return fail(413, TOO_LARGE);
  if (!b || typeof b.body !== 'string') return fail(400, 'Send the text again.');
  let body = b.body.trim();
  if (!body) return fail(422, 'Write the text before saving.');
  if (key === 'designs') {
    const c = cleanDesigns(body);
    if (c.error) return fail(422, c.error);
    body = c.value;
  } else if (key === 'business') {
    const c = cleanBusiness(body);
    if (c.error) return fail(422, c.error);
    body = c.value;
  } else if (body.length > 8000) {
    return fail(422, 'Keep the text under 8,000 characters.');
  }
  await env.DB.prepare(
    'INSERT INTO site_text (key, body, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET body = excluded.body, updated_at = excluded.updated_at'
  ).bind(key, body, Date.now()).run();
  return json({ ok: true });
}

async function stats(env, request) {
  if (!(await isOperator(env, request))) return fail(403, 'Only the operator can see statistics.');
  const weekAgo = Date.now() - 7 * 86400000;
  const accounts = await env.DB.prepare('SELECT COUNT(*) AS n FROM users').first();
  const weekly = await env.DB.prepare('SELECT COUNT(*) AS n FROM users WHERE created_at >= ?').bind(weekAgo).first();
  const subs = await env.DB.prepare('SELECT COUNT(*) AS n FROM subscriptions').first();
  const rv = await env.DB.prepare('SELECT COUNT(*) AS n, AVG(rating) AS avg FROM reviews').first();
  const words = await env.DB.prepare('SELECT COUNT(*) AS n FROM blocked_words').first();
  return json({
    accounts: accounts.n, newThisWeek: weekly.n, subscribers: subs.n, reviews: rv.n,
    averageRating: rv.n ? Math.round(rv.avg * 10) / 10 : null, blockedWords: words.n,
  });
}

/* ---------- password reset ---------- */
const RESET_BAD = 'This reset link has expired or was already used. Ask for a new one.';
async function sendMail(env, to, subject, text, html) {
  if (!env.RESEND_API_KEY || !env.MAIL_FROM) return false;
  try {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + env.RESEND_API_KEY, 'Content-Type': 'application/json' },
      body: JSON.stringify({ from: env.MAIL_FROM, to: [to], subject, text, html }),
    });
    /* v38: log why Resend refused an email (visible with: wrangler pages deployment tail) */
    if (!r.ok) console.log('Resend refused the email:', r.status, await r.text());
    return r.ok;
  } catch (e) {
    return false;
  }
}
async function sendPasswordReset(env, request, row) {
  const token = randomHex(32);
  const now = Date.now();
  await env.DB.prepare(
    'INSERT INTO password_resets (user_id, token_hash, expires_at, sent_at) VALUES (?, ?, ?, ?) ' +
    'ON CONFLICT(user_id) DO UPDATE SET token_hash = excluded.token_hash, expires_at = excluded.expires_at, sent_at = excluded.sent_at'
  ).bind(row.id, await sha256Hex(token), now + RESET_MINUTES * 60000, now).run();
  const link = new URL(request.url).origin + '/?reset=' + token;
  const note = 'If you did not ask for a new password, you can ignore this email. Your password stays the same.';
  const text = 'Hello ' + row.name + ',\n\nUse this link to choose a new password for your Divyam Library account:\n' + link +
    '\n\nThe link works for ' + RESET_MINUTES + ' minutes. ' + note;
  const html = '<p>Hello ' + htmlEscape(row.name) + ',</p>' +
    '<p>Use this link to choose a new password for your Divyam Library account:</p>' +
    '<p><a href="' + htmlEscape(link) + '">Choose a new password</a></p>' +
    '<p>The link works for ' + RESET_MINUTES + ' minutes. ' + note + '</p>';
  return sendMail(env, row.email, 'Reset your Divyam Library password', text, html);
}
async function passwordForgot(env, request) {
  const limited = await rateLimit(env, request, 'forgot', 5, 15 * 60 * 1000);
  if (limited) return limited;
  const b = await readJson(request);
  if (b && b.tooLarge) return fail(413, TOO_LARGE);
  if (!b) return fail(400, 'Send the form again.');
  const email = String(b.email || '').trim().toLowerCase();
  if (!EMAIL.test(email) || email.length > 254) return fail(422, 'Enter a valid email address.');
  /* Always the same answer, whether or not the account exists, so the form cannot be used to look up accounts. */
  const row = await env.DB.prepare('SELECT id, name, email, password_hash FROM users WHERE email = ?').bind(email).first();
  if (row && row.password_hash !== 'external$google') {
    const slot = await resetSlot(env, row.id);
    if (slot.ok) await sendPasswordReset(env, request, row);
  }
  return json({ ok: true });
}
async function passwordReset(env, request) {
  const limited = await rateLimit(env, request, 'reset', 10, 15 * 60 * 1000);
  if (limited) return limited;
  const b = await readJson(request);
  if (b && b.tooLarge) return fail(413, TOO_LARGE);
  if (!b) return fail(400, 'Send the form again.');
  const token = String(b.token || ''), pass = String(b.password || '');
  if (!/^[a-f0-9]{64}$/.test(token)) return fail(400, RESET_BAD);
  if (pass.length < 8 || pass.length > 200) return fail(422, 'Use a password of at least 8 characters.');
  const row = await env.DB.prepare('SELECT user_id, expires_at FROM password_resets WHERE token_hash = ?')
    .bind(await sha256Hex(token)).first();
  if (!row || row.expires_at < Date.now()) return fail(400, RESET_BAD);
  const u = await env.DB.prepare('SELECT email FROM users WHERE id = ?').bind(row.user_id).first();
  if (!u) return fail(400, RESET_BAD);
  const hash = await hashPassword(pass);
  await env.DB.batch([
    env.DB.prepare('UPDATE users SET password_hash = ? WHERE id = ?').bind(hash, row.user_id),
    env.DB.prepare('DELETE FROM password_resets WHERE user_id = ?').bind(row.user_id),
    env.DB.prepare("DELETE FROM sessions WHERE user_id = ? AND kind = 'user'").bind(row.user_id),
    /* the link came from the inbox, so the email address is confirmed too */
    env.DB.prepare('DELETE FROM pending_verifications WHERE user_id = ?').bind(row.user_id),
    env.DB.prepare('DELETE FROM login_attempts WHERE email = ?').bind('e:' + await sha256Hex(u.email)),
  ]);
  return json({ ok: true });
}

/* ---------- public settings and translation (keys stay on the server) ---------- */
/* The Google Client ID is public by design: Google's sign-in needs it in the browser. Keys and secrets are never sent. */
function publicConfig(env) {
  return json({
    googleClientId: env.GOOGLE_CLIENT_ID || '',
    translators: {
      google: !!env.GOOGLE_TRANSLATE_KEY,
      libre: !!env.LIBRETRANSLATE_URL,
      mymemory: true,
    },
    mymemoryEmail: !!env.MYMEMORY_EMAIL,
  });
}
/* Only requests made by the library site itself are passed on, so other sites cannot use the keys. */
function fromOurSite(request) {
  const origin = new URL(request.url).origin;
  return request.headers.get('Sec-Fetch-Site') === 'same-origin' || request.headers.get('Origin') === origin;
}
const TRANSLATE_MAX = 5000;
async function passThrough(r) {
  return new Response(await r.text(), { status: r.status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } });
}
async function translateGoogle(env, request) {
  if (!fromOurSite(request)) return fail(403, 'Translation is only available on the library site.');
  const limited = await rateLimit(env, request, 'translate', 120, 60 * 1000);
  if (limited) return limited;
  if (!env.GOOGLE_TRANSLATE_KEY) return fail(503, 'Google Translate is not set up on this site.');
  const b = await readJson(request);
  if (b && b.tooLarge) return fail(413, TOO_LARGE);
  if (!b || typeof b.q !== 'string' || !b.q.length) return fail(422, 'Nothing to translate.');
  if (b.q.length > TRANSLATE_MAX) return fail(413, 'That text is too long to translate in one step.');
  const body = { q: b.q, target: String(b.target || '').slice(0, 12), format: 'text' };
  if (b.source) body.source = String(b.source).slice(0, 12);
  const r = await fetch('https://translation.googleapis.com/language/translate/v2', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Goog-Api-Key': env.GOOGLE_TRANSLATE_KEY },
    body: JSON.stringify(body),
  });
  return passThrough(r);
}
async function translateLibre(env, request) {
  if (!fromOurSite(request)) return fail(403, 'Translation is only available on the library site.');
  const limited = await rateLimit(env, request, 'translate', 120, 60 * 1000);
  if (limited) return limited;
  if (!env.LIBRETRANSLATE_URL) return fail(503, 'LibreTranslate is not set up on this site.');
  const b = await readJson(request);
  if (b && b.tooLarge) return fail(413, TOO_LARGE);
  if (!b || typeof b.q !== 'string' || !b.q.length) return fail(422, 'Nothing to translate.');
  if (b.q.length > TRANSLATE_MAX) return fail(413, 'That text is too long to translate in one step.');
  const body = { q: b.q, source: String(b.source || 'auto').slice(0, 12), target: String(b.target || '').slice(0, 12), format: 'text' };
  if (env.LIBRETRANSLATE_KEY) body.api_key = env.LIBRETRANSLATE_KEY;
  const r = await fetch(env.LIBRETRANSLATE_URL.replace(/\/$/, '') + '/translate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  return passThrough(r);
}
async function translateMyMemory(env, request) {
  if (!fromOurSite(request)) return fail(403, 'Translation is only available on the library site.');
  const limited = await rateLimit(env, request, 'translate', 120, 60 * 1000);
  if (limited) return limited;
  const u = new URL(request.url);
  const q = u.searchParams.get('q') || '', langpair = u.searchParams.get('langpair') || '';
  if (!q || !langpair) return fail(422, 'Nothing to translate.');
  if (q.length > 500) return fail(413, 'That text is too long for this service.');
  let url = 'https://api.mymemory.translated.net/get?q=' + encodeURIComponent(q) + '&langpair=' + encodeURIComponent(langpair);
  if (env.MYMEMORY_EMAIL) url += '&de=' + encodeURIComponent(env.MYMEMORY_EMAIL);
  return passThrough(await fetch(url));
}

/* ---------- router ---------- */
export async function onRequest(context) {
  const { request, env } = context;
  const path = new URL(request.url).pathname.replace(/^\/api\/?/, '').replace(/\/+$/, '');
  const m = request.method;
  try {
    if (!sameSiteWrite(request)) return fail(403, 'This request was not made from the library site.');
    if (!env.DB) return fail(500, 'The database is not connected yet. Bind the D1 database as DB.');
    if (m === 'GET' && path === 'config') return publicConfig(env);
    if (m === 'POST' && path === 'password/forgot') return passwordForgot(env, request);
    if (m === 'POST' && path === 'password/reset') return passwordReset(env, request);
    if (m === 'POST' && path === 'translate/google') return translateGoogle(env, request);
    if (m === 'POST' && path === 'translate/libre') return translateLibre(env, request);
    if (m === 'GET' && path === 'translate/mymemory') return translateMyMemory(env, request);
    if (m === 'GET' && path === 'me') return me(env, request);
    if (m === 'POST' && path === 'signup') return signup(env, request);
    if (m === 'POST' && path === 'login') return login(env, request);
    if (m === 'POST' && path === 'login/google') return googleLogin(env, request);
    if (m === 'GET' && path === 'verify') return verifyEmail(env, request);
    if (m === 'POST' && path === 'verify/resend') return resendConfirmation(env, request);
    if (m === 'GET' && path === 'operator/users') return operatorUsers(env, request);
    const ou = path.match(/^operator\/users\/(\d+)$/);
    if (ou && m === 'DELETE') return operatorDeleteUser(env, request, Number(ou[1]));
    if (m === 'GET' && path === 'books') return listBooks(env);
    if (m === 'POST' && path === 'books') return uploadBook(env, request);
    const bf = path.match(/^books\/([a-f0-9]{16})\/file$/);
    if (bf && m === 'GET') return bookFile(env, request, bf[1]);
    const bd = path.match(/^books\/([a-f0-9]{16})$/);
    if (bd && m === 'DELETE') return deleteBook(env, request, bd[1]);
    if (m === 'POST' && path === 'logout') return logout(env, request);
    if (path === 'subscribe' && m === 'POST') return subscribe(env, request);
    if (path === 'subscribe' && m === 'DELETE') return unsubscribe(env, request);
    if (m === 'POST' && path === 'operator') return operatorLogin(env, request);
    if (m === 'POST' && path === 'operator/logout') return operatorLogout(env, request);
    if (m === 'GET' && path === 'reviews') return listReviews(env, request);
    if (m === 'POST' && path === 'reviews') return addReview(env, request);
    const rv = path.match(/^reviews\/([a-f0-9]{16})$/);
    if (rv && m === 'PUT') return editReview(env, request, rv[1]);
    if (rv && m === 'DELETE') return deleteReview(env, request, rv[1]);
    if (m === 'GET' && path === 'stats') return stats(env, request);
    if (m === 'GET' && path === 'words') return listWords(env);
    if (m === 'POST' && path === 'words') return addWord(env, request);
    if (m === 'POST' && path === 'words/delete') return removeWord(env, request);
    if (m === 'GET' && path === 'content') return getContent(env);
    const cm = path.match(/^content\/([a-z]+)$/);
    if (cm && m === 'PUT') return putContent(env, request, cm[1]);
    return fail(404, 'Not found.');
  } catch (e) {
    return fail(500, 'Something went wrong on the server. Please try again.');
  }
}
