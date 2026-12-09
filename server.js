const fs = require('fs');
const path = require('path');
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const lib = require('./lib');

// Loads SUPABASE_URL/SUPABASE_ANON_KEY from .env into process.env. Silently
// ignored if the file doesn't exist (e.g. production envs that inject vars
// directly) so this never crashes startup.
try {
  process.loadEnvFile();
} catch (err) {
  if (err.code !== 'ENOENT') throw err;
}

const app = express();
const PORT = 3000;

// Sets standard HTTP security headers (CSP, X-Frame-Options, etc.) using
// helmet's defaults, widened just enough to allow the Supabase JS client
// (script-src for the unpkg CDN build, connect-src for the browser's direct
// calls to the Supabase project's auth API) and the DKIM selector Worker's
// /lookup polling endpoint (connect-src).
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      ...helmet.contentSecurityPolicy.getDefaultDirectives(),
      'script-src': ["'self'", 'https://unpkg.com'],
      'connect-src': ["'self'", 'https://*.supabase.co', 'wss://*.supabase.co', 'https://trueseal-dkim-selector-test.trueseal-dkim.workers.dev']
    }
  }
}));

// Only /lead needs a parsed request body (everything else is GET with
// query params) — capped well above any real submission so a bogus
// Content-Length can't be used to make the server buffer a huge payload.
app.use(express.json({ limit: '10kb' }));

// Serve index.html, style.css, script.js from this same folder
app.use(express.static(__dirname));

// Hands the frontend the Supabase project URL and anon (public) key, read
// server-side from .env, so they don't need to be hardcoded into a static
// JS file. The anon key is safe to expose to the browser by design — it's
// what Supabase's client-side SDK is meant to use — but this still keeps
// it out of committed source in case the deployment setup changes later.
app.get('/config', (req, res) => {
  res.json({
    supabaseUrl: process.env.SUPABASE_URL || '',
    supabaseAnonKey: process.env.SUPABASE_ANON_KEY || ''
  });
});

// Loaded once at startup rather than re-read from disk on every request —
// it's a static shell with two tokens swapped in per request (see below),
// not a template that changes at runtime.
const reportTemplate = fs.readFileSync(path.join(__dirname, 'report.html'), 'utf8');

// A minimal, standalone error page for a /report/:domain link that doesn't
// actually resolve to a usable domain — intentionally not built from
// reportTemplate, since that template embeds the (unvalidated-at-this-point)
// domain into a <script> tag, an HTML attribute, and page text, and this is
// exactly the path taken by input that failed validation.
function reportErrorPage() {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="robots" content="noindex">
<title>Report not found — TrueSeal</title>
<link rel="stylesheet" href="/style.css">
</head>
<body class="home">
<main class="hero" id="top">
<div class="hero-copy">
<h1 class="hero-headline">We couldn't make sense of that domain</h1>
<p class="hero-subhead">Check the link for typos, or run a check yourself on the <a href="/index.html#top">main checker</a>.</p>
</div>
</main>
</body>
</html>`;
}

// Serves the shareable outreach report shell for a specific domain. The
// actual SPF/DKIM/DMARC check still runs client-side against /check (same
// route, same rate limit, same normalization/validation) once the page
// loads — this route's only job is to get a validated domain safely into
// the page (title, header, the lead form's prefilled store URL, and a
// small inline <script> variable) without needing a templating engine.
//
// Domain format is validated here, up front, specifically so that only a
// value from DOMAIN_REGEX's safe charset (letters, digits, hyphens, dots)
// ever gets substituted into the HTML/JS/attribute contexts below — that
// charset can't break out of any of them, which is what makes a plain
// string replace safe here without a proper escaping/templating layer.
app.get('/report/:domain', (req, res) => {
  const rawDomain = (req.params.domain || '').trim().toLowerCase();
  const domain = lib.toAsciiDomain(lib.normalizeDomainInput(rawDomain));

  if (!domain || domain.length > 253 || !lib.isValidDomainFormat(domain)) {
    return res.status(400).type('html').send(reportErrorPage());
  }

  const reportDate = new Date().toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' });
  const html = reportTemplate
    .split('__REPORT_DOMAIN__').join(domain)
    .split('__REPORT_DATE__').join(reportDate);

  res.type('html').send(html);
});

// Each /check request can trigger multiple real DNS lookups (SPF recursion,
// DKIM selector probing, etc.), so this endpoint specifically is rate
// limited to prevent abuse from tying up outbound DNS.
const checkLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "You've made too many requests. Please wait a minute and try again." }
});

// Express 4 doesn't forward a rejected promise from an async route handler
// to the error-handling middleware on its own — an uncaught rejection would
// just leave the request hanging with no response at all, which is a worse
// silent failure than a generic 500. This wrapper ensures any unexpected
// throw/rejection reaches next(err), so the global handler below always
// gets a chance to respond.
function asyncHandler(fn) {
  return (req, res, next) => {
    fn(req, res, next).catch(next);
  };
}

// In-memory cache for /check results, keyed by normalized domain (and
// custom selector, since that can change the DKIM outcome) — avoids
// redundant real DNS/DoH work for repeat checks of the same domain within
// the TTL window. Deliberately a plain Map, not a database/external store:
// this is per-process, best-effort memoization, not a durability guarantee.
const CACHE_TTL_MS = 5 * 60 * 1000;
const checkCache = new Map();

function cacheKeyFor(domain, customSelector) {
  return `${domain}::${customSelector || 'default'}`;
}

function getCachedResult(key) {
  const entry = checkCache.get(key);
  if (!entry) return null;
  if (Date.now() - entry.timestamp >= CACHE_TTL_MS) {
    checkCache.delete(key);
    return null;
  }
  return entry.result;
}

// Sweeps expired entries so the Map doesn't grow unbounded over a long
// server session. Run once per request rather than on a separate interval
// timer — cheap enough given the rate limiter already caps traffic at 30
// requests/minute, and avoids managing a timer handle's lifecycle.
function sweepExpiredCacheEntries() {
  const now = Date.now();
  for (const [key, entry] of checkCache) {
    if (now - entry.timestamp >= CACHE_TTL_MS) {
      checkCache.delete(key);
    }
  }
}

// A DKIM selector is a DNS label, so it gets interpolated straight into a
// query name (`${selector}._domainkey.${domain}`) — restrict it to a safe
// DNS label charset (letters, digits, hyphens, underscores, dots) rather
// than the stricter domain-format check, since selectors are just a label
// and don't need to look like a full domain.
const SELECTOR_REGEX = /^[a-zA-Z0-9._-]{1,63}$/;

function isValidSelectorFormat(selector) {
  return SELECTOR_REGEX.test(selector);
}

app.get('/check', checkLimiter, asyncHandler(async (req, res) => {
  res.set('Cache-Control', 'no-store');
  const rawDomain = (req.query.domain || '').trim().toLowerCase();
  const customSelector = (req.query.selector || '').trim();

  if (!rawDomain) {
    return res.status(400).json({ error: 'Please provide a domain.' });
  }

  // Strips the wrapping off a pasted URL or email address ("https://www.
  // apple.com/iphone?x=1" / "hello@apple.com" -> "apple.com") before any
  // validation, so this applies to the ?domain= auto-check and direct API
  // calls too, not just what the frontend sends. Input that can't be
  // salvaged is left alone and still fails validation below.
  const normalizedDomain = lib.normalizeDomainInput(rawDomain);

  // Converts internationalized domains (e.g. "münchen.de") to their ASCII/
  // punycode form (e.g. "xn--mnchen-3ya.de") so IDN input validates and
  // resolves correctly, since DOMAIN_REGEX and DNS itself both only
  // understand ASCII labels. Already-ASCII input (including domains already
  // in punycode form) passes through unchanged; disallowed input becomes ''
  // here, which correctly falls through to the "Invalid domain format"
  // error below.
  const domain = lib.toAsciiDomain(normalizedDomain);

  // Selectors are case-sensitive in some setups, so this isn't lowercased
  // like the domain. It gets interpolated straight into a DNS query name,
  // so validate it against a safe DNS label charset before it's ever used.
  if (customSelector && !isValidSelectorFormat(customSelector)) {
    return res.status(400).json({
      error: 'Invalid DKIM selector format. Selectors may only contain letters, digits, hyphens, underscores, and dots.'
    });
  }

  // RFC 1035 caps a full domain name at 253 characters — reject anything
  // longer here, before any DNS lookups are attempted, since it's clearly
  // invalid/abusive input.
  if (domain.length > 253) {
    return res.status(400).json({
      error: 'Domain is too long. Domain names cannot exceed 253 characters.'
    });
  }

  if (!lib.isValidDomainFormat(domain)) {
    return res.status(400).json({
      error: 'Invalid domain format. Enter a plain domain like "example.com", with no spaces, "http://", or paths.'
    });
  }

  const rootDomain = lib.findRootDomain(domain);

  if (!rootDomain) {
    return res.status(400).json({
      error: 'Invalid domain format. Enter a plain domain like "example.com", with no spaces, "http://", or paths.'
    });
  }

  // A subdomain still gets the full check run against it (email auth
  // records CAN be set at any level, even though they usually live on the
  // root domain) — this is just noted alongside the real results below,
  // not used to skip the check entirely.
  const isSubdomain = rootDomain !== domain;

  // Everything past this point involves real DNS/DoH work, so it's the
  // range worth caching. Sweeping here (rather than on a separate interval)
  // keeps the Map bounded without needing to manage a timer's lifecycle.
  sweepExpiredCacheEntries();
  const cacheKey = cacheKeyFor(domain, customSelector);
  const cachedResult = getCachedResult(cacheKey);
  if (cachedResult) {
    return res.json({ ...cachedResult, cached: true });
  }

  const domainStatus = await lib.checkDomainStatus(domain);

  if (domainStatus === 'nonexistent') {
    const result = { domain, type: 'nonexistent' };
    checkCache.set(cacheKey, { result, timestamp: Date.now() });
    return res.json({ ...result, cached: false });
  }

  if (domainStatus === 'error') {
    // Not cached — a transient resolver failure shouldn't be memoized as
    // if it were a real, stable result; the next request should retry DNS.
    return res.status(503).json({
      error: "We couldn't reach the DNS servers to check this domain — this might be a temporary network issue. Try again in a moment."
    });
  }

  const [spf, dkim, dmarc, mtaSts, tlsRpt, dnssec, bimi] = await Promise.all([
    lib.checkSpf(domain),
    lib.checkDkim(domain, customSelector),
    lib.checkDmarc(domain),
    lib.checkMtaSts(domain),
    lib.checkTlsRpt(domain),
    lib.checkDnssec(domain),
    lib.checkBimi(domain)
  ]);

  const { score, recommendations } = lib.buildScoreAndAdvice(spf, dkim, dmarc);
  const verdict = lib.buildVerdict(spf, dkim, dmarc);

  const result = {
    domain, type: 'checked', spf, dkim, dmarc, score, recommendations, verdict,
    extras: { mtaSts, tlsRpt, dnssec, bimi },
    ...(isSubdomain ? { isSubdomain: true, rootDomain } : {})
  };
  checkCache.set(cacheKey, { result, timestamp: Date.now() });
  res.json({ ...result, cached: false });
}));

// Lead submissions from a /report/:domain page are a human filling out a
// form, not DNS traffic, so this gets its own, much tighter limiter than
// /check's — generous enough for someone double-submitting after a typo,
// not enough to be useful for spamming the leads table.
const leadLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "You've submitted too many requests. Please wait a bit and try again." }
});

// Deliberately a loose "does this look like an email" check, not a strict
// RFC 5322 parser — this only needs to catch obvious typos/garbage before
// it reaches the leads table, not to be the source of truth on validity
// (that's what actually emailing the address would confirm).
const LEAD_EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const LEAD_MAX_LENGTHS = { name: 200, email: 254, storeUrl: 253, message: 2000, domain: 253 };

// Inserts one row via Supabase's REST API (PostgREST) directly, with
// fetch, the same way the DNSSEC check in lib.js talks to an external
// HTTP API — rather than pulling in the supabase-js SDK server-side, which
// this app otherwise only ever uses from the browser. The anon key is the
// same one /config hands to the frontend; it's safe to use here because
// the table's RLS policy (see supabase/leads.sql) allows it to do nothing
// but insert.
async function insertLead({ name, email, storeUrl, message, domain }) {
  const supabaseUrl = process.env.SUPABASE_URL;
  const anonKey = process.env.SUPABASE_ANON_KEY;
  if (!supabaseUrl || !anonKey) {
    throw new Error('Supabase is not configured (missing SUPABASE_URL/SUPABASE_ANON_KEY).');
  }

  const response = await fetch(`${supabaseUrl}/rest/v1/leads`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      apikey: anonKey,
      Authorization: `Bearer ${anonKey}`,
      // No row data needed back — this also sidesteps the insert otherwise
      // needing a SELECT-after-insert, which the anon role's RLS policy
      // (insert-only) doesn't grant it anyway.
      Prefer: 'return=minimal'
    },
    body: JSON.stringify([{ name, email, store_url: storeUrl, message: message || null, domain }]),
    signal: AbortSignal.timeout(8000)
  });

  if (!response.ok) {
    const detail = await response.text().catch(() => '');
    throw new Error(`Supabase insert failed (${response.status}): ${detail}`);
  }
}

// Best-effort notification that a new lead came in — plain fetch against
// the Telegram Bot API's sendMessage endpoint, no SDK needed. The lead
// itself is already durably saved in Supabase by the time this runs, so a
// failure here (missing env vars, Telegram API error, network issue) is
// never allowed to fail the request; the caller just logs it.
async function sendTelegramNotification({ name, email, storeUrl, message, domain }) {
  const token = process.env.TELEGRAM_BOT_TOKEN;
  const chatId = process.env.TELEGRAM_CHAT_ID;
  if (!token || !chatId) {
    throw new Error('Telegram is not configured (missing TELEGRAM_BOT_TOKEN/TELEGRAM_CHAT_ID).');
  }

  const text = `New TrueSeal lead: ${domain}\n\n` +
    `Name: ${name}\n` +
    `Email: ${email}\n` +
    `Store URL: ${storeUrl}\n` +
    `Domain: ${domain}\n` +
    `Message: ${message || '(none)'}`;

  const response = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ chat_id: chatId, text }),
    signal: AbortSignal.timeout(8000)
  });

  if (!response.ok) {
    const detail = await response.text().catch(() => '');
    throw new Error(`Telegram sendMessage failed (${response.status}): ${detail}`);
  }
}

app.post('/lead', leadLimiter, asyncHandler(async (req, res) => {
  const body = req.body || {};

  // Honeypot: a real visitor never sees or fills this field (see the
  // .lead-honeypot CSS on report.html). Checked before anything else, and
  // rejected without ever reaching Supabase — this isn't a validation
  // error for a human to fix, so it gets a flat rejection rather than a
  // field-specific message.
  const honeypot = String(body.company || '').trim();
  if (honeypot) {
    return res.status(400).json({ error: 'Invalid submission.' });
  }

  const name = String(body.name || '').trim();
  const email = String(body.email || '').trim();
  const storeUrl = String(body.store_url || '').trim();
  const message = String(body.message || '').trim();
  const domain = String(body.domain || '').trim();

  if (!name || name.length > LEAD_MAX_LENGTHS.name) {
    return res.status(400).json({ error: 'Please enter your name.' });
  }
  if (!email || email.length > LEAD_MAX_LENGTHS.email || !LEAD_EMAIL_REGEX.test(email)) {
    return res.status(400).json({ error: 'Please enter a valid email address.' });
  }
  if (!storeUrl || storeUrl.length > LEAD_MAX_LENGTHS.storeUrl) {
    return res.status(400).json({ error: 'Please enter your store URL.' });
  }
  if (message.length > LEAD_MAX_LENGTHS.message) {
    return res.status(400).json({ error: 'Message is too long.' });
  }
  if (!domain || domain.length > LEAD_MAX_LENGTHS.domain) {
    return res.status(400).json({ error: 'Missing or invalid domain.' });
  }

  try {
    await insertLead({ name, email, storeUrl, message, domain });
  } catch (err) {
    console.error(err);
    return res.status(502).json({ error: "We couldn't save your request. Please try again in a moment." });
  }

  try {
    await sendTelegramNotification({ name, email, storeUrl, message, domain });
  } catch (err) {
    // The lead is already saved — missing env vars or a Telegram API
    // failure is a "someone should check the logs" problem, not something
    // the person submitting the form needs to see or retry over.
    console.error('Failed to send Telegram lead notification:', err);
  }

  res.status(201).json({ success: true });
}));

// Global error handler — must be the last app.use() call (Express
// identifies error-handling middleware by its 4-argument signature). Logs
// the full error server-side for debugging, but never sends the error
// message, stack trace, or other internal details in the response, since
// that could leak internal file paths or implementation details to users.
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: 'Something went wrong on our end. Please try again.' });
});

// Only auto-start the listener when run directly (`node server.js` /
// `npm start`) — tests require this module to get `app` for supertest
// without binding a real port.
if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Server running at http://localhost:${PORT}`);
  });
}

module.exports = app;
