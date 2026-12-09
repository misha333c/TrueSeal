// Turns the real spf/dkim/dmarc findings from a /check response into the
// handful of plain-English bullets shown in the "What this means for your
// store" section of a shareable /report/:domain page.
//
// Deliberately pure and dependency-free (no DOM, no Node built-ins) so it
// can be loaded two ways with no build step: as a plain <script> on the
// report page (where it defines the global below, same as every function
// in script.js), and via require() in Jest tests. The CommonJS export at
// the bottom is a no-op in the browser (module is undefined there).
//
// Each rule fires only on an actual finding — never speculative — and at
// most one bullet per protocol, so this always returns 0-3 bullets:
//   - SPF missing, invalid, or published more than once
//   - DMARC missing, or present but not enforcing anything (p=none)
//   - DKIM not found among the selectors this checker tried
// DKIM is deliberately worded as "unconfirmed", never "broken" — a miss
// here usually just means the provider uses a selector name we can't
// guess, not that signing is actually broken.
function buildReportFindings(spf, dkim, dmarc) {
  const bullets = [];

  if (!spf.found) {
    bullets.push({
      key: 'spf',
      severity: 'fail',
      text: "Your SPF record is missing or invalid, so mail servers can't reliably verify your emails are actually coming from you."
    });
  }

  if (!dmarc.found || dmarc.policy === 'none') {
    bullets.push({
      key: 'dmarc',
      // Still a real gap either way, but a published-and-unenforced record
      // is a step ahead of no record at all, so it's a warning, not a fail.
      severity: dmarc.found ? 'warn' : 'fail',
      text: "There's no enforced DMARC policy, so anyone can send email pretending to be you — and Gmail and " +
        'Yahoo now require DMARC for bulk senders.'
    });
  }

  if (dkim.status === 'not_found') {
    bullets.push({
      key: 'dkim',
      severity: 'warn',
      text: "Your DKIM setup is unconfirmed — this usually just means your provider uses a custom selector name " +
        "we can't guess automatically, not that anything is wrong with it.",
      confirmLink: true
    });
  }

  if (bullets.length === 0) {
    return {
      bullets: [],
      allGood: true,
      goodText: "You're in good shape — SPF, DKIM, and DMARC all look correctly set up."
    };
  }

  return { bullets, allGood: false, goodText: null };
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { buildReportFindings };
}
