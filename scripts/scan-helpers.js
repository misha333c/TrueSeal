// Pure logic for the batch scanner (scripts/scan.js), split out from the
// file/DNS-touching CLI so it can be unit tested directly with plain
// fixtures — no DNS mocking, no filesystem, no child process.
const psl = require('psl');

// A "provable" issue is one DNS alone demonstrates, with no judgment call
// about deliverability or policy preference involved — the kind of thing
// you can show a prospect and they can go verify themselves in seconds.
// DKIM deliberately never contributes here: this checker can only try a
// fixed list of common selectors, so "not found" means "not found among
// those," not "provably missing" the way an absent/invalid SPF or DMARC
// record is.
function buildSpfIssue(spf) {
  if (spf.status === 'not_found') return 'No SPF record found';
  if (spf.status === 'multiple_records') return `Multiple SPF records (${spf.records.length})`;
  if (spf.found && spf.lookupCount >= 10) return `SPF over the 10-lookup limit (${spf.lookupCount})`;
  return '';
}

function buildDmarcIssue(dmarc) {
  if (!dmarc.found) return 'No DMARC record found';
  if (dmarc.policy === 'none') return 'DMARC policy is p=none (monitoring only, not enforcing)';
  return '';
}

// Combines the two protocol-specific issues above into the single
// "provable_issue" CSV column — empty when neither fired.
function buildProvableIssue(spf, dmarc) {
  return [buildSpfIssue(spf), buildDmarcIssue(dmarc)].filter(Boolean).join('; ');
}

// Known DMARC report-processing vendors, matched by brand name — the
// registrable domain's second-level label (e.g. "easydmarc" out of
// "rua.easydmarc.us" or "easydmarc.com") — rather than a specific domain,
// so a vendor is still recognized under a different TLD. A vendor with
// more than one brand word (its own product name plus a company name, or
// vice versa) lists all of them. Matching is always an exact brand-name
// match, never a substring, specifically so this can't accidentally catch
// Cloudflare's free dmarc-reports.cloudflare.net address (brand
// "dmarc-reports", not a match for anything here) or a lookalike like
// "notdmarcian.com" (brand "notdmarcian" — not "dmarcian").
const DMARC_VENDORS = [
  { name: 'Dmarcian', brands: ['dmarcian'] },
  { name: 'EasyDMARC', brands: ['easydmarc'] },
  { name: 'Valimail', brands: ['vali', 'valimail'] },
  { name: 'Proofpoint', brands: ['proofpoint'] },
  { name: 'DMARC Analyzer', brands: ['dmarcanalyzer'] },
  { name: 'DMARC Digests', brands: ['dmarcdigests'] },
  { name: 'Agari', brands: ['agari'] },
  { name: 'Red Sift (OnDMARC)', brands: ['redsift', 'ondmarc'] },
  { name: 'PowerDMARC', brands: ['powerdmarc'] }
];

// A "rua" tag is one or more comma-separated "mailto:" URIs, each
// optionally suffixed with "!<size>" (e.g. "!10m") per RFC 7489 §6.2 —
// this pulls out just the hostname each address delivers to.
function extractRuaHostnames(rua) {
  if (!rua) return [];
  return rua.split(',').map((addr) => {
    const cleaned = addr.trim().replace(/^mailto:/i, '').replace(/!\w+$/, '');
    const at = cleaned.lastIndexOf('@');
    return at === -1 ? '' : cleaned.slice(at + 1).trim().toLowerCase();
  }).filter(Boolean);
}

// The public-suffix-aware brand label for a hostname, e.g. both
// "rua.easydmarc.us" and "easydmarc.com" give "easydmarc" — the TLD and
// any subdomain in front of it are irrelevant to who the vendor is.
function brandNameForHostname(hostname) {
  const parsed = psl.parse(hostname);
  return parsed && parsed.sld ? parsed.sld.toLowerCase() : '';
}

// Returns the first matching vendor name, or '' when the rua tag is
// missing, empty, or points only at addresses outside the list above
// (including a domain's own mailbox, or Cloudflare's free offering).
function detectDmarcVendor(rua) {
  const hostnames = extractRuaHostnames(rua);
  for (const hostname of hostnames) {
    const brand = brandNameForHostname(hostname);
    if (!brand) continue;
    const vendor = DMARC_VENDORS.find((v) => v.brands.includes(brand));
    if (vendor) return vendor.name;
  }
  return '';
}

// Priority order matters: a check that errored has no reliable
// provableIssue/dmarcVendor to judge by, so it's classified before either
// of them is even consulted. Otherwise, an existing paid vendor means this
// isn't a cold-outreach prospect regardless of what the issue would have
// been, so "vendor" outranks "no issue". Returns '' (no skip reason) for
// an actual prospect: check succeeded, no vendor, and a real provable issue.
function computeSkipReason({ error, dmarcVendor, provableIssue }) {
  if (error) return 'error';
  if (dmarcVendor) return 'vendor';
  if (!provableIssue) return 'no issue';
  return '';
}

function buildReportLink(domain) {
  return `https://trueseal.help/report/${domain}`;
}

module.exports = {
  buildSpfIssue,
  buildDmarcIssue,
  buildProvableIssue,
  detectDmarcVendor,
  computeSkipReason,
  buildReportLink
};
