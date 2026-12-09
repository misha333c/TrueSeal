const {
  buildSpfIssue,
  buildDmarcIssue,
  buildProvableIssue,
  detectDmarcVendor,
  computeSkipReason,
  buildReportLink
} = require('../scripts/scan-helpers');

// Minimal fixtures matching the real shapes checkSpf/checkDmarc return
// (same style as scoring.test.js / report-findings.test.js).
function spfFound(lookupCount = 1) {
  return { found: true, status: 'found', record: 'v=spf1 ~all', records: ['v=spf1 ~all'], tags: {}, lookupCount };
}
function spfNotFound() {
  return { found: false, status: 'not_found', record: null, records: [], tags: {}, lookupCount: 0 };
}
function spfMultiple(count = 2) {
  return { found: false, status: 'multiple_records', record: null, records: new Array(count).fill('v=spf1 ~all'), tags: {}, lookupCount: 0 };
}

function dmarcFound(policy, rua) {
  return { found: true, record: `v=DMARC1; p=${policy}`, policy, tags: rua ? { p: policy, rua } : { p: policy } };
}
function dmarcNotFound() {
  return { found: false, record: null, policy: null, tags: {} };
}

describe('buildSpfIssue', () => {
  test('no SPF record', () => {
    expect(buildSpfIssue(spfNotFound())).toBe('No SPF record found');
  });

  test('multiple SPF records', () => {
    expect(buildSpfIssue(spfMultiple(3))).toBe('Multiple SPF records (3)');
  });

  test('SPF found but over the 10-lookup limit', () => {
    expect(buildSpfIssue(spfFound(12))).toBe('SPF over the 10-lookup limit (12)');
  });

  test('SPF found and under the limit has no issue', () => {
    expect(buildSpfIssue(spfFound(3))).toBe('');
  });

  test('SPF found at exactly the limit (10) is still flagged', () => {
    expect(buildSpfIssue(spfFound(10))).toBe('SPF over the 10-lookup limit (10)');
  });
});

describe('buildDmarcIssue', () => {
  test('no DMARC record', () => {
    expect(buildDmarcIssue(dmarcNotFound())).toBe('No DMARC record found');
  });

  test('DMARC p=none', () => {
    expect(buildDmarcIssue(dmarcFound('none'))).toMatch(/p=none/);
  });

  test('DMARC p=quarantine has no issue', () => {
    expect(buildDmarcIssue(dmarcFound('quarantine'))).toBe('');
  });

  test('DMARC p=reject has no issue', () => {
    expect(buildDmarcIssue(dmarcFound('reject'))).toBe('');
  });
});

describe('buildProvableIssue', () => {
  test('combines SPF and DMARC issues when both are present', () => {
    const issue = buildProvableIssue(spfNotFound(), dmarcNotFound());
    expect(issue).toContain('No SPF record found');
    expect(issue).toContain('No DMARC record found');
  });

  test('is empty when both SPF and DMARC are clean', () => {
    expect(buildProvableIssue(spfFound(3), dmarcFound('reject'))).toBe('');
  });

  test('never reflects a DKIM problem — the function only ever sees spf/dmarc', () => {
    // buildProvableIssue's signature itself excludes dkim, so there's no
    // dkim-shaped input that could leak into the result either way; this
    // just documents that a clean spf/dmarc pair stays empty regardless.
    expect(buildProvableIssue(spfFound(3), dmarcFound('reject'))).toBe('');
  });
});

describe('detectDmarcVendor', () => {
  test.each([
    ['mailto:rua@dmarcian.com', 'Dmarcian'],
    ['mailto:reports@easydmarc.com', 'EasyDMARC'],
    ['mailto:x@vali.email', 'Valimail'],
    ['mailto:x@valimail.com', 'Valimail'],
    ['mailto:dmarc_agg@rua.proofpoint.com', 'Proofpoint'],
    ['mailto:x@dmarcanalyzer.com', 'DMARC Analyzer'],
    ['mailto:x@dmarcdigests.com', 'DMARC Digests'],
    ['mailto:x@rua.agari.com', 'Agari'],
    ['mailto:x@redsift.com', 'Red Sift (OnDMARC)'],
    ['mailto:x@ondmarc.com', 'Red Sift (OnDMARC)'],
    ['mailto:x@powerdmarc.com', 'PowerDMARC']
  ])('%s is detected as %s', (rua, vendor) => {
    expect(detectDmarcVendor(rua)).toBe(vendor);
  });

  test('Cloudflare\'s free dmarc-reports address is NOT detected as a vendor', () => {
    expect(detectDmarcVendor('mailto:abc123@dmarc-reports.cloudflare.net')).toBe('');
  });

  test('a domain\'s own mailbox is not a vendor', () => {
    expect(detectDmarcVendor('mailto:dmarc@example.com')).toBe('');
  });

  test('empty/missing rua has no vendor', () => {
    expect(detectDmarcVendor('')).toBe('');
    expect(detectDmarcVendor(undefined)).toBe('');
  });

  test('multiple comma-separated addresses: a vendor anywhere in the list is found', () => {
    expect(detectDmarcVendor('mailto:dmarc@example.com,mailto:rua@dmarcian.com')).toBe('Dmarcian');
  });

  test('a size limit suffix ("!10m") on the address does not break detection', () => {
    expect(detectDmarcVendor('mailto:rua@dmarcian.com!10m')).toBe('Dmarcian');
  });

  test('a vendor match requires the exact brand name, not just a substring', () => {
    // "notdmarcian.com"'s brand label is "notdmarcian", not "dmarcian" —
    // containing "dmarcian.com" as a substring doesn't make it a match.
    expect(detectDmarcVendor('mailto:x@notdmarcian.com')).toBe('');
  });

  test('a vendor is detected under a different TLD than its usual one', () => {
    expect(detectDmarcVendor('mailto:rua@rua.easydmarc.us')).toBe('EasyDMARC');
  });
});

describe('computeSkipReason', () => {
  test('a failed check is always "error", regardless of the other fields', () => {
    expect(computeSkipReason({ error: true, dmarcVendor: 'Dmarcian', provableIssue: 'No DMARC record found' })).toBe('error');
    expect(computeSkipReason({ error: true, dmarcVendor: '', provableIssue: '' })).toBe('error');
  });

  test('a detected vendor is "vendor", even when there is also a provable issue', () => {
    expect(computeSkipReason({ error: false, dmarcVendor: 'Agari', provableIssue: 'DMARC policy is p=none (monitoring only, not enforcing)' })).toBe('vendor');
  });

  test('no vendor and no provable issue is "no issue"', () => {
    expect(computeSkipReason({ error: false, dmarcVendor: '', provableIssue: '' })).toBe('no issue');
  });

  test('no vendor but a real provable issue has no skip reason (it\'s a prospect)', () => {
    expect(computeSkipReason({ error: false, dmarcVendor: '', provableIssue: 'No SPF record found' })).toBe('');
  });
});

describe('buildReportLink', () => {
  test('builds the public report URL for a domain', () => {
    expect(buildReportLink('partakefoods.com')).toBe('https://trueseal.help/report/partakefoods.com');
  });
});
