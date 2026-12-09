const { buildReportFindings } = require('../report-findings');

// Minimal fixtures matching the real shapes checkSpf/checkDkim/checkDmarc
// return (mirrors the style used in scoring.test.js).
function spfFound() {
  return { found: true, status: 'found', record: 'v=spf1 ~all', records: ['v=spf1 ~all'], tags: {}, lookupCount: 1 };
}
function spfNotFound() {
  return { found: false, status: 'not_found', record: null, records: [], tags: {}, lookupCount: 0 };
}
function spfMultiple() {
  return { found: false, status: 'multiple_records', record: null, records: ['v=spf1 ~all', 'v=spf1 -all'], tags: {}, lookupCount: 0 };
}

function dkimFound(selector = 'google') {
  return { found: true, status: 'found', selector, record: 'v=DKIM1; k=rsa; p=abc', tags: { k: 'rsa' }, keyStrength: { type: 'rsa', bits: 2048 } };
}
function dkimRevoked(selector = 'google') {
  return { found: false, status: 'revoked', selector, record: 'v=DKIM1; p=', tags: {} };
}
function dkimNotFound() {
  return { found: false, status: 'not_found', selector: null, record: null, tags: {} };
}

function dmarcFound(policy, tags = {}) {
  return { found: true, record: `v=DMARC1; p=${policy}`, policy, tags, alignment: { spf: 'relaxed', dkim: 'relaxed' } };
}
function dmarcNotFound() {
  return { found: false, record: null, policy: null, tags: {} };
}

describe('buildReportFindings', () => {
  test('all three passing returns no bullets and a "good shape" line', () => {
    const result = buildReportFindings(spfFound(), dkimFound(), dmarcFound('reject', { rua: 'mailto:a@b.com' }));
    expect(result.bullets).toEqual([]);
    expect(result.allGood).toBe(true);
    expect(result.goodText).toMatch(/good shape/i);
  });

  test('SPF not found produces a "fail" SPF bullet', () => {
    const result = buildReportFindings(spfNotFound(), dkimFound(), dmarcFound('reject'));
    expect(result.allGood).toBe(false);
    const spfBullet = result.bullets.find(b => b.key === 'spf');
    expect(spfBullet).toBeDefined();
    expect(spfBullet.severity).toBe('fail');
    expect(spfBullet.text).toMatch(/can't reliably verify/i);
  });

  test('multiple SPF records also produces the SPF bullet (missing OR invalid)', () => {
    const result = buildReportFindings(spfMultiple(), dkimFound(), dmarcFound('reject'));
    const spfBullet = result.bullets.find(b => b.key === 'spf');
    expect(spfBullet).toBeDefined();
    expect(spfBullet.severity).toBe('fail');
  });

  test('a passing SPF record produces no SPF bullet', () => {
    const result = buildReportFindings(spfFound(), dkimFound(), dmarcFound('reject'));
    expect(result.bullets.find(b => b.key === 'spf')).toBeUndefined();
  });

  test('DMARC not found produces a "fail" DMARC bullet', () => {
    const result = buildReportFindings(spfFound(), dkimFound(), dmarcNotFound());
    const dmarcBullet = result.bullets.find(b => b.key === 'dmarc');
    expect(dmarcBullet).toBeDefined();
    expect(dmarcBullet.severity).toBe('fail');
    expect(dmarcBullet.text).toMatch(/Gmail and Yahoo/i);
  });

  test('DMARC p=none produces a "warn" (not "fail") DMARC bullet', () => {
    const result = buildReportFindings(spfFound(), dkimFound(), dmarcFound('none'));
    const dmarcBullet = result.bullets.find(b => b.key === 'dmarc');
    expect(dmarcBullet).toBeDefined();
    expect(dmarcBullet.severity).toBe('warn');
  });

  test('DMARC p=reject produces no DMARC bullet', () => {
    const result = buildReportFindings(spfFound(), dkimFound(), dmarcFound('reject'));
    expect(result.bullets.find(b => b.key === 'dmarc')).toBeUndefined();
  });

  test('DMARC p=quarantine produces no DMARC bullet', () => {
    const result = buildReportFindings(spfFound(), dkimFound(), dmarcFound('quarantine'));
    expect(result.bullets.find(b => b.key === 'dmarc')).toBeUndefined();
  });

  test('DKIM not found produces an "unconfirmed" bullet with a confirm link, never calling it broken', () => {
    const result = buildReportFindings(spfFound(), dkimNotFound(), dmarcFound('reject'));
    const dkimBullet = result.bullets.find(b => b.key === 'dkim');
    expect(dkimBullet).toBeDefined();
    expect(dkimBullet.severity).toBe('warn');
    expect(dkimBullet.confirmLink).toBe(true);
    expect(dkimBullet.text.toLowerCase()).not.toContain('broken');
  });

  test('a revoked DKIM key does not trigger the "not found" bullet', () => {
    const result = buildReportFindings(spfFound(), dkimRevoked(), dmarcFound('reject'));
    expect(result.bullets.find(b => b.key === 'dkim')).toBeUndefined();
  });

  test('a found DKIM record produces no DKIM bullet', () => {
    const result = buildReportFindings(spfFound(), dkimFound(), dmarcFound('reject'));
    expect(result.bullets.find(b => b.key === 'dkim')).toBeUndefined();
  });

  test('every rule failing at once still returns at most 3 bullets, one per protocol', () => {
    const result = buildReportFindings(spfNotFound(), dkimNotFound(), dmarcNotFound());
    expect(result.allGood).toBe(false);
    expect(result.bullets).toHaveLength(3);
    expect(result.bullets.map(b => b.key).sort()).toEqual(['dkim', 'dmarc', 'spf']);
  });
});
