const crypto = require('crypto');

jest.mock('dns', () => ({
  promises: {
    resolveTxt: jest.fn(),
    resolveNs: jest.fn()
  }
}));

const dns = require('dns').promises;
const lib = require('../lib');

function realRsaKeyBase64(bits = 2048) {
  const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: bits });
  return publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
}

function notFoundError() {
  return Object.assign(new Error('queryTxt ENOTFOUND'), { code: 'ENOTFOUND' });
}

beforeEach(() => {
  dns.resolveTxt.mockReset();
  dns.resolveNs.mockReset();
});

describe('checkSpf', () => {
  test('a single v=spf1 record is found with the correct lookup count', async () => {
    dns.resolveTxt.mockImplementation(async (name) => {
      if (name === 'lookup-test.com') return [['v=spf1 include:_spf.lookup-test.com ~all']];
      if (name === '_spf.lookup-test.com') return [['v=spf1 -all']];
      throw notFoundError();
    });

    const result = await lib.checkSpf('lookup-test.com');
    expect(result.found).toBe(true);
    expect(result.lookupCount).toBe(1);
  });

  test('two v=spf1 records are reported as multiple_records', async () => {
    dns.resolveTxt.mockResolvedValue([['v=spf1 ~all'], ['v=spf1 -all']]);

    const result = await lib.checkSpf('multi.com');
    expect(result.status).toBe('multiple_records');
    expect(result.found).toBe(false);
  });

  test('no matching TXT record returns found: false', async () => {
    dns.resolveTxt.mockResolvedValue([['some unrelated record']]);

    const result = await lib.checkSpf('none.com');
    expect(result.found).toBe(false);
  });

  test('a DNS error returns found: false without throwing', async () => {
    dns.resolveTxt.mockRejectedValue(notFoundError());

    await expect(lib.checkSpf('missing.com')).resolves.toEqual(
      expect.objectContaining({ found: false })
    );
  });

  test('an ip6-only record (no ip4) is found with a lookupCount of 0', async () => {
    dns.resolveTxt.mockResolvedValue([['v=spf1 ip6:2001:db8::/32 -all']]);

    const result = await lib.checkSpf('ip6-only.com');
    expect(result.found).toBe(true);
    expect(result.lookupCount).toBe(0);
  });

  test('ip6: mechanisms are not counted as lookups alongside ones that are', async () => {
    dns.resolveTxt.mockResolvedValue([['v=spf1 ip4:1.2.3.4 ip6:2001:db8::/32 a -all']]);

    const result = await lib.checkSpf('mixed-ip.com');
    expect(result.found).toBe(true);
    // Only "a" costs a lookup; ip4:/ip6: are free per RFC 7208.
    expect(result.lookupCount).toBe(1);
  });

  test('macro syntax (%{i}, %{d}) in an exists: mechanism is counted once and does not throw', async () => {
    dns.resolveTxt.mockResolvedValue([['v=spf1 exists:%{i}._spf.macro-test.com -all']]);

    const result = await lib.checkSpf('macro-test.com');
    expect(result.found).toBe(true);
    expect(result.lookupCount).toBe(1);
  });

  test('macro syntax in an include: target does not crash the recursive lookup, even though the target is unresolvable', async () => {
    dns.resolveTxt.mockImplementation(async (name) => {
      if (name === 'macro-include.com') return [['v=spf1 include:%{d}._spf.macro-include.com -all']];
      // The macro-laden target is never a real resolvable name.
      throw notFoundError();
    });

    const result = await lib.checkSpf('macro-include.com');
    expect(result.found).toBe(true);
    // The include: itself counts as 1; its unresolvable target contributes no more.
    expect(result.lookupCount).toBe(1);
  });

  test('an over-limit record ranks includes by cost and calls out the one to remove', async () => {
    // Five vendor includes, each with its own nested a/mx/ptr mechanisms, so
    // the real recursive resolver (fetchSpfRecordForCounting + countSpfLookups)
    // does all the work — nothing here is precomputed. Costs work out to
    // vendor-a=4, vendor-b=3, vendor-c=2, vendor-d=2, vendor-e=1 => 12 total.
    dns.resolveTxt.mockImplementation(async (name) => {
      const records = {
        'overlimit-test.com':
          'v=spf1 include:vendor-a.overlimit-test.com include:vendor-b.overlimit-test.com ' +
          'include:vendor-c.overlimit-test.com include:vendor-d.overlimit-test.com ' +
          'include:vendor-e.overlimit-test.com ~all',
        'vendor-a.overlimit-test.com': 'v=spf1 a mx ptr -all',
        'vendor-b.overlimit-test.com': 'v=spf1 a mx -all',
        'vendor-c.overlimit-test.com': 'v=spf1 a -all',
        'vendor-d.overlimit-test.com': 'v=spf1 mx -all',
        'vendor-e.overlimit-test.com': 'v=spf1 -all'
      };
      if (records[name]) return [[records[name]]];
      throw notFoundError();
    });

    // Real DNS-backed checkSpf, not a hand-built fixture.
    const spf = await lib.checkSpf('overlimit-test.com');
    expect(spf.lookupCount).toBe(12);
    expect(spf.includeCosts).toEqual([
      { target: 'vendor-a.overlimit-test.com', count: 4 },
      { target: 'vendor-b.overlimit-test.com', count: 3 },
      { target: 'vendor-c.overlimit-test.com', count: 2 },
      { target: 'vendor-d.overlimit-test.com', count: 2 },
      { target: 'vendor-e.overlimit-test.com', count: 1 }
    ]);

    // Real recommendation code, fed the real checkSpf output.
    const dkim = { found: false, status: 'not_found', selector: null, record: null, tags: {} };
    const dmarc = { found: false, record: null, policy: null, tags: {} };
    const { recommendations } = lib.buildScoreAndAdvice(spf, dkim, dmarc);
    const spfRec = recommendations.find(r => r.issue.includes('DNS lookups to evaluate'));

    // eslint-disable-next-line no-console
    console.log('\nSPF over-limit recommendation:\nissue:', spfRec.issue, '\nfix:  ', spfRec.fix, '\n');

    // 12 total, passing requires <=9, so 3 need to come off.
    expect(spfRec.fix).toContain("You're 3 lookups over the limit.");
    // The single highest-cost include (4) covers the 3-lookup overage on its own.
    expect(spfRec.fix).toContain(
      'include:vendor-a.overlimit-test.com alone accounts for 4 lookups — if unused, removing it would bring you under the limit.'
    );
    expect(spfRec.fix).toContain(
      'Ranked by lookup cost, highest first: include:vendor-a.overlimit-test.com (4 lookups), ' +
      'include:vendor-b.overlimit-test.com (3 lookups), include:vendor-c.overlimit-test.com (2 lookups), ' +
      'include:vendor-d.overlimit-test.com (2 lookups), include:vendor-e.overlimit-test.com (1 lookup).'
    );
  });
});

describe('checkDkim', () => {
  test('a common selector with a real public key is found with the correct keyStrength', async () => {
    const base64 = realRsaKeyBase64(2048);
    dns.resolveTxt.mockImplementation(async (name) => {
      if (name === 'google._domainkey.example.com') {
        return [[`v=DKIM1; k=rsa; p=${base64}`]];
      }
      throw notFoundError();
    });

    const result = await lib.checkDkim('example.com');
    expect(result.found).toBe(true);
    expect(result.selector).toBe('google');
    expect(result.keyStrength).toEqual({ type: 'rsa', bits: 2048 });
  });

  test('an empty p= tag is reported as revoked', async () => {
    dns.resolveTxt.mockImplementation(async (name) => {
      if (name === 'google._domainkey.revoked.com') {
        return [['v=DKIM1; p=']];
      }
      throw notFoundError();
    });

    const result = await lib.checkDkim('revoked.com');
    expect(result.found).toBe(false);
    expect(result.status).toBe('revoked');
    expect(result.selector).toBe('google');
  });

  test('when every selector fails, status is not_found', async () => {
    dns.resolveTxt.mockRejectedValue(notFoundError());

    const result = await lib.checkDkim('nothing.com');
    expect(result.found).toBe(false);
    expect(result.status).toBe('not_found');
  });

  test('a custom selector that resolves wins over every common selector', async () => {
    const base64 = realRsaKeyBase64(2048);
    dns.resolveTxt.mockImplementation(async (name) => {
      if (name === 'custom1._domainkey.custom.com') {
        return [[`v=DKIM1; k=rsa; p=${base64}`]];
      }
      throw notFoundError();
    });

    const result = await lib.checkDkim('custom.com', 'custom1');
    expect(result.found).toBe(true);
    expect(result.selector).toBe('custom1');
  });

  // All selectors are probed in parallel now (not one-by-one), so there's
  // no network-call-count signal left to prove priority with — instead,
  // this makes multiple selectors resolve at once and checks that the
  // *result* priority rules still hold.
  describe('parallel probing', () => {
    test('probes every selector concurrently rather than one at a time', async () => {
      let inFlight = 0;
      let maxInFlight = 0;
      dns.resolveTxt.mockImplementation(async (name) => {
        inFlight++;
        maxInFlight = Math.max(maxInFlight, inFlight);
        // Yield to let the other concurrent calls start before resolving,
        // so this only passes if they were actually fired in parallel.
        await new Promise(resolve => setImmediate(resolve));
        inFlight--;
        throw notFoundError();
      });

      await lib.checkDkim('concurrency-test.com');
      expect(maxInFlight).toBeGreaterThan(1);
    });

    test('a found custom selector wins even when a common selector also resolves', async () => {
      const base64 = realRsaKeyBase64(2048);
      dns.resolveTxt.mockImplementation(async (name) => {
        if (name === 'custom1._domainkey.priority-test.com') {
          return [[`v=DKIM1; k=rsa; p=${base64}`]];
        }
        // "google" is checked after the custom selector and would also be
        // a valid match — the custom selector must still win.
        if (name === 'google._domainkey.priority-test.com') {
          return [['v=DKIM1; k=rsa; p=unusedkeyvalue']];
        }
        throw notFoundError();
      });

      const result = await lib.checkDkim('priority-test.com', 'custom1');
      expect(result.found).toBe(true);
      expect(result.selector).toBe('custom1');
    });

    test('when no custom selector matches, the first common selector in list order still wins among several matches', async () => {
      const base64 = realRsaKeyBase64(2048);
      dns.resolveTxt.mockImplementation(async (name) => {
        // "google" and "mail" both resolve; "google" comes first in
        // COMMON_DKIM_SELECTORS, so it should be the one reported.
        if (name === 'google._domainkey.multi-match.com') {
          return [[`v=DKIM1; k=rsa; p=${base64}`]];
        }
        if (name === 'mail._domainkey.multi-match.com') {
          return [['v=DKIM1; k=rsa; p=anotherkeyvalue']];
        }
        throw notFoundError();
      });

      const result = await lib.checkDkim('multi-match.com');
      expect(result.found).toBe(true);
      expect(result.selector).toBe('google');
    });
  });

  describe('Klaviyo selectors', () => {
    test.each([
      'kl', 'kl1', 'kl2', 'km1', 'km2', 'km3', 'km4', 'kt1', 'kt2', 'ks1', 'ks2'
    ])('%s is probed as a common selector', async (selector) => {
      dns.resolveTxt.mockRejectedValue(notFoundError());

      await lib.checkDkim('klaviyo-selectors-test.com');
      expect(dns.resolveTxt).toHaveBeenCalledWith(
        `${selector}._domainkey.klaviyo-selectors-test.com`
      );
    });

    test('a Klaviyo selector with a real record is found', async () => {
      const base64 = realRsaKeyBase64(2048);
      dns.resolveTxt.mockImplementation(async (name) => {
        if (name === 'km1._domainkey.klaviyo-customer.com') {
          return [[`v=DKIM1; k=rsa; p=${base64}`]];
        }
        throw notFoundError();
      });

      const result = await lib.checkDkim('klaviyo-customer.com');
      expect(result.found).toBe(true);
      expect(result.selector).toBe('km1');
      expect(result.keyStrength).toEqual({ type: 'rsa', bits: 2048 });
    });
  });

  describe('CNAME-based DKIM records', () => {
    // Klaviyo (and similar ESPs) publish the DKIM selector as a CNAME
    // pointing at their own hosted TXT record, e.g.
    //   kl1._domainkey.store.com.  CNAME  7si4z2k...dkim2.klaviyomail.com.
    //   7si4z2k...dkim2.klaviyomail.com.  TXT  "v=DKIM1; k=rsa; p=..."
    // CNAME chasing happens in the recursive resolver, not in application
    // code — a TXT query for the aliased name comes back with the final
    // record already resolved, which is exactly what this mock returns.
    // This confirms checkDkimSelector correctly parses that record rather
    // than needing (or breaking on) any CNAME-specific handling.
    test('a selector that is a CNAME to a hosted TXT record is detected and parsed', async () => {
      const base64 = realRsaKeyBase64(2048);
      dns.resolveTxt.mockImplementation(async (name) => {
        if (name === 'kl2._domainkey.klaviyo-cname-test.com') {
          return [[`v=DKIM1; k=rsa; p=${base64}`]];
        }
        throw notFoundError();
      });

      const result = await lib.checkDkim('klaviyo-cname-test.com');
      expect(result.found).toBe(true);
      expect(result.status).toBe('found');
      expect(result.selector).toBe('kl2');
      expect(result.keyStrength).toEqual({ type: 'rsa', bits: 2048 });
    });

    test('a custom selector that is a CNAME to a hosted TXT record is detected directly', async () => {
      const base64 = realRsaKeyBase64(2048);
      dns.resolveTxt.mockImplementation(async (name) => {
        if (name === 'storecustomdkim1._domainkey.cname-custom-test.com') {
          return [[`v=DKIM1; k=rsa; p=${base64}`]];
        }
        throw notFoundError();
      });

      const result = await lib.checkDkim('cname-custom-test.com', 'storecustomdkim1');
      expect(result.found).toBe(true);
      expect(result.selector).toBe('storecustomdkim1');
      expect(result.keyStrength).toEqual({ type: 'rsa', bits: 2048 });
    });
  });
});

describe('checkDmarc', () => {
  test('a valid record with adkim=s;aspf=r resolves the correct policy and alignment', async () => {
    dns.resolveTxt.mockResolvedValue([['v=DMARC1; p=reject; adkim=s; aspf=r; rua=mailto:a@b.com']]);

    const result = await lib.checkDmarc('aligned.com');
    expect(result.found).toBe(true);
    expect(result.policy).toBe('reject');
    expect(result.alignment).toEqual({ dkim: 'strict', spf: 'relaxed' });
  });

  test('no matching record returns found: false', async () => {
    dns.resolveTxt.mockResolvedValue([['unrelated']]);

    const result = await lib.checkDmarc('none.com');
    expect(result.found).toBe(false);
  });

  test('a DNS error returns found: false without throwing', async () => {
    dns.resolveTxt.mockRejectedValue(notFoundError());

    await expect(lib.checkDmarc('missing.com')).resolves.toEqual(
      expect.objectContaining({ found: false })
    );
  });
});

describe('checkMtaSts / checkTlsRpt / checkBimi', () => {
  test('checkMtaSts finds a matching v=STSv1 record', async () => {
    dns.resolveTxt.mockResolvedValue([['v=STSv1; id=123']]);

    const result = await lib.checkMtaSts('sts.com');
    expect(result).toEqual({ found: true, record: 'v=STSv1; id=123' });
  });

  test('checkMtaSts reports found: false when there is no match', async () => {
    dns.resolveTxt.mockResolvedValue([['unrelated']]);
    expect(await lib.checkMtaSts('none.com')).toEqual({ found: false, record: null });
  });

  test('checkMtaSts reports found: false on a DNS error', async () => {
    dns.resolveTxt.mockRejectedValue(notFoundError());
    expect(await lib.checkMtaSts('missing.com')).toEqual({ found: false, record: null });
  });

  test('checkTlsRpt finds a matching v=TLSRPTv1 record', async () => {
    dns.resolveTxt.mockResolvedValue([['v=TLSRPTv1; rua=mailto:a@b.com']]);

    const result = await lib.checkTlsRpt('tlsrpt.com');
    expect(result).toEqual({ found: true, record: 'v=TLSRPTv1; rua=mailto:a@b.com' });
  });

  test('checkTlsRpt reports found: false when there is no match', async () => {
    dns.resolveTxt.mockResolvedValue([['unrelated']]);
    expect(await lib.checkTlsRpt('none.com')).toEqual({ found: false, record: null });
  });

  test('checkTlsRpt reports found: false on a DNS error', async () => {
    dns.resolveTxt.mockRejectedValue(notFoundError());
    expect(await lib.checkTlsRpt('missing.com')).toEqual({ found: false, record: null });
  });

  test('checkBimi finds a matching v=BIMI1 record', async () => {
    dns.resolveTxt.mockResolvedValue([['v=BIMI1; l=https://example.com/logo.svg']]);

    const result = await lib.checkBimi('bimi.com');
    expect(result).toEqual({ found: true, record: 'v=BIMI1; l=https://example.com/logo.svg' });
  });

  test('checkBimi reports found: false when there is no match', async () => {
    dns.resolveTxt.mockResolvedValue([['unrelated']]);
    expect(await lib.checkBimi('none.com')).toEqual({ found: false, record: null });
  });

  test('checkBimi reports found: false on a DNS error', async () => {
    dns.resolveTxt.mockRejectedValue(notFoundError());
    expect(await lib.checkBimi('missing.com')).toEqual({ found: false, record: null });
  });
});

describe('checkDnssec', () => {
  const originalFetch = global.fetch;

  afterEach(() => {
    global.fetch = originalFetch;
  });

  test('a DNSKEY answer (type 48) reports found: true', async () => {
    global.fetch = jest.fn().mockResolvedValue({
      json: async () => ({ Status: 0, Answer: [{ type: 48, data: 'abc' }] })
    });

    expect(await lib.checkDnssec('signed.com')).toEqual({ found: true });
  });

  test('a successful response with no Answer entries reports found: false', async () => {
    global.fetch = jest.fn().mockResolvedValue({
      json: async () => ({ Status: 0, Answer: [] })
    });

    expect(await lib.checkDnssec('unsigned.com')).toEqual({ found: false });
  });

  test('a failed/rejected fetch reports found: false, checkFailed: true, without throwing', async () => {
    global.fetch = jest.fn().mockRejectedValue(new Error('network error'));

    await expect(lib.checkDnssec('offline.com')).resolves.toEqual({ found: false, checkFailed: true });
  });

  test('a response whose body fails to parse as JSON also reports checkFailed: true', async () => {
    global.fetch = jest.fn().mockResolvedValue({
      json: async () => { throw new Error('invalid JSON'); }
    });

    await expect(lib.checkDnssec('bad-response.com')).resolves.toEqual({ found: false, checkFailed: true });
  });
});

describe('checkDomainStatus', () => {
  test('a successful NS lookup reports exists', async () => {
    dns.resolveNs.mockResolvedValue(['ns1.example.com']);

    expect(await lib.checkDomainStatus('exists.com')).toBe('exists');
  });

  test('ENOTFOUND (NXDOMAIN) reports nonexistent', async () => {
    dns.resolveNs.mockRejectedValue(notFoundError());

    expect(await lib.checkDomainStatus('nowhere12345.com')).toBe('nonexistent');
  });

  test('ENODATA (name exists, no NS records) reports exists rather than an error', async () => {
    dns.resolveNs.mockRejectedValue(Object.assign(new Error('queryNs ENODATA'), { code: 'ENODATA' }));

    expect(await lib.checkDomainStatus('no-ns-records.com')).toBe('exists');
  });

  test.each(['ETIMEOUT', 'ECONNREFUSED', 'ESERVFAIL', 'EREFUSED'])(
    '%s (a transient resolver failure) reports error, not nonexistent or exists',
    async (code) => {
      dns.resolveNs.mockRejectedValue(Object.assign(new Error(`queryNs ${code}`), { code }));

      expect(await lib.checkDomainStatus('timeout.com')).toBe('error');
    }
  );
});

// A domain that exists (NS lookup succeeds) but has published absolutely no
// SPF/DKIM/DMARC/extra records at all — every TXT query below comes back
// ENODATA (the name exists, just no records of that type), which is
// realistic for a bare domain rather than ENOTFOUND. This exercises the
// full aggregate flow the /check route runs, confirming a clean, valid
// zero-score result rather than an error or malformed shape.
describe('a domain that exists but has zero SPF/DKIM/DMARC/extra records', () => {
  function noDataError() {
    return Object.assign(new Error('queryTxt ENODATA'), { code: 'ENODATA' });
  }

  test('checkDomainStatus, checkSpf, checkDkim, checkDmarc, and the extras checks all resolve cleanly, and buildScoreAndAdvice produces a valid 0-score result', async () => {
    dns.resolveNs.mockResolvedValue(['ns1.bare-domain.com']);
    dns.resolveTxt.mockRejectedValue(noDataError());
    const originalFetch = global.fetch;
    global.fetch = jest.fn().mockResolvedValue({ json: async () => ({ Status: 2, Answer: [] }) });

    const domain = 'bare-domain.com';
    const status = await lib.checkDomainStatus(domain);
    expect(status).toBe('exists');

    const [spf, dkim, dmarc, mtaSts, tlsRpt, dnssec, bimi] = await Promise.all([
      lib.checkSpf(domain),
      lib.checkDkim(domain),
      lib.checkDmarc(domain),
      lib.checkMtaSts(domain),
      lib.checkTlsRpt(domain),
      lib.checkDnssec(domain),
      lib.checkBimi(domain)
    ]);

    expect(spf).toEqual({ found: false, status: 'not_found', record: null, records: [], tags: {}, lookupCount: 0 });
    expect(dkim).toEqual({ found: false, status: 'not_found', selector: null, record: null, tags: {} });
    expect(dmarc).toEqual({ found: false, record: null, policy: null, tags: {} });
    expect(mtaSts).toEqual({ found: false, record: null });
    expect(tlsRpt).toEqual({ found: false, record: null });
    expect(bimi).toEqual({ found: false, record: null });
    expect(dnssec.found).toBe(false);

    const { score, recommendations } = lib.buildScoreAndAdvice(spf, dkim, dmarc);
    expect(score).toBe(0);
    expect(recommendations).toHaveLength(3);
    expect(recommendations.some(r => r.issue.includes('No SPF record was found'))).toBe(true);
    expect(recommendations.some(r => r.issue.includes('No DKIM record was found'))).toBe(true);
    expect(recommendations.some(r => r.issue.includes('No DMARC record was found'))).toBe(true);

    global.fetch = originalFetch;
  });
});
