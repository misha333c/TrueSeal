const request = require('supertest');

// POST /lead doesn't touch DNS at all, so the real `dns` module is left
// alone here — only global.fetch (the Supabase REST call) needs mocking.
// Fresh module registry per test (see beforeEach), same pattern as
// cache.test.js, so the rate limiter's counter starts clean each time and
// different tests can reuse the same env/fixtures without interfering.

let app;

function validPayload(overrides = {}) {
  return {
    name: 'Jane Merchant',
    email: 'jane@partakefoods.com',
    store_url: 'partakefoods.com',
    message: 'Please help us fix this.',
    domain: 'partakefoods.com',
    ...overrides
  };
}

beforeEach(() => {
  jest.resetModules();
  process.env.SUPABASE_URL = 'https://example.supabase.co';
  process.env.SUPABASE_ANON_KEY = 'test-anon-key';
  global.fetch = jest.fn().mockResolvedValue({ ok: true, status: 201, text: async () => '' });
  app = require('../server');
});

afterEach(() => {
  delete global.fetch;
});

describe('POST /lead', () => {
  test('a valid submission is inserted and returns success', async () => {
    const res = await request(app).post('/lead').send(validPayload());

    expect(res.status).toBe(201);
    expect(res.body).toEqual({ success: true });

    expect(global.fetch).toHaveBeenCalledTimes(1);
    const [url, options] = global.fetch.mock.calls[0];
    expect(url).toBe('https://example.supabase.co/rest/v1/leads');
    expect(options.method).toBe('POST');
    expect(options.headers.apikey).toBe('test-anon-key');
    expect(options.headers.Authorization).toBe('Bearer test-anon-key');

    const body = JSON.parse(options.body);
    expect(body).toEqual([{
      name: 'Jane Merchant',
      email: 'jane@partakefoods.com',
      store_url: 'partakefoods.com',
      message: 'Please help us fix this.',
      domain: 'partakefoods.com'
    }]);
  });

  test('an empty optional message is sent as null rather than an empty string', async () => {
    const res = await request(app).post('/lead').send(validPayload({ message: '' }));
    expect(res.status).toBe(201);

    const [, options] = global.fetch.mock.calls[0];
    const body = JSON.parse(options.body);
    expect(body[0].message).toBeNull();
  });

  test('an invalid email is rejected with 400 and never reaches Supabase', async () => {
    const res = await request(app).post('/lead').send(validPayload({ email: 'not-an-email' }));

    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/valid email/i);
    expect(global.fetch).not.toHaveBeenCalled();
  });

  test('a missing name is rejected with 400', async () => {
    const res = await request(app).post('/lead').send(validPayload({ name: '' }));
    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/name/i);
    expect(global.fetch).not.toHaveBeenCalled();
  });

  test('a missing store_url is rejected with 400', async () => {
    const res = await request(app).post('/lead').send(validPayload({ store_url: '' }));
    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/store url/i);
    expect(global.fetch).not.toHaveBeenCalled();
  });

  test('a missing domain is rejected with 400', async () => {
    const res = await request(app).post('/lead').send(validPayload({ domain: '' }));
    expect(res.status).toBe(400);
    expect(global.fetch).not.toHaveBeenCalled();
  });

  test('an overly long message is rejected with 400', async () => {
    const res = await request(app).post('/lead').send(validPayload({ message: 'x'.repeat(2001) }));
    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/too long/i);
    expect(global.fetch).not.toHaveBeenCalled();
  });

  test('a filled-in honeypot field is rejected with 400 and never reaches Supabase', async () => {
    const res = await request(app).post('/lead').send(validPayload({ company: 'Acme Spam Co' }));

    expect(res.status).toBe(400);
    expect(res.body.error).toBe('Invalid submission.');
    expect(global.fetch).not.toHaveBeenCalled();
  });

  test('a blank (whitespace-only) honeypot field is treated as empty and does not block a real submission', async () => {
    const res = await request(app).post('/lead').send(validPayload({ company: '   ' }));
    expect(res.status).toBe(201);
  });

  test('a Supabase insert failure is reported as a 502, not a crash', async () => {
    global.fetch.mockResolvedValue({ ok: false, status: 500, text: async () => 'db error' });

    const res = await request(app).post('/lead').send(validPayload());
    expect(res.status).toBe(502);
    expect(res.body.error).toMatch(/couldn't save/i);
  });

  test('a network-level failure calling Supabase is also reported as a 502, not a crash', async () => {
    global.fetch.mockRejectedValue(new Error('network down'));

    const res = await request(app).post('/lead').send(validPayload());
    expect(res.status).toBe(502);
  });

  test('more than 5 submissions in the rate-limit window are rejected with 429', async () => {
    let last;
    for (let i = 0; i < 6; i++) {
      last = await request(app).post('/lead').send(validPayload());
    }
    expect(last.status).toBe(429);
    expect(last.body.error).toMatch(/too many/i);
  });
});
