#!/usr/bin/env node
// Internal CLI batch scanner — NOT part of the website/server. Reads a
// list of domains/URLs, runs the same SPF/DKIM/DMARC checks the checker
// uses, and writes a CSV of what it found, meant for finding cold-outreach
// prospects (a domain with a real, provable email-auth gap and no DMARC
// vendor already in place).
//
// Usage: npm run scan -- <domains-file.txt>

const fs = require('fs');
const path = require('path');
const lib = require('../lib');
const {
  buildSpfIssue,
  buildDmarcIssue,
  buildProvableIssue,
  detectDmarcVendor,
  computeSkipReason,
  buildReportLink
} = require('./scan-helpers');

const CONCURRENCY_LIMIT = 5;

const CSV_COLUMNS = [
  'domain', 'score', 'spf_status', 'spf_issue', 'dmarc_policy', 'dmarc_rua',
  'dmarc_vendor', 'dkim_status', 'dkim_selector', 'provable_issue', 'skip_reason', 'report_link'
];

function usageAndExit() {
  console.error('Usage: npm run scan -- <domains-file.txt>');
  process.exit(1);
}

// Reads one domain/URL per line, normalizing each the same way /check
// does (so "https://www.example.com/" and "example.com" collapse to the
// same row), then drops blank lines and duplicates. A line that still
// isn't a usable domain after normalization is skipped too — there's
// nothing meaningful to scan it as — and noted on stderr so a typo in the
// input file isn't silently lost.
function readDomainsFile(filePath) {
  const raw = fs.readFileSync(filePath, 'utf8');
  const seen = new Set();
  const domains = [];

  raw.split(/\r?\n/).forEach((line) => {
    const trimmed = line.trim();
    if (!trimmed) return;

    const normalized = lib.toAsciiDomain(lib.normalizeDomainInput(trimmed));
    if (!normalized || normalized.length > 253 || !lib.isValidDomainFormat(normalized)) {
      console.error(`Skipping line that isn't a usable domain: "${trimmed}"`);
      return;
    }

    if (seen.has(normalized)) return;
    seen.add(normalized);
    domains.push(normalized);
  });

  return domains;
}

// Runs `fn` over `items` with at most `limit` in flight at once. Plain
// worker-pool implementation rather than a dependency — each worker just
// keeps pulling the next index off a shared counter until the list is
// exhausted, so results end up in the same order as `items` regardless of
// how fast any individual check resolves.
async function mapWithConcurrency(items, limit, fn) {
  const results = new Array(items.length);
  let nextIndex = 0;

  async function worker() {
    for (;;) {
      const i = nextIndex++;
      if (i >= items.length) return;
      results[i] = await fn(items[i], i);
    }
  }

  const workerCount = Math.min(limit, items.length);
  await Promise.all(Array.from({ length: workerCount }, worker));
  return results;
}

// A row for a domain that couldn't actually be checked (doesn't resolve,
// or a transient DNS failure) — every data column stays blank rather than
// guessing, and skip_reason records why.
function errorRow(domain) {
  const row = { domain, skip_reason: 'error', report_link: buildReportLink(domain) };
  CSV_COLUMNS.forEach((col) => {
    if (!(col in row)) row[col] = '';
  });
  return row;
}

async function scanDomain(domain) {
  try {
    const status = await lib.checkDomainStatus(domain);
    if (status === 'nonexistent' || status === 'error') {
      return errorRow(domain);
    }

    const [spf, dkim, dmarc] = await Promise.all([
      lib.checkSpf(domain),
      lib.checkDkim(domain),
      lib.checkDmarc(domain)
    ]);

    const { score } = lib.buildScoreAndAdvice(spf, dkim, dmarc);
    const rua = (dmarc.tags && dmarc.tags.rua) || '';
    const provableIssue = buildProvableIssue(spf, dmarc);
    const dmarcVendor = detectDmarcVendor(rua);
    const skipReason = computeSkipReason({ error: false, dmarcVendor, provableIssue });

    return {
      domain,
      score,
      spf_status: spf.status,
      spf_issue: buildSpfIssue(spf),
      dmarc_policy: dmarc.policy || '',
      dmarc_rua: rua,
      dmarc_vendor: dmarcVendor,
      dkim_status: dkim.status,
      dkim_selector: dkim.selector || '',
      provable_issue: provableIssue,
      skip_reason: skipReason,
      report_link: buildReportLink(domain)
    };
  } catch (err) {
    console.error(`Error scanning ${domain}: ${err.message || err}`);
    return errorRow(domain);
  }
}

function csvEscape(value) {
  const str = value === undefined || value === null ? '' : String(value);
  return /[",\n]/.test(str) ? `"${str.replace(/"/g, '""')}"` : str;
}

function toCsvLine(row) {
  return CSV_COLUMNS.map((col) => csvEscape(row[col])).join(',');
}

function todayStamp() {
  return new Date().toISOString().slice(0, 10); // YYYY-MM-DD
}

function printSummary(rows) {
  const prospects = rows.filter((r) => r.skip_reason === '').length;
  const skippedByReason = {};
  rows.forEach((r) => {
    if (r.skip_reason) skippedByReason[r.skip_reason] = (skippedByReason[r.skip_reason] || 0) + 1;
  });

  console.log('');
  console.log(`Total scanned: ${rows.length}`);
  console.log(`Prospects (provable issue, no skip reason): ${prospects}`);
  Object.keys(skippedByReason).sort().forEach((reason) => {
    console.log(`Skipped (${reason}): ${skippedByReason[reason]}`);
  });
}

async function main() {
  const inputPath = process.argv[2];
  if (!inputPath) usageAndExit();

  const domains = readDomainsFile(inputPath);
  if (domains.length === 0) {
    console.log('No domains to scan (file was empty, or every line was a duplicate/blank/unusable).');
    return;
  }

  console.log(`Scanning ${domains.length} domain(s) (concurrency ${CONCURRENCY_LIMIT})...`);
  const rows = await mapWithConcurrency(domains, CONCURRENCY_LIMIT, scanDomain);

  const outDir = path.join(__dirname, '..', 'scans');
  fs.mkdirSync(outDir, { recursive: true });
  const outPath = path.join(outDir, `scan-${todayStamp()}.csv`);

  const csv = [CSV_COLUMNS.join(','), ...rows.map(toCsvLine)].join('\n') + '\n';
  fs.writeFileSync(outPath, csv);

  printSummary(rows);
  console.log(`\nCSV written to ${outPath}`);
}

// Only auto-run when invoked directly (`node scripts/scan.js` / `npm run
// scan`) — mirrors server.js's require.main guard, so scan-helpers.js and
// this file's own exports stay importable from tests without kicking off
// real file reads/DNS lookups as a side effect of require().
if (require.main === module) {
  main().catch((err) => {
    console.error('Fatal error:', err);
    process.exit(1);
  });
}

module.exports = { readDomainsFile, mapWithConcurrency, scanDomain, csvEscape, toCsvLine, CSV_COLUMNS };
