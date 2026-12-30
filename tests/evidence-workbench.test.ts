import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { digestBytes, compareDigest, type HashAlgorithm } from '../evidenceHash';
import { evaluateMailRecords } from '../server/dnsIntel';

const base = { txt: [], dmarcRecords: [], mx: [], caa: [], apex: 'example.invalid', errors: [], resolverUsed: 'system' };
test('successful empty DNS responses distinguish non-observation from proof of no mail', () => {
    const m = evaluateMailRecords(base);
    assert.deepEqual(m.recordStates, { spf: 'not-observed', dmarc: 'not-observed', mx: 'not-observed', caa: 'not-observed' });
    assert.ok(m.findings.some(f => f.includes('does not prove mail delivery')));
});
test('DNS SERVFAIL, timeout and refused DoH become unknown, not missing records', () => {
    const m = evaluateMailRecords({ ...base, errors: ['TXT: ESERVFAIL', 'DMARC: ETIMEOUT', 'MX: EREFUSED', 'CAA: ETIMEOUT'] });
    assert.deepEqual(m.recordStates, { spf: 'unknown', dmarc: 'unknown', mx: 'unknown', caa: 'unknown' });
    assert.ok(m.findings.every(f => f.includes('no absence conclusion')));
    const d = evaluateMailRecords({ ...base, resolverUsed: 'doh', errors: ['DoH TXT: DNS response incomplete or failed', 'DoH MX: failed', 'DoH CAA: failed'] });
    assert.deepEqual(d.recordStates, m.recordStates);
});
test('multiple SPF and DMARC records are not silently collapsed into a valid policy', () => {
    const m = evaluateMailRecords({ ...base, txt: ['v=spf1 -all', 'v=spf1 +all'], dmarcRecords: ['v=DMARC1; p=none', 'v=DMARC1; p=reject'] });
    assert.equal(m.spf, null); assert.equal(m.dmarcPolicy, null);
    assert.ok(m.findings.some(f => f.includes('Multiple SPF')));
    assert.ok(m.findings.some(f => f.includes('Multiple DMARC')));
});
test('SPF redirect/include text not misidentified as all modifier; null MX explicitly recognised', () => {
    const m = evaluateMailRecords({ ...base, txt: ['v=spf1 include:mail+all.example.invalid -all'], dmarcRecords: ['v=DMARC1; p=reject'], mx: [{ exchange: '.', priority: 0 }] });
    assert.equal(m.dmarcPolicy, 'reject');
    assert.ok(m.findings.every(f => !f.includes('permits all')));
    assert.ok(m.findings.some(f => f.includes('null MX')));
});
test('local hash algorithms match independent built-in implementation, empty and non-ASCII data', async () => {
    for (const a of ['SHA-256', 'SHA-384', 'SHA-512'] as HashAlgorithm[]) for (const input of ['', 'abc', 'বাংলা']) {
        const buf = new TextEncoder().encode(input);
        const expected = createHash(a.toLowerCase().replace('-', '')).update(buf).digest('hex');
        const actual = await digestBytes(buf.buffer, a);
        assert.equal(actual, expected);
        assert.equal(compareDigest(actual, expected.toUpperCase()), 'match');
        assert.equal(compareDigest(actual, 'g'.repeat(actual.length)), 'invalid');
        assert.equal(compareDigest(actual, actual.slice(1)), 'invalid');
        assert.equal(compareDigest(actual, (actual[0] === '0' ? '1' : '0') + actual.slice(1)), 'mismatch');
    }
});
test('hash input and algorithm bounds enforced', async () => {
    await assert.rejects(digestBytes(new ArrayBuffer(20 * 1024 * 1024 + 1), 'SHA-256'), /20 MiB/);
    await assert.rejects(digestBytes(new ArrayBuffer(0), 'MD5' as HashAlgorithm), /Unsupported/);
});

import { printableEvidenceReport } from '../evidenceReport';
import { assessment } from './fixtures/assessment';
import type { ReconReport } from '../types';
test('offline report preserves CVE and coverage and escapes evidence; excludes private fields and AI', () => {
    const a = assessment();
    a.findings[0].evidence.push('<script>alert(1)</script>');
    const r = { engine: 'fixture', generatedAt: '2026-12-30T00:00:00Z', target: { finalUrl: 'https://example.invalid/?token=private-query' }, assessment: a, contacts: { emails: ['test@example.invalid'] }, workspaceReceipt: 'private-receipt' } as unknown as ReconReport;
    const html = printableEvidenceReport(r);
    assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.ok(!html.includes('<script>alert(1)</script>'));
    assert.ok(!html.includes('private-query') && !html.includes('private-receipt') && !html.includes('test@example.invalid'));
    assert.ok(html.includes('CVE-2026-12345'));
    assert.ok(html.includes('Coverage and gaps') && html.includes("default-src 'none'"));
});
