import assert from 'node:assert/strict';
import test from 'node:test';
import { isAssetCurrentlyAuthorized } from '../src/services/assets.ts';
import { calculateSecurityScore } from '../src/services/reporting.ts';
import {
  analyzeSourceCodeWithRules,
  isPublicSafeHttpUrl,
} from '../src/services/scanning.ts';
import { createApp } from '../server.ts';

test('Authorization gate enforces active flag and valid date window', () => {
  const active = isAssetCurrentlyAuthorized(
    { authorized: true, validFrom: '2026-01-01', validUntil: '2026-12-31' },
    '2026-06-15',
  );
  assert.equal(active.valid, true);

  const revoked = isAssetCurrentlyAuthorized(
    { authorized: false, validFrom: '2026-01-01', validUntil: '2026-12-31' },
    '2026-06-15',
  );
  assert.equal(revoked.valid, false);

  const expired = isAssetCurrentlyAuthorized(
    { authorized: true, validFrom: '2026-01-01', validUntil: '2026-05-01' },
    '2026-06-15',
  );
  assert.equal(expired.valid, false);

  const future = isAssetCurrentlyAuthorized(
    { authorized: true, validFrom: '2026-08-01', validUntil: '2026-12-31' },
    '2026-06-15',
  );
  assert.equal(future.valid, false);
});

test('SSRF guard blocks loopback, private RFC1918, metadata, and internal hosts', () => {
  assert.equal(isPublicSafeHttpUrl('https://example.com/health'), true);
  assert.equal(isPublicSafeHttpUrl('http://127.0.0.1:8080'), false);
  assert.equal(isPublicSafeHttpUrl('http://localhost:3000'), false);
  assert.equal(isPublicSafeHttpUrl('http://169.254.169.254/latest/meta-data/'), false);
  assert.equal(isPublicSafeHttpUrl('https://10.0.0.5/admin'), false);
  assert.equal(isPublicSafeHttpUrl('https://192.168.1.10'), false);
  assert.equal(isPublicSafeHttpUrl('https://api.staging.internal'), false);
});

test('Semgrep SAST analyzer detects CWE-89, CWE-798, and CWE-328 and passes clean code', () => {
  const vulnerableCode = [
    `const hash = crypto.createHash('md5').update(id).digest('hex');`,
    `const secret = "whsec_test_secret_1234567890";`,
    `const rows = db.query(\`SELECT * FROM users WHERE id = '\${userId}'\`);`,
  ].join('\n');

  const findings = analyzeSourceCodeWithRules(vulnerableCode, 'test.ts');
  assert.equal(findings.length, 3);
  const cwes = findings.map((f) => f.cweId).sort();
  assert.deepEqual(cwes, ['CWE-328', 'CWE-798', 'CWE-89']);

  const cleanCode = `export function add(a: number, b: number) { return a + b; }`;
  assert.equal(analyzeSourceCodeWithRules(cleanCode, 'clean.ts').length, 0);
});

test('Security score weights active open findings and ignores remediated items', () => {
  assert.equal(calculateSecurityScore([]), 100);
  assert.equal(
    calculateSecurityScore([
      { severity: 'critical', status: 'remediated' },
      { severity: 'high', status: 'false_positive' },
    ]),
    100,
  );
  assert.equal(
    calculateSecurityScore([
      { severity: 'critical', status: 'open' },
      { severity: 'high', status: 'validated' },
    ]),
    72,
  );
});

test('Express API enforces authentication on protected endpoints and exposes health', async () => {
  const app = createApp();
  const server = app.listen(0);
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    const healthRes = await fetch(`${baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);
    const healthJson = await healthRes.json();
    assert.equal(healthJson.status, 'ok');

    const unauthAssets = await fetch(`${baseUrl}/api/assets`);
    assert.equal(unauthAssets.status, 401);

    const unauthScans = await fetch(`${baseUrl}/api/scans`, { method: 'POST' });
    assert.equal(unauthScans.status, 401);
  } finally {
    server.close();
  }
});
