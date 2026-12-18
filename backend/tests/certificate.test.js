import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { inspectServerCertificate } from '../services/certificateService.js';

if (!process.env.LOCALAPPDATA) {
  throw new Error('Windows LOCALAPPDATA is not available');
}

const serverPem = readFileSync(
  new URL('../certs/localhost.pem', import.meta.url),
  'utf8',
);
const caPem = readFileSync(
  join(process.env.LOCALAPPDATA, 'mkcert', 'rootCA.pem'),
  'utf8',
);

test('M6.1: certificate details and trusted localhost chain are valid', () => {
  const result = inspectServerCertificate({
    serverPem,
    caPem,
    hostname: 'localhost',
  });

  assert.match(result.issuer, /mkcert/i);
  assert.ok(result.validFrom);
  assert.ok(result.validTo);
  assert.equal(result.hostnameValid, true);
  assert.equal(result.dateValid, true);
  assert.equal(result.chainValid, true);
  assert.equal(result.valid, true);
});

test('M6.2: certificate is rejected after its expiry date', () => {
  const result = inspectServerCertificate({
    serverPem,
    caPem,
    hostname: 'localhost',
    now: new Date('2030-03-07T00:00:00.000Z'),
  });

  assert.equal(result.dateValid, false);
  assert.equal(result.valid, false);
});

test('M6.2: certificate signed by an untrusted CA is rejected', () => {
  const result = inspectServerCertificate({
    serverPem,
    caPem: serverPem,
    hostname: 'localhost',
  });

  assert.equal(result.chainValid, false);
  assert.equal(result.valid, false);
});

test('M6.2: certificate for another hostname is rejected', () => {
  const result = inspectServerCertificate({
    serverPem,
    caPem,
    hostname: 'example.com',
  });

  assert.equal(result.hostnameValid, false);
  assert.equal(result.valid, false);
});