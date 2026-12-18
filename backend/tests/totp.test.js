import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as OTPAuth from 'otpauth';
import { decryptField } from '../services/cryptoService.js';
import {
  createTotpEnrollment,
  verifyTotpCode,
} from '../services/totpService.js';

const TEST_KEY = 'c'.repeat(64);

test('M1.2: enrollment returns an encrypted secret and valid TOTP URI', () => {
  const email = 'Alice@example.com';
  const enrollment = createTotpEnrollment(email, TEST_KEY);

  assert.ok(enrollment.encryptedSecret.startsWith('v1.'));
  assert.ok(enrollment.provisioningUri.startsWith('otpauth://totp/'));

  const parsed = OTPAuth.URI.parse(enrollment.provisioningUri);
  assert.equal(parsed.issuer, 'Handmade Shop');
  assert.equal(parsed.label, 'alice@example.com');
  assert.equal(parsed.digits, 6);
  assert.equal(parsed.period, 30);

  const secretBase32 = decryptField(enrollment.encryptedSecret, TEST_KEY);
  const totp = new OTPAuth.TOTP({
    issuer: 'Handmade Shop',
    label: 'alice@example.com',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    secret: OTPAuth.Secret.fromBase32(secretBase32),
  });

  assert.equal(
    verifyTotpCode(enrollment.encryptedSecret, totp.generate(), TEST_KEY),
    true,
  );
});

test('M1.2: an incorrect six-digit code is rejected', () => {
  const enrollment = createTotpEnrollment('alice@example.com', TEST_KEY);
  const secretBase32 = decryptField(enrollment.encryptedSecret, TEST_KEY);
  const totp = new OTPAuth.TOTP({
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    secret: OTPAuth.Secret.fromBase32(secretBase32),
  });
  const currentCode = totp.generate();
  const wrongCode = currentCode === '000000' ? '000001' : '000000';

  assert.equal(
    verifyTotpCode(enrollment.encryptedSecret, wrongCode, TEST_KEY),
    false,
  );
});

test('M1.2: malformed codes, wrong keys, and invalid secrets are rejected', () => {
  const enrollment = createTotpEnrollment('alice@example.com', TEST_KEY);

  assert.equal(
    verifyTotpCode(enrollment.encryptedSecret, 'abc123', TEST_KEY),
    false,
  );
  assert.equal(
    verifyTotpCode(enrollment.encryptedSecret, '12345', TEST_KEY),
    false,
  );
  assert.equal(
    verifyTotpCode(enrollment.encryptedSecret, '123456', 'd'.repeat(64)),
    false,
  );
  assert.equal(verifyTotpCode('invalid', '123456', TEST_KEY), false);
}); 