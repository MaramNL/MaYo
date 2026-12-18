import { test } from 'node:test';
import assert from 'node:assert/strict';
import { encryptField, decryptField } from '../services/cryptoService.js';

const TEST_KEY = 'a'.repeat(64);

test('M3.2: AES-GCM encrypts and decrypts a value', () => {
  const plaintext = 'sensitive TOTP secret';
  const encrypted = encryptField(plaintext, TEST_KEY);

  assert.ok(encrypted.startsWith('v1.'));
  assert.equal(encrypted.includes(plaintext), false);
  assert.equal(decryptField(encrypted, TEST_KEY), plaintext);
});

test('M3.2: encrypting the same value creates different ciphertexts', () => {
  const first = encryptField('same value', TEST_KEY);
  const second = encryptField('same value', TEST_KEY);

  assert.notEqual(first, second);
  assert.equal(decryptField(first, TEST_KEY), 'same value');
  assert.equal(decryptField(second, TEST_KEY), 'same value');
});

test('M3.2: changing ciphertext is detected', () => {
  const encrypted = encryptField('sensitive TOTP secret', TEST_KEY);
  const [version, iv, tag, ciphertext] = encrypted.split('.');
  const changedBytes = Buffer.from(ciphertext, 'base64');
  changedBytes[0] ^= 1;

  const tampered = [
    version,
    iv,
    tag,
    changedBytes.toString('base64'),
  ].join('.');

  assert.throws(
    () => decryptField(tampered, TEST_KEY),
    /Unable to decrypt value/,
  );
});

test('M3.2: wrong keys and malformed values are rejected', () => {
  const encrypted = encryptField('sensitive value', TEST_KEY);

  assert.throws(
    () => decryptField(encrypted, 'b'.repeat(64)),
    /Unable to decrypt value/,
  );
  assert.throws(
    () => decryptField('not-an-encrypted-value', TEST_KEY),
    /Invalid encrypted value/,
  );
  assert.throws(
    () => encryptField('value', 'bad-key'),
    /AES_256_KEY/,
  );
});
