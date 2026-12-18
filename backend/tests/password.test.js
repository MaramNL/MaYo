import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  hashPassword,
  verifyPassword,
} from '../services/passwordService.js';

test('M1.1: password is stored as a bcrypt hash and verifies', async () => {
  const password = 'Example-password-42!';
  const passwordHash = await hashPassword(password);

  assert.notEqual(passwordHash, password);
  assert.match(passwordHash, /^\$2[aby]\$12\$/);
  assert.equal(await verifyPassword(password, passwordHash), true);
});

test('M1.1: an incorrect password does not verify', async () => {
  const passwordHash = await hashPassword('Example-password-42!');

  assert.equal(
    await verifyPassword('Wrong-password-42!', passwordHash),
    false,
  );
});

test('M1.1: the same password receives a different salted hash each time', async () => {
  const firstHash = await hashPassword('Example-password-42!');
  const secondHash = await hashPassword('Example-password-42!');

  assert.notEqual(firstHash, secondHash);
  assert.equal(await verifyPassword('Example-password-42!', firstHash), true);
  assert.equal(await verifyPassword('Example-password-42!', secondHash), true);
});

test('M1.1: empty passwords are rejected when hashing', async () => {
  await assert.rejects(hashPassword(''), TypeError);
});

test('M1.1: passwords over bcrypt’s 72-byte limit are rejected', async () => {
  await assert.rejects(hashPassword('a'.repeat(73)), RangeError);
  assert.equal(
    await verifyPassword('a'.repeat(73), '$2b$12$invalid'),
    false,
  );
});