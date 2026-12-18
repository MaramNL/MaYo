import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import * as OTPAuth from 'otpauth';
import { openDatabase, applySchema } from '../database/connection.js';
import { createApp } from '../app.js';
import { createPendingSession } from '../services/sessionService.js';
import { createTotpEnrollment } from '../services/totpService.js';
import { decryptField } from '../services/cryptoService.js';

const TEST_KEY = 'e'.repeat(64);

let db;
let app;
let previousKey;

beforeEach(() => {
  previousKey = process.env.AES_256_KEY;
  process.env.AES_256_KEY = TEST_KEY;

  db = openDatabase(':memory:');
  applySchema(db);
  app = createApp({ db });
});

afterEach(() => {
  db.close();

  if (previousKey === undefined) {
    delete process.env.AES_256_KEY;
  } else {
    process.env.AES_256_KEY = previousKey;
  }
});

function createPendingUser() {
  const result = db.prepare(
    `INSERT INTO users (email, full_name, password_hash)
     VALUES (?, ?, ?)`,
  ).run('test@example.com', 'Test User', 'placeholder-hash');

  const userId = Number(result.lastInsertRowid);
  const session = createPendingSession(db, userId);

  return { userId, session };
}

test('M1.2: enrollment stores an encrypted secret and leaves MFA disabled', async () => {
  const { userId, session } = createPendingUser();

  const res = await request(app)
    .post('/api/auth/totp/enroll')
    .set('Cookie', `session=${session.token}`);

  assert.equal(res.status, 200);
  assert.equal(res.body.mfaSetupRequired, true);
  assert.ok(res.body.provisioningUri.startsWith('otpauth://totp/'));

  const user = db.prepare(
    'SELECT totp_secret_enc, totp_enabled FROM users WHERE id = ?',
  ).get(userId);

  assert.ok(user.totp_secret_enc.startsWith('v1.'));
  assert.equal(user.totp_enabled, 0);

  const decryptedSecret = decryptField(user.totp_secret_enc, TEST_KEY);
  const uri = OTPAuth.URI.parse(res.body.provisioningUri);
  assert.equal(uri.secret.base32, decryptedSecret);
});

test('M1.2: enrollment requires a valid pending session', async () => {
  const res = await request(app).post('/api/auth/totp/enroll');

  assert.equal(res.status, 401);
  assert.deepEqual(res.body, {
    error: { message: 'Authentication required' },
  });
});

test('M1.2: an MFA-enabled account cannot start enrollment again', async () => {
  const { userId, session } = createPendingUser();
  const enrollment = createTotpEnrollment('test@example.com', TEST_KEY);

  db.prepare(
    `UPDATE users
     SET totp_secret_enc = ?, totp_enabled = 1
     WHERE id = ?`,
  ).run(enrollment.encryptedSecret, userId);

  const res = await request(app)
    .post('/api/auth/totp/enroll')
    .set('Cookie', `session=${session.token}`);

  assert.equal(res.status, 409);
  assert.deepEqual(res.body, {
    error: { message: 'MFA is already enabled' },
  });
});