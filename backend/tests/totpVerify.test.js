import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import * as OTPAuth from 'otpauth';
import { openDatabase, applySchema } from '../database/connection.js';
import { createApp } from '../app.js';
import { createPendingSession, findSession } from '../services/sessionService.js';
import { createTotpEnrollment } from '../services/totpService.js';
import { decryptField } from '../services/cryptoService.js';

const TEST_KEY = 'f'.repeat(64);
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

function setupUser() {
  const result = db.prepare(
    `INSERT INTO users (email, full_name, password_hash)
     VALUES (?, ?, ?)`,
  ).run('test@example.com', 'Test User', 'placeholder-hash');

  const userId = Number(result.lastInsertRowid);
  const enrollment = createTotpEnrollment('test@example.com', TEST_KEY);

  db.prepare('UPDATE users SET totp_secret_enc = ? WHERE id = ?')
    .run(enrollment.encryptedSecret, userId);

  const session = createPendingSession(db, userId);
  const secret = decryptField(enrollment.encryptedSecret, TEST_KEY);
  const totp = new OTPAuth.TOTP({
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    secret: OTPAuth.Secret.fromBase32(secret),
  });
  const validCode = totp.generate();
  const invalidCode = validCode === '000000' ? '000001' : '000000';

  return { userId, session, validCode, invalidCode };
}

function submitCode(session, code) {
  return request(app)
    .post('/api/auth/totp/verify')
    .set('Cookie', `session=${session.token}`)
    .send({ code });
}

test('M1.2: a valid first code activates MFA and verifies the session', async () => {
  const { userId, session, validCode } = setupUser();
  const res = await submitCode(session, validCode);

  assert.equal(res.status, 200);
  assert.deepEqual(res.body, { authenticated: true, mfaVerified: true });
  assert.equal(
    db.prepare('SELECT totp_enabled FROM users WHERE id = ?').get(userId).totp_enabled,
    1,
  );
  assert.equal(findSession(db, session.token).mfaVerified, 1);
});

test('M1.2: a wrong code leaves MFA disabled and counts the failure', async () => {
  const { userId, session, invalidCode } = setupUser();
  const res = await submitCode(session, invalidCode);

  assert.equal(res.status, 401);
  assert.equal(
    db.prepare('SELECT totp_enabled FROM users WHERE id = ?').get(userId).totp_enabled,
    0,
  );
  assert.equal(
    db.prepare('SELECT failed_login_attempts FROM users WHERE id = ?')
      .get(userId).failed_login_attempts,
    1,
  );
  assert.equal(findSession(db, session.token).mfaVerified, 0);
});

test('M1.3: five wrong TOTP codes lock the account and revoke its session', async () => {
  const { userId, session, invalidCode } = setupUser();

  for (let attempt = 0; attempt < 5; attempt += 1) {
    const res = await submitCode(session, invalidCode);
    assert.equal(res.status, 401);
  }

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
  assert.equal(user.failed_login_attempts, 5);
  assert.ok(Date.parse(user.locked_until) > Date.now());
  assert.equal(findSession(db, session.token), null);
});