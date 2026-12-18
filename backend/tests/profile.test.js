import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { openDatabase, applySchema } from '../database/connection.js';
import { createApp } from '../app.js';
import { createPendingSession } from '../services/sessionService.js';

let db;
let app;

beforeEach(() => {
  db = openDatabase(':memory:');
  applySchema(db);
  app = createApp({ db });
});

afterEach(() => {
  db.close();
});

function createVerifiedUser() {
  const result = db.prepare(
    `INSERT INTO users
       (email, full_name, password_hash, role, totp_enabled, totp_secret_enc)
     VALUES (?, ?, ?, 'CUSTOMER', 1, ?)`,
  ).run(
    'customer@example.com',
    'Test Customer',
    'do-not-return-this-password-hash',
    'do-not-return-this-encrypted-secret',
  );

  const userId = Number(result.lastInsertRowid);
  const session = createPendingSession(db, userId);

  db.prepare(
    'UPDATE sessions SET mfa_verified = 1 WHERE user_id = ?',
  ).run(userId);

  return { userId, session };
}

test('EF1: profile requires an authenticated MFA-verified session', async () => {
  const res = await request(app).get('/api/auth/me');

  assert.equal(res.status, 401);
});

test('EF1: profile returns only the signed-in user’s safe fields', async () => {
  const { userId, session } = createVerifiedUser();

  const res = await request(app)
    .get('/api/auth/me')
    .set('Cookie', `session=${session.token}`);

  assert.equal(res.status, 200);
  assert.deepEqual(res.body.user, {
    id: userId,
    email: 'customer@example.com',
    fullName: 'Test Customer',
    role: 'CUSTOMER',
    createdAt: res.body.user.createdAt,
  });
  assert.ok(!JSON.stringify(res.body).includes('do-not-return-this-password-hash'));
  assert.ok(!JSON.stringify(res.body).includes('do-not-return-this-encrypted-secret'));
});