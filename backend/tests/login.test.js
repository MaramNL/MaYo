import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { openDatabase, applySchema } from '../database/connection.js';
import { createApp } from '../app.js';
import { hashPassword } from '../services/passwordService.js';
import { hashSessionToken } from '../services/sessionService.js';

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

async function createUser(password = 'Example-password-42!') {
  const passwordHash = await hashPassword(password);
  const result = db.prepare(
    `INSERT INTO users (email, full_name, password_hash)
     VALUES (?, ?, ?)`,
  ).run('test@example.com', 'Test User', passwordHash);

  return Number(result.lastInsertRowid);
}

test('M1: valid password creates a secure pending-MFA session', async () => {
  const userId = await createUser();
  db.prepare(
    'UPDATE users SET failed_login_attempts = 2 WHERE id = ?',
  ).run(userId);

  const res = await request(app).post('/api/auth/login').send({
    email: 'TEST@example.com',
    password: 'Example-password-42!',
  });

  assert.equal(res.status, 200);
  assert.deepEqual(res.body, {
    mfaRequired: true,
    mfaSetupRequired: true,
  });

  const cookie = res.headers['set-cookie'][0];
  assert.match(cookie, /HttpOnly/i);
  assert.match(cookie, /Secure/i);
  assert.match(cookie, /SameSite=Lax/i);

  const rawToken = cookie.split(';')[0].slice('session='.length);
  const sessionRow = db.prepare('SELECT * FROM sessions').get();
  assert.equal(sessionRow.token_hash, hashSessionToken(rawToken));
  assert.equal(sessionRow.mfa_verified, 0);

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
  assert.equal(user.failed_login_attempts, 2);
  assert.equal(user.locked_until, null);
});

test('M1: unknown email and wrong password return the same generic error', async () => {
  await createUser();

  const wrongPassword = await request(app).post('/api/auth/login').send({
    email: 'test@example.com',
    password: 'Wrong-password-42!',
  });

  const unknownEmail = await request(app).post('/api/auth/login').send({
    email: 'absent@example.com',
    password: 'Wrong-password-42!',
  });

  assert.equal(wrongPassword.status, 401);
  assert.deepEqual(unknownEmail.body, wrongPassword.body);
  assert.deepEqual(wrongPassword.body, {
    error: { message: 'Invalid email or password' },
  });
});

test('M1.3: five wrong passwords lock the account and block a correct password', async () => {
  const userId = await createUser();

  for (let attempt = 0; attempt < 5; attempt += 1) {
    const res = await request(app).post('/api/auth/login').send({
      email: 'test@example.com',
      password: 'Wrong-password-42!',
    });
    assert.equal(res.status, 401);
  }

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
  assert.equal(user.failed_login_attempts, 5);
  assert.ok(Date.parse(user.locked_until) > Date.now());

  const correctPassword = await request(app).post('/api/auth/login').send({
    email: 'test@example.com',
    password: 'Example-password-42!',
  });

  assert.equal(correctPassword.status, 401);
  assert.deepEqual(correctPassword.body, {
    error: { message: 'Invalid email or password' },
  });
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM sessions').get().count, 0);
});