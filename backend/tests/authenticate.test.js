import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import cookieParser from 'cookie-parser';
import request from 'supertest';
import { openDatabase, applySchema } from '../database/connection.js';
import { errorHandler } from '../middlewares/errorHandler.js';
import { authenticate } from '../middlewares/authenticate.js';
import { createPendingSession } from '../services/sessionService.js';

let db;
let app;

beforeEach(() => {
  db = openDatabase(':memory:');
  applySchema(db);

  app = express();
  app.use(cookieParser());
  app.locals.db = db;
  app.get('/private', authenticate, (req, res) => {
    res.json(req.auth);
  });
  app.use(errorHandler);
});

afterEach(() => {
  db.close();
});

function createUser({ totpEnabled = false } = {}) {
  const result = db.prepare(
    `INSERT INTO users
       (email, full_name, password_hash, totp_enabled, totp_secret_enc)
     VALUES (?, ?, ?, ?, ?)`,
  ).run(
    'test@example.com',
    'Test User',
    'placeholder-hash',
    totpEnabled ? 1 : 0,
    totpEnabled ? 'encrypted-secret' : null,
  );

  return Number(result.lastInsertRowid);
}

test('protected route rejects a request without a session cookie', async () => {
  const res = await request(app).get('/private');

  assert.equal(res.status, 401);
  assert.deepEqual(res.body, {
    error: { message: 'Authentication required' },
  });
});

test('protected route rejects a session that has not passed MFA', async () => {
  const userId = createUser();
  const session = createPendingSession(db, userId);

  const res = await request(app)
    .get('/private')
    .set('Cookie', `session=${session.token}`);

  assert.equal(res.status, 401);
});

test('protected route rejects an expired session', async () => {
  const userId = createUser();
  const session = createPendingSession(
    db,
    userId,
    new Date(Date.now() - 60 * 60 * 1000),
  );

  db.prepare(
    'UPDATE sessions SET mfa_verified = 1 WHERE token_hash = ?',
  ).run(
    db.prepare('SELECT token_hash FROM sessions').get().token_hash,
  );

  const res = await request(app)
    .get('/private')
    .set('Cookie', `session=${session.token}`);

  assert.equal(res.status, 401);
});

test('protected route accepts a valid session after MFA', async () => {
  const userId = createUser({ totpEnabled: true });
  const session = createPendingSession(db, userId);

  db.prepare(
    'UPDATE sessions SET mfa_verified = 1 WHERE token_hash = ?',
  ).run(
    db.prepare('SELECT token_hash FROM sessions').get().token_hash,
  );

  const res = await request(app)
    .get('/private')
    .set('Cookie', `session=${session.token}`);

  assert.equal(res.status, 200);
  assert.deepEqual(res.body, {
    userId,
    role: 'CUSTOMER',
  });
});