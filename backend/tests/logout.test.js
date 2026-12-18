import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import cookieParser from 'cookie-parser';
import request from 'supertest';
import { openDatabase, applySchema } from '../database/connection.js';
import { errorHandler, notFoundHandler } from '../middlewares/errorHandler.js';
import { authenticate } from '../middlewares/authenticate.js';
import authRoutes from '../routes/authRoutes.js';
import {
  createPendingSession,
  findSession,
} from '../services/sessionService.js';

let db;
let app;

beforeEach(() => {
  db = openDatabase(':memory:');
  applySchema(db);

  app = express();
  app.use(cookieParser());
  app.locals.db = db;
  app.use('/api/auth', authRoutes);
  app.get('/protected', authenticate, (req, res) => {
    res.json({ userId: req.auth.userId });
  });
  app.use(notFoundHandler);
  app.use(errorHandler);
});

afterEach(() => {
  db.close();
});

function createVerifiedSession() {
  const result = db.prepare(
    `INSERT INTO users
       (email, full_name, password_hash, totp_enabled, totp_secret_enc)
     VALUES (?, ?, ?, 1, ?)`,
  ).run('test@example.com', 'Test User', 'placeholder-hash', 'encrypted-secret');

  const userId = Number(result.lastInsertRowid);
  const session = createPendingSession(db, userId);

  db.prepare(
    'UPDATE sessions SET mfa_verified = 1 WHERE user_id = ?',
  ).run(userId);

  return { userId, session };
}

test('M1.4: logout clears the cookie and blocks replay of the old token', async () => {
  const { userId, session } = createVerifiedSession();

  const logout = await request(app)
    .post('/api/auth/logout')
    .set('Cookie', `session=${session.token}`);

  assert.equal(logout.status, 204);
  assert.match(logout.headers['set-cookie'][0], /HttpOnly/i);
  assert.match(logout.headers['set-cookie'][0], /Secure/i);
  assert.match(logout.headers['set-cookie'][0], /SameSite=Lax/i);
  assert.equal(findSession(db, session.token), null);

  const replay = await request(app)
    .get('/protected')
    .set('Cookie', `session=${session.token}`);

  assert.equal(replay.status, 401);
  assert.notEqual(userId, undefined);
});

test('logout without a session is safe and still clears the cookie', async () => {
  const res = await request(app).post('/api/auth/logout');

  assert.equal(res.status, 204);
  assert.match(res.headers['set-cookie'][0], /session=;/);
});