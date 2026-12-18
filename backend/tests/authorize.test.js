import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import cookieParser from 'cookie-parser';
import request from 'supertest';
import { openDatabase, applySchema } from '../database/connection.js';
import { errorHandler } from '../middlewares/errorHandler.js';
import { authenticate } from '../middlewares/authenticate.js';
import { authorize } from '../middlewares/authorize.js';
import { createPendingSession } from '../services/sessionService.js';

let db;
let app;

beforeEach(() => {
  db = openDatabase(':memory:');
  applySchema(db);

  app = express();
  app.use(cookieParser());
  app.locals.db = db;

  app.get(
    '/admin',
    authenticate,
    authorize('ADMIN'),
    (req, res) => res.json({ message: 'Admin access granted' }),
  );

  app.use(errorHandler);
});

afterEach(() => {
  db.close();
});

function createVerifiedSession(role) {
  const result = db.prepare(
    `INSERT INTO users
       (email, full_name, password_hash, role, totp_enabled, totp_secret_enc)
     VALUES (?, ?, ?, ?, 1, ?)`,
  ).run(
    `${role.toLowerCase()}@example.com`,
    'Test User',
    'placeholder-hash',
    role,
    'encrypted-secret',
  );

  const userId = Number(result.lastInsertRowid);
  const session = createPendingSession(db, userId);

  db.prepare(
    'UPDATE sessions SET mfa_verified = 1 WHERE user_id = ?',
  ).run(userId);

  return session;
}

test('M2.1: an unauthenticated request gets 401', async () => {
  const res = await request(app).get('/admin');

  assert.equal(res.status, 401);
  assert.deepEqual(res.body, {
    error: { message: 'Authentication required' },
  });
});

test('M2.1: a customer gets 403 on an admin route', async () => {
  const session = createVerifiedSession('CUSTOMER');

  const res = await request(app)
    .get('/admin')
    .set('Cookie', `session=${session.token}`);

  assert.equal(res.status, 403);
  assert.deepEqual(res.body, {
    error: { message: 'Forbidden' },
  });
});

test('M2.1: an admin can access an admin route', async () => {
  const session = createVerifiedSession('ADMIN');

  const res = await request(app)
    .get('/admin')
    .set('Cookie', `session=${session.token}`);

  assert.equal(res.status, 200);
  assert.deepEqual(res.body, {
    message: 'Admin access granted',
  });
});