import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { openDatabase, applySchema } from '../database/connection.js';
import { createApp } from '../app.js';
import { createPendingSession } from '../services/sessionService.js';
import { logEvent } from '../services/auditService.js';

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

  return { userId, session };
}

test('M7.3: audit log requires authentication', async () => {
  const res = await request(app).get('/api/admin/audit');

  assert.equal(res.status, 401);
});

test('M7.3: a customer cannot view the audit log', async () => {
  const { session } = createVerifiedSession('CUSTOMER');

  const res = await request(app)
    .get('/api/admin/audit')
    .set('Cookie', `session=${session.token}`);

  assert.equal(res.status, 403);
});

test('M7.3: an admin can view entries and check chain integrity', async () => {
  const { userId, session } = createVerifiedSession('ADMIN');

  logEvent(db, {
    eventType: 'TEST_EVENT',
    userId,
    details: 'Safe audit detail',
  });

  const res = await request(app)
    .get('/api/admin/audit')
    .set('Cookie', `session=${session.token}`);

  assert.equal(res.status, 200);
  assert.equal(res.body.entries.length, 1);
  assert.equal(res.body.entries[0].event_type, 'TEST_EVENT');
  assert.deepEqual(res.body.integrity, {
    valid: true,
    brokenAtId: null,
    checked: 1,
  });
});