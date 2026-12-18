import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { openDatabase, applySchema } from '../database/connection.js';
import {
  createPendingSession,
  findSession,
  hashSessionToken,
  revokeSession,
  SESSION_TTL_MS,
} from '../services/sessionService.js';

let db;

beforeEach(() => {
  db = openDatabase(':memory:');
  applySchema(db);
});

afterEach(() => {
  db.close();
});

function createUser() {
  const result = db.prepare(
    `INSERT INTO users (email, full_name, password_hash)
     VALUES (?, ?, ?)`,
  ).run('test@example.com', 'Test User', 'placeholder-hash');

  return Number(result.lastInsertRowid);
}

test('M1.4: a pending session stores only the token hash and requires MFA', () => {
  const userId = createUser();
  const now = new Date('2026-12-06T12:00:00.000Z');
  const session = createPendingSession(db, userId, now);

  const stored = db.prepare('SELECT * FROM sessions').get();

  assert.ok(session.token.length >= 40);
  assert.notEqual(stored.token_hash, session.token);
  assert.equal(stored.token_hash, hashSessionToken(session.token));
  assert.equal(stored.mfa_verified, 0);
  assert.equal(
    session.expiresAt,
    new Date(now.getTime() + SESSION_TTL_MS).toISOString(),
  );
});

test('M1.4: a pending session can be found before expiry', () => {
  const userId = createUser();
  const now = new Date('2026-12-06T12:00:00.000Z');
  const session = createPendingSession(db, userId, now);

  const found = findSession(
    db,
    session.token,
    new Date(now.getTime() + 1000),
  );

  assert.equal(found.userId, userId);
  assert.equal(found.mfaVerified, 0);
  assert.equal(found.role, 'CUSTOMER');
  assert.equal(found.totpEnabled, 0);
});

test('M1.4: an expired session is rejected', () => {
  const userId = createUser();
  const now = new Date('2026-12-06T12:00:00.000Z');
  const session = createPendingSession(db, userId, now);

  assert.equal(
    findSession(db, session.token, new Date(now.getTime() + SESSION_TTL_MS)),
    null,
  );
});

test('M1.4: logout revokes the token and unknown tokens are rejected', () => {
  const userId = createUser();
  const session = createPendingSession(db, userId);

  assert.equal(revokeSession(db, session.token), true);
  assert.equal(findSession(db, session.token), null);
  assert.equal(revokeSession(db, 'unknown-token'), false);
  assert.equal(findSession(db, ''), null);
});