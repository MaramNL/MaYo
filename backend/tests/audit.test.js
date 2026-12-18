import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { openDatabase, applySchema } from '../database/connection.js';
import { logEvent, verifyChain, GENESIS_HASH } from '../services/auditService.js';

let db;

beforeEach(() => {
  db = openDatabase(':memory:');
  applySchema(db);
  logEvent(db, { eventType: 'LOGIN_FAILURE', ipAddress: '10.0.0.1', details: 'unknown account' });
  logEvent(db, { eventType: 'LOGIN_SUCCESS', ipAddress: '10.0.0.2' });
  logEvent(db, { eventType: 'PAYMENT_DECLINED', ipAddress: '10.0.0.2', details: 'order 1' });
});

afterEach(() => db.close());

test('M7: entries are chained (genesis hash, then each previous hash)', () => {
  const rows = db.prepare('SELECT * FROM audit_log ORDER BY id').all();
  assert.equal(rows.length, 3);
  assert.equal(rows[0].previous_hash, GENESIS_HASH);
  assert.equal(rows[1].previous_hash, rows[0].entry_hash);
  assert.equal(rows[2].previous_hash, rows[1].entry_hash);
});

test('M7: an untouched log verifies', () => {
  assert.deepEqual(verifyChain(db), { valid: true, brokenAtId: null, checked: 3 });
});

test('M7.2: editing a row is detected at that row', () => {
  db.prepare("UPDATE audit_log SET details = 'nothing happened' WHERE id = 2").run();
  const result = verifyChain(db);
  assert.equal(result.valid, false);
  assert.equal(result.brokenAtId, 2);
});

test('M7.2: deleting a row is detected at the next row', () => {
  db.prepare('DELETE FROM audit_log WHERE id = 2').run();
  const result = verifyChain(db);
  assert.equal(result.valid, false);
  assert.equal(result.brokenAtId, 3);
});