import { createHash } from 'node:crypto';

export const GENESIS_HASH = '0'.repeat(64);

// What is hashed: the entry's own content PLUS the previous entry's hash.
// JSON.stringify of a fixed-order array gives an unambiguous encoding.
export function computeEntryHash({ createdAt, eventType, userId, ipAddress, details, previousHash }) {
  const payload = JSON.stringify([
    createdAt,
    eventType,
    userId ?? null,
    ipAddress ?? null,
    details ?? null,
    previousHash,
  ]);
  return createHash('sha256').update(payload).digest('hex');
}

// Appends one security event to the chained log. Never pass passwords, tokens or keys in `details`.
export function logEvent(db, { eventType, userId = null, ipAddress = null, details = null }) {
  const safeDetails = details === null ? null : String(details).slice(0, 500);

  const write = db.transaction(() => {
    const last = db.prepare('SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1').get();
    const previousHash = last ? last.entry_hash : GENESIS_HASH;
    const createdAt = new Date().toISOString();
    const entryHash = computeEntryHash({
      createdAt,
      eventType,
      userId,
      ipAddress,
      details: safeDetails,
      previousHash,
    });

    db.prepare(
      `INSERT INTO audit_log (created_at, event_type, user_id, ip_address, details, previous_hash, entry_hash)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(createdAt, eventType, userId, ipAddress, safeDetails, previousHash, entryHash);

    return entryHash;
  });

  return write();
}

// Walks the whole chain and recomputes every hash. Returns where the first break is, if any.
export function verifyChain(db) {
  const rows = db.prepare('SELECT * FROM audit_log ORDER BY id ASC').all();
  let expectedPrevious = GENESIS_HASH;

  for (const row of rows) {
    const recomputed = computeEntryHash({
      createdAt: row.created_at,
      eventType: row.event_type,
      userId: row.user_id,
      ipAddress: row.ip_address,
      details: row.details,
      previousHash: row.previous_hash,
    });
    if (row.previous_hash !== expectedPrevious || row.entry_hash !== recomputed) {
      return { valid: false, brokenAtId: row.id, checked: rows.length };
    }
    expectedPrevious = row.entry_hash;
  }
  return { valid: true, brokenAtId: null, checked: rows.length };
}