import { createHash, randomBytes } from 'node:crypto';

export const SESSION_TTL_MS = 30 * 60 * 1000;

export function hashSessionToken(token) {
  if (typeof token !== 'string' || token.length === 0) {
    return null;
  }

  return createHash('sha256').update(token, 'utf8').digest('hex');
}

export function createPendingSession(db, userId, now = new Date()) {
  const token = randomBytes(32).toString('base64url');
  const tokenHash = hashSessionToken(token);
  const expiresAt = new Date(now.getTime() + SESSION_TTL_MS).toISOString();

  db.prepare(
    `INSERT INTO sessions (token_hash, user_id, mfa_verified, expires_at)
     VALUES (?, ?, 0, ?)`,
  ).run(tokenHash, userId, expiresAt);

  return { token, expiresAt };
}

export function findSession(db, token, now = new Date()) {
  const tokenHash = hashSessionToken(token);
  if (!tokenHash) return null;

  return db.prepare(
    `SELECT
       s.user_id AS userId,
       s.mfa_verified AS mfaVerified,
       s.expires_at AS expiresAt,
       u.role AS role,
       u.totp_enabled AS totpEnabled
     FROM sessions AS s
     JOIN users AS u ON u.id = s.user_id
     WHERE s.token_hash = ? AND s.expires_at > ?`,
  ).get(tokenHash, now.toISOString()) ?? null;
}

export function revokeSession(db, token) {
  const tokenHash = hashSessionToken(token);
  if (!tokenHash) return false;

  return db.prepare('DELETE FROM sessions WHERE token_hash = ?')
    .run(tokenHash).changes > 0;
}