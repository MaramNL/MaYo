import { Router } from 'express';
import { z } from 'zod';
import { HttpError } from '../middlewares/errorHandler.js';
import {
  hashPassword,
  verifyPassword,
} from '../services/passwordService.js';
import {
  createPendingSession,
  findSession,
  hashSessionToken,
  revokeSession,
} from '../services/sessionService.js';
import { logEvent } from '../services/auditService.js';
import {
  createTotpEnrollment,
  verifyTotpCode,
} from '../services/totpService.js';
import { authenticate } from '../middlewares/authenticate.js';



const router = Router();

const registrationSchema = z.object({
  email: z.string().trim().email().max(254),
  fullName: z.string().trim().min(1).max(100),
  password: z
    .string()
    .min(12)
    .refine(
      (password) => Buffer.byteLength(password, 'utf8') <= 72,
      'Password is too long',
    ),
});

const loginSchema = z.object({
  email: z.string().trim().email().max(254),
  password: z
    .string()
    .min(1)
    .refine(
      (password) => Buffer.byteLength(password, 'utf8') <= 72,
      'Password is too long',
    ),
});

const totpVerificationSchema = z.object({
  code: z.string().regex(/^\d{6}$/),
});

router.post('/register', async (req, res, next) => {
  const parsed = registrationSchema.safeParse(req.body);

  if (!parsed.success) {
    return next(new HttpError(400, 'Invalid registration data'));
  }

  const { email, fullName, password } = parsed.data;
  const normalizedEmail = email.toLowerCase();

  try {
    const passwordHash = await hashPassword(password);
    const result = req.app.locals.db
      .prepare(
        `INSERT INTO users (email, full_name, password_hash, role)
         VALUES (?, ?, ?, 'CUSTOMER')`,
      )
      .run(normalizedEmail, fullName, passwordHash);

    return res.status(201).json({
      user: {
        id: Number(result.lastInsertRowid),
        email: normalizedEmail,
        fullName,
        role: 'CUSTOMER',
      },
      mfaSetupRequired: true,
    });
  } catch (error) {
    if (error?.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      return next(new HttpError(409, 'Unable to create account'));
    }

    return next(error);
  }
});

const MAX_FAILED_LOGIN_ATTEMPTS = 5;
const LOCKOUT_DURATION_MS = 15 * 60 * 1000;

router.post('/login', async (req, res, next) => {
  const parsed = loginSchema.safeParse(req.body);

  if (!parsed.success) {
    return next(new HttpError(400, 'Invalid login data'));
  }

  const { email, password } = parsed.data;
  const db = req.app.locals.db;
  const now = new Date();

  const user = db.prepare(
    `SELECT id, password_hash, role, totp_enabled,
            failed_login_attempts, locked_until
     FROM users
     WHERE email = ?`,
  ).get(email.toLowerCase());

  const rejectLogin = (userId = null) => {
    logEvent(db, {
      eventType: 'LOGIN_FAILED',
      userId,
      ipAddress: req.ip ?? null,
      details: 'Invalid credentials or account lockout',
    });
    return next(new HttpError(401, 'Invalid email or password'));
  };

  if (!user) {
    return rejectLogin();
  }

  const lockUntil = user.locked_until
    ? Date.parse(user.locked_until)
    : null;

  if (
    user.locked_until &&
    (!Number.isFinite(lockUntil) || lockUntil > now.getTime())
  ) {
    return rejectLogin(user.id);
  }

  const lockExpired = user.locked_until !== null;

  const passwordMatches = await verifyPassword(password, user.password_hash);

  if (!passwordMatches) {
    const previousAttempts = lockExpired ? 0 : user.failed_login_attempts;
    const failedAttempts = previousAttempts + 1;
    const lockedUntil = failedAttempts >= MAX_FAILED_LOGIN_ATTEMPTS
      ? new Date(now.getTime() + LOCKOUT_DURATION_MS).toISOString()
      : null;

    db.prepare(
      `UPDATE users
       SET failed_login_attempts = ?, locked_until = ?
       WHERE id = ?`,
    ).run(failedAttempts, lockedUntil, user.id);

    return rejectLogin(user.id);
  }

  

  const session = createPendingSession(db, user.id, now);

  logEvent(db, {
    eventType: 'LOGIN_PASSWORD_VERIFIED',
    userId: user.id,
    ipAddress: req.ip ?? null,
    details: 'MFA still required',
  });

  res.cookie('session', session.token, {
    httpOnly: true,
    secure: true,
    sameSite: 'lax',
    path: '/',
    expires: new Date(session.expiresAt),
  });

  return res.status(200).json({
    mfaRequired: true,
    mfaSetupRequired: user.totp_enabled === 0,
  });
});

router.post('/totp/enroll', (req, res, next) => {
  const db = req.app.locals.db;
  const token = req.cookies?.session;
  const session = findSession(db, token);

  if (!session || session.mfaVerified !== 0) {
    return next(new HttpError(401, 'Authentication required'));
  }

  if (session.totpEnabled !== 0) {
    return next(new HttpError(409, 'MFA is already enabled'));
  }

  const user = db.prepare('SELECT email FROM users WHERE id = ?')
    .get(session.userId);

  if (!user) {
    return next(new HttpError(401, 'Authentication required'));
  }

  const enrollment = createTotpEnrollment(user.email);

  db.prepare(
    `UPDATE users
     SET totp_secret_enc = ?
     WHERE id = ? AND totp_enabled = 0`,
  ).run(enrollment.encryptedSecret, session.userId);

  logEvent(db, {
    eventType: 'MFA_ENROLLMENT_STARTED',
    userId: session.userId,
    ipAddress: req.ip ?? null,
    details: 'Encrypted TOTP secret saved; verification is still required',
  });

  return res.status(200).json({
    provisioningUri: enrollment.provisioningUri,
    mfaSetupRequired: true,
  });
});

router.post('/totp/verify', (req, res, next) => {
  const parsed = totpVerificationSchema.safeParse(req.body);
  if (!parsed.success) {
    return next(new HttpError(400, 'Invalid verification data'));
  }

  const db = req.app.locals.db;
  const now = new Date();
  const token = req.cookies?.session;
  const tokenHash = hashSessionToken(token);
  const session = findSession(db, token, now);

  if (!session || session.mfaVerified !== 0 || !tokenHash) {
    return next(new HttpError(401, 'Authentication required'));
  }

  const user = db.prepare(
    `SELECT totp_secret_enc, failed_login_attempts, locked_until
     FROM users WHERE id = ?`,
  ).get(session.userId);

  if (!user?.totp_secret_enc) {
    return next(new HttpError(409, 'MFA enrollment required'));
  }

  const lockUntil = user.locked_until
    ? Date.parse(user.locked_until)
    : null;
  const isLocked = user.locked_until !== null &&
    (!Number.isFinite(lockUntil) || lockUntil > now.getTime());

  if (isLocked) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
    res.clearCookie('session', {
      httpOnly: true,
      secure: true,
      sameSite: 'lax',
      path: '/',
    });
    return next(new HttpError(401, 'Invalid verification code'));
  }

  const valid = verifyTotpCode(
    user.totp_secret_enc,
    parsed.data.code,
    process.env.AES_256_KEY,
    now.getTime(),
  );

  if (!valid) {
    const attempts = (user.locked_until ? 0 : user.failed_login_attempts) + 1;
    const lockedUntil = attempts >= MAX_FAILED_LOGIN_ATTEMPTS
      ? new Date(now.getTime() + LOCKOUT_DURATION_MS).toISOString()
      : null;

    db.prepare(
      `UPDATE users
       SET failed_login_attempts = ?, locked_until = ?
       WHERE id = ?`,
    ).run(attempts, lockedUntil, session.userId);

    logEvent(db, {
      eventType: 'MFA_FAILED',
      userId: session.userId,
      ipAddress: req.ip ?? null,
      details: 'Invalid TOTP code',
    });

    if (lockedUntil) {
      db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
      res.clearCookie('session', {
        httpOnly: true,
        secure: true,
        sameSite: 'lax',
        path: '/',
      });
    }

    return next(new HttpError(401, 'Invalid verification code'));
  }

  const completeMfa = db.transaction(() => {
    const sessionUpdate = db.prepare(
      `UPDATE sessions SET mfa_verified = 1
       WHERE token_hash = ? AND user_id = ?
         AND mfa_verified = 0 AND expires_at > ?`,
    ).run(tokenHash, session.userId, now.toISOString());

    if (sessionUpdate.changes !== 1) return false;

    db.prepare(
      `UPDATE users
       SET totp_enabled = 1,
           failed_login_attempts = 0,
           locked_until = NULL
       WHERE id = ? AND totp_secret_enc IS NOT NULL`,
    ).run(session.userId);

    return true;
  });

  if (!completeMfa()) {
    return next(new HttpError(401, 'Authentication required'));
  }

  logEvent(db, {
    eventType: 'LOGIN_MFA_SUCCEEDED',
    userId: session.userId,
    ipAddress: req.ip ?? null,
    details: 'TOTP verified',
  });

  return res.status(200).json({
    authenticated: true,
    mfaVerified: true,
  });
});

router.post('/logout', (req, res) => {
  const db = req.app.locals.db;
  const token = req.cookies?.session;
  const session = findSession(db, token);

  if (token) {
    revokeSession(db, token);

    if (session) {
      logEvent(db, {
        eventType: 'LOGOUT',
        userId: session.userId,
        ipAddress: req.ip ?? null,
        details: 'Session revoked',
      });
    }
  }

  res.clearCookie('session', {
    httpOnly: true,
    secure: true,
    sameSite: 'lax',
    path: '/',
  });

  return res.status(204).end();
});

router.get('/me', authenticate, (req, res, next) => {
  const user = req.app.locals.db.prepare(
    `SELECT
       id,
       email,
       full_name AS fullName,
       role,
       created_at AS createdAt
     FROM users
     WHERE id = ?`,
  ).get(req.auth.userId);

  if (!user) {
    return next(new HttpError(404, 'Not found'));
  }

  return res.json({ user });
});

export default router;