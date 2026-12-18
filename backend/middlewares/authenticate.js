import { HttpError } from './errorHandler.js';
import { findSession } from '../services/sessionService.js';

export function authenticate(req, res, next) {
  const session = findSession(
    req.app.locals.db,
    req.cookies?.session,
  );

  if (
    !session ||
    session.mfaVerified !== 1 ||
    session.totpEnabled !== 1
  ) {
    return next(new HttpError(401, 'Authentication required'));
  }

  req.auth = {
    userId: session.userId,
    role: session.role,
  };

  return next();
}