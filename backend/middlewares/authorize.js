import { HttpError } from './errorHandler.js';

export function authorize(...allowedRoles) {
  return (req, res, next) => {
    if (!req.auth) {
      return next(new HttpError(401, 'Authentication required'));
    }

    if (!allowedRoles.includes(req.auth.role)) {
      return next(new HttpError(403, 'Forbidden'));
    }

    return next();
  };
}