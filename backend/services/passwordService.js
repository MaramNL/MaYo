import bcrypt from 'bcryptjs';

const COST_FACTOR = 12;
const MAX_PASSWORD_BYTES = 72;

function isValidPasswordInput(password) {
  return (
    typeof password === 'string' &&
    password.length > 0 &&
    Buffer.byteLength(password, 'utf8') <= MAX_PASSWORD_BYTES
  );
}

export async function hashPassword(password) {
  if (typeof password !== 'string' || password.length === 0) {
    throw new TypeError('Password must be a non-empty string');
  }

  if (Buffer.byteLength(password, 'utf8') > MAX_PASSWORD_BYTES) {
    throw new RangeError('Password exceeds bcrypt’s 72-byte limit');
  }

  return bcrypt.hash(password, COST_FACTOR);
}

export async function verifyPassword(password, passwordHash) {
  if (
    !isValidPasswordInput(password) ||
    typeof passwordHash !== 'string'
  ) {
    return false;
  }

  try {
    return await bcrypt.compare(password, passwordHash);
  } catch {
    return false;
  }
}