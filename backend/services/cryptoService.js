import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
} from 'node:crypto';

const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 12;
const AUTH_TAG_LENGTH = 16;

function parseKey(keyHex) {
  if (typeof keyHex !== 'string' || !/^[0-9a-f]{64}$/i.test(keyHex)) {
    throw new Error('AES_256_KEY must be 64 hex characters');
  }

  return Buffer.from(keyHex, 'hex');
}

function decodeBase64(value) {
  if (typeof value !== 'string') {
    throw new Error('Invalid encrypted value');
  }

  const decoded = Buffer.from(value, 'base64');

  if (decoded.toString('base64') !== value) {
    throw new Error('Invalid encrypted value');
  }

  return decoded;
}

export function encryptField(plaintext, keyHex = process.env.AES_256_KEY) {
  if (typeof plaintext !== 'string') {
    throw new TypeError('Value to encrypt must be a string');
  }

  const key = parseKey(keyHex);
  const iv = randomBytes(IV_LENGTH);
  const cipher = createCipheriv(ALGORITHM, key, iv, {
    authTagLength: AUTH_TAG_LENGTH,
  });

  const ciphertext = Buffer.concat([
    cipher.update(plaintext, 'utf8'),
    cipher.final(),
  ]);
  const authTag = cipher.getAuthTag();

  return [
    'v1',
    iv.toString('base64'),
    authTag.toString('base64'),
    ciphertext.toString('base64'),
  ].join('.');
}

export function decryptField(encryptedValue, keyHex = process.env.AES_256_KEY) {
  const key = parseKey(keyHex);

  if (typeof encryptedValue !== 'string') {
    throw new Error('Invalid encrypted value');
  }

  const parts = encryptedValue.split('.');
  if (parts.length !== 4 || parts[0] !== 'v1') {
    throw new Error('Invalid encrypted value');
  }

  const iv = decodeBase64(parts[1]);
  const authTag = decodeBase64(parts[2]);
  const ciphertext = decodeBase64(parts[3]);

  if (iv.length !== IV_LENGTH || authTag.length !== AUTH_TAG_LENGTH) {
    throw new Error('Invalid encrypted value');
  }

  try {
    const decipher = createDecipheriv(ALGORITHM, key, iv, {
      authTagLength: AUTH_TAG_LENGTH,
    });
    decipher.setAuthTag(authTag);

    return Buffer.concat([
      decipher.update(ciphertext),
      decipher.final(),
    ]).toString('utf8');
  } catch {
    throw new Error('Unable to decrypt value');
  }
}