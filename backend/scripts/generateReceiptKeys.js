import {
  generateKeyPairSync,
  sign,
  verify,
} from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';

if (!process.env.APPDATA) {
  throw new Error('Windows APPDATA is not available');
}

const keyDirectory = join(process.env.APPDATA, 'security-app-keys');
const privateKeyPath = join(keyDirectory, 'receipt-private.pem');
const publicKeyPath = join(keyDirectory, 'receipt-public.pem');

mkdirSync(keyDirectory, { recursive: true });

if (existsSync(privateKeyPath) || existsSync(publicKeyPath)) {
  throw new Error(
    'Receipt key files already exist; refusing to overwrite them',
  );
}

const { privateKey, publicKey } = generateKeyPairSync('ed25519', {
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
});

writeFileSync(privateKeyPath, privateKey, { flag: 'wx' });
writeFileSync(publicKeyPath, publicKey, { flag: 'wx' });

const challenge = Buffer.from('receipt-key-pair-check');
const signature = sign(null, challenge, privateKey);

if (!verify(null, challenge, publicKey, signature)) {
  throw new Error('Receipt key pair verification failed');
}

console.log('Receipt key pair created outside the project.');
console.log(`Private key path: ${privateKeyPath}`);
console.log(`Public key path: ${publicKeyPath}`);
console.log('Key pair self-check passed.');
