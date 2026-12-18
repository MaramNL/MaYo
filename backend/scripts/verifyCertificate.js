import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { inspectServerCertificate } from '../services/certificateService.js';

if (!process.env.LOCALAPPDATA) {
  throw new Error('Windows LOCALAPPDATA is not available');
}

const serverPem = readFileSync(
  new URL('../certs/localhost.pem', import.meta.url),
  'utf8',
);
const caPem = readFileSync(
  join(process.env.LOCALAPPDATA, 'mkcert', 'rootCA.pem'),
  'utf8',
);

const result = inspectServerCertificate({
  serverPem,
  caPem,
  hostname: 'localhost',
});

console.log(`Subject: ${result.subject}`);
console.log(`Issuer: ${result.issuer}`);
console.log(`Valid from: ${result.validFrom}`);
console.log(`Valid to: ${result.validTo}`);
console.log(`Hostname valid: ${result.hostnameValid}`);
console.log(`CA chain valid: ${result.chainValid}`);
console.log(`Certificate valid: ${result.valid}`);

if (!result.valid) {
  process.exitCode = 1;
}