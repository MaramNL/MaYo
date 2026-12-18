import { createServer } from 'node:https';
import { readFileSync } from 'node:fs';
import { createApp } from './app.js';
import { openDatabase } from './database/connection.js';
import { config } from './config/env.js';

const tlsOptions = {
  key: readFileSync(new URL('./certs/localhost-key.pem', import.meta.url)),
  cert: readFileSync(new URL('./certs/localhost.pem', import.meta.url)),
};

const db = openDatabase();
const app = createApp({ db });
const server = createServer(tlsOptions, app);

server.listen(config.port, () => {
  console.log(`HTTPS API listening at https://localhost:${config.port} (${config.nodeEnv})`);
});