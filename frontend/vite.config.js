import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

const frontendDirectory = dirname(fileURLToPath(import.meta.url))
const certificateDirectory = resolve(frontendDirectory, '..', 'backend', 'certs')

export default defineConfig({
  plugins: [react()],
  server: {
    https: {
      key: readFileSync(resolve(certificateDirectory, 'localhost-key.pem')),
      cert: readFileSync(resolve(certificateDirectory, 'localhost.pem')),
    },
  },
})