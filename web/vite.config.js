import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// The API as published by docker compose. 127.0.0.1 rather than localhost:
// on Windows Node may resolve localhost to ::1, and the API only listens on IPv4.
const API_TARGET = process.env.API_PROXY_TARGET ?? 'http://127.0.0.1:3000'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    // Same rule as web/nginx.conf: /api/health -> http://api/health
    proxy: {
      '/api': {
        target: API_TARGET,
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/api/, ''),
      },
    },
  },
  test: {
    environment: 'jsdom',
    setupFiles: ['./src/test-setup.js'],
  },
})
