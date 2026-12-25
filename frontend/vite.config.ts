import { defineConfig } from 'vite'
export default defineConfig({
  publicDir: false,
  build: { assetsDir: 'ui-assets' },
  server: {
    host: '127.0.0.1',
    proxy: {
      '^/(assets|health|openapi\\.json|docs|providers|buckets|rules|scans|reports|history)(/|\\?|$)':
        'http://127.0.0.1:' + (process.env.AUDIT_API_PORT || '8000'),
    },
  },
})
