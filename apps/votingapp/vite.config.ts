import react from '@vitejs/plugin-react'
import tsconfigPaths from 'vite-tsconfig-paths'
import { defineConfig } from 'vitest/config'

export default defineConfig({
  plugins: [tsconfigPaths(), react()],
  // Pre-bundling would move the SDK away from the .wasm and worker files it finds by URL.
  optimizeDeps: { exclude: ['@vocdoni/wardens-sdk'] },
  worker: { format: 'es' },
  server: {
    port: 3001,
    cors: true,
  },
  test: {
    environment: 'happy-dom',
    include: ['src/**/*.test.{ts,tsx}'],
    setupFiles: ['@vocdoni/wardens-ui/test/setup'],
  },
})
