import react from '@vitejs/plugin-react'
import tsconfigPaths from 'vite-tsconfig-paths'
import { defineConfig } from 'vitest/config'

export default defineConfig({
  plugins: [tsconfigPaths(), react()],
  // Pre-bundling would move the SDK away from the .wasm and worker files it finds by URL.
  optimizeDeps: { exclude: ['@vocdoni/wardens-sdk'] },
  // The mock verifier worker (VITE_VERIFY_MOCK) is a module importing the SDK and the fixtures.
  worker: { format: 'es', plugins: () => [tsconfigPaths()] },
  server: {
    port: 3000,
    cors: true,
  },
  test: {
    environment: 'happy-dom',
    include: ['src/**/*.test.{ts,tsx}'],
    setupFiles: ['@vocdoni/wardens-ui/test/setup'],
  },
})
