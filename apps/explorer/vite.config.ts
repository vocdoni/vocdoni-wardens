import react from '@vitejs/plugin-react'
import tsconfigPaths from 'vite-tsconfig-paths'
import { defineConfig } from 'vitest/config'

export default defineConfig({
  plugins: [tsconfigPaths(), react()],
  // The verifier worker imports the wasm-bindgen package dynamically, which needs ES output.
  worker: { format: 'es', plugins: () => [tsconfigPaths()] },
  server: {
    port: 3000,
    cors: true,
  },
  test: {
    environment: 'happy-dom',
    include: ['src/**/*.test.{ts,tsx}'],
    setupFiles: ['src/test/setup.ts'],
  },
})
