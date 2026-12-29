import { defineConfig } from 'vite'

// optimizeDeps.exclude is what the README asks of Vite users: the worker and wasm URLs stay.
export default defineConfig({
  optimizeDeps: { exclude: ['@vocdoni/wardens-sdk'] },
  build: { target: 'es2022', outDir: 'dist' },
})
