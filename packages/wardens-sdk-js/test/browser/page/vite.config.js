import { defineConfig } from 'vite'

export default defineConfig({
  optimizeDeps: { exclude: ['@vocdoni/wardens-sdk'] },
  build: { target: 'es2022', outDir: 'dist' },
})
