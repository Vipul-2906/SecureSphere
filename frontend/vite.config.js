import { defineConfig } from 'vite';
export default defineConfig({
  base: '/dashboard/',
  build: { outDir: '../backend/app/dashboard', emptyOutDir: true, sourcemap: false },
  server: { proxy: { '/api': 'http://127.0.0.1:8000' } },
});
