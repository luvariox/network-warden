import { defineConfig } from 'vite'
import { svelte } from '@sveltejs/vite-plugin-svelte'

// The Go app serves dist/ (embedded in NetworkWarden.exe). During development run
// the exe, then `npm run dev` and open the Vite URL: API calls are proxied.
export default defineConfig({
  plugins: [svelte()],
  build: { outDir: 'dist', emptyOutDir: true, assetsInlineLimit: 0, chunkSizeWarningLimit: 800 },
  server: { proxy: { '/api': { target: 'http://127.0.0.1:8642', changeOrigin: true }, '/metrics': { target: 'http://127.0.0.1:8642', changeOrigin: true } } },
  test: { environment: 'node' },
})
