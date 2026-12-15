// Organization: Data in Peta
// Author: Arpana Shrivastva

import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// `npm run dev` proxies the API to a local tunnellb-server (self-signed CA).
export default defineConfig({
  plugins: [react()],
  build: { outDir: 'dist', emptyOutDir: true, sourcemap: false, chunkSizeWarningLimit: 800 },
  server: {
    port: 5180,
    proxy: { '/tlb_api': { target: process.env.TLB_API ?? 'https://127.0.0.1:22222', secure: false, changeOrigin: false } }
  }
})
