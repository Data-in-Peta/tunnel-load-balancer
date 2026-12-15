// Organization: Data in Peta
// Author: Arpana Shrivastva

import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  build: { outDir: 'dist', emptyOutDir: true },
  server: { port: 5181, proxy: { '/tlb_api': { target: 'https://127.0.0.1:11111', secure: false }, '/gui': { target: 'https://127.0.0.1:11111', secure: false } } }
})
