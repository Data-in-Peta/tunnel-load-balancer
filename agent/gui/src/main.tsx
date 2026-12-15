// Organization: Data in Peta
// Author: Arpana Shrivastva

import '@fontsource-variable/inter/wght.css'
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import App from './App'
import './styles.css'
import './agent.css'
import '../../../common/gui/design.css'

try {
  const t = localStorage.getItem('tlb-agent-theme')
  if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t
} catch {
  /* storage unavailable */
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>
)
