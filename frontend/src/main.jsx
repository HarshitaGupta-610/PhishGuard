import React from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import '@fontsource-variable/bricolage-grotesque'
import '@fontsource-variable/instrument-sans'
import '@fontsource/ibm-plex-mono/400.css'
import '@fontsource/ibm-plex-mono/500.css'
import './styles/global.css'
import App from './App.jsx'
import { ToastProvider } from './components/ui.jsx'
import { AuthProvider } from './auth.jsx'

createRoot(document.getElementById('root')).render(
  <React.StrictMode><BrowserRouter><ToastProvider><AuthProvider><App /></AuthProvider></ToastProvider></BrowserRouter></React.StrictMode>
)

// Keep the branded loading screen up briefly so the scan animation is seen, then fade it out.
const boot = document.getElementById('boot')
if (boot) {
  const minMs = sessionStorage.getItem('pg-booted') ? 250 : 1300
  setTimeout(() => { boot.classList.add('hide'); setTimeout(() => boot.remove(), 600); try { sessionStorage.setItem('pg-booted', '1') } catch { /* private mode */ } }, minMs)
}
