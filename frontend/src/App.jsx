import { Navigate, Route, Routes } from 'react-router-dom'
import Layout from './components/Layout.jsx'
import Landing from './pages/Landing.jsx'
import Auth from './pages/Auth.jsx'
import Dashboard from './pages/Dashboard.jsx'
import Investigate from './pages/Investigate.jsx'
import Result from './pages/Result.jsx'
import ThreatIntel from './pages/ThreatIntel.jsx'
import History from './pages/History.jsx'
import Settings from './pages/Settings.jsx'
import { RequireAuth } from './auth.jsx'

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Landing />} />
      <Route path="/login" element={<Auth mode="login" />} />
      <Route path="/register" element={<Auth mode="register" />} />
      <Route element={<RequireAuth />}>
        <Route path="/app" element={<Layout />}>
          <Route index element={<Dashboard />} />
          <Route path="investigate" element={<Investigate />} />
          <Route path="investigations/:id" element={<Result />} />
          <Route path="threat-intel" element={<ThreatIntel />} />
          <Route path="history" element={<History />} />
          <Route path="settings" element={<Settings />} />
        </Route>
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  )
}
