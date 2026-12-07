import { createContext, useContext, useEffect, useMemo, useRef, useState } from 'react'
import { Navigate, Outlet, useLocation } from 'react-router-dom'
import { api } from './api'
import { Loading } from './components/ui.jsx'

const AuthCtx = createContext(null)
export const useAuth = () => useContext(AuthCtx)

/** Knows who is signed in. `user` is undefined while the session is being checked, null when signed out. */
export function AuthProvider({ children }) {
  const [user, setUser] = useState(undefined)
  const [expired, setExpired] = useState(false)
  const current = useRef(user)
  current.current = user

  useEffect(() => {
    api.get('/api/auth/me').then(setUser).catch(() => setUser(null))
    const onExpired = () => { if (current.current) setExpired(true); setUser(null) }  // only a signed-in user can have a session "end"
    window.addEventListener('pg:signed-out', onExpired)
    return () => window.removeEventListener('pg:signed-out', onExpired)
  }, [])

  const value = useMemo(() => ({
    user, expired,
    login: async (username, password) => { setUser(await api.post('/api/auth/login', { username, password })); setExpired(false) },
    register: async (username, password) => { setUser(await api.post('/api/auth/register', { username, password })); setExpired(false) },
    logout: async () => { try { await api.post('/api/auth/logout') } catch { /* nothing to undo if the session already ended */ } setExpired(false); setUser(null) },
  }), [user, expired])

  return <AuthCtx.Provider value={value}>{children}</AuthCtx.Provider>
}

/** Wraps every page that shows personal data. Signed-out visitors are sent to sign in and brought back afterwards. */
export function RequireAuth() {
  const { user } = useAuth()
  const loc = useLocation()
  if (user === undefined) return <div className="auth"><Loading text="Checking your session…" /></div>
  if (!user) return <Navigate to="/login" replace state={{ from: loc.pathname + loc.search }} />
  return <Outlet />
}
