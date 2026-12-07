import { useState } from 'react'
import { Link, Navigate, useLocation, useNavigate } from 'react-router-dom'
import { Eye, EyeOff, Lock, LogIn, UserPlus } from 'lucide-react'
import Logo from '../components/Logo.jsx'
import { ErrorBox, Note, Spinner } from '../components/ui.jsx'
import { useAuth } from '../auth.jsx'

/** One screen for both "Sign in" and "Create account", built from the same panels and inputs as the rest of the app. */
export default function Auth({ mode }) {
  const isRegister = mode === 'register'
  const { user, login, register, expired } = useAuth()
  const nav = useNavigate(), loc = useLocation()
  const [username, setUsername] = useState(''), [password, setPassword] = useState(''), [show, setShow] = useState(false)
  const [busy, setBusy] = useState(false), [err, setErr] = useState(null)
  const dest = loc.state?.from || '/app'

  if (user) return <Navigate to={dest} replace />

  const submit = async (e) => {
    e.preventDefault(); setErr(null)
    if (isRegister && password.length < 8) { setErr(new Error('Your password needs at least 8 characters.')); return }
    setBusy(true)
    try { await (isRegister ? register : login)(username.trim(), password); nav(dest, { replace: true }) }
    catch (x) { setErr(x); setBusy(false) }
  }

  return (
    <div className="auth">
      <div className="auth-card">
        <Link to="/" className="brand"><Logo /> PhishGuard</Link>
        <section className="panel panel-pad enter">
          <h2>{isRegister ? 'Create your account' : 'Welcome back'}</h2>
          <p className="sub" style={{ margin: '6px 0 20px' }}>
            {isRegister ? 'Choose a username and password. No email address needed. Your investigations stay private to your account.' : 'Sign in to see your dashboard and your past investigations.'}
          </p>
          {expired && !isRegister && <div style={{ marginBottom: 14 }}><Note kind="warn">Your session ended, so please sign in again.</Note></div>}
          <form className="stack" onSubmit={submit}>
            <label className="field">Username
              <input className="input" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" autoCapitalize="none" spellCheck={false} maxLength={32} required autoFocus />
              {isRegister && <small>3 to 32 characters: letters, numbers, dots, dashes or underscores.</small>}
            </label>
            <label className="field">Password
              <span className="pw">
                <input className="input" type={show ? 'text' : 'password'} value={password} onChange={(e) => setPassword(e.target.value)} autoComplete={isRegister ? 'new-password' : 'current-password'} maxLength={128} required />
                <button type="button" className="btn btn-ghost btn-sm pw-toggle" onClick={() => setShow(!show)} aria-label={show ? 'Hide password' : 'Show password'}>{show ? <EyeOff size={16} /> : <Eye size={16} />}</button>
              </span>
              {isRegister && <small>At least 8 characters. A few random words make a strong password that is easy to remember.</small>}
            </label>
            <ErrorBox error={err} />
            <button className="btn btn-primary btn-lg" disabled={busy || !username.trim() || !password}>
              {busy ? <><Spinner /> {isRegister ? 'Creating account…' : 'Signing in…'}</> : isRegister ? <><UserPlus size={18} /> Create account</> : <><LogIn size={18} /> Sign in</>}
            </button>
          </form>
          <p className="sub" style={{ marginTop: 18, textAlign: 'center' }}>
            {isRegister ? <>Already have an account? <Link to="/login" state={loc.state}>Sign in</Link></> : <>New to PhishGuard? <Link to="/register" state={loc.state}>Create an account</Link></>}
          </p>
        </section>
        <p className="sub auth-foot"><Lock size={13} style={{ verticalAlign: -2 }} /> Passwords are stored as one-way hashes, never as plain text.</p>
      </div>
    </div>
  )
}
