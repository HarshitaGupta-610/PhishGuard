import { NavLink, Outlet, Link, useNavigate } from 'react-router-dom'
import { History, LayoutDashboard, LogOut, Network, ScanSearch, Settings } from 'lucide-react'
import Logo from './Logo.jsx'
import { useAuth } from '../auth.jsx'

const NAV = [
  { to: '/app', end: true, icon: LayoutDashboard, label: 'Dashboard', hint: 'Your overview' },
  { to: '/app/investigate', icon: ScanSearch, label: 'Investigate', hint: 'Check an email' },
  { to: '/app/threat-intel', icon: Network, label: 'Threat intel', hint: 'Check a link or website' },
  { to: '/app/history', icon: History, label: 'History', hint: 'Your past investigations' },
  { to: '/app/settings', icon: Settings, label: 'Settings', hint: 'Your account and preferences' },
]

export default function Layout() {
  const { user, logout } = useAuth(), nav = useNavigate()
  const signOut = async () => { await logout(); nav('/', { replace: true }) }
  return (
    <div className="shell">
      <aside className="rail">
        <Link to="/" className="brand"><Logo /> PhishGuard</Link>
        <nav aria-label="Main">
          {NAV.map(({ to, end, icon: I, label, hint }) => <NavLink key={to} to={to} end={end} title={hint}><I size={18} />{label}</NavLink>)}
        </nav>
        <div className="who">
          <span className="trunc" title={user?.username}>Signed in as <b>{user?.username}</b></span>
          <button className="btn btn-sm btn-ghost" onClick={signOut} title="Sign out"><LogOut size={14} /> Sign out</button>
        </div>
        <div className="foot">Don't just detect.<br />Investigate.</div>
      </aside>
      <main className="main">
        <div className="mobile-bar"><Logo size={28} /><b style={{ fontFamily: 'var(--font-display)' }}>PhishGuard</b>
          <button className="btn btn-sm btn-ghost signout" onClick={signOut} aria-label="Sign out"><LogOut size={14} /> Sign out</button></div>
        <Outlet />
      </main>
    </div>
  )
}
