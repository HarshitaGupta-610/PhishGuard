import { NavLink, Outlet, Link } from 'react-router-dom'
import { History, LayoutDashboard, Network, ScanSearch, Settings } from 'lucide-react'
import Logo from './Logo.jsx'

const NAV = [
  { to: '/app', end: true, icon: LayoutDashboard, label: 'Dashboard' },
  { to: '/app/investigate', icon: ScanSearch, label: 'Investigate' },
  { to: '/app/threat-intel', icon: Network, label: 'Threat intel' },
  { to: '/app/history', icon: History, label: 'History' },
  { to: '/app/settings', icon: Settings, label: 'Settings' },
]

export default function Layout() {
  return (
    <div className="shell">
      <aside className="rail">
        <Link to="/" className="brand"><Logo /> PhishGuard</Link>
        <nav aria-label="Main">
          {NAV.map(({ to, end, icon: I, label }) => <NavLink key={to} to={to} end={end}><I size={18} />{label}</NavLink>)}
        </nav>
        <div className="foot">Don't just detect.<br />Investigate.</div>
      </aside>
      <main className="main"><div className="mobile-bar"><Logo size={28} /><b style={{ fontFamily: 'var(--font-display)' }}>PhishGuard</b></div><Outlet /></main>
    </div>
  )
}
