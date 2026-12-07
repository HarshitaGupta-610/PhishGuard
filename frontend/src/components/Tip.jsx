import { useState } from 'react'
import { Lightbulb, X } from 'lucide-react'
import { useAuth } from '../auth.jsx'

/** A short first-time hint that the user can dismiss; the choice is remembered per account in this browser. */
export default function Tip({ id, title, children }) {
  const { user } = useAuth()
  const key = `pg-tip-${user?.id}-${id}`
  const [hidden, setHidden] = useState(() => { try { return localStorage.getItem(key) === '1' } catch { return false } })
  if (hidden) return null
  const dismiss = () => { setHidden(true); try { localStorage.setItem(key, '1') } catch { /* private mode: it simply comes back next time */ } }
  return (
    <div className="note tip" role="note">
      <Lightbulb size={17} />
      <div><b style={{ color: 'var(--text)' }}>{title}</b><div style={{ marginTop: 2 }}>{children}</div></div>
      <button className="btn btn-sm btn-ghost" onClick={dismiss} aria-label="Dismiss this tip"><X size={14} /></button>
    </div>
  )
}
