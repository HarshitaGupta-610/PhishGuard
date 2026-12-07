import { createContext, useCallback, useContext, useState } from 'react'
import { AlertTriangle, Info, Loader2, SearchX } from 'lucide-react'
import { verdictLabel } from '../lib'

export const VerdictChip = ({ verdict }) => verdict
  ? <span className={`chip ${verdict}`}><span className={`dot ${verdict === 'phishing' ? 'high' : verdict === 'suspicious' ? 'medium' : ''}`} style={verdict === 'legitimate' ? { background: 'var(--neon)' } : {}} />{verdictLabel(verdict)}</span>
  : <span className="chip">—</span>
export const SevChip = ({ sev }) => <span className={`chip ${sev}`}>{sev}</span>
export const StatusChip = ({ status }) => <span className={`chip ${status}`}>{status === 'ok' ? 'checked' : status.replace('_', ' ')}</span>

export const Spinner = ({ size = 18 }) => <Loader2 size={size} className="spin" aria-label="Loading" />
export const Loading = ({ text = 'Loading…' }) => <div className="empty"><Spinner size={22} /><div>{text}</div></div>
export const Empty = ({ icon: Icon = SearchX, title, children }) => (
  <div className="empty"><Icon size={30} /><h3 style={{ color: 'var(--text)', marginBottom: 6 }}>{title}</h3><div>{children}</div></div>
)
export const ErrorBox = ({ error }) => error ? <div className="note bad" role="alert"><AlertTriangle size={17} /><div>{String(error.message || error)}</div></div> : null
export const Caption = ({ children }) => <p className="sub caption">{children}</p>
export const Note = ({ kind = '', icon: Icon = Info, children }) => <div className={`note ${kind}`}><Icon size={17} /><div>{children}</div></div>

export function Panel({ title, icon: Icon, action, children, pad = false, className = '' }) {
  return (
    <section className={`panel ${className}`}>
      {title && <div className="panel-head"><h3>{Icon && <Icon size={18} />}{title}</h3>{action}</div>}
      <div className={pad ? 'panel-pad' : ''}>{children}</div>
    </section>
  )
}

const ToastCtx = createContext(() => {})
export const useToast = () => useContext(ToastCtx)
export function ToastProvider({ children }) {
  const [items, setItems] = useState([])
  const push = useCallback((msg, kind = '') => {
    const id = Math.random()
    setItems((x) => [...x, { id, msg, kind }])
    setTimeout(() => setItems((x) => x.filter((i) => i.id !== id)), 4200)
  }, [])
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="toasts" role="status" aria-live="polite">{items.map((t) => <div key={t.id} className={`toast ${t.kind}`}>{t.msg}</div>)}</div>
    </ToastCtx.Provider>
  )
}
