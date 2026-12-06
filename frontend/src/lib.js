export const VERDICT = {
  phishing: { label: 'Phishing', color: '#FF5C7A' },
  suspicious: { label: 'Suspicious', color: '#FFB84D' },
  legitimate: { label: 'Likely legitimate', color: '#39FF88' },
}
export const verdictLabel = (v) => (VERDICT[v] ? VERDICT[v].label : v || '—')
export const riskColor = (s) => (s >= 70 ? '#FF5C7A' : s >= 40 ? '#FFB84D' : '#39FF88')
export const fmtDate = (d) => d ? new Date(d).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—'
export const fmtDay = (d) => new Date(d + 'T00:00:00').toLocaleDateString(undefined, { month: 'short', day: 'numeric' })
export const pct = (x) => (x == null ? '—' : `${Math.round(x * 100)}%`)
export const sevColor = { critical: '#FF5C7A', high: '#FF5C7A', medium: '#FFB84D', low: '#B6FF5C', info: '#6FC2FF' }
export const NODE_COLORS = ['#5E7165', '#B6FF5C', '#FFB84D', '#FF8A5C', '#FF5C7A']
export const fmtShort = (d) => d ? new Date(d).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }) : '—'
