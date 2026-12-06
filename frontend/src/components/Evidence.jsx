import { SevChip } from './ui'

export function EvidenceList({ items = [] }) {
  if (!items.length) return <div className="empty">No evidence items were produced.</div>
  return (
    <div className="divide">
      {items.map((e) => (
        <div className="ev" key={e.id}>
          <SevChip sev={e.severity} />
          <div><div className="ttl">{e.title}</div><div className="det">{e.detail}</div>
            <div className="sub mono" style={{ marginTop: 4, fontSize: 11.5 }}>source: {e.tool}</div></div>
          <div className={`pts ${e.points < 0 ? 'neg' : ''}`} title="Contribution to the rule score">{e.points > 0 ? '+' : ''}{e.points}</div>
        </div>
      ))}
    </div>
  )
}

/** Email text with suspicious phrases highlighted. `offset` accounts for the subject line prepended during analysis. */
export function HighlightedBody({ body = '', subject = '', phrases = [], offset = 0 }) {
  const full = `${subject}\n${body}`
  const sorted = [...phrases].sort((a, b) => a.start - b.start)
  const out = []
  let pos = offset
  sorted.forEach((p, i) => {
    if (p.start < pos) return
    out.push(full.slice(pos, p.start))
    out.push(<mark key={i} className={p.severity} title={p.category.replace('_', ' ')}>{full.slice(p.start, p.end)}</mark>)
    pos = p.end
  })
  out.push(full.slice(pos))
  return <div className="email-body">{out}</div>
}
