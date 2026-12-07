import { useCallback, useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { ArrowDown, ArrowUp, History as HistoryIcon, Search, Trash2 } from 'lucide-react'
import { api } from '../api'
import { fmtDate, riskColor } from '../lib'
import { Empty, ErrorBox, Loading, Panel, VerdictChip, useToast } from '../components/ui.jsx'

const PAGE = 15
export default function History() {
  const nav = useNavigate(), toast = useToast()
  const [q, setQ] = useState(''), [dq, setDq] = useState(''), [verdict, setVerdict] = useState(''), [sort, setSort] = useState('created_at'), [order, setOrder] = useState('desc'), [page, setPage] = useState(0)
  const [data, setData] = useState(null), [err, setErr] = useState(null)

  useEffect(() => { const t = setTimeout(() => { setDq(q); setPage(0) }, 300); return () => clearTimeout(t) }, [q])
  const load = useCallback(() => {
    const p = new URLSearchParams({ sort, order, limit: PAGE, offset: page * PAGE }); if (dq) p.set('q', dq); if (verdict) p.set('verdict', verdict)
    api.get(`/api/investigations?${p}`).then((d) => { setData(d); setErr(null) }).catch(setErr)
  }, [dq, verdict, sort, order, page])
  useEffect(() => { load() }, [load])

  const toggle = (col) => { if (sort === col) setOrder(order === 'desc' ? 'asc' : 'desc'); else { setSort(col); setOrder('desc') }; setPage(0) }
  const del = async (e, id) => { e.stopPropagation(); if (!confirm('Delete this investigation and its report? This cannot be undone.')) return; try { await api.del(`/api/investigations/${id}`); toast('Investigation deleted'); load() } catch (x) { toast(x.message, 'err') } }
  const Arrow = ({ c }) => sort === c ? (order === 'desc' ? <ArrowDown size={13} /> : <ArrowUp size={13} />) : null
  const pages = data ? Math.max(1, Math.ceil(data.total / PAGE)) : 1

  return (
    <div className="page">
      <div className="page-head"><div><h1>Investigation history</h1><p className="sub" style={{ marginTop: 6 }}>Every email you have checked, saved to your account. Click a row to open its full report.</p></div></div>
      <Panel>
        <div className="panel-pad row wrap" style={{ borderBottom: '1px solid var(--line-2)' }}>
          <div style={{ position: 'relative', flex: 1, minWidth: 220 }}><Search size={16} style={{ position: 'absolute', left: 12, top: 13, color: 'var(--muted)' }} /><input className="input" style={{ paddingLeft: 36 }} placeholder="Search by subject, sender, website or file name" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search" /></div>
          <div className="seg" role="group" aria-label="Verdict filter">{[['', 'All'], ['phishing', 'Phishing'], ['suspicious', 'Suspicious'], ['legitimate', 'Legitimate']].map(([v, l]) => <button key={v} className={verdict === v ? 'on' : ''} onClick={() => { setVerdict(v); setPage(0) }}>{l}</button>)}</div>
        </div>
        <ErrorBox error={err} />
        {!data ? <Loading /> : data.items.length === 0 ? (data.total === 0 && !dq && !verdict
          ? <Empty icon={HistoryIcon} title="Nothing here yet">Every email you investigate is saved here so you can find it again. <div style={{ marginTop: 14 }}><Link className="btn btn-primary" to="/app/investigate">Investigate an email</Link></div></Empty>
          : <Empty icon={HistoryIcon} title="No matching investigations">Try a different search, or choose “All” above.</Empty>) :
          <div className="tbl-wrap"><table className="tbl"><thead><tr><th>Subject / sender</th><th>Verdict</th>
            <th style={{ cursor: 'pointer' }} onClick={() => toggle('risk_score')} title="Risk score from 0 (no warning signs) to 100 (almost certainly phishing). Click to sort."><span className="row" style={{ gap: 4 }}>Risk <Arrow c="risk_score" /></span></th><th title="How sure PhishGuard is about the verdict">Confidence</th>
            <th style={{ cursor: 'pointer' }} onClick={() => toggle('created_at')}><span className="row" style={{ gap: 4 }}>Date <Arrow c="created_at" /></span></th><th /></tr></thead><tbody>
            {data.items.map((i) => <tr key={i.id} className="click" onClick={() => nav(`/app/investigations/${i.id}`)}>
              <td><div className="trunc" style={{ fontWeight: 600, maxWidth: 380 }}>{i.subject || i.filename || '(no subject)'}</div><div className="sub mono trunc" style={{ maxWidth: 380 }}>{i.sender || '—'}{i.source === 'seed' && ' · sample'}{i.source === 'upload' && ' · uploaded'}</div></td>
              <td>{i.status === 'completed' ? <VerdictChip verdict={i.verdict} /> : <span className={`chip ${i.status === 'failed' ? 'failed' : 'running'}`}>{i.status}</span>}</td>
              <td><b style={{ color: i.risk_score != null ? riskColor(i.risk_score) : undefined }}>{i.risk_score != null ? Math.round(i.risk_score) : '—'}</b></td>
              <td className="sub">{i.confidence != null ? `${Math.round(i.confidence)}%` : '—'}</td><td className="sub" style={{ whiteSpace: 'nowrap' }}>{fmtDate(i.created_at)}</td>
              <td><button className="btn btn-sm btn-ghost btn-danger" aria-label="Delete this investigation" title="Delete" onClick={(e) => del(e, i.id)}><Trash2 size={14} /></button></td></tr>)}
          </tbody></table></div>}
        {data && <div className="panel-pad row between" style={{ borderTop: '1px solid var(--line-2)' }}><span className="sub">{data.total} investigation{data.total === 1 ? '' : 's'}</span>
          <div className="row"><button className="btn btn-sm" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</button><span className="sub">Page {page + 1} of {pages}</span><button className="btn btn-sm" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>Next</button></div></div>}
      </Panel>
    </div>
  )
}
