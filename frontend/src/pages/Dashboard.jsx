import { useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Bar, BarChart, CartesianGrid, Cell, Legend, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { Activity, BarChart3, Cpu, Globe, Inbox, ScanSearch } from 'lucide-react'
import { api } from '../api'
import { fmtShort, fmtDay, riskColor, VERDICT } from '../lib'
import { Empty, ErrorBox, Loading, Panel, VerdictChip } from '../components/ui.jsx'

const tip = { contentStyle: { background: '#16221B', border: '1px solid rgba(57,255,136,.25)', borderRadius: 10, color: '#EEF5F0', fontSize: 13 }, cursor: { fill: 'rgba(57,255,136,.06)' } }
const axis = { stroke: '#5E7165', fontSize: 12, tickLine: false, axisLine: false }

export default function Dashboard() {
  const [s, setS] = useState(null), [err, setErr] = useState(null), nav = useNavigate()
  useEffect(() => {
    const load = () => api.get('/api/dashboard/stats').then(setS).catch(setErr)
    load(); const t = setInterval(load, 8000); return () => clearInterval(t)
  }, [])
  if (err && !s) return <div className="page"><ErrorBox error={err} /></div>
  if (!s) return <div className="page"><Loading text="Loading analytics…" /></div>
  const pie = Object.entries(s.verdicts).map(([k, v]) => ({ name: VERDICT[k].label, value: v, color: VERDICT[k].color }))
  const m = s.model

  return (
    <div className="page">
      <div className="page-head">
        <div><h1>Dashboard</h1><p className="sub" style={{ marginTop: 6 }}>Investigation activity and threat analytics{s.running > 0 && <> · <span style={{ color: 'var(--lime)' }}>{s.running} running</span></>}</p></div>
        <Link className="btn btn-primary" to="/app/investigate"><ScanSearch size={17} /> New investigation</Link>
      </div>

      <div className="panel strip" style={{ marginBottom: 18 }}>
        <div><div className="n">{s.completed}</div><div className="l">investigations completed</div></div>
        <div><div className="n" style={{ color: VERDICT.phishing.color }}>{s.verdicts.phishing}</div><div className="l">classified as phishing</div></div>
        <div><div className="n" style={{ color: VERDICT.suspicious.color }}>{s.verdicts.suspicious}</div><div className="l">suspicious, needs review</div></div>
        <div><div className="n" style={{ color: s.avg_risk != null ? riskColor(s.avg_risk) : undefined }}>{s.avg_risk ?? '—'}</div><div className="l">average risk score</div></div>
      </div>

      <div className="grid split-dash" style={{ marginBottom: 18 }}>
        <Panel title="Verdicts over the last 14 days" icon={BarChart3} pad>
          <div style={{ height: 270 }}><ResponsiveContainer>
            <BarChart data={s.trend.map((t) => ({ ...t, day: fmtDay(t.date) }))} margin={{ left: -18, top: 6 }}>
              <CartesianGrid stroke="rgba(238,245,240,.06)" vertical={false} /><XAxis dataKey="day" {...axis} interval={1} /><YAxis allowDecimals={false} {...axis} />
              <Tooltip {...tip} /><Legend wrapperStyle={{ fontSize: 12.5, color: '#8FA396' }} />
              <Bar dataKey="phishing" name="Phishing" stackId="a" fill={VERDICT.phishing.color} /><Bar dataKey="suspicious" name="Suspicious" stackId="a" fill={VERDICT.suspicious.color} />
              <Bar dataKey="legitimate" name="Legitimate" stackId="a" fill={VERDICT.legitimate.color} radius={[4, 4, 0, 0]} />
            </BarChart></ResponsiveContainer></div>
        </Panel>
        <Panel title="Verdict mix" icon={Activity} pad>
          <div style={{ height: 270 }}><ResponsiveContainer>
            <PieChart><Pie data={pie} dataKey="value" innerRadius={58} outerRadius={92} paddingAngle={3} stroke="none">{pie.map((p) => <Cell key={p.name} fill={p.color} />)}</Pie><Tooltip {...tip} /><Legend wrapperStyle={{ fontSize: 12.5, color: '#8FA396' }} /></PieChart>
          </ResponsiveContainer></div>
        </Panel>
      </div>

      <div className="grid g3" style={{ marginBottom: 18 }}>
        <Panel title="Risk score distribution" icon={BarChart3} pad>
          <div style={{ height: 200 }}><ResponsiveContainer><BarChart data={s.risk_distribution} margin={{ left: -22 }}><XAxis dataKey="range" {...axis} /><YAxis allowDecimals={false} {...axis} /><Tooltip {...tip} />
            <Bar dataKey="count" name="Emails" radius={[5, 5, 0, 0]}>{s.risk_distribution.map((d, i) => <Cell key={i} fill={riskColor(i * 20 + 10)} />)}</Bar></BarChart></ResponsiveContainer></div>
        </Panel>
        <Panel title="Top evidence categories" icon={Globe} pad>
          {s.evidence_categories.length ? <div className="stack">{s.evidence_categories.slice(0, 6).map((c) => { const max = s.evidence_categories[0].count; return (
            <div key={c.category}><div className="row between sub"><span>{c.category}</span><b style={{ color: 'var(--text)' }}>{c.count}</b></div><div className="bar" style={{ marginTop: 5 }}><i style={{ width: `${(c.count / max) * 100}%` }} /></div></div>) })}</div> : <Empty title="No evidence yet" />}
        </Panel>
        <Panel title="Senders of flagged emails" icon={Inbox} pad>
          {s.top_sender_domains.length ? <div className="divide">{s.top_sender_domains.map((d) => <div key={d.domain} className="row between" style={{ padding: '9px 0' }}><span className="mono trunc" style={{ maxWidth: 220 }}>{d.domain}</span><span className="chip phishing">{d.count}</span></div>)}</div> : <Empty title="None flagged" />}
        </Panel>
      </div>

      <div className="grid split-dash">
        <Panel title="Recent investigations" icon={Inbox} action={<Link to="/app/history" className="btn btn-sm btn-ghost">View all</Link>}>
          {s.recent.length === 0 ? <Empty icon={Inbox} title="No investigations yet">Paste an email to start.</Empty> :
            <div className="tbl-wrap"><table className="tbl"><thead><tr><th>Subject</th><th>Verdict</th><th>Risk</th><th>When</th></tr></thead><tbody>
              {s.recent.map((i) => <tr key={i.id} className="click" onClick={() => nav(`/app/investigations/${i.id}`)}>
                <td><div className="trunc" style={{ maxWidth: 240, fontWeight: 600 }}>{i.subject || i.filename || '(parsing…)'}</div><div className="sub trunc mono" style={{ maxWidth: 240 }}>{i.sender}</div></td>
                <td>{i.status === 'completed' ? <VerdictChip verdict={i.verdict} /> : <span className="chip running">{i.status}</span>}</td>
                <td><b style={{ color: i.risk_score != null ? riskColor(i.risk_score) : undefined }}>{i.risk_score != null ? Math.round(i.risk_score) : '—'}</b></td>
                <td className="sub" style={{ whiteSpace: 'nowrap' }}>{fmtShort(i.created_at)}</td></tr>)}
            </tbody></table></div>}
        </Panel>
        <Panel title="Classifier (held-out test)" icon={Cpu} pad>
          {m ? <><div className="metric-grid" style={{ gridTemplateColumns: 'repeat(2,1fr)' }}>
            {[['Precision', m.precision], ['Recall', m.recall], ['F1', m.f1], ['ROC AUC', m.roc_auc]].map(([l, v]) => <div className="metric" key={l}><b>{v.toFixed(2)}</b><span>{l}</span></div>)}</div>
            <p className="sub" style={{ marginTop: 12 }}>Model: {m.model.replace('_', ' ')}. Trained mostly on synthetic data; see Settings for the confusion matrix and caveats.</p></> : <Empty title="No model metrics" />}
        </Panel>
      </div>
    </div>
  )
}
