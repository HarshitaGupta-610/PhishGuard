import { useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Bar, BarChart, CartesianGrid, Cell, Legend, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { Activity, BarChart3, Cpu, Globe, Inbox, ScanSearch } from 'lucide-react'
import { api } from '../api'
import { fmtShort, fmtDay, riskColor, VERDICT, VERDICT_LEGEND } from '../lib'
import { Caption, Empty, ErrorBox, Loading, Panel, VerdictChip } from '../components/ui.jsx'
import { useAuth } from '../auth.jsx'

const tip = { contentStyle: { background: '#16221B', border: '1px solid rgba(57,255,136,.25)', borderRadius: 10, color: '#EEF5F0', fontSize: 13 }, cursor: { fill: 'rgba(57,255,136,.06)' } }
const axis = { stroke: '#5E7165', fontSize: 12, tickLine: false, axisLine: false }

export default function Dashboard() {
  const [s, setS] = useState(null), [err, setErr] = useState(null), nav = useNavigate(), { user } = useAuth()
  useEffect(() => {
    const load = () => api.get('/api/dashboard/stats').then(setS).catch(setErr)
    load(); const t = setInterval(load, 8000); return () => clearInterval(t)
  }, [])
  if (err && !s) return <div className="page"><ErrorBox error={err} /></div>
  if (!s) return <div className="page"><Loading text="Loading analytics…" /></div>
  if (s.total === 0) return (
    <div className="page">
      <div className="page-head"><div><h1>Welcome, {user.username}</h1><p className="sub" style={{ marginTop: 6 }}>Your dashboard fills up as you check emails. Here is how to get started.</p></div></div>
      <Panel>
        <div className="howto">
          <div><span className="num">1</span><div><b>Add an email</b><span className="sub">Paste a suspicious message, or upload it as an .eml file.</span></div></div>
          <div><span className="num">2</span><div><b>Watch it being checked</b><span className="sub">PhishGuard looks at the sender, the links and the wording, and shows each step as it happens.</span></div></div>
          <div><span className="num">3</span><div><b>Get a clear answer</b><span className="sub">You get a risk score, the evidence behind it and what to do next.</span></div></div>
        </div>
        <div className="panel-pad row wrap" style={{ borderTop: '1px solid var(--line-2)' }}>
          <Link className="btn btn-primary" to="/app/investigate"><ScanSearch size={17} /> Investigate your first email</Link>
          <span className="sub">Not sure what to try? The Investigate page has safe sample emails.</span>
        </div>
      </Panel>
    </div>
  )
  const pie = Object.entries(s.verdicts).map(([k, v]) => ({ name: VERDICT[k].label, value: v, color: VERDICT[k].color }))
  const m = s.model

  return (
    <div className="page">
      <div className="page-head">
        <div><h1>Dashboard</h1><p className="sub" style={{ marginTop: 6 }}>An overview of the emails you have checked and what turned up{s.running > 0 && <> · <span style={{ color: 'var(--lime)' }}>{s.running} being checked now</span></>}</p></div>
        <Link className="btn btn-primary" to="/app/investigate"><ScanSearch size={17} /> New investigation</Link>
      </div>

      <div className="panel strip" style={{ marginBottom: 18 }}>
        <div><div className="n">{s.completed}</div><div className="l">investigations completed</div></div>
        <div><div className="n" style={{ color: VERDICT.phishing.color }}>{s.verdicts.phishing}</div><div className="l">classified as phishing</div></div>
        <div><div className="n" style={{ color: VERDICT.suspicious.color }}>{s.verdicts.suspicious}</div><div className="l">suspicious, needs review</div></div>
        <div><div className="n" style={{ color: s.avg_risk != null ? riskColor(s.avg_risk) : undefined }}>{s.avg_risk ?? '—'}</div><div className="l">average risk score (0 to 100)</div></div>
      </div>
      <p className="sub" style={{ margin: '-6px 2px 18px' }}>{VERDICT_LEGEND}</p>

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
          <Caption>How many of your emails fall into each score range. 0 means no warning signs, 100 means almost certainly phishing.</Caption>
          <div style={{ height: 200 }}><ResponsiveContainer><BarChart data={s.risk_distribution} margin={{ left: -22 }}><XAxis dataKey="range" {...axis} /><YAxis allowDecimals={false} {...axis} /><Tooltip {...tip} />
            <Bar dataKey="count" name="Emails" radius={[5, 5, 0, 0]}>{s.risk_distribution.map((d, i) => <Cell key={i} fill={riskColor(i * 20 + 10)} />)}</Bar></BarChart></ResponsiveContainer></div>
        </Panel>
        <Panel title="Top evidence categories" icon={Globe} pad>
          <Caption>The kinds of warning signs that came up most often.</Caption>
          {s.evidence_categories.length ? <div className="stack">{s.evidence_categories.slice(0, 6).map((c) => { const max = s.evidence_categories[0].count; return (
            <div key={c.category}><div className="row between sub"><span>{c.category}</span><b style={{ color: 'var(--text)' }}>{c.count}</b></div><div className="bar" style={{ marginTop: 5 }}><i style={{ width: `${(c.count / max) * 100}%` }} /></div></div>) })}</div> : <Empty title="No warning signs yet">Warning signs found in your emails will be counted here.</Empty>}
        </Panel>
        <Panel title="Senders of flagged emails" icon={Inbox} pad>
          <Caption>Websites that sent you emails marked suspicious or phishing.</Caption>
          {s.top_sender_domains.length ? <div className="divide">{s.top_sender_domains.map((d) => <div key={d.domain} className="row between" style={{ padding: '9px 0' }}><span className="mono trunc" style={{ maxWidth: 220 }}>{d.domain}</span><span className="chip phishing">{d.count}</span></div>)}</div> : <Empty title="Nothing flagged">Good news: none of your checked emails came from a flagged sender.</Empty>}
        </Panel>
      </div>

      <div className="grid split-dash">
        <Panel title="Recent investigations" icon={Inbox} action={<Link to="/app/history" className="btn btn-sm btn-ghost">View all</Link>}>
          {s.recent.length === 0 ? <Empty icon={Inbox} title="No investigations yet">Your latest investigations will appear here.</Empty> :
            <div className="tbl-wrap"><table className="tbl"><thead><tr><th>Subject</th><th>Verdict</th><th>Risk</th><th>When</th></tr></thead><tbody>
              {s.recent.map((i) => <tr key={i.id} className="click" onClick={() => nav(`/app/investigations/${i.id}`)}>
                <td><div className="trunc" style={{ maxWidth: 240, fontWeight: 600 }}>{i.subject || i.filename || '(parsing…)'}</div><div className="sub trunc mono" style={{ maxWidth: 240 }}>{i.sender}</div></td>
                <td>{i.status === 'completed' ? <VerdictChip verdict={i.verdict} /> : <span className="chip running">{i.status}</span>}</td>
                <td><b style={{ color: i.risk_score != null ? riskColor(i.risk_score) : undefined }}>{i.risk_score != null ? Math.round(i.risk_score) : '—'}</b></td>
                <td className="sub" style={{ whiteSpace: 'nowrap' }}>{fmtShort(i.created_at)}</td></tr>)}
            </tbody></table></div>}
        </Panel>
        <Panel title="How accurate is the detection model?" icon={Cpu} pad>
          {m ? <><Caption>One of the checks is a machine-learning model. These scores come from a test on emails it had not seen: precision is how often an email it flagged really was phishing, recall is how many real phishing emails it caught (1.00 is perfect).</Caption><div className="metric-grid" style={{ gridTemplateColumns: 'repeat(2,1fr)' }}>
            {[['Precision', m.precision], ['Recall', m.recall], ['F1', m.f1], ['ROC AUC', m.roc_auc]].map(([l, v]) => <div className="metric" key={l}><b>{v.toFixed(2)}</b><span>{l}</span></div>)}</div>
            <p className="sub" style={{ marginTop: 12 }}>Model: {m.model.replace('_', ' ')}. It was trained mostly on made-up example emails, so real-world accuracy may be lower. More detail is in Settings.</p></> : <Empty title="No model metrics" />}
        </Panel>
      </div>
    </div>
  )
}
