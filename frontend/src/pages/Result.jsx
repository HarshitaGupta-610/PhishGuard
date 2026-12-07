import { useCallback, useEffect, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { Activity, AlertTriangle, Brain, CheckCircle2, Download, Fingerprint, HelpCircle, Link2, ListChecks, Mail, MinusCircle, Paperclip, ShieldCheck, Trash2, Cpu, XCircle } from 'lucide-react'
import { api, streamInvestigation } from '../api'
import { fmtDate, riskColor, summarizeChecks, VERDICT_MEANING } from '../lib'
import AgentTrace from '../components/AgentTrace.jsx'
import RiskGauge from '../components/RiskGauge.jsx'
import { EvidenceList, HighlightedBody } from '../components/Evidence.jsx'
import { Caption, ErrorBox, Loading, Note, Panel, SevChip, VerdictChip, useToast } from '../components/ui.jsx'

function Breakdown({ r }) {
  const rows = [['Warning-sign rules', r.components.rules, r.weights.rules], ['Machine-learning text model', r.components.ml, r.weights.ml], ['Fuzzy logic (weighs partial signals)', r.components.fuzzy, r.weights.fuzzy]].filter((x) => x[1] != null)
  return (
    <div className="stack">
      {rows.map(([l, v, w]) => (
        <div key={l}><div className="row between sub"><span>{l} <span style={{ color: 'var(--dim)' }}>· weight {Math.round(w * 100)}%</span></span><b style={{ color: riskColor(v) }}>{Math.round(v)}</b></div>
          <div className="bar" style={{ marginTop: 6 }}><i style={{ width: `${v}%`, background: riskColor(v) }} /></div></div>
      ))}
      {r.adjustments.map((a, i) => <Note key={i} kind="bad" icon={AlertTriangle}>{a.reason}{a.floor ? ` — score raised to at least ${a.floor}` : ` — +${a.add}`}</Note>)}
    </div>
  )
}

function Intel({ items }) {
  if (!items?.length) return <span className="sub">not queried</span>
  return <div className="row wrap" style={{ gap: 6 }}>{items.map((i) => (
    <span key={i.provider} className={`chip ${i.status === 'ok' && i.malicious ? 'phishing' : i.status === 'ok' && i.suspicious ? 'suspicious' : i.status === 'ok' || i.status === 'not_found' ? 'ok' : i.status}`} title={i.detail}>
      {i.provider}: {i.status === 'ok' ? (i.malicious ? 'malicious' : i.suspicious ? 'suspicious' : 'clean') : i.status === 'not_found' ? 'no record' : i.status.replace('_', ' ')}</span>
  ))}</div>
}

function Checks({ steps }) {
  const checks = summarizeChecks(steps)
  if (!checks.length) return null
  const icon = { checked: <CheckCircle2 size={13} />, unavailable: <MinusCircle size={13} />, failed: <XCircle size={13} /> }
  return (
    <div className="checks">
      {checks.map((c) => (
        <span key={c.tool} className={`chip ${c.status === 'checked' ? 'ok' : c.status === 'failed' ? 'failed' : 'unavailable'}`} title={c.detail}>
          {icon[c.status]} {c.label}{c.count > 1 ? ` (${c.count})` : ''}{c.status === 'unavailable' ? ': not available' : c.status === 'failed' ? ': failed' : ''}
        </span>
      ))}
    </div>
  )
}

export default function Result() {
  const { id } = useParams(), nav = useNavigate(), toast = useToast()
  const [inv, setInv] = useState(null)
  const [err, setErr] = useState(null)

  const load = useCallback(() => api.get(`/api/investigations/${id}`).then(setInv).catch(setErr), [id])
  useEffect(() => { setInv(null); setErr(null); load() }, [load])

  const live = inv && (inv.status === 'queued' || inv.status === 'running')
  useEffect(() => {
    if (!live) return
    return streamInvestigation(id, (d) => setInv((p) => (p ? { ...p, status: d.status, steps: d.steps, subject: d.subject || p.subject, sender: d.sender || p.sender } : p)), load, load)
  }, [live, id, load])

  if (err) return <div className="page"><ErrorBox error={err} /><Link to="/app/history" className="btn" style={{ marginTop: 14 }}>Back to history</Link></div>
  if (!inv) return <div className="page"><Loading text="Loading investigation…" /></div>
  const r = inv.report
  const remove = async () => { if (!confirm('Delete this investigation and its report? This cannot be undone.')) return; await api.del(`/api/investigations/${id}`); toast('Investigation deleted'); nav('/app/history') }

  return (
    <div className="page">
      <div className="page-head">
        <div style={{ minWidth: 0 }}>
          <div className="row wrap" style={{ marginBottom: 8 }}>{live ? <span className="chip running"><Activity size={13} className="pulse" /> investigating…</span> : inv.status === 'failed' ? <span className="chip failed">failed</span> : <VerdictChip verdict={inv.verdict} />}
            {inv.source === 'seed' && <span className="chip">sample data</span>}<span className="sub mono">{inv.id.slice(0, 8)} · {fmtDate(inv.created_at)}</span></div>
          <h1 style={{ fontSize: 'clamp(1.4rem,2.6vw,2rem)', overflowWrap: 'anywhere' }}>{inv.subject || (live ? 'Parsing…' : '(no subject)')}</h1>
          <p className="sub" style={{ marginTop: 6 }}>{inv.sender ? `From ${inv.sender}` : inv.filename || ''}</p>
        </div>
        {r && <div className="row wrap">
          <a className="btn btn-sm btn-primary" href={`/api/investigations/${id}/report?format=md`} title="A readable text report you can keep, print or share"><Download size={15} /> Download report</a>
          <a className="btn btn-sm" href={`/api/investigations/${id}/report?format=json`} title="The same findings as structured data, for other tools"><Download size={15} /> Raw data (.json)</a>
          <button className="btn btn-sm btn-danger" onClick={remove}><Trash2 size={15} /> Delete</button></div>}
      </div>

      {inv.status === 'failed' && <div className="stack" style={{ marginBottom: 18 }}>
        <ErrorBox error="This investigation could not be completed." />
        <Note icon={HelpCircle}>{inv.error ? `What went wrong: ${inv.error}. ` : ''}Nothing was lost. You can start it again from the <Link to="/app/investigate">Investigate page</Link>. If the problem repeats, try pasting the full email text instead of a file.</Note>
      </div>}

      <div className="grid split" style={{ alignItems: 'start' }}>
        <div className="stack" style={{ minWidth: 0 }}>
          {!r && live && <Panel title="Investigating your email" icon={Activity} pad><p className="sub">PhishGuard is reading the message, looking at the sender and links, and weighing what it finds. Every step appears on the right as it happens. This page updates by itself, and the verdict will show up here when the check is done. You can safely leave: the result will be waiting in your History.</p></Panel>}
          {r && <>
            <Panel pad>
              <div className="row wrap" style={{ gap: 32, alignItems: 'center' }}>
                <RiskGauge score={r.risk_score} />
                <div style={{ flex: 1, minWidth: 240 }}>
                  <div className="row" style={{ marginBottom: 8, gap: 14 }}><h2 style={{ color: riskColor(r.risk_score) }}>{r.verdict_label}</h2><span className="chip" title={r.confidence_note}><HelpCircle size={13} /> confidence {Math.round(r.confidence)}%</span></div>
                  <h4 style={{ marginBottom: 4 }}>Why PhishGuard says this</h4>
                  <p style={{ color: '#cfe0d4' }}>{r.explanation.text}</p>
                  <p className="sub" style={{ marginTop: 6, fontSize: 12.5 }}>Written {r.explanation.source === 'gemini' ? 'with Google Gemini, using only the evidence below' : 'automatically from the evidence below'}.</p>
                </div>
              </div>
              <div className="stack" style={{ marginTop: 18 }}>
                <Note kind={r.verdict === 'phishing' ? 'bad' : r.verdict === 'suspicious' ? 'warn' : ''} icon={r.verdict === 'legitimate' ? ShieldCheck : AlertTriangle}><div><b>What this means for you:</b> {VERDICT_MEANING[r.verdict]}</div></Note>
                <p className="sub" style={{ fontSize: 12.5 }}>The <b>risk score</b> (0 to 100) goes up with the number and seriousness of the warning signs found. <b>Confidence</b> shows how sure PhishGuard is; it drops when something could not be checked.</p>
                <div><h4 style={{ marginBottom: 8 }}>What PhishGuard checked</h4><Checks steps={inv.steps} /></div>
              </div>
            </Panel>

            {r.missing_information.length > 0 && <Panel title="What could not be checked" icon={HelpCircle} pad><Caption>These gaps lower PhishGuard's confidence in the verdict.</Caption><div className="stack">{r.missing_information.map((m, i) => <Note key={i} kind="warn" icon={HelpCircle}>{m}</Note>)}</div></Panel>}

            <Panel title={`Evidence (${r.evidence.length})`} icon={ShieldCheck}><Caption>Each line is something PhishGuard noticed. A higher severity is a stronger warning sign, and the number on the right is how much it moved the score (green means it made the email look safer).</Caption><EvidenceList items={r.evidence} /></Panel>

            <Panel title="How the score was worked out" icon={Cpu} pad><Caption>Three separate methods each score the email from 0 to 100. The risk score blends them, giving more weight to some.</Caption><Breakdown r={r.score_breakdown} /></Panel>

            <Panel title="How the findings were combined" icon={Brain}>
              <div className="panel-pad stack">
                <Caption>Some warning signs matter more together than alone, for example urgent wording plus a link to a fake-looking website suggests password theft.</Caption>
                <h4>Conclusions drawn from several findings</h4>
                {r.inferences.length ? r.inferences.map((d, i) => (
                  <div key={i} className="note" style={{ display: 'block' }}><b className="mono" style={{ color: 'var(--text)' }}>{d.conclusion}</b> <span className="chip">{d.rule}</span> <SevChip sev={d.severity} />
                    <div style={{ marginTop: 4 }}>{d.text}. Because: {d.because.map((b) => <code key={b} style={{ marginRight: 6 }}>{b}</code>)}{d.because_not.length > 0 && <>and not: {d.because_not.map((b) => <code key={b} style={{ marginRight: 6 }}>{b}</code>)}</>}</div></div>
                )) : <p className="sub">No combination of findings pointed to a specific kind of attack.</p>}
                <h4 style={{ marginTop: 8 }}>Partial signals (fuzzy logic) · score {r.fuzzy.score}</h4>
                <p className="sub">Inputs: {Object.entries(r.fuzzy.inputs).map(([k, v]) => `${k.replace('_', ' ')} ${v}`).join(' · ')}</p>
                {r.fuzzy.fired.slice(0, 5).map((f) => <div key={f.rule} className="row sub"><span className="chip">{f.output}</span><span>{f.rule}</span><span className="spacer" /><span className="mono">strength {f.strength}</span></div>)}
              </div>
            </Panel>

            <Panel title="Email content" icon={Mail} action={r.ml?.probability != null && <span className="chip">ML phishing likelihood {Math.round(r.ml.probability * 100)}%</span>}>
              <HighlightedBody body={r.email.body_text} subject={r.email.subject} phrases={r.phrases} offset={r.email.subject_offset} />
              {r.ml?.top_terms?.length > 0 && <div className="panel-pad row wrap" style={{ borderTop: '1px solid var(--line-2)' }}><span className="sub">Terms that raised the ML score:</span>{r.ml.top_terms.map((t) => <span key={t.term} className="chip mono" title={`contribution ${t.weight}`}>{t.term}</span>)}</div>}
            </Panel>

            <Panel title={`Links (${r.urls.length})`} icon={Link2}><Caption>Links are listed as text only. PhishGuard never opens them.</Caption>
              {r.urls.length === 0 ? <div className="empty">No URLs found in this message.</div> : <div className="tbl-wrap"><table className="tbl"><thead><tr><th>URL (not opened)</th><th>Findings</th><th>Reputation</th></tr></thead><tbody>
                {r.urls.map((u) => <tr key={u.url}><td style={{ maxWidth: 320 }}><div className="mono" style={{ overflowWrap: 'anywhere' }}>{u.url}</div>{u.mismatch && <div className="sub" style={{ color: 'var(--danger)' }}>{u.mismatch_detail}</div>}</td>
                  <td><div className="row wrap" style={{ gap: 5 }}>{(u.analysis?.flags || []).map((f) => <span key={f.code} className={`chip ${f.severity}`} title={f.description}>{f.code.replace(/_/g, ' ')}</span>)}{!u.analysis?.flags?.length && !u.mismatch && <span className="chip ok">no red flags</span>}</div></td>
                  <td><Intel items={[...(u.intel || []), ...(u.host_intel || [])].filter((x, i, a) => a.findIndex((y) => y.provider === x.provider && y.kind === x.kind) === i)} /></td></tr>)}
              </tbody></table></div>}
            </Panel>

            <div className="grid g2">
              <Panel title="Is the sender genuine?" icon={Fingerprint} pad>
                <Caption>SPF, DKIM and DMARC are checks mail servers run to confirm who really sent a message. “fail” can mean the sender address was forged.</Caption>
                {r.authentication?.available ? <dl className="kv">
                  {['spf', 'dkim', 'dmarc'].map((k) => <><dt key={k + 'l'}>{k.toUpperCase()}</dt><dd key={k}>{r.authentication[k] ? <span className={`chip ${r.authentication[k] === 'pass' ? 'ok' : ['fail', 'softfail', 'permerror'].includes(r.authentication[k]) ? 'high' : ''}`}>{r.authentication[k]}</span> : <span className="sub">not reported</span>}</dd></>)}
                  <dt>DKIM aligned</dt><dd>{r.authentication.alignment?.dkim_aligned == null ? <span className="sub">n/a</span> : String(r.authentication.alignment.dkim_aligned)}</dd>
                  <dt>Return-Path aligned</dt><dd>{r.authentication.alignment?.return_path_aligned == null ? <span className="sub">n/a</span> : String(r.authentication.alignment.return_path_aligned)}</dd></dl>
                  : <Note icon={HelpCircle}>{r.authentication?.reason || 'Authentication was not assessed.'} Reported as unavailable, not as a pass.</Note>}
              </Panel>
              <Panel title="Sender details" icon={Mail} pad>
                <dl className="kv"><dt>From</dt><dd className="mono">{r.email.from?.raw || '—'}</dd><dt>Reply-To</dt><dd className="mono">{r.email.reply_to?.raw || '—'}</dd><dt>Return-Path</dt><dd className="mono">{r.email.return_path?.raw || '—'}</dd><dt>Headers</dt><dd>{r.email.headers_available ? `${r.email.received_hops} Received hop(s)` : 'not provided'}</dd></dl>
              </Panel>
            </div>

            {r.attachments?.length > 0 && <Panel title="Attachments (never opened)" icon={Paperclip}><div className="tbl-wrap"><table className="tbl"><thead><tr><th>File</th><th>Type</th><th>SHA-256</th><th>Findings</th></tr></thead><tbody>
              {r.attachments.map((a) => <tr key={a.sha256}><td className="mono">{a.filename}</td><td>{a.content_type}</td><td className="mono trunc">{a.sha256.slice(0, 16)}…</td><td>{a.issues?.length ? a.issues.map((x) => <span key={x} className="chip high" style={{ marginRight: 4 }}>{x.replace('_', ' ')}</span>) : <span className="chip ok">none by name/type</span>}</td></tr>)}</tbody></table></div></Panel>}

            <Panel title="Recommended actions" icon={ListChecks} pad><ul style={{ margin: 0, paddingLeft: 20, display: 'grid', gap: 6 }}>{r.recommended_actions.map((a) => <li key={a}>{a}</li>)}</ul>
              <h4 style={{ margin: '18px 0 8px' }}>Limitations of this analysis</h4><ul className="sub" style={{ margin: 0, paddingLeft: 20, display: 'grid', gap: 4 }}>{r.limitations.map((a) => <li key={a}>{a}</li>)}</ul></Panel>
          </>}
        </div>

        <div style={{ position: 'sticky', top: 18, minWidth: 0 }}>
          <Panel title="What the agent is doing" icon={Activity} action={live ? <span className="chip running">live</span> : <span className="chip">{inv.steps.length} steps</span>}>
            <Caption>Every check, in order. Nothing is hidden or skipped silently.</Caption>
            <AgentTrace steps={inv.steps} running={live} maxHeight="calc(100vh - 190px)" />
          </Panel>
        </div>
      </div>
    </div>
  )
}
