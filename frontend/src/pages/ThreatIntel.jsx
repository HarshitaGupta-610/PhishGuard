import { useCallback, useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Network, Radar, Search } from 'lucide-react'
import { api } from '../api'
import { fmtDate, riskColor } from '../lib'
import RiskGauge from '../components/RiskGauge.jsx'
import ThreatGraph, { GraphLegend } from '../components/ThreatGraph.jsx'
import { EvidenceList } from '../components/Evidence.jsx'
import { Caption, Empty, ErrorBox, Note, Panel, Spinner, StatusChip, VerdictChip, useToast } from '../components/ui.jsx'

function ProviderRow({ r }) {
  const bad = r.status === 'ok' && r.malicious
  return (
    <div className="row between" style={{ padding: '12px 22px', gap: 14, alignItems: 'flex-start' }}>
      <div><b style={{ textTransform: 'capitalize' }}>{r.provider}</b> <span className="sub">· {r.kind}</span>
        <div className="sub" style={{ marginTop: 3 }}>{r.status === 'unavailable' ? `Not checked: ${r.detail}` : r.detail || r.status}{r.cached && ' (cached)'}</div></div>
      {r.status === 'ok' ? <span className={`chip ${bad ? 'phishing' : r.suspicious ? 'suspicious' : 'ok'}`}>{bad ? 'malicious' : r.suspicious ? 'suspicious' : 'no detections'}</span> : <StatusChip status={r.status === 'not_found' ? 'info' : r.status} />}
    </div>
  )
}

export default function ThreatIntel() {
  const nav = useNavigate(), toast = useToast()
  const [q, setQ] = useState(''), [res, setRes] = useState(null), [busy, setBusy] = useState(false), [err, setErr] = useState(null)
  const [recent, setRecent] = useState([]), [graph, setGraph] = useState(null)
  const [urls, setUrls] = useState(false), [minRisk, setMinRisk] = useState(0)

  const loadRecent = useCallback(() => api.get('/api/threat-intel/lookups').then(setRecent).catch(() => {}), [])
  useEffect(() => { loadRecent() }, [loadRecent])
  useEffect(() => { api.get(`/api/threat-intel/graph?include_urls=${urls}&min_risk=${minRisk}&limit=60`).then(setGraph).catch(setErr) }, [urls, minRisk])

  const run = async (e, val) => {
    e?.preventDefault(); const v = (val ?? q).trim(); if (!v) return
    setBusy(true); setErr(null); setQ(v)
    try { setRes(await api.post('/api/threat-intel/lookup', { indicator: v })); loadRecent() } catch (x) { setErr(x); toast(x.message, 'err') } finally { setBusy(false) }
  }
  const onNode = (n) => { if (n.type === 'email') nav(`/app/investigations/${n.investigation_id}`); else if (n.type === 'domain') { run(null, n.label); window.scrollTo({ top: 0, behavior: 'smooth' }) } }

  return (
    <div className="page">
      <div className="page-head"><div><h1>Threat intelligence</h1><p className="sub" style={{ marginTop: 6 }}>Not sure about a link or website? Paste it to see whether it looks dangerous, without visiting it. Below, see how the websites in your investigated emails connect.</p></div></div>

      <Panel pad>
        <form className="row wrap" onSubmit={run}>
          <div style={{ flex: 1, minWidth: 260, position: 'relative' }}><Search size={17} style={{ position: 'absolute', left: 13, top: 13, color: 'var(--muted)' }} />
            <input className="input mono" style={{ paddingLeft: 38 }} value={q} onChange={(e) => setQ(e.target.value)} placeholder="https://paypa1-login.example/verify  or  paypa1-login.example" aria-label="Link or website name" /></div>
          <button className="btn btn-primary" disabled={busy || !q.trim()}>{busy ? <><Spinner /> Investigating…</> : <><Radar size={17} /> Check this link</>}</button>
        </form>
        {recent.length > 0 && <div className="row wrap" style={{ marginTop: 12, gap: 8 }}><span className="sub">Your recent checks:</span>{recent.slice(0, 6).map((r) => <button key={r.id} className="sample mono" onClick={() => run(null, r.indicator)} title={fmtDate(r.created_at)}>{r.indicator.replace(/^https?:\/\//, '').slice(0, 34)}</button>)}</div>}
        <div style={{ marginTop: 12 }}><ErrorBox error={err} /></div>
      </Panel>

      {res && <div className="grid split-dash" style={{ marginTop: 18 }}>
        <div className="stack">
          <Panel pad>
            <div className="row wrap" style={{ gap: 28 }}><RiskGauge score={res.risk.score} size={170} />
              <div style={{ flex: 1, minWidth: 220 }}><div className="row" style={{ marginBottom: 6 }}><VerdictChip verdict={res.risk.verdict} /><span className="chip">{res.kind}</span></div>
                <div className="mono" style={{ overflowWrap: 'anywhere', marginBottom: 8 }}>{res.indicator}</div>
                {res.analysis.lookalike?.brand && <Note kind="bad">Imitates <b>{res.analysis.lookalike.brand}</b> ({res.analysis.lookalike.legit_domain}): {res.analysis.lookalike.explanation}</Note>}</div></div>
          </Panel>
          <Panel title="Online reputation checks" icon={Network}>
            <Caption>Security services (VirusTotal and URLhaus) keep lists of websites already reported as dangerous. “Not checked” means that service could not be asked, not that the link is safe.</Caption>
            {res.providers_available.length === 0 && <div style={{ padding: '14px 22px 0' }}><Note kind="warn">No online reputation service is set up on this site, so this result is based only on PhishGuard's own look at the link's name and shape. Treat it as a hint, not a guarantee.</Note></div>}
            <div className="divide" style={{ paddingBottom: 6 }}>{[...res.url_intel, ...res.domain_intel].map((r, i) => <ProviderRow key={i} r={r} />)}
              {!res.url_intel.length && !res.domain_intel.length && <div className="empty">No provider results.</div>}</div>
          </Panel>
          <Panel title="What was found" icon={Search}><EvidenceList items={res.evidence} /></Panel>
        </div>
        <Panel title="How this link connects" icon={Network}><ThreatGraph nodes={res.graph.nodes} edges={res.graph.edges} height={300} /></Panel>
      </div>}

      <Panel title="Connections between your emails" icon={Network} className="" action={<div className="row wrap"><label className="row sub" style={{ gap: 6 }}><input type="checkbox" checked={urls} onChange={(e) => setUrls(e.target.checked)} /> show URLs</label>
        <select style={{ width: 150 }} value={minRisk} onChange={(e) => setMinRisk(+e.target.value)} aria-label="Minimum risk"><option value={0}>All emails</option><option value={40}>Risk ≥ 40</option><option value={70}>Risk ≥ 70</option></select></div>}>
        {graph ? (graph.nodes.length === 0
          ? <Empty icon={Network} title="Nothing to map yet">Once you have investigated some emails, the websites they mention appear here. If several suspicious emails point to the same website, they may come from the same scam campaign.</Empty>
          : <><Caption>Each email is linked to the websites it mentions. When several emails share a website, that website becomes a hub, which can reveal one scam campaign sending many messages.</Caption><ThreatGraph nodes={graph.nodes} edges={graph.edges} height={480} onNodeClick={onNode} /><GraphLegend />
            <div className="sub" style={{ padding: '0 22px 16px' }}>{graph.stats.emails} emails · {graph.stats.domains} websites · {graph.stats.shared_domains} shared by more than one email. Click an email to open it, or a website to check it. Drag nodes to rearrange.</div></>) : <div className="empty"><Spinner /></div>}
      </Panel>
    </div>
  )
}
