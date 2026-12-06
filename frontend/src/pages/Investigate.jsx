import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Ban, FileUp, Lock, ScanSearch, X } from 'lucide-react'
import { api } from '../api'
import { ErrorBox, Note, Panel, Spinner, useToast } from '../components/ui.jsx'

export default function Investigate() {
  const nav = useNavigate(), toast = useToast()
  const [raw, setRaw] = useState('')
  const [file, setFile] = useState(null)
  const [samples, setSamples] = useState([])
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState(null)
  const [over, setOver] = useState(false)
  const inp = useRef(null)

  useEffect(() => { api.get('/api/samples').then(setSamples).catch(() => {}) }, [])

  const pick = (f) => {
    if (!f) return
    if (!/\.(eml|txt)$/i.test(f.name)) { setErr(new Error('Only .eml (or .txt) files are supported.')); return }
    setErr(null); setFile(f); setRaw('')
  }
  const loadSample = async (name) => {
    try { const s = await api.get(`/api/samples/${name}`); setRaw(s.raw_email); setFile(null); setErr(null) } catch (e) { setErr(e) }
  }
  const submit = async () => {
    setBusy(true); setErr(null)
    try {
      const r = file ? await api.upload('/api/investigations/upload', file) : await api.post('/api/investigations', { raw_email: raw })
      nav(`/app/investigations/${r.id}`)
    } catch (e) { setErr(e); toast(e.message, 'err'); setBusy(false) }
  }
  const ready = file || raw.trim().length > 0

  return (
    <div className="page">
      <div className="page-head"><div><h1>Investigate an email</h1><p className="sub" style={{ marginTop: 6 }}>Paste the full message (with headers if you can) or upload an .eml file.</p></div></div>
      <div className="grid split-form" style={{ alignItems: 'start' }}>
        <Panel title="Email source" icon={FileUp}>
          <div className={`panel-pad stack scanbox ${busy ? 'scanning' : ''}`}>
            {file ? (
              <div className="note" style={{ justifyContent: 'space-between', alignItems: 'center' }}>
                <span className="mono">{file.name} · {(file.size / 1024).toFixed(1)} KB</span>
                <button className="btn btn-sm btn-ghost" onClick={() => setFile(null)}><X size={14} /> Remove</button>
              </div>
            ) : (
              <textarea rows={15} value={raw} onChange={(e) => setRaw(e.target.value)} spellCheck={false} aria-label="Raw email"
                placeholder={'Paste raw email here…\n\nFrom: "Security" <alerts@example.com>\nSubject: Verify your account\n\nDear customer, …'} />
            )}
            <div className={`drop ${over ? 'over' : ''}`} onClick={() => inp.current?.click()}
              onDragOver={(e) => { e.preventDefault(); setOver(true) }} onDragLeave={() => setOver(false)}
              onDrop={(e) => { e.preventDefault(); setOver(false); pick(e.dataTransfer.files[0]) }}>
              <FileUp size={20} style={{ verticalAlign: 'middle', marginRight: 8 }} />Drop an .eml file here or click to browse
              <input ref={inp} type="file" accept=".eml,.txt,message/rfc822" hidden onChange={(e) => pick(e.target.files[0])} />
            </div>
            <ErrorBox error={err} />
            <div className="row">
              <button className="btn btn-primary btn-lg" disabled={!ready || busy} onClick={submit}>{busy ? <><Spinner /> Starting agent…</> : <><ScanSearch size={18} /> Start investigation</>}</button>
              {raw && <button className="btn btn-ghost" onClick={() => setRaw('')}>Clear</button>}
            </div>
          </div>
        </Panel>

        <div className="stack">
          <Panel title="Try a sample" pad>
            <p className="sub" style={{ marginBottom: 12 }}>Fictional messages, from obvious phishing to legitimate mail that sounds scary.</p>
            <div className="samples">{samples.map((s) => <button key={s.name} className="sample" title={s.description} onClick={() => loadSample(s.name)}>{s.name.replace(/^\d+_/, '').replace(/_/g, ' ')}</button>)}</div>
          </Panel>
          <Panel title="Safety" icon={Lock} pad>
            <div className="stack">
              <Note icon={Ban}>Links are never opened and attachments are never executed. They are analysed as text, names and hashes only.</Note>
              <Note>Messages are stored locally in your PhishGuard database. If a Gemini key is set, only a redacted evidence summary (no email body) is sent, and you can turn that off in Settings.</Note>
            </div>
          </Panel>
        </div>
      </div>
    </div>
  )
}
