import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Ban, FileUp, Lock, ScanSearch, X } from 'lucide-react'
import { api } from '../api'
import { ErrorBox, Note, Panel, Spinner, useToast } from '../components/ui.jsx'
import Tip from '../components/Tip.jsx'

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
    if (!/\.(eml|txt)$/i.test(f.name)) { setErr(new Error('Only .eml (or .txt) files can be checked. In your mail app, save or export the message as an .eml file, or paste its text instead.')); return }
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
      <div className="page-head"><div><h1>Investigate an email</h1><p className="sub" style={{ marginTop: 6 }}>Add a message you are unsure about. PhishGuard checks it the way a security analyst would and tells you whether it looks like a scam.</p></div></div>
      <Tip id="investigate" title="First time here?">
        Paste the whole email below, or upload it as an .eml file. If you can, include the technical headers: they let PhishGuard check whether the sender is genuine. You will see every step of the check as it happens.
      </Tip>
      <div className="grid split-form" style={{ alignItems: 'start' }}>
        <Panel title="1. Add the email" icon={FileUp}>
          <div className={`panel-pad stack scanbox ${busy ? 'scanning' : ''}`}>
            {file ? (
              <div className="note" style={{ justifyContent: 'space-between', alignItems: 'center' }}>
                <span className="mono">{file.name} · {(file.size / 1024).toFixed(1)} KB</span>
                <button className="btn btn-sm btn-ghost" onClick={() => setFile(null)}><X size={14} /> Remove</button>
              </div>
            ) : (
              <textarea rows={15} value={raw} onChange={(e) => setRaw(e.target.value)} spellCheck={false} aria-label="Email text"
                placeholder={'Paste the email here…\n\nFrom: "Security" <alerts@example.com>\nSubject: Verify your account\n\nDear customer, …'} />
            )}
            <div className={`drop ${over ? 'over' : ''}`} onClick={() => inp.current?.click()}
              onDragOver={(e) => { e.preventDefault(); setOver(true) }} onDragLeave={() => setOver(false)}
              onDrop={(e) => { e.preventDefault(); setOver(false); pick(e.dataTransfer.files[0]) }}>
              <FileUp size={20} style={{ verticalAlign: 'middle', marginRight: 8 }} />Or drop an .eml file here, or click to choose one
              <input ref={inp} type="file" accept=".eml,.txt,message/rfc822" hidden onChange={(e) => pick(e.target.files[0])} />
            </div>
            <details className="more">
              <summary>Where do I find the full email?</summary>
              <ul className="sub" style={{ margin: 0, paddingLeft: 20, display: 'grid', gap: 6 }}>
                <li><b>Gmail:</b> open the message, click the three dots, choose “Show original”, then “Copy to clipboard” and paste it here.</li>
                <li><b>Outlook on the web:</b> open the message, choose the three dots, then View, then “View message source”, and copy it.</li>
                <li><b>Apple Mail:</b> open the message and choose View, then Message, then Raw Source.</li>
                <li><b>Other mail apps:</b> many let you drag a message to your desktop to save it as an .eml file. If not, copy the text of the email and paste it here.</li>
              </ul>
            </details>
            <ErrorBox error={err} />
            <div className="row wrap">
              <button className="btn btn-primary btn-lg" disabled={!ready || busy} onClick={submit}>{busy ? <><Spinner /> Starting…</> : <><ScanSearch size={18} /> Start investigation</>}</button>
              {raw && <button className="btn btn-ghost" onClick={() => setRaw('')}>Clear</button>}
              {!ready && !busy && <span className="sub">Add an email above to begin.</span>}
            </div>
          </div>
        </Panel>

        <div className="stack">
          <Panel title="Or try a sample" pad>
            <p className="sub" style={{ marginBottom: 12 }}>Made-up messages, from obvious scams to genuine mail that merely sounds urgent. Click one to load it, then start the investigation.</p>
            <div className="samples">{samples.map((s) => <button key={s.name} className="sample" title={s.description} onClick={() => loadSample(s.name)}>{s.name.replace(/^\d+_/, '').replace(/_/g, ' ')}</button>)}</div>
          </Panel>
          <Panel title="Your privacy and safety" icon={Lock} pad>
            <div className="stack">
              <Note icon={Ban}>PhishGuard never opens links or attachments. It only reads them as text and file details, so it is safe to check a dangerous email here.</Note>
              <Note>Your emails are saved to your account only, so you can find them again under History. Nobody else can see them, and you can delete any investigation.</Note>
              <Note>If this site has online reputation or AI services set up, links and domains may be sent to VirusTotal and URLhaus, and a short summary of the findings (never the email text) to Google Gemini. You can switch these off in Settings.</Note>
            </div>
          </Panel>
        </div>
      </div>
    </div>
  )
}
