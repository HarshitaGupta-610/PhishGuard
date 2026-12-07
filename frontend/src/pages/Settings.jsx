import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { CheckCircle2, Cpu, ExternalLink, KeyRound, LogOut, Plug, RefreshCw, SlidersHorizontal, User, XCircle } from 'lucide-react'
import { api } from '../api'
import { useAuth } from '../auth.jsx'
import { Caption, ErrorBox, Loading, Note, Panel, Spinner, useToast } from '../components/ui.jsx'

export default function Settings() {
  const toast = useToast(), nav = useNavigate(), { user, logout } = useAuth()
  const [st, setSt] = useState(null), [prefs, setPrefs] = useState(null), [model, setModel] = useState(null)
  const [tests, setTests] = useState({}), [err, setErr] = useState(null), [saving, setSaving] = useState(false), [training, setTraining] = useState(false)

  useEffect(() => { Promise.all([api.get('/api/settings'), api.get('/api/settings/preferences'), api.get('/api/model/metrics')]).then(([a, b, c]) => { setSt(a); setPrefs(b); setModel(c) }).catch(setErr) }, [])
  if (err && !st) return <div className="page"><ErrorBox error={err} /></div>
  if (!st || !prefs) return <div className="page"><Loading /></div>

  const test = async (id) => {
    setTests((t) => ({ ...t, [id]: { busy: true } }))
    try {
      const r = await api.post(`/api/settings/test/${id}`)
      setTests((t) => ({ ...t, [id]: { ok: r.ok, message: r.message } }))
    } catch (e) {
      setTests((t) => ({ ...t, [id]: { ok: false, message: e.message } }))
    }
  }
  const save = async () => {
    if (prefs.threshold_suspicious >= prefs.threshold_phishing) { toast('The “Suspicious” level must be lower than the “Phishing” level.', 'err'); return }
    setSaving(true)
    try { setPrefs(await api.put('/api/settings/preferences', prefs)); toast('Preferences saved') } catch (e) { toast(e.message, 'err') } finally { setSaving(false) }
  }
  const retrain = async () => { if (!confirm('Retrain the detection model now? This takes a few seconds and affects every user of this site.')) return; setTraining(true); try { setModel(await api.post('/api/model/retrain')); toast('Model retrained') } catch (e) { toast(e.message, 'err') } finally { setTraining(false) } }
  const signOut = async () => { await logout(); nav('/', { replace: true }) }
  const set = (k, v) => setPrefs((p) => ({ ...p, [k]: v }))
  const cm = model?.confusion_matrix

  return (
    <div className="page">
      <div className="page-head"><div><h1>Settings</h1><p className="sub" style={{ marginTop: 6 }}>Your account, how PhishGuard checks your emails, and how its detection model performs.</p></div></div>
      <div className="stack" style={{ gap: 18 }}>
        <Panel title="Your account" icon={User} pad>
          <div className="row wrap between">
            <div><div>Signed in as <b>{user.username}</b></div><div className="sub" style={{ marginTop: 2 }}>Your investigations, lookups and preferences belong to this account and are private to it.</div></div>
            <button className="btn" onClick={signOut}><LogOut size={15} /> Sign out</button>
          </div>
        </Panel>

        <Panel title="Your preferences" icon={SlidersHorizontal} pad>
          <Caption>These apply to your investigations only.</Caption>
          <div className="divide">
            <label className="switch"><input type="checkbox" checked={prefs.use_external_intel} onChange={(e) => set('use_external_intel', e.target.checked)} /><div><b>Check links against online reputation lists</b><div className="sub">Asks VirusTotal and URLhaus whether the links and websites in your emails are already known to be dangerous. Only the links and website names are shared with them, never the email text. Turn this off to keep everything on this site.</div></div></label>
            <label className="switch"><input type="checkbox" checked={prefs.share_with_gemini} onChange={(e) => set('share_with_gemini', e.target.checked)} /><div><b>Allow AI-written explanations (Gemini)</b><div className="sub">Sends a short summary of the findings (titles, websites and scores, never the email text) to Google Gemini to help plan the checks and write the explanation. Without it, a built-in template writes the explanation.</div></div></label>
            <div className="grid g3" style={{ padding: '16px 0 4px' }}>
              <label className="field">Links checked per email: <b style={{ color: 'var(--text)' }}>{prefs.max_url_lookups}</b><input type="range" min="0" max="25" value={prefs.max_url_lookups} onChange={(e) => set('max_url_lookups', +e.target.value)} /><small>More links gives a fuller picture but takes longer.</small></label>
              <label className="field">“Phishing” level: <b style={{ color: 'var(--text)' }}>{prefs.threshold_phishing}</b><input type="range" min="40" max="95" value={prefs.threshold_phishing} onChange={(e) => set('threshold_phishing', +e.target.value)} /><small>An email scoring at or above this is labelled Phishing.</small></label>
              <label className="field">“Suspicious” level: <b style={{ color: 'var(--text)' }}>{prefs.threshold_suspicious}</b><input type="range" min="10" max="80" value={prefs.threshold_suspicious} onChange={(e) => set('threshold_suspicious', +e.target.value)} /><small>At or above this (but below the Phishing level) is labelled Suspicious.</small></label>
            </div>
          </div>
          <button className="btn btn-primary" style={{ marginTop: 12 }} disabled={saving} onClick={save}>{saving ? <Spinner /> : 'Save preferences'}</button>
        </Panel>

        <Panel title="Connected services" icon={Plug}>
          <Caption>PhishGuard can ask outside security services for a second opinion. Whoever runs this site sets them up; they are shared by everyone and their keys are never shown here.</Caption>
          <div className="divide">{st.integrations.map((i) => { const t = tests[i.id]; return (
            <div key={i.id} className="panel-pad row wrap between" style={{ gap: 16, alignItems: 'flex-start' }}>
              <div style={{ minWidth: 240, flex: 1 }}>
                <div className="row"><b>{i.name}</b>{i.configured ? <span className="chip ok"><CheckCircle2 size={13} /> active</span> : <span className="chip unavailable"><XCircle size={13} /> not set up</span>}</div>
                <div className="sub" style={{ marginTop: 4 }}>{i.purpose}{i.model && ` · model ${i.model}`}</div>
                {!i.configured && <div className="sub" style={{ marginTop: 4 }}>Not set up on this site, so checks that need it are shown as “not available” in your reports. <span className="mono"><KeyRound size={12} style={{ verticalAlign: -1 }} /> Site owner: set {i.env}</span></div>}
                {t && !t.busy && <div className="sub" style={{ marginTop: 6, color: t.ok ? 'var(--neon)' : 'var(--danger)' }}>{t.ok ? '✓' : '✗'} {t.message}</div>}</div>
              <div className="row">{!i.configured && <a className="btn btn-sm btn-ghost" href={i.get_key} target="_blank" rel="noreferrer">Get a key <ExternalLink size={13} /></a>}
                {i.configured && <button className="btn btn-sm" disabled={t?.busy} onClick={() => test(i.id)}>{t?.busy ? <Spinner size={14} /> : 'Test connection'}</button>}</div>
            </div>) })}</div>
          <div className="panel-pad"><Note>Without these services PhishGuard still works. It simply says which checks it could not do, and it lowers its confidence instead of guessing.</Note></div>
        </Panel>

        <Panel title="Detection model" icon={Cpu} action={st.retrain_enabled && <button className="btn btn-sm" disabled={training} onClick={retrain}>{training ? <><Spinner size={14} /> Training…</> : <><RefreshCw size={14} /> Retrain</>}</button>}>
          {model ? <div className="panel-pad stack">
            <Caption>One of PhishGuard's checks is a machine-learning model that reads the wording of an email. These scores come from a test on emails it had not seen before. <b>Precision</b>: when it flags an email, how often it is right. <b>Recall</b>: how many real phishing emails it catches. <b>F1</b> balances the two. <b>ROC AUC</b>: how well it tells phishing from genuine mail. For all four, 1.00 is perfect.</Caption>
            <div className="metric-grid">{[['Precision', model.precision], ['Recall', model.recall], ['F1-score', model.f1], ['ROC AUC', model.roc_auc]].map(([l, v]) => <div className="metric" key={l}><b>{v.toFixed(3)}</b><span>{l}</span></div>)}</div>
            <Note kind="warn">{model.data.note}</Note>
            <details className="more">
              <summary>Technical details</summary>
              <div className="row wrap" style={{ gap: 40, alignItems: 'flex-start' }}>
                <div><h4 style={{ marginBottom: 8 }}>Confusion matrix</h4><div className="cm"><div className="h" /><div className="h">pred. legit</div><div className="h">pred. phishing</div>
                  <div className="h">actual legit</div><div>{cm.tn} <span className="sub">TN</span></div><div style={{ color: 'var(--warn)' }}>{cm.fp} <span className="sub">FP</span></div>
                  <div className="h">actual phishing</div><div style={{ color: 'var(--danger)' }}>{cm.fn} <span className="sub">FN</span></div><div style={{ color: 'var(--neon)' }}>{cm.tp} <span className="sub">TP</span></div></div>
                  <p className="sub" style={{ marginTop: 8, maxWidth: 360 }}>TN: genuine mail correctly passed. FP: genuine mail wrongly flagged. FN: phishing missed. TP: phishing caught.</p></div>
                <dl className="kv" style={{ flex: 1, minWidth: 240 }}><dt>Algorithm</dt><dd>{model.model.replace('_', ' ')} on TF-IDF (1-2 grams)</dd><dt>Train / test rows</dt><dd>{model.train_rows} / {model.test_rows}</dd><dt>Split</dt><dd>{model.split}</dd><dt>Trained</dt><dd>{new Date(model.trained_at).toLocaleString()}</dd><dt>Data</dt><dd>{model.data.synthetic_rows} synthetic{model.data.external_rows ? ` + ${model.data.external_rows} external` : ''} rows</dd></dl>
              </div>
            </details>
          </div> : <Loading />}
        </Panel>
      </div>
    </div>
  )
}
