import { useEffect, useState } from 'react'
import { CheckCircle2, Cpu, ExternalLink, KeyRound, Plug, RefreshCw, SlidersHorizontal, XCircle } from 'lucide-react'
import { api } from '../api'
import { ErrorBox, Loading, Note, Panel, Spinner, useToast } from '../components/ui.jsx'

export default function Settings() {
  const toast = useToast()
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
  const save = async () => { setSaving(true); try { setPrefs(await api.put('/api/settings/preferences', prefs)); toast('Preferences saved') } catch (e) { toast(e.message, 'err') } finally { setSaving(false) } }
  const retrain = async () => { if (!confirm('Retrain the classifier now? This takes a few seconds.')) return; setTraining(true); try { setModel(await api.post('/api/model/retrain')); toast('Model retrained') } catch (e) { toast(e.message, 'err') } finally { setTraining(false) } }
  const set = (k, v) => setPrefs((p) => ({ ...p, [k]: v }))
  const cm = model?.confusion_matrix

  return (
    <div className="page">
      <div className="page-head"><div><h1>Settings</h1><p className="sub" style={{ marginTop: 6 }}>API configuration status, agent preferences and the ML model.</p></div></div>
      <div className="stack" style={{ gap: 18 }}>
        <Panel title="API integrations" icon={Plug}>
          <div className="divide">{st.integrations.map((i) => { const t = tests[i.id]; return (
            <div key={i.id} className="panel-pad row wrap between" style={{ gap: 16, alignItems: 'flex-start' }}>
              <div style={{ minWidth: 240, flex: 1 }}>
                <div className="row"><b>{i.name}</b>{i.configured ? <span className="chip ok"><CheckCircle2 size={13} /> key configured</span> : <span className="chip unavailable"><XCircle size={13} /> not configured</span>}</div>
                <div className="sub" style={{ marginTop: 4 }}>{i.purpose}{i.model && ` · model ${i.model}`}</div>
                <div className="sub mono" style={{ marginTop: 4 }}><KeyRound size={12} style={{ verticalAlign: -1 }} /> {i.env}</div>
                {t && !t.busy && <div className="sub" style={{ marginTop: 6, color: t.ok ? 'var(--neon)' : 'var(--danger)' }}>{t.ok ? '✓' : '✗'} {t.message}</div>}</div>
              <div className="row"><a className="btn btn-sm btn-ghost" href={i.get_key} target="_blank" rel="noreferrer">Get a key <ExternalLink size={13} /></a>
                <button className="btn btn-sm" disabled={!i.configured || t?.busy} onClick={() => test(i.id)}>{t?.busy ? <Spinner size={14} /> : 'Test connection'}</button></div>
            </div>) })}</div>
          <div className="panel-pad"><Note>Keys are read from the backend's environment (<code>.env</code>) and are never sent to or shown in the browser. Without them the agent still runs, and clearly marks reputation and AI explanation as unavailable.</Note></div>
        </Panel>

        <Panel title="Agent preferences" icon={SlidersHorizontal} pad>
          <div className="divide">
            <label className="switch"><input type="checkbox" checked={prefs.use_external_intel} onChange={(e) => set('use_external_intel', e.target.checked)} /><div><b>Use external threat intelligence</b><div className="sub">Query VirusTotal and URLhaus (read-only). URLs/domains are shared with those providers. Turn off to keep everything local.</div></div></label>
            <label className="switch"><input type="checkbox" checked={prefs.share_with_gemini} onChange={(e) => set('share_with_gemini', e.target.checked)} /><div><b>Allow Gemini explanations</b><div className="sub">Sends a redacted evidence summary (titles, domains, scores; never the email body) to Gemini for planning hints and the written explanation.</div></div></label>
            <div className="grid g3" style={{ padding: '16px 0 4px' }}>
              <label className="field">Reputation lookups per email: <b style={{ color: 'var(--text)' }}>{prefs.max_url_lookups}</b><input type="range" min="0" max="25" value={prefs.max_url_lookups} onChange={(e) => set('max_url_lookups', +e.target.value)} /></label>
              <label className="field">“Phishing” threshold: <b style={{ color: 'var(--text)' }}>{prefs.threshold_phishing}</b><input type="range" min="40" max="95" value={prefs.threshold_phishing} onChange={(e) => set('threshold_phishing', +e.target.value)} /></label>
              <label className="field">“Suspicious” threshold: <b style={{ color: 'var(--text)' }}>{prefs.threshold_suspicious}</b><input type="range" min="10" max="80" value={prefs.threshold_suspicious} onChange={(e) => set('threshold_suspicious', +e.target.value)} /></label>
            </div>
          </div>
          <button className="btn btn-primary" style={{ marginTop: 12 }} disabled={saving} onClick={save}>{saving ? <Spinner /> : 'Save preferences'}</button>
        </Panel>

        <Panel title="Phishing classifier" icon={Cpu} action={<button className="btn btn-sm" disabled={training} onClick={retrain}>{training ? <><Spinner size={14} /> Training…</> : <><RefreshCw size={14} /> Retrain</>}</button>}>
          {model ? <div className="panel-pad stack">
            <div className="metric-grid">{[['Precision', model.precision], ['Recall', model.recall], ['F1-score', model.f1], ['ROC AUC', model.roc_auc]].map(([l, v]) => <div className="metric" key={l}><b>{v.toFixed(3)}</b><span>{l}</span></div>)}</div>
            <div className="row wrap" style={{ gap: 40, alignItems: 'flex-start' }}>
              <div><h4 style={{ marginBottom: 8 }}>Confusion matrix</h4><div className="cm"><div className="h" /><div className="h">pred. legit</div><div className="h">pred. phishing</div>
                <div className="h">actual legit</div><div>{cm.tn} <span className="sub">TN</span></div><div style={{ color: 'var(--warn)' }}>{cm.fp} <span className="sub">FP</span></div>
                <div className="h">actual phishing</div><div style={{ color: 'var(--danger)' }}>{cm.fn} <span className="sub">FN</span></div><div style={{ color: 'var(--neon)' }}>{cm.tp} <span className="sub">TP</span></div></div></div>
              <dl className="kv" style={{ flex: 1, minWidth: 240 }}><dt>Algorithm</dt><dd>{model.model.replace('_', ' ')} on TF-IDF (1-2 grams)</dd><dt>Train / test rows</dt><dd>{model.train_rows} / {model.test_rows}</dd><dt>Split</dt><dd>{model.split}</dd><dt>Trained</dt><dd>{new Date(model.trained_at).toLocaleString()}</dd><dt>Data</dt><dd>{model.data.synthetic_rows} synthetic{model.data.external_rows ? ` + ${model.data.external_rows} external` : ''} rows</dd></dl>
            </div>
            <Note kind="warn">{model.data.note} Add real labelled CSVs (columns <code>text,label</code>) to <code>backend/data/external/</code> and retrain for production use.</Note>
          </div> : <Loading />}
        </Panel>
        <p className="sub">Database: {st.database} · max upload {st.max_upload_mb} MB</p>
      </div>
    </div>
  )
}
