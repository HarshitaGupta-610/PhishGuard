import { useEffect, useRef } from 'react'
import { Brain, CheckCircle2, Compass, Gavel, Loader2, MinusCircle, Wrench, XCircle } from 'lucide-react'
import { StatusChip } from './ui'

const PHASE_ICON = { plan: Compass, tool: Wrench, reason: Brain, decide: Gavel }

function Icon({ step }) {
  if (step.status === 'running') return <Loader2 size={15} className="spin" />
  if (step.status === 'failed') return <XCircle size={15} />
  if (step.status === 'unavailable' || step.status === 'skipped') return <MinusCircle size={15} />
  const I = PHASE_ICON[step.phase] || CheckCircle2
  return <I size={15} />
}

/** Renders the agent's actual persisted steps (streamed live while the investigation runs). */
export default function AgentTrace({ steps = [], running = false, maxHeight }) {
  const end = useRef(null)
  useEffect(() => { if (running) end.current?.scrollIntoView({ block: 'nearest', behavior: 'smooth' }) }, [steps.length, running])
  return (
    <div className="trace" style={maxHeight ? { maxHeight, overflow: 'auto' } : undefined} aria-live="polite">
      {steps.map((s) => (
        <div key={s.id ?? s.seq} className={`step enter ${s.phase} ${s.status}`}>
          <div className="ic"><Icon step={s} /></div>
          <div>
            <div className="t">
              {s.title}
              {s.tool && <span className="mono" style={{ color: 'var(--dim)' }}>{s.tool}()</span>}
              {s.phase === 'tool' && s.status !== 'running' && s.status !== 'completed' && <StatusChip status={s.status} />}
              {s.duration_ms != null && s.phase === 'tool' && <span className="ms">{s.duration_ms} ms</span>}
            </div>
            {s.detail && s.status !== 'running' && <div className="d">{s.detail}</div>}
          </div>
        </div>
      ))}
      {running && steps.length === 0 && <div className="step plan running"><div className="ic"><Loader2 size={15} className="spin" /></div><div><div className="t pulse">Agent starting…</div></div></div>}
      <div ref={end} />
    </div>
  )
}
