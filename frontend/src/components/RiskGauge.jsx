import { riskColor } from '../lib'

/** Semi-circular risk gauge (0-100). */
export default function RiskGauge({ score, size = 190, label = 'risk score' }) {
  const r = 78, cx = 100, cy = 100, C = Math.PI * r
  const v = Math.max(0, Math.min(100, score ?? 0))
  const color = riskColor(v)
  return (
    <div className="gauge" style={{ width: size, height: size * 0.62 }}>
      <svg viewBox="0 0 200 124" width={size} height={size * 0.62} aria-hidden="true">
        <path d={`M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`} fill="none" stroke="var(--bg-4)" strokeWidth="14" strokeLinecap="round" />
        <path d={`M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`} fill="none" stroke={color} strokeWidth="14" strokeLinecap="round"
          strokeDasharray={`${(C * v) / 100} ${C}`} style={{ transition: 'stroke-dasharray .9s cubic-bezier(.2,.8,.2,1)', filter: `drop-shadow(0 0 8px ${color}88)` }} />
      </svg>
      <div className="val" style={{ bottom: 4 }}><b style={{ color }}>{score == null ? '—' : Math.round(v)}</b><span>{label}</span></div>
    </div>
  )
}
