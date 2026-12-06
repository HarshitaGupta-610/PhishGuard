import { useEffect, useMemo, useRef, useState } from 'react'
import { NODE_COLORS } from '../lib'

/** Small dependency-free force-directed graph (SVG). Drag nodes, hover for details, click to open. */
export default function ThreatGraph({ nodes: inNodes, edges: inEdges, height = 460, onNodeClick }) {
  const wrap = useRef(null)
  const [w, setW] = useState(0)
  const [, setTick] = useState(0)
  const [tip, setTip] = useState(null)
  const sim = useRef({ nodes: [], edges: [] })
  const drag = useRef(null)
  const raf = useRef(0)

  useEffect(() => {
    const ro = new ResizeObserver((e) => setW(Math.max(320, e[0].contentRect.width)))
    if (wrap.current) ro.observe(wrap.current)
    return () => ro.disconnect()
  }, [])

  const key = useMemo(() => JSON.stringify([inNodes.map((n) => n.id), inEdges.map((e) => e.source + e.target)]), [inNodes, inEdges])

  useEffect(() => {
    if (!w) return
    const prev = new Map(sim.current.nodes.map((n) => [n.id, n]))
    const nodes = inNodes.map((n, i) => {
      const o = prev.get(n.id)
      const a = (i / Math.max(1, inNodes.length)) * Math.PI * 2
      return { ...n, x: o?.x ?? w / 2 + Math.cos(a) * 140, y: o?.y ?? height / 2 + Math.sin(a) * 110, vx: 0, vy: 0 }
    })
    const byId = new Map(nodes.map((n) => [n.id, n]))
    const edges = inEdges.map((e) => ({ ...e, s: byId.get(e.source), t: byId.get(e.target) })).filter((e) => e.s && e.t)
    sim.current = { nodes, edges }
    let alpha = 1
    cancelAnimationFrame(raf.current)
    const step = () => {
      const { nodes, edges } = sim.current
      for (let i = 0; i < nodes.length; i++) for (let j = i + 1; j < nodes.length; j++) {
        const a = nodes[i], b = nodes[j]
        let dx = b.x - a.x, dy = b.y - a.y, d2 = dx * dx + dy * dy + 0.01
        const f = (2400 / d2) * alpha, d = Math.sqrt(d2)
        dx /= d; dy /= d
        a.vx -= dx * f; a.vy -= dy * f; b.vx += dx * f; b.vy += dy * f
      }
      edges.forEach((e) => {
        const dx = e.t.x - e.s.x, dy = e.t.y - e.s.y, d = Math.sqrt(dx * dx + dy * dy) + 0.01
        const f = (d - 95) * 0.02 * alpha
        e.s.vx += (dx / d) * f; e.s.vy += (dy / d) * f; e.t.vx -= (dx / d) * f; e.t.vy -= (dy / d) * f
      })
      nodes.forEach((n) => {
        n.vx += (w / 2 - n.x) * 0.004 * alpha; n.vy += (height / 2 - n.y) * 0.006 * alpha
        if (drag.current?.id !== n.id) { n.x += n.vx; n.y += n.vy }
        n.vx *= 0.82; n.vy *= 0.82
        n.x = Math.max(24, Math.min(w - 24, n.x)); n.y = Math.max(24, Math.min(height - 24, n.y))
      })
      alpha = Math.max(alpha * 0.985, drag.current ? 0.25 : 0.02)
      setTick((t) => t + 1)
      if (alpha > 0.03 || drag.current) raf.current = requestAnimationFrame(step)
    }
    if (!window.matchMedia('(prefers-reduced-motion: reduce)').matches) raf.current = requestAnimationFrame(step)
    else { for (let i = 0; i < 220; i++) { /* settle instantly */ alpha *= 0.985; } step() }
    return () => cancelAnimationFrame(raf.current)
    // eslint-disable-next-line
  }, [key, w, height])

  const move = (e) => {
    if (!drag.current) return
    const r = wrap.current.getBoundingClientRect()
    const n = sim.current.nodes.find((x) => x.id === drag.current.id)
    if (n) { n.x = e.clientX - r.left; n.y = e.clientY - r.top }
  }
  const { nodes, edges } = sim.current
  const shape = (n) => {
    const c = NODE_COLORS[Math.min(4, n.risk ?? 0)]
    const common = { fill: c + '33', stroke: c, strokeWidth: 1.6 }
    if (n.type === 'email') { const s = 11 + Math.min(4, n.count || 1); return <rect x={-s} y={-s * 0.78} width={s * 2} height={s * 1.56} rx="4" {...common} /> }
    if (n.type === 'url') return <path d="M0 -9 L9 0 L0 9 L-9 0Z" {...common} />
    if (n.type === 'brand') return <circle r="9" fill="none" stroke="#6FC2FF" strokeDasharray="3 3" strokeWidth="1.6" />
    return <circle r={8 + Math.min(8, (n.count || 1) * 1.6)} {...common} />
  }
  return (
    <div className="graph" ref={wrap} style={{ height }} onPointerMove={move} onPointerUp={() => (drag.current = null)} onPointerLeave={() => { drag.current = null; setTip(null) }}>
      <svg width={w || 1} height={height} role="img" aria-label="Threat relationship graph">
        {edges.map((e, i) => <line key={i} x1={e.s.x} y1={e.s.y} x2={e.t.x} y2={e.t.y} stroke={e.kind === 'imitates' ? '#6FC2FF' : '#39FF88'} strokeOpacity={e.kind === 'imitates' ? 0.7 : 0.45} strokeDasharray={e.kind === 'imitates' ? '4 4' : undefined} />)}
        {nodes.map((n) => (
          <g key={n.id} transform={`translate(${n.x},${n.y})`} style={{ cursor: onNodeClick ? 'pointer' : 'grab' }}
            onPointerDown={(e) => { drag.current = { id: n.id, moved: false }; e.currentTarget.setPointerCapture?.(e.pointerId) }}
            onPointerUp={() => { if (onNodeClick && drag.current && !drag.current.moved) onNodeClick(n) }}
            onPointerMove={() => { if (drag.current) drag.current.moved = true }}
            onPointerEnter={() => setTip(n)} onPointerOut={() => setTip(null)}>
            {shape(n)}
            <text y={n.type === 'domain' ? 22 + Math.min(8, (n.count || 1) * 1.6) - 8 : 24} textAnchor="middle" fontSize="10.5" fill="#8FA396" style={{ pointerEvents: 'none' }}>{n.label.length > 22 ? n.label.slice(0, 21) + '…' : n.label}</text>
          </g>
        ))}
      </svg>
      {tip && <div className="gtip" style={{ left: Math.min(w - 270, (tip.x || 0) + 16), top: Math.max(6, (tip.y || 0) - 10) }}>
        <b>{tip.type}</b>: {tip.label}{tip.score != null && <> · risk {Math.round(tip.score)}</>}{tip.count > 1 && tip.type === 'domain' && <> · seen in {tip.count} links/emails</>}
      </div>}
      {!nodes.length && <div className="empty" style={{ position: 'absolute', inset: 0, display: 'grid', placeContent: 'center' }}>Nothing to graph yet.</div>}
    </div>
  )
}

export const GraphLegend = () => (
  <div className="legend" style={{ padding: '12px 22px' }}>
    <span><i style={{ background: NODE_COLORS[0] }} />no flags</span><span><i style={{ background: NODE_COLORS[2] }} />suspicious</span><span><i style={{ background: NODE_COLORS[4] }} />high risk</span>
    <span>▭ email &nbsp; ● domain &nbsp; ◆ URL &nbsp; ◌ imitated brand</span>
  </div>
)
