export const VERDICT = {
  phishing: { label: 'Phishing', color: '#FF5C7A' },
  suspicious: { label: 'Suspicious', color: '#FFB84D' },
  legitimate: { label: 'Likely legitimate', color: '#39FF88' },
}
export const verdictLabel = (v) => (VERDICT[v] ? VERDICT[v].label : v || '—')
export const riskColor = (s) => (s >= 70 ? '#FF5C7A' : s >= 40 ? '#FFB84D' : '#39FF88')
export const fmtDate = (d) => d ? new Date(d).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—'
export const fmtDay = (d) => new Date(d + 'T00:00:00').toLocaleDateString(undefined, { month: 'short', day: 'numeric' })
export const pct = (x) => (x == null ? '—' : `${Math.round(x * 100)}%`)
export const sevColor = { critical: '#FF5C7A', high: '#FF5C7A', medium: '#FFB84D', low: '#B6FF5C', info: '#6FC2FF' }
export const NODE_COLORS = ['#5E7165', '#B6FF5C', '#FFB84D', '#FF8A5C', '#FF5C7A']
export const fmtShort = (d) => d ? new Date(d).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }) : '—'

// ---- plain-language explanations shown across the app
export const VERDICT_MEANING = {
  phishing: 'This email shows strong signs of being a scam. Do not click its links, open its attachments or reply to it. The recommended actions below tell you what to do next.',
  suspicious: 'This email has warning signs, but not enough to be certain. Do not act on it until you have checked with the sender through another channel you already trust, such as a phone number from their official website.',
  legitimate: 'No significant warning signs were found. Normal caution still applies, especially if the message asks for money, passwords or urgent action.',
}
export const VERDICT_LEGEND = 'Phishing = very likely a scam · Suspicious = warning signs, verify before acting · Likely legitimate = no significant warning signs'

// What each investigation step is called for a non-technical reader.
export const TOOL_LABELS = {
  parse_email: 'Email structure',
  analyze_content: 'Wording and pressure tactics',
  extract_urls: 'Links in the message',
  analyze_domain: 'Website names (lookalikes)',
  check_url_reputation: 'Link reputation',
  check_domain_reputation: 'Website reputation',
  check_email_authentication: 'Sender verification (SPF / DKIM / DMARC)',
  analyze_sender: 'Sender identity',
  analyze_attachments: 'Attachments (never opened)',
}

/** Collapses the agent's tool steps into one entry per kind of check: { tool, label, status, count, detail }. */
export function summarizeChecks(steps = []) {
  const by = new Map()
  for (const s of steps) {
    if (s.phase !== 'tool' || !TOOL_LABELS[s.tool] || s.status === 'running') continue
    const e = by.get(s.tool) || { tool: s.tool, label: TOOL_LABELS[s.tool], count: 0, ok: 0, unavailable: 0, failed: 0, detail: '' }
    e.count += 1
    if (s.status === 'completed') e.ok += 1
    else if (s.status === 'failed') e.failed += 1
    else e.unavailable += 1
    e.detail = e.detail || s.detail
    by.set(s.tool, e)
  }
  return [...by.values()].map((e) => ({ ...e, status: e.ok ? 'checked' : e.failed ? 'failed' : 'unavailable' }))
}
