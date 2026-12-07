// Thin fetch wrapper around the FastAPI backend. All pages use this: nothing is mocked in the UI.
async function req(method, url, body, isForm = false) {
  const opts = { method, headers: {} }
  if (body !== undefined) {
    if (isForm) opts.body = body
    else { opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body) }
  }
  let res
  try { res = await fetch(url, opts) } catch { throw new Error('Cannot reach PhishGuard. Check your internet connection and try again.') }
  if (res.status === 204) return null
  const ct = res.headers.get('content-type') || ''
  const data = ct.includes('json') ? await res.json() : await res.text()
  if (!res.ok) {
    if (res.status === 401 && !url.startsWith('/api/auth/')) window.dispatchEvent(new Event('pg:signed-out')) // session expired: AuthProvider sends the user to sign in
    const d = data && data.detail
    throw new Error(typeof d === 'string' ? d : Array.isArray(d) ? d.map(x => x.msg).join('; ') : `Request failed (${res.status})`)
  }
  return data
}

export const api = {
  get: (u) => req('GET', u),
  post: (u, b) => req('POST', u, b ?? {}),
  put: (u, b) => req('PUT', u, b),
  del: (u) => req('DELETE', u),
  upload: (u, file) => { const f = new FormData(); f.append('file', file); return req('POST', u, f, true) },
}

/** Live agent trace via Server-Sent Events. Returns an unsubscribe function. */
export function streamInvestigation(id, onData, onEnd, onError) {
  const es = new EventSource(`/api/investigations/${id}/events`)
  es.onmessage = (e) => { try { onData(JSON.parse(e.data)) } catch { /* ignore partial frames */ } }
  es.addEventListener('end', () => { es.close(); onEnd && onEnd() })
  es.onerror = () => { es.close(); onError && onError() }
  return () => es.close()
}
