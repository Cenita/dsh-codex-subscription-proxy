import { request as httpsRequest } from 'node:https'
import { performance } from 'node:perf_hooks'
import { HttpsProxyAgent } from 'https-proxy-agent'

// Kept stable and free of addresses/credentials: callers surface it in logs and UI.
export const INDEPENDENT_PROXY_CONFIG_ERROR = 'Independent proxy is enabled but the proxy URL is invalid. Use an HTTP or HTTPS CONNECT proxy address without credentials, path, or query.'

const PROBE_URL = 'https://chatgpt.com/'
// Real proxy chains can need a cold-start handshake; 10s covers a first
// connection without making an unreachable proxy feel hung forever.
export const INDEPENDENT_PROXY_PROBE_TIMEOUT_MS = 10_000

// Each switch owns one independent channel. catalog/predictions are SSE requests,
// while websocket is decided by the subscription connection for the WS socket.
const AREA_SWITCHES = Object.freeze(Object.assign(Object.create(null), {
  model: 'proxyModelSse',
  catalog: 'proxyModelSse',
  predictions: 'proxyModelSse',
  quota: 'proxyQuota',
  oauth: 'proxyAuth',
  login: 'proxyAuth',
  image: 'proxyImage',
  'remote-image': 'proxyImage',
  websocket: 'proxyWebSocket',
}))

const hasScheme = value => /^[a-z][a-z0-9+.-]*:\/\//iu.test(value)

/**
 * Accept only a plain HTTP(S) CONNECT endpoint: no credentials, path, query,
 * fragment or embedded whitespace. Returns the normalized URL string or
 * undefined; never throws and never includes the input in an error.
 */
export function normalizeIndependentProxy(raw) {
  if (typeof raw !== 'string') return undefined
  const text = raw.trim()
  if (!text) return undefined
  // Whitespace inside a URL is either invalid or silently stripped by URL.
  if (/[\u0000-\u0020\u007f]/u.test(text)) return undefined
  const prefixed = hasScheme(text) ? text : `http://${text}`
  const authorityStart = prefixed.indexOf('://') + 3
  const rawAuthorityAndRest = prefixed.slice(authorityStart)
  const authority = rawAuthorityAndRest.split(/[/?#\\]/u, 1)[0]
  if (!authority || authority.includes('@')) return undefined
  const suffix = rawAuthorityAndRest.slice(authority.length)
  // A bare root slash is the normal canonical form; anything else is a path.
  if (suffix !== '' && suffix !== '/') return undefined
  let parsed
  try { parsed = new URL(prefixed) } catch { return undefined }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return undefined
  if (!parsed.hostname) return undefined
  if (parsed.username || parsed.password) return undefined
  if (parsed.pathname !== '/') return undefined
  if (parsed.search || parsed.hash) return undefined
  try { return parsed.toString() } catch { return undefined }
}

/**
 * Read a synchronous settings snapshot when a reader is supplied. A missing
 * reader keeps the legacy behavior; a supplied reader that throws or returns
 * no usable settings object throws the safe config error, so the caller fails
 * closed instead of falling back to environment/system/direct routing.
 */
export function readIndependentProxySettings(getProxySettings) {
  if (typeof getProxySettings !== 'function') return {}
  try {
    const settings = getProxySettings()
    if (settings === null || typeof settings !== 'object' || typeof settings.then === 'function') {
      throw new TypeError('invalid proxy settings')
    }
    return settings
  } catch {
    throw new TypeError(INDEPENDENT_PROXY_CONFIG_ERROR)
  }
}

/**
 * Selection and validity in one place so callers can distinguish "not enabled"
 * (fall back to the existing route logic) from "enabled but unusable" (fail
 * closed instead of silently connecting directly).
 */
export function independentProxyRoute(settings, area) {
  try {
    if (settings === null || typeof settings !== 'object') return { selected: false }
    if (settings.proxyEnabled !== true) return { selected: false }
    const field = AREA_SWITCHES[area]
    if (!field) return { selected: false }
    // Channel switches default to true; only an explicit false disables one.
    if (settings[field] === false) return { selected: false }
    return { selected: true, url: normalizeIndependentProxy(settings.proxyUrl) }
  } catch {
    // Settings could not be inspected: never treat an unreadable configuration
    // as "independent proxy disabled"; keep it selected-with-no-url so the
    // caller fails closed with a safe error.
    return { selected: true, url: undefined }
  }
}

export function resolveIndependentProxy(settings, area) {
  return independentProxyRoute(settings, area).url
}

/**
 * Probe the fixed ChatGPT origin through the proxy without any login data.
 * Any HTTP response (including 4xx/5xx) proves the tunnel and TLS path work.
 * Resolves with a safe result object and never rejects.
 */
export async function testIndependentProxy(proxyUrl, options) {
  const started = performance.now()
  const elapsed = () => Math.max(0, Math.round(performance.now() - started))
  let proxy
  try { proxy = normalizeIndependentProxy(proxyUrl) } catch { proxy = undefined }
  if (!proxy) return { ok: false, latencyMs: elapsed(), error: 'Invalid proxy URL' }
  let timeoutMs = INDEPENDENT_PROXY_PROBE_TIMEOUT_MS
  let ca
  try {
    const requested = options?.timeoutMs
    if (typeof requested === 'number' && Number.isFinite(requested) && requested > 0) timeoutMs = requested
    ca = options?.ca
  } catch { /* ignore a hostile options object */ }

  return new Promise(resolve => {
    let settled = false
    let request
    let agent
    let timer
    const controller = new AbortController()
    const finish = (ok, error) => {
      if (settled) return
      settled = true
      if (timer) clearTimeout(timer)
      // Leave neither the proxy socket nor the destination TLS socket behind.
      if (!ok) { try { controller.abort() } catch {} }
      try { request?.destroy() } catch {}
      try { agent?.destroy() } catch {}
      resolve({ ok, latencyMs: elapsed(), ...(error ? { error } : {}) })
    }
    // A synchronous constructor/request failure can settle before a timer
    // exists; keep the promise resolved with a safe result in that case too.
    if (!settled) {
      timer = setTimeout(() => finish(false, 'Proxy connection timed out'), timeoutMs)
      timer.unref?.()
    }
    let proxyRejected = false
    try {
      agent = new HttpsProxyAgent(proxy, { signal: controller.signal, ...(ca === undefined ? {} : { ca }) })
      request = httpsRequest(PROBE_URL, {
        method: 'GET',
        agent,
        headers: { accept: '*/*', 'user-agent': 'dsh-codex-subscription-proxy' },
        ...(ca === undefined ? {} : { ca }),
      }, response => {
        if (proxyRejected) return finish(false, 'Proxy connection failed')
        // The response is deliberately only inspected for arrival: no body
        // parsing and no redirects, so no login or secondary request happens.
        response.on('error', () => {})
        response.resume()
        finish(true)
      })
      // https-proxy-agent replays a non-200 CONNECT response as the origin's
      // response; inspect the tunnel handshake so proxy 407/5xx is a failure.
      request.once('proxyConnect', connect => {
        if (connect?.statusCode === 200) return
        proxyRejected = true
        finish(false, 'Proxy connection failed')
      })
      request.on('error', () => finish(false, 'Proxy connection failed'))
      request.end()
    } catch {
      finish(false, 'Proxy connection failed')
    }
  })
}
