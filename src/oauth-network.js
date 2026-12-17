import { createDiagnosticEvents } from './diagnostic-events.js'
import { createModelAttempt } from './model-attempt.js'
import { diagnosticLog } from './diagnostic-log.js'
import { createModelSseProxyPool } from './model-sse-proxy-pool.js'
import {
  normalizeModelSseProxy,
  normalizeProxy,
  proxyFromEnvironment,
  resolveCodexOAuthProxy,
  resolveCodexProxy,
} from './oauth-proxy.js'
import { INDEPENDENT_PROXY_CONFIG_ERROR, independentProxyRoute, normalizeIndependentProxy, readIndependentProxySettings } from './independent-proxy.js'
import { createNodeProxyAgent } from './proxy-agent.js'
import { isSocksProxyUrl } from './socks5-proxy.js'
import { request as httpsRequest } from 'node:https'
import { AsyncLocalStorage } from 'node:async_hooks'
import { promisify } from 'node:util'
import { zstdDecompress } from 'node:zlib'

import WebSocket from 'ws'
import { getGlobalDispatcher } from 'undici'

export { proxyFromEnvironment, resolveCodexOAuthProxy } from './oauth-proxy.js'

const decompressZstd = promisify(zstdDecompress)
const CODEX_AUTH_HOST = 'auth.openai.com'
const CODEX_SUBSCRIPTION_HOST = 'chatgpt.com'
const CODEX_MODEL_SSE_PATH = '/backend-api/codex/responses'
const CODEX_WEBSOCKET_LIMIT_HEADER = 'x-codex-websocket-max-message-bytes'
export const CODEX_WEBSOCKET_MESSAGE_TOO_LARGE = 'WebSocket request exceeds the advertised message size limit'
const wireBytes = message => {
  if (typeof message === 'string') return Buffer.byteLength(message)
  if (ArrayBuffer.isView(message) || message instanceof ArrayBuffer) return message.byteLength
  if (Array.isArray(message) && message.every(Buffer.isBuffer)) return message.reduce((total, part) => total + part.byteLength, 0)
  if (message instanceof Blob) return message.size
}
const MODEL_SSE_PROXY_ENV = 'DSH_CODEX_SSE_PROXY'
const CODEX_HOSTS = new Set([CODEX_AUTH_HOST, CODEX_SUBSCRIPTION_HOST])
const OAUTH_HOSTS = new Set([CODEX_AUTH_HOST])
// Areas governed by an independent proxy switch. login shares the OAuth
// channel, remote-image shares the image channel. Other areas (voice, search,
// connectors, remote, ...) always keep the original routing logic.
const INDEPENDENT_PROXY_AREAS = Object.freeze({
  model: 'model',
  catalog: 'catalog',
  predictions: 'predictions',
  quota: 'quota',
  'quota-reset': 'quota',
  oauth: 'oauth',
  login: 'oauth',
  image: 'image',
  'remote-image': 'image',
})

function readProxySettings(getProxySettings) {
  return readIndependentProxySettings(getProxySettings)
}

// Signed image upload/download destinations are produced and validated by
// remote-image-assets. Only the governed remote-image area may reach them
// through the independent image proxy; every other area keeps the original
// allowed-host gate.
function isSignedImageTarget(target) {
  return target.protocol === 'https:'
    && !target.username && !target.password
    && (!target.port || target.port === '443')
    && /(?:\.blob\.core\.windows\.net|\.oaiusercontent\.com|\.openai\.com)$/u.test(target.hostname)
}

const networkScope = new AsyncLocalStorage()
let activeScopes = 0
let baseFetch
let scopedFetch
let baseWebSocket
let scopedWebSocket
let activeWebSocketScopes = 0

function bodyBytes(body) {
  if (body === undefined || body === null) return undefined
  if (typeof body === 'string') return Buffer.from(body)
  if (body instanceof URLSearchParams) return Buffer.from(body.toString())
  if (body instanceof Uint8Array) return Buffer.from(body)
  throw new TypeError('Unsupported Codex OAuth request body')
}

export function transportError(error, signal) {
  if (signal?.aborted || error?.name === 'AbortError' || error?.code === 'ABORT_ERR') return error
  if (!/^(?:ECONNRESET|ECONNREFUSED|EPIPE|ETIMEDOUT|ENETUNREACH|EHOSTUNREACH|EAI_AGAIN|ERR_STREAM_PREMATURE_CLOSE)$/.test(error?.code ?? '')) return error
  // pi-ai flattens Error to its message. Preserve both the original typed cause
  // and a stable transport signature for DSH's error classifier.
  return Object.assign(new Error(`Network transport failure (${error.code}): ${error.message}`, { cause: error }), { code: error.code })
}

export function transportResponseBody(response, signal) {
  const iterator = response[Symbol.asyncIterator]()
  let finished = false, controller
  const cleanup = () => signal?.removeEventListener('abort', abort)
  const fail = error => {
    if (finished) return
    finished = true
    cleanup()
    controller.error(transportError(error, signal))
    response.destroy()
  }
  const abort = () => fail(signal.reason)
  return new ReadableStream({
    start(value) {
      controller = value
      // Keep the per-response guard for errors arriving after cancel or close.
      response.on('error', fail)
      response.once('close', () => {
        if (!response.readableEnded) fail(Object.assign(new Error('Response body closed before completion'), { code: 'ERR_STREAM_PREMATURE_CLOSE' }))
      })
      signal?.addEventListener('abort', abort, { once: true })
      if (signal?.aborted) abort()
    },
    async pull() {
      try {
        const { value, done } = await iterator.next()
        if (finished) return
        if (done) {
          finished = true
          cleanup()
          controller.close()
        } else controller.enqueue(new Uint8Array(value))
      } catch (error) { fail(error) }
    },
    async cancel() {
      finished = true
      cleanup()
      response.destroy()
      try { await iterator.return() } catch { /* cancelled reads may already have failed */ }
    },
  })
}

export function fetchThroughProxy(input, init, proxyUrl, tls = {}) {
  const target = new URL(typeof input === 'string' || input instanceof URL ? input : input.url)
  const body = bodyBytes(init?.body)
  const headers = new Headers(init?.headers)
  if (body && !headers.has('content-length')) headers.set('content-length', String(body.byteLength))
  return new Promise((resolve, reject) => {
    const request = httpsRequest(target, {
      method: init?.method ?? 'GET',
      headers: Object.fromEntries(headers.entries()),
      agent: proxyUrl ? createNodeProxyAgent(proxyUrl, { signal: init?.signal }) : undefined,
      signal: init?.signal,
      ...(tls.ca ? { ca: tls.ca } : {}),
    }, response => {
      const responseHeaders = new Headers()
      for (const [name, value] of Object.entries(response.headers)) {
        if (Array.isArray(value)) value.forEach(item => responseHeaders.append(name, item))
        else if (value !== undefined) responseHeaders.set(name, value)
      }
      const status = response.statusCode ?? 500
      const empty = init?.method === 'HEAD' || [204, 205, 304].includes(status)
      if (empty) response.resume()
      resolve(new Response(empty ? null : transportResponseBody(response, init?.signal), {
        status,
        statusText: response.statusMessage,
        headers: responseHeaders,
      }))
    })
    request.on('error', error => reject(transportError(error, init?.signal)))
    if (body) request.write(body)
    request.end()
  })
}

async function uncompressedModelRequest(input, init) {
  const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined))
  const method = init?.method ?? (input instanceof Request ? input.method : 'GET')
  if (method.toUpperCase() !== 'POST' || headers.get('content-encoding')?.trim().toLowerCase() !== 'zstd') return init
  const signal = init?.signal ?? input?.signal
  signal?.throwIfAborted()
  const compressed = init?.body ?? (input instanceof Request ? await input.clone().arrayBuffer() : undefined)
  // Some valid zstd frames are rejected by Codex. Preserve the SDK's exact JSON
  // bytes and send once through the same host middleware and proxy chain.
  const body = await decompressZstd(compressed)
  signal?.throwIfAborted()
  headers.delete('content-encoding')
  headers.delete('content-length')
  return { ...init, headers, body }
}

async function fetchInCodexScope(scope, fetchBeforeScope, input, init) {
  if (scope === undefined) return fetchBeforeScope(input, init)
  const { options: scopedOptions, allowedHosts, resolved } = scope
  const proxyFetch = scopedOptions.fetchThroughProxy ?? fetchThroughProxy
  const target = new URL(typeof input === 'string' || input instanceof URL ? input : input.url)
  const allowSignedImageTargets = scopedOptions.allowSignedImageTargets === true
  if (target.protocol !== 'https:' || !(allowedHosts.has(target.hostname) || (allowSignedImageTargets && isSignedImageTarget(target)))) return fetchBeforeScope(input, init)
  // The independent proxy outranks environment, Windows/macOS proxy and
  // NO_PROXY. When enabled it fails closed instead of consulting those paths.
  const independentSelected = scopedOptions.independentProxy?.selected === true
  const dedicatedProxy = target.origin === `https://${CODEX_SUBSCRIPTION_HOST}` && target.pathname === CODEX_MODEL_SSE_PATH && !independentSelected
    ? scopedOptions.modelSseProxy
    : undefined
  let route
  if (independentSelected) {
    route = { url: scopedOptions.independentProxy.url, source: 'proxy' }
  } else if (dedicatedProxy) {
    route = { url: normalizeModelSseProxy(dedicatedProxy), source: 'model-proxy' }
  } else {
    let proxy = resolved.get(target.hostname)
    if (proxy === undefined) {
      proxy = resolveCodexProxy({ ...scopedOptions, target })
      resolved.set(target.hostname, proxy)
    }
    route = await proxy
  }
  const hostModelFetch = scopedOptions.requestFetch && target.origin === `https://${CODEX_SUBSCRIPTION_HOST}`
    && target.pathname === CODEX_MODEL_SSE_PATH && !dedicatedProxy && !independentSelected
  if (hostModelFetch || dedicatedProxy) scopedOptions.onModelFetchPath?.(hostModelFetch ? 'host-fetch' : 'dedicated-proxy')
  scopedOptions.onRoute?.(hostModelFetch ? 'host' : route.source)
  try { scopedOptions.onTransport?.('sse') } catch {}
  let response
  try {
    if (scopedOptions.requestFetch && target.origin === `https://${CODEX_SUBSCRIPTION_HOST}` && target.pathname === CODEX_MODEL_SSE_PATH) {
      const decoded = await uncompressedModelRequest(input, init)
      if (decoded !== init) scopedOptions.onModelRequestCompression?.('zstd-decoded')
      init = decoded
      // Count the body handed to the host/proxy, after compatibility decoding.
      // The SDK's compressed buffer can be much smaller than what is sent.
      scopedOptions.onModelRequestBytes?.(wireBytes(init?.body))
    }
    if (independentSelected && !route.url) throw new TypeError(INDEPENDENT_PROXY_CONFIG_ERROR)
    if (dedicatedProxy && !route.url) throw new TypeError('Invalid DSH_CODEX_SSE_PROXY. Use an HTTP, HTTPS, SOCKS5, or SOCKS5H CONNECT proxy.')
    if (hostModelFetch) {
      // Keep the host's fetch middleware in the chain. Proxy selection belongs
      // below fetch, not in a competing HTTP implementation ahead of it.
      if (!route.url || init?.dispatcher) response = await fetchBeforeScope(input, init)
      else {
        const proxyPool = scopedOptions.modelProxyPool ?? scope.ensureTemporaryModelProxyPool()
        const signal = init?.signal ?? input?.signal
        const fallback = getGlobalDispatcher()
        const dispatcher = { dispatch(options, handler) {
          // A middleware may hand the request to a local service. Do not send
          // that service through the external proxy or claim its upstream route.
          if (String(options.origin) !== target.origin) return fallback.dispatch(options, handler)
          scopedOptions.onRoute?.(route.source)
          return proxyPool.dispatch(route.url, options, handler, signal ?? options?.signal)
        } }
        response = await fetchBeforeScope(input, { ...init, dispatcher })
      }
    } else response = await (route.url === undefined && !scopedOptions.standardHttps && !independentSelected ? fetchBeforeScope(input, init) : proxyFetch(input, init, route.url, dedicatedProxy ? { ca: scopedOptions.modelSseCa } : {}))
  } catch (error) {
    // Observe before SDK normalization discards Error.cause; diagnostics must
    // not change the original rejection or initiate another request.
    try { scopedOptions.onFetchFailure?.(error) } catch {}
    throw error
  }
  if (hostModelFetch || dedicatedProxy) scopedOptions.onModelHttpStatus?.(response.status)
  return scopedOptions.transformResponse?.(response, target) ?? response
}

function guardCodexConnectingClose(socket) {
  const close = socket.close
  socket.close = function (...args) {
    const [code, reason] = args
    if (this !== socket || socket.readyState !== WebSocket.CONNECTING || code !== 1000 ||
      (reason !== 'aborted' && reason !== 'connect_timeout')) {
      return Reflect.apply(close, this, args)
    }
    // pi-ai removes its handshake listeners before closing. Node ws can then
    // emit the intentional pre-open close error asynchronously, before 'close'.
    const observeCloseError = error => {
      if (error?.message === 'WebSocket was closed before the connection was established') return
      if (!socket.listeners('error').some(listener => listener !== observeCloseError)) throw error
    }
    const cleanup = () => {
      socket.removeListener('error', observeCloseError)
      socket.removeListener('close', cleanup)
    }
    socket.prependListener('error', observeCloseError)
    socket.once('close', cleanup)
    try {
      return Reflect.apply(close, this, args)
    } catch (error) {
      cleanup()
      throw error
    }
  }
}

export async function withCodexNetwork(run, options = {}) {
  // Model SSE decorates the host's fetch per request, without installing a
  // global wrapper or bypassing middleware for ordinary proxy settings.
  const requestFetch = options.requestFetch
  const fetchBeforeScope = baseFetch ?? globalThis.fetch
  if (options.websocket && activeWebSocketScopes === 0) {
    baseWebSocket = globalThis.WebSocket
    const original = baseWebSocket
    scopedWebSocket = new Proxy(original ?? WebSocket, {
      construct(target, args, newTarget) {
        const scope = networkScope.getStore()
        const url = new URL(String(args[0]))
        if (!scope?.options.websocket || url.protocol !== 'wss:' || url.hostname !== CODEX_SUBSCRIPTION_HOST) return Reflect.construct(target, args, newTarget)
        const proxy = scope.options.websocketProxy
        const observe = () => {
          const options = networkScope.getStore()?.options
          try { options?.onTransport?.('websocket'); options?.onRoute?.(options.websocketProxy ? 'proxy' : 'direct') } catch {}
        }
        observe()
        const Socket = scope.options.WebSocket ?? WebSocket
        let proxyAgent
        let socksHandshake
        if (proxy) {
          if (isSocksProxyUrl(proxy)) {
            // ws aborts its request on close()/timeout while still CONNECTING,
            // but a SOCKS greeting stuck on the proxy is not tied to that
            // request. Abort the dedicated agent from the socket's error/close
            // events so the pending handshake socket is destroyed immediately
            // instead of waiting for the handshake timeout. HTTP(S) proxies
            // keep their existing agent construction unchanged.
            socksHandshake = new AbortController()
            proxyAgent = createNodeProxyAgent(proxy, { signal: socksHandshake.signal })
          } else {
            proxyAgent = createNodeProxyAgent(proxy)
          }
        }
        const socket = new Socket(args[0], { ...args[1], ...(proxyAgent ? { agent: proxyAgent } : {}) })
        if (socksHandshake) {
          const cancelSocksHandshake = () => socksHandshake.abort()
          socket.once?.('error', cancelSocksHandshake)
          socket.once?.('close', cancelSocksHandshake)
          socket.once?.('open', () => {
            socket.removeListener?.('error', cancelSocksHandshake)
            socket.removeListener?.('close', cancelSocksHandshake)
          })
        }
        socket.once?.('open', () => scope.options.onModelWebSocketConnect?.())
        let maxMessageBytes
        if (url.pathname === CODEX_MODEL_SSE_PATH) {
          if (socket instanceof WebSocket) guardCodexConnectingClose(socket)
          socket.once?.('upgrade', response => {
            const header = response.headers?.[CODEX_WEBSOCKET_LIMIT_HEADER]
            if (typeof header !== 'string' || !/^\d+$/u.test(header)) return
            const limit = Number(header)
            if (Number.isSafeInteger(limit)) maxMessageBytes = limit
          })
        }
        const send = socket.send
        socket.send = function (...values) {
          const message = values[0]
          const bytes = wireBytes(message)
          const current = networkScope.getStore()?.options
          current?.onModelRequestBytes?.(bytes)
          // The SDK serializes the final wire message, possibly with a cached-context delta.
          // Its pre-stream error handler submits the full request through the existing SSE route.
          if (maxMessageBytes !== undefined && bytes > maxMessageBytes) {
            current?.onModelOversize?.()
            throw new Error(CODEX_WEBSOCKET_MESSAGE_TOO_LARGE)
          }
          observe()
          const result = Reflect.apply(send, this, values)
          current?.onModelWebSocketSend?.()
          return result
        }
        return socket
      },
    })
    globalThis.WebSocket = scopedWebSocket
  }
  if (options.websocket) activeWebSocketScopes += 1
  if (!requestFetch && activeScopes === 0) {
    baseFetch = fetchBeforeScope
    scopedFetch = (input, init) => fetchInCodexScope(networkScope.getStore(), fetchBeforeScope, input, init)
    globalThis.fetch = scopedFetch
  }
  if (!requestFetch) activeScopes += 1
  let temporaryModelProxyPool
  const scope = {
    options,
    allowedHosts: options.hosts ?? CODEX_HOSTS,
    resolved: new Map(),
    ensureTemporaryModelProxyPool() {
      temporaryModelProxyPool ??= createModelSseProxyPool({
        createProxyAgent: options.createProxyAgent,
        onProtocol: options.onModelProxyProtocol,
      })
      return temporaryModelProxyPool
    },
  }
  try {
    const fetch = requestFetch
      ? (input, init) => fetchInCodexScope(scope, options.fallbackFetch ?? fetchBeforeScope, input, init)
      : undefined
    return await networkScope.run(scope, () => requestFetch ? run(fetch) : run())
  } finally {
    if (temporaryModelProxyPool) void temporaryModelProxyPool.close().catch(() => {})
    if (options.websocket && --activeWebSocketScopes === 0) {
      if (globalThis.WebSocket === scopedWebSocket) globalThis.WebSocket = baseWebSocket
      baseWebSocket = undefined
      scopedWebSocket = undefined
    }
    if (!requestFetch && --activeScopes === 0) {
      if (globalThis.fetch === scopedFetch) globalThis.fetch = baseFetch
      baseFetch = undefined
      scopedFetch = undefined
    }
  }
}

export const withCodexOAuthNetwork = (run, options = {}) => withCodexNetwork(run, {
  ...options,
  hosts: OAUTH_HOSTS,
})

function classifyTransportError(error) {
  const name = error?.name
  const code = String(error?.code ?? error?.cause?.code ?? '')
  if (name === 'AbortError' || name === 'TimeoutError' || /ETIMEDOUT|UND_ERR_CONNECT_TIMEOUT/u.test(code)) return 'timeout'
  if (/ENOTFOUND|EAI_AGAIN/u.test(code)) return 'dns'
  if (/CERT_|TLS|SSL/u.test(code)) return 'tls'
  if (/ECONN|EPIPE|UND_ERR_SOCKET/u.test(code)) return 'connection'
  return 'network'
}

const elapsedBucket = elapsed => elapsed < 1_000 ? 'under-1s' : elapsed < 5_000 ? '1-5s' : elapsed < 15_000 ? '5-15s' : 'over-15s'

export function createCodexNetworkTransport(options = {}) {
  const attempts = new Map()
  const now = options.now ?? Date.now
  const evidence = createDiagnosticEvents({ now })
  const modelProxyPool = options.modelProxyPool ?? createModelSseProxyPool({
    createProxyAgent: options.createProxyAgent,
    onProtocol: options.onModelProxyProtocol,
  })
  const remember = (area, value) => {
    const before = attempts.get(area)
    attempts.set(area, value); evidence.record(area, value)
    if (area === 'model' && value.attemptId) return
    if (value.status === 'failed') {
      const what = value.stage === 'http' ? `HTTP ${value.httpStatus}` : `network ${value.code}`
      diagnosticLog.log(value.stage === 'http' && value.httpStatus < 500 && value.httpStatus !== 401 && value.httpStatus !== 403 ? 'warn' : 'error', area, `request failed: ${what} (${value.route}, ${value.elapsed})`)
    } else if (value.status === 'ok' && area === 'oauth') {
      diagnosticLog.info(area, `token endpoint accepted the refresh (${value.route}, ${value.elapsed})`)
    } else if (value.status === 'ok' && before?.status === 'failed') diagnosticLog.info(area, 'request works again')
  }
  const run = async (area, operation, connection = {}) => {
    const startedAt = now()
    let route = attempts.get(area)?.route ?? 'direct'
    let routed = false
    let rejectedStatus
    try {
      const scoped = { ...options, ...connection }
      // Read the snapshot once per request. When a reader is supplied, an
      // unreadable snapshot must fail closed rather than look like "disabled".
      const proxySettings = readProxySettings(scoped.getProxySettings)
      const independentArea = INDEPENDENT_PROXY_AREAS[area]
      const modelRequest = area === 'model' && connection.requestFetch === true
      // Once the independent WebSocket proxy owns a model request, the whole
      // SDK attempt (WS -> SSE fallback, cooldown retries, later turns of the
      // same session and compaction's forced SSE) stays on that proxy even
      // when proxyModelSse is off or settings change mid-attempt.
      const websocketIndependent = modelRequest && connection.websocketProxySource === 'independent-proxy'
      const independentProxy = websocketIndependent
        ? { selected: true, url: normalizeIndependentProxy(connection.websocketProxy) }
        : independentArea
          ? independentProxyRoute(proxySettings, independentArea)
          : { selected: false }
      // Model SSE keeps the original dedicated DSH_CODEX_SSE_PROXY channel: a
      // selected independent model/WebSocket address only supplies the
      // address. It is validated here and then travels as an ordinary
      // modelSseProxy, so the sender sees one dedicated route and one error.
      const modelIndependentProxy = modelRequest && independentArea === 'model' && independentProxy.selected === true
      const explicitProxy = modelRequest ? (scoped.env ?? process.env)[MODEL_SSE_PROXY_ENV]?.trim() : undefined
      let modelSseProxy = explicitProxy
      if (modelIndependentProxy) {
        if (!independentProxy.url) throw new TypeError(INDEPENDENT_PROXY_CONFIG_ERROR)
        modelSseProxy = independentProxy.url
      }
      const allowSignedImageTargets = area === 'remote-image' && independentProxy.selected === true
      const value = await withCodexNetwork(operation, {
        ...scoped,
        independentProxy: modelIndependentProxy ? { selected: false } : independentProxy,
        allowSignedImageTargets,
        ...(modelRequest ? { modelProxyPool } : {}),
        modelSseProxy,
        onRoute: source => { route = source; routed = true; connection.onRoute?.(source) },
        transformResponse(response, target) {
          if (connection.observeHttpFailure && !response.ok) rejectedStatus = response.status
          return scoped.transformResponse?.(response, target) ?? response
        },
      })
      // The model wrapper owns the whole SDK attempt, including yielded error events.
      if (connection.modelAttempt) return value
      connection.signal?.throwIfAborted()
      if (value instanceof Response && !value.ok) {
        remember(area, { status: 'failed', stage: 'http', code: 'http-error', httpStatus: value.status, route, elapsed: elapsedBucket(now() - startedAt) })
      } else if (routed || value instanceof Response) {
        remember(area, { status: 'ok', route, elapsed: elapsedBucket(now() - startedAt) })
      }
      return value
    } catch (error) {
      // A caller changing drafts or closing a view is not a network failure.
      // Keep real AbortSignal.timeout failures visible in support diagnostics.
      if (connection.signal?.aborted && connection.signal.reason?.name !== 'TimeoutError') throw error
      if (routed && !connection.modelAttempt) {
        const failure = rejectedStatus === undefined
          ? { stage: 'transport', code: classifyTransportError(connection.signal?.reason ?? error) }
          : { stage: 'http', code: 'http-error', httpStatus: rejectedStatus }
        remember(area, { status: 'failed', ...failure, route, elapsed: elapsedBucket(now() - startedAt) })
      }
      throw error
    }
  }
  return Object.freeze({
    run,
    // The SDK consumes the HTTP response and throws its own error on rejection.
    refreshOAuth: (operation, signal) => run('oauth', operation, { hosts: OAUTH_HOSTS, signal, observeHttpFailure: true }),
    beginModelAttempt: () => createModelAttempt({ now, publish: value => remember('model', { ...value, ...(value.status === 'failed' && value.networkFailure ? { code: classifyTransportError({ code: value.networkFailure.match(/\[([A-Z_]+)/)?.[1] }) } : {}) }) }),
    history: evidence.snapshot,
    fetch: (area, input, init, connection) => run(area, () => globalThis.fetch(input, init), {
      ...connection, signal: init?.signal ?? (input instanceof Request ? input.signal : undefined) ?? connection?.signal,
    }),
    snapshot: () => Object.fromEntries([...attempts].map(([area, value]) => [area, { ...value }])),
    drainModelProxyPool: () => modelProxyPool.drain(),
    dispose: () => modelProxyPool.destroy(),
  })
}
