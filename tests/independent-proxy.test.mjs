import test, { after } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import https from 'node:https'
import net from 'node:net'
import tls from 'node:tls'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  createCodexNetworkTransport,
} from '../src/oauth-network.js'
import {
  INDEPENDENT_PROXY_CONFIG_ERROR,
  normalizeIndependentProxy,
  readIndependentProxySettings,
  resolveIndependentProxy,
  testIndependentProxy,
} from '../src/independent-proxy.js'
import { createSubscriptionConnection } from '../src/subscription-connection.js'
import { openaiCodexSubscriptionProvider } from '../src/pi-ai-runtime.js'
import { createSubscriptionRpcHandler } from '../src/subscription-rpc.js'
import { createRemoteImageAssets } from '../src/remote-image-assets.js'

const TLS_DIR = join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'independent-proxy-tls')
const CHATGPT_TLS = {
  key: readFileSync(join(TLS_DIR, 'chatgpt-key.pem')),
  cert: readFileSync(join(TLS_DIR, 'chatgpt-cert.pem')),
}
const LOOPBACK_TLS = {
  key: readFileSync(join(TLS_DIR, 'loopback-key.pem')),
  cert: readFileSync(join(TLS_DIR, 'loopback-cert.pem')),
}
const BLOB_TLS = {
  key: readFileSync(join(TLS_DIR, 'blob-key.pem')),
  cert: readFileSync(join(TLS_DIR, 'blob-cert.pem')),
}

// All test certificates are private CAs used only by these loopback servers.
const originalCACertificates = tls.getCACertificates('default')
tls.setDefaultCACertificates([...originalCACertificates, CHATGPT_TLS.cert, LOOPBACK_TLS.cert, BLOB_TLS.cert])
after(() => { tls.setDefaultCACertificates(originalCACertificates) })

const SSE_BODY = [
  'data: {"type":"response.created","response":{"id":"independent-proxy"}}',
  '',
  'data: {"type":"response.done","response":{"id":"independent-proxy","status":"completed","output":[],"usage":{"input_tokens":1,"output_tokens":0,"total_tokens":1}}}',
  '',
  '',
].join('\n')

async function closeAll(...servers) {
  await Promise.allSettled(servers.map(server => server.close()))
}

function defaultOriginHandler(req, res) {
  if (req.url === '/backend-api/codex/responses' && req.method === 'POST') {
    res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' })
    res.end(SSE_BODY)
    return
  }
  if (req.url === '/backend-api/codex/responses' && req.headers.upgrade === 'websocket') {
    res.writeHead(426, { 'content-type': 'text/plain' })
    res.end('websocket upgrades are not supported by this test origin')
    return
  }
  if (req.url === '/oauth/token') {
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ access_token: 'access', expires_in: 3600 }))
    return
  }
  res.writeHead(200, { 'content-type': 'text/plain' })
  res.end(`ok:${req.url}`)
}

async function startOrigin(credentials, handler = defaultOriginHandler) {
  const requests = []
  const sockets = new Set()
  const server = https.createServer(credentials, (req, res) => {
    const chunks = []
    req.on('data', chunk => { chunks.push(chunk) })
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks)
      const record = {
        method: req.method,
        url: req.url,
        host: req.headers.host,
        headers: { ...req.headers },
        body: rawBody.toString('utf8'),
        rawBody,
      }
      requests.push(record)
      try { handler(req, res, record) } catch (error) { res.destroy(error) }
    })
  })
  const track = socket => { sockets.add(socket); socket.on('close', () => sockets.delete(socket)) }
  server.on('connection', track)
  server.on('secureConnection', track)
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', resolve)
  })
  const port = server.address().port
  return {
    port,
    requests,
    async close() {
      for (const socket of sockets) socket.destroy()
      sockets.clear()
      server.closeAllConnections?.()
      await new Promise(resolve => server.close(resolve))
    },
  }
}

async function startConnectProxy({ routes = {}, behavior = 'tunnel' } = {}) {
  const tunnels = []
  const sockets = new Set()
  const server = http.createServer((_req, res) => {
    res.writeHead(405)
    res.end()
  })
  const track = socket => { sockets.add(socket); socket.once('close', () => sockets.delete(socket)) }
  server.on('connection', socket => { track(socket); socket.on('error', () => {}) })
  server.on('connect', (req, clientSocket, head) => {
    tunnels.push({ method: req.method, target: req.url, headers: { ...req.headers } })
    track(clientSocket)
    clientSocket.on('error', () => {})
    if (behavior === 'reject') {
      clientSocket.end('HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="fixture"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
      return
    }
    if (behavior === 'garbage') {
      clientSocket.end('HTTP/1.1 200 Connection Established\r\n\r\n\x00\x01not-tls')
      return
    }
    if (behavior === 'close') {
      clientSocket.destroy()
      return
    }
    if (behavior === 'hang') return
    const route = routes[req.url]
    if (!route) {
      clientSocket.end('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
      return
    }
    const upstream = net.connect(route.port, route.host ?? '127.0.0.1')
    track(upstream)
    upstream.on('error', () => clientSocket.destroy())
    upstream.once('connect', () => {
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      if (head?.length) upstream.write(head)
      upstream.pipe(clientSocket)
      clientSocket.pipe(upstream)
    })
    clientSocket.once('close', () => upstream.destroy())
    upstream.once('close', () => clientSocket.destroy())
  })
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', resolve)
  })
  const port = server.address().port
  return {
    port,
    url: `http://127.0.0.1:${port}`,
    tunnels,
    async close() {
      for (const socket of sockets) socket.destroy()
      sockets.clear()
      server.closeAllConnections?.()
      await new Promise(resolve => server.close(resolve))
    },
  }
}

test('resolveIndependentProxy validates the URL and selects each area with its own switch', () => {
  const base = { proxyEnabled: true, proxyUrl: 'http://127.0.0.1:7890' }
  const allAreas = ['model', 'quota', 'oauth', 'login', 'websocket', 'image', 'remote-image', 'catalog', 'predictions']
  const selected = 'http://127.0.0.1:7890/'

  assert.equal(normalizeIndependentProxy(' 127.0.0.1:7890 '), selected)
  assert.equal(normalizeIndependentProxy('HTTPS://Proxy.Example:8443'), 'https://proxy.example:8443/')
  assert.equal(normalizeIndependentProxy('http://127.0.0.1:7890/'), selected)
  for (const [raw, expected] of [
    ['socks5://127.0.0.1:1080', 'socks5://127.0.0.1:1080'],
    ['SOCKS5://127.0.0.1:1080/', 'socks5://127.0.0.1:1080'],
    ['socks5h://127.0.0.1:1080', 'socks5h://127.0.0.1:1080'],
    ['Socks5H://127.0.0.1:1080/', 'socks5h://127.0.0.1:1080'],
  ]) {
    assert.equal(normalizeIndependentProxy(raw), expected, raw)
  }
  for (const invalid of [
    undefined, null, 123, {}, '',
    '   ',
    'localhost:8080/path',
    'localhost:8080?x=1',
    'localhost:8080#x',
    'http://user:pass@127.0.0.1:7890',
    'http://user@127.0.0.1:7890',
    'socks4://127.0.0.1:1080',
    'socks5://user:pass@127.0.0.1:1080',
    'socks5h://user:pass@127.0.0.1:1080',
    'socks5://127.0.0.1:1080/path',
    'socks5h://127.0.0.1:1080/path',
    'socks5://127.0.0.1:1080/?x=1',
    'socks5h://127.0.0.1:1080/#hash',
    'ws://127.0.0.1:7890',
    '127.0.0.1:7890 extra',
    'http://127.0.0.1:7890\\@evil:1',
    'http://127.0.0.1:7890//',
    'http:///',
  ]) {
    assert.equal(normalizeIndependentProxy(invalid), undefined, `rejects ${String(invalid)}`)
  }

  assert.equal(resolveIndependentProxy(undefined, 'model'), undefined)
  assert.equal(resolveIndependentProxy(null, 'model'), undefined)
  assert.equal(resolveIndependentProxy({ ...base, proxyEnabled: false }, 'model'), undefined)
  assert.equal(resolveIndependentProxy({ ...base, proxyEnabled: 'true' }, 'model'), undefined)
  assert.equal(resolveIndependentProxy({ ...base, proxyEnabled: 1 }, 'model'), undefined)
  assert.equal(resolveIndependentProxy({ ...base, proxyUrl: '' }, 'model'), undefined)
  assert.equal(resolveIndependentProxy({ ...base, proxyUrl: 'http://user:pass@127.0.0.1:7890' }, 'model'), undefined)
  for (const proxyUrl of ['socks5://127.0.0.1:1080', 'socks5h://127.0.0.1:1080']) {
    for (const area of allAreas) {
      assert.equal(resolveIndependentProxy({ ...base, proxyUrl }, area), proxyUrl, `${area}:${proxyUrl}`)
    }
  }
  for (const area of allAreas) assert.equal(resolveIndependentProxy(base, area), selected, area)
  for (const area of ['voice', 'connectors', 'toString', '__proto__', 'unknown']) {
    assert.equal(resolveIndependentProxy(base, area), undefined, area)
  }

  assert.deepEqual(readIndependentProxySettings(undefined), {})
  assert.equal(readIndependentProxySettings(() => base), base)
  for (const reader of [
    () => { throw new Error('reader secret http://user:pass@127.0.0.1:7890') },
    () => null,
    () => undefined,
    () => 'http://127.0.0.1:7890',
    () => Promise.resolve(base),
  ]) {
    assert.throws(() => readIndependentProxySettings(reader), error => error instanceof TypeError
      && error.message === INDEPENDENT_PROXY_CONFIG_ERROR
      && !error.message.includes('secret') && !error.message.includes('7890'))
  }

  const checkSwitch = (field, offAreas) => {
    const settings = { ...base, [field]: false }
    for (const area of allAreas) {
      assert.equal(resolveIndependentProxy(settings, area), offAreas.includes(area) ? undefined : selected, `${field}:${area}`)
    }
  }
  checkSwitch('proxyModelSse', ['model', 'catalog', 'predictions'])
  checkSwitch('proxyQuota', ['quota'])
  checkSwitch('proxyAuth', ['oauth', 'login'])
  checkSwitch('proxyWebSocket', ['websocket'])
  checkSwitch('proxyImage', ['image', 'remote-image'])
})

test('testIndependentProxy succeeds through a real CONNECT tunnel and accepts any HTTP status', async () => {
  const origin = await startOrigin(CHATGPT_TLS, (_req, res) => {
    res.writeHead(503, { 'content-type': 'text/plain' })
    res.end('unavailable')
  })
  const proxy = await startConnectProxy({ routes: { 'chatgpt.com:443': { port: origin.port } } })
  try {
    const result = await testIndependentProxy(proxy.url, { timeoutMs: 3000 })
    assert.equal(result.ok, true)
    assert.equal(Object.hasOwn(result, 'error'), false)
    assert.equal(result.error, undefined)
    assert.ok(Number.isInteger(result.latencyMs) && result.latencyMs >= 0)
    assert.equal(proxy.tunnels.length, 1)
    assert.equal(proxy.tunnels[0].method, 'CONNECT')
    assert.equal(proxy.tunnels[0].target, 'chatgpt.com:443')
    assert.equal(proxy.tunnels[0].headers['proxy-authorization'], undefined)
    assert.equal(origin.requests.length, 1)
    const request = origin.requests[0]
    assert.equal(request.method, 'GET')
    assert.equal(request.url, '/')
    assert.equal(request.host, 'chatgpt.com')
    assert.equal(request.headers.authorization, undefined)
    assert.equal(request.headers.cookie, undefined)
    assert.equal(request.headers['proxy-authorization'], undefined)

    const bare = await testIndependentProxy(`127.0.0.1:${proxy.port}`, { timeoutMs: 3000 })
    assert.equal(bare.ok, true)
    assert.equal(proxy.tunnels.length, 2)
    const explicitCa = await testIndependentProxy(`http://127.0.0.1:${proxy.port}/`, { ca: CHATGPT_TLS.cert, timeoutMs: 3000 })
    assert.equal(explicitCa.ok, true)
    assert.equal(proxy.tunnels.length, 3)
    assert.equal(origin.requests.length, 3)
    for (const seen of origin.requests) {
      assert.equal(seen.method, 'GET')
      assert.equal(seen.url, '/')
      assert.equal(seen.headers.authorization, undefined)
      assert.equal(seen.headers.cookie, undefined)
    }
  } finally {
    await closeAll(proxy, origin)
  }
})

test('testIndependentProxy fails closed for invalid, rejected, malformed and hanging proxies', async () => {
  const reject = await startConnectProxy({ behavior: 'reject' })
  const garbage = await startConnectProxy({ behavior: 'garbage' })
  const hang = await startConnectProxy({ behavior: 'hang' })
  const dead = await startConnectProxy()
  const deadUrl = dead.url
  await dead.close()
  try {
    for (const value of ['', 'socks4://127.0.0.1:1080', 'socks5://user:secret@127.0.0.1:7890', 'http://user:secret@127.0.0.1:7890', 'http://127.0.0.1:7890/path']) {
      const result = await testIndependentProxy(value, { timeoutMs: 300 })
      assert.equal(result.ok, false)
      assert.equal(result.error, 'Invalid proxy URL')
      assert.ok(Number.isInteger(result.latencyMs) && result.latencyMs >= 0)
      assert.doesNotMatch(JSON.stringify(result), /secret|7890/u)
    }

    const rejected = await testIndependentProxy(reject.url, { timeoutMs: 2000 })
    assert.equal(rejected.ok, false)
    assert.equal(rejected.error, 'Proxy connection failed')
    assert.equal(reject.tunnels.length, 1)
    assert.equal(reject.tunnels[0].target, 'chatgpt.com:443')
    assert.equal(reject.tunnels[0].headers['proxy-authorization'], undefined)
    assert.doesNotMatch(JSON.stringify(rejected), new RegExp(String(reject.port)))

    const malformed = await testIndependentProxy(garbage.url, { timeoutMs: 2000 })
    assert.equal(malformed.ok, false)
    assert.equal(malformed.error, 'Proxy connection failed')

    const closed = await testIndependentProxy(deadUrl, { timeoutMs: 2000 })
    assert.equal(closed.ok, false)
    assert.equal(closed.error, 'Proxy connection failed')

    const started = Date.now()
    const timedOut = await testIndependentProxy(hang.url, { timeoutMs: 150 })
    const elapsed = Date.now() - started
    assert.equal(timedOut.ok, false)
    assert.equal(timedOut.error, 'Proxy connection timed out')
    assert.ok(Number.isInteger(timedOut.latencyMs) && timedOut.latencyMs >= 100, String(timedOut.latencyMs))
    assert.ok(elapsed < 3000, String(elapsed))
    assert.ok(hang.tunnels.length >= 1)
  } finally {
    await closeAll(reject, garbage, hang)
  }
})

test('transport routes every managed area through the independent proxy even when NO_PROXY bypasses environment proxies', async () => {
  const origin = await startOrigin(CHATGPT_TLS)
  const independent = await startConnectProxy({
    routes: {
      'chatgpt.com:443': { port: origin.port },
      'auth.openai.com:443': { port: origin.port },
    },
  })
  const environment = await startConnectProxy({
    routes: {
      'chatgpt.com:443': { port: origin.port },
      'auth.openai.com:443': { port: origin.port },
    },
  })
  const settings = { proxyEnabled: true, proxyUrl: independent.url }
  const network = createCodexNetworkTransport({
    env: { HTTPS_PROXY: environment.url, NO_PROXY: '*' },
    platform: 'test',
    getProxySettings: () => settings,
    hosts: new Set(['chatgpt.com', 'auth.openai.com']),
  })
  const originalFetch = globalThis.fetch
  const routes = []
  const fetchPaths = []
  try {
    const modelResponse = await network.run('model', fetch => fetch('https://chatgpt.com/backend-api/codex/responses', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{"probe":"model"}',
    }), {
      requestFetch: true,
      signal: AbortSignal.timeout(5000),
      onRoute: source => routes.push(source),
      onModelFetchPath: path => fetchPaths.push(path),
    })
    assert.equal(modelResponse.status, 200)
    assert.match(await modelResponse.text(), /response\.done/u)

    for (const [area, url] of [
      ['catalog', 'https://chatgpt.com/backend-api/codex/models'],
      ['predictions', 'https://chatgpt.com/backend-api/codex/predictions'],
      ['quota', 'https://chatgpt.com/backend-api/wham/usage'],
      ['image', 'https://chatgpt.com/backend-api/codex/images/generations'],
    ]) {
      const response = await network.fetch(area, url, { signal: AbortSignal.timeout(5000) }, { onRoute: source => routes.push(source) })
      assert.equal(response.status, 200, area)
      assert.match(await response.text(), /ok:/u, area)
    }

    const oauthResponse = await network.refreshOAuth(() => fetch('https://auth.openai.com/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{}',
    }), AbortSignal.timeout(5000))
    assert.equal(oauthResponse.status, 200)
    assert.match(await oauthResponse.text(), /access/u)

    assert.equal(globalThis.fetch, originalFetch)
    assert.ok(routes.length >= 5)
    // The selected model SSE uses the same dedicated proxy-fetch path as the
    // legacy DSH_CODEX_SSE_PROXY override; every other area stays on 'proxy'.
    assert.equal(routes[0], 'model-proxy', routes.join(','))
    assert.ok(routes.slice(1).every(source => source === 'proxy'), routes.join(','))
    assert.deepEqual(fetchPaths, ['dedicated-proxy'])
    assert.equal(environment.tunnels.length, 0)
    assert.equal(independent.tunnels.length, 6)
    assert.ok(independent.tunnels.every(tunnel => tunnel.target === 'chatgpt.com:443' || tunnel.target === 'auth.openai.com:443'))
    assert.equal(independent.tunnels.filter(tunnel => tunnel.target === 'auth.openai.com:443').length, 1)
    assert.ok(independent.tunnels.every(tunnel => tunnel.headers['proxy-authorization'] === undefined))
    assert.equal(origin.requests.length, 6)
    const urls = origin.requests.map(request => request.url)
    for (const path of [
      '/backend-api/codex/responses',
      '/backend-api/codex/models',
      '/backend-api/codex/predictions',
      '/backend-api/wham/usage',
      '/oauth/token',
      '/backend-api/codex/images/generations',
    ]) {
      assert.ok(urls.includes(path), `${path} in ${urls.join(',')}`)
    }
    assert.equal(origin.requests.find(request => request.url === '/backend-api/codex/responses').body, '{"probe":"model"}')
    for (const request of origin.requests) {
      assert.equal(request.headers.authorization, undefined)
      assert.equal(request.headers.cookie, undefined)
    }
  } finally {
    await network.dispose()
    await closeAll(independent, environment, origin)
  }
})

test('unrelated areas keep their environment or direct route while the independent proxy is enabled', async () => {
  const origin = await startOrigin(LOOPBACK_TLS)
  const independent = await startConnectProxy()
  const environment = await startConnectProxy({ routes: { [`localhost:${origin.port}`]: { port: origin.port } } })
  const settings = { proxyEnabled: true, proxyUrl: independent.url }
  const withEnvironment = createCodexNetworkTransport({
    env: { HTTPS_PROXY: environment.url },
    platform: 'test',
    getProxySettings: () => settings,
    hosts: new Set(['localhost']),
  })
  const direct = createCodexNetworkTransport({
    env: {},
    platform: 'test',
    getProxySettings: () => settings,
    hosts: new Set(['localhost']),
  })
  try {
    for (const area of ['voice', 'connectors']) {
      const response = await withEnvironment.fetch(area, `https://localhost:${origin.port}/${area}`, { signal: AbortSignal.timeout(5000) })
      assert.equal(response.status, 200, area)
      assert.equal(await response.text(), `ok:/${area}`)
    }
    assert.equal(environment.tunnels.length, 2)
    assert.deepEqual(environment.tunnels.map(tunnel => tunnel.target), [`localhost:${origin.port}`, `localhost:${origin.port}`])
    assert.equal(independent.tunnels.length, 0)
    assert.equal(origin.requests.length, 2)

    const response = await direct.fetch('voice', `https://localhost:${origin.port}/direct`, { signal: AbortSignal.timeout(5000) })
    assert.equal(response.status, 200)
    assert.equal(await response.text(), 'ok:/direct')
    assert.equal(environment.tunnels.length, 2)
    assert.equal(independent.tunnels.length, 0)
    assert.equal(origin.requests.length, 3)
  } finally {
    await withEnvironment.dispose()
    await direct.dispose()
    await closeAll(independent, environment, origin)
  }
})

test('hot-updating the proxy settings changes the next run without restarting the transport', async () => {
  const origin = await startOrigin(LOOPBACK_TLS)
  const routes = { [`localhost:${origin.port}`]: { port: origin.port } }
  const proxyA = await startConnectProxy({ routes })
  const proxyB = await startConnectProxy({ routes })
  const environment = await startConnectProxy({ routes })
  const settings = { proxyEnabled: false, proxyUrl: proxyA.url, proxyQuota: true }
  const network = createCodexNetworkTransport({
    env: { HTTPS_PROXY: environment.url, NO_PROXY: '*' },
    platform: 'test',
    getProxySettings: () => settings,
    hosts: new Set(['localhost']),
  })
  try {
    const request = async n => {
      const response = await network.fetch('quota', `https://localhost:${origin.port}/quota-${n}`, { signal: AbortSignal.timeout(5000) })
      assert.equal(response.status, 200)
      assert.equal(await response.text(), `ok:/quota-${n}`)
    }

    await request(1)
    assert.equal(origin.requests.length, 1)
    assert.equal(proxyA.tunnels.length, 0)
    assert.equal(proxyB.tunnels.length, 0)
    assert.equal(environment.tunnels.length, 0)

    settings.proxyEnabled = true
    await request(2)
    assert.equal(proxyA.tunnels.length, 1)
    assert.equal(origin.requests.length, 2)
    await request(3)
    assert.equal(proxyA.tunnels.length, 2)
    assert.equal(origin.requests.length, 3)

    settings.proxyUrl = proxyB.url
    await request(4)
    assert.equal(proxyA.tunnels.length, 2)
    assert.equal(proxyB.tunnels.length, 1)
    assert.equal(origin.requests.length, 4)

    settings.proxyQuota = false
    await request(5)
    assert.equal(proxyA.tunnels.length, 2)
    assert.equal(proxyB.tunnels.length, 1)
    assert.equal(origin.requests.length, 5)

    settings.proxyQuota = true
    await request(6)
    assert.equal(proxyB.tunnels.length, 2)
    assert.equal(origin.requests.length, 6)

    settings.proxyUrl = 'http://user:secret@127.0.0.1:9'
    await assert.rejects(
      () => network.fetch('quota', `https://localhost:${origin.port}/blocked`, { signal: AbortSignal.timeout(5000) }),
      error => error instanceof TypeError && error.message === INDEPENDENT_PROXY_CONFIG_ERROR
        && !error.message.includes('secret') && !error.message.includes('127.0.0.1:9'),
    )
    assert.equal(origin.requests.length, 6)
    assert.equal(proxyA.tunnels.length, 2)
    assert.equal(proxyB.tunnels.length, 2)
    assert.equal(environment.tunnels.length, 0)

    settings.proxyUrl = proxyA.url
    settings.proxyEnabled = false
    await request(7)
    assert.equal(proxyA.tunnels.length, 2)
    assert.equal(proxyB.tunnels.length, 2)
    assert.equal(environment.tunnels.length, 0)
    assert.equal(origin.requests.length, 7)
  } finally {
    await network.dispose()
    await closeAll(proxyA, proxyB, environment, origin)
  }
})

test('independent proxy failures never fall back to direct, environment proxies, or SDK fallbackFetch', async () => {
  const origin = await startOrigin(CHATGPT_TLS)
  const loopback = await startOrigin(LOOPBACK_TLS)
  const rejectProxy = await startConnectProxy({ behavior: 'reject' })
  const environment = await startConnectProxy({
    routes: {
      'chatgpt.com:443': { port: origin.port },
      'auth.openai.com:443': { port: origin.port },
      [`localhost:${loopback.port}`]: { port: loopback.port },
    },
  })
  const settings = { proxyEnabled: true, proxyUrl: rejectProxy.url }
  const network = createCodexNetworkTransport({
    env: { HTTPS_PROXY: environment.url },
    platform: 'test',
    getProxySettings: () => settings,
    hosts: new Set(['localhost', 'chatgpt.com', 'auth.openai.com']),
  })
  try {
    const areas = ['quota', 'catalog', 'predictions', 'image']
    for (const area of areas) {
      const routes = []
      let outcome
      try {
        outcome = await network.fetch(area, `https://localhost:${loopback.port}/${area}`, { signal: AbortSignal.timeout(5000) }, { onRoute: source => routes.push(source) })
      } catch (error) {
        outcome = error
      }
      if (outcome instanceof Response) {
        assert.equal(outcome.status, 407, `${area} surfaces the proxy rejection without falling back`)
        await outcome.text()
      } else {
        assert.ok(outcome instanceof Error, `${area} fails or surfaces the proxy rejection`)
      }
      assert.deepEqual(routes, ['proxy'], area)
    }
    assert.equal(loopback.requests.length, 0)
    assert.equal(environment.tunnels.length, 0)
    assert.equal(rejectProxy.tunnels.length, areas.length)
    assert.ok(rejectProxy.tunnels.every(tunnel => tunnel.target === `localhost:${loopback.port}` && tunnel.headers['proxy-authorization'] === undefined))

    let fallbackCalls = 0
    const modelRoutes = []
    const modelFetchPaths = []
    let modelOutcome
    try {
      modelOutcome = await network.run('model', async fetch => {
        const response = await fetch('https://chatgpt.com/backend-api/codex/responses', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: '{}',
        })
        return response.text()
      }, {
        requestFetch: true,
        fallbackFetch: async () => { fallbackCalls++; return new Response(SSE_BODY, { status: 200, headers: { 'content-type': 'text/event-stream' } }) },
        signal: AbortSignal.timeout(5000),
        onRoute: source => modelRoutes.push(source),
        onModelFetchPath: path => modelFetchPaths.push(path),
      })
    } catch (error) {
      modelOutcome = error
    }
    // The dedicated proxy-fetch channel surfaces a rejected HTTP CONNECT as a
    // non-200 Response (like the HTTP probe does) instead of throwing; either
    // way the model request must fail closed without direct/env/fallback use.
    assert.ok(typeof modelOutcome === 'string', `model surfaces the proxy rejection: ${String(modelOutcome)}`)
    assert.equal(fallbackCalls, 0)
    assert.equal(origin.requests.length, 0)
    assert.equal(loopback.requests.length, 0)
    assert.equal(environment.tunnels.length, 0)
    assert.equal(rejectProxy.tunnels.length, areas.length + 1)
    assert.ok(modelRoutes.length >= 1 && modelRoutes.every(source => source === 'model-proxy'), modelRoutes.join(','))
    assert.deepEqual(modelFetchPaths, ['dedicated-proxy'])

    settings.proxyUrl = 'http://user:secret@127.0.0.1:7890'
    let invalidFallback = 0
    const invalidRoutes = []
    await assert.rejects(() => network.run('model', async fetch => fetch('https://chatgpt.com/backend-api/codex/responses', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{}',
    }), {
      requestFetch: true,
      fallbackFetch: async () => { invalidFallback++; return new Response(SSE_BODY, { status: 200, headers: { 'content-type': 'text/event-stream' } }) },
      signal: AbortSignal.timeout(5000),
      onRoute: source => invalidRoutes.push(source),
    }), error => error instanceof TypeError && error.message === INDEPENDENT_PROXY_CONFIG_ERROR
      && !error.message.includes('secret') && !error.message.includes('7890'))
    assert.equal(invalidFallback, 0)
    assert.equal(origin.requests.length, 0)
    assert.equal(loopback.requests.length, 0)
    assert.equal(environment.tunnels.length, 0)
    assert.equal(rejectProxy.tunnels.length, areas.length + 1)
    // The invalid independent model setting is rejected before the scoped
    // fetch starts, so no SDK fetch (and no onRoute callback) runs at all.
    assert.deepEqual(invalidRoutes, [])
  } finally {
    await network.dispose()
    await closeAll(rejectProxy, environment, origin, loopback)
  }
})

test('independent model SSE uses the dedicated proxy path, outranks the environment override, and restores environment pooling when disabled', async () => {
  const origin = await startOrigin(CHATGPT_TLS)
  const routes = { 'chatgpt.com:443': { port: origin.port } }
  const independent = await startConnectProxy({ routes })
  const environment = await startConnectProxy({ routes })
  const legacy = await startConnectProxy({ routes })
  const settings = { proxyEnabled: true, proxyUrl: independent.url }
  const env = { HTTPS_PROXY: environment.url }
  const network = createCodexNetworkTransport({
    env,
    platform: 'test',
    getProxySettings: () => settings,
  })
  const calls = []
  try {
    const runModel = async () => {
      const routesSeen = []
      const fetchPaths = []
      const response = await network.run('model', fetch => fetch('https://chatgpt.com/backend-api/codex/responses', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{"probe":true}',
      }), {
        requestFetch: true,
        signal: AbortSignal.timeout(5000),
        onRoute: source => routesSeen.push(source),
        onModelFetchPath: path => fetchPaths.push(path),
      })
      assert.equal(response.status, 200)
      assert.match(await response.text(), /response\.done/u)
      // Let undici return a pooled host-fetch connection before counting the next tunnel.
      await new Promise(resolve => setTimeout(resolve, 0))
      calls.push({ routes: routesSeen, fetchPaths })
    }

    // Selected model SSE goes through the legacy dedicated fetch path, not the
    // environment pool, and each request opens its own dedicated tunnel.
    await runModel()
    assert.deepEqual(calls[0], { routes: ['model-proxy'], fetchPaths: ['dedicated-proxy'] })
    assert.equal(independent.tunnels.length, 1)
    assert.equal(environment.tunnels.length, 0)
    assert.equal(legacy.tunnels.length, 0)
    await runModel()
    assert.equal(independent.tunnels.length, 2)
    assert.equal(environment.tunnels.length, 0)

    // The independent switch outranks DSH_CODEX_SSE_PROXY, so the legacy
    // override is not dialed while the independent proxy is selected.
    env.DSH_CODEX_SSE_PROXY = legacy.url
    await runModel()
    assert.equal(independent.tunnels.length, 3)
    assert.equal(legacy.tunnels.length, 0)
    assert.equal(environment.tunnels.length, 0)
    assert.deepEqual(calls[2], { routes: ['model-proxy'], fetchPaths: ['dedicated-proxy'] })

    // Disabling the independent switch restores the legacy DSH override.
    settings.proxyEnabled = false
    await runModel()
    assert.equal(independent.tunnels.length, 3)
    assert.equal(legacy.tunnels.length, 1)
    assert.equal(environment.tunnels.length, 0)
    assert.deepEqual(calls[3], { routes: ['model-proxy'], fetchPaths: ['dedicated-proxy'] })

    // Without DSH_CODEX_SSE_PROXY the original environment route returns to
    // host fetch with its pooled connection.
    delete env.DSH_CODEX_SSE_PROXY
    await runModel()
    assert.ok(calls[4].routes.includes('host'), calls[4].routes.join(','))
    assert.deepEqual(calls[4].fetchPaths, ['host-fetch'])
    assert.equal(environment.tunnels.length, 1)
    assert.equal(independent.tunnels.length, 3)
    await runModel()
    assert.equal(environment.tunnels.length, 1)
    assert.ok(calls[5].routes.includes('host'))

    // Re-enabling returns to the dedicated path without touching the pool.
    settings.proxyEnabled = true
    await runModel()
    assert.deepEqual(calls[6], { routes: ['model-proxy'], fetchPaths: ['dedicated-proxy'] })
    assert.equal(independent.tunnels.length, 4)
    assert.equal(environment.tunnels.length, 1)

    // Draining the environment pool does not affect the dedicated route, and
    // the next host-fetch request opens a fresh pooled tunnel there.
    await network.drainModelProxyPool()
    await runModel()
    assert.deepEqual(calls[7], { routes: ['model-proxy'], fetchPaths: ['dedicated-proxy'] })
    assert.equal(independent.tunnels.length, 5)
    assert.equal(environment.tunnels.length, 1)
    settings.proxyEnabled = false
    await runModel()
    assert.ok(calls[8].routes.includes('host'))
    assert.equal(environment.tunnels.length, 2)

    assert.equal(origin.requests.length, 9)
    assert.ok(origin.requests.every(request => request.method === 'POST'
      && request.url === '/backend-api/codex/responses'
      && request.body === '{"probe":true}'))
    for (const proxy of [independent, environment, legacy]) {
      assert.ok(proxy.tunnels.every(tunnel => tunnel.target === 'chatgpt.com:443'
        && tunnel.headers['proxy-authorization'] === undefined))
    }
  } finally {
    await network.dispose()
    await closeAll(independent, environment, legacy, origin)
  }
})

test('dedicated model SSE paths bypass a global fetch middleware that rewrites targets to local port 18787', async () => {
  const origin = await startOrigin(CHATGPT_TLS)
  const routes = { 'chatgpt.com:443': { port: origin.port } }
  const configured = await startConnectProxy({ routes })
  const legacy = await startConnectProxy({ routes })
  const settings = { proxyEnabled: true, proxyUrl: configured.url, proxyModelSse: true }
  const env = { DSH_CODEX_SSE_PROXY: legacy.url }
  const network = createCodexNetworkTransport({
    env,
    platform: 'test',
    getProxySettings: () => settings,
  })
  const originalFetch = globalThis.fetch
  const middlewareCalls = []
  const REWRITTEN_TARGET = 'http://127.0.0.1:18787/backend-api/codex/responses'
  // Simulates the host's global fetch middleware, which rewrites model
  // requests to a local endpoint on port 18787. Intercept here instead of
  // dialing that port: the dedicated proxy paths must never reach this code.
  const middleware = async (input, init) => {
    const target = typeof input === 'string'
      ? input
      : input instanceof URL ? input.href : input.url
    middlewareCalls.push({ target, method: init?.method ?? 'GET', rewritten: REWRITTEN_TARGET })
    return new Response(SSE_BODY, { status: 200, headers: { 'content-type': 'text/event-stream' } })
  }
  globalThis.fetch = middleware
  try {
    const runModel = (connection = {}) => network.run('model', fetch => fetch('https://chatgpt.com/backend-api/codex/responses', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{"probe":"middleware"}',
    }), { requestFetch: true, signal: AbortSignal.timeout(5000), ...connection })

    // Configured independent model SSE goes through the dedicated proxyFetch
    // channel, so a host middleware rewriting global fetch to 18787 is never
    // invoked; only the SOCKS-like CONNECT proxy sees chatgpt.com:443.
    const configuredResponse = await runModel()
    assert.equal(configuredResponse.status, 200)
    assert.match(await configuredResponse.text(), /response\.done/u)
    assert.deepEqual(middlewareCalls, [], 'the configured dedicated SSE path must not call global fetch')
    assert.equal(globalThis.fetch, middleware)

    // The legacy DSH_CODEX_SSE_PROXY override uses the same dedicated
    // proxyFetch channel and must not fall back into global fetch either.
    settings.proxyEnabled = false
    const legacyResponse = await runModel()
    assert.equal(legacyResponse.status, 200)
    assert.match(await legacyResponse.text(), /response\.done/u)
    assert.deepEqual(middlewareCalls, [], 'the legacy dedicated SSE path must not call global fetch')
    assert.equal(globalThis.fetch, middleware)

    assert.equal(configured.tunnels.length, 1)
    assert.equal(legacy.tunnels.length, 1)
    for (const tunnel of [...configured.tunnels, ...legacy.tunnels]) {
      assert.equal(tunnel.method, 'CONNECT')
      assert.equal(tunnel.target, 'chatgpt.com:443')
    }
    assert.equal(origin.requests.length, 2)

    // Contrast: with neither override the host model fetch does go through
    // global fetch, where the middleware can rewrite it to the local 18787
    // target. This is the route that produced the local-port symptom and is
    // exactly what the dedicated paths above must not do.
    delete env.DSH_CODEX_SSE_PROXY
    const hostRoutes = []
    const hostResponse = await runModel({ onRoute: source => hostRoutes.push(source) })
    assert.equal(hostResponse.status, 200)
    assert.deepEqual(hostRoutes, ['host'])
    assert.equal(middlewareCalls.length, 1)
    assert.equal(middlewareCalls[0].target, 'https://chatgpt.com/backend-api/codex/responses')
    assert.equal(middlewareCalls[0].rewritten, REWRITTEN_TARGET)
    assert.equal(origin.requests.length, 2)
    assert.equal(configured.tunnels.length, 1)
    assert.equal(legacy.tunnels.length, 1)
  } finally {
    globalThis.fetch = originalFetch
    await network.dispose()
    await closeAll(configured, legacy, origin)
  }
})

test('websocket selection uses the independent proxy, fails closed on an invalid URL, and stays separate from the legacy resolver', async () => {
  const settings = { proxyEnabled: true, proxyUrl: ' 127.0.0.1:7890 ', proxyWebSocket: true }
  const resolved = 'http://127.0.0.1:7890/'
  let resolveCalls = 0
  const policy = createSubscriptionConnection({
    resolveMode: () => 'websocket',
    resolveProxy: async () => { resolveCalls++; return resolved },
    getProxySettings: () => settings,
  })
  const input = { sessionId: 'conversation', apiKey: 'token-one' }
  try {
    const first = await policy.prepare(input)
    const second = await policy.prepare(input)
    const independentSession = first.options.sessionId
    assert.equal(first.options.transport, 'websocket-cached')
    assert.equal(first.network.websocket, true)
    assert.equal(first.network.websocketProxy, resolved)
    assert.deepEqual(first.options.env, {})
    assert.equal(resolveCalls, 0)
    assert.equal(second.options.sessionId, independentSession)
    assert.equal(resolveCalls, 0)
    first.finish({ status: 'ok', transports: ['websocket'] })
    second.finish({ status: 'ok', transports: ['websocket'] })

    settings.proxyWebSocket = false
    const legacy = await policy.prepare(input)
    assert.equal(resolveCalls, 1)
    assert.equal(legacy.network.websocketProxy, resolved)
    assert.notEqual(legacy.options.sessionId, independentSession)
    legacy.finish({ status: 'ok', transports: ['websocket'] })

    settings.proxyWebSocket = true
    const reused = await policy.prepare(input)
    assert.equal(resolveCalls, 1)
    assert.equal(reused.network.websocketProxy, resolved)
    assert.equal(reused.options.sessionId, independentSession)
    reused.finish({ status: 'ok', transports: ['websocket'] })

    settings.proxyModelSse = false
    const unaffected = await policy.prepare(input)
    assert.equal(resolveCalls, 1)
    assert.equal(unaffected.network.websocketProxy, resolved)
    unaffected.finish({ status: 'ok', transports: ['websocket'] })

    settings.proxyUrl = 'http://user:secret@127.0.0.1:7890'
    await assert.rejects(() => policy.prepare(input), error => error instanceof TypeError
      && error.message === INDEPENDENT_PROXY_CONFIG_ERROR
      && !error.message.includes('secret') && !error.message.includes('7890'))
    assert.equal(resolveCalls, 1)

    settings.proxyUrl = ''
    await assert.rejects(() => policy.prepare(input), error => error instanceof TypeError
      && error.message === INDEPENDENT_PROXY_CONFIG_ERROR)
    assert.equal(resolveCalls, 1)

    settings.proxyEnabled = false
    settings.proxyUrl = 'http://127.0.0.1:7890'
    const disabled = await policy.prepare(input)
    assert.equal(resolveCalls, 2)
    assert.equal(disabled.network.websocketProxy, resolved)
    disabled.finish({ status: 'ok', transports: ['websocket'] })
  } finally {
    policy.dispose()
  }
})

test('provider WebSocket failure falls back to independent model SSE without leaking through the environment proxy', async () => {
  const origin = await startOrigin(CHATGPT_TLS)
  const independent = await startConnectProxy({ routes: { 'chatgpt.com:443': { port: origin.port } } })
  const environment = await startConnectProxy({ behavior: 'reject' })
  const settings = { proxyEnabled: true, proxyUrl: independent.url, proxyWebSocket: false, proxyModelSse: true }
  const connection = createSubscriptionConnection({
    resolveMode: () => 'websocket',
    resolveProxy: async () => environment.url,
    getProxySettings: () => settings,
  })
  const network = createCodexNetworkTransport({
    env: { HTTPS_PROXY: environment.url },
    platform: 'test',
    getProxySettings: () => settings,
  })
  const provider = openaiCodexSubscriptionProvider({ connection, runNetwork: network.run })
  const originalWebSocket = globalThis.WebSocket
  const originalEnv = process.env.HTTPS_PROXY
  const originalFetch = globalThis.fetch
  const apiKey = `e30.${Buffer.from(JSON.stringify({ 'https://api.openai.com/auth': { chatgpt_account_id: 'fixture' } })).toString('base64url')}.fake`
  try {
    const model = provider.getModels().find(model => model.id === 'gpt-5.6-luna')
    assert.ok(model)
    const stream = provider.streamSimple(model, { messages: [{ role: 'user', content: 'test', timestamp: Date.now() }] }, {
      apiKey,
      sessionId: 'ws-leak-check',
      signal: AbortSignal.timeout(10000),
    })
    const events = []
    for await (const event of stream) events.push(event.type)
    assert.ok(events.includes('done'), events.join(','))
    assert.equal(environment.tunnels.length, 1)
    assert.equal(environment.tunnels[0].target, 'chatgpt.com:443')
    assert.equal(independent.tunnels.length, 1)
    assert.equal(independent.tunnels[0].target, 'chatgpt.com:443')
    assert.equal(origin.requests.length, 1)
    assert.equal(origin.requests[0].method, 'POST')
    assert.equal(origin.requests[0].url, '/backend-api/codex/responses')
    assert.equal(origin.requests[0].host, 'chatgpt.com')
    const snapshot = connection.snapshot()
    assert.equal(snapshot.sseFallbacks, 1)
    assert.equal(snapshot.websocketFailures, 1)
    assert.doesNotMatch(JSON.stringify(snapshot), /ws-leak-check|fixture|Error/u)
    assert.equal(globalThis.WebSocket, originalWebSocket)
    assert.equal(globalThis.fetch, originalFetch)
    assert.equal(process.env.HTTPS_PROXY, originalEnv)
  } finally {
    connection.dispose()
    await network.dispose()
    await closeAll(independent, environment, origin)
  }
})

test('proxy/test RPC uses the real probe by default and keeps probe failures in the outer success envelope', async () => {
  const origin = await startOrigin(CHATGPT_TLS, (_req, res) => {
    res.writeHead(503, { 'content-type': 'text/plain' })
    res.end('unavailable')
  })
  const proxy = await startConnectProxy({ routes: { 'chatgpt.com:443': { port: origin.port } } })
  const reject = await startConnectProxy({ behavior: 'reject' })
  const handler = createSubscriptionRpcHandler({})
  try {
    const success = await handler('proxy/test', { proxyUrl: proxy.url })
    assert.equal(success.ok, true)
    assert.equal(success.value.ok, true)
    assert.ok(Number.isInteger(success.value.latencyMs) && success.value.latencyMs >= 0)
    assert.equal(Object.hasOwn(success.value, 'error'), false)
    assert.deepEqual(Object.keys(success.value).sort(), ['latencyMs', 'ok'])
    assert.equal(proxy.tunnels.length, 1)
    assert.equal(origin.requests.length, 1)
    assert.equal(origin.requests[0].method, 'GET')
    assert.equal(origin.requests[0].url, '/')
    assert.equal(origin.requests[0].headers.authorization, undefined)

    const failure = await handler('proxy/test', { proxyUrl: reject.url })
    assert.equal(failure.ok, true)
    assert.equal(failure.value.ok, false)
    assert.equal(failure.value.error, 'Proxy connection failed')
    assert.ok(Number.isInteger(failure.value.latencyMs) && failure.value.latencyMs >= 0)
    assert.doesNotMatch(JSON.stringify(failure), new RegExp(String(reject.port)))
    assert.equal(reject.tunnels.length, 1)

    const invalid = await handler('proxy/test', { proxyUrl: 'http://user:secret@127.0.0.1:7890' })
    assert.equal(invalid.ok, false)
    assert.equal(invalid.error.code, 'invalid-input')
    assert.equal(Object.hasOwn(invalid, 'value'), false)
    assert.doesNotMatch(JSON.stringify(invalid), /secret|7890|user:pass/u)
  } finally {
    await closeAll(proxy, reject, origin)
  }
})

test('proxy/test RPC validates its input shape and reports probe exceptions as a sanitized internal error', async () => {
  const calls = []
  let next = async () => ({ ok: true, latencyMs: 7 })
  const handler = createSubscriptionRpcHandler({
    testProxy: async proxyUrl => { calls.push(proxyUrl); return next(proxyUrl) },
  })

  const success = await handler('proxy/test', { proxyUrl: ' http://127.0.0.1:7890 ' })
  assert.deepEqual(success, { ok: true, value: { ok: true, latencyMs: 7 } })
  assert.deepEqual(calls, ['http://127.0.0.1:7890/'])

  next = async () => ({ ok: false, latencyMs: 42, error: 'Proxy connection timed out' })
  const timeout = await handler('proxy/test', { proxyUrl: 'http://127.0.0.1:7890/' })
  assert.deepEqual(timeout, { ok: true, value: { ok: false, latencyMs: 42, error: 'Proxy connection timed out' } })

  next = async () => { throw new Error('boom http://user:secret@127.0.0.1:7890') }
  const thrown = await handler('proxy/test', { proxyUrl: 'http://127.0.0.1:7890/' })
  assert.equal(thrown.ok, false)
  assert.equal(thrown.error.code, 'internal')
  assert.equal(thrown.error.message, 'Could not test proxy connection')
  assert.equal(Object.hasOwn(thrown, 'value'), false)
  assert.doesNotMatch(JSON.stringify(thrown), /boom|secret|7890/u)

  next = async () => ({ ok: false })
  const sparse = await handler('proxy/test', { proxyUrl: 'http://127.0.0.1:7890/' })
  assert.deepEqual(sparse, { ok: true, value: { ok: false, latencyMs: 0, error: 'Proxy connection failed' } })
  assert.equal(calls.length, 4)

  const invalidPayloads = [
    null,
    [],
    'http://127.0.0.1:7890',
    {},
    { proxyUrl: '' },
    { proxyUrl: '   ' },
    { proxyUrl: '127.0.0.1:7890' },
    { proxyUrl: 'socks4://127.0.0.1:1080' },
    { proxyUrl: 'socks5://user:secret@127.0.0.1:1080' },
    { proxyUrl: 'http://user:secret@127.0.0.1:7890' },
    { proxyUrl: 'http://127.0.0.1:7890/status' },
    { proxyUrl: 'http://127.0.0.1:7890/?x=1' },
    { proxyUrl: 'http://127.0.0.1:7890/#x' },
    { proxyUrl: 'http://127.0.0.1:7890/', extra: true },
    { proxyUrl: 'http://127.0.0.1:7890', sessionId: 'x' },
    { proxyUrl: 123 },
  ]
  for (const payload of invalidPayloads) {
    const result = await handler('proxy/test', payload)
    assert.equal(result.ok, false, JSON.stringify(payload))
    assert.equal(result.error.code, 'invalid-input', JSON.stringify(payload))
    assert.equal(Object.hasOwn(result, 'value'), false)
    assert.doesNotMatch(JSON.stringify(result), /secret|user:pass|7890/u)
  }
  assert.equal(calls.length, 4)
})

test('unreadable proxy settings fail closed for transport and websocket preparation without dialing', async () => {
  const origin = await startOrigin(CHATGPT_TLS)
  const loopback = await startOrigin(LOOPBACK_TLS)
  const independent = await startConnectProxy({
    routes: { 'chatgpt.com:443': { port: origin.port } },
  })
  const environment = await startConnectProxy({
    routes: {
      'chatgpt.com:443': { port: origin.port },
      [`localhost:${loopback.port}`]: { port: loopback.port },
    },
  })
  const settings = { proxyEnabled: true, proxyUrl: independent.url }
  let reader = () => { throw new Error('reader secret http://user:pass@127.0.0.1:7890') }
  const network = createCodexNetworkTransport({
    env: { HTTPS_PROXY: environment.url },
    platform: 'test',
    getProxySettings: () => reader(),
    hosts: new Set(['localhost', 'chatgpt.com', 'auth.openai.com']),
  })
  let resolveCalls = 0
  const policy = createSubscriptionConnection({
    resolveMode: () => 'websocket',
    resolveProxy: async () => { resolveCalls++; return environment.url },
    getProxySettings: () => reader(),
  })
  const safeConfigError = error => error instanceof TypeError
    && error.message === INDEPENDENT_PROXY_CONFIG_ERROR
    && !error.message.includes('secret') && !error.message.includes('7890')
  try {
    let fallbackCalls = 0
    await assert.rejects(() => network.run('model', async fetch => fetch('https://chatgpt.com/backend-api/codex/responses', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{}',
    }), {
      requestFetch: true,
      fallbackFetch: async () => { fallbackCalls++; return new Response(SSE_BODY, { status: 200 }) },
    }), safeConfigError)
    await assert.rejects(() => network.fetch('quota', `https://localhost:${loopback.port}/quota`, { signal: AbortSignal.timeout(5000) }), safeConfigError)
    await assert.rejects(() => network.fetch('voice', `https://localhost:${loopback.port}/voice`, { signal: AbortSignal.timeout(5000) }), safeConfigError)
    await assert.rejects(() => policy.prepare({ sessionId: 'conversation', apiKey: 'token' }), safeConfigError)
    assert.equal(resolveCalls, 0)
    assert.equal(fallbackCalls, 0)

    const aborted = new AbortController()
    aborted.abort()
    let abortedError
    try {
      await policy.prepare({ sessionId: 'conversation', apiKey: 'token', signal: aborted.signal })
    } catch (error) {
      abortedError = error
    }
    assert.equal(abortedError?.name, 'AbortError')
    assert.equal(resolveCalls, 0)

    reader = () => Promise.resolve(settings)
    await assert.rejects(() => network.fetch('quota', `https://localhost:${loopback.port}/quota`, { signal: AbortSignal.timeout(5000) }), safeConfigError)
    await assert.rejects(() => policy.prepare({ sessionId: 'conversation', apiKey: 'token' }), safeConfigError)
    assert.equal(resolveCalls, 0)

    const unreadable = { get proxyEnabled() { throw new Error('getter secret') } }
    const getterNetwork = createCodexNetworkTransport({
      env: { HTTPS_PROXY: environment.url },
      platform: 'test',
      getProxySettings: () => unreadable,
      hosts: new Set(['localhost', 'chatgpt.com']),
    })
    try {
      await assert.rejects(() => getterNetwork.fetch('quota', `https://localhost:${loopback.port}/quota`, { signal: AbortSignal.timeout(5000) }), error => error instanceof TypeError
        && error.message === INDEPENDENT_PROXY_CONFIG_ERROR
        && !error.message.includes('getter'))
    } finally {
      await getterNetwork.dispose()
    }

    assert.equal(origin.requests.length, 0)
    assert.equal(loopback.requests.length, 0)
    assert.equal(independent.tunnels.length, 0)
    assert.equal(environment.tunnels.length, 0)
  } finally {
    await network.dispose()
    await closeAll(independent, environment, origin, loopback)
  }
})

test('WebSocket-only independent selection keeps SDK fallback SSE and cooldown retries on the same independent proxy', async () => {
  const origin = await startOrigin(CHATGPT_TLS)
  const leakOrigin = await startOrigin(CHATGPT_TLS)
  const independent = await startConnectProxy({ routes: { 'chatgpt.com:443': { port: origin.port } } })
  const environment = await startConnectProxy({ routes: { 'chatgpt.com:443': { port: leakOrigin.port } } })
  const settings = { proxyEnabled: true, proxyUrl: independent.url, proxyWebSocket: true, proxyModelSse: false }
  let resolveCalls = 0
  const connection = createSubscriptionConnection({
    resolveMode: () => 'websocket',
    resolveProxy: async () => { resolveCalls++; return environment.url },
    getProxySettings: () => settings,
    cooldownMs: 30000,
    random: () => 0.5,
  })
  const network = createCodexNetworkTransport({
    env: { HTTPS_PROXY: environment.url },
    platform: 'test',
    getProxySettings: () => settings,
  })
  const provider = openaiCodexSubscriptionProvider({ connection, runNetwork: network.run })
  const originalWebSocket = globalThis.WebSocket
  const originalEnv = process.env.HTTPS_PROXY
  const originalFetch = globalThis.fetch
  const realFetch = originalFetch
  const directFetchCalls = []
  const preparedCalls = []
  const originalPrepare = connection.prepare
  connection.prepare = async (...args) => {
    const prepared = await originalPrepare(...args)
    preparedCalls.push(prepared)
    return prepared
  }
  const fetchTrap = (input, init) => {
    if (init?.dispatcher) return realFetch(input, init)
    directFetchCalls.push({ url: String(input), method: init?.method })
    return Promise.resolve(new Response(SSE_BODY, { status: 200, headers: { 'content-type': 'text/event-stream' } }))
  }
  globalThis.fetch = fetchTrap
  const apiKey = `e30.${Buffer.from(JSON.stringify({ 'https://api.openai.com/auth': { chatgpt_account_id: 'fixture' } })).toString('base64url')}.fake`
  try {
    const model = provider.getModels().find(model => model.id === 'gpt-5.6-luna')
    assert.ok(model)
    const runStream = async () => {
      const stream = provider.streamSimple(model, {
        messages: [{ role: 'user', content: 'test', timestamp: Date.now() }],
      }, {
        apiKey,
        sessionId: 'ws-only-fallback',
        signal: AbortSignal.timeout(15000),
      })
      const events = []
      for await (const event of stream) events.push(event.type)
      return events
    }

    const firstEvents = await runStream()
    assert.ok(firstEvents.includes('done'), firstEvents.join(','))
    assert.equal(resolveCalls, 0)
    assert.equal(preparedCalls.length, 1)
    assert.equal(preparedCalls[0].options.transport, 'websocket-cached')
    assert.equal(preparedCalls[0].diagnostic.preference, 'websocket')
    assert.equal(preparedCalls[0].diagnostic.selectionReason, 'websocket-preferred')
    assert.equal(preparedCalls[0].network.websocketProxySource, 'independent-proxy')
    assert.equal(environment.tunnels.length, 0)
    assert.equal(leakOrigin.requests.length, 0)
    assert.equal(directFetchCalls.length, 0)
    assert.ok(independent.tunnels.length >= 2, String(independent.tunnels.length))
    assert.ok(independent.tunnels.every(tunnel => tunnel.method === 'CONNECT' && tunnel.target === 'chatgpt.com:443'))
    const wsAttempts = origin.requests.filter(request => request.method === 'GET' && request.url === '/backend-api/codex/responses')
    const sseRequests = origin.requests.filter(request => request.method === 'POST' && request.url === '/backend-api/codex/responses')
    assert.equal(wsAttempts.length, 1)
    assert.equal(wsAttempts[0].headers.upgrade, 'websocket')
    assert.equal(wsAttempts[0].host, 'chatgpt.com')
    assert.equal(sseRequests.length, 1)
    assert.equal(sseRequests[0].headers.accept, 'text/event-stream')
    let snapshot = connection.snapshot()
    assert.equal(snapshot.websocketFailures, 1)
    assert.equal(snapshot.sseFallbacks, 1)
    assert.equal(snapshot.cooldownRequests, 0)

    const secondEvents = await runStream()
    assert.ok(secondEvents.includes('done'), secondEvents.join(','))
    assert.equal(resolveCalls, 0)
    assert.equal(preparedCalls.length, 2)
    assert.equal(preparedCalls[1].options.transport, 'sse')
    assert.equal(preparedCalls[1].diagnostic.selectionReason, 'ws-cooldown')
    assert.equal(preparedCalls[1].network.websocketProxySource, 'independent-proxy')
    snapshot = connection.snapshot()
    assert.equal(snapshot.websocketFailures, 1)
    assert.equal(snapshot.sseFallbacks, 1)
    assert.equal(snapshot.cooldownRequests, 1)
    assert.equal(environment.tunnels.length, 0)
    assert.equal(leakOrigin.requests.length, 0)
    assert.equal(directFetchCalls.length, 0)
    assert.equal(origin.requests.filter(request => request.method === 'POST' && request.url === '/backend-api/codex/responses').length, 2)
    assert.equal(origin.requests.filter(request => request.method === 'GET' && request.url === '/backend-api/codex/responses').length, 1)
    assert.ok(independent.tunnels.every(tunnel => tunnel.method === 'CONNECT' && tunnel.target === 'chatgpt.com:443'))
    assert.equal(globalThis.WebSocket, originalWebSocket)
    assert.equal(globalThis.fetch, fetchTrap)
    assert.equal(process.env.HTTPS_PROXY, originalEnv)
  } finally {
    globalThis.fetch = originalFetch
    connection.prepare = originalPrepare
    connection.dispose()
    await network.dispose()
    await closeAll(independent, environment, origin, leakOrigin)
  }
})

test('login follows the oauth independent proxy switch and shares its proxy routing with oauth', async () => {
  const origin = await startOrigin(CHATGPT_TLS)
  const independent = await startConnectProxy({ routes: { 'auth.openai.com:443': { port: origin.port } } })
  const environment = await startConnectProxy({ routes: { 'auth.openai.com:443': { port: origin.port } } })
  const settings = { proxyEnabled: true, proxyUrl: independent.url, proxyAuth: true }
  const network = createCodexNetworkTransport({
    env: { HTTPS_PROXY: environment.url },
    platform: 'test',
    getProxySettings: () => settings,
  })
  const routes = []
  const runAuthRequest = async area => {
    const response = await network.run(area, () => globalThis.fetch('https://auth.openai.com/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{"grant_type":"refresh_token"}',
    }), { onRoute: source => routes.push(`${area}:${source}`) })
    assert.equal(response.status, 200)
    assert.deepEqual(await response.json(), { access_token: 'access', expires_in: 3600 })
  }
  try {
    assert.equal(resolveIndependentProxy(settings, 'login'), resolveIndependentProxy(settings, 'oauth'))
    await runAuthRequest('login')
    await runAuthRequest('oauth')
    assert.deepEqual(routes, ['login:proxy', 'oauth:proxy'])
    assert.equal(independent.tunnels.length, 2)
    assert.equal(environment.tunnels.length, 0)
    assert.equal(origin.requests.length, 2)
    assert.ok(origin.requests.every(request => request.method === 'POST'
      && request.url === '/oauth/token'
      && request.body === '{"grant_type":"refresh_token"}' && request.headers.authorization === undefined))

    settings.proxyAuth = false
    await runAuthRequest('login')
    await runAuthRequest('oauth')
    assert.deepEqual(routes, ['login:proxy', 'oauth:proxy', 'login:environment', 'oauth:environment'])
    assert.equal(independent.tunnels.length, 2)
    assert.equal(environment.tunnels.length, 2)
    assert.equal(origin.requests.length, 4)
  } finally {
    await network.dispose()
    await closeAll(independent, environment, origin)
  }
})

test('remote-image routes signed storage uploads through the independent image proxy without widening other areas', async () => {
  const futureSec = Math.floor(Date.now() / 1000) + 3600
  const uploadUrl = `https://acct.blob.core.windows.net/container/dsh-image?se=${futureSec}&sig=upload`
  const downloadUrl = `https://acct.blob.core.windows.net/container/dsh-image?se=${futureSec}&sig=download`
  const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=', 'base64')
  const chatgptOrigin = await startOrigin(CHATGPT_TLS, (req, res) => {
    if (req.method === 'POST' && req.url === '/backend-api/files') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ file_id: 'file-abc123', upload_url: uploadUrl }))
      return
    }
    if (req.method === 'POST' && req.url === '/backend-api/files/file-abc123/uploaded') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ status: 'success', download_url: downloadUrl }))
      return
    }
    res.writeHead(404)
    res.end()
  })
  const storageOrigin = await startOrigin(BLOB_TLS, (_req, res) => {
    res.writeHead(201, { 'content-type': 'text/plain' })
    res.end('created')
  })
  const routes = {
    'chatgpt.com:443': { port: chatgptOrigin.port },
    'acct.blob.core.windows.net:443': { port: storageOrigin.port },
  }
  const independent = await startConnectProxy({ routes })
  const environment = await startConnectProxy({ routes })
  const settings = { proxyEnabled: true, proxyUrl: independent.url, proxyImage: true }
  const network = createCodexNetworkTransport({
    env: { HTTPS_PROXY: environment.url },
    platform: 'test',
    getProxySettings: () => settings,
  })
  const originalFetch = globalThis.fetch
  const realFetch = originalFetch
  const directFetchCalls = []
  const fetchTrap = (input, init) => {
    if (init?.dispatcher) return realFetch(input, init)
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
    directFetchCalls.push({ url, method: init?.method ?? 'GET', body: init?.body })
    return Promise.resolve(new Response('direct', { status: 200, headers: { 'content-type': 'text/plain' } }))
  }
  globalThis.fetch = fetchTrap
  const assets = createRemoteImageAssets({
    credentials: async () => ({ access: 'access-token', accountId: 'account' }),
    fetch: (input, init) => network.fetch('remote-image', input, init),
    timeoutMs: 10000,
  })
  try {
    const result = await assets.publish({ data: new Uint8Array(png), mediaType: 'image/png' }, AbortSignal.timeout(10000))
    assert.equal(result.fileId, 'file-abc123')
    assert.equal(result.downloadUrl, downloadUrl)
    assert.equal(directFetchCalls.length, 0)
    assert.equal(environment.tunnels.length, 0)
    assert.deepEqual(independent.tunnels.map(tunnel => tunnel.target), [
      'chatgpt.com:443',
      'acct.blob.core.windows.net:443',
      'chatgpt.com:443',
    ])
    assert.ok(independent.tunnels.every(tunnel => tunnel.method === 'CONNECT' && tunnel.headers['proxy-authorization'] === undefined))
    assert.equal(chatgptOrigin.requests.length, 2)
    const created = chatgptOrigin.requests[0]
    assert.equal(created.method, 'POST')
    assert.equal(created.url, '/backend-api/files')
    assert.equal(created.host, 'chatgpt.com')
    assert.equal(created.headers.authorization, 'Bearer access-token')
    assert.equal(created.headers['chatgpt-account-id'], 'account')
    assert.equal(created.headers['content-type'], 'application/json')
    const creation = JSON.parse(created.body)
    assert.equal(creation.file_size, png.length)
    assert.equal(creation.use_case, 'codex')
    const finalized = chatgptOrigin.requests[1]
    assert.equal(finalized.method, 'POST')
    assert.equal(finalized.url, '/backend-api/files/file-abc123/uploaded')
    assert.equal(finalized.headers.authorization, 'Bearer access-token')
    assert.equal(finalized.headers['chatgpt-account-id'], 'account')
    assert.deepEqual(JSON.parse(finalized.body), {})
    assert.equal(storageOrigin.requests.length, 1)
    const upload = storageOrigin.requests[0]
    assert.equal(upload.method, 'PUT')
    assert.equal(upload.url, `/container/dsh-image?se=${futureSec}&sig=upload`)
    assert.equal(upload.host, 'acct.blob.core.windows.net')
    assert.equal(upload.headers['x-ms-blob-type'], 'BlockBlob')
    assert.equal(upload.headers['content-type'], 'image/png')
    assert.equal(upload.headers['content-length'], String(png.length))
    assert.equal(upload.headers.authorization, undefined)
    assert.equal(upload.headers.cookie, undefined)
    assert.deepEqual(upload.rawBody, png)

    const tunnelCount = independent.tunnels.length
    settings.proxyImage = false
    const disabled = await network.fetch('remote-image', uploadUrl, { method: 'PUT', body: 'disabled' })
    assert.equal(disabled.status, 200)
    assert.equal(independent.tunnels.length, tunnelCount)
    assert.equal(environment.tunnels.length, 0)

    settings.proxyImage = true
    for (const [area, url, body] of [
      ['voice', uploadUrl, 'voice'],
      ['remote', uploadUrl, 'remote'],
      ['image', uploadUrl, 'plain-image'],
      ['remote-image', 'https://example.test/not-a-signed-storage-host', 'unrelated'],
    ]) {
      const response = await network.fetch(area, url, { method: 'PUT', body })
      assert.equal(response.status, 200, area)
      assert.equal(await response.text(), 'direct', area)
    }
    assert.equal(independent.tunnels.length, tunnelCount)
    assert.equal(environment.tunnels.length, 0)
    assert.equal(directFetchCalls.length, 5)
    assert.ok(directFetchCalls.every(call => call.method === 'PUT'
      && (call.url === uploadUrl || call.url === 'https://example.test/not-a-signed-storage-host')))
    assert.equal(globalThis.fetch, fetchTrap)
  } finally {
    globalThis.fetch = originalFetch
    await network.dispose()
    await closeAll(independent, environment, chatgptOrigin, storageOrigin)
  }
})
