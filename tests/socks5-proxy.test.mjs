// Local SOCKS5 regression coverage: a loopback SOCKS5 proxy relays the
// encrypted connection to a loopback HTTPS/WSS origin, so every assertion is
// made on real bytes on the wire (greeting, CONNECT, TLS and WebSocket frames).
// No test server is allowed to contact the network.
import test, { after } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import https from 'node:https'
import net from 'node:net'
import tls from 'node:tls'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { WebSocketServer } from 'ws'
import {
  createCodexNetworkTransport,
  fetchThroughProxy,
} from '../src/oauth-network.js'
import {
  testIndependentProxy,
} from '../src/independent-proxy.js'
import { createSubscriptionConnection } from '../src/subscription-connection.js'

const TLS_DIR = join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'independent-proxy-tls')
const CHATGPT_TLS = {
  key: readFileSync(join(TLS_DIR, 'chatgpt-key.pem')),
  cert: readFileSync(join(TLS_DIR, 'chatgpt-cert.pem')),
}

// The fixture certificate is a private test CA issued for chatgpt.com only.
const originalCACertificates = tls.getCACertificates('default')
tls.setDefaultCACertificates([...originalCACertificates, CHATGPT_TLS.cert])
after(() => { tls.setDefaultCACertificates(originalCACertificates) })

const SSE_BODY = [
  'data: {"type":"response.created","response":{"id":"socks5-proxy"}}',
  '',
  'data: {"type":"response.done","response":{"id":"socks5-proxy","status":"completed","output":[],"usage":{"input_tokens":1,"output_tokens":0,"total_tokens":1}}}',
  '',
  '',
].join('\n')

const SCHEMES = ['socks5', 'socks5h']

async function closeAll(...servers) {
  await Promise.allSettled(servers.map(server => server.close()))
}

async function waitFor(predicate, timeoutMs, message) {
  const deadline = Date.now() + timeoutMs
  while (!predicate()) {
    if (Date.now() >= deadline) throw new Error(`Timed out waiting for ${message}`)
    await new Promise(resolve => setTimeout(resolve, 5))
  }
}

async function startOrigin({ ws = false } = {}) {
  const requests = []
  const upgrades = []
  const sockets = new Set()
  const track = socket => { sockets.add(socket); socket.once('close', () => sockets.delete(socket)); socket.on('error', () => {}) }
  const server = https.createServer(CHATGPT_TLS, (req, res) => {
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
      }
      requests.push(record)
      if (req.url === '/backend-api/codex/responses' && req.method === 'POST') {
        res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' })
        res.end(SSE_BODY)
        return
      }
      if (req.url === '/oauth/token' && req.method === 'POST') {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ access_token: 'access', expires_in: 3600 }))
        return
      }
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end(`ok:${req.url}`)
    })
  })
  server.on('connection', track)
  server.on('secureConnection', track)
  server.on('upgrade', (req, socket) => {
    track(socket)
    upgrades.push({ url: req.url, host: req.headers.host, headers: { ...req.headers } })
    if (!ws) {
      socket.end('HTTP/1.1 426 Upgrade Required\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
    }
  })
  let wss
  if (ws) {
    wss = new WebSocketServer({ server })
    wss.on('connection', socket => {
      socket.on('error', () => {})
      socket.on('message', data => { socket.send(JSON.stringify({ type: 'echo', received: data.toString() })) })
    })
  }
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', resolve)
  })
  return {
    port: server.address().port,
    requests,
    upgrades,
    async close() {
      for (const client of wss?.clients ?? []) client.terminate()
      if (wss) await new Promise(resolve => wss.close(resolve))
      for (const socket of sockets) socket.destroy()
      sockets.clear()
      server.closeAllConnections?.()
      await new Promise(resolve => server.close(resolve))
    },
  }
}

// Minimal RFC 1928 no-authentication SOCKS5 server. It records every CONNECT
// request (including the address type) so tests can prove that both socks5://
// and socks5h:// hand the destination host name to the proxy instead of
// resolving it locally. `behavior` injects handshake failures and timeouts.
async function startSocks5Proxy({ routes = {}, behavior = 'tunnel' } = {}) {
  const tunnels = []
  const greetings = []
  const sockets = new Set()
  const clientSockets = new Set()
  let connections = 0
  let closedConnections = 0
  const track = socket => {
    sockets.add(socket)
    socket.once('close', () => sockets.delete(socket))
    socket.on('error', () => {})
  }
  const server = net.createServer(client => {
    connections += 1
    track(client)
    clientSockets.add(client)
    client.once('close', () => {
      clientSockets.delete(client)
      closedConnections += 1
    })
    let buffer = Buffer.alloc(0)
    let state = 'greeting'
    let upstream
    const replyError = code => {
      const reply = Buffer.from([0x05, code, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
      client.write(reply)
      client.end()
      state = 'closed'
    }
    const processBuffer = () => {
      if (state === 'greeting') {
        if (buffer.length < 2) return
        if (buffer[0] !== 0x05) { client.destroy(); state = 'closed'; return }
        const methods = [...buffer.subarray(2, 2 + buffer[1])]
        if (buffer.length < 2 + buffer[1]) return
        buffer = buffer.subarray(2 + buffer[1])
        greetings.push({ version: 0x05, methods })
        if (behavior === 'reject-greeting') {
          client.end(Buffer.from([0x05, 0xff]))
          state = 'closed'
          return
        }
        if (behavior === 'garbage-greeting') { client.end('not-a-socks-server'); state = 'closed'; return }
        if (behavior === 'hang-greeting') { state = 'hang'; return }
        if (!methods.includes(0x00)) { client.end(Buffer.from([0x05, 0xff])); state = 'closed'; return }
        client.write(Buffer.from([0x05, 0x00]))
        state = 'connect'
      }
      if (state !== 'connect') return
      if (buffer.length < 4) return
      if (buffer[0] !== 0x05) { client.destroy(); state = 'closed'; return }
      const command = buffer[1]
      const atyp = buffer[3]
      let position = 4
      let host
      if (atyp === 0x01) {
        if (buffer.length < position + 4 + 2) return
        host = [...buffer.subarray(position, position + 4)].join('.')
        position += 4
      } else if (atyp === 0x03) {
        if (buffer.length < position + 1) return
        const length = buffer[position]
        if (buffer.length < position + 1 + length + 2) return
        host = buffer.subarray(position + 1, position + 1 + length).toString('utf8')
        position += 1 + length
      } else if (atyp === 0x04) {
        if (buffer.length < position + 16 + 2) return
        const groups = []
        for (let index = 0; index < 8; index += 1) groups.push(buffer.readUInt16BE(position + index * 2).toString(16))
        host = groups.join(':')
        position += 16
      } else { replyError(0x08); return }
      const port = buffer.readUInt16BE(position)
      position += 2
      const leftover = buffer.subarray(position)
      buffer = Buffer.alloc(0)
      const record = { command, atyp, host, port, target: `${host}:${port}` }
      tunnels.push(record)
      if (behavior === 'reject-connect') { replyError(0x02); return }
      if (behavior === 'garbage-connect') { client.end('not-a-socks-reply'); state = 'closed'; return }
      if (behavior === 'hang-connect') { state = 'hang'; return }
      if (command !== 0x01) { replyError(0x07); return }
      const route = routes[record.target]
      if (!route) { replyError(0x04); return }
      upstream = net.connect({ host: route.host ?? '127.0.0.1', port: route.port })
      track(upstream)
      upstream.on('error', () => client.destroy())
      upstream.once('connect', () => {
        client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0x7f, 0x00, 0x00, 0x01, 0x00, 0x00]))
        if (leftover.length > 0) upstream.write(leftover)
        upstream.pipe(client)
        client.pipe(upstream)
      })
      client.once('close', () => upstream?.destroy())
      upstream.once('close', () => client.destroy())
      state = 'pipe'
    }
    client.on('data', chunk => {
      if (state === 'closed' || state === 'pipe') return
      buffer = buffer.length > 0 ? Buffer.concat([buffer, chunk]) : chunk
      processBuffer()
    })
  })
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', resolve)
  })
  const port = server.address().port
  return {
    port,
    get connections() { return connections },
    get closedConnections() { return closedConnections },
    get openConnections() { return clientSockets.size },
    get openSockets() { return sockets.size },
    greetings,
    tunnels,
    url: scheme => `${scheme}://127.0.0.1:${port}`,
    async close() {
      for (const socket of sockets) socket.destroy()
      sockets.clear()
      clientSockets.clear()
      await new Promise(resolve => server.close(resolve))
    },
  }
}

// An HTTP CONNECT proxy that records and rejects everything. Environment
// variables point here, so a regression that falls back to HTTPS_PROXY or
// performs a direct request is observable as a recorded attempt.
async function startHttpTrap() {
  const requests = []
  const tunnels = []
  const sockets = new Set()
  const track = socket => {
    sockets.add(socket)
    socket.once('close', () => sockets.delete(socket))
    socket.on('error', () => {})
  }
  const server = http.createServer((req, res) => {
    requests.push({ method: req.method, url: req.url, headers: { ...req.headers } })
    res.writeHead(502)
    res.end('proxy trap')
  })
  server.on('connection', track)
  server.on('connect', (req, socket) => {
    track(socket)
    tunnels.push({ target: req.url, headers: { ...req.headers } })
    socket.end('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
  })
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', resolve)
  })
  const port = server.address().port
  return {
    port,
    url: `http://127.0.0.1:${port}`,
    requests,
    tunnels,
    async close() {
      for (const socket of sockets) socket.destroy()
      sockets.clear()
      await new Promise(resolve => server.close(resolve))
    },
  }
}

// Replaces the global fetch used as the last-resort direct path. Any call is
// recorded and rejected instead of reaching the real network.
function installFetchTrap() {
  const calls = []
  const original = globalThis.fetch
  const trap = (input, init) => {
    calls.push({ url: String(input?.url ?? input), hasDispatcher: Boolean(init?.dispatcher) })
    return Promise.reject(new Error('unexpected direct fetch'))
  }
  Object.defineProperty(globalThis, 'fetch', { configurable: true, writable: true, value: trap })
  return {
    calls,
    restore() {
      if (globalThis.fetch === trap) {
        Object.defineProperty(globalThis, 'fetch', { configurable: true, writable: true, value: original })
      }
    },
  }
}

function assertNoLeaks(origin, trap, fetchTrap) {
  assert.equal(origin.requests.length, 0, 'origin received an HTTP request')
  assert.equal(origin.upgrades.length, 0, 'origin received a WebSocket upgrade')
  assert.equal(trap.requests.length, 0, 'HTTP proxy received a plain request')
  assert.equal(trap.tunnels.length, 0, 'HTTP proxy received a CONNECT request')
  assert.equal(fetchTrap.calls.length, 0, 'global fetch was called directly')
}

const MODEL_URL = 'https://chatgpt.com/backend-api/codex/responses'
const QUOTA_URL = 'https://chatgpt.com/backend-api/wham/usage'

test('SOCKS5 and SOCKS5H probe the fixed HTTPS origin with remote DNS through the proxy', { timeout: 15000 }, async () => {
  const origin = await startOrigin()
  const proxy = await startSocks5Proxy({ routes: { 'chatgpt.com:443': { port: origin.port } } })
  try {
    for (const scheme of SCHEMES) {
      const probeUrl = proxy.url(scheme)
      const result = await testIndependentProxy(probeUrl, { timeoutMs: 5000 })
      assert.equal(result.ok, true, `${scheme} probe failed: ${result.error}`)
      assert.equal(result.error, undefined)
      assert.equal(Number.isInteger(result.latencyMs), true)
      assert.ok(result.latencyMs >= 0)
    }
    // Only a trailing slash is tolerated on a SOCKS proxy URL; the probe must
    // normalize it and still work.
    const normalized = await testIndependentProxy(`${proxy.url('socks5')}/`, { timeoutMs: 5000 })
    assert.equal(normalized.ok, true, `normalized socks5 probe failed: ${normalized.error}`)

    assert.equal(proxy.greetings.length, 3)
    for (const greeting of proxy.greetings) assert.deepEqual(greeting, { version: 0x05, methods: [0x00] })
    assert.equal(proxy.tunnels.length, 3)
    for (const tunnel of proxy.tunnels) {
      assert.deepEqual(tunnel, { command: 0x01, atyp: 0x03, host: 'chatgpt.com', port: 443, target: 'chatgpt.com:443' })
    }
    assert.equal(origin.requests.length, 3)
    for (const request of origin.requests) {
      assert.equal(request.method, 'GET')
      assert.equal(request.url, '/')
      assert.equal(request.host, 'chatgpt.com')
      assert.equal(request.headers.authorization, undefined)
      assert.equal(request.headers.cookie, undefined)
      assert.equal(request.headers['proxy-authorization'], undefined)
      assert.equal(request.headers['user-agent'], 'dsh-codex-subscription-proxy')
    }
  } finally {
    await closeAll(proxy, origin)
  }
})

test('SOCKS5 probe reports handshake failures and representative timeouts without direct requests', { timeout: 30000 }, async () => {
  const origin = await startOrigin()
  try {
    for (const scheme of SCHEMES) {
      for (const behavior of ['reject-greeting', 'garbage-greeting', 'reject-connect', 'garbage-connect']) {
        const proxy = await startSocks5Proxy({ routes: { 'chatgpt.com:443': { port: origin.port } }, behavior })
        try {
          const result = await testIndependentProxy(proxy.url(scheme), { timeoutMs: 5000 })
          assert.equal(result.ok, false, `${scheme} ${behavior} should fail`)
          assert.equal(result.error, 'Proxy connection failed', `${scheme} ${behavior}`)
          assert.equal(typeof result.latencyMs, 'number')
          assert.ok(result.latencyMs >= 0)
          assert.equal(origin.requests.length, 0)
        } finally {
          await proxy.close()
        }
      }
      for (const behavior of ['hang-greeting', 'hang-connect']) {
        const proxy = await startSocks5Proxy({ routes: { 'chatgpt.com:443': { port: origin.port } }, behavior })
        try {
          const started = performance.now()
          const result = await testIndependentProxy(proxy.url(scheme), { timeoutMs: 120 })
          const elapsed = performance.now() - started
          assert.equal(result.ok, false, `${scheme} ${behavior} should time out`)
          assert.equal(result.error, 'Proxy connection timed out', `${scheme} ${behavior}`)
          assert.ok(result.latencyMs >= 80, `${scheme} ${behavior} latencyMs=${result.latencyMs}`)
          assert.ok(elapsed < 3000, `${scheme} ${behavior} elapsed=${elapsed}`)
          assert.equal(origin.requests.length, 0)
        } finally {
          await proxy.close()
        }
      }
    }
    assert.equal(origin.requests.length, 0)
  } finally {
    await origin.close()
  }
})

test('independent SOCKS5 and SOCKS5H settings carry model SSE, quota and WebSocket traffic with remote DNS', { timeout: 20000 }, async () => {
  for (const scheme of SCHEMES) {
    const origin = await startOrigin({ ws: true })
    const proxy = await startSocks5Proxy({ routes: { 'chatgpt.com:443': { port: origin.port } } })
    const trap = await startHttpTrap()
    const fetchTrap = installFetchTrap()
    const proxyUrl = proxy.url(scheme)
    const settings = {
      proxyEnabled: true,
      proxyUrl,
      proxyModelSse: true,
      proxyQuota: true,
      proxyWebSocket: true,
      proxyAuth: true,
      proxyImage: true,
    }
    const network = createCodexNetworkTransport({
      env: { HTTPS_PROXY: trap.url, HTTP_PROXY: trap.url },
      platform: 'test',
      getProxySettings: () => settings,
    })
    let connection
    try {
      // Probe.
      const probe = await testIndependentProxy(proxyUrl, { timeoutMs: 5000 })
      assert.equal(probe.ok, true, `${scheme} probe failed: ${probe.error}`)
      assert.equal(origin.requests.length, 1)
      assert.equal(origin.requests[0].url, '/')

      // Model SSE goes through the dedicated legacy channel, never global fetch.
      const modelRoutes = []
      const modelFetchPaths = []
      const model = await network.run('model', fetch => fetch(MODEL_URL, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer fixture' },
        body: '{"probe":"socks"}',
      }), {
        requestFetch: true,
        signal: AbortSignal.timeout(5000),
        onRoute: source => modelRoutes.push(source),
        onModelFetchPath: path => modelFetchPaths.push(path),
      })
      assert.equal(model.status, 200, scheme)
      assert.match(await model.text(), /response\.done/)
      assert.deepEqual(modelRoutes, ['model-proxy'], scheme)
      assert.deepEqual(modelFetchPaths, ['dedicated-proxy'], scheme)
      const modelRequest = origin.requests.find(request => request.url === '/backend-api/codex/responses')
      assert.ok(modelRequest, scheme)
      assert.equal(modelRequest.method, 'POST')
      assert.equal(modelRequest.host, 'chatgpt.com')
      assert.equal(modelRequest.body, '{"probe":"socks"}')
      assert.equal(modelRequest.headers.authorization, 'Bearer fixture')
      assert.equal(modelRequest.headers['proxy-authorization'], undefined)
      assert.equal(network.snapshot().model.route, 'model-proxy')

      // Ordinary managed request (quota) uses the independent proxy too.
      const quotaRoutes = []
      const quota = await network.fetch('quota', QUOTA_URL, { signal: AbortSignal.timeout(5000) }, {
        onRoute: source => quotaRoutes.push(source),
      })
      assert.equal(quota.status, 200, scheme)
      assert.equal(await quota.text(), 'ok:/backend-api/wham/usage')
      assert.deepEqual(quotaRoutes, ['proxy'], scheme)
      assert.equal(network.snapshot().quota.route, 'proxy')

      // WebSocket: the address the subscription connection selects from the
      // same settings must carry the wss connection (and its echo) via SOCKS.
      connection = createSubscriptionConnection({
        resolveMode: () => 'websocket',
        resolveProxy: async () => { throw new Error('legacy resolver must not be called') },
        getProxySettings: () => settings,
        cooldownMs: 30000,
        random: () => 0.5,
      })
      const prepared = await connection.prepare({ sessionId: `socks-${scheme}`, apiKey: 'token' })
      assert.equal(prepared.network.websocket, true, scheme)
      assert.equal(prepared.network.websocketProxy, proxyUrl, scheme)
      assert.equal(prepared.network.websocketProxySource, 'independent-proxy', scheme)
      const wsRoutes = []
      const echo = await network.run('model', async () => {
        const socket = new globalThis.WebSocket('wss://chatgpt.com/backend-api/codex/responses', {
          headers: { authorization: 'Bearer fixture' },
        })
        socket.on('error', () => {})
        try {
          await new Promise((resolve, reject) => { socket.once('open', resolve); socket.once('error', reject) })
          const reply = new Promise((resolve, reject) => {
            socket.once('message', data => resolve(JSON.parse(String(data))))
            socket.once('error', reject)
          })
          socket.send('socks-probe')
          return await reply
        } finally {
          socket.close()
        }
      }, {
        websocket: true,
        websocketProxy: prepared.network.websocketProxy,
        signal: AbortSignal.timeout(5000),
        onRoute: source => wsRoutes.push(source),
      })
      prepared.finish({ status: 'ok' })
      assert.deepEqual(echo, { type: 'echo', received: 'socks-probe' }, scheme)
      assert.ok(wsRoutes.includes('proxy'), scheme)
      assert.equal(origin.upgrades.length, 1, scheme)
      assert.equal(origin.upgrades[0].url, '/backend-api/codex/responses')
      assert.equal(origin.upgrades[0].host, 'chatgpt.com')
      assert.equal(origin.upgrades[0].headers.upgrade, 'websocket')
      assert.equal(origin.upgrades[0].headers.authorization, 'Bearer fixture')
      assert.equal(origin.upgrades[0].headers['proxy-authorization'], undefined)

      // Every tunnel recorded by the SOCKS server carries the host name (ATYP 3)
      // and the fixed 443 Codex port; none used an IP address for chatgpt.com.
      assert.equal(proxy.tunnels.length >= 4, true, scheme)
      for (const tunnel of proxy.tunnels) {
        assert.deepEqual(tunnel, { command: 0x01, atyp: 0x03, host: 'chatgpt.com', port: 443, target: 'chatgpt.com:443' })
      }
      assert.ok(proxy.connections >= proxy.tunnels.length)
      assert.equal(origin.requests.length >= 3, true)
      assert.equal(trap.requests.length, 0, scheme)
      assert.equal(trap.tunnels.length, 0, scheme)
      assert.equal(fetchTrap.calls.length, 0, scheme)
    } finally {
      connection?.dispose()
      await network.dispose()
      fetchTrap.restore()
      await closeAll(proxy, trap, origin)
    }
  }
})

test('legacy DSH_CODEX_SSE_PROXY accepts socks5 and socks5h for the dedicated model SSE channel', { timeout: 15000 }, async () => {
  for (const scheme of SCHEMES) {
    const origin = await startOrigin()
    const proxy = await startSocks5Proxy({ routes: { 'chatgpt.com:443': { port: origin.port } } })
    const trap = await startHttpTrap()
    const fetchTrap = installFetchTrap()
    const network = createCodexNetworkTransport({
      env: {
        DSH_CODEX_SSE_PROXY: proxy.url(scheme),
        HTTPS_PROXY: trap.url,
        HTTP_PROXY: trap.url,
      },
      platform: 'test',
    })
    try {
      const routes = []
      const fetchPaths = []
      const response = await network.run('model', fetch => fetch(MODEL_URL, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{"probe":"legacy-socks"}',
      }), {
        requestFetch: true,
        signal: AbortSignal.timeout(5000),
        onRoute: source => routes.push(source),
        onModelFetchPath: path => fetchPaths.push(path),
      })
      assert.equal(response.status, 200, scheme)
      assert.match(await response.text(), /response\.done/)
      assert.deepEqual(routes, ['model-proxy'], scheme)
      assert.deepEqual(fetchPaths, ['dedicated-proxy'], scheme)
      assert.equal(proxy.greetings.length, 1, scheme)
      assert.deepEqual(proxy.greetings[0], { version: 0x05, methods: [0x00] })
      assert.equal(proxy.tunnels.length, 1, scheme)
      assert.deepEqual(proxy.tunnels[0], { command: 0x01, atyp: 0x03, host: 'chatgpt.com', port: 443, target: 'chatgpt.com:443' })
      assert.equal(origin.requests.length, 1, scheme)
      assert.equal(origin.requests[0].method, 'POST')
      assert.equal(origin.requests[0].url, '/backend-api/codex/responses')
      assert.equal(origin.requests[0].host, 'chatgpt.com')
      assert.equal(origin.requests[0].body, '{"probe":"legacy-socks"}')
      assert.equal(origin.requests[0].headers['proxy-authorization'], undefined)
      assert.equal(network.snapshot().model.route, 'model-proxy')
      assert.equal(trap.requests.length, 0, scheme)
      assert.equal(trap.tunnels.length, 0, scheme)
      assert.equal(fetchTrap.calls.length, 0, scheme)
    } finally {
      await network.dispose()
      fetchTrap.restore()
      await closeAll(proxy, trap, origin)
    }
  }
})

test('SOCKS5 failures fail closed for settings model/quota/WS and for the legacy SSE override', { timeout: 30000 }, async () => {
  for (const behavior of ['reject-greeting', 'reject-connect']) {
    for (const scheme of SCHEMES) {
      const origin = await startOrigin()
      const proxy = await startSocks5Proxy({ routes: { 'chatgpt.com:443': { port: origin.port } }, behavior })
      const trap = await startHttpTrap()
      const fetchTrap = installFetchTrap()
      const proxyUrl = proxy.url(scheme)
      const settings = {
        proxyEnabled: true,
        proxyUrl,
        proxyModelSse: true,
        proxyQuota: true,
        proxyWebSocket: true,
        proxyAuth: true,
        proxyImage: true,
      }
      const network = createCodexNetworkTransport({
        env: { HTTPS_PROXY: trap.url, HTTP_PROXY: trap.url },
        platform: 'test',
        getProxySettings: () => settings,
      })
      try {
        const modelRoutes = []
        const modelPaths = []
        let fallbackCalls = 0
        await assert.rejects(() => network.run('model', fetch => fetch(MODEL_URL, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: '{}',
        }), {
          requestFetch: true,
          signal: AbortSignal.timeout(5000),
          fallbackFetch: async () => { fallbackCalls += 1; return new Response(SSE_BODY, { status: 200 }) },
          onRoute: source => modelRoutes.push(source),
          onModelFetchPath: path => modelPaths.push(path),
        }), `${scheme} ${behavior} model`)
        assert.deepEqual(modelRoutes, ['model-proxy'], `${scheme} ${behavior}`)
        assert.deepEqual(modelPaths, ['dedicated-proxy'], `${scheme} ${behavior}`)
        assert.equal(fallbackCalls, 0)

        const quotaRoutes = []
        await assert.rejects(() => network.fetch('quota', QUOTA_URL, { signal: AbortSignal.timeout(5000) }, {
          onRoute: source => quotaRoutes.push(source),
        }), `${scheme} ${behavior} quota`)
        assert.deepEqual(quotaRoutes, ['proxy'], `${scheme} ${behavior}`)

        const wsRoutes = []
        await assert.rejects(() => network.run('model', async () => {
          const socket = new globalThis.WebSocket('wss://chatgpt.com/backend-api/codex/responses')
          socket.on('error', () => {})
          try {
            await new Promise((resolve, reject) => { socket.once('open', resolve); socket.once('error', reject) })
          } finally {
            socket.close()
          }
        }, {
          websocket: true,
          websocketProxy: proxyUrl,
          signal: AbortSignal.timeout(5000),
          onRoute: source => wsRoutes.push(source),
        }), `${scheme} ${behavior} websocket`)
        assert.deepEqual(wsRoutes, ['proxy'], `${scheme} ${behavior}`)

        assertNoLeaks(origin, trap, fetchTrap)
      } finally {
        await network.dispose()
        fetchTrap.restore()
        await closeAll(proxy, trap, origin)
      }

      // Legacy DSH_CODEX_SSE_PROXY with SOCKS must fail closed as well.
      const legacyOrigin = await startOrigin()
      const legacyProxy = await startSocks5Proxy({ routes: { 'chatgpt.com:443': { port: legacyOrigin.port } }, behavior })
      const legacyTrap = await startHttpTrap()
      const legacyFetchTrap = installFetchTrap()
      const legacy = createCodexNetworkTransport({
        env: { DSH_CODEX_SSE_PROXY: legacyProxy.url(scheme), HTTPS_PROXY: legacyTrap.url, HTTP_PROXY: legacyTrap.url },
        platform: 'test',
      })
      try {
        let fallbackCalls = 0
        await assert.rejects(() => legacy.run('model', fetch => fetch(MODEL_URL, { method: 'POST', body: '{}' }), {
          requestFetch: true,
          signal: AbortSignal.timeout(5000),
          fallbackFetch: async () => { fallbackCalls += 1; return new Response(SSE_BODY, { status: 200 }) },
        }), `${scheme} ${behavior} legacy`)
        assert.equal(fallbackCalls, 0)
        assertNoLeaks(legacyOrigin, legacyTrap, legacyFetchTrap)
      } finally {
        await legacy.dispose()
        legacyFetchTrap.restore()
        await closeAll(legacyProxy, legacyTrap, legacyOrigin)
      }
    }
  }
})

test('SOCKS5 handshake timeout surfaces TimeoutError diagnostics without direct or environment requests', { timeout: 15000 }, async () => {
  for (const scheme of SCHEMES) {
    const origin = await startOrigin()
    const proxy = await startSocks5Proxy({ routes: { 'chatgpt.com:443': { port: origin.port } }, behavior: 'hang-connect' })
    const trap = await startHttpTrap()
    const fetchTrap = installFetchTrap()
    const settings = {
      proxyEnabled: true,
      proxyUrl: proxy.url(scheme),
      proxyModelSse: true,
      proxyQuota: true,
    }
    const network = createCodexNetworkTransport({
      env: { HTTPS_PROXY: trap.url, HTTP_PROXY: trap.url },
      platform: 'test',
      getProxySettings: () => settings,
    })
    try {
      // Model SSE goes through the dedicated channel: a silent CONNECT reply
      // must reject the request with the AbortSignal.timeout reason.
      const modelSignal = AbortSignal.timeout(150)
      const modelStarted = performance.now()
      const modelError = await network.run('model', fetch => fetch(MODEL_URL, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{}',
        signal: modelSignal,
      }), {
        requestFetch: true,
        signal: modelSignal,
        onRoute: () => {},
      }).then(() => undefined, error => error)
      const modelElapsed = performance.now() - modelStarted
      assert.equal(modelError?.name, 'TimeoutError', scheme)
      assert.ok(modelElapsed >= 100 && modelElapsed < 3000, `${scheme} model elapsed=${modelElapsed}`)
      assert.deepEqual(network.snapshot().model, {
        status: 'failed', stage: 'transport', code: 'timeout', route: 'model-proxy', elapsed: 'under-1s',
      }, scheme)

      // An ordinary managed request on the same silent SOCKS proxy is diagnosed
      // as a transport timeout instead of being retried directly.
      const quotaSignal = AbortSignal.timeout(150)
      const quotaError = await network.fetch('quota', QUOTA_URL, { signal: quotaSignal }).then(() => undefined, error => error)
      assert.equal(quotaError?.name, 'TimeoutError', scheme)
      assert.deepEqual(network.snapshot().quota, {
        status: 'failed', stage: 'transport', code: 'timeout', route: 'proxy', elapsed: 'under-1s',
      }, scheme)

      assertNoLeaks(origin, trap, fetchTrap)
    } finally {
      await network.dispose()
      fetchTrap.restore()
      await closeAll(proxy, trap, origin)
    }
  }
})

test('SOCKS5 proxy handshake timeout at the probe boundary stays bounded', { timeout: 5000 }, async () => {
  const origin = await startOrigin()
  const proxy = await startSocks5Proxy({ routes: { 'chatgpt.com:443': { port: origin.port } }, behavior: 'hang-greeting' })
  try {
    const started = performance.now()
    const result = await testIndependentProxy(proxy.url('socks5h'), { timeoutMs: 100 })
    const elapsed = performance.now() - started
    assert.equal(result.ok, false)
    assert.equal(result.error, 'Proxy connection timed out')
    assert.ok(result.latencyMs >= 60, `latencyMs=${result.latencyMs}`)
    assert.ok(elapsed < 3000, `elapsed=${elapsed}`)
    assert.equal(origin.requests.length, 0)
  } finally {
    await closeAll(proxy, origin)
  }
})

test('one-shot SOCKS5 agents close their local proxy socket after a completed response is read', { timeout: 10000 }, async () => {
  for (const scheme of SCHEMES) {
    const origin = await startOrigin()
    const proxy = await startSocks5Proxy({ routes: { 'chatgpt.com:443': { port: origin.port } } })
    try {
      // fetchThroughProxy creates one SOCKS agent per request. Reading the whole
      // response body must release that socket; nothing parks it in a free pool.
      const response = await fetchThroughProxy(MODEL_URL, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer fixture' },
        body: '{"probe":"one-shot-close"}',
        signal: AbortSignal.timeout(5000),
      }, proxy.url(scheme))
      assert.equal(response.status, 200, scheme)
      assert.match(await response.text(), /response\.done/u, scheme)

      await waitFor(() => proxy.openConnections === 0, 1500, `${scheme} one-shot SOCKS client socket to close`)
      await waitFor(() => proxy.openSockets === 0, 1500, `${scheme} one-shot SOCKS relay sockets to close`)
      assert.equal(proxy.openConnections, 0, scheme)
      assert.equal(proxy.openSockets, 0, scheme)
      assert.equal(proxy.connections, 1, scheme)
      assert.equal(proxy.closedConnections, 1, scheme)
      assert.deepEqual(proxy.tunnels, [
        { command: 0x01, atyp: 0x03, host: 'chatgpt.com', port: 443, target: 'chatgpt.com:443' },
      ], scheme)
      assert.equal(origin.requests.length, 1, scheme)
      assert.equal(origin.requests[0].body, '{"probe":"one-shot-close"}', scheme)
    } finally {
      await closeAll(proxy, origin)
    }
  }
})

test('cancelling a WebSocket during a hanging SOCKS5 handshake closes the local proxy connection promptly', { timeout: 8000 }, async () => {
  for (const scheme of SCHEMES) {
    const proxy = await startSocks5Proxy({ behavior: 'hang-greeting' })
    const network = createCodexNetworkTransport({ env: {}, platform: 'test' })
    try {
      const routes = []
      const errors = []
      await network.run('model', async () => {
        const socket = new globalThis.WebSocket('wss://chatgpt.com/backend-api/codex/responses', {
          headers: { authorization: 'Bearer fixture' },
        })
        socket.on('error', error => { errors.push(error) })
        const closed = new Promise(resolve => { socket.once('close', resolve) })

        // The SOCKS proxy accepted TCP and received the greeting, then stays
        // silent (like a stalled remote handshake) instead of replying.
        await waitFor(() => proxy.greetings.length === 1 && proxy.openConnections === 1, 2000, `${scheme} SOCKS greeting to reach the hanging proxy`)
        assert.equal(proxy.tunnels.length, 0, scheme)

        // The SDK aborts a pending WebSocket connection by closing it while it
        // is still CONNECTING (code 1000 / reason "aborted").
        const cancelStartedAt = performance.now()
        socket.close(1000, 'aborted')
        await closed
        await waitFor(() => proxy.openConnections === 0, 1500, `${scheme} hanging SOCKS client socket to close after WebSocket cancel`)
        const cancelElapsed = performance.now() - cancelStartedAt

        assert.ok(cancelElapsed < 1500, `${scheme} cancelled SOCKS socket stayed open for ${Math.round(cancelElapsed)}ms`)
        assert.equal(proxy.openConnections, 0, scheme)
        await waitFor(() => proxy.openSockets === 0, 1500, `${scheme} hanging SOCKS sockets to close`)
        assert.equal(proxy.connections, 1, scheme)
        assert.equal(proxy.closedConnections, 1, scheme)
        assert.equal(proxy.greetings.length, 1, scheme)
        assert.equal(proxy.tunnels.length, 0, scheme)
        assert.deepEqual(routes, ['proxy'], scheme)
        assert.equal(errors.length, 1, scheme)
        assert.match(errors[0].message, /WebSocket was closed before the connection was established/u, scheme)
        return 'cancelled'
      }, {
        websocket: true,
        websocketProxy: proxy.url(scheme),
        hosts: new Set(['chatgpt.com']),
        signal: AbortSignal.timeout(4000),
        onRoute: source => routes.push(source),
      })
    } finally {
      await network.dispose()
      await closeAll(proxy)
    }
  }
})
