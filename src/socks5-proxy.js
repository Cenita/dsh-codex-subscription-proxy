// SOCKS5 transport for the dedicated proxy channels. Both
// socks5:// and socks5h:// hand a target *host name* to the proxy as
// ATYP=0x03; no local DNS lookup is performed for the destination address.
// Only the no-authentication method (0x00) is offered; credentials are never
// accepted in proxy URLs.
import { Agent as HttpsAgent } from 'node:https'
import { connect as netConnect, isIP, isIPv4, isIPv6 } from 'node:net'
import { connect as tlsConnect } from 'node:tls'

const SOCKS_VERSION = 0x05
const SOCKS_DEFAULT_PORT = 1080
const DEFAULT_HANDSHAKE_TIMEOUT_MS = 30_000
const SOCKS_PROTOCOLS = new Set(['socks5:', 'socks5h:'])

const TLS_OPTION_KEYS = [
  'ca', 'cert', 'key', 'pfx', 'passphrase', 'ciphers', 'minVersion', 'maxVersion',
  'rejectUnauthorized', 'servername', 'ALPNProtocols', 'checkServerIdentity',
  'secureOptions', 'secureProtocol', 'ecdhCurve', 'sigalgs', 'honorCipherOrder',
  'sessionIdContext', 'session', 'enableTrace', 'pskCallback', 'pskIdentityHint',
  'allowPartialTrustChain',
]

const stripBrackets = host => {
  const text = String(host ?? '')
  return text.startsWith('[') && text.endsWith(']') ? text.slice(1, -1) : text
}

const pickTlsOptions = (...sources) => {
  const picked = {}
  for (const source of sources) {
    if (!source || typeof source !== 'object') continue
    for (const key of TLS_OPTION_KEYS) {
      if (source[key] !== undefined) picked[key] = source[key]
    }
  }
  return picked
}

export function isSocksProxyUrl(value) {
  if (typeof value !== 'string' && !(value instanceof URL)) return false
  try {
    return SOCKS_PROTOCOLS.has((value instanceof URL ? value : new URL(value)).protocol)
  } catch {
    return false
  }
}

function parseSocksProxyUrl(proxyUrl) {
  let url
  try {
    url = proxyUrl instanceof URL ? proxyUrl : new URL(String(proxyUrl))
  } catch {
    throw new TypeError('Invalid SOCKS proxy URL')
  }
  if (!SOCKS_PROTOCOLS.has(url.protocol)) throw new TypeError('Unsupported SOCKS proxy URL')
  if (url.username || url.password) throw new TypeError('SOCKS proxy credentials are not supported')
  const host = stripBrackets(url.hostname)
  if (!host) throw new TypeError('Invalid SOCKS proxy URL')
  const port = url.port ? Number(url.port) : SOCKS_DEFAULT_PORT
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new TypeError('Invalid SOCKS proxy URL')
  return { host, port }
}

function abortError(signal) {
  const reason = signal?.reason
  if (reason instanceof Error) return reason
  const error = new Error('The SOCKS5 proxy connection was aborted')
  error.name = 'AbortError'
  error.code = 'ABORT_ERR'
  return error
}

function ipv6Groups(part) {
  if (!part) return []
  const groups = []
  const pieces = part.split(':')
  for (let index = 0; index < pieces.length; index += 1) {
    const piece = pieces[index]
    if (piece.includes('.')) {
      if (index !== pieces.length - 1) throw new TypeError('Invalid SOCKS5 target host')
      const octets = piece.split('.').map(Number)
      if (octets.length !== 4 || octets.some(octet => !Number.isInteger(octet) || octet < 0 || octet > 255)) {
        throw new TypeError('Invalid SOCKS5 target host')
      }
      groups.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3])
    } else {
      if (!/^[0-9a-f]{1,4}$/iu.test(piece)) throw new TypeError('Invalid SOCKS5 target host')
      groups.push(Number.parseInt(piece, 16))
    }
  }
  return groups
}

function ipv6Buffer(address) {
  const compressed = address.includes('::')
  const halves = compressed ? address.split('::', 2) : [address]
  if (compressed && address.split('::').length > 2) throw new TypeError('Invalid SOCKS5 target host')
  const left = ipv6Groups(halves[0])
  const right = compressed ? ipv6Groups(halves[1]) : []
  const present = left.length + right.length
  if ((compressed && present > 7) || (!compressed && present !== 8)) throw new TypeError('Invalid SOCKS5 target host')
  const groups = compressed ? [...left, ...new Array(8 - present).fill(0), ...right] : left
  const buffer = Buffer.alloc(16)
  groups.forEach((group, index) => buffer.writeUInt16BE(group, index * 2))
  return buffer
}

// CONNECT request with VER=5, CMD=1, RSV=0. The destination is always carried
// as an address, never resolved locally: IP literals use IPv4/IPv6 ATYP and
// every other host name uses DOMAIN (ATYP=0x03).
function buildConnectRequest(host, port) {
  const address = stripBrackets(host).split('%')[0]
  let header
  let encoded
  if (isIPv4(address)) {
    header = Buffer.from([SOCKS_VERSION, 0x01, 0x00, 0x01])
    encoded = Buffer.from(address.split('.').map(Number))
  } else if (isIPv6(address)) {
    header = Buffer.from([SOCKS_VERSION, 0x01, 0x00, 0x04])
    encoded = ipv6Buffer(address)
  } else {
    const name = Buffer.from(address, 'utf8')
    if (name.length === 0 || name.length > 255) throw new TypeError('Invalid SOCKS5 target host')
    header = Buffer.from([SOCKS_VERSION, 0x01, 0x00, 0x03, name.length])
    encoded = name
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new TypeError('Invalid SOCKS5 target port')
  const portBuffer = Buffer.alloc(2)
  portBuffer.writeUInt16BE(port, 0)
  return Buffer.concat([header, encoded, portBuffer])
}

const REPLY_MESSAGES = Object.freeze({
  0x01: 'general SOCKS server failure',
  0x02: 'connection not allowed by ruleset',
  0x03: 'network is unreachable',
  0x04: 'host is unreachable',
  0x05: 'connection refused',
  0x06: 'TTL expired',
  0x07: 'command not supported',
  0x08: 'address type not supported',
})

function replyError(code) {
  const error = new Error(`SOCKS5 proxy rejected the connection: ${REPLY_MESSAGES[code] ?? 'unknown error'}`)
  error.code = 'ERR_SOCKS5_REPLY'
  return error
}

// Tunnels a single TCP connection to the SOCKS5 proxy and completes the
// greeting + CONNECT exchange. Resolves with the raw (still unencrypted)
// socket after the reply, pausing it and unshifting any bytes the proxy
// already forwarded behind the reply.
function openSocks5Tunnel({ proxy, targetHost, targetPort, signal, timeoutMs = DEFAULT_HANDSHAKE_TIMEOUT_MS }) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(abortError(signal))
      return
    }
    let socket
    try {
      socket = netConnect({ host: proxy.host, port: proxy.port })
    } catch (error) {
      reject(error)
      return
    }
    // Keep an error listener for the socket's whole lifetime: after the tunnel
    // is handed to TLS, connection errors are also reported by TLS/undici.
    socket.on('error', () => {})
    let settled = false
    let buffer = Buffer.alloc(0)
    let state = 'greeting'
    let timer

    const cleanup = () => {
      if (timer) clearTimeout(timer)
      socket.removeListener('data', onData)
      socket.removeListener('close', onClose)
      socket.removeListener('error', onError)
      signal?.removeEventListener('abort', onAbort)
    }
    const fail = error => {
      if (settled) return
      settled = true
      cleanup()
      socket.destroy()
      reject(error instanceof Error ? error : new Error(String(error)))
    }
    const succeed = leftover => {
      if (settled) return
      settled = true
      cleanup()
      socket.pause()
      if (leftover.length > 0) socket.unshift(leftover)
      resolve(socket)
    }

    const processBuffer = () => {
      if (state === 'greeting') {
        if (buffer.length < 2) return
        if (buffer[0] !== SOCKS_VERSION) return fail(new Error('Invalid SOCKS5 proxy version'))
        if (buffer[1] !== 0x00) return fail(new Error('SOCKS5 proxy rejected the offered authentication method'))
        buffer = buffer.subarray(2)
        state = 'connect'
        socket.write(buildConnectRequest(targetHost, targetPort))
      }
      if (state === 'connect') {
        if (buffer.length < 4) return
        if (buffer[0] !== SOCKS_VERSION) return fail(new Error('Invalid SOCKS5 reply version'))
        const code = buffer[1]
        if (code !== 0x00) return fail(replyError(code))
        const addressType = buffer[3]
        let total
        if (addressType === 0x01) total = 4 + 4 + 2
        else if (addressType === 0x04) total = 4 + 16 + 2
        else if (addressType === 0x03) {
          if (buffer.length < 5) return
          total = 4 + 1 + buffer[4] + 2
        } else return fail(new Error('Invalid SOCKS5 reply address type'))
        if (buffer.length < total) return
        succeed(buffer.subarray(total))
      }
    }
    const onData = chunk => {
      if (settled) return
      buffer = buffer.length > 0 ? Buffer.concat([buffer, chunk]) : chunk
      try {
        processBuffer()
      } catch (error) {
        fail(error)
      }
    }
    const onClose = () => fail(Object.assign(new Error('SOCKS5 proxy closed the connection'), { code: 'ERR_SOCKS5_CLOSED' }))
    const onError = error => fail(error)
    const onAbort = () => fail(abortError(signal))

    signal?.addEventListener('abort', onAbort, { once: true })
    socket.on('data', onData)
    socket.once('close', onClose)
    socket.once('error', onError)
    if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
      timer = setTimeout(() => fail(Object.assign(new Error('SOCKS5 proxy handshake timed out'), { code: 'ERR_SOCKS5_TIMEOUT' })), timeoutMs)
      timer.unref?.()
    }
    socket.once('connect', () => {
      if (settled) return
      // Greeting: VER=5, NMETHODS=1, METHODS=[0x00 no authentication].
      socket.write(Buffer.from([SOCKS_VERSION, 0x01, 0x00]))
    })
  })
}

const AGENT_OPTION_KEYS = ['keepAlive', 'keepAliveMsecs', 'maxSockets', 'maxFreeSockets', 'maxTotalSockets', 'scheduling', 'timeout']

/**
 * Node http(s).Agent that tunnels each connection through a SOCKS5 proxy and
 * upgrades the tunnel to TLS for the target (HTTPS requests / wss WebSocket).
 * Compatible with https.request, ws and fetchThroughProxy's use of both.
 */
export class Socks5ProxyAgent extends HttpsAgent {
  constructor(proxyUrl, options = {}) {
    const settings = options && typeof options === 'object' ? options : {}
    // Callers create one agent per request/probe/WebSocket, so the agent must
    // not park a finished socket in its free pool. With keepAlive false the
    // Agent destroys the SOCKS+TLS socket as soon as the response is read;
    // callers that really want reuse can still pass keepAlive: true.
    const agentOptions = { keepAlive: false }
    for (const key of AGENT_OPTION_KEYS) {
      if (settings[key] !== undefined) agentOptions[key] = settings[key]
    }
    super(agentOptions)
    this.proxy = parseSocksProxyUrl(proxyUrl)
    this.signal = settings.signal
    this.handshakeTimeoutMs = settings.timeoutMs ?? settings.handshakeTimeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS
    const { signal, timeoutMs, handshakeTimeoutMs, ...tlsOptions } = settings
    this.tlsOptions = pickTlsOptions(tlsOptions)
    this.pending = new Set()
  }

  createConnection(options, callback) {
    const opts = options && typeof options === 'object' ? options : {}
    const host = stripBrackets(opts.hostname || opts.host || '')
    const port = Number(opts.port) || 443
    const signal = opts.signal ?? this.signal
    let rawSocket
    let secureSocket
    let done = false
    const attempt = {
      cancel: error => {
        if (done) return
        const pending = secureSocket ?? rawSocket
        if (pending && typeof pending.destroy === 'function') pending.destroy()
        finish(error)
      },
    }
    const onAbort = () => attempt.cancel(abortError(signal))
    const finish = (error, socket) => {
      if (done) return
      done = true
      this.pending.delete(attempt)
      signal?.removeEventListener('abort', onAbort)
      if (typeof callback === 'function') callback(error ?? null, error ? undefined : socket)
    }

    this.pending.add(attempt)
    signal?.addEventListener('abort', onAbort, { once: true })
    openSocks5Tunnel({
      proxy: this.proxy,
      targetHost: host,
      targetPort: port,
      signal,
      timeoutMs: this.handshakeTimeoutMs,
    }).then(socket => {
      rawSocket = socket
      if (done) {
        socket.destroy()
        return
      }
      let tlsSocket
      try {
        const tlsOptions = { ...this.tlsOptions, ...pickTlsOptions(opts) }
        if (!tlsOptions.servername && !isIP(host)) tlsOptions.servername = host
        tlsSocket = tlsConnect({ ...tlsOptions, socket })
        secureSocket = tlsSocket
      } catch (error) {
        socket.destroy()
        finish(error)
        return
      }
      const onTlsError = error => {
        if (done) return
        tlsSocket.destroy()
        finish(error)
      }
      const onTlsClose = () => {
        if (done) return
        finish(Object.assign(new Error('SOCKS5 proxy connection closed before TLS was established'), { code: 'ERR_SOCKS5_CLOSED' }))
      }
      tlsSocket.once('error', onTlsError)
      tlsSocket.once('close', onTlsClose)
      tlsSocket.once('secureConnect', () => {
        tlsSocket.removeListener('error', onTlsError)
        tlsSocket.removeListener('close', onTlsClose)
        finish(null, tlsSocket)
      })
    }).catch(error => finish(error))
  }

  destroy(...args) {
    for (const attempt of [...this.pending]) {
      attempt.cancel(Object.assign(new Error('SOCKS5 proxy agent destroyed'), { code: 'ERR_SOCKS5_AGENT_DESTROYED' }))
    }
    return super.destroy(...args)
  }
}
