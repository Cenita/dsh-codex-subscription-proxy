// Chooses the Node.js HTTP(S) agent for a proxy URL. SOCKS5/SOCKS5H uses the
// repository's own SOCKS transport; every other URL keeps using
// https-proxy-agent exactly as before.
import { HttpsProxyAgent } from 'https-proxy-agent'
import { Socks5ProxyAgent, isSocksProxyUrl } from './socks5-proxy.js'

export function createNodeProxyAgent(proxyUrl, options = {}) {
  return isSocksProxyUrl(proxyUrl)
    ? new Socks5ProxyAgent(proxyUrl, options)
    : new HttpsProxyAgent(proxyUrl, options)
}
