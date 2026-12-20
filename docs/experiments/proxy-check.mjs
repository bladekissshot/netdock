// Synthetic input for sing-box check / mihomo -t only. No real profiles or service startup.
import { Buffer } from 'node:buffer'

const variant = process.argv[2] ?? 'proxy'
if (!['proxy', 'modern', 'oc', 'broken', 'missing', 'modern-missing', 'meta', 'meta-oc', 'meta-missing'].includes(variant)) {
  throw new Error('Unknown test case')
}

const tls = { enabled: true, server_name: 'hop.example.invalid', utls: { enabled: true, fingerprint: 'chrome' } }
const hop = (tag, port) => ({
  type: 'anytls', tag, server: '192.0.2.1', server_port: port, password: 'example-only', tls,
})
const pairs = Array.from({ length: 15 }, (_, i) => [hop('hop-' + i, 20001 + i), {
  type: 'socks', tag: 'isp-' + i, server: '198.51.100.2', server_port: 1080,
  version: '5', detour: 'hop-' + i, username: 'example', password: 'example-only',
}])
const paths = pairs.map(([, isp]) => isp.tag)
const uuid = '00000000-0000-4000-8000-000000000001'
const peer = { server: '203.0.113.3', server_port: 443 }
const localSet = (tag, rule) => ({ type: 'inline', tag, rules: [rule] })
const config = {
  inbounds: ['normal', 'fixed'].map((tag, i) => ({
    type: 'mixed', tag, listen: '127.0.0.1', listen_port: 31080 + i,
  })),
  outbounds: [
    hop('normal-hop', 443), { type: 'direct', tag: 'direct' },
    { type: 'selector', tag: 'fixed-group', outbounds: ['auto', ...paths] },
    { type: 'urltest', tag: 'auto', outbounds: paths, url: 'https://test.example.invalid/' },
    ...pairs.flat(),
    { type: 'http', tag: 'http-tls', ...peer, tls },
    { type: 'trojan', tag: 'trojan', ...peer, password: 'example-only', tls },
    { type: 'vmess', tag: 'vmess', ...peer, uuid, security: 'auto', tls },
    { type: 'vless', tag: 'vision', ...peer, uuid, flow: 'xtls-rprx-vision',
      tls: { ...tls, reality: { enabled: true, public_key: Buffer.alloc(32, 1).toString('base64url'), short_id: '0123' } } },
  ],
  dns: {
    servers: [
      { type: 'hosts', tag: 'hosts', predefined: { 'example.invalid': '192.0.2.2' } },
      { type: 'udp', tag: 'bootstrap', server: '192.0.2.53' },
      { type: 'https', tag: 'local-doh', server: '192.0.2.54' },
      { type: 'https', tag: 'remote-doh', server: '198.51.100.53', detour: 'normal-hop' },
    ],
    rules: [
      { server: 'hosts', ip_accept_any: true },
      { query_type: [64, 65], action: 'predefined', rcode: 'NOERROR' },
      { rule_set: ['local-domains', 'domestic'], server: 'local-doh' },
      { domain_suffix: ['fixed.example.invalid'], server: 'remote-doh' },
    ],
    final: 'remote-doh', independent_cache: true,
  },
  route: {
    default_domain_resolver: 'bootstrap',
    rule_set: [
      localSet('local-domains', { domain_suffix: ['lan.invalid'] }),
      localSet('foreign', { domain_suffix: ['foreign.invalid'] }),
      localSet('domestic', { domain_suffix: ['domestic.invalid'] }),
      localSet('domestic-ip', { ip_cidr: ['203.0.113.0/24'] }),
    ],
    rules: [
      { action: 'sniff' },
      { protocol: 'dns', action: 'hijack-dns' },
      { network: 'udp', port: 443, action: 'reject' },
      { ip_is_private: true, outbound: 'direct' },
      { rule_set: 'local-domains', outbound: 'direct' },
      { inbound: 'fixed', outbound: 'fixed-group' },
      { process_path: ['C:\\Example\\Demo.exe'], outbound: 'fixed-group' },
      { domain_suffix: ['fixed.example.invalid'], outbound: 'fixed-group' },
      { domain_keyword: ['example-foreign'], rule_set: 'foreign', outbound: 'normal-hop' },
      { rule_set: ['domestic', 'domestic-ip'], outbound: 'direct' },
      { action: 'resolve' },
      { rule_set: 'domestic-ip', outbound: 'direct' },
    ],
    final: 'normal-hop',
  },
}
if (variant.startsWith('modern') || variant === 'oc') {
  delete config.dns.independent_cache
  config.dns.rules[0] = { preferred_by: 'hosts', server: 'hosts' }
}
if (variant === 'oc') {
  config.endpoints = [{ type: 'openconnect', tag: 'office', system: false,
    flavor: 'anyconnect', server: 'https://office.example.invalid' }]
  config.dns.servers.push({ type: 'openconnect', tag: 'office-dns', endpoint: 'office' })
  config.dns.rules.unshift({ domain_suffix: 'corp.invalid', server: 'office-dns' })
  config.route.rules.unshift({ domain_suffix: 'corp.invalid', outbound: 'office' })
}
if (variant === 'broken') config.outbounds[0].type = 'invalid-protocol'
if (variant === 'missing' || variant === 'modern-missing') pairs[0][1].detour = 'missing-hop'

function mihomo() {
  const options = { server: peer.server, port: peer.server_port, tls: true, 'skip-cert-verify': false }
  const anytls = h => ({
    type: h.type, name: h.tag, server: h.server, port: h.server_port, password: h.password,
    sni: tls.server_name, 'client-fingerprint': 'chrome', 'skip-cert-verify': false, udp: true,
  })
  const proxies = [
    anytls(config.outbounds[0]),
    ...pairs.flatMap(([h, s]) => [anytls(h), {
      type: 'socks5', name: s.tag, server: s.server, port: s.server_port, username: s.username,
      password: s.password, 'dialer-proxy': s.detour, udp: true,
    }]),
    { type: 'http', name: 'http-tls', ...options },
    { type: 'trojan', name: 'trojan', ...options, password: 'example-only' },
    { type: 'vmess', name: 'vmess', ...options, uuid, alterId: 0, cipher: 'auto' },
    { type: 'vless', name: 'vision', ...options, uuid, flow: 'xtls-rprx-vision',
      servername: tls.server_name, 'client-fingerprint': 'chrome',
      'reality-opts': { 'public-key': Buffer.alloc(32, 1).toString('base64url'), 'short-id': '0123' } },
  ]
  if (variant === 'meta-oc') proxies.push({ name: 'office', type: 'openconnect', ...options })
  if (variant === 'meta-missing') proxies[2]['dialer-proxy'] = 'missing-hop'
  return {
    'allow-lan': false, 'bind-address': '127.0.0.1', mode: 'rule', 'find-process-mode': 'strict',
    listeners: config.inbounds.map(i => ({ type: 'mixed', name: i.tag, listen: i.listen, port: i.listen_port })),
    proxies,
    'proxy-groups': [
      { type: 'select', name: 'fixed-group', proxies: ['auto', ...paths], 'empty-fallback': 'REJECT' },
      { type: 'url-test', name: 'auto', proxies: paths, 'empty-fallback': 'REJECT',
        url: 'https://test.example.invalid/', interval: 300 },
    ],
    dns: {
      enable: true, 'default-nameserver': ['192.0.2.53'],
      nameserver: ['https://198.51.100.53/dns-query#normal-hop'],
      'nameserver-policy': { '+.domestic.invalid': ['https://192.0.2.54/dns-query'] },
      'proxy-server-nameserver': ['192.0.2.53'],
    },
    rules: [
      'AND,((NETWORK,udp),(DST-PORT,443)),REJECT', 'IP-CIDR,10.0.0.0/8,DIRECT,no-resolve',
      'DOMAIN-SUFFIX,lan.invalid,DIRECT', 'IN-NAME,fixed,fixed-group',
      'PROCESS-PATH,C:\\Example\\Demo.exe,fixed-group', 'DOMAIN-SUFFIX,fixed.example.invalid,fixed-group',
      'DOMAIN-KEYWORD,example-foreign,normal-hop', 'DOMAIN-SUFFIX,domestic.invalid,DIRECT',
      'IP-CIDR,203.0.113.0/24,DIRECT', 'MATCH,normal-hop',
    ],
  }
}
process.stdout.write(JSON.stringify(variant.startsWith('meta') ? mihomo() : config))
