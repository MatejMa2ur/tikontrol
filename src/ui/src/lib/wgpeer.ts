// "Connect a device": everything a phone or laptop needs to reach home over WireGuard, worked out from what the
// router reports instead of fixed values. The keys are made in the browser (pages/settings/Vpn.svelte); this file only
// picks the address, the endpoint, what to route and writes the config. Pure, tested in tests/wgpeer.test.ts.

const ip2n = (ip: string) => ip.split('.').reduce((a, o) => a * 256 + (+o), 0)
const n2ip = (n: number) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join('.')
const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/
export const isIpv4 = (s: string) => { const m = IPV4.exec(s); return !!m && m.slice(1).every((o) => +o <= 255) }

/** "192.0.2.7/24" → { network: "192.0.2.0/24", host: "192.0.2.7", bits: 24 }; undefined for anything else */
export function parseCidr(s: unknown): { network: string; host: string; bits: number } | undefined {
  const [ip, b] = String(s ?? '').split('/')
  const bits = Number(b)
  if (!isIpv4(ip) || !Number.isInteger(bits) || bits < 0 || bits > 32 || b === '') return undefined
  const size = 2 ** (32 - bits)
  return { network: `${n2ip(Math.floor(ip2n(ip) / size) * size)}/${bits}`, host: ip, bits }
}

/** The WireGuard server tikontrol made (`wg-tik`): its port, key and own address, as the router reports them. */
export function serverOf(raw: any, name = 'wg-tik') {
  const list = (v: unknown): any[] => (Array.isArray(v) ? v : [])
  const w = list(raw?.wireguard).find((x) => x?.name === name)
  if (!w) return undefined
  const addr = list(raw?.addresses).find((a) => a?.interface === name && String(a.disabled) !== 'true' && parseCidr(a.address))
  const port = Number(w['listen-port'])
  return { name, port: Number.isInteger(port) && port > 0 && port < 65536 ? port : 13231, publicKey: typeof w['public-key'] === 'string' ? w['public-key'] : '', address: addr ? parseCidr(addr.address) : undefined, running: !!w.running }
}

/** First free /32 in the server's subnet, skipping the network, the server, the broadcast and every peer's address. */
export function nextPeerAddress(server: string | undefined, used: string[]): string | undefined {
  const c = parseCidr(server)
  if (!c || c.bits > 30) return undefined
  const base = ip2n(c.network.split('/')[0]), size = 2 ** (32 - c.bits)
  const taken = new Set(used.flatMap((u) => String(u).split(',')).map((u) => u.trim().split('/')[0]).concat(c.host))
  for (let n = base + 2; n < base + size - 1; n++) if (!taken.has(n2ip(n))) return `${n2ip(n)}/32`
  return undefined
}

/** LAN subnets a split tunnel should reach: the networks of the router's bridge addresses, without duplicates. */
export function lanSubnets(raw: any): string[] {
  const list = (v: unknown): any[] => (Array.isArray(v) ? v : [])
  const bridges = new Set<string>(list(raw?.bridges).map((b) => b?.name).concat('bridge'))
  const nets = list(raw?.addresses).filter((a) => bridges.has(a?.interface) && String(a.disabled) !== 'true').map((a) => parseCidr(a.address)?.network).filter(Boolean) as string[]
  return [...new Set(nets)]
}

const CGNAT = (ip: string) => isIpv4(ip) && ip2n(ip) >= ip2n('100.64.0.0') && ip2n(ip) <= ip2n('100.127.255.255')
const PRIVATE = (ip: string) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip) || CGNAT(ip)
const HOST = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i

/**
 * Where a device should connect: the router's DDNS name first (it follows a changing address), else its public
 * address. When the WAN address itself is private or CGNAT, inbound WireGuard can't reach the router: Back To Home
 * (MikroTik's relay) is the way in then.
 */
export function endpointOf(i: { ddns?: string; publicIp?: string; wanIp?: string }): { host?: string; reachable: boolean; why: string } {
  const ddns = (i.ddns ?? '').trim()
  const pub = (i.publicIp ?? '').trim()
  const behindNat = !!i.wanIp && PRIVATE(i.wanIp)
  const host = HOST.test(ddns) ? ddns.toLowerCase() : isIpv4(pub) && !PRIVATE(pub) ? pub : undefined
  if (!host) return { reachable: false, why: 'The router has no public address or DDNS name tikontrol can see. Turn on IP → Cloud DDNS, or use Back To Home.' }
  if (behindNat) return { host, reachable: false, why: 'The router\'s internet address is private (another router or the ISP\'s CGNAT is in front), so a WireGuard connection from outside can\'t reach it unless that device forwards the port. Back To Home works without that.' }
  return { host, reachable: true, why: host === ddns.toLowerCase() ? 'Using the router\'s DDNS name, which follows a changing address.' : 'Using the public address; it may change. Turn on DDNS for a stable name.' }
}

/** WireGuard client config. Every value is checked so a strange router value can't add lines to the file. */
export function peerConfig(c: { privateKey: string; address: string; dns?: string; serverKey: string; host: string; port: number; allowed: string[] }): string {
  const key = /^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$/
  if (!key.test(c.privateKey) || !key.test(c.serverKey)) throw new Error('invalid WireGuard key')
  if (!parseCidr(c.address)) throw new Error('invalid address')
  if (!(HOST.test(c.host) || isIpv4(c.host))) throw new Error('invalid endpoint')
  if (!Number.isInteger(c.port) || c.port < 1 || c.port > 65535) throw new Error('invalid port')
  const allowed = c.allowed.filter((a) => parseCidr(a))
  if (!allowed.length) throw new Error('nothing to route')
  return [
    '[Interface]', `PrivateKey = ${c.privateKey}`, `Address = ${c.address}`, ...(c.dns && isIpv4(c.dns) ? [`DNS = ${c.dns}`] : []),
    '', '[Peer]', `PublicKey = ${c.serverKey}`, `Endpoint = ${c.host}:${c.port}`, `AllowedIPs = ${allowed.join(', ')}`, 'PersistentKeepalive = 25', '',
  ].join('\n')
}

/** A file name for the config download: the WireGuard apps use it as the tunnel name (letters, digits, _ = + . -, max 15). */
export const confName = (name: string) => `${(name.normalize('NFKD').replace(/[^A-Za-z0-9_=+.-]+/g, '-').replace(/^-+|-+$/g, '') || 'home').slice(0, 15)}.conf`
