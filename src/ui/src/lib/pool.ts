// IPv4 helpers for networks: DHCP pool usage, overlap checks, and the next free VLAN and subnet to suggest.
// Inputs are router config (/ip/pool ranges, /ip/address, /ip/dhcp-server/lease, /interface/vlan); only parsed.

export function ip4(s: string): number | undefined {
  // no leading zeros ("010" reads as octal in some parsers; the server refuses it)
  const m = /^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})$/.exec(s.trim())
  if (!m) return undefined
  const o = m.slice(1).map(Number)
  return o.some((x) => x > 255) ? undefined : ((o[0] << 24) >>> 0) + (o[1] << 16) + (o[2] << 8) + o[3]
}

/** [first, last] of a pool range: "a-b", a single address, or "a/nn". */
export function span(r: string): [number, number] | undefined {
  const [a, b] = r.split('-')
  if (b !== undefined) {
    const x = ip4(a), y = ip4(b)
    return x !== undefined && y !== undefined && x <= y ? [x, y] : undefined
  }
  const [addr, len] = r.split('/')
  const x = ip4(addr)
  if (x === undefined) return undefined
  if (len === undefined) return [x, x]
  const n = Number(len)
  if (!Number.isInteger(n) || n < 0 || n > 32) return undefined
  const size = 2 ** (32 - n)
  const first = x - (x % size)
  return [first, first + size - 1]
}

/** How many addresses a pool has and how many leases (bound or waiting) sit in it. Static leases outside it don't count. */
export function poolUsage(ranges: string[], leases: { address?: string; status?: string; disabled?: unknown }[]) {
  const spans = ranges.map(span).filter((s): s is [number, number] => !!s)
  const size = spans.reduce((n, [a, b]) => n + (b - a + 1), 0)
  const used = leases.filter((l) => String(l.disabled) !== 'true' && l.status !== 'expired').map((l) => ip4(l.address ?? '')).filter((x) => x !== undefined && spans.some(([a, b]) => x >= a && x <= b)).length
  return { size, used, pct: size ? Math.round((used / size) * 100) : 0 }
}

/** The subnet ("a.b.c.d/nn") overlaps one of the router's addresses; returns the clashing one. */
export function overlap(subnet: string, addresses: string[]): string | undefined {
  const s = span(subnet)
  if (!s) return undefined
  return addresses.find((a) => {
    const t = span(a)
    return t && s[0] <= t[1] && t[0] <= s[1]
  })
}

const fmt = (n: number) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.')
const PRIVATE = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'].map((c) => span(c)!)

/** Why a site-wide supernet can't be used ('' = fine, also for none): an IPv4 network, /8 to /24, inside a private range. */
export function supernetProblem(s: string): string {
  const v = s.trim()
  if (!v) return ''
  const m = /^([\d.]{7,15})\/(\d{1,2})$/.exec(v)
  if (!m || ip4(m[1]) === undefined) return 'Write it as a network, like 10.20.0.0/16.'
  const bits = +m[2]
  if (bits < 8 || bits > 24) return 'The prefix must be /8 to /24.'
  const s0 = span(v)!
  if (ip4(m[1]) !== s0[0]) return `${m[1]} is not where a /${bits} starts: use ${fmt(s0[0])}/${bits}.`
  if (!PRIVATE.some(([a, b]) => a <= s0[0] && s0[1] <= b)) return 'Use a private range: inside 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16.'
  return ''
}

/** The /24 networks to suggest from: the supernet, or 192.168.0.0/16 without one. */
function slots(supernet: string): { first: number; n: number } {
  const s = (supernet && !supernetProblem(supernet) && span(supernet)) || span('192.168.0.0/16')!
  return { first: s[0], n: Math.max(1, (s[1] - s[0] + 1) / 256) }
}
const at = (first: number, i: number) => `${fmt(first + i * 256)}/24`

/** The subnet for a VLAN: <pool>.<vlan>.0/24 when that is free, else the first free /24 in the pool (undefined = none left).
 *  `taken` = this router's addresses and every other site's subnets. */
export function subnetFor(vlan: number, taken: string[], supernet = ''): string | undefined {
  const { first, n } = slots(supernet)
  const free = (i: number) => !overlap(at(first, i), taken)
  if (Number.isInteger(vlan) && vlan >= 1 && vlan <= 254 && vlan < n && free(vlan)) return at(first, vlan)
  for (let i = 0; i < n; i++) if (free(i)) return at(first, i)
  return undefined
}

/** The lowest VLAN ID from 10 up (in steps of 10, then any) whose <pool>.<id>.0/24 is free too; the pool is the supernet
 *  when one is set, else 192.168.0.0/16. `others` = subnets of the other sites, never suggested. subnet '' = nothing free. */
export function suggest(vlans: number[], addresses: string[], others: string[] = [], supernet = ''): { vlan: number; subnet: string } {
  const taken = new Set(vlans)
  const busy = [...addresses, ...others]
  const { first, n } = slots(supernet)
  const order = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100, ...Array.from({ length: 253 }, (_, i) => i + 2)]
  const v = order.find((x) => !taken.has(x) && x < n && !overlap(at(first, x), busy))
  if (v !== undefined) return { vlan: v, subnet: at(first, v) }
  const any = order.find((x) => !taken.has(x)) ?? 2
  return { vlan: any, subnet: subnetFor(any, busy, supernet) ?? '' }
}

export type SiteNets = { id: string; name: string; subnets: string[] }
/** The other site (not `self`) one of whose subnets overlaps `subnet`, with that subnet. */
export function siteClash(subnet: string, sites: SiteNets[], self: string): { site: string; subnet: string } | undefined {
  for (const s of sites) {
    if (s.id === self) continue
    const hit = overlap(subnet, s.subnets)
    if (hit) return { site: s.name || s.id, subnet: hit }
  }
  return undefined
}

/** `subnet` lies inside `supernet` (true when there is no supernet). */
export function insideSupernet(subnet: string, supernet: string): boolean {
  const a = span(subnet), b = supernet ? span(supernet) : undefined
  return !supernet || (!!a && !!b && b[0] <= a[0] && a[1] <= b[1])
}

/** /api/v1/sites/subnets as sent by the server; malformed rows and non-CIDR entries are dropped. */
export function cleanSites(v: unknown): SiteNets[] {
  const sites = (v as { sites?: unknown } | null)?.sites
  if (!Array.isArray(sites)) return []
  return sites.filter((s) => s && typeof s.id === 'string').map((s) => ({ id: s.id, name: typeof s.name === 'string' ? s.name : s.id, subnets: (Array.isArray(s.subnets) ? s.subnets : []).filter((c: unknown): c is string => typeof c === 'string' && c.includes('/') && !!span(c)) }))
}
