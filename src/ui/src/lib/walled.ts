// Hotspot walled garden and voucher limits: what the guest portal page sends and shows. The server
// (src/server/src/intents/hotspot.rs) validates again; these only turn the form into an intent and read the router back.

export type WgIntent = { kind: 'walled-garden'; host?: string; address?: string; address_list?: string }
export type WgRow = { key: string; what: string; type: 'host' | 'address' | 'list'; ours: boolean; disabled: boolean }

const label = /^(?!-)[a-z0-9-]{1,63}$/
// *.co.uk-style wildcards would cover a whole public suffix
const suffix = new Set(['ac', 'co', 'com', 'edu', 'gov', 'go', 'ne', 'net', 'or', 'org', 'mil', 'gob', 'nic'])
// guests must not reach the LAN side or the router before logging in (the server refuses the router's own addresses too)
const notPublic: [number, number][] = [[0x00000000, 8], [0x0a000000, 8], [0x64400000, 10], [0x7f000000, 8], [0xa9fe0000, 16], [0xac100000, 12], [0xc0a80000, 16], [0xe0000000, 3]]

/** A domain name, optionally `*.` for its subdomains, lower-cased; undefined if it isn't one. */
export function wgHost(s: string): string | undefined {
  const t = s.trim().toLowerCase().replace(/\.$/, '')
  const star = t.startsWith('*.')
  const n = star ? t.slice(2) : t
  const parts = n.split('.')
  if (!n || n.length > 253 || !parts.every((l) => label.test(l)) || (star && (parts.length < 2 || (parts.length === 2 && suffix.has(parts[0]))))) return undefined
  return star ? `*.${n}` : n
}

/** An IPv4 network of /8 or longer with its host bits zero, as a.b.c.d/n; undefined otherwise. */
export function wgNet(s: string): string | undefined {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/.exec(s.trim())
  if (!m) return undefined
  const o = m.slice(1, 5).map(Number)
  const n = m[5] === undefined ? 32 : Number(m[5])
  if (o.some((x, i) => x > 255 || String(x) !== m[i + 1]) || n < 8 || n > 32) return undefined
  const a = ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0
  const mask = n === 32 ? 0xffffffff : (0xffffffff << (32 - n)) >>> 0
  if ((a & ~mask) >>> 0) return undefined
  const hit = notPublic.some(([r, rn]) => { const m = (0xffffffff << (32 - Math.min(n, rn))) >>> 0; return ((a & m) >>> 0) === ((r & m) >>> 0) })
  return hit ? undefined : `${o.join('.')}/${n}`
}

/** The intent for what the user typed: a network, an address list (`list:<name>`) or a host. */
export function wgIntent(s: string): WgIntent | string {
  const t = s.trim()
  if (!t) return 'Type a domain, a network or list:<address list>.'
  if (t.startsWith('list:')) {
    const l = t.slice(5).trim()
    return /^[A-Za-z0-9_. -]{1,64}$/.test(l) ? { kind: 'walled-garden', address_list: l } : 'Address list names use letters, digits, - _ . and spaces.'
  }
  if (/^[\d./]+$/.test(t)) {
    const a = wgNet(t)
    return a ? { kind: 'walled-garden', address: a } : 'Use a public network address of /8 or smaller, e.g. 198.51.100.0/24 (never your LAN, private or CGNAT ranges).'
  }
  const h = wgHost(t)
  return h ? { kind: 'walled-garden', host: h } : 'Use a domain such as example.net or *.example.net (no http:// or path).'
}

/** The walled-garden entries on the router; dynamic ones (RouterOS's own) are left out. */
export function wgRows(hosts: unknown, ips: unknown): WgRow[] {
  const list = (v: unknown): any[] => (Array.isArray(v) ? v : [])
  const keep = (r: any) => r.dynamic !== true && r.dynamic !== 'true'
  const tag = (r: any) => { const c = String(r.comment ?? ''); return c.startsWith('tik:wg:') ? c.slice(7) : undefined }
  const on = (r: any) => r.disabled === true || r.disabled === 'true'
  const out: WgRow[] = []
  for (const r of list(hosts).filter(keep)) {
    const key = tag(r)
    out.push({ key: key ?? String(r['dst-host'] ?? ''), what: String(r['dst-host'] ?? ''), type: 'host', ours: key !== undefined, disabled: on(r) })
  }
  for (const r of list(ips).filter(keep)) {
    const key = tag(r)
    const l = r['dst-address-list']
    const what = l ? `list ${l}` : String(r['dst-address'] ?? '')
    out.push({ key: key ?? what, what, type: l ? 'list' : 'address', ours: key !== undefined, disabled: on(r) })
  }
  return out
}

/** limit-bytes-total as the router prints it (bytes) to a short size: 1073741824 → "1G". */
export function quotaText(b: unknown): string {
  const n = Number(b)
  if (!n || !Number.isFinite(n)) return ''
  for (const [u, v] of [['T', 2 ** 40], ['G', 2 ** 30], ['M', 2 ** 20], ['k', 2 ** 10]] as const) if (n >= v) return `${+(n / v).toFixed(1)}${u}`
  return `${n} B`
}

/** The quota field: empty, or digits with k, M, G or T. */
export const quotaOk = (s: string) => !s.trim() || /^\d{1,15}[kKMGT]$/.test(s.trim())
/** A speed such as 10M, or empty. */
export const rateOk = (s: string) => !s.trim() || /^(?!0+[kMG]?$)\d{1,6}[kMG]?$/.test(s.trim())
