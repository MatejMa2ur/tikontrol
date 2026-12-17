// Domain-based policy routes (server: src/server/src/intents/domainroute.rs). Pure helpers, tested in
// tests/domainroute.test.ts. Names and domains are checked here only to say what is wrong at once; the server checks again.

const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/
export const ROUTE_NAME = /^[A-Za-z0-9_-]{1,20}$/

/** "example.com, *.example.net\nExample.com" → ['example.com', 'example.net'], or the first problem as a string. */
export function parseDomains(text: string): string[] | string {
  const parts = text.split(/[\s,]+/).map((d) => d.trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '')).filter(Boolean)
  if (!parts.length) return 'Give at least one domain.'
  if (parts.length > 16) return 'At most 16 domains per route.'
  for (const d of parts) {
    if (d.length > 253 || !d.split('.').every((l) => LABEL.test(l))) return `${d}: not a domain name.`
    if (!d.includes('.')) return `${d}: name a domain such as example.com, not a whole top-level domain.`
  }
  return [...new Set(parts)]
}

export type DomainRoute = { name: string; domains: string[]; via: string; table: string }

/** The domain routes tikontrol made, from the snapshot: DNS entries and the table's route, by their tik:droute: tag. */
export function domainRoutes(raw: any): DomainRoute[] {
  const list = (v: unknown): any[] => (Array.isArray(v) ? v : [])
  const out = new Map<string, DomainRoute>()
  const tagOf = (c: unknown) => /^tik:droute:([A-Za-z0-9_-]{1,20})$/.exec(String(c ?? ''))?.[1]
  for (const r of list(raw?.routes)) {
    const n = tagOf(r?.comment)
    if (n) out.set(n, { name: n, domains: [], via: String(r.gateway ?? '').replace(/%.*$/, (m) => ` on ${m.slice(1)}`), table: `tik-droute-${n}` })
  }
  for (const d of list(raw?.dnsStatic)) {
    const n = tagOf(d?.comment)
    if (!n) continue
    if (!out.has(n)) out.set(n, { name: n, domains: [], via: '', table: `tik-droute-${n}` })
    if (typeof d.name === 'string') out.get(n)!.domains.push(d.name)
  }
  return [...out.values()]
}
