// Topology history ("time machine"): the server keeps snapshots of the neighbour links
// (GET /api/v1/topology/history, newest last). Pure helpers: which snapshots are change points,
// and what was added or removed between one of them and now. Tested in tests/topohistory.test.ts.
// Link fields come from other devices (MNDP/LLDP): they are only compared and shown as text.

export type Link = { interface: string; identity: string; mac: string; board: string; address: string }
export type Snap = { t: number; links: Link[] }

const str = (v: unknown) => (typeof v === 'string' ? v : v == null ? '' : String(v))
/** "ether2,bridge" → "ether2": RouterOS 7 adds the bridge after the port */
const port = (i: string) => i.split(',')[0].trim()

/** A link is the same device on the same port: its MAC (upper case) plus the port it was heard on. */
export const linkKey = (l: Pick<Link, 'mac' | 'interface'>) => `${l.mac.toUpperCase()}@${port(l.interface)}`

/** Accepts what the server sent; anything malformed is dropped. `t` in seconds (milliseconds are converted). */
export function cleanSnaps(v: unknown): Snap[] {
  const snaps = (v as { snaps?: unknown } | null)?.snaps
  if (!Array.isArray(snaps)) return []
  return snaps.flatMap((s): Snap[] => {
    const t = Number(s?.t)
    if (!Number.isFinite(t) || t <= 0 || !Array.isArray(s?.links)) return []
    const links = s.links.map((l: any): Link => ({ interface: str(l?.interface), identity: str(l?.identity), mac: str(l?.mac), board: str(l?.board), address: str(l?.address) })).filter((l: Link) => l.mac || l.identity)
    return [{ t: t > 1e12 ? Math.floor(t / 1000) : t, links }]
  }).sort((a, b) => a.t - b.t)
}

/** The current neighbours (`/ip/neighbor` rows) as links, so they can be compared with a snapshot. */
export function linksNow(neighbors: any[]): Link[] {
  return (Array.isArray(neighbors) ? neighbors : []).map((n) => ({ interface: str(n?.interface), identity: str(n?.identity), mac: str(n?.['mac-address']), board: str(n?.board), address: str(n?.address) })).filter((l) => l.mac || l.identity)
}

const keys = (links: Link[]) => new Set(links.map(linkKey))
const same = (a: Set<string>, b: Set<string>) => a.size === b.size && [...a].every((k) => b.has(k))

/** Snapshots where the set of links differs from the one before (the first one always counts). */
export function changePoints(snaps: Snap[]): Snap[] {
  const out: Snap[] = []
  let prev: Set<string> | null = null
  for (const s of snaps) {
    const k = keys(s.links)
    if (!prev || !same(prev, k)) out.push(s)
    prev = k
  }
  return out
}

/** What changed from `then` to `now`: links that appeared since (added) and links gone since (removed). */
export function diffLinks(then: Link[], now: Link[]): { added: Link[]; removed: Link[]; kept: Link[] } {
  const a = keys(then), b = keys(now)
  return {
    added: now.filter((l) => !a.has(linkKey(l))),
    removed: then.filter((l) => !b.has(linkKey(l))),
    kept: now.filter((l) => a.has(linkKey(l))),
  }
}

export const portOf = port
