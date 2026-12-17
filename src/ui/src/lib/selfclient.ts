// tikontrol as one client: the router sees tikontrol's own container (a veth MAC) and often an old fixed lease for
// the same address (from before it ran in a container). Both become one "tikontrol (this app)" entry.

export const SELF_NAME = 'tikontrol (this app)'

type C = { mac: string; ip: string; name: string; online: boolean; port?: string; kind: string; type?: string }
type Off = { mac: string; ip: string; seen: string }

/** The client list with every entry on tikontrol's own address merged into the container's (the one on a veth port),
 *  and the offline entries for that address dropped; the other MACs are kept as `aliases`. Without an address, or
 *  when no entry on it is on a veth port (tikontrol runs on a device of its own, which keeps its name), nothing
 *  changes. */
export function mergeSelf<T extends C>(clients: T[], offline: Off[], self?: string | null): { clients: (T & { self?: true; aliases?: string[] })[]; offline: Off[] } {
  const ip = String(self ?? '').trim()
  if (!ip) return { clients, offline }
  const mine = clients.filter((c) => c.ip === ip)
  const main = mine.find((c) => c.port?.startsWith('veth') && c.online) ?? mine.find((c) => c.port?.startsWith('veth'))
  if (!main) return { clients, offline }
  const gone = offline.filter((o) => o.ip === ip)
  const aliases = [...mine.filter((c) => c !== main).map((c) => c.mac), ...gone.map((o) => o.mac)].filter((m, i, all) => m && m !== main.mac && all.indexOf(m) === i)
  const merged = { ...main, name: SELF_NAME, kind: 'server', type: 'tikontrol', self: true as const, ...(aliases.length ? { aliases } : {}) }
  return { clients: clients.filter((c) => c.ip !== ip || c === main).map((c) => (c === main ? merged : c)), offline: offline.filter((o) => o.ip !== ip) }
}
