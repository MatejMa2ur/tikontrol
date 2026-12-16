// Digital twin: the network's physical side as a rack. Units are this router, the router or modem upstream of it,
// the MikroTik devices heard over MNDP/LLDP, and appliances the user adds by hand (a NAS, an unmanaged switch, a
// UPS...). Cables join a port of one unit to a port of another. Blast radius: what goes dark when a unit or a cable
// fails. Pure, tested in tests/twin.test.ts. Neighbour fields and appliance names are untrusted: shown as text only.

import type { NeighborRow } from './topology'

export const APPLIANCE_KINDS = ['modem', 'switch', 'patch', 'nas', 'server', 'ups', 'pdu', 'other'] as const
export type ApplianceKind = (typeof APPLIANCE_KINDS)[number]
/** A device tikontrol can't read, placed by the user: cabled to a port of `on` ('router' or a neighbour 'nb:<MAC>'). */
export type Appliance = { id: string; name: string; kind: ApplianceKind; u: number; ports: number; on: string; port: string }
/** `width`: the rack standard drawn, '19' (default) or '10' inch */
export type TwinPrefs = { order: string[]; appliances: Appliance[]; width?: '10' | '19' }

export type Role = 'edge' | 'switching' | 'wireless' | 'compute' | 'power' | 'other'
export const ROLE_LABEL: Record<Role, string> = { edge: 'Internet edge', switching: 'Switching', wireless: 'Wireless', compute: 'Servers and storage', power: 'Power', other: 'Other' }
const ROLE_ORDER: Role[] = ['edge', 'switching', 'wireless', 'compute', 'power', 'other']

export type UnitPort = { name: string; label: string; up?: boolean; wan?: boolean; uplink?: boolean }
export type Unit = {
  id: string
  name: string
  kind: 'router' | 'upstream' | 'switch' | 'ap' | ApplianceKind
  role: Role
  /** tikontrol reads it (this router) or hears it (a neighbour); appliances and a plain modem are not managed */
  managed: boolean
  model?: string
  version?: string
  address?: string
  mac?: string
  u: number
  ports: UnitPort[]
}
/** `a` is the side nearer the internet. A port is missing when nothing reports it (a daisy chain, an appliance). */
/** `up` is undefined when tikontrol can't see that link (a port on another device, or a daisy chain behind one) */
export type Cable = { id: string; a: { unit: string; port?: string }; b: { unit: string; port?: string }; up: boolean | undefined; speed?: string; inferred?: boolean }
/** `behind`: this router is a switch or AP behind another router, so its upstream is the gateway */
export type Twin = { units: Unit[]; cables: Cable[]; behind?: boolean }

export type TwinInput = {
  router: { identity: string; model?: string; board?: string; version?: string }
  ports: { name: string; up: boolean; wan: boolean }[]
  /** link rate per port name ("1Gbps"), from the ethernet monitor */
  rates?: Record<string, string | undefined>
  wanIf: string
  /** set when this router is a switch/AP behind another router: that router's address */
  behind?: string
  neighbors: NeighborRow[]
  appliances?: Appliance[]
  order?: string[]
}

export const MAC = /^[0-9A-F]{2}(:[0-9A-F]{2}){5}$/i
/** A neighbour row's MAC in upper case when it is a real MAC, else '' (rows come from other devices: anything goes) */
export const macOf = (n: any) => { const m = typeof n?.['mac-address'] === 'string' ? n['mac-address'].toUpperCase() : ''; return MAC.test(m) ? m : '' }
const portOf = (i?: string) => (i ?? '').split(',')[0].trim()

/** Switch, AP or router from what a MikroTik announces (board and platform). */
export function kindOfBoard(board = ''): 'switch' | 'ap' | 'router' {
  if (/^(CSS|CRS|CSW|netPower|RB2[56]0|FiberBox)/i.test(board)) return 'switch'
  if (/^(cAP|wAP|hAP|Audience|mANTlink|NetMetal|SXT|LHG|Disc|QRT|mAP|wsAP)/i.test(board)) return 'ap'
  return 'router'
}

/**
 * Front-panel ports from a MikroTik model code: "CSS610-8G-2S+" has 8 copper and 2 SFP+, "CRS326-24G-2S+" 24 and 2,
 * "CRS305-1G-4S+" 1 and 4. Unknown codes get none; the uplink port the device announces is always added.
 */
export function portsOfBoard(board = '', uplink?: string): UnitPort[] {
  const g = +(/-(\d+)G(?:[-+P]|$)/i.exec(board)?.[1] ?? 0)
  // SFP/SFP+ ("2S+"), SFP28 ("16XS") and QSFP ("2XQ", "2Q+") cages all draw as cages
  const s = [/-(\d+)S\+?(?=[-+]|$|RM|IN)/i, /-(\d+)XS(?=[-+]|$|RM|IN)/i, /[-+](\d+)X?Q\+?(?=[-+]|$|RM|IN)/i].reduce((n, re) => n + +(re.exec(board)?.[1] ?? 0), 0)
  const cap = (n: number) => Math.min(n, 52) // a model code is untrusted text: no 10 000-port drawings
  const out: UnitPort[] = [
    ...Array.from({ length: cap(g) }, (_, i) => ({ name: `ether${i + 1}`, label: String(i + 1) })),
    ...Array.from({ length: cap(s) }, (_, i) => ({ name: `sfp${i + 1}`, label: `S${i + 1}` })),
  ]
  const up = (uplink ?? '').slice(0, 24)
  if (!up) return out
  // "ether3", "Port3", "port3" → copper port 3; "sfp-sfpplus2", "sfp2", "SFP+2" → SFP 2
  const n = /(\d+)\s*$/.exec(up)?.[1]
  const sfp = /sfp/i.test(up)
  const hit = n ? out.find((p) => p.name === `${sfp ? 'sfp' : 'ether'}${n}`) : undefined
  if (hit) { hit.uplink = true; hit.up = true; hit.name = up; return out }
  return [...out, { name: up, label: up, uplink: true, up: true }]
}

const roleOf = (kind: Unit['kind']): Role =>
  kind === 'router' || kind === 'upstream' || kind === 'modem' ? 'edge'
    : kind === 'switch' || kind === 'patch' ? 'switching'
      : kind === 'ap' ? 'wireless'
        : kind === 'nas' || kind === 'server' ? 'compute'
          : kind === 'ups' || kind === 'pdu' ? 'power' : 'other'

export function buildTwin(i: TwinInput): Twin {
  const units: Unit[] = []
  const cables: Cable[] = []
  const rate = (p?: string) => (p && i.rates && Object.hasOwn(i.rates, p) ? i.rates[p] ?? undefined : undefined)
  const linkUp = (p?: string) => !!i.ports.find((x) => x.name === p)?.up
  const router: Unit = {
    id: 'router', name: i.router.identity, kind: 'router', role: 'edge', managed: true, model: i.router.model ?? i.router.board, version: i.router.version, u: 1,
    ports: i.ports.map((p, n) => ({ name: p.name, label: String(n + 1), up: p.up, wan: p.wan })),
  }
  units.push(router)

  // neighbours heard on a port of this router, first one per port is cabled to it, the others behind it (daisy chain)
  const seen = new Set<string>()
  const heads = new Map<string, string>()
  const rows = (Array.isArray(i.neighbors) ? i.neighbors : []).filter((n) => n && typeof n === 'object')
  // when this router is behind another one, that router (heard by MNDP/LLDP, which any device can claim) is upstream;
  // only the first match counts, and the other devices on its port are drawn beside it, not below this router
  const upRow = i.behind ? rows.find((n) => n.address === i.behind && macOf(n) && portOf(n.interface)) : undefined
  const upPort = upRow ? portOf(upRow.interface) : undefined
  let upstreamId: string | undefined
  for (const n of upRow ? [upRow, ...rows.filter((x) => x !== upRow)] : rows) {
    const port = portOf(n.interface)
    const mac = macOf(n)
    if (!port || !mac || seen.has(mac)) continue
    seen.add(mac)
    const isUp = n === upRow
    const kind = isUp ? 'upstream' : kindOfBoard(n.board)
    const u: Unit = {
      id: `nb:${mac}`, name: n.identity || n.board || n.platform || mac, kind, role: roleOf(kind), managed: true, model: n.board, version: n.version,
      address: n.address, mac, u: 1, ports: portsOfBoard(n.board, n['interface-name']),
    }
    units.push(u)
    const uplink = u.ports.find((p) => p.uplink)?.name
    if (isUp) {
      upstreamId = u.id
      cables.push({ id: `c:${u.id}`, a: { unit: u.id, port: uplink }, b: { unit: 'router', port }, up: linkUp(port), speed: rate(port) })
    } else if (port === upPort && upstreamId) {
      cables.push({ id: `c:${u.id}`, a: { unit: upstreamId }, b: { unit: u.id, port: uplink }, up: linkUp(port) ? undefined : false, inferred: true })
    } else if (heads.has(port)) {
      // the router's port being down takes the chain down; when it is up, the link between the two can't be seen
      cables.push({ id: `c:${u.id}`, a: { unit: heads.get(port)! }, b: { unit: u.id, port: uplink }, up: linkUp(port) ? undefined : false, inferred: true })
    } else {
      heads.set(port, u.id)
      cables.push({ id: `c:${u.id}`, a: { unit: 'router', port }, b: { unit: u.id, port: uplink }, up: linkUp(port), speed: rate(port) })
    }
  }
  // a gateway: whatever is on the WAN port (an ISP modem or router tikontrol can't read)
  if (!i.behind && !upstreamId) {
    units.push({ id: 'upstream', name: 'ISP modem or router', kind: 'upstream', role: 'edge', managed: false, u: 1, ports: [{ name: 'lan', label: 'LAN', up: linkUp(i.wanIf), uplink: true }] })
    cables.push({ id: 'c:upstream', a: { unit: 'upstream', port: 'lan' }, b: { unit: 'router', port: i.wanIf }, up: linkUp(i.wanIf), speed: rate(i.wanIf) })
  }

  const placed = new Set<string>()
  for (const a of i.appliances ?? []) {
    if (placed.has(a.id)) continue // an old or hand-edited local copy can hold an id twice
    placed.add(a.id)
    const ports = Array.from({ length: Math.max(0, Math.min(52, a.ports | 0)) }, (_, n) => ({ name: `p${n + 1}`, label: String(n + 1) }))
    const host = units.find((u) => u.id === (a.on || 'router'))
    // a modem the user adds stands in for the generic upstream box
    if (a.kind === 'modem' && !a.port) {
      const gen = units.findIndex((u) => u.id === 'upstream')
      if (gen >= 0) {
        units.splice(gen, 1, { ...units[gen], id: `ap:${a.id}`, name: a.name, kind: 'modem', u: a.u, ports: [...ports, units[gen].ports[0]] })
        for (const c of cables) if (c.a.unit === 'upstream') c.a.unit = `ap:${a.id}`
        continue
      }
    }
    const u: Unit = { id: `ap:${a.id}`, name: a.name, kind: a.kind, role: roleOf(a.kind), managed: false, u: a.u, ports }
    units.push(u)
    if (host && a.port) {
      // only this router's own ports report a link; a port on a neighbour is unknown
      const up = host.id === 'router' ? linkUp(a.port) : undefined
      cables.push({ id: `c:${u.id}`, a: { unit: host.id, port: a.port }, b: { unit: u.id }, up, speed: host.id === 'router' ? rate(a.port) : undefined })
    }
  }

  return { units: orderUnits(units, i.order ?? []), cables, behind: !!i.behind }
}

/** The user's order first (ids they placed), then the rest by role, in the order they were found (stable sort). */
export function orderUnits(units: Unit[], order: string[]): Unit[] {
  const pos = (u: Unit) => { const k = order.indexOf(u.id); return k < 0 ? Infinity : k }
  const rank = (u: Unit) => ROLE_ORDER.indexOf(u.role) * 10 + (u.kind === 'upstream' || u.kind === 'modem' ? 0 : u.id === 'router' ? 1 : 2)
  return [...units].sort((a, b) => pos(a) - pos(b) || rank(a) - rank(b))
}

/** Units grouped by role in rack order (smart grouping); empty groups left out. */
export function groupUnits(units: Unit[]): { role: Role; label: string; units: Unit[] }[] {
  return ROLE_ORDER.map((role) => ({ role, label: ROLE_LABEL[role], units: units.filter((u) => u.role === role) })).filter((g) => g.units.length)
}

/** Units below `id` (further from the internet), following cables from their `a` side. */
export function downstream(t: Twin, id: string): string[] {
  const out: string[] = []
  const walk = (u: string) => {
    for (const c of t.cables) if (c.a.unit === u && !out.includes(c.b.unit) && c.b.unit !== id) { out.push(c.b.unit); walk(c.b.unit) }
  }
  walk(id)
  return out
}

export type Blast = { units: string[]; clients: number; internetOnly: boolean; text: string }

/**
 * What fails with a unit or a cable. `clientsOn` counts the clients each unit serves directly (this router: its own
 * ports and Wi-Fi; a switch: the clients behind it). The unit upstream of a gateway only takes the internet away and
 * the LAN keeps working; upstream of a switch or AP (`behind`) it is the gateway itself, so DHCP and DNS go too.
 */
export function blastRadius(t: Twin, target: { unit: string } | { cable: string }, clientsOn: Record<string, number>): Blast {
  let units: string[]
  if ('cable' in target) {
    const c = t.cables.find((x) => x.id === target.cable)
    units = c ? [c.b.unit, ...downstream(t, c.b.unit)] : []
  } else units = t.units.some((u) => u.id === target.unit) ? [target.unit, ...downstream(t, target.unit)] : []
  const internetOnly = units.includes('router') && !('unit' in target && target.unit === 'router')
  const unitsHit = internetOnly ? [] : units
  const clients = internetOnly ? Object.values(clientsOn).reduce((s, n) => s + n, 0) : unitsHit.reduce((s, u) => s + (clientsOn[u] ?? 0), 0)
  const names = unitsHit.map((u) => t.units.find((x) => x.id === u)?.name ?? u)
  const plural = (n: number, w: string) => `${n} ${w}${n === 1 ? '' : 's'}`
  const text = !units.length ? 'Nothing depends on it.'
    : internetOnly ? (t.behind ? `Every client (${clients}) loses its gateway: the internet and, usually, DHCP and DNS. Devices on this router can still reach each other.` : `Every client (${clients}) loses the internet; the local network keeps working.`)
      : `${plural(clients, 'client')} and ${plural(names.length, 'device')} go offline: ${names.join(', ')}.`
  return { units: unitsHit, clients, internetOnly, text }
}

// ---- appliance checks (the server checks the same in api.rs twin_ok) ----
// no control or invisible format characters (Unicode Cc and Cf, a superset of what api.rs invisible_format refuses)
const PRINTABLE = (s: string) => !/\p{Cc}|\p{Cf}/u.test(s)
export function applianceProblem(a: Appliance, taken: string[] = []): string | undefined {
  if (!/^[a-z0-9-]{1,16}$/.test(a.id) || taken.includes(a.id)) return 'Internal id is invalid or used twice.'
  const n = [...a.name].length
  if (n < 1 || n > 40 || a.name.trim() !== a.name || !PRINTABLE(a.name)) return 'Name: 1-40 printable characters, no spaces at the ends.'
  if (!APPLIANCE_KINDS.includes(a.kind)) return 'Pick a type.'
  if (!Number.isInteger(a.u) || a.u < 1 || a.u > 8) return 'Height: 1 to 8 rack units.'
  if (!Number.isInteger(a.ports) || a.ports < 0 || a.ports > 52) return 'Ports: 0 to 52.'
  if (a.on !== 'router' && !/^nb:[0-9A-F]{2}(:[0-9A-F]{2}){5}$/.test(a.on)) return 'Connect it to this router or a listed device.'
  if (a.port.length > 24 || !PRINTABLE(a.port) || a.port.trim() !== a.port) return 'Port: at most 24 printable characters.'
  return undefined
}
