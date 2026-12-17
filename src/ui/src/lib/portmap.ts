// Per-port state for the router's port map (PortMap.svelte), from the snapshot: link, speed, PoE, bridge VLANs,
// bonds, learned MACs, neighbours and traffic. Pure on purpose: tests/portmap.test.ts runs it under plain node.
// Everything that comes from other devices (comments, identities) stays plain data here; the UI renders it as text.

export type PortState = 'up' | 'down' | 'disabled'
export type ColourBy = 'link' | 'vlan' | 'poe'
export type PortInfo = {
  name: string
  defaultName: string
  label: string // what the case prints: '3' for ether3, the name for SFP and other ports
  index: number // 0-based position in the router's list
  sfp: boolean
  state: PortState
  speed?: string // e.g. '1Gbps', only while the link is up
  duplex?: 'full' | 'half'
  wan: boolean
  bond?: string // the bond this port is a slave of; bridge, VLANs and MACs are the bond's
  bridge?: string
  filtering?: boolean // the bridge's vlan-filtering; false = PVID and tagged VLANs are not enforced
  pvid?: number
  tagged: number[] // from /interface/bridge/vlan (static and dynamic)
  untagged: number[]
  frameTypes?: string
  poe?: { mode: string; status?: string; watts?: number }
  comment?: string
  macs: string[] // non-local MACs the bridge learned on this port (or its bond)
  neighbors: string[] // identities (or MACs) heard over MNDP/LLDP/CDP on this port
  rxBps?: number
  txBps?: number
  rxBytes?: number
  txBytes?: number
}
/** What DeviceFace draws per port, keyed by default-name (DeviceFace's PortState, structurally). */
export type FacePort = { state: PortState; speed?: string; poe: boolean; vlan?: string; wan: boolean; colour: string; highlight: boolean; selected: boolean; text: string }

const list = (v: unknown): any[] => (Array.isArray(v) ? v : [])
const ids = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : String(v ?? '').split(',')).map((s) => s.trim()).filter(Boolean)
const num = (v: unknown) => { const n = Number(v); return v !== '' && v != null && Number.isFinite(n) ? n : undefined }
const yes = (v: unknown) => v === true || v === 'true'
const ip4 = (s: string) => { const m = s.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/); return m ? m.slice(1).reduce((a, x) => a * 256 + +x, 0) : undefined }

/** "10,20-22" or ['10', '20-22'] → [10, 20, 21, 22]; out-of-range or junk entries are dropped. */
export function vlanIds(v: unknown): number[] {
  const out = new Set<number>()
  for (const s of ids(v)) {
    const [a, b] = s.split('-').map(Number)
    const hi = b === undefined ? a : b
    if (!Number.isInteger(a) || !Number.isInteger(hi) || a < 1 || hi > 4094 || hi < a) continue
    for (let i = a; i <= hi; i++) out.add(i)
  }
  return [...out].sort((x, y) => x - y)
}

/** '2.5Gbps' → '2.5G', '100Mbps' → '100M'. */
export const shortSpeed = (r?: string) => (r ? r.replace(/bps$/, '') : undefined)
/** Slow links stand out, multi-gig gets the accent. DeviceFace uses the same classes. */
export const speedClass = (r?: string): 'slow' | 'gig' | 'multi' | undefined =>
  !r ? undefined : /^(10|100)\s?M/i.test(r) ? 'slow' : /^(2\.5|5|10|25|40|50|100|200|400)\s?G/i.test(r) ? 'multi' : 'gig'

const SFP = /^(q?sfp|combo)/i
/** ether3 → '3'; SFP cages, combo and renamed-from-something-else ports keep their name. */
export const caseLabel = (defaultName: string, name: string) => defaultName.match(/^ether(\d+)$/)?.[1] ?? name

/**
 * The Ethernet ports the internet comes in on. A PPPoE client, a VLAN or a bond is followed down to its
 * Ethernet port(s). Sources in order: DHCP clients and PPPoE clients, else the default route's interface
 * (or the interface that holds its gateway's subnet), else the members of the WAN interface list.
 */
export function wanPorts(raw: any): Set<string> {
  const eth = new Set(list(raw?.ethernet).map((e) => e?.name).filter(Boolean))
  const vlans = list(raw?.vlans), pppoe = list(raw?.pppoe), bonds = list(raw?.bonds)
  const down = (n: string, depth = 0): string[] => {
    if (!n || depth > 4) return []
    if (eth.has(n)) return [n]
    const via = vlans.find((x) => x?.name === n) ?? pppoe.find((x) => x?.name === n)
    if (via) return down(String(via.interface ?? ''), depth + 1)
    const b = bonds.find((x) => x?.name === n)
    return b ? ids(b.slaves).flatMap((s) => down(s, depth + 1)) : []
  }
  const from = (names: string[]) => new Set(names.flatMap((n) => down(n)))
  const direct = from([...list(raw?.wan).map((w) => String(w?.interface ?? '')), ...pppoe.filter((p) => p && !yes(p.disabled)).map((p) => String(p.name ?? ''))])
  if (direct.size) return direct
  const addrs = list(raw?.addresses)
  const viaGw = (gw: string): string => {
    const [ip, iface] = gw.split('%')
    if (iface) return iface
    const g = ip4(ip)
    if (g === undefined) return ip // an interface name
    const a = addrs.find((x) => {
      const [net, len] = String(x?.address ?? '').split('/'), n = ip4(net), l = Number(len)
      if (n === undefined || !(l >= 0 && l <= 32)) return false
      const mask = l === 0 ? 0 : (~0 << (32 - l)) >>> 0
      return ((n & mask) >>> 0) === ((g & mask) >>> 0)
    })
    return String(a?.interface ?? '')
  }
  const routes = from(list(raw?.routes).filter((r) => r?.['dst-address'] === '0.0.0.0/0' && yes(r.active) && !yes(r.disabled)).flatMap((r) => ids(r.gateway).map(viaGw)))
  if (routes.size) return routes
  return from(list(raw?.listMembers).filter((m) => m?.list === 'WAN').map((m) => String(m.interface ?? '')))
}

/** Every Ethernet port with its state, in the order the router lists them. */
export function portInfo(raw: any): PortInfo[] {
  const eth = list(raw?.ethernet).filter((e) => e && typeof e.name === 'string')
  const mon = list(raw?.etherMon), stats = list(raw?.etherStats)
  const bports = list(raw?.bridgePorts), bvlans = list(raw?.bridgeVlans), bridges = list(raw?.bridges)
  const bonds = list(raw?.bonds)
  const poe = list(raw?.poe), poeMon = list(raw?.poeMon)
  const hosts = list(raw?.bridgeHosts).filter((h) => h && !yes(h.local))
  // same rule as data.ts: a neighbour with no identity, MAC or address can't be shown
  const neigh = list(raw?.neighbors).filter((n) => n && (n.identity || n['mac-address'] || n.address))
  const wan = wanPorts(raw)
  // live rates: the snapshot only has the WAN's (/interface/monitor-traffic)
  const traffic = raw?.wanTraffic && typeof raw.wanTraffic === 'object' ? [raw.wanTraffic] : []
  return eth.map((e, index) => {
    const name: string = e.name
    const defaultName = typeof e['default-name'] === 'string' && e['default-name'] ? e['default-name'] : name
    const bond: string | undefined = bonds.find((b) => b?.name && ids(b.slaves).includes(name))?.name
    const key = bond ?? name // what the bridge, its VLANs and its host table call this port
    const m = mon.find((x) => x?.name === name) ?? {}
    const s = stats.find((x) => x?.name === name) ?? {}
    const bp = bports.find((x) => x?.interface === key && !yes(x.disabled))
    const br = bp ? bridges.find((b) => b?.name === bp.bridge) : undefined
    const on = (k: string) => [...new Set(bvlans.filter((v) => v?.bridge === bp?.bridge || v?.bridge == null).filter((v) => !yes(v?.disabled) && (ids(v[k]).includes(key) || ids(v[`current-${k}`]).includes(key))).flatMap((v) => vlanIds(v['vlan-ids'])))].sort((a, b) => a - b)
    const pc = poe.find((x) => x?.name === name)
    const pm = poeMon.find((x) => x?.name === name) ?? {}
    const t = traffic.find((x) => x?.name === name)
    const state: PortState = yes(e.disabled) ? 'disabled' : yes(e.running) ? 'up' : 'down'
    const rate = state === 'up' && typeof m.rate === 'string' && m.rate ? m.rate : undefined
    return {
      name,
      defaultName,
      label: caseLabel(defaultName, name),
      index,
      sfp: SFP.test(defaultName),
      state,
      speed: rate,
      duplex: rate && m['full-duplex'] != null ? (yes(m['full-duplex']) ? 'full' : 'half') : undefined,
      wan: wan.has(name),
      bond,
      bridge: bp?.bridge,
      filtering: br ? yes(br['vlan-filtering']) : undefined,
      pvid: bp ? num(bp.pvid) ?? 1 : undefined,
      tagged: bp ? on('tagged') : [],
      untagged: bp ? on('untagged') : [],
      frameTypes: bp?.['frame-types'],
      poe: pc ? { mode: String(pc['poe-out'] ?? 'unknown'), status: pm['poe-out-status'] ? String(pm['poe-out-status']) : undefined, watts: num(pm['poe-out-power']) } : undefined,
      comment: typeof e.comment === 'string' && e.comment ? e.comment : undefined,
      macs: [...new Set(hosts.filter((h) => (h['on-interface'] === name || h['on-interface'] === key) && typeof h['mac-address'] === 'string').map((h) => h['mac-address'] as string))],
      neighbors: neigh.filter((n) => [name, key].includes(ids(n.interface)[0])).map((n) => String(n.identity || n['mac-address'] || n.address)),
      rxBps: num(t?.['rx-bits-per-second']),
      txBps: num(t?.['tx-bits-per-second']),
      rxBytes: num(s['rx-byte']),
      txBytes: num(s['tx-byte']),
    }
  })
}

/**
 * How the case lays the ports out: Ethernet ports by number (two rows, odd on top, once there are more than 8),
 * then SFP cages and other ports by name.
 */
export function layout(ps: PortInfo[]): { ether: PortInfo[]; other: PortInfo[]; rows: 1 | 2 } {
  const n = (p: PortInfo) => Number(p.defaultName.match(/^ether(\d+)$/)?.[1])
  const ether = ps.filter((p) => Number.isFinite(n(p))).sort((a, b) => n(a) - n(b))
  const other = ps.filter((p) => !ether.includes(p)).sort((a, b) => a.defaultName.localeCompare(b.defaultName, undefined, { numeric: true }))
  return { ether, other, rows: ether.length > 8 ? 2 : 1 }
}

/** The Ethernet port a wired MAC was learned on (bridge host table), if any. */
export function portOfMac(raw: any, mac: string): string | undefined {
  const eth = new Set(list(raw?.ethernet).map((e) => e?.name))
  const h = list(raw?.bridgeHosts).find((x) => x && !yes(x.local) && x['mac-address'] === mac && eth.has(x['on-interface']))
  return h?.['on-interface']
}

// Every fill keeps 3:1 against white and against the darkest dark-theme panels (tested). The ID is always printed
// next to the colour, so a repeat after 12 VLANs never leaves a port ambiguous. VLAN 1 (the default) stays neutral.
export const NEUTRAL = '#737880'
export const PALETTE = ['#2975c2', '#a46323', '#1c823e', '#9d4ad9', '#d22d72', '#1d7e87', '#7e761b', '#d23a2d', '#6363de', '#46821c', '#c62ab9', '#1c8260']
export const vlanColour = (id?: number) => (!id || id === 1 ? NEUTRAL : PALETTE[(id - 2) % PALETTE.length])

export const poeOn = (p: PortInfo) => p.poe?.status === 'powered-on'

// Plug colours on the drawing are fixed, not theme colours: each keeps 3:1 against the dark socket (#1f2124) in
// both themes (tested). The strip and the legend use the same ones.
export const PLUG = { gig: '#3fcf75', slow: '#f0a030', multi: '#4d9bff', poe: '#f0a030', wan: '#4d9bff' } as const
export const SOCKET = '#1f2124'

/** The fill a port gets in the map for the chosen view; 'none' = drawn as an outline only. */
export function colourOf(p: PortInfo, by: ColourBy): string {
  if (p.state === 'disabled') return 'none'
  if (by === 'vlan') return p.bridge ? vlanColour(p.pvid) : p.wan ? PLUG.wan : 'none'
  if (by === 'poe') return poeOn(p) ? PLUG.poe : p.poe ? NEUTRAL : 'none'
  return p.state === 'up' ? PLUG[speedClass(p.speed) ?? 'gig'] : 'none'
}

/** The short text under a port, so the colour is never the only cue. */
export function badge(p: PortInfo, by: ColourBy): string {
  if (p.state === 'disabled') return 'off'
  if (by === 'vlan') return p.bridge ? `V${p.pvid}` : p.wan ? 'WAN' : '—'
  if (by === 'poe') return p.poe ? (poeOn(p) ? (p.poe.watts != null ? `${p.poe.watts} W` : 'PoE') : 'PoE off') : '—'
  return p.state === 'up' ? (p.wan ? 'WAN' : shortSpeed(p.speed) ?? 'up') : '—'
}

/** One line a screen reader (and the tooltip) gives for the port. */
export function portLabel(p: PortInfo, highlight = false): string {
  const bits = [
    p.label === p.name ? `Port ${p.name}` : `Port ${p.label} (${p.name})`,
    p.state === 'disabled' ? 'disabled' : p.state === 'up' ? `link up${p.speed ? `, ${p.speed}` : ''}` : 'no link',
    p.wan ? 'internet (WAN)' : '',
    p.bond ? `bond ${p.bond}` : '',
    p.bridge ? `VLAN ${p.pvid}${p.tagged.length ? `, tagged ${p.tagged.join(', ')}` : ''}${p.filtering === false ? ' (VLAN filtering off, not enforced)' : ''}` : '',
    p.poe ? `PoE ${p.poe.status ? p.poe.status.replace(/-/g, ' ') : p.poe.mode}` : '',
    p.macs.length ? `${p.macs.length} device${p.macs.length === 1 ? '' : 's'}` : '',
    highlight ? 'highlighted' : '',
  ]
  return bits.filter(Boolean).join(', ')
}

/**
 * The `ports` prop DeviceFace takes: default-name → what to draw. The VLAN bar shows in the VLAN view only;
 * `text` is the port's whole text alternative, with the badge of the chosen view.
 */
export function facePorts(ps: PortInfo[], by: ColourBy, highlight: string[] = [], selected?: string | null): Record<string, FacePort> {
  return Object.fromEntries(ps.map((p) => {
    const hi = highlight.includes(p.name)
    return [p.defaultName, {
      state: p.state,
      speed: p.speed,
      poe: poeOn(p),
      vlan: by === 'vlan' && p.bridge ? vlanColour(p.pvid) : undefined,
      wan: p.wan,
      colour: colourOf(p, by),
      highlight: hi,
      selected: selected === p.name,
      text: `${portLabel(p, hi)}${by === 'link' ? '' : ` (${badge(p, by)})`}${selected === p.name ? ', selected' : ''}`,
    }]
  }))
}

/** VLANs that appear on the map, for the legend: PVIDs first, then tagged-only ones. */
export function vlansShown(ps: PortInfo[]): { id: number; colour: string; tagged: boolean }[] {
  const pv = [...new Set(ps.filter((p) => p.bridge).map((p) => p.pvid!))].sort((a, b) => a - b)
  const tg = [...new Set(ps.flatMap((p) => p.tagged))].filter((v) => !pv.includes(v)).sort((a, b) => a - b)
  return [...pv.map((id) => ({ id, colour: vlanColour(id), tagged: false })), ...tg.map((id) => ({ id, colour: vlanColour(id), tagged: true }))]
}
