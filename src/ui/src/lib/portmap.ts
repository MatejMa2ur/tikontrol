// Per-port state for the router's port map (PortMap.svelte), from the snapshot: link, speed, PoE, bridge VLANs,
// learned MACs, neighbours and traffic. Pure on purpose: tests/portmap.test.ts runs it under plain node.
// Everything that comes from other devices (comments, identities) stays plain data here; the UI renders it as text.

export type PortState = 'up' | 'down' | 'disabled'
export type ColourBy = 'link' | 'vlan' | 'poe'
export type PortInfo = {
  name: string
  defaultName: string
  index: number // 0-based position on the case
  state: PortState
  speed?: string // e.g. '1Gbps', only while the link is up
  duplex?: 'full' | 'half'
  wan: boolean
  bridge?: string
  pvid?: number
  tagged: number[] // from /interface/bridge/vlan (static and dynamic)
  untagged: number[]
  frameTypes?: string
  poe?: { mode: string; status?: string; watts?: number }
  comment?: string
  macs: string[] // non-local MACs the bridge learned on this port
  neighbors: string[] // identities (or MACs) heard over MNDP/LLDP/CDP on this port
  rxBps?: number
  txBps?: number
  rxBytes?: number
  txBytes?: number
}
/** What DeviceFace draws per port, keyed by default-name. */
export type FacePort = { state: PortState; speed?: string; poe?: string; vlan?: string; colour: string; highlight: boolean }

const list = (v: unknown): any[] => (Array.isArray(v) ? v : [])
const ids = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : String(v ?? '').split(',')).map((s) => s.trim()).filter(Boolean)
const num = (v: unknown) => { const n = Number(v); return v !== '' && v != null && Number.isFinite(n) ? n : undefined }
const yes = (v: unknown) => v === true || v === 'true'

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
/** Slow links stand out, multi-gig gets the accent. */
export const speedClass = (r?: string) =>
  !r ? undefined : /^(10|100)Mbps/.test(r) ? 'slow' : /^(2\.5|5|10|25|40|100)Gbps/.test(r) ? 'multi' : 'gig'

/** Every Ethernet port with its state, in the order the router lists them. */
export function portInfo(raw: any): PortInfo[] {
  const eth = list(raw?.ethernet).filter((e) => e && typeof e.name === 'string')
  const mon = list(raw?.etherMon), stats = list(raw?.etherStats)
  const bports = list(raw?.bridgePorts), bvlans = list(raw?.bridgeVlans)
  const poe = list(raw?.poe), poeMon = list(raw?.poeMon)
  const hosts = list(raw?.bridgeHosts).filter((h) => h && !yes(h.local))
  const neigh = list(raw?.neighbors)
  const wan = new Set(list(raw?.wan).map((w) => w?.interface))
  // live rates: the snapshot only has the WAN's (/interface/monitor-traffic)
  const traffic = raw?.wanTraffic && typeof raw.wanTraffic === 'object' ? [raw.wanTraffic] : []
  return eth.map((e, index) => {
    const name: string = e.name
    const m = mon.find((x) => x?.name === name) ?? {}
    const s = stats.find((x) => x?.name === name) ?? {}
    const bp = bports.find((x) => x?.interface === name && !yes(x.disabled))
    const has = (v: any, k: string) => ids(v?.[k]).includes(name) || ids(v?.[`current-${k}`]).includes(name)
    const pc = poe.find((x) => x?.name === name)
    const pm = poeMon.find((x) => x?.name === name) ?? {}
    const t = traffic.find((x) => x?.name === name)
    const state: PortState = yes(e.disabled) ? 'disabled' : yes(e.running) ? 'up' : 'down'
    const rate = state === 'up' && typeof m.rate === 'string' && m.rate ? m.rate : undefined
    return {
      name,
      defaultName: typeof e['default-name'] === 'string' && e['default-name'] ? e['default-name'] : name,
      index,
      state,
      speed: rate,
      duplex: rate && m['full-duplex'] != null ? (yes(m['full-duplex']) ? 'full' : 'half') : undefined,
      wan: wan.has(name),
      bridge: bp?.bridge,
      pvid: bp ? num(bp.pvid) ?? 1 : undefined,
      tagged: bp ? [...new Set(bvlans.filter((v) => !yes(v?.disabled) && has(v, 'tagged')).flatMap((v) => vlanIds(v['vlan-ids'])))].sort((a, b) => a - b) : [],
      untagged: bp ? [...new Set(bvlans.filter((v) => !yes(v?.disabled) && has(v, 'untagged')).flatMap((v) => vlanIds(v['vlan-ids'])))].sort((a, b) => a - b) : [],
      frameTypes: bp?.['frame-types'],
      poe: pc ? { mode: String(pc['poe-out'] ?? 'unknown'), status: pm['poe-out-status'] ? String(pm['poe-out-status']) : undefined, watts: num(pm['poe-out-power']) } : undefined,
      comment: typeof e.comment === 'string' && e.comment ? e.comment : undefined,
      macs: [...new Set(hosts.filter((h) => h['on-interface'] === name && typeof h['mac-address'] === 'string').map((h) => h['mac-address'] as string))],
      neighbors: neigh.filter((n) => ids(n?.interface)[0] === name).map((n) => String(n.identity || n['mac-address'] || n.address)),
      rxBps: num(t?.['rx-bits-per-second']),
      txBps: num(t?.['tx-bits-per-second']),
      rxBytes: num(s['rx-byte']),
      txBytes: num(s['tx-byte']),
    }
  })
}

/** The Ethernet port a wired MAC was learned on (bridge host table), if any. */
export function portOfMac(raw: any, mac: string): string | undefined {
  const eth = new Set(list(raw?.ethernet).map((e) => e?.name))
  const h = list(raw?.bridgeHosts).find((x) => x && !yes(x.local) && x['mac-address'] === mac && eth.has(x['on-interface']))
  return h?.['on-interface']
}

// Mid-tone fills that keep 3:1 against both the light and the dark panel; VLAN 1 (the default) stays neutral.
const PALETTE = ['#2f7fd8', '#d9822b', '#2e9e6a', '#a35bd6', '#d6457a', '#1f9fb0', '#8f8a1f', '#c4503a']
export const vlanColour = (id?: number) => (!id || id === 1 ? '#8a8f98' : PALETTE[(id - 2) % PALETTE.length])

export const poeOn = (p: PortInfo) => p.poe?.status === 'powered-on'

/** The colour a port gets in the map for the chosen view. */
export function colourOf(p: PortInfo, by: ColourBy): string {
  if (p.state === 'disabled') return 'var(--line)'
  if (by === 'vlan') return p.bridge ? vlanColour(p.pvid) : p.wan ? 'var(--accent)' : '#8a8f98'
  if (by === 'poe') return poeOn(p) ? 'var(--warn)' : p.poe ? '#8a8f98' : 'var(--line)'
  return p.state === 'up' ? (speedClass(p.speed) === 'slow' ? 'var(--warn)' : speedClass(p.speed) === 'multi' ? 'var(--accent)' : 'var(--ok)') : '#8a8f98'
}

/** One line a screen reader reads for the port. */
export function portLabel(p: PortInfo, highlight = false): string {
  const bits = [
    `Port ${p.index + 1} (${p.name})`,
    p.state === 'disabled' ? 'disabled' : p.state === 'up' ? `link up${p.speed ? `, ${p.speed}` : ''}` : 'no link',
    p.wan ? 'internet (WAN)' : '',
    p.bridge ? `VLAN ${p.pvid}${p.tagged.length ? `, tagged ${p.tagged.join(' ')}` : ''}` : '',
    p.poe ? `PoE ${p.poe.status ? p.poe.status.replace(/-/g, ' ') : p.poe.mode}` : '',
    p.macs.length ? `${p.macs.length} device${p.macs.length === 1 ? '' : 's'}` : '',
    highlight ? 'highlighted' : '',
  ]
  return bits.filter(Boolean).join(', ')
}

/** The `ports` prop DeviceFace takes: default-name → what to draw. */
export function facePorts(ps: PortInfo[], by: ColourBy, highlight: string[] = []): Record<string, FacePort> {
  return Object.fromEntries(ps.map((p) => [p.defaultName, {
    state: p.state,
    speed: shortSpeed(p.speed),
    poe: p.poe ? (p.poe.status ?? p.poe.mode) : undefined,
    vlan: p.bridge ? vlanColour(p.pvid) : undefined,
    colour: colourOf(p, by),
    highlight: highlight.includes(p.name),
  }]))
}

/** VLANs that appear on the map, for the legend: PVIDs first, then tagged-only ones. */
export function vlansShown(ps: PortInfo[]): { id: number; colour: string; tagged: boolean }[] {
  const pv = [...new Set(ps.filter((p) => p.bridge).map((p) => p.pvid!))].sort((a, b) => a - b)
  const tg = [...new Set(ps.flatMap((p) => p.tagged))].filter((v) => !pv.includes(v)).sort((a, b) => a - b)
  return [...pv.map((id) => ({ id, colour: vlanColour(id), tagged: false })), ...tg.map((id) => ({ id, colour: vlanColour(id), tagged: true }))]
}
