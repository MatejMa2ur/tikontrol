// Networks for IoT: isolation choices (server: intents/networks.rs create-network / set-network-isolation), the
// "IoT network" preset (network + its own Wi-Fi in one Safe apply) and "Move to network" from the client drawer.
// Pure: inputs are router rows; names from the router (hostnames, SSIDs) only ever go into intents as values.

export type Isolation = 'none' | 'both' | 'one-way'
type Rule = Record<string, unknown>
type Intent = { kind: string; [k: string]: unknown }

export const ISOLATION: { value: Isolation; label: string; help: string }[] = [
  { value: 'none', label: 'Can reach other networks', help: 'No firewall rules between this network and the others' },
  { value: 'both', label: 'Isolated both ways', help: 'No traffic to or from your other networks; internet and the router (DNS, DHCP) only' },
  { value: 'one-way', label: "IoT: others can reach it, it can't reach them", help: 'Your phones and computers can still control these devices; the devices themselves can only reach the internet and the router' },
]

const s = (v: unknown) => String(v ?? '')
const isIsoRule = (r: Rule, ifn: string) => s(r.chain) === 'forward' && s(r.action) === 'drop'
  && ((s(r['in-interface']) === ifn && s(r['out-interface-list']) === '!WAN') || (s(r['out-interface']) === ifn && s(r['in-interface-list']) === '!WAN'))
const states = (r: Rule) => (Array.isArray(r['connection-state']) ? r['connection-state'].map(s) : s(r['connection-state']).split(',').filter(Boolean))

/** The isolation of a tikontrol network on `ifn` (its tik:net:<name> / tik:netiso:<name> rules), like the server reads it. */
export function isolationOf(rules: Rule[], ifn: string, name: string): Isolation {
  // disabled rules block nothing; dynamic ones aren't ours
  const off = (v: unknown) => v === true || v === 'true' || v === 'yes'
  const ours = rules.filter((r) => (s(r.comment) === `tik:net:${name}` || s(r.comment) === `tik:netiso:${name}`) && isIsoRule(r, ifn) && !off(r.disabled) && !off(r.dynamic))
  if (!ours.length) return 'none'
  const newOnly = (r: Rule) => { const st = states(r); return st.length > 0 && st.every((x) => x === 'new') }
  return ours.some((r) => s(r['out-interface']) === ifn || !newOnly(r)) ? 'both' : 'one-way'
}

/** The firewall rules an isolation choice adds, as RouterOS commands (for the preview; the server builds the real ones). */
export function isolationCli(ifn: string, mode: Isolation, tag: string): string[] {
  const add = (x: string) => `/ip/firewall/filter/add chain=forward ${x} action=drop place-before=(first forward rule) comment=${tag}`
  if (mode === 'both') return [add(`in-interface=${ifn} out-interface-list=!WAN`), add(`out-interface=${ifn} in-interface-list=!WAN`)]
  if (mode === 'one-way') return [add(`in-interface=${ifn} out-interface-list=!WAN connection-state=new`)]
  return []
}

export type Radio = { name: string; band?: string; master?: boolean }

/** The radio an IoT SSID goes on: 2.4 GHz first (many IoT devices have nothing else), else the first physical radio. */
export function iotRadio(radios: Radio[]): Radio | undefined {
  const phys = radios.filter((r) => !r.master)
  return phys.find((r) => r.band === '2.4 GHz') ?? phys[0]
}

export type IotForm = {
  name: string; vlan: number; subnet: string; lease: string; dns: string[]; domain: string; internet: boolean
  ssid: string; password: string; radio: string; pkg: 'wireless' | 'wifi'; clientIsolation: boolean; mdns: string[] | null
}

/** What's wrong with the Wi-Fi part of the IoT form, or ''. The server checks again. */
export function iotWifiProblem(f: Pick<IotForm, 'ssid' | 'password' | 'radio'>): string {
  if (!f.radio) return 'This router has no Wi-Fi radio for the IoT network.'
  if (!f.ssid.trim() || f.ssid !== f.ssid.trim() || new TextEncoder().encode(f.ssid).length > 32 || /[\x00-\x1f\x7f]/.test(f.ssid)) return 'Wi-Fi name: 1 to 32 characters, no spaces at the start or end.'
  if (f.password.length < 8 || f.password.length > 63 || !/^[\x20-\x7e]+$/.test(f.password)) return 'Wi-Fi password: 8 to 63 plain characters (letters, digits, symbols).'
  return ''
}

/** One Safe apply: the network (one-way isolated), its own Wi-Fi on that VLAN and, if asked, mDNS across networks. */
export function iotBatch(f: IotForm): Intent {
  const parts: Intent[] = [
    { kind: 'create-network', name: f.name, vlan: f.vlan, subnet: f.subnet, dhcp: true, lease_time: f.lease, dns: f.dns, domain: f.domain, isolation: 'one-way', internet: f.internet },
    { kind: 'wifi-guest', package: f.pkg, master: f.radio, ssid: f.ssid, passphrase: f.password, vlan: f.vlan, isolated: f.clientIsolation, wpa2_only: f.pkg === 'wifi' },
    ...(f.mdns ? [{ kind: 'set-mdns-repeat', interfaces: f.mdns }] : []),
  ]
  return { kind: 'batch', title: `Create IoT network ${f.name}`, intents: parts }
}

export type Net = { name: string; vlan: number }

/** RouterOS CLI text for a quoted value: backslash, quote and $ escaped. Preview only; the server sends values as API words. */
export const rosQuote = (v: string) => `"${v.replace(/[\\"$]/g, (ch) => `\\${ch}`)}"`

/**
 * Networks a device can move to: the VLAN interfaces on the bridge its port belongs to, and that bridge's own
 * untagged network (its PVID) as Default. Keyed by name. Empty when the device's bridge isn't known.
 */
export function moveTargets(port: string | undefined, bridges: Rule[], bridgePorts: Rule[], vlans: Rule[]): Net[] {
  const br = s(bridgePorts.find((p) => s(p.interface) === port)?.bridge)
  if (!br) return []
  const pvid = Number(bridges.find((b) => s(b.name) === br)?.pvid ?? 1) || 1
  const named = (v: Rule) => (s(v.comment).startsWith('tik:net:') ? s(v.comment).slice(8) : s(v.name))
  const list: Net[] = [{ name: 'Default', vlan: pvid }]
  // names key the options: a VLAN whose name is taken (even "Default") keeps its place with its VLAN ID added
  for (const v of vlans.filter((v) => s(v.interface) === br)) {
    const vlan = Number(v['vlan-id'])
    list.push({ name: list.some((x) => x.name === named(v)) ? `${named(v)} (VLAN ${vlan})` : named(v), vlan })
  }
  return list
}
export type Mover = { mac: string; wired: boolean; port?: string }
export type Move = { title: string; cmds: string[]; intent: Intent; warn?: string } | { why: string }

/**
 * Put one device on another network. Wi-Fi: a per-client VLAN override (the device reconnects onto it).
 * Wired: the PVID of the bridge port it sits on, only when nothing else is behind that port (a switch or AP
 * there would move every device behind it).
 */
export function moveDevice(c: Mover, to: Net, ctx: { bridgePorts: Rule[]; macsOnPort: (port: string) => string[]; wifiPorts?: string[]; selfMacs?: string[] }): Move {
  if (!Number.isInteger(to.vlan) || to.vlan < 1 || to.vlan > 4094) return { why: `${to.name} has no VLAN to move devices to.` }
  // the browser running tikontrol, as far as the address the server sees tells (behind a proxy it can't): a hint
  const self = ctx.selfMacs?.some((m) => m.toUpperCase() === c.mac.toUpperCase())
  const m = move(c, to, ctx)
  return self && !('why' in m) ? { ...m, warn: "This looks like the device you're using right now. Moving it can cut this browser off; if you lose access, Safe apply undoes the change by itself after 5 minutes." } : m
}

function move(c: Mover, to: Net, ctx: { bridgePorts: Rule[]; macsOnPort: (port: string) => string[]; wifiPorts?: string[] }): Move {
  if (!c.wired) {
    return { title: `Move ${c.mac} to ${to.name}`, cmds: [`# Wi-Fi access-list entry: ${c.mac} on VLAN ${to.vlan} (tik:vlan:${c.mac})`], intent: { kind: 'wifi-client-vlan', mac: c.mac, vlan_id: to.vlan } }
  }
  if (!c.port) return { why: "The router doesn't know which port this device is on." }
  if (ctx.wifiPorts?.includes(c.port)) return { why: `${c.port} is a Wi-Fi interface: move the device by joining it to that network's Wi-Fi.` }
  const bp = ctx.bridgePorts.find((p) => s(p.interface) === c.port)
  if (!bp) return { why: `${c.port} is not a bridge port, so it has no VLAN to change.` }
  const others = ctx.macsOnPort(c.port).filter((m) => m.toUpperCase() !== c.mac.toUpperCase())
  if (others.length) return { why: `${others.length} other device${others.length === 1 ? ' is' : 's are'} behind ${c.port} (a switch or access point): changing the port would move ${others.length === 1 ? 'it' : 'them'} too. Change the port under Ports instead.` }
  if (Number(bp.pvid ?? 1) === to.vlan) return { why: `${c.port} is on ${to.name} already.` }
  const ft = s(bp['frame-types']) || 'admit-all'
  if (ft === 'admit-only-vlan-tagged') return { why: `${c.port} only accepts tagged traffic (a trunk): change it under Ports instead.` }
  return {
    title: `Move port ${c.port} to ${to.name}`,
    cmds: [`/interface/bridge/port/set [find interface="${c.port}"] pvid=${to.vlan}`],
    intent: { kind: 'set-bridge-port', interface: c.port, pvid: to.vlan, frame_types: ft },
  }
}
