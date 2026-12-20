// DHCP Guarding (bridge dhcp-snooping, intent `dhcp-snooping` in src/server/src/intents/guard.rs): what the
// bridge does now and which ports should be trusted. Trusted = the ports DHCP offers may come in on: the port
// toward the DHCP server (when this router isn't it) and the internet / uplink ports. Pure, so it is tested.
import { wanPorts } from './portmap.ts'

const list = (v: unknown): any[] => (Array.isArray(v) ? v : [])
const yes = (v: unknown) => v === true || v === 'true' || v === 'yes'

export type Guard = {
  bridge: string
  /** the router reports dhcp-snooping on the bridge (RouterOS feature-detected) */
  supported: boolean
  on: boolean
  /** the bridge's ports, in order */
  ports: string[]
  /** trusted now */
  trusted: string[]
  /** auto-picked trusted ports, with why */
  suggested: { port: string; why: string }[]
  /** this router serves DHCP on the bridge (or on a VLAN on it) */
  localServer: boolean
  /** this router gets its own address by DHCP on the bridge (or a VLAN on it) */
  localClient: boolean
}

/** The bridge's state and the suggested trusted ports. `bridge` defaults to the first bridge with ports. */
export function dhcpGuard(raw: any, bridge?: string): Guard | null {
  // dynamic ports (added by RouterOS) can't be set; the server leaves them alone
  const bports = list(raw?.bridgePorts).filter((p) => p && typeof p.interface === 'string' && !yes(p.dynamic))
  const b = list(raw?.bridges).find((x) => x?.name === bridge) ?? list(raw?.bridges).find((x) => bports.some((p) => p.bridge === x?.name))
  if (!b || typeof b.name !== 'string') return null
  const name: string = b.name
  const mine = bports.filter((p) => p.bridge === name)
  const ports = mine.map((p) => String(p.interface))
  const vlansOn = list(raw?.vlans).filter((v) => v?.interface === name).map((v) => String(v.name))
  const localServer = list(raw?.dhcpServers).some((s) => !yes(s?.disabled) && (s?.interface === name || vlansOn.includes(s?.interface)))

  // a container's veth on the bridge is listed as a DHCP client too; when this router gave out its address, no port is involved
  const own = list(raw?.addresses).map((a) => String(a?.address ?? '').split('/')[0]).filter(Boolean)
  const clientsOn = list(raw?.wan).filter((w) => (w?.interface === name || vlansOn.includes(w?.interface)) && !own.includes(String(w?.['dhcp-server'] ?? '')))
  const suggested: { port: string; why: string }[] = []
  const add = (port: string, why: string) => { if (ports.includes(port) && !suggested.some((s) => s.port === port)) suggested.push({ port, why }) }
  // a DHCP client on the bridge (an AP or switch behind another router): follow its gateway's MAC to the port it was learned on
  for (const c of clientsOn) {
    const gw = String(c?.gateway ?? '')
    const mac = String(list(raw?.arp).find((a) => a?.address === gw)?.['mac-address'] ?? '').toUpperCase()
    const host = mac && list(raw?.bridgeHosts).find((h) => String(h?.['mac-address'] ?? '').toUpperCase() === mac && !yes(h?.local))
    if (host?.['on-interface']) add(String(host['on-interface']), `toward the DHCP server (gateway ${gw})`)
  }
  for (const p of wanPorts(raw)) add(p, 'internet (WAN) port')
  for (const m of list(raw?.listMembers).filter((m) => m?.list === 'WAN')) add(String(m.interface ?? ''), 'in the WAN interface list')

  return { bridge: name, supported: 'dhcp-snooping' in b, on: yes(b['dhcp-snooping']), ports, trusted: mine.filter((p) => yes(p.trusted)).map((p) => String(p.interface)), suggested, localServer, localClient: clientsOn.length > 0 }
}

/** Why a selection is risky, or '' when it is fine. */
export function guardProblem(g: Guard, trusted: string[]): string {
  if (!trusted.length && g.localClient) return `This router gets its own address by DHCP on ${g.bridge}: trust the port toward its DHCP server${g.suggested[0] ? ` (${g.suggested[0].port})` : ''}, or it loses its address.`
  if (!trusted.length && !g.localServer) return `This router serves no DHCP on ${g.bridge}: with no trusted port every device would lose DHCP. Mark the port toward your DHCP server.`
  const odd = trusted.filter((t) => !g.ports.includes(t))
  if (odd.length) return `${odd.join(', ')} ${odd.length === 1 ? 'is' : 'are'} not a port of ${g.bridge}.`
  return ''
}
