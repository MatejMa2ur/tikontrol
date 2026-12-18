// Adopted devices (GET /api/v1/sites/adopted, src/server/src/adopted.rs): switches, APs and caps inside the shown
// site, and the clients seen on their ports, named from the gateway's leases and ARP. Pure, tested in
// tests/adopted.test.ts. Everything here was announced by other devices: shown as text only, never put into a command.

export type AdoptedPort = { name: string; 'default-name'?: string; running?: boolean }
export type AdoptedDevice = {
  id: string; name: string; identity: string | null; board: string | null; model: string | null; version: string | null
  gatewayPort: string | null; gatewayMac: string | null; uplinkPort: string | null; ports: AdoptedPort[]; clients: number; error: string | null
}
export type AdoptedClient = { mac: string; device: string; deviceName: string; port: string; ip: string | null; name: string | null }
export type Adopted = { devices: AdoptedDevice[]; clients: AdoptedClient[] }

const MAC = /^[0-9A-F]{2}(:[0-9A-F]{2}){5}$/
const str = (v: unknown, max = 64): string | null => (typeof v === 'string' && v.trim() ? v.trim().slice(0, max) : null)
const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/
const ip = (v: unknown) => { const s = str(v, 15); const m = s?.match(IPV4); return m && m.slice(1).every((o) => +o <= 255) ? s : null }

/** The server's answer with malformed rows dropped. */
export function cleanAdopted(v: unknown): Adopted {
  const o = (v ?? {}) as { devices?: unknown; clients?: unknown }
  const devices = (Array.isArray(o.devices) ? o.devices : []).flatMap((d: any): AdoptedDevice[] => {
    const id = str(d?.id, 32)
    if (!id || !str(d?.name, 40)) return []
    const ports = (Array.isArray(d.ports) ? d.ports : []).flatMap((p: any): AdoptedPort[] => {
      const name = str(p?.name, 32)
      return name ? [{ name, 'default-name': str(p['default-name'], 32) ?? undefined, running: p.running === true || p.running === 'true' }] : []
    })
    return [{
      id, name: str(d.name, 40)!, identity: str(d.identity), board: str(d.board), model: str(d.model), version: str(d.version, 32),
      gatewayPort: str(d.gatewayPort, 32), gatewayMac: ((m) => (m && MAC.test(m) ? m : null))(str(d.gatewayMac, 17)?.toUpperCase()), uplinkPort: str(d.uplinkPort, 32), ports, clients: Number.isInteger(d.clients) && d.clients >= 0 ? d.clients : 0, error: str(d.error, 200),
    }]
  })
  const ids = new Set(devices.map((d) => d.id))
  const clients = (Array.isArray(o.clients) ? o.clients : []).flatMap((c: any): AdoptedClient[] => {
    const mac = str(c?.mac, 17)?.toUpperCase()
    const device = str(c?.device, 32)
    const port = str(c?.port, 32)
    if (!mac || !MAC.test(mac) || !device || !ids.has(device) || !port) return []
    return [{ mac, device, deviceName: devices.find((d) => d.id === device)!.name, port, ip: ip(c.ip), name: str(c.name) }]
  })
  return { devices, clients }
}

/** Where each MAC was seen on an adopted device ("Switch · port ether2"), for the client list and drawer. */
export function placeOf(a: Adopted): Map<string, { device: string; deviceName: string; port: string }> {
  return new Map(a.clients.map((c) => [c.mac, { device: c.device, deviceName: c.deviceName, port: c.port }]))
}

/** Clients seen only on an adopted device: no lease, Wi-Fi or ARP row of the gateway's own client list has their MAC. */
export function extraClients(a: Adopted, known: { mac: string }[]): AdoptedClient[] {
  const have = new Set(known.map((c) => c.mac.toUpperCase()))
  return a.clients.filter((c) => !have.has(c.mac))
}

/** One line for the Devices list and Topology: what the device is and how it hangs off the gateway. */
export function describe(d: AdoptedDevice): string {
  return [d.board ?? d.identity, d.gatewayPort ? `on the gateway's ${d.gatewayPort}` : null, d.uplinkPort ? `uplink ${d.uplinkPort}` : null].filter(Boolean).join(' · ')
}
