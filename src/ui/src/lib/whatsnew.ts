// "What's new" cards, one per major release, shown once after tikontrol is upgraded (lib/ui/WhatsNew.svelte).
// Before 1.0 a minor bump (0.1 → 0.2) is the big one, after it a major bump (1.x → 2.x); patch releases never get a
// card. Each entry's items match the "Highlights" list at the top of that version's CHANGELOG section
// (docs/RELEASING.md step 1; tests/release.test.ts checks an entry exists). Newest first.

export type WhatsNewItem = { icon: string; title: string; text: string }
export type Release = { version: string; date: string; items: WhatsNewItem[] }

export const releases: Release[] = [
  {
    version: '0.3.0',
    date: '2026-12-20',
    items: [
      { icon: 'wifi', title: 'WiFi Doctor and wireless uplink', text: 'WiFi Doctor now flags WPS, and a second access point can connect to the router over Wi-Fi.' },
      { icon: 'download', title: 'Setup profiles', text: 'One download per device sets up Wi-Fi and the VPN on iPhone, Mac, Windows and Android.' },
      { icon: 'globe', title: 'Your language', text: 'tikontrol speaks Slovak, Czech and German, starting with the main screens and Settings.' },
      { icon: 'ticket', title: 'Guest login options', text: 'Guests can sign in through RADIUS or an external portal, on an HTTPS page with your logo and languages.' },
      { icon: 'topology', title: 'Adopted devices', text: 'Switches and access points join their site read-only, with one client list and topology.' },
      { icon: 'vpn', title: 'Site Magic', text: 'Plans WireGuard tunnels between all your sites and sets them up one site at a time.' },
    ],
  },
  {
    version: '0.2.0',
    date: '2026-12-17',
    items: [
      { icon: 'route', title: 'Routing and VPN', text: 'NAT rules, a VPN kill switch, routes by domain, OpenVPN site-to-site, one-time VPN invites and more DDNS providers.' },
      { icon: 'globe', title: 'Two internet connections', text: 'Use a second connection as a backup, or share traffic across both.' },
      { icon: 'iot', title: 'IoT network', text: 'One step sets up an isolated network and Wi-Fi for smart devices; your phones still reach them.' },
      { icon: 'ports', title: 'Port map on every page', text: 'Drawings of many MikroTik models show each port’s speed, VLAN and PoE where you need them.' },
      { icon: 'shield', title: 'Network security', text: 'DHCP Guarding, AP lock, WPA-Enterprise and a watch for unknown access points.' },
      { icon: 'bell', title: 'Logs, alarms and admin', text: 'Traffic logging, a syslog forwarder, new alarms, finer roles, scheduled speed tests and off-router backups.' },
    ],
  },
  {
    version: '0.1.0',
    date: '2026-12-16',
    items: [
      { icon: 'download', title: 'Install in one paste', text: 'A RouterOS App installer for routers that run containers, or a small server of your own.' },
      { icon: 'lock', title: 'Read-only by default', text: 'tikontrol reads through its own limited router user; nothing changes until you allow writes.' },
      { icon: 'check', title: 'Safe apply', text: 'Every change is previewed, confirmed in your browser and undone automatically if you lose access.' },
      { icon: 'dashboard', title: 'Dashboard and clients', text: 'Clients, devices, topology, traffic and events from your router in one place.' },
      { icon: 'settings', title: 'Wi-Fi, networks and security', text: 'SSIDs, networks and VLANs, port forwards, firewall and routing settings.' },
      { icon: 'vpn', title: 'VPN and assistants', text: 'WireGuard with a QR code per device, and read-only AI assistant tools over MCP.' },
    ],
  },
]

type V = [number, number, number]
/** "1.2.3", "v1.2.3" or "1.2.3-rc.1" → [1, 2, 3]; anything else → null. Pre-release and build suffixes are ignored. */
export function parse(v: string | null | undefined): V | null {
  const m = /^v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$/.exec(String(v ?? '').trim())
  return m ? [+m[1], +m[2], +m[3]] : null
}
const cmp = (a: V, b: V) => a[0] - b[0] || a[1] - b[1] || a[2] - b[2]
/** The release line a version belongs to: "0.2" before 1.0, "2" after it. */
export const line = (v: V) => (v[0] === 0 ? `0.${v[1]}` : `${v[0]}`)

/** The card of the newest release at or below `current` in its own release line, for "What's new" in Settings. */
export function latest(current: string, list: Release[] = releases): Release | null {
  const c = parse(current)
  if (!c) return null
  return list.filter((r) => { const v = parse(r.version); return !!v && line(v) === line(c) && cmp(v, c) <= 0 })
    .sort((a, b) => cmp(parse(b.version)!, parse(a.version)!))[0] ?? null
}

/**
 * The card to show once after an upgrade, or null. `lastSeen` is the version this browser last ran (null on a fresh
 * install, which shows nothing). Only a step into a newer release line shows a card: the newest card between the two
 * versions, so skipping several major releases shows the latest one. Patch releases, downgrades and unreadable versions show nothing.
 */
export function cardFor(current: string, lastSeen: string | null, list: Release[] = releases): Release | null {
  const c = parse(current), s = parse(lastSeen)
  if (!c || !s || cmp(c, s) <= 0 || line(c) === line(s)) return null
  return list.filter((r) => { const v = parse(r.version); return !!v && line(v) !== line(s) && cmp(v, s) > 0 && cmp(v, c) <= 0 })
    .sort((a, b) => cmp(parse(b.version)!, parse(a.version)!))[0] ?? null
}

/** The cards of releases older than `current`'s own card, newest first, for "Earlier releases" in Settings. */
export function earlier(current: string, list: Release[] = releases): Release[] {
  const own = latest(current, list), c = parse(current)
  if (!c) return []
  return list.filter((r) => r !== own && !!parse(r.version) && cmp(parse(r.version)!, c) <= 0)
    .sort((a, b) => cmp(parse(b.version)!, parse(a.version)!))
}
