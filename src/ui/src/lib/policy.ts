// Policies across sites: the site you look at is the reference; every other site is compared with it for
// DNS servers, VLANs (networks), SSIDs and ad-block lists (GET /api/v1/sites/policy). Pure, tested in
// tests/policy.test.ts. Names, SSIDs and URLs come from routers: they are compared and shown as text only.

export type Vlan = { vlanId: number; name: string; subnet: string }
export type Ssid = { ssid: string; security: string }
export type SitePolicy = { id: string; name: string; error: string | null; dns: string[]; vlans: Vlan[]; ssids: Ssid[]; adlists: string[] }
export type State = 'match' | 'missing' | 'different' | 'unknown'
export type Item =
  | { type: 'dns'; server: string }
  | { type: 'vlan'; vlanId: number; name: string; subnet: string }
  | { type: 'ssid'; ssid: string; security: string }
  | { type: 'adlist'; url: string }
export type Row = { key: string; group: 'DNS servers' | 'VLANs' | 'SSIDs' | 'Ad-block lists'; label: string; detail: string; item: Item; cells: Record<string, { state: State; note: string }> }

const str = (v: unknown) => (typeof v === 'string' ? v : v == null ? '' : String(v))
const strs = (v: unknown) => (Array.isArray(v) ? v.map(str).map((s) => s.trim()).filter(Boolean) : [])

/** The server's answer, cleaned: unknown shapes become empty lists, never an exception. */
export function cleanPolicy(v: unknown): SitePolicy[] {
  const sites = (v as { sites?: unknown } | null)?.sites
  if (!Array.isArray(sites)) return []
  return sites.filter((s) => s && typeof s.id === 'string').map((s) => ({
    id: s.id, name: str(s.name) || s.id, error: s.error ? str(s.error) : null,
    dns: strs(s.dns),
    vlans: (Array.isArray(s.vlans) ? s.vlans : []).map((x: any) => ({ vlanId: Number(x?.vlanId), name: str(x?.name), subnet: str(x?.subnet) })).filter((x: Vlan) => Number.isInteger(x.vlanId) && x.vlanId >= 1 && x.vlanId <= 4094),
    ssids: (Array.isArray(s.ssids) ? s.ssids : []).map((x: any) => ({ ssid: str(x?.ssid), security: str(x?.security) })).filter((x: Ssid) => x.ssid),
    adlists: strs(s.adlists),
  }))
}

/** One item as it comes back from browser storage: exactly the fields of its type, checked, else undefined. */
export function cleanItem(v: any): Item | undefined {
  const s = (x: unknown, max: number) => (typeof x === 'string' && x.length <= max && !/[\u0000-\u001f]/.test(x) ? x : undefined)
  switch (v?.type) {
    case 'dns': { const server = s(v.server, 64); return server ? { type: 'dns', server } : undefined }
    case 'adlist': { const url = s(v.url, 512); return url ? { type: 'adlist', url } : undefined }
    case 'ssid': { const ssid = s(v.ssid, 32), security = s(v.security, 16); return ssid && security !== undefined ? { type: 'ssid', ssid, security } : undefined }
    case 'vlan': {
      const name = s(v.name, 64), subnet = s(v.subnet, 64), vlanId = Number(v.vlanId)
      return name !== undefined && subnet !== undefined && Number.isInteger(vlanId) && vlanId >= 1 && vlanId <= 4094 ? { type: 'vlan', vlanId, name, subnet } : undefined
    }
  }
  return undefined
}

/** A Wi-Fi passphrase WPA2/WPA3 accepts: 8 to 63 characters. */
export const passOk = (p: string) => p.length >= 8 && p.length <= 63

const SEC: Record<string, string> = { open: 'Open', owe: 'Enhanced Open', wpa2: 'WPA2', wpa3: 'WPA3', 'wpa2-wpa3': 'WPA2/WPA3' }
export const securityLabel = (s: string) => SEC[s] ?? (s || 'unknown')
const sameNet = (a: string, b: string) => a.trim() === b.trim()

/** One row per item the reference site has; one cell per other site. */
export function compliance(ref: SitePolicy, others: SitePolicy[]): Row[] {
  const rows: Row[] = []
  const add = (r: Omit<Row, 'cells'>, judge: (o: SitePolicy) => { state: State; note: string }) =>
    rows.push({ ...r, cells: Object.fromEntries(others.map((o) => [o.id, o.error ? { state: 'unknown' as const, note: "Can't read this site" } : judge(o)])) })
  for (const server of ref.dns)
    add({ key: `dns:${server}`, group: 'DNS servers', label: server, detail: '', item: { type: 'dns', server } },
      (o) => (o.dns.includes(server) ? { state: 'match', note: '' } : { state: 'missing', note: o.dns.length ? `Uses ${o.dns.join(', ')}` : 'No DNS servers set' }))
  for (const v of ref.vlans)
    add({ key: `vlan:${v.vlanId}`, group: 'VLANs', label: `VLAN ${v.vlanId}${v.name ? ` · ${v.name}` : ''}`, detail: v.subnet, item: { type: 'vlan', ...v } },
      (o) => {
        const x = o.vlans.find((y) => y.vlanId === v.vlanId)
        if (!x) return { state: 'missing', note: '' }
        const diff = [x.name !== v.name && `named ${x.name || '(none)'}`, !sameNet(x.subnet, v.subnet) && `subnet ${x.subnet || '(none)'}`].filter(Boolean)
        return diff.length ? { state: 'different', note: diff.join(', ') } : { state: 'match', note: '' }
      })
  for (const s of ref.ssids)
    add({ key: `ssid:${s.ssid}`, group: 'SSIDs', label: s.ssid, detail: securityLabel(s.security), item: { type: 'ssid', ...s } },
      (o) => {
        const x = o.ssids.find((y) => y.ssid === s.ssid)
        if (!x) return { state: 'missing', note: '' }
        return x.security !== s.security ? { state: 'different', note: securityLabel(x.security) } : { state: 'match', note: '' }
      })
  for (const url of ref.adlists)
    add({ key: `adlist:${url}`, group: 'Ad-block lists', label: url, detail: '', item: { type: 'adlist', url } },
      (o) => (o.adlists.includes(url) ? { state: 'match', note: '' } : { state: 'missing', note: '' }))
  return rows
}

/** Per other site: how many items match out of all it could be judged on. */
export function score(rows: Row[], id: string): { match: number; total: number } {
  const cells = rows.map((r) => r.cells[id]).filter((c) => c && c.state !== 'unknown')
  return { match: cells.filter((c) => c.state === 'match').length, total: cells.length }
}

/** Only these can be pushed: a missing item, or an SSID whose security differs. */
export const canPush = (r: Row, state: State) => state === 'missing' || (state === 'different' && r.item.type === 'ssid')

// ---- the push, run on the target site after switching to it (its own snapshot) ----
export type Intent = { kind: string; [k: string]: unknown }
const NAME = /^[A-Za-z0-9_-]{1,32}$/

/** A network name create-network accepts, from a reference name that may hold spaces or other characters. */
export function netName(name: string, vlanId: number): string {
  const n = name.replace(/[^A-Za-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 32)
  return NAME.test(n) ? n : `vlan${vlanId}`
}

/**
 * The Safe apply intent that adds `item` on this router, from its raw snapshot. SSIDs are not handled here:
 * their passphrase is never readable and has to be typed in the browser first.
 */
export function pushIntent(item: Exclude<Item, { type: 'ssid' }>, raw: any, overlapWith: (subnet: string) => string | undefined): { title: string; intent?: Intent; error?: string } {
  if (item.type === 'dns') {
    const cfg = raw?.dnsCfg ?? {}
    const now = (Array.isArray(cfg.servers) ? cfg.servers : str(cfg.servers).split(',')).map(str).map((s: string) => s.trim()).filter(Boolean)
    if (now.includes(item.server)) return { title: `DNS server ${item.server}`, error: `This router already uses ${item.server}.` }
    return { title: `Add DNS server ${item.server}`, intent: { kind: 'wan-dns', servers: [...now, item.server], doh: str(cfg['use-doh-server']).trim() } }
  }
  if (item.type === 'adlist') {
    if (!item.url.startsWith('https://')) return { title: 'Ad-block list', error: 'Only https lists can be added.' }
    if ((Array.isArray(raw?.adlist) ? raw.adlist : []).some((a: any) => a?.url === item.url)) return { title: 'Ad-block list', error: 'This router has that list already.' }
    return { title: 'Add content filter list', intent: { kind: 'add-adlist', url: item.url } }
  }
  const vlans = (Array.isArray(raw?.vlans) ? raw.vlans : []).map((v: any) => Number(v?.['vlan-id']))
  if (vlans.includes(item.vlanId)) return { title: `VLAN ${item.vlanId}`, error: `VLAN ${item.vlanId} is in use on this router already.` }
  if (!/^\d+\.\d+\.\d+\.\d+\/(1[6-9]|2[0-9]|30)$/.test(item.subnet)) return { title: `VLAN ${item.vlanId}`, error: `The reference subnet "${item.subnet}" can't be used here (needs /16 to /30).` }
  const clash = overlapWith(item.subnet)
  if (clash) return { title: `VLAN ${item.vlanId}`, error: `${item.subnet} overlaps ${clash} on this router.` }
  const name = netName(item.name, item.vlanId)
  return { title: `Create network ${name}`, intent: { kind: 'create-network', name, vlan: item.vlanId, subnet: item.subnet, dhcp: true, lease_time: '1d', dns: [], domain: '', isolated: false, internet: true } }
}
