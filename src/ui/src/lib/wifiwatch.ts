// Wi-Fi access and watching helpers (server: src/server/src/intents/wifisec.rs and src/server/src/wifiwatch.rs).
// - AP lock: a client pinned to one interface by the tik:aplock:<MAC> access-list entries.
// - WPA-Enterprise: which interfaces use 802.1X, and the intent to switch them.
// - Time Machine: the radio history the server samples every 10 minutes, read at one moment of a time slider.
// Pure functions, tested in tests/wifiwatch.test.ts. Scanned SSIDs come from other devices: shown as text only.

const list = (v: unknown): any[] => (Array.isArray(v) ? v : [])
const MAC = /^[0-9A-F]{2}(:[0-9A-F]{2}){5}$/

/** The interface a client is locked to (its tik:aplock accept entry), or null. Reads the package's access list. */
export function apLockOf(raw: any, mac: string): string | null {
  const tag = `tik:aplock:${mac.toUpperCase()}`
  const rows = list(raw?.accessList).length ? list(raw?.accessList) : list(raw?.accessListNew)
  const ok = rows.find((a) => a?.comment === tag && a.interface && (a.action === 'accept' || a.authentication === true || a.authentication === 'true' || a.authentication === 'yes'))
  return ok ? String(ok.interface) : null
}

/** Wi-Fi interfaces a client can be locked to: every AP interface, virtual ones included (name, SSID, band). */
export function lockTargets(raw: any): { name: string; ssid: string; band: string }[] {
  const rows = list(raw?.wifi).length ? list(raw?.wifi) : list(raw?.wifiNew)
  return rows.filter((w) => w?.name && !w.disabled && String(w.mode ?? 'ap-bridge').startsWith('ap'))
    .map((w) => ({ name: String(w.name), ssid: String(w.ssid ?? w['configuration.ssid'] ?? ''), band: String(w.band ?? w['channel.band'] ?? '') }))
}

export const validIpv4 = (s: string) => /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/.test(s.trim())
/** Same rule as the server: 8-64 printable ASCII characters. */
export const validSecret = (s: string) => s.length >= 8 && s.length <= 64 && /^[\x20-\x7e]+$/.test(s)

/** A RADIUS server for Wi-Fi the router already has at this address (then no secret is needed). */
export function radiusForWifi(raw: any, address: string): boolean {
  return list(raw?.radius).some((r) => String(r?.address) === address.trim() && list(r.service).includes('wireless') && r.disabled !== true && r.disabled !== 'true')
}

/** Interfaces already on WPA-Enterprise: an EAP authentication type, or the legacy tik-eap profile. */
export function eapIfaces(raw: any): string[] {
  const rows = list(raw?.wifi).length ? list(raw?.wifi) : list(raw?.wifiNew)
  const eap = (w: any) => w?.['security-profile'] === 'tik-eap' || [...list(w?.auth), ...list(w?.['security.authentication-types'])].some((a) => String(a).endsWith('-eap'))
  return rows.filter(eap).map((w) => String(w.name))
}

export type Enterprise = { interfaces: string[]; radius: string; secret: string; vlan: string }

/** Why the form can't be sent yet, or '' when it can. The server checks all of it again. */
export function enterpriseProblem(raw: any, f: Enterprise): string {
  if (!f.interfaces.length) return 'Pick at least one Wi-Fi interface.'
  if (f.interfaces.length > 8) return 'Pick at most 8 interfaces.'
  if (!validIpv4(f.radius)) return 'Enter the RADIUS server\'s IPv4 address.'
  if (!radiusForWifi(raw, f.radius) && !validSecret(f.secret)) return 'Enter the RADIUS shared secret (8-64 characters).'
  if (f.secret && !validSecret(f.secret)) return 'The shared secret must be 8-64 printable characters.'
  if (f.vlan.trim() && !(/^\d+$/.test(f.vlan.trim()) && +f.vlan >= 1 && +f.vlan <= 4094)) return 'The VLAN must be 1-4094, or empty.'
  return ''
}

export function enterpriseIntent(f: Enterprise) {
  return { kind: 'wifi-enterprise', interfaces: f.interfaces, radius: f.radius.trim(), ...(f.secret ? { secret: f.secret } : {}), ...(f.vlan.trim() ? { vlan: +f.vlan } : {}) }
}

// ---------- Time Machine ----------

export type RadioPoint = { t: number; freq?: number; width?: number; tx?: number; noise?: number; clients?: number }
export type RadioHistory = { step: number; radios: Record<string, RadioPoint[]> }

/** Every sampled moment, oldest first (the time slider's stops). */
export function moments(h: RadioHistory | null): number[] {
  const all = new Set<number>()
  for (const pts of Object.values(h?.radios ?? {})) for (const p of pts) all.add(p.t)
  return [...all].sort((a, b) => a - b)
}

/** Each radio at time `t`: its newest point at or before `t`, unless that is more than two steps old (no sample). */
export function at(h: RadioHistory | null, t: number): Record<string, RadioPoint | null> {
  const out: Record<string, RadioPoint | null> = {}
  const step = h?.step || 600
  for (const [name, pts] of Object.entries(h?.radios ?? {})) {
    let best: RadioPoint | null = null
    for (const p of pts) if (p.t <= t && (!best || p.t > best.t)) best = p
    out[name] = best && t - best.t <= 2 * step ? best : null
  }
  return out
}

/** Channel number from a frequency in MHz (2.4, 5 and 6 GHz). */
export const channelOf = (f?: number) => (!f ? undefined : f < 3000 ? (f - 2407) / 5 : f > 5900 ? (f - 5950) / 5 : (f - 5000) / 5)

/** Moments a radio's channel or width changed (what the slider marks), oldest first. */
export function channelChanges(pts: RadioPoint[]): { t: number; from: string; to: string }[] {
  const label = (p: RadioPoint) => `${channelOf(p.freq) ?? '?'}${p.width ? `/${p.width} MHz` : ''}`
  const out: { t: number; from: string; to: string }[] = []
  const s = [...pts].sort((a, b) => a.t - b.t)
  for (let i = 1; i < s.length; i++) if (s[i].freq && s[i - 1].freq && label(s[i]) !== label(s[i - 1])) out.push({ t: s[i].t, from: label(s[i - 1]), to: label(s[i]) })
  return out
}

export type RogueCfg = { enabled: boolean; interface: string; every_min: number; trusted: string[] }

/** Trusted BSSIDs typed one per line or comma separated: normalised, invalid ones returned apart. */
export function parseTrusted(s: string): { ok: string[]; bad: string[] } {
  const parts = s.split(/[\s,;]+/).map((x) => x.trim().toUpperCase().replaceAll('-', ':')).filter(Boolean)
  return { ok: [...new Set(parts.filter((x) => MAC.test(x)))], bad: parts.filter((x) => !MAC.test(x)) }
}
