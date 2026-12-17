// Wi-Fi extras on the `wifi` package: a radio used as a backup internet uplink (station mode, tagged
// tik:wifiwan) and the nightly channel optimisation scheduler (tik-chanopt). Pure, best effort on the raw
// snapshot, tested in tests/wifiplus.test.ts. SSIDs and names come from the router: shown as text only.

const list = (v: unknown): any[] => (Array.isArray(v) ? v : [])
const on = (v: unknown) => v === true || v === 'true' || v === 'yes'
const tagged = (r: any) => String(r?.comment ?? '').startsWith('tik:wifiwan')

/** Physical `wifi` radios no access point uses: the interface is off, or has no SSID, and no enabled virtual AP rides on it. */
export function freeRadios(raw: any): { name: string; band: string }[] {
  const rows = list(raw?.wifiNew)
  return rows.filter((w) => typeof w?.name === 'string' && !w['master-interface'] && !tagged(w))
    .filter((w) => on(w.disabled) || !w['configuration.ssid'] || w['configuration.mode'] === 'station')
    .filter((w) => !rows.some((v) => v?.['master-interface'] === w.name && !on(v.disabled)))
    .map((w) => ({ name: w.name, band: String(w['channel.band'] ?? '') }))
}

/** The Wi-Fi uplink tikontrol set up, if any: its interface, SSID, and the DHCP client's status. */
export function wifiWan(raw: any): { interface: string; ssid: string; status: string; address: string } | undefined {
  const iface = list(raw?.wifiNew).find(tagged) ?? list(raw?.interfaces).find(tagged)
  const dhcp = list(raw?.wan).find((d) => tagged(d) || (iface && d?.interface === iface.name))
  if (!iface && !dhcp) return undefined
  const name = String(iface?.name ?? dhcp?.interface ?? '')
  return { interface: name, ssid: String(iface?.['configuration.ssid'] ?? ''), status: String(dhcp?.status ?? (iface ? 'no DHCP client' : '')), address: String(dhcp?.address ?? '') }
}

export const NIGHT = 'tik-chanopt'
/** HH:MM, 00:00 to 23:59 */
export const validTime = (t: string) => /^([01]\d|2[0-3]):[0-5]\d$/.test(t)

/** The nightly channel optimisation: on when the tik-chanopt scheduler exists, with its start time (HH:MM). */
export function nightOptimise(raw: any): { on: boolean; time: string; disabled: boolean } {
  const s = list(raw?.scheduler).find((x) => x?.name === NIGHT)
  const t = String(s?.['start-time'] ?? '').slice(0, 5)
  return { on: !!s, time: validTime(t) ? t : '03:30', disabled: on(s?.disabled) }
}

/** Fine-tuning of one SSID (server: wifi-tuning). Read from the SSID's first interface (and its security profile on legacy). */
export type Tuning = { pmf: string; dtim: number; rekey: string; mcast: boolean; minRate: number }
export const MIN_RATES = [1, 6, 12, 24] as const
/** 30s to 1d, like the server */
export function validRekey(s: string): boolean {
  const m = /^(\d{1,5})([smhd])$/.exec(s)
  if (!m) return false
  const secs = +m[1] * { s: 1, m: 60, h: 3600, d: 86400 }[m[2] as 's']
  return secs >= 30 && secs <= 86400
}

export function tuningOf(raw: any, legacy: boolean, iface: string): Tuning {
  if (legacy) {
    const w = list(raw?.wifi).find((x) => x?.name === iface) ?? {}
    const sp = list(raw?.secProfiles).find((x) => x?.name === w['security-profile']) ?? {}
    const b = list(w['supported-rates-b'])
    const ag = parseInt(String(list(w['basic-rates-a/g'])[0] ?? ''), 10)
    return { pmf: String(sp['management-protection'] || 'disabled'), dtim: 1, rekey: String(sp['group-key-update'] || '5m'), mcast: w['multicast-helper'] === 'full', minRate: w['rate-set'] === 'configured' && !b.length && (MIN_RATES as readonly number[]).includes(ag) ? ag : 1 }
  }
  const w = list(raw?.wifiNew).find((x) => x?.name === iface) ?? {}
  const d = parseInt(String(w['configuration.dtim-period'] ?? ''), 10)
  return { pmf: String(w['security.management-protection'] || 'allowed'), dtim: d > 0 ? d : 1, rekey: String(w['security.group-key-update'] || '1h'), mcast: w['configuration.multicast-enhance'] === 'enabled', minRate: 1 }
}

/** The rekey interval only has to be valid when it changes: RouterOS may report forms such as 00:05:00. */
export const tuningValid = (was: Tuning, now: Tuning) => (now.rekey === was.rekey || validRekey(now.rekey)) && Number.isInteger(now.dtim) && now.dtim >= 1 && now.dtim <= 15

/** The wifi-tuning intent for what changed, or undefined when nothing did. */
export function tuningIntent(pkg: 'wireless' | 'wifi', interfaces: string[], was: Tuning, now: Tuning): Record<string, unknown> | undefined {
  const i: Record<string, unknown> = {}
  if (now.pmf !== was.pmf) i.pmf = now.pmf
  if (pkg === 'wifi' && now.dtim !== was.dtim) i.dtim = now.dtim
  if (now.rekey !== was.rekey) i.group_rekey = now.rekey
  if (now.mcast !== was.mcast) i.multicast_unicast = now.mcast
  if (pkg === 'wireless' && now.minRate !== was.minRate) i.min_rate = now.minRate
  return Object.keys(i).length ? { kind: 'wifi-tuning', package: pkg, interfaces, ...i } : undefined
}

/** Minimum signal (server: wifi-signal-range): the dBm of tikontrol's tik:sigrange:<if> accept rule, or null when off.
 * Reads the access list of the router's package (normalizeWifi output, or the raw accessList / accessListNew). */
export function sigRangeOf(raw: any, iface: string): number | null {
  const acl = list(raw?.accessList).length ? list(raw?.accessList) : list(raw?.accessListNew)
  const r = acl.find((a) => a?.comment === `tik:sigrange:${iface}` && a['signal-range'])
  const n = parseInt(String(r?.['signal-range'] ?? '').split('..')[0], 10)
  return Number.isFinite(n) ? n : null
}
export const SIG_MIN = -90, SIG_MAX = -50
export const validSig = (n: number | null) => n === null || (Number.isInteger(n) && n >= SIG_MIN && n <= SIG_MAX)

/** The intent for one interface's minimum signal, or undefined when it didn't change. null = off. */
export function sigRangeIntent(pkg: 'wireless' | 'wifi', iface: string, was: number | null, now: number | null): Record<string, unknown> | undefined {
  if (now === was || !validSig(now)) return undefined
  return now === null ? { kind: 'remove-wifi-signal-range', package: pkg, interface: iface } : { kind: 'wifi-signal-range', package: pkg, interface: iface, min: now }
}
