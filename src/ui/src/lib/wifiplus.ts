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
