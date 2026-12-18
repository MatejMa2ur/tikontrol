// Wireless uplink between access points (docs/FEATURES.md "Wireless meshing"). This router gets a hidden uplink SSID
// in its LAN bridge (intent wifi-mesh-uplink, src/server/src/intents/wifimesh.rs); a second MikroTik AP joins it as a
// station-bridge with the RouterOS script built here. tikontrol never manages that second AP.
// The script is built only from values that pass the checks below (the server checks SSID and passphrase the same
// way): no router-supplied text goes into it. Tested in tests/meshlink.test.ts.

export type Pkg = 'wireless' | 'wifi'
export const MESH_TAG = 'tik:mesh'
export const MESH_IFACE = 'tik-mesh'

const list = (v: unknown): any[] => (Array.isArray(v) ? v : [])
const str = (v: unknown) => (v == null ? '' : String(v))

/** True for the uplink's own interface: it is managed only in its own section, never as an ordinary SSID. */
export const isUplink = (w: any) => w?.comment === MESH_TAG
/** The Wi-Fi rows an SSID editor, QR code or Enterprise picker may offer: everything but the uplink. */
export const apRows = (rows: unknown): any[] => list(rows).filter((w) => !isUplink(w))
/** The SSIDs an editor may offer: those broadcast by at least one interface that isn't the uplink. */
export const apSsids = <T extends { ssid: string }>(ssids: T[], rows: unknown): T[] => { const ok = new Set(apRows(rows).map((w) => w?.ssid)); return ssids.filter((s) => ok.has(s.ssid)) }

/** Uplink SSID: 1-32 letters, digits, '.', '_' or '-' (the server refuses anything else). */
export const validUplinkSsid = (s: string) => /^[A-Za-z0-9._-]{1,32}$/.test(s)
/** Passphrase: 20-63 letters and digits. */
export const validUplinkPass = (s: string) => /^[A-Za-z0-9]{20,63}$/.test(s)
/** An interface or bridge name on the other AP, typed by the user: the same safe set, no quotes or spaces. */
export const validRemoteName = (s: string) => /^[A-Za-z0-9._-]{1,32}$/.test(s)

const ABC = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'

/** 24 random letters and digits (about 143 bits), without modulo bias. `bytes` is for tests. */
export function generatePassphrase(bytes: (n: number) => Uint8Array = (n) => crypto.getRandomValues(new Uint8Array(n))): string {
  let out = ''
  while (out.length < 24) {
    for (const b of bytes(32)) {
      // 248 = 4 * 62: larger bytes would favour the first letters
      if (b < 248 && out.length < 24) out += ABC[b % 62]
    }
  }
  return out
}

export type Remote = { pkg: Pkg; radio: string; bridge: string }

/** The script for the OTHER access point, or undefined while a value is invalid. */
export function remoteScript(ssid: string, pass: string, remote: Remote): string | undefined {
  if (!validUplinkSsid(ssid) || !validUplinkPass(pass) || !validRemoteName(remote.radio) || !validRemoteName(remote.bridge)) return undefined
  const { radio, bridge } = remote
  const head = [
    '# tikontrol: wireless uplink. Run this on the OTHER MikroTik access point, not on the router tikontrol manages.',
    `# ${radio} joins the hidden network ${ssid} as a station-bridge and bridges it into ${bridge}.`,
    '# Turn off the DHCP server on that access point, and do not also connect it to the main network by cable.',
    '# The passphrase below is secret: anyone who has it joins your LAN.',
  ]
  if (remote.pkg === 'wireless') return [
    ...head,
    '# safe to run again: an earlier tik-mesh profile is replaced',
    `/interface wireless security-profiles remove [find name="${MESH_IFACE}"]`,
    `/interface wireless security-profiles add name=${MESH_IFACE} mode=dynamic-keys authentication-types=wpa2-psk wpa2-pre-shared-key="${pass}" comment=${MESH_TAG}`,
    `/interface wireless set [find name="${radio}"] mode=station-bridge ssid="${ssid}" security-profile=${MESH_IFACE} disabled=no`,
    `:if ([:len [/interface bridge port find interface="${radio}"]] = 0) do={ /interface bridge port add bridge="${bridge}" interface="${radio}" comment=${MESH_TAG} }`,
  ].join('\n')
  return [
    ...head,
    `# if ${radio} is a static port of ${bridge}, remove that port first: datapath.bridge adds it again`,
    `/interface wifi set [find name="${radio}"] configuration.mode=station-bridge configuration.ssid="${ssid}" security.authentication-types=wpa2-psk,wpa3-psk security.passphrase="${pass}" datapath.bridge="${bridge}" disabled=no`,
  ].join('\n')
}

export type Peer = { mac: string; signal?: number; rate: string; uptime: string }
export type Uplink = { iface: string; radio: string; ssid: string; peers: Peer[] }

/** The uplink tikontrol made (normalizeWifi() output), with the access points registered on it now. */
export function meshUplink(raw: any): Uplink | undefined {
  const w = list(raw?.wifi).find((x) => x?.comment === MESH_TAG)
  if (!w) return undefined
  const peers = list(raw?.stations).filter((s) => s?.interface === w.name).map((s) => {
    const sig = parseInt(str(s['signal-strength'] ?? s.signal), 10)
    return { mac: str(s['mac-address']), signal: Number.isFinite(sig) ? sig : undefined, rate: str(s['tx-rate']), uptime: str(s.uptime) }
  })
  return { iface: str(w.name), radio: str(w['master-interface']), ssid: str(w.ssid), peers }
}

/** A plain word for an uplink signal in dBm. */
export const linkQuality = (dbm?: number) => (dbm == null ? 'unknown' : dbm >= -60 ? 'good' : dbm >= -70 ? 'fair' : 'weak')

/** Preview lines for Safe apply (the server's preview replaces them); the passphrase is masked. */
export function uplinkCmds(pkg: Pkg, radio: string, ssid: string, bridge?: string): string[] {
  return pkg === 'wireless'
    ? [
      `/interface/wireless/security-profiles/add name=${MESH_IFACE} mode=dynamic-keys authentication-types=wpa2-psk wpa2-pre-shared-key="********" comment=${MESH_TAG}`,
      `/interface/wireless/add master-interface=${radio} name=${MESH_IFACE} ssid=${ssid} security-profile=${MESH_IFACE} hide-ssid=yes default-forwarding=yes disabled=no comment=${MESH_TAG}`,
      `/interface/bridge/port/add bridge=${bridge ?? '<bridge of ' + radio + '>'} interface=${MESH_IFACE} comment=${MESH_TAG}`,
    ]
    : [`/interface/wifi/add master-interface=${radio} name=${MESH_IFACE} configuration.ssid=${ssid} configuration.hide-ssid=yes security.authentication-types=wpa2-psk,wpa3-psk security.passphrase="********" datapath.bridge=${bridge ?? '<bridge of ' + radio + '>'} disabled=no comment=${MESH_TAG}`]
}
