// Wi-Fi and VPN provisioning profiles, made in the browser from what the user types or what the "Connect a device"
// window already holds (lib/ui/DeviceProfiles.svelte). Nothing here is stored or sent anywhere: the files are offered
// as a download and the server keeps nothing new. Pure, tested in tests/profiles.test.ts.
//
// SSIDs come from other devices' configs and passwords are typed by hand, so both are untrusted: every value is
// escaped for XML/plist, and characters XML 1.0 cannot hold (most control characters) are refused instead of being
// dropped, since a silently changed SSID would never join.
//
// The Apple profile is unsigned: iOS and macOS show it as "Unsigned" (or "Not Verified") when it is installed.

import { apRows } from './meshlink.ts'

export type Security = 'open' | 'owe' | 'wpa2' | 'wpa3' | 'wpa2-wpa3'
export type WifiNet = { ssid: string; security: Security | string; password?: string; hidden?: boolean }

// XML 1.0 Char: tab, LF, CR and everything from U+0020 except the surrogates and U+FFFE/U+FFFF
// eslint-disable-next-line no-control-regex
const BAD_XML = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/

/** Escape text for an XML element or attribute (plist, mobileconfig, Windows WLAN profile). Throws on characters XML can't hold. */
export function xmlEscape(s: string): string {
  if (BAD_XML.test(s)) throw new Error('contains a control character a profile can’t hold')
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&apos;')
}

/** WIFI: URI field (ZXing format, read by Android and iPhone cameras): \ ; , : " are escaped with a backslash. */
export const wifiEscape = (v: string) => v.replace(/([\\;,:"])/g, '\\$1')

export const noPassword = (sec: string) => sec === 'open' || sec === 'owe'

/** Security from the router's authentication types (lib/hardware.ts normalizeWifi `auth`: [] = open, undefined = unknown). */
export const securityOf = (auth?: string[]): Security | 'eap' | 'unknown' =>
  !auth ? 'unknown' : !auth.length ? 'open' : auth.some((a) => a.includes('eap')) ? 'eap' : auth.includes('owe') ? 'owe' : auth.includes('wpa3-psk') ? (auth.includes('wpa2-psk') ? 'wpa2-wpa3' : 'wpa3') : 'wpa2'

/** The SSIDs a profile can be made for, one per name: WPA-Enterprise networks (each person has their own login) and
 * ones whose security the router didn't report are left out, so a profile never guesses the wrong type. */
export function profileNets(rows: unknown): { name: string; security: Security; hidden: boolean }[] {
  const out = new Map<string, { name: string; security: Security; hidden: boolean }>()
  // the wireless uplink between access points (lib/meshlink.ts) is never offered to a device
  for (const w of apRows(rows)) {
    const name = typeof w?.ssid === 'string' ? w.ssid : ''
    const sec = securityOf(Array.isArray(w?.auth) ? w.auth : undefined)
    if (name && sec !== 'eap' && sec !== 'unknown' && !out.has(name)) out.set(name, { name, security: sec, hidden: w['hide-ssid'] === true || w['hide-ssid'] === 'true' })
  }
  return [...out.values()]
}

/** 64 hex digits: a raw WPA key, not a passphrase. */
export const isHexKey = (p: string) => /^[0-9a-f]{64}$/i.test(p)

/** Checks before any file is made: a readable SSID, and a WPA password of 8 to 63 characters (or 64 hex digits). */
export function wifiProblem(n: WifiNet, needPassword = true): string | undefined {
  if (!n.ssid || new TextEncoder().encode(n.ssid).length > 32) return 'The SSID must be 1 to 32 bytes'
  if (BAD_XML.test(n.ssid)) return 'The SSID has a control character a profile can’t hold'
  if (noPassword(n.security)) return undefined
  const p = n.password ?? ''
  if (!p) return needPassword ? 'Type the Wi-Fi password' : undefined
  if (BAD_XML.test(p)) return 'The password has a control character a profile can’t hold'
  // a passphrase is 8 to 63 printable ASCII characters (IEEE 802.11), or a raw key of 64 hex digits
  if (!/^[\x20-\x7E]{8,63}$/.test(p) && !isHexKey(p)) return 'A WPA password has 8 to 63 printable ASCII characters (no accents or emoji)'
  return undefined
}

/** Android (and iPhone camera) Wi-Fi QR code. T:WPA covers WPA2 and WPA3: the phone picks what the network offers. */
export function wifiUri(n: WifiNet): string {
  const open = noPassword(n.security)
  return `WIFI:T:${open ? 'nopass' : 'WPA'};S:${wifiEscape(n.ssid)};${open ? '' : `P:${wifiEscape(n.password ?? '')};`}${n.hidden ? 'H:true;' : ''};`
}

/** Apple's EncryptionType: WPA2 also joins a WPA2/WPA3 network; OWE (Enhanced Open) is joined as None. */
export const appleEncryption = (sec: string) => (noPassword(sec) ? 'None' : sec === 'wpa3' ? 'WPA3' : 'WPA2')

/** Windows WLAN profile authentication: WPA3SAE for WPA3 only, WPA2PSK for WPA2 and the mixed mode. */
export const windowsAuth = (sec: string) => (sec === 'open' ? 'open' : sec === 'owe' ? 'OWE' : sec === 'wpa3' ? 'WPA3SAE' : 'WPA2PSK')

// ---- stable UUIDs: the same device and network give the same UUID, so installing again replaces the old profile ----

/** Version 8 (RFC 9562, custom) UUID from a 128-bit hash of the parts. Not secret and not random, only stable. */
export function stableUuid(...parts: string[]): string {
  const s = JSON.stringify(parts)
  // cyrb128: four 32-bit lanes, enough to keep profiles apart
  let h1 = 1779033703, h2 = 3144134277, h3 = 1013904242, h4 = 2773480762
  for (let i = 0; i < s.length; i++) {
    const k = s.charCodeAt(i)
    h1 = h2 ^ Math.imul(h1 ^ k, 597399067); h2 = h3 ^ Math.imul(h2 ^ k, 2869860233)
    h3 = h4 ^ Math.imul(h3 ^ k, 951274213); h4 = h1 ^ Math.imul(h4 ^ k, 2716044179)
  }
  h1 = Math.imul(h3 ^ (h1 >>> 18), 597399067); h2 = Math.imul(h4 ^ (h2 >>> 22), 2869860233)
  h3 = Math.imul(h1 ^ (h3 >>> 17), 951274213); h4 = Math.imul(h2 ^ (h4 >>> 19), 2716044179)
  h1 ^= h2 ^ h3 ^ h4; h2 ^= h1; h3 ^= h1; h4 ^= h1
  const hex = [h1, h2, h3, h4].map((h) => (h >>> 0).toString(16).padStart(8, '0')).join('').split('')
  hex[12] = '8' // version 8
  hex[16] = ((parseInt(hex[16], 16) & 0x3) | 0x8).toString(16) // RFC 9562 variant
  const x = hex.join('').toUpperCase()
  return `${x.slice(0, 8)}-${x.slice(8, 12)}-${x.slice(12, 16)}-${x.slice(16, 20)}-${x.slice(20)}`
}

// ---- Apple .mobileconfig ----

type Plist = string | number | boolean | Plist[] | { [k: string]: Plist }
function plist(v: Plist, ind = ''): string {
  const i2 = ind + '  '
  if (typeof v === 'string') return `<string>${xmlEscape(v)}</string>`
  if (typeof v === 'number') return `<integer>${Math.trunc(v)}</integer>`
  if (typeof v === 'boolean') return v ? '<true/>' : '<false/>'
  if (Array.isArray(v)) return `<array>\n${v.map((x) => i2 + plist(x, i2)).join('\n')}\n${ind}</array>`
  return `<dict>\n${Object.entries(v).map(([k, x]) => `${i2}<key>${xmlEscape(k)}</key>\n${i2}${plist(x, i2)}`).join('\n')}\n${ind}</dict>`
}

/** The WireGuard app's bundle id: the VPN payload names the app that runs the tunnel. */
export const WG_APP = { ios: 'com.wireguard.ios', macos: 'com.wireguard.macos' } as const

/**
 * One .mobileconfig with a Wi-Fi payload and/or a WireGuard VPN payload.
 *
 * Wi-Fi: an empty password makes iOS ask for it while installing, so it need not be in the file.
 * WireGuard: iOS and macOS have no built-in WireGuard VPN type. The VPN payload uses the WireGuard app's own
 * provider (VPNType VPN, VPNSubType = the app's bundle id, VendorConfig.WgQuickConfig = the wg-quick text), so the
 * free WireGuard app must be installed first. The file holds the private key, like the .conf.
 */
export function mobileconfig(o: { device: string; wifi?: WifiNet; wg?: { name: string; conf: string; platform?: keyof typeof WG_APP } }): string {
  if (!o.wifi && !o.wg) throw new Error('nothing to put in the profile')
  const content: Plist[] = []
  if (o.wifi) {
    const p = wifiProblem(o.wifi, false)
    if (p) throw new Error(p)
    // per device and SSID: two profiles for the same SSID must not clash on iOS
    const uuid = stableUuid('wifi', o.device, o.wifi.ssid)
    const w: Record<string, Plist> = {
      PayloadType: 'com.apple.wifi.managed', PayloadVersion: 1, PayloadIdentifier: `tikontrol.wifi.${uuid}`, PayloadUUID: uuid,
      PayloadDisplayName: `Wi-Fi ${o.wifi.ssid}`, SSID_STR: o.wifi.ssid, HIDDEN_NETWORK: !!o.wifi.hidden, AutoJoin: true,
      EncryptionType: appleEncryption(o.wifi.security),
    }
    if (!noPassword(o.wifi.security) && o.wifi.password) w.Password = o.wifi.password
    content.push(w)
  }
  if (o.wg) {
    xmlEscape(o.wg.conf) // refuse control characters before anything else
    const endpoint = /^Endpoint\s*=\s*(.+)$/m.exec(o.wg.conf)?.[1].trim()
    if (!endpoint || !/^\[Interface\]/m.test(o.wg.conf)) throw new Error('not a WireGuard profile')
    const host = endpoint.replace(/:\d+$/, '').replace(/^\[|\]$/g, '')
    const uuid = stableUuid('wireguard', o.wg.name)
    content.push({
      PayloadType: 'com.apple.vpn.managed', PayloadVersion: 1, PayloadIdentifier: `tikontrol.vpn.${uuid}`, PayloadUUID: uuid,
      PayloadDisplayName: `WireGuard ${o.wg.name}`, UserDefinedName: o.wg.name, VPNType: 'VPN', VPNSubType: WG_APP[o.wg.platform ?? 'ios'],
      VendorConfig: { WgQuickConfig: o.wg.conf },
      VPN: { RemoteAddress: host, AuthenticationMethod: 'Password' },
    })
  }
  const top = stableUuid('profile', o.device, o.wifi?.ssid ?? '', o.wg?.name ?? '')
  const doc: Plist = {
    PayloadType: 'Configuration', PayloadVersion: 1, PayloadIdentifier: `tikontrol.profile.${top}`, PayloadUUID: top,
    PayloadDisplayName: `${o.device} (tikontrol)`, PayloadDescription: 'Made by tikontrol in your browser. Unsigned.',
    PayloadRemovalDisallowed: false, PayloadContent: content,
  }
  return `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0">\n${plist(doc)}\n</plist>\n`
}

// ---- Windows WLAN profile (netsh wlan add profile filename=...) ----

const hexOf = (s: string) => [...new TextEncoder().encode(s)].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase()

export function windowsProfile(n: WifiNet): string {
  const p = wifiProblem(n)
  if (p) throw new Error(p)
  const open = noPassword(n.security)
  const name = xmlEscape(n.ssid)
  const key = open ? '' : `\n\t\t\t<sharedKey>\n\t\t\t\t<keyType>${isHexKey(n.password ?? '') ? 'networkKey' : 'passPhrase'}</keyType>\n\t\t\t\t<protected>false</protected>\n\t\t\t\t<keyMaterial>${xmlEscape(n.password ?? '')}</keyMaterial>\n\t\t\t</sharedKey>`
  return `<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
\t<name>${name}</name>
\t<SSIDConfig>
\t\t<SSID>
\t\t\t<hex>${hexOf(n.ssid)}</hex>
\t\t\t<name>${name}</name>
\t\t</SSID>
\t\t<nonBroadcast>${n.hidden ? 'true' : 'false'}</nonBroadcast>
\t</SSIDConfig>
\t<connectionType>ESS</connectionType>
\t<connectionMode>auto</connectionMode>
\t<MSM>
\t\t<security>
\t\t\t<authEncryption>
\t\t\t\t<authentication>${windowsAuth(n.security)}</authentication>
\t\t\t\t<encryption>${n.security === 'open' ? 'none' : 'AES'}</encryption>
\t\t\t\t<useOneX>false</useOneX>
\t\t\t</authEncryption>${key}
\t\t</security>
\t</MSM>
</WLANProfile>
`
}

// ---- file names and the one-download bundle ----

/** A safe file name part: letters, digits, - _ . only (an SSID may hold anything). */
export const fileSafe = (s: string, fallback = 'network') => s.replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^[-.]+|-+$/g, '').slice(0, 40) || fallback

const CRC = Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0 })
export function crc32(b: Uint8Array): number { let c = 0xffffffff; for (const x of b) c = CRC[(c ^ x) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0 }

/** A plain (stored, uncompressed) .zip of a few small text files: one download per device, no library needed. */
export function zip(files: { name: string; text: string }[]): Uint8Array {
  const enc = new TextEncoder()
  const parts: Uint8Array[] = [], central: Uint8Array[] = []
  let off = 0
  // a fixed date (2026-01-01 00:00) keeps the bytes the same for the same files
  const DATE = ((2026 - 1980) << 9) | (1 << 5) | 1
  for (const f of files) {
    const name = enc.encode(f.name), data = enc.encode(f.text), crc = crc32(data)
    const head = (sig: number, central: boolean) => {
      const h = new DataView(new ArrayBuffer(central ? 46 : 30))
      let i = 0
      const u32 = (v: number) => { h.setUint32(i, v, true); i += 4 }, u16 = (v: number) => { h.setUint16(i, v, true); i += 2 }
      u32(sig); if (central) u16(20); u16(20); u16(0x0800) /* UTF-8 names */; u16(0); u16(0); u16(DATE); u32(crc); u32(data.length); u32(data.length); u16(name.length); u16(0)
      if (central) { u16(0); u16(0); u16(0); u32(0); u32(off) }
      return new Uint8Array(h.buffer)
    }
    const local = head(0x04034b50, false)
    central.push(head(0x02014b50, true), name)
    parts.push(local, name, data)
    off += local.length + name.length + data.length
  }
  const cdSize = central.reduce((s, p) => s + p.length, 0)
  const end = new DataView(new ArrayBuffer(22))
  end.setUint32(0, 0x06054b50, true); end.setUint16(8, files.length, true); end.setUint16(10, files.length, true); end.setUint32(12, cdSize, true); end.setUint32(16, off, true)
  const all = [...parts, ...central, new Uint8Array(end.buffer)]
  const out = new Uint8Array(all.reduce((s, p) => s + p.length, 0))
  let p = 0
  for (const a of all) { out.set(a, p); p += a.length }
  return out
}

/**
 * Every file for one device: Apple .mobileconfig, Windows Wi-Fi XML, the Android Wi-Fi QR text, the WireGuard .conf
 * and a short README. Wi-Fi files are left out when there is no Wi-Fi (or no password for the files that need one).
 */
export function deviceBundle(o: { device: string; wifi?: WifiNet; wg?: { name: string; conf: string; file: string; platform?: keyof typeof WG_APP }; qrSvg?: string }): { name: string; text: string }[] {
  const base = fileSafe(o.device, 'device')
  const files: { name: string; text: string }[] = []
  const wifiOk = !!o.wifi && !wifiProblem(o.wifi)
  if (o.wifi || o.wg) files.push({ name: `${base}.mobileconfig`, text: mobileconfig({ device: o.device, wifi: o.wifi, wg: o.wg }) })
  if (o.wifi && wifiOk) {
    files.push({ name: `${base}-windows-wifi.xml`, text: windowsProfile(o.wifi) })
    files.push({ name: `${base}-android-wifi-qr.txt`, text: wifiUri(o.wifi) + '\n' })
    if (o.qrSvg) files.push({ name: `${base}-android-wifi-qr.svg`, text: o.qrSvg })
  }
  if (o.wg) files.push({ name: o.wg.file, text: o.wg.conf })
  files.push({ name: 'README.txt', text: README(wifiOk, !!o.wg) })
  return files
}

const README = (wifi: boolean, wg: boolean) => [
  'Made by tikontrol in your browser. Nothing here was stored on the tikontrol server.',
  'These files hold passwords' + (wg ? ' and a private key' : '') + ': delete them once the device is set up.',
  '',
  '- iPhone, iPad, Mac: open the .mobileconfig, then install it in Settings (iOS: General > VPN & Device Management).',
  '  It is unsigned, so it shows as "Unsigned" or "Not Verified". That is expected.' + (wg ? ' The VPN needs the WireGuard app first.' : ''),
  ...(wifi ? [
    '- Android: in Wi-Fi settings, tap the QR code icon and scan the -android-wifi-qr.svg shown on another screen',
    '  (or the code tikontrol shows). The .txt holds the same WIFI: text.',
    '- Windows: netsh wlan add profile filename="<the -windows-wifi.xml file>"',
  ] : []),
  ...(wg ? ['- WireGuard on any device: import the .conf file in the WireGuard app.'] : []),
  '',
].join('\n')
