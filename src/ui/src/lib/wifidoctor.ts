// WiFi Doctor (docs/FEATURES.md "Dashboard", PLAN 10.1): checks the Wi-Fi config for common mistakes and, where a
// Safe-apply intent can fix it (wifi-radio, wifi-tuning, wifi-network in src/server/src/intents/wifi.rs), carries the
// exact intent to send. Pure, on the raw snapshot (legacy `wifi` + `secProfiles` + `radios`, or `wifiNew` +
// `radiosNew`; normalizeWifi() output works too). Tested in tests/wifidoctor.test.ts.
// SSIDs and interface names come from the router: the UI shows them as text only.

import { parseChannel } from './hardware.ts'
import type { Insight } from './security.ts'

const list = (v: unknown): any[] => (Array.isArray(v) ? v : [])
const on = (v: unknown) => v === true || v === 'true' || v === 'yes'
const str = (v: unknown) => (v == null ? '' : String(v))

export type Finding = Insight & { id: string }
export type Pkg = 'wireless' | 'wifi'
type Radio = {
  name: string; ssid: string; band: string; master: string; width: string
  freq?: number; auto: boolean; dfs: boolean; auth?: string[]; pmf: string; isolated: boolean
  rateSet: string; bRates: string[]; wps: boolean; comment: string
}

const PSK = ['wpa-psk', 'wpa2-psk', 'wpa3-psk']
const ROS: Record<Pkg, string> = {
  wireless: '/interface/wireless/print proplist=name,ssid,band,frequency,channel-width,security-profile,default-forwarding,rate-set,supported-rates-b,wps-mode; /interface/wireless/security-profiles/print proplist=name,mode,authentication-types,management-protection',
  wifi: '/interface/wifi/print proplist=name,configuration.ssid,channel.band,channel.frequency,channel.width,security.authentication-types,security.management-protection,security.wps,datapath.client-isolation',
}

/** A fixed frequency in MHz, or undefined for auto / a list or range of frequencies. */
const fixedFreq = (v: unknown) => (/^\s*\d{4}\s*$/.test(str(v)) ? parseInt(str(v), 10) : undefined)

/** The enabled access-point interfaces, in one shape for both packages. */
function rowsOf(raw: any): { pkg: Pkg; rows: Radio[] } {
  const legacy = list(raw?.wifi).filter((w) => w?.pkg !== 'wifi')
  const pkg: Pkg = legacy.length ? 'wireless' : 'wifi'
  const src = legacy.length ? legacy : list(raw?.wifiNew)
  // monitor rows follow the print order of every interface (src/server/src/ros/queries.rs)
  const mon = legacy.length ? list(raw?.radios) : list(raw?.radiosNew).length ? list(raw?.radiosNew) : list(raw?.radios)
  const rows: Radio[] = []
  src.forEach((w, i) => {
    if (typeof w?.name !== 'string' || on(w.disabled) || str(w.comment).startsWith('tik:wifiwan') || /station/.test(str(w.mode ?? w['configuration.mode']))) return
    const ch = parseChannel(mon[i]?.channel)
    const master = str(w['master-interface'])
    const bandOf = (x: any) => str(pkg === 'wireless' ? x?.band : x?.['channel.band'])
    const band = bandOf(w) || bandOf(src.find((m) => m?.name === master))
    if (pkg === 'wireless') {
      const p = list(raw?.secProfiles).find((x) => x?.name === w['security-profile'])
      const freq = ch.freq ?? fixedFreq(w.frequency)
      rows.push({
        name: w.name, ssid: str(w.ssid), band, master, width: str(w['channel-width']),
        freq, auto: fixedFreq(w.frequency) === undefined, dfs: !!ch.dfs || (!!freq && freq >= 5260 && freq <= 5720),
        auth: p ? (p.mode === 'none' ? [] : list(p['authentication-types'])) : undefined,
        pmf: str(p?.['management-protection']), isolated: w['default-forwarding'] === false || w['default-forwarding'] === 'false',
        rateSet: str(w['rate-set']), bRates: list(w['supported-rates-b']), wps: /^push-button/.test(str(w['wps-mode'])), comment: str(w.comment),
      })
    } else {
      const freq = ch.freq ?? fixedFreq(w['channel.frequency'])
      rows.push({
        name: w.name, ssid: str(w['configuration.ssid']), band, master, width: str(w['channel.width']),
        freq, auto: fixedFreq(w['channel.frequency']) === undefined, dfs: !!ch.dfs || (!!freq && freq >= 5260 && freq <= 5720),
        auth: Array.isArray(w['security.authentication-types']) ? w['security.authentication-types'] : undefined,
        pmf: str(w['security.management-protection']), isolated: on(w['datapath.client-isolation']),
        // ponytail: security.wps defaults to push-button, so a value the API leaves out is read as on (HARDWARE_TESTS)
        rateSet: '', bRates: [], wps: str(w['security.wps'] ?? 'push-button') === 'push-button', comment: str(w.comment),
      })
    }
  })
  return { pkg, rows }
}

const is24 = (r: Radio) => r.band.startsWith('2')
const is5 = (r: Radio) => r.band.startsWith('5')
const names = (rs: Radio[]) => rs.map((r) => r.name).join(', ')
const LEVEL = { bad: 0, warn: 1, info: 2, ok: 3 } as const
const PINS = ' The radio picks its channel automatically now: this fix sets a fixed channel instead.'
const REJOIN = ' Every client on this SSID disconnects and joins again.'

/** A channel width valid with channel 36 as the control channel, from the current one (undefined when unknown). */
export function widthAt36(pkg: Pkg, width: string): string | undefined {
  if (!width) return undefined
  if (/80|160|320/.test(width)) return pkg === 'wifi' ? '20/40/80mhz' : '20/40/80mhz-Ceee'
  if (/40/.test(width)) return pkg === 'wifi' ? '20/40mhz' : '20/40mhz-Ce'
  return '20mhz'
}

/** Everything WiFi Doctor finds, worst first. Empty when the router has no Wi-Fi or nothing is wrong. */
export function wifiDoctor(raw: any): Finding[] {
  const { pkg, rows } = rowsOf(raw)
  const out: Finding[] = []
  const ros = ROS[pkg]
  const href = '#/settings/wifi'
  const add = (f: Omit<Finding, 'ros' | 'href'>) => out.push({ ...f, ros, href })
  const phys = rows.filter((r) => !r.master)
  // interfaces behind a hotspot login: the hotspot runs on the interface itself or on the bridge it is a port of
  const hs = new Set(list(raw?.hotspot).filter((h) => !on(h?.disabled)).map((h) => str(h?.interface)))
  const bridgeOf = (n: string) => str(list(raw?.bridgePorts).find((p) => p?.interface === n)?.bridge)
  const guestLike = (r: Radio) => /^tik:(guest|hotspot)/.test(r.comment) || hs.has(r.name) || (!!bridgeOf(r.name) && hs.has(bridgeOf(r.name)))

  // ---- radios ----
  for (const r of phys.filter(is24)) {
    if (/40/.test(r.width)) add({
      id: `width24:${r.name}`, level: 'warn', title: `2.4 GHz radio ${r.name} uses 40 MHz`,
      detail: '2.4 GHz has room for only one 40 MHz channel, so it overlaps every neighbour and many devices fall back to 20 MHz anyway. 20 MHz is usually faster and more stable in practice.',
      fix: { label: 'Use 20 MHz', title: `Set ${r.name} to 20 MHz`, intent: { kind: 'wifi-radio', package: pkg, interface: r.name, width: '20mhz' } },
    })
    const ch = r.freq && r.freq < 2484 ? (r.freq - 2407) / 5 : undefined
    if (ch && Number.isInteger(ch) && ![1, 6, 11].includes(ch)) {
      const best = [1, 6, 11].reduce((a, b) => (Math.abs(b - ch) < Math.abs(a - ch) ? b : a))
      add({
        id: `overlap24:${r.name}`, level: 'warn', title: `${r.name} is on 2.4 GHz channel ${ch}`,
        detail: `Only channels 1, 6 and 11 don't overlap each other. Channel ${ch} overlaps networks on both sides of it, which costs speed for everyone. Channel ${best} is the closest clean one${/40/.test(r.width) ? ', at 20 MHz' : ''}.${r.auto ? PINS : ''}`,
        fix: { label: `Use channel ${best}`, title: `Move ${r.name} to channel ${best}`, intent: { kind: 'wifi-radio', package: pkg, interface: r.name, frequency: String(2407 + 5 * best), ...(/40/.test(r.width) ? { width: '20mhz' } : {}) } },
      })
    }
  }
  const p24 = phys.filter((r) => is24(r) && r.freq)
  for (let i = 0; i < p24.length; i++) for (let j = i + 1; j < p24.length; j++) {
    const a = p24[i], b = p24[j], d = Math.abs(a.freq! - b.freq!) / 5
    if (d < 5) add({
      id: `clash24:${a.name}:${b.name}`, level: 'warn', title: `${a.name} and ${b.name} share 2.4 GHz airtime`,
      detail: d === 0 ? 'Both radios are on the same channel, so they take turns instead of sending at the same time.' : 'The two radios are on overlapping channels and disturb each other. Put them on different channels out of 1, 6 and 11.',
    })
  }
  // a virtual AP is on its master's channel
  const onDfs = (x: Radio) => (x.master ? !!rows.find((m) => m.name === x.master)?.dfs : x.dfs)
  for (const r of phys.filter((x) => is5(x) && x.dfs)) {
    const mine = rows.filter((x) => x.name === r.name || x.master === r.name).map((x) => x.ssid).filter(Boolean)
    const fallback = mine.length > 0 && mine.every((s) => rows.some((x) => x.ssid === s && !onDfs(x) && x.name !== r.name && x.master !== r.name))
    const chan = r.freq ? ` ${(r.freq - 5000) / 5}` : ''
    const width = widthAt36(pkg, r.width)
    add({
      id: `dfs:${r.name}`, level: fallback ? 'info' : 'warn', title: `${r.name} is on DFS channel${chan}`,
      detail: `On DFS channels the router must leave as soon as it hears radar, which drops every client, and then listen for at least a minute before sending again.${fallback ? ' Your other band keeps the same SSID up meanwhile.' : ' No other band carries the same SSID, so these clients lose Wi-Fi for that minute.'} Channel 36 is never DFS (fixed channel, 80 MHz at most).${r.auto ? PINS : ''}`,
      fix: { label: 'Use channel 36', title: `Move ${r.name} to channel 36`, intent: { kind: 'wifi-radio', package: pkg, interface: r.name, frequency: '5180', ...(width ? { width } : {}) } },
    })
  }
  for (const r of phys.filter((x) => is5(x) && /ac|ax|be/.test(x.band) && x.width && !/80|160|320|xxxx/i.test(x.width))) add({
    id: `narrow5:${r.name}`, level: 'info', title: `5 GHz radio ${r.name} uses at most ${/40/.test(r.width) ? 40 : 20} MHz`,
    detail: `This radio can use 80 MHz, which is about ${/40/.test(r.width) ? 'twice' : 'four times'} as fast close by. Keep it narrow if many neighbours use 5 GHz or devices far away matter more.${pkg === 'wireless' ? ' The fix also sets channel 36, where 80 MHz never waits for radar.' : ''}`,
    fix: { label: 'Use 80 MHz', title: `Set ${r.name} to 80 MHz`, intent: { kind: 'wifi-radio', package: pkg, interface: r.name, ...(pkg === 'wireless' ? { frequency: '5180' } : {}), width: widthAt36(pkg, '80')! } },
  })
  if (pkg === 'wireless') for (const r of phys.filter((x) => /^2ghz-b\//.test(x.band))) {
    // devices linked at an 802.11b rate right now, on this radio or a virtual AP on it: the fix could cut them off
    const slow = list(raw?.stations).filter((s) => rows.some((x) => x.name === s?.interface && (x.name === r.name || x.master === r.name)) && [s['tx-rate'], s['rx-rate']].some((v) => /^(1|2|5\.5|11)Mbps$/.test(str(v)))).length
    if (slow && (r.rateSet === 'default' || r.bRates.length)) add({
      id: `minrate:${r.name}`, level: 'info', title: `${r.name} needs its 1 to 11 Mbps (802.11b) rates`,
      detail: `Turning these old rates off usually saves airtime, but ${slow === 1 ? '1 connected device is' : `${slow} connected devices are`} using them now and could lose Wi-Fi. Leave them on while you have such devices (often speakers, sensors and other smart home devices).`,
    })
    // the list of connected devices got lost on the way: unknown is not "nobody needs them"
    else if (list(raw?._errors).some((e) => e?.key === 'stations')) continue
    else if (r.rateSet === 'default' || (r.rateSet === 'configured' && r.bRates.length)) add({
      id: `minrate:${r.name}`, level: 'info', title: `${r.name} still allows 1 Mbps (802.11b) rates`,
      detail: 'Old 802.11b rates take far more airtime per byte, and phones at the edge cling to a slow link instead of moving to a better band or access point. No connected device uses them right now. A 6 Mbps minimum cuts off devices that only know 802.11b, such as some older smart home devices, so check that yours are online first.',
      fix: { label: 'Set 6 Mbps minimum', title: `Minimum rate 6 Mbps on ${r.name}`, intent: { kind: 'wifi-tuning', package: pkg, interfaces: [r.name], min_rate: 6 } },
    })
  }

  // ---- security, per SSID ----
  const ssids = [...new Set(rows.map((r) => r.ssid).filter(Boolean))]
  for (const s of ssids) {
    const g = rows.filter((r) => r.ssid === s)
    const known = g.filter((r) => r.auth)
    const pskOnly = known.length === g.length && known.every((r) => r.auth!.length && r.auth!.every((a) => PSK.includes(a)))
    const anyWpa3 = known.some((r) => r.auth!.includes('wpa3-psk'))
    // a legacy profile keeps a separate WPA3 key, maybe empty: offer WPA2/WPA3 there only when every profile has WPA3 on
    const sec = (pkg === 'wifi' ? anyWpa3 : known.length > 0 && known.every((r) => r.auth!.includes('wpa3-psk'))) ? 'wpa2-wpa3' : 'wpa2'
    const secLabel = sec === 'wpa2' ? 'WPA2' : 'WPA2/WPA3'
    const old = known.filter((r) => r.auth!.some((a) => a === 'wpa-psk' || a === 'wpa-eap'))
    if (old.length) add({
      id: `wpa1:${s}`, level: 'bad', title: `"${s}" still allows old WPA (TKIP)`,
      detail: `WPA (the first version) is broken and slows the whole network: Wi-Fi 4 and newer speeds need WPA2. Seen on ${names(old)}.${pskOnly ? ` The fix switches it to ${secLabel}.${REJOIN}` : ''}`,
      ...(pskOnly ? { fix: { label: `Use ${secLabel}`, title: `Drop old WPA on ${s}`, intent: { kind: 'wifi-network', package: pkg, interfaces: g.map((r) => r.name), security: sec } } } : {}),
    })
    const modes = new Set(known.map((r) => [...r.auth!].sort().join(',')))
    if (!old.length && pskOnly && modes.size > 1) add({
      id: `mixed:${s}`, level: 'warn', title: `"${s}" has different security on each band`,
      detail: `${g.map((r) => `${r.name}: ${r.auth!.join(' + ').replaceAll('-psk', '').toUpperCase()}`).join(', ')}. A device saves one network per name: when the security differs between bands, it may fail to join or switch. The fix sets ${secLabel} on every band.${REJOIN}`,
      fix: { label: `Use ${secLabel} everywhere`, title: `Same security on every band of ${s}`, intent: { kind: 'wifi-network', package: pkg, interfaces: g.map((r) => r.name), security: sec } },
    })
    const noPmf = known.filter((r) => r.auth!.includes('wpa3-psk') && r.pmf === 'disabled')
    if (noPmf.length) add({
      id: `pmf:${s}`, level: 'bad', title: `"${s}" has WPA3 on but protected management frames off`,
      detail: `WPA3 requires PMF (802.11w): with it off, WPA3 devices can't join or fall back to WPA2. "Allowed" turns it on for devices that support it and still lets older ones in. Seen on ${names(noPmf)}.${pkg === 'wireless' ? ' On this router PMF is set on the security profile, which other SSIDs may share.' : ''}${REJOIN}`,
      fix: { label: 'Allow PMF', title: `PMF allowed on ${s}`, intent: { kind: 'wifi-tuning', package: pkg, interfaces: noPmf.map((r) => r.name), pmf: 'allowed' } },
    })
    // a guest network or one behind the hotspot login is meant to be open
    const open = g.filter((r) => r.auth && r.auth.length === 0 && !r.isolated && !guestLike(r))
    if (open.length) add({
      id: `open:${s}`, level: 'warn', title: `"${s}" is open and clients can see each other`,
      detail: `Anyone in range can join "${s}" without a password, and then reach every other device on it. It isn't a guest network or behind the hotspot login. Turn on client isolation, or give it a password.`,
      fix: { label: 'Isolate clients', title: `Client isolation on ${s}`, intent: { kind: 'wifi-network', package: pkg, interfaces: open.map((r) => r.name), isolated: true } },
    })
    const wps = g.filter((r) => r.wps)
    if (wps.length) add({
      id: `wps:${s}`, level: 'warn', title: `WPS is on for "${s}"`,
      detail: `With WPS (Wi-Fi Protected Setup), a device joins after a button press instead of the password, and WPS has well-known weaknesses. Phones and laptops don't need it. Seen on ${names(wps)}.`,
      fix: { label: 'Turn WPS off', title: `WPS off on ${s}`, intent: { kind: 'wifi-tuning', package: pkg, interfaces: wps.map((r) => r.name), wps: false } },
    })
  }
  return out.sort((a, b) => LEVEL[a.level] - LEVEL[b.level])
}
