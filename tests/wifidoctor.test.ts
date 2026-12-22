// Run from the repo root: node --test tests/wifidoctor.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { widthAt36, wifiDoctor } from '../src/ui/src/lib/wifidoctor.ts'
import { normalizeWifi } from '../src/ui/src/lib/hardware.ts'

// a made-up legacy router with every mistake WiFi Doctor knows
const legacy = {
  wifi: [
    { name: 'wlan1', ssid: 'Test net', band: '2ghz-b/g/n', frequency: 'auto', 'channel-width': '20/40mhz-XX', 'security-profile': 'home', 'default-forwarding': true, 'rate-set': 'default', disabled: false },
    { name: 'wlan2', ssid: 'Test net', band: '5ghz-a/n/ac', frequency: 5500, 'channel-width': '20/40/80/160mhz-XXXXXXXX', 'security-profile': 'strong', 'default-forwarding': true, disabled: false },
    { name: 'wlan3', ssid: 'Cafe', 'master-interface': 'wlan1', 'security-profile': 'open', 'default-forwarding': true, disabled: false },
    { name: 'wlan4', ssid: 'Off', band: '2ghz-b/g/n', 'security-profile': 'open', disabled: true },
  ],
  radios: [{ channel: '2442/20-Ce/gn(17dBm)' }, { channel: '5500/20-Ceee/ac/DP(23dBm)' }, {}, {}],
  secProfiles: [
    { name: 'home', mode: 'dynamic-keys', 'authentication-types': ['wpa2-psk'], 'management-protection': 'disabled' },
    { name: 'strong', mode: 'dynamic-keys', 'authentication-types': ['wpa2-psk', 'wpa3-psk'], 'management-protection': 'disabled' },
    { name: 'open', mode: 'none', 'authentication-types': [] },
  ],
}

const byId = (f: ReturnType<typeof wifiDoctor>) => Object.fromEntries(f.map((x) => [x.id.split(':')[0], x]))

test('legacy: every check fires with the exact fix intent', () => {
  const f = wifiDoctor(legacy)
  const g = byId(f)
  assert.deepEqual(Object.keys(g).sort(), ['dfs', 'minrate', 'mixed', 'open', 'overlap24', 'pmf', 'width24'])
  assert.deepEqual(g.width24.fix!.intent, { kind: 'wifi-radio', package: 'wireless', interface: 'wlan1', width: '20mhz' })
  // monitor says 2442 = channel 7: closest clean one is 6
  assert.deepEqual(g.overlap24.fix!.intent, { kind: 'wifi-radio', package: 'wireless', interface: 'wlan1', frequency: '2437', width: '20mhz' })
  assert.match(g.overlap24.detail, /picks its channel automatically/) // wlan1 is on auto
  assert.equal(g.dfs.level, 'info') // the SSID is also on 2.4 GHz
  assert.deepEqual(g.dfs.fix!.intent, { kind: 'wifi-radio', package: 'wireless', interface: 'wlan2', frequency: '5180', width: '20/40/80mhz-Ceee' })
  assert.doesNotMatch(g.dfs.detail, /picks its channel automatically/) // wlan2 was already fixed
  assert.deepEqual(g.minrate.fix!.intent, { kind: 'wifi-tuning', package: 'wireless', interfaces: ['wlan1'], min_rate: 6 })
  assert.deepEqual(g.mixed.fix!.intent, { kind: 'wifi-network', package: 'wireless', interfaces: ['wlan1', 'wlan2'], security: 'wpa2' })
  assert.match(g.mixed.detail, /Every client on this SSID disconnects/)
  assert.match(g.pmf.detail, /Every client on this SSID disconnects/)
  assert.deepEqual(g.pmf.fix!.intent, { kind: 'wifi-tuning', package: 'wireless', interfaces: ['wlan2'], pmf: 'allowed' })
  assert.deepEqual(g.open.fix!.intent, { kind: 'wifi-network', package: 'wireless', interfaces: ['wlan3'], isolated: true })
  // worst first; disabled wlan4 is ignored; every finding links to the Wi-Fi settings
  assert.equal(f[0].level, 'bad')
  assert.ok(f.every((x) => x.href === '#/settings/wifi' && !x.title.includes('wlan4')))
  // normalised input (as data.ts passes it) gives the same answer
  assert.deepEqual(wifiDoctor(normalizeWifi(legacy)), f)
})

test('a clean config has no findings', () => {
  const clean = {
    wifi: [
      { name: 'wlan1', ssid: 'Test net', band: '2ghz-g/n', frequency: 2412, 'channel-width': '20mhz', 'security-profile': 'p', 'rate-set': 'default', disabled: false },
      { name: 'wlan2', ssid: 'Test net', band: '5ghz-a/n/ac', frequency: 'auto', 'channel-width': '20/40/80mhz-XXXX', 'security-profile': 'p', disabled: false },
      { name: 'wlan3', ssid: 'Guest', 'master-interface': 'wlan1', 'security-profile': 'none', 'default-forwarding': false, disabled: false },
    ],
    radios: [{ channel: '2412/20/gn' }, { channel: '5180/20-Ceee/ac' }],
    secProfiles: [{ name: 'p', mode: 'dynamic-keys', 'authentication-types': ['wpa2-psk', 'wpa3-psk'], 'management-protection': 'allowed' }, { name: 'none', mode: 'none' }],
  }
  assert.deepEqual(wifiDoctor(clean), [])
  assert.deepEqual(wifiDoctor({}), [])
  assert.deepEqual(wifiDoctor({ wifi: 'no such command' }), [])
})

test('wifi package: DFS without fallback, old WPA, channel clash, no fix for EAP', () => {
  const raw = {
    wifiNew: [
      { name: 'wifi1', 'channel.band': '5ghz-ax', 'channel.frequency': '5260', 'channel.width': '20/40/80mhz', 'configuration.ssid': 'Five only', 'security.authentication-types': ['wpa-psk', 'wpa2-psk'], disabled: false },
      { name: 'wifi2', 'channel.band': '2ghz-ax', 'channel.frequency': '2412', 'channel.width': '20mhz', 'configuration.ssid': 'Work', 'security.authentication-types': ['wpa-eap', 'wpa2-eap'], disabled: false },
      { name: 'wifi3', 'channel.band': '2ghz-ax', 'channel.frequency': '2422', 'channel.width': '20mhz', 'configuration.ssid': 'Other', disabled: false },
      { name: 'wifi4', 'channel.band': '2ghz-ax', 'configuration.ssid': 'Uplink', comment: 'tik:wifiwan', disabled: false },
    ],
  }
  const g = byId(wifiDoctor(raw))
  assert.equal(g.dfs.level, 'warn')
  assert.deepEqual(g.dfs.fix!.intent, { kind: 'wifi-radio', package: 'wifi', interface: 'wifi1', frequency: '5180', width: '20/40/80mhz' })
  const wpa1 = wifiDoctor(raw).filter((x) => x.id.startsWith('wpa1:'))
  assert.deepEqual(wpa1.map((x) => [x.id, x.fix?.intent]), [
    ['wpa1:Five only', { kind: 'wifi-network', package: 'wifi', interfaces: ['wifi1'], security: 'wpa2' }],
    ['wpa1:Work', undefined],
  ])
  assert.equal(g.clash24.title, 'wifi2 and wifi3 share 2.4 GHz airtime')
  assert.ok(!g.minrate, 'no minimum-rate check on the wifi package')
  assert.ok(!wifiDoctor(raw).some((x) => x.title.includes('wifi4')), 'the Wi-Fi uplink is not an access point')
  // a list of frequencies is not a fixed channel
  assert.ok(!byId(wifiDoctor({ wifiNew: [{ ...raw.wifiNew[0], 'channel.frequency': '5180,5260', 'security.authentication-types': ['wpa2-psk'] }] })).dfs)
})

test('channel 36 fix: a width valid there for each package', () => {
  for (const [w, want] of [['20/40/80/160mhz-XXXXXXXX', '20/40/80mhz-Ceee'], ['20/40/80mhz-eeCe', '20/40/80mhz-Ceee'], ['20/40/80mhz-XXXX', '20/40/80mhz-Ceee'], ['20/40mhz-eC', '20/40mhz-Ce'], ['20/40mhz-XX', '20/40mhz-Ce'], ['20mhz', '20mhz'], ['', undefined]] as const) assert.equal(widthAt36('wireless', w), want, w)
  for (const [w, want] of [['20/40/80/160mhz', '20/40/80mhz'], ['20/40/80+80mhz', '20/40/80mhz'], ['20/40/80mhz', '20/40/80mhz'], ['20/40mhz', '20/40mhz'], ['20/40mhz-eC', '20/40mhz'], ['20mhz', '20mhz']] as const) assert.equal(widthAt36('wifi', w), want, w)
})

test('legacy: WPA2/WPA3 only when every profile has WPA3; a virtual AP on another DFS radio is no fallback', () => {
  const raw = {
    wifi: [
      { name: 'wlan1', ssid: 'Net', band: '5ghz-a/n/ac', frequency: 5260, 'channel-width': '20mhz', 'security-profile': 'a', disabled: false },
      { name: 'wlan2', ssid: 'Other', band: '5ghz-a/n/ac', frequency: 5500, 'channel-width': '20/40mhz-XX', 'security-profile': 'b', disabled: false },
      { name: 'wlan3', ssid: 'Net', 'master-interface': 'wlan2', 'security-profile': 'b', disabled: false },
    ],
    secProfiles: [
      { name: 'a', mode: 'dynamic-keys', 'authentication-types': ['wpa-psk', 'wpa2-psk', 'wpa3-psk'], 'management-protection': 'allowed' },
      { name: 'b', mode: 'dynamic-keys', 'authentication-types': ['wpa2-psk', 'wpa3-psk'], 'management-protection': 'allowed' },
    ],
  }
  const f = wifiDoctor(raw)
  const dfs1 = f.find((x) => x.id === 'dfs:wlan1')!
  assert.equal(dfs1.level, 'warn', 'wlan3 rides on wlan2, which is DFS too')
  assert.deepEqual(dfs1.fix!.intent, { kind: 'wifi-radio', package: 'wireless', interface: 'wlan1', frequency: '5180', width: '20mhz' })
  assert.deepEqual(f.find((x) => x.id === 'dfs:wlan2')!.fix!.intent, { kind: 'wifi-radio', package: 'wireless', interface: 'wlan2', frequency: '5180', width: '20/40mhz-Ce' })
  const wpa1 = f.find((x) => x.id === 'wpa1:Net')!
  assert.deepEqual(wpa1.fix!.intent, { kind: 'wifi-network', package: 'wireless', interfaces: ['wlan1', 'wlan3'], security: 'wpa2-wpa3' })
  assert.match(wpa1.detail, /Every client on this SSID disconnects/)
})

test('WPS on: one finding per SSID with a wifi-tuning fix, on both packages', () => {
  const legacyWps = {
    wifi: [
      { name: 'wlan1', ssid: 'Net', band: '2ghz-g/n', frequency: 2412, 'channel-width': '20mhz', 'security-profile': 'p', 'wps-mode': 'push-button', disabled: false },
      { name: 'wlan2', ssid: 'Net', band: '5ghz-a/n/ac', frequency: 5180, 'channel-width': '20/40/80mhz-Ceee', 'security-profile': 'p', 'wps-mode': 'push-button-virtual-only', disabled: false },
      { name: 'wlan3', ssid: 'Other', 'master-interface': 'wlan1', 'security-profile': 'p', 'wps-mode': 'disabled', disabled: false },
    ],
    secProfiles: [{ name: 'p', mode: 'dynamic-keys', 'authentication-types': ['wpa2-psk'] }],
  }
  const f = wifiDoctor(legacyWps)
  assert.deepEqual(f.map((x) => x.id), ['wps:Net'])
  assert.deepEqual(f[0].fix!.intent, { kind: 'wifi-tuning', package: 'wireless', interfaces: ['wlan1', 'wlan2'], wps: false })
  const g = wifiDoctor({ wifiNew: [{ name: 'wifi1', 'channel.band': '5ghz-ax', 'channel.frequency': '5180', 'configuration.ssid': 'N', 'security.authentication-types': ['wpa2-psk'], 'security.wps': 'push-button', disabled: false }, { name: 'wifi2', 'channel.band': '2ghz-ax', 'configuration.ssid': 'M', 'security.authentication-types': ['wpa2-psk'], 'security.wps': 'disable', disabled: false }] })
  assert.deepEqual(g.map((x) => [x.id, x.fix?.intent]), [['wps:N', { kind: 'wifi-tuning', package: 'wifi', interfaces: ['wifi1'], wps: false }]])
})

test('an open SSID behind the hotspot login or made as a guest network is not flagged', () => {
  const base = (extra: object, wlan: object) => ({
    wifi: [{ name: 'wlan1', ssid: 'Free', band: '2ghz-g/n', frequency: 2412, 'channel-width': '20mhz', 'security-profile': 'open', 'default-forwarding': true, disabled: false, ...wlan }],
    secProfiles: [{ name: 'open', mode: 'none' }],
    ...extra,
  })
  assert.deepEqual(wifiDoctor(base({}, {})).map((x) => x.id), ['open:Free'])
  assert.deepEqual(wifiDoctor(base({ hotspot: [{ name: 'hs', interface: 'wlan1', disabled: false }] }, {})), [])
  // the hotspot on the bridge the SSID is a port of
  assert.deepEqual(wifiDoctor(base({ hotspot: [{ name: 'hs', interface: 'br-guest' }], bridgePorts: [{ interface: 'wlan1', bridge: 'br-guest' }] }, {})), [])
  // a disabled hotspot doesn't count
  assert.deepEqual(wifiDoctor(base({ hotspot: [{ name: 'hs', interface: 'wlan1', disabled: true }] }, {})).map((x) => x.id), ['open:Free'])
  assert.deepEqual(wifiDoctor(base({}, { comment: 'tik:guest:free:wlan1' })), [])
})

test('wifi package: a missing security.wps is read as on (the default is push-button)', () => {
  const f = wifiDoctor({ wifiNew: [{ name: 'wifi1', 'channel.band': '5ghz-ax', 'channel.frequency': '5180', 'configuration.ssid': 'N', 'security.authentication-types': ['wpa2-psk'], disabled: false }] })
  assert.deepEqual(f.map((x) => [x.id, x.fix?.intent]), [['wps:N', { kind: 'wifi-tuning', package: 'wifi', interfaces: ['wifi1'], wps: false }]])
  // legacy wireless: a missing wps-mode is not a finding
  assert.deepEqual(wifiDoctor({ wifi: [{ name: 'wlan1', ssid: 'N', band: '5ghz-a/n/ac', frequency: 5180, 'channel-width': '20/40/80mhz-Ceee', 'security-profile': 'p', disabled: false }], secProfiles: [{ name: 'p', mode: 'dynamic-keys', 'authentication-types': ['wpa2-psk'] }] }), [])
})

test('minimum rate: no fix while a connected device uses an 802.11b rate, also through a virtual AP', () => {
  const wifi = [
    { name: 'wlan1', ssid: 'Home', band: '2ghz-b/g/n', 'rate-set': 'default', 'channel-width': '20mhz', mode: 'ap-bridge' },
    { name: 'wlan-iot', ssid: 'IoT', 'master-interface': 'wlan1', mode: 'ap-bridge' },
  ]
  const min = (stations: any[]) => byId(wifiDoctor({ wifi, stations })).minrate
  assert.ok(min([{ interface: 'wlan1', 'tx-rate': '130Mbps-20MHz/2S', 'rx-rate': '11Mbps-20MHz/1S' }]).fix)
  assert.ok(min([{ interface: 'wlan2', 'tx-rate': '2Mbps' }]).fix, 'a device on another radio does not count')
  const g = min([{ interface: 'wlan-iot', 'tx-rate': '2Mbps' }, { interface: 'wlan1', 'rx-rate': '5.5Mbps' }, { interface: 'wlan1', 'tx-rate': '54Mbps' }])
  assert.equal(g.fix, undefined)
  assert.match(g.detail, /2 connected devices are using them/)
  assert.equal(byId(wifiDoctor({ wifi, _errors: [{ key: 'stations' }] })).minrate, undefined, 'clients could not be read')
})

test('a narrow 5 GHz channel is a hint with an 80 MHz fix, only on radios that can do it', () => {
  const at = (w: any) => byId(wifiDoctor({ wifi: [{ name: 'wlan2', ssid: 'Home', mode: 'ap-bridge', frequency: '5180', ...w }] })).narrow5
  const f = at({ band: '5ghz-a/n/ac', 'channel-width': '20/40mhz-XX' })
  assert.equal(f.level, 'info')
  assert.deepEqual(f.fix!.intent, { kind: 'wifi-radio', package: 'wireless', interface: 'wlan2', frequency: '5180', width: '20/40/80mhz-Ceee' })
  assert.equal(at({ band: '5ghz-a/n/ac', 'channel-width': '20/40/80mhz-XXXX' }), undefined)
  assert.equal(at({ band: '5ghz-a/n', 'channel-width': '20mhz' }), undefined)
  const n = byId(wifiDoctor({ wifiNew: [{ name: 'wifi1', 'configuration.ssid': 'Home', 'configuration.mode': 'ap', 'channel.band': '5ghz-ax', 'channel.width': '20/40mhz' }] })).narrow5
  assert.deepEqual(n.fix!.intent, { kind: 'wifi-radio', package: 'wifi', interface: 'wifi1', width: '20/40/80mhz' })
})
