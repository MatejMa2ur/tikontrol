// Run from the repo root: node --test tests/wifiplus.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { freeRadios, nightOptimise, sigRangeIntent, sigRangeOf, validSig, tuningIntent, tuningOf, tuningValid, validRekey, validTime, wifiWan } from '../src/ui/src/lib/wifiplus.ts'

// a made-up router on the wifi package
const raw = {
  wifiNew: [
    { name: 'wifi1', 'channel.band': '5ghz-ax', 'configuration.ssid': 'Test net', disabled: false },
    { name: 'wifi2', 'channel.band': '2ghz-ax', 'configuration.ssid': 'Test net', disabled: true },
    { name: 'wifi3', 'channel.band': '6ghz-ax', disabled: false },
    { name: 'wifi4', 'channel.band': '2ghz-n', disabled: true },
    { name: 'wifi5', 'master-interface': 'wifi4', 'configuration.ssid': 'Guest', disabled: false },
  ],
}

test('freeRadios: radios without an AP, and without a virtual AP riding on them', () => {
  assert.deepEqual(freeRadios(raw), [{ name: 'wifi2', band: '2ghz-ax' }, { name: 'wifi3', band: '6ghz-ax' }])
  assert.deepEqual(freeRadios({}), [])
})

test('wifiWan finds the tik:wifiwan interface and its DHCP client', () => {
  assert.equal(wifiWan(raw), undefined)
  const up = { wifiNew: raw.wifiNew.map((w) => (w.name === 'wifi3' ? { ...w, 'configuration.ssid': 'Neighbour hotspot', comment: 'tik:wifiwan' } : w)), wan: [{ interface: 'ether1', status: 'bound' }, { interface: 'wifi3', status: 'bound', address: '192.0.2.77/24' }] }
  assert.deepEqual(wifiWan(up), { interface: 'wifi3', ssid: 'Neighbour hotspot', status: 'bound', address: '192.0.2.77/24' })
  assert.ok(!freeRadios(up).some((r) => r.name === 'wifi3'), 'the uplink radio is not offered again')
  assert.deepEqual(wifiWan({ wan: [{ interface: 'wifi2', status: 'searching', comment: 'tik:wifiwan' }] }), { interface: 'wifi2', ssid: '', status: 'searching', address: '' })
})

test('nightOptimise reads the tik-chanopt scheduler', () => {
  assert.deepEqual(nightOptimise({}), { on: false, time: '03:30', disabled: false })
  assert.deepEqual(nightOptimise({ scheduler: [{ name: 'tik-chanopt', 'start-time': '02:15:00', disabled: false }] }), { on: true, time: '02:15', disabled: false })
  assert.deepEqual(nightOptimise({ scheduler: [{ name: 'tik-chanopt', 'start-time': 'startup', disabled: 'true' }] }), { on: true, time: '03:30', disabled: true })
})

test('validTime', () => {
  assert.ok(validTime('03:30'))
  assert.ok(validTime('23:59'))
  assert.ok(!validTime('24:00'))
  assert.ok(!validTime('3:30'))
  assert.ok(!validTime('03:60'))
})

test('wifi tuning reads the SSID and sends only what changed', () => {
  const legacy = {
    wifi: [{ name: 'wlan1', 'security-profile': 'home', 'multicast-helper': 'default', 'rate-set': 'configured', 'basic-rates-a/g': ['12Mbps'], 'supported-rates-b': [] }],
    secProfiles: [{ name: 'home', 'management-protection': 'allowed', 'group-key-update': '10m' }],
  }
  const t = tuningOf(legacy, true, 'wlan1')
  assert.deepEqual(t, { pmf: 'allowed', dtim: 1, rekey: '10m', mcast: false, minRate: 12 })
  assert.equal(tuningIntent('wireless', ['wlan1'], t, t), undefined)
  assert.deepEqual(tuningIntent('wireless', ['wlan1'], t, { ...t, mcast: true, minRate: 1, dtim: 5 }), { kind: 'wifi-tuning', package: 'wireless', interfaces: ['wlan1'], multicast_unicast: true, min_rate: 1 })
  assert.equal(tuningOf({ wifi: [{ name: 'wlan1', 'supported-rates-b': ['1Mbps'] }] }, true, 'wlan1').minRate, 1)
  const n = tuningOf({ wifiNew: [{ name: 'wifi1', 'configuration.dtim-period': '3', 'configuration.multicast-enhance': 'enabled' }] }, false, 'wifi1')
  assert.deepEqual(n, { pmf: 'allowed', dtim: 3, rekey: '1h', mcast: true, minRate: 1 })
  assert.deepEqual(tuningIntent('wifi', ['wifi1'], n, { ...n, pmf: 'required', dtim: 1, minRate: 6 }), { kind: 'wifi-tuning', package: 'wifi', interfaces: ['wifi1'], pmf: 'required', dtim: 1 })
  // rates only count with rate-set=configured
  assert.equal(tuningOf({ wifi: [{ name: 'wlan1', 'rate-set': 'default', 'basic-rates-a/g': ['12Mbps'], 'supported-rates-b': [] }] }, true, 'wlan1').minRate, 1)
  // an odd rekey from the router doesn't block other changes; a changed one must be valid
  const odd = { ...t, rekey: '00:05:00' }
  assert.ok(tuningValid(odd, { ...odd, pmf: 'required' }))
  assert.ok(!tuningValid(odd, { ...odd, rekey: '5' }))
  assert.ok(!tuningValid(t, { ...t, dtim: null as unknown as number }))
  assert.ok(validRekey('30s') && validRekey('1d') && validRekey('90m'))
  assert.ok(!validRekey('10s') && !validRekey('2d') && !validRekey('1w') && !validRekey('h') && !validRekey(''))
})

test('minimum signal: read from the tik:sigrange rule, intent only when it changes', () => {
  const raw = { accessList: [
    { interface: 'wlan2', 'signal-range': '-72..120', authentication: true, comment: 'tik:sigrange:wlan2' },
    { interface: 'wlan2', authentication: false, comment: 'tik:sigrange:wlan2' },
    { interface: 'wlan1', 'signal-range': '-60..120', comment: 'someone else' },
  ] }
  assert.equal(sigRangeOf(raw, 'wlan2'), -72)
  assert.equal(sigRangeOf(raw, 'wlan1'), null)
  assert.equal(sigRangeOf({ accessListNew: [{ 'signal-range': '-80..120', action: 'accept', comment: 'tik:sigrange:wifi1' }] }, 'wifi1'), -80)
  assert.equal(sigRangeOf({}, 'wlan1'), null)
  assert.deepEqual(sigRangeIntent('wireless', 'wlan2', -72, -75), { kind: 'wifi-signal-range', package: 'wireless', interface: 'wlan2', min: -75 })
  assert.deepEqual(sigRangeIntent('wifi', 'wifi1', -72, null), { kind: 'remove-wifi-signal-range', package: 'wifi', interface: 'wifi1' })
  assert.equal(sigRangeIntent('wifi', 'wifi1', -72, -72), undefined)
  assert.equal(sigRangeIntent('wifi', 'wifi1', null, -40), undefined)
  assert.ok(validSig(-90) && validSig(-50) && validSig(null) && !validSig(-91) && !validSig(-49) && !validSig(-70.5))
})
