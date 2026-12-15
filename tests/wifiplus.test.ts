// Run from the repo root: node --test tests/wifiplus.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { freeRadios, nightOptimise, validTime, wifiWan } from '../src/ui/src/lib/wifiplus.ts'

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
