// Run from the repo root: node --test tests/wifiwatch.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { apLockOf, lockTargets, eapIfaces, enterpriseProblem, enterpriseIntent, radiusForWifi, moments, at, channelOf, channelChanges, parseTrusted, validIpv4, validSecret } from '../src/ui/src/lib/wifiwatch.ts'

const MAC = '02:00:00:AA:BB:01'

test('apLockOf reads the accept entry of the tik:aplock rule on both packages', () => {
  assert.equal(apLockOf({}, MAC), null)
  const legacy = { accessList: [
    { 'mac-address': MAC, interface: 'wlan2', authentication: true, forwarding: true, comment: `tik:aplock:${MAC}` },
    { 'mac-address': MAC, authentication: false, forwarding: false, comment: `tik:aplock:${MAC}` },
  ] }
  assert.equal(apLockOf(legacy, MAC.toLowerCase()), 'wlan2')
  const wifi = { accessListNew: [{ 'mac-address': MAC, action: 'reject', comment: `tik:aplock:${MAC}` }, { 'mac-address': MAC, interface: 'wifi1', action: 'accept', comment: `tik:aplock:${MAC}` }] }
  assert.equal(apLockOf(wifi, MAC), 'wifi1')
  assert.equal(apLockOf({ accessList: [{ interface: 'wlan1', comment: 'tik:aplock:02:00:00:AA:BB:02', authentication: true }] }, MAC), null)
})

test('lockTargets lists AP interfaces, virtual ones too, but not stations or disabled ones', () => {
  const raw = { wifi: [
    { name: 'wlan1', ssid: 'Example Home', band: '2ghz-b/g/n', mode: 'ap-bridge' },
    { name: 'wlan2', ssid: 'Example Home', band: '5ghz-a/n/ac', mode: 'station' },
    { name: 'guest', ssid: 'Example Guest', 'master-interface': 'wlan1' },
    { name: 'wlan3', ssid: 'x', disabled: true },
  ] }
  assert.deepEqual(lockTargets(raw).map((x) => x.name), ['wlan1', 'guest'])
  assert.deepEqual(lockTargets({ wifiNew: [{ name: 'wifi1', 'configuration.ssid': 'N', 'channel.band': '5ghz-ax' }] }), [{ name: 'wifi1', ssid: 'N', band: '5ghz-ax' }])
})

test('enterprise form: interfaces, RADIUS address, secret only when the router has no Wi-Fi RADIUS', () => {
  const raw = { radius: [{ address: '192.0.2.10', service: ['wireless', 'dot1x'] }, { address: '192.0.2.11', service: ['ppp'] }] }
  const f = { interfaces: ['wifi1'], radius: '192.0.2.10', secret: '', vlan: '' }
  assert.ok(radiusForWifi(raw, '192.0.2.10'))
  assert.ok(!radiusForWifi(raw, '192.0.2.11'))
  assert.equal(enterpriseProblem(raw, f), '')
  assert.match(enterpriseProblem(raw, { ...f, radius: '192.0.2.11' }), /secret/)
  assert.equal(enterpriseProblem(raw, { ...f, radius: '192.0.2.11', secret: 'shared secret 1' }), '')
  assert.match(enterpriseProblem(raw, { ...f, interfaces: [] }), /interface/)
  assert.match(enterpriseProblem(raw, { ...f, radius: '192.0.2.300' }), /IPv4/)
  assert.match(enterpriseProblem(raw, { ...f, vlan: '5000' }), /VLAN/)
  assert.match(enterpriseProblem(raw, { ...f, secret: 'short' }), /secret/)
  assert.deepEqual(enterpriseIntent({ ...f, vlan: '20' }), { kind: 'wifi-enterprise', interfaces: ['wifi1'], radius: '192.0.2.10', vlan: 20 })
  assert.deepEqual(enterpriseIntent({ ...f, secret: 'shared secret 1' }), { kind: 'wifi-enterprise', interfaces: ['wifi1'], radius: '192.0.2.10', secret: 'shared secret 1' })
  assert.ok(validIpv4('198.51.100.7') && !validIpv4('1.2.3') && !validIpv4('01.2.3.4.5'))
  assert.ok(validSecret('12345678') && !validSecret('1234567') && !validSecret('x'.repeat(65)) && !validSecret('tab\tinside!'))
})

test('eapIfaces finds interfaces on 802.1X on both packages', () => {
  assert.deepEqual(eapIfaces({ wifi: [{ name: 'wlan1', 'security-profile': 'tik-eap' }, { name: 'wlan2', 'security-profile': 'home', auth: ['wpa2-psk'] }] }), ['wlan1'])
  assert.deepEqual(eapIfaces({ wifi: [{ name: 'wifi1', auth: ['wpa2-eap', 'wpa3-eap'] }, { name: 'wifi2', auth: ['wpa3-psk'] }] }), ['wifi1'])
  assert.deepEqual(eapIfaces({}), [])
})

const h = { step: 600, radios: {
  wlan1: [{ t: 600, freq: 2412, width: 20, tx: 20, noise: -105, clients: 3 }, { t: 1200, freq: 2437, width: 20, clients: 4 }, { t: 4800, freq: 2437, width: 40 }],
  wlan2: [{ t: 1200, freq: 5180, width: 80, clients: 7 }],
} }

test('Time Machine: moments, values at a moment, gaps and channel changes', () => {
  assert.deepEqual(moments(h), [600, 1200, 4800])
  assert.deepEqual(moments(null), [])
  const a = at(h, 1300)
  assert.equal(a.wlan1?.freq, 2437)
  assert.equal(a.wlan2?.clients, 7)
  assert.equal(at(h, 600).wlan2, null, 'no sample yet')
  assert.equal(at(h, 4000).wlan1, null, 'a gap of more than two steps shows as no sample, not as stale values')
  assert.equal(channelOf(2412), 1)
  assert.equal(channelOf(5180), 36)
  assert.equal(channelOf(5955), 1)
  assert.equal(channelOf(undefined), undefined)
  assert.deepEqual(channelChanges(h.radios.wlan1), [{ t: 1200, from: '1/20 MHz', to: '6/20 MHz' }, { t: 4800, from: '6/20 MHz', to: '6/40 MHz' }])
})

test('parseTrusted normalises BSSIDs and returns the invalid ones', () => {
  assert.deepEqual(parseTrusted('02-00-00-00-77-01, 02:00:00:00:77:01\nnope'), { ok: ['02:00:00:00:77:01'], bad: ['NOPE'] })
  assert.deepEqual(parseTrusted(''), { ok: [], bad: [] })
})
