// Run from the repo root: node --test tests/meshlink.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { apRows, apSsids, generatePassphrase, isUplink, linkQuality, meshUplink, remoteScript, validUplinkPass, validUplinkSsid } from '../src/ui/src/lib/meshlink.ts'
import { normalizeWifi } from '../src/ui/src/lib/hardware.ts'

const PASS = 'Ab3dEf6hIj9kLm2nOp5qRs8t'

test('generated passphrases are 24 letters and digits, without bias from bytes 248-255', () => {
  for (let i = 0; i < 50; i++) assert.ok(validUplinkPass(generatePassphrase()))
  assert.notEqual(generatePassphrase(), generatePassphrase())
  // bytes 248-255 are skipped, 0 is 'A', 61 is '9'
  let calls = 0
  const fake = (n: number) => { calls++; return new Uint8Array(n).fill(calls === 1 ? 255 : 61) }
  assert.equal(generatePassphrase(fake), '9'.repeat(24))
  assert.equal(calls, 2)
})

test('remote script for both packages, only from valid values', () => {
  const legacy = remoteScript('tik-uplink', PASS, { pkg: 'wireless', radio: 'wlan2', bridge: 'bridge' })!
  assert.match(legacy, /^# tikontrol: wireless uplink\. Run this on the OTHER MikroTik/)
  assert.ok(legacy.includes(`/interface wireless security-profiles add name=tik-mesh mode=dynamic-keys authentication-types=wpa2-psk wpa2-pre-shared-key="${PASS}" comment=tik:mesh`))
  assert.ok(legacy.includes('/interface wireless set [find name="wlan2"] mode=station-bridge ssid="tik-uplink" security-profile=tik-mesh disabled=no'))
  // re-runnable: the old profile goes first, the bridge port is only added once
  assert.ok(legacy.indexOf('security-profiles remove [find name="tik-mesh"]') < legacy.indexOf('security-profiles add name=tik-mesh'))
  assert.ok(legacy.includes(':if ([:len [/interface bridge port find interface="wlan2"]] = 0) do={ /interface bridge port add bridge="bridge" interface="wlan2" comment=tik:mesh }'))
  const wifi = remoteScript('up.5', PASS, { pkg: 'wifi', radio: 'wifi1', bridge: 'br-lan' })!
  assert.ok(wifi.includes(`/interface wifi set [find name="wifi1"] configuration.mode=station-bridge configuration.ssid="up.5" security.authentication-types=wpa2-psk,wpa3-psk security.passphrase="${PASS}" datapath.bridge="br-lan" disabled=no`))
  // anything that could break out of a quoted value or start a new command is refused
  for (const bad of ['a"b', 'a b', 'a;b', 'x$y', 'a\nb', '', 'a'.repeat(33), '[find]']) {
    assert.equal(remoteScript(bad, PASS, { pkg: 'wifi', radio: 'wifi1', bridge: 'bridge' }), undefined, bad)
    assert.equal(remoteScript('up', PASS, { pkg: 'wifi', radio: bad, bridge: 'bridge' }), undefined, bad)
    assert.equal(remoteScript('up', PASS, { pkg: 'wifi', radio: 'wifi1', bridge: bad }), undefined, bad)
  }
  assert.equal(remoteScript('up', 'short', { pkg: 'wifi', radio: 'wifi1', bridge: 'bridge' }), undefined)
  assert.equal(remoteScript('up', PASS + '"', { pkg: 'wifi', radio: 'wifi1', bridge: 'bridge' }), undefined)
  assert.ok(validUplinkSsid('tik-uplink') && !validUplinkSsid('Home net'))
})

test('the uplink and the access points on it, from either package', () => {
  const legacy = {
    wifi: [
      { name: 'wlan2', ssid: 'Home', band: '5ghz-a/n/ac' },
      { name: 'tik-mesh', ssid: 'tik-uplink', 'master-interface': 'wlan2', comment: 'tik:mesh' },
    ],
    stations: [
      { interface: 'tik-mesh', 'mac-address': '02:00:00:00:00:0A', 'signal-strength': '-63@6Mbps', 'tx-rate': '585Mbps-80MHz/2S', uptime: '1h2m' },
      { interface: 'wlan2', 'mac-address': '02:00:00:00:00:0B', 'signal-strength': '-50' },
    ],
  }
  assert.deepEqual(meshUplink(normalizeWifi(legacy)), { iface: 'tik-mesh', radio: 'wlan2', ssid: 'tik-uplink', peers: [{ mac: '02:00:00:00:00:0A', signal: -63, rate: '585Mbps-80MHz/2S', uptime: '1h2m' }] })
  const wifi = {
    wifiNew: [{ name: 'tik-mesh', 'configuration.ssid': 'up', 'master-interface': 'wifi1', comment: 'tik:mesh' }],
    stationsNew: [{ interface: 'tik-mesh', 'mac-address': '02:00:00:00:00:0C', signal: -71, 'tx-rate': '144.4Mbps' }],
  }
  const u = meshUplink(normalizeWifi(wifi))!
  assert.equal(u.peers[0].signal, -71)
  assert.equal(linkQuality(u.peers[0].signal), 'weak')
  assert.equal(linkQuality(-55), 'good')
  assert.equal(linkQuality(undefined), 'unknown')
  assert.equal(meshUplink(normalizeWifi({ wifi: [{ name: 'wlan1' }] })), undefined)
  assert.equal(meshUplink({}), undefined)
})

test('the uplink is kept out of the SSID list, the editor and the Enterprise picker', () => {
  const rows = [{ name: 'wlan1', ssid: 'Home' }, { name: 'tik-mesh', ssid: 'tik-uplink', comment: 'tik:mesh' }, { name: 'wlan3', ssid: 'Cafe', comment: 'tik:guest:cafe:wlan1' }]
  assert.deepEqual(apRows(rows).map((w) => w.name), ['wlan1', 'wlan3'])
  assert.ok(isUplink(rows[1]) && !isUplink(rows[2]))
  assert.deepEqual(apSsids([{ ssid: 'Home' }, { ssid: 'tik-uplink' }, { ssid: 'Cafe' }], rows).map((s) => s.ssid), ['Home', 'Cafe'])
  assert.deepEqual(apRows(undefined), [])
})
