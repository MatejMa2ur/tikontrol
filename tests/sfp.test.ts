// Run from the repo root: node --test tests/sfp.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { framesError, framesIntent, isSfp, num, sfpInfo } from '../src/ui/src/lib/sfp.ts'

test('isSfp matches cages and combo ports, not copper', () => {
  for (const n of ['sfp1', 'sfp-sfpplus1', 'sfp28-1', 'qsfp28-1-1', 'combo1', 'SFP2']) assert.ok(isSfp(n), n)
  for (const n of ['ether1', 'bridge', 'wlan1', '']) assert.ok(!isSfp(n), n)
  // by default-name: a renamed cage is still SFP, a copper port named "sfp-ish" is not
  assert.ok(isSfp('uplink', 'sfp-sfpplus1'))
  assert.ok(!isSfp('sfp-ish', 'ether2'))
  assert.ok(isSfp('sfp1', ''))
})

test('num reads values with or without units', () => {
  assert.equal(num('-7.5dBm'), -7.5)
  assert.equal(num('33C'), 33)
  assert.equal(num(1310), 1310)
  assert.equal(num('n/a'), undefined)
  assert.equal(num(null), undefined)
  assert.equal(num(Number.NaN), undefined)
})

test('sfpInfo reads a module and warns on weak rx power and heat', () => {
  const ok = sfpInfo({ name: 'sfp1', 'sfp-module-present': true, 'sfp-vendor-name': 'Example Optics', 'sfp-vendor-part-number': 1234, 'sfp-wavelength': '1310nm', 'sfp-temperature': 41, 'sfp-rx-power': '-6.2', 'sfp-tx-power': '-5.1' })!
  assert.equal(ok.present, true)
  assert.equal(ok.part, '1234')
  assert.equal(ok.wavelengthNm, 1310)
  assert.deepEqual(ok.warnings, [])
  const bad = sfpInfo({ 'sfp-module-present': 'true', 'sfp-rx-power': '-23.4', 'sfp-temperature': '74C' })!
  assert.equal(bad.warnings.length, 2)
  assert.match(bad.warnings[0], /-23.4 dBm/)
  assert.match(bad.warnings[1], /74 °C/)
  // exactly -20 dBm and 69 °C are still fine
  assert.deepEqual(sfpInfo({ 'sfp-module-present': true, 'sfp-rx-power': -20, 'sfp-temperature': 69 })!.warnings, [])
  // empty cage: no warnings about readings of nothing
  const empty = sfpInfo({ name: 'sfp2', 'sfp-module-present': false, 'sfp-rx-power': '-40' })!
  assert.equal(empty.present, false)
  assert.deepEqual(empty.warnings, [])
  // no sfp-module-present field (older RouterOS): a vendor name means a module
  assert.equal(sfpInfo({ 'sfp-vendor-name': 'Example' })!.present, true)
  assert.equal(sfpInfo({})!.present, false)
  assert.equal(sfpInfo(undefined), null)
})

test('framesIntent sends only changed, reported fields', () => {
  const was = { mtu: 1500, l2mtu: 1598, rx: 'off', tx: 'auto' }
  assert.equal(framesIntent('ether2', was, { mtu: 1500, l2mtu: 1598, rx: 'off', tx: 'auto' }), null)
  assert.deepEqual(framesIntent('ether2', was, { mtu: 9000, l2mtu: 9216, rx: 'off', tx: 'auto' }), { kind: 'set-port-frames', interface: 'ether2', l2mtu: 9216, mtu: 9000 })
  assert.deepEqual(framesIntent('ether2', was, { mtu: 1500, l2mtu: 1598, rx: 'on', tx: 'auto' }), { kind: 'set-port-frames', interface: 'ether2', rx_flow_control: 'on' })
  // flow control not reported by the router: never sent
  assert.equal(framesIntent('ether2', { mtu: 1500, l2mtu: 1598 }, { mtu: 1500, l2mtu: 1598, rx: 'on', tx: 'on' }), null)
})

test('framesError bounds MTU by L2 MTU and L2 MTU by max-l2mtu', () => {
  assert.equal(framesError({ mtu: 9000, l2mtu: 9216, rx: 'off', tx: 'off' }, 9216), '')
  assert.match(framesError({ mtu: 9000, l2mtu: 9217, rx: 'off', tx: 'off' }, 9216), /1280-9216/)
  assert.match(framesError({ mtu: 9300, l2mtu: 9216, rx: 'off', tx: 'off' }, 9216), /no larger/)
  assert.match(framesError({ mtu: 1000, l2mtu: 1598, rx: 'off', tx: 'off' }), /MTU must be/)
  assert.match(framesError({ mtu: 1500, l2mtu: 20000, rx: 'off', tx: 'off' }), /1280-16000/)
  assert.match(framesError({ mtu: 1500.5, l2mtu: 1598, rx: 'off', tx: 'off' }), /MTU must be/)
})
