// Run from the repo root: node --test tests/ipv6.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ipv6Status, isGlobal6 } from '../src/ui/src/lib/ipv6.ts'

const base = { ipv6: { 'disable-ipv6': false } }

test('isGlobal6 tells global unicast from link-local, ULA and loopback', () => {
  assert.equal(isGlobal6('2001:db8:0:1::1/64'), true)
  assert.equal(isGlobal6('3fff:1::/32'), true)
  assert.equal(isGlobal6('fe80::1/64'), false)
  assert.equal(isGlobal6('fd00:0:0:1::1/64'), false)
  assert.equal(isGlobal6('::1/128'), false)
  assert.equal(isGlobal6(undefined), false)
})

test('no DHCPv6 client and no global address: not set up, with the steps', () => {
  const v = ipv6Status({ ...base, ipv6Dhcp: [], ipv6Addresses: [{ address: 'fe80::1/64', interface: 'bridge', dynamic: true }] })
  assert.equal(v.state, 'off')
  assert.equal(v.title, 'IPv6 is not set up')
  assert.match(v.detail, /Settings → Internet → IPv6/)
  // an older snapshot without the ipv6Dhcp key reads the same
  assert.equal(ipv6Status(base).state, 'off')
})

test('a client that got a prefix is on, and the prefix is read without its lifetime', () => {
  const v = ipv6Status({ ...base, ipv6Dhcp: [{ interface: 'ether1', status: 'bound', prefix: '2001:db8:0:100::/56, 1d2h', request: ['prefix'] }] })
  assert.equal(v.state, 'ok')
  assert.equal(v.prefix, '2001:db8:0:100::/56')
})

test('a client without a prefix: the ISP did not hand one out', () => {
  const v = ipv6Status({ ...base, ipv6Dhcp: [{ interface: 'ether1', status: 'searching...', request: ['address', 'prefix'] }] })
  assert.equal(v.state, 'no-prefix')
  assert.equal(v.title, 'The ISP did not hand out an IPv6 prefix')
  assert.match(v.detail, /"searching\.\.\."/)
  // a client that never asks for a prefix gets a different reason
  const a = ipv6Status({ ...base, ipv6Dhcp: [{ interface: 'ether1', status: 'bound', address: '2001:db8::5, 1d', request: ['address'] }] })
  assert.equal(a.state, 'no-prefix')
  assert.match(a.title, /does not ask for an IPv6 prefix/)
  // a disabled client is ignored
  assert.equal(ipv6Status({ ...base, ipv6Dhcp: [{ interface: 'ether1', disabled: true }] }).state, 'off')
})

test('a static global address counts as on', () => {
  const v = ipv6Status({ ...base, ipv6Dhcp: [], ipv6Addresses: [{ address: '2001:db8:0:1::1/64', interface: 'ether1' }] })
  assert.equal(v.state, 'ok')
})

test('IPv6 turned off or missing on the router', () => {
  assert.equal(ipv6Status({ ipv6: { 'disable-ipv6': true } }).state, 'disabled')
  assert.equal(ipv6Status({ ipv6: { 'disable-ipv6': 'yes' } }).state, 'disabled')
  assert.equal(ipv6Status({}).state, 'missing')
  assert.equal(ipv6Status({ ipv6: 'no such command prefix' }).state, 'missing')
  assert.equal(ipv6Status({ ...base, _errors: [{ key: 'ipv6', error: 'no such command' }] }).state, 'missing')
})
