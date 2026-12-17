// Run from the repo root: node --test tests/nat.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { cidr, natRows, removeOf, loopbackCandidates, sourceNat, oneToOne, natPreview } from '../src/ui/src/lib/nat.ts'

test('cidr normalises to the network and rejects junk', () => {
  assert.equal(cidr('10.0.30.7/24'), '10.0.30.0/24')
  assert.equal(cidr(' 192.0.2.9 '), '192.0.2.9/32')
  assert.equal(cidr('203.0.113.77/29'), '203.0.113.72/29')
  for (const bad of ['10.0.0.256/24', '10.0.0.0/33', 'nas.lan', '10.0.0.0/24/1', '']) assert.equal(cidr(bad), undefined, bad)
})

test('only tikontrol NAT rules can be removed, pairs by either half', () => {
  assert.deepEqual(removeOf('tik:snat:10.0.30.0/24'), { kind: 'remove-nat', comment: 'tik:snat:10.0.30.0/24' })
  assert.ok(removeOf('tik:nat1:203.0.113.10/32:in'))
  assert.ok(removeOf('tik:hairpin:tcp:8443:out'))
  for (const c of ['defconf: masquerade', 'tik:pf:tcp:8443', 'tik:snat:x"]; /system reboot', 'tik:hairpin:tcp:8443']) assert.equal(removeOf(c), undefined, c)
})

test('rows describe the match and keep untrusted comments as plain text', () => {
  const [a, b] = natRows([
    { chain: 'srcnat', action: 'masquerade', 'out-interface-list': 'WAN', comment: '<b>defconf</b>' },
    { chain: 'dstnat', action: 'dst-nat', 'dst-address-type': 'local', protocol: 'tcp', 'dst-port': '8443', 'in-interface-list': 'LAN', 'to-addresses': '192.168.88.20', 'to-ports': '443', comment: 'tik:hairpin:tcp:8443:in', disabled: 'true' },
  ])
  assert.equal(a.match, 'out WAN')
  assert.equal(a.label, '<b>defconf</b>')
  assert.equal(a.remove, undefined)
  assert.equal(b.match, 'to the router · tcp 8443 · in LAN')
  assert.equal(b.to, '192.168.88.20:443')
  assert.equal(b.ours, 'hairpin')
  assert.equal(b.disabled, true)
})

test('loopback is offered once per tikontrol port forward', () => {
  const nat = [
    { comment: 'tik:pf:tcp:8443', 'to-addresses': '192.168.88.20' },
    { comment: 'tik:pf:udp:51000', 'to-addresses': '192.168.88.21' },
    { comment: 'tik:hairpin:tcp:8443:in' },
    { comment: 'someone else' },
    { comment: 'tik:hairpin:tcp:8443:out' },
  ]
  assert.deepEqual(loopbackCandidates(nat), [['udp', 51000, '192.168.88.21', '51000']])
  // a stale half pair doesn't hide the forward
  assert.deepEqual(loopbackCandidates(nat.slice(0, 1).concat([{ comment: 'tik:hairpin:tcp:8443:in' }])).length, 1)
})

test('forms become intents or a reason', () => {
  assert.deepEqual(sourceNat('10.0.30.9/24', 'WAN', ''), { kind: 'source-nat', src: '10.0.30.0/24', out_list: 'WAN', to_address: '' })
  assert.equal(typeof sourceNat('0.0.0.0/0', 'WAN', ''), 'string')
  assert.equal(typeof sourceNat('10.0.30.0/24', 'WAN x', ''), 'string')
  assert.equal(typeof sourceNat('10.0.30.0/24', 'WAN', 'router'), 'string')
  assert.deepEqual(oneToOne('203.0.113.10', '192.168.88.30'), { kind: 'one-to-one-nat', external: '203.0.113.10/32', internal: '192.168.88.30/32', out_list: 'WAN' })
  assert.equal(typeof oneToOne('203.0.113.8/29', '192.168.88.0/28'), 'string')
})

test('previews match what the server adds', () => {
  const i = sourceNat('10.0.30.0/24', 'WAN', '198.51.100.2')
  assert.notEqual(typeof i, 'string')
  assert.deepEqual(natPreview(i as any), ['/ip/firewall/nat/add chain=srcnat src-address=10.0.30.0/24 out-interface-list=WAN action=src-nat to-addresses=198.51.100.2 place-before=… comment=tik:snat:10.0.30.0/24'])
  const h = natPreview({ kind: 'hairpin-nat', protocol: 'tcp', port: 8443 }, ['tcp', 8443, '192.168.88.20', '443'])
  assert.match(h[0], /dst-port=8443 action=dst-nat to-addresses=192\.168\.88\.20 to-ports=443 /)
  assert.match(h[1], /dst-address=192\.168\.88\.20 protocol=tcp dst-port=443 action=masquerade /)
})
