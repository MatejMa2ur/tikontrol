// Run from the repo root: node --test tests/selfclient.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { mergeSelf, SELF_NAME } from '../src/ui/src/lib/selfclient.ts'

const c = (mac: string, ip: string, more: object = {}) => ({ mac, ip, name: `Device ${mac.slice(-5)}`, online: true, kind: 'unknown', ...more })

test('the container and an old fixed lease on the same address become one entry', () => {
  const clients = [
    c('02:00:00:00:00:01', '192.0.2.20'),
    c('02:00:00:00:00:AA', '192.0.2.5', { online: false, port: undefined }),
    c('02:00:00:00:00:BB', '192.0.2.5', { port: 'veth1' }),
  ]
  const offline = [{ mac: '02:00:00:00:00:CC', ip: '192.0.2.5', seen: 'never' }, { mac: '02:00:00:00:00:02', ip: '192.0.2.21', seen: '1d' }]
  const r = mergeSelf(clients, offline, '192.0.2.5')
  assert.equal(r.clients.length, 2)
  const me = r.clients.find((x) => x.self)!
  assert.deepEqual([me.mac, me.name, me.kind, me.port], ['02:00:00:00:00:BB', SELF_NAME, 'server', 'veth1'], 'the container on its veth port wins')
  assert.deepEqual(me.aliases, ['02:00:00:00:00:AA', '02:00:00:00:00:CC'])
  assert.deepEqual(r.offline.map((o) => o.mac), ['02:00:00:00:00:02'])
  assert.equal(r.clients[0].name, 'Device 00:01', 'other clients unchanged')
})

test('the container alone: renamed, no aliases', () => {
  const r = mergeSelf([c('02:00:00:00:00:BB', '192.0.2.5', { port: 'veth1' })], [], '192.0.2.5')
  assert.equal(r.clients[0].name, SELF_NAME)
  assert.equal(r.clients[0].aliases, undefined)
})

test('tikontrol on a device of its own (no veth entry): that device keeps its name, nothing merged', () => {
  const clients = [c('02:00:00:00:00:BB', '192.0.2.5', { port: 'ether3', name: 'Pi in the cupboard' }), c('02:00:00:00:00:AA', '192.0.2.5', { online: false })]
  const offline = [{ mac: '02:00:00:00:00:CC', ip: '192.0.2.5', seen: 'never' }]
  const r = mergeSelf(clients, offline, '192.0.2.5')
  assert.equal(r.clients, clients)
  assert.equal(r.offline, offline)
  assert.equal(r.clients[0].name, 'Pi in the cupboard')
})

test('nothing changes without an address, a match, or with only an old lease (tikontrol behind NAT)', () => {
  const clients = [c('02:00:00:00:00:01', '192.0.2.20')]
  const offline = [{ mac: '02:00:00:00:00:CC', ip: '192.0.2.5', seen: 'never' }]
  for (const self of [null, undefined, '', '198.51.100.7', '192.0.2.5']) {
    const r = mergeSelf(clients, offline, self)
    assert.equal(r.clients, clients, String(self))
    assert.equal(r.offline, offline, String(self))
  }
})
