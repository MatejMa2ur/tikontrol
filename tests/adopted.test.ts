// Run from the repo root: node --test tests/adopted.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { cleanAdopted, describe, extraClients, placeOf } from '../src/ui/src/lib/adopted.ts'

// made-up devices and clients (RFC 5737 addresses, locally administered MACs)
const raw = {
  devices: [
    { id: 's1', name: 'Switch', identity: 'sw', board: 'RB750', model: null, version: '7.18', gatewayPort: 'ether3', gatewayMac: '02:00:00:00:0a:01', uplinkPort: 'ether1', ports: [{ name: 'ether2', 'default-name': 'ether2', running: true }, { bad: 1 }], clients: 2, error: null },
    { id: '', name: 'no id' },
    { id: 'x', name: 'Down', error: 'timeout', clients: -1 },
  ],
  clients: [
    { mac: '02:00:00:00:00:01', device: 's1', deviceName: 'ignored', port: 'ether2', ip: '192.0.2.50', name: 'laptop' },
    { mac: '02:00:00:00:00:02', device: 's1', port: 'ether2', ip: '192.0.2.999', name: '' },
    { mac: 'not-a-mac', device: 's1', port: 'ether2' },
    { mac: '02:00:00:00:00:03', device: 'gone', port: 'ether2' },
    { mac: '02:00:00:00:00:04', device: 's1' },
  ],
}

test('cleanAdopted keeps well-formed devices and clients of listed devices only', () => {
  const a = cleanAdopted(raw)
  assert.deepEqual(a.devices.map((d) => d.id), ['s1', 'x'])
  assert.deepEqual(a.devices[0].ports, [{ name: 'ether2', 'default-name': 'ether2', running: true }])
  assert.equal(a.devices[0].gatewayMac, '02:00:00:00:0A:01')
  assert.equal(a.devices[1].gatewayMac, null)
  assert.equal(a.devices[1].clients, 0)
  assert.equal(a.devices[1].error, 'timeout')
  assert.deepEqual(a.clients, [
    { mac: '02:00:00:00:00:01', device: 's1', deviceName: 'Switch', port: 'ether2', ip: '192.0.2.50', name: 'laptop' },
    { mac: '02:00:00:00:00:02', device: 's1', deviceName: 'Switch', port: 'ether2', ip: null, name: null },
  ])
  assert.deepEqual(cleanAdopted(null), { devices: [], clients: [] })
  assert.deepEqual(cleanAdopted({ devices: 'x', clients: {} }), { devices: [], clients: [] })
})

test('placeOf and extraClients merge into the gateway list by MAC', () => {
  const a = cleanAdopted(raw)
  assert.deepEqual(placeOf(a).get('02:00:00:00:00:01'), { device: 's1', deviceName: 'Switch', port: 'ether2' })
  assert.deepEqual(extraClients(a, [{ mac: '02:00:00:00:00:01' }]).map((c) => c.mac), ['02:00:00:00:00:02'])
  assert.equal(extraClients(a, [{ mac: '02:00:00:00:00:02' }, { mac: '02:00:00:00:00:01' }]).length, 0)
})

test('describe says where the device hangs off the gateway', () => {
  const a = cleanAdopted(raw)
  assert.equal(describe(a.devices[0]), "RB750 · on the gateway's ether3 · uplink ether1")
  assert.equal(describe(a.devices[1]), '')
})
