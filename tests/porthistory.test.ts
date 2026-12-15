// Run from the repo root: node --test tests/porthistory.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { drops24h, dropsSince, isDrop, portHistory } from '../src/ui/src/lib/porthistory.ts'

const NOW = 1_800_000_000
const ev = (ago: number, text: string, port?: string) => ({ t: NOW - ago, cat: 'Ports', level: 'warning', text, port })
const events = [
  ev(60, 'ether3 went down', 'ether3'),
  ev(50, 'ether3 is up (1Gbps full duplex)', 'ether3'),
  ev(3600, 'ether3 link down', 'ether3'),
  ev(90000, 'ether3 went down', 'ether3'), // older than 24 h
  ev(120, 'ether4 went down', 'ether4'),
  ev(30, 'ether3 went down'), // no port field: not counted
  ev(10, 'Client 02:00:00:00:00:01 went down', 'ether30'),
]

test('isDrop matches a link going down, not coming up', () => {
  assert.ok(isDrop({ text: 'ether3 went down' }))
  assert.ok(isDrop({ text: 'ether3 link down' }))
  assert.ok(!isDrop({ text: 'ether3 is up' }))
  assert.ok(!isDrop({ text: 'ether3 downshifted to 100M' }))
})

test('portHistory: only the server field, exact port, newest first, limited', () => {
  const h = portHistory(events, 'ether3')
  assert.deepEqual(h.map((e) => e.t), [NOW - 50, NOW - 60, NOW - 3600, NOW - 90000])
  assert.equal(portHistory(events, 'ether3', 2).length, 2)
  assert.deepEqual(portHistory(events, ''), [])
  assert.deepEqual(portHistory(events, 'ether9'), [])
})

test('drops in the last 24 h', () => {
  assert.equal(dropsSince(events, 'ether3', NOW - 86400), 2)
  assert.equal(dropsSince(events, 'ether4', NOW - 86400), 1)
  assert.deepEqual(drops24h(events, NOW), { ether3: 2, ether4: 1, ether30: 1 })
  assert.deepEqual(drops24h([], NOW), {})
})
