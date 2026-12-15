// Run from the repo root: node --test tests/policy.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { canPush, cleanItem, cleanPolicy, passOk, compliance, netName, pushIntent, score } from '../src/ui/src/lib/policy.ts'
import { overlap } from '../src/ui/src/lib/pool.ts'

// made-up sites
const [home, cabin, office] = cleanPolicy({ sites: [
  { id: '', name: 'Home', error: null, dns: ['192.0.2.53', '198.51.100.53'], vlans: [{ vlanId: 20, name: 'IoT', subnet: '192.168.20.0/24' }, { vlanId: 30, name: 'Guest', subnet: '192.168.30.0/24' }], ssids: [{ ssid: 'Test net', security: 'wpa2-wpa3' }, { ssid: 'Test guest', security: 'open' }], adlists: ['https://example.org/hosts'] },
  { id: 'c1', name: 'Cabin', error: null, dns: ['192.0.2.53'], vlans: [{ vlanId: 20, name: 'IoT', subnet: '192.168.21.0/24' }], ssids: [{ ssid: 'Test net', security: 'wpa2' }], adlists: [] },
  { id: 'o1', name: 'Office', error: 'connection refused', dns: [], vlans: [], ssids: [], adlists: [] },
] })

test('cleanPolicy tolerates junk', () => {
  assert.deepEqual(cleanPolicy(null), [])
  assert.deepEqual(cleanPolicy({ sites: 'x' }), [])
  const [s] = cleanPolicy({ sites: [{ id: 'x', dns: 'nope', vlans: [{ vlanId: 9999 }, { vlanId: 5, name: 'a' }], ssids: [{ ssid: '' }], adlists: [1, ' https://a '] }] })
  assert.equal(s.name, 'x')
  assert.equal(s.error, null)
  assert.deepEqual(s.dns, [])
  assert.deepEqual(s.vlans, [{ vlanId: 5, name: 'a', subnet: '' }])
  assert.deepEqual(s.ssids, [])
  assert.deepEqual(s.adlists, ['1', 'https://a'])
})

test('compliance: match, missing, different, and unknown for a site that cannot be read', () => {
  const rows = compliance(home, [cabin, office])
  const cell = (key: string, id: string) => rows.find((r) => r.key === key)!.cells[id]
  assert.equal(rows.length, 7)
  assert.equal(cell('dns:192.0.2.53', 'c1').state, 'match')
  assert.equal(cell('dns:198.51.100.53', 'c1').state, 'missing')
  assert.match(cell('dns:198.51.100.53', 'c1').note, /192\.0\.2\.53/)
  assert.equal(cell('vlan:20', 'c1').state, 'different')
  assert.match(cell('vlan:20', 'c1').note, /subnet 192\.168\.21\.0\/24/)
  assert.equal(cell('vlan:30', 'c1').state, 'missing')
  assert.equal(cell('ssid:Test net', 'c1').state, 'different')
  assert.equal(cell('ssid:Test net', 'c1').note, 'WPA2')
  assert.equal(cell('ssid:Test guest', 'c1').state, 'missing')
  assert.equal(cell('adlist:https://example.org/hosts', 'c1').state, 'missing')
  assert.equal(cell('vlan:20', 'o1').state, 'unknown')
  assert.deepEqual(score(rows, 'c1'), { match: 1, total: 7 })
  assert.deepEqual(score(rows, 'o1'), { match: 0, total: 0 })
  assert.deepEqual(compliance(home, []).map((r) => Object.keys(r.cells).length), [0, 0, 0, 0, 0, 0, 0])
})

test('canPush: missing items, and SSIDs whose security differs', () => {
  const rows = compliance(home, [cabin])
  const r = (k: string) => rows.find((x) => x.key === k)!
  assert.ok(canPush(r('vlan:30'), 'missing'))
  assert.ok(!canPush(r('vlan:20'), 'different'), 'a VLAN with another subnet is not overwritten')
  assert.ok(canPush(r('ssid:Test net'), 'different'))
  assert.ok(!canPush(r('dns:192.0.2.53'), 'match'))
  assert.ok(!canPush(r('dns:192.0.2.53'), 'unknown'))
})

test('pushIntent builds the intents the settings pages send', () => {
  const raw = { dnsCfg: { servers: ['192.0.2.53'], 'use-doh-server': '' }, adlist: [{ url: 'https://example.org/other' }], vlans: [{ 'vlan-id': 20 }], addresses: [{ address: '192.168.88.1/24' }] }
  const local = (s: string) => overlap(s, raw.addresses.map((a) => a.address))
  assert.deepEqual(pushIntent({ type: 'dns', server: '198.51.100.53' }, raw, local).intent, { kind: 'wan-dns', servers: ['192.0.2.53', '198.51.100.53'], doh: '' })
  assert.match(pushIntent({ type: 'dns', server: '192.0.2.53' }, raw, local).error!, /already/)
  assert.deepEqual(pushIntent({ type: 'adlist', url: 'https://example.org/hosts' }, raw, local).intent, { kind: 'add-adlist', url: 'https://example.org/hosts' })
  assert.match(pushIntent({ type: 'adlist', url: 'http://example.org/hosts' }, raw, local).error!, /https/)
  assert.match(pushIntent({ type: 'adlist', url: 'https://example.org/other' }, raw, local).error!, /already/)
  const net = pushIntent({ type: 'vlan', vlanId: 30, name: 'Guest wifi', subnet: '192.168.30.0/24' }, raw, local)
  assert.equal(net.intent!.kind, 'create-network')
  assert.equal(net.intent!.name, 'Guest-wifi')
  assert.equal(net.intent!.vlan, 30)
  assert.equal(net.intent!.subnet, '192.168.30.0/24')
  assert.match(pushIntent({ type: 'vlan', vlanId: 20, name: 'IoT', subnet: '192.168.20.0/24' }, raw, local).error!, /in use/)
  assert.match(pushIntent({ type: 'vlan', vlanId: 40, name: 'X', subnet: '192.168.88.0/24' }, raw, local).error!, /overlaps 192\.168\.88\.1\/24/)
  assert.match(pushIntent({ type: 'vlan', vlanId: 40, name: 'X', subnet: '' }, raw, local).error!, /can't be used/)
})

test('netName makes a name create-network accepts', () => {
  assert.equal(netName('IoT', 20), 'IoT')
  assert.equal(netName('  Kids & guests ', 30), 'Kids-guests')
  assert.equal(netName('ščť', 40), 'vlan40')
  assert.equal(netName('a'.repeat(50), 5).length, 32)
})

test('cleanItem keeps only well-formed items from browser storage', () => {
  assert.deepEqual(cleanItem({ type: 'dns', server: '192.0.2.53', extra: 1 }), { type: 'dns', server: '192.0.2.53' })
  assert.deepEqual(cleanItem({ type: 'vlan', vlanId: '30', name: 'IoT', subnet: '192.168.30.0/24' }), { type: 'vlan', vlanId: 30, name: 'IoT', subnet: '192.168.30.0/24' })
  assert.deepEqual(cleanItem({ type: 'ssid', ssid: 'Test net', security: 'wpa2' }), { type: 'ssid', ssid: 'Test net', security: 'wpa2' })
  assert.deepEqual(cleanItem({ type: 'adlist', url: 'https://example.org/hosts' }), { type: 'adlist', url: 'https://example.org/hosts' })
  assert.equal(cleanItem({ type: 'vlan', vlanId: 5000, name: 'x', subnet: '' }), undefined)
  assert.equal(cleanItem({ type: 'ssid', ssid: 'x'.repeat(33), security: 'wpa2' }), undefined)
  assert.equal(cleanItem({ type: 'dns', server: 5 }), undefined)
  assert.equal(cleanItem({ type: 'dns', server: 'a\nb' }), undefined)
  assert.equal(cleanItem({ type: 'exec', cmd: 'x' }), undefined)
  assert.equal(cleanItem(null), undefined)
})

test('passOk: 8 to 63 characters', () => {
  assert.ok(!passOk('1234567'))
  assert.ok(passOk('12345678'))
  assert.ok(passOk('x'.repeat(63)))
  assert.ok(!passOk('x'.repeat(64)))
})
