// Run from the repo root: node --test tests/portmap.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { colourOf, facePorts, portInfo, portLabel, portOfMac, shortSpeed, speedClass, vlanColour, vlanIds, vlansShown } from '../src/ui/src/lib/portmap.ts'

// fictional router: ether1 WAN, ether2 access VLAN 20, ether3 trunk, ether4 disabled, ether5 no link with PoE out
const raw = {
  ethernet: [
    { name: 'ether1', running: true, disabled: false },
    { name: 'ether2', running: true, disabled: false, comment: '<b>desk</b>' },
    { name: 'uplink', 'default-name': 'ether3', running: true, disabled: false },
    { name: 'ether4', running: false, disabled: true },
    { name: 'ether5', running: 'false', disabled: 'false' },
  ],
  etherMon: [
    { name: 'ether1', rate: '1Gbps', 'full-duplex': true },
    { name: 'ether2', rate: '100Mbps', 'full-duplex': false },
    { name: 'uplink', rate: '2.5Gbps', 'full-duplex': true },
    { name: 'ether5', rate: '1Gbps' }, // stale rate on a down port is ignored
  ],
  etherStats: [{ name: 'ether1', 'rx-byte': 1000, 'tx-byte': 200 }],
  wan: [{ interface: 'ether1' }],
  wanTraffic: { name: 'ether1', 'rx-bits-per-second': 5000, 'tx-bits-per-second': 700 },
  bridgePorts: [
    { bridge: 'bridge', interface: 'ether2', pvid: 20 },
    { bridge: 'bridge', interface: 'uplink', pvid: 1, 'frame-types': 'admit-all' },
    { bridge: 'bridge', interface: 'ether5', pvid: '30' },
  ],
  bridgeVlans: [
    { bridge: 'bridge', 'vlan-ids': '10,20', tagged: 'bridge,uplink', untagged: 'ether2' },
    { bridge: 'bridge', 'vlan-ids': ['40-42'], tagged: ['uplink'] },
    { bridge: 'bridge', 'vlan-ids': '99', tagged: 'uplink', disabled: true },
    { bridge: 'bridge', 'vlan-ids': '30', 'current-untagged': 'ether5' },
  ],
  poe: [{ name: 'ether5', 'poe-out': 'auto-on' }, { name: 'ether2', 'poe-out': 'forced-on' }],
  poeMon: [{ name: 'ether2', 'poe-out-status': 'powered-on', 'poe-out-power': '4.2' }],
  bridgeHosts: [
    { 'mac-address': '02:00:00:00:00:01', 'on-interface': 'ether2', local: false },
    { 'mac-address': '02:00:00:00:00:01', 'on-interface': 'ether2', local: false },
    { 'mac-address': '02:00:00:00:00:02', 'on-interface': 'uplink', local: false },
    { 'mac-address': '02:00:00:00:00:FF', 'on-interface': 'uplink', local: true },
    { 'mac-address': '02:00:00:00:00:03', 'on-interface': 'wlan1', local: false },
  ],
  neighbors: [{ interface: 'uplink,bridge', identity: 'Switch <script>' }, { interface: 'ether9', identity: 'elsewhere' }],
}

test('vlanIds expands lists and ranges and drops junk', () => {
  assert.deepEqual(vlanIds('10,20-22'), [10, 20, 21, 22])
  assert.deepEqual(vlanIds(['5', '3']), [3, 5])
  assert.deepEqual(vlanIds('0,4095,x,9-7'), [])
  assert.deepEqual(vlanIds(undefined), [])
})

test('portInfo reads state, speed, WAN, VLANs, PoE, MACs and neighbours', () => {
  const ps = portInfo(raw)
  assert.deepEqual(ps.map((p) => p.state), ['up', 'up', 'up', 'disabled', 'down'])
  const [wan, desk, up, off, five] = ps
  assert.equal(wan.wan, true)
  assert.equal(wan.bridge, undefined)
  assert.equal(wan.rxBps, 5000)
  assert.equal(wan.rxBytes, 1000)
  assert.equal(desk.speed, '100Mbps')
  assert.equal(desk.duplex, 'half')
  assert.equal(desk.pvid, 20)
  assert.deepEqual(desk.untagged, [10, 20])
  assert.equal(desk.comment, '<b>desk</b>') // kept as data; the UI renders it as text
  assert.deepEqual(desk.poe, { mode: 'forced-on', status: 'powered-on', watts: 4.2 })
  assert.deepEqual(desk.macs, ['02:00:00:00:00:01'])
  assert.equal(up.defaultName, 'ether3')
  assert.deepEqual(up.tagged, [10, 20, 40, 41, 42]) // disabled VLAN 99 is not carried
  assert.deepEqual(up.macs, ['02:00:00:00:00:02'])
  assert.deepEqual(up.neighbors, ['Switch <script>'])
  assert.equal(off.speed, undefined)
  assert.equal(five.speed, undefined)
  assert.equal(five.pvid, 30)
  assert.deepEqual(five.untagged, [30])
  assert.deepEqual(five.poe, { mode: 'auto-on', status: undefined, watts: undefined })
})

test('portInfo survives missing or error-string menus', () => {
  assert.deepEqual(portInfo({}), [])
  const ps = portInfo({ ethernet: [{ name: 'ether1', running: true }], bridgeVlans: 'no such command prefix', poe: 'no such command prefix' })
  assert.equal(ps[0].state, 'up')
  assert.deepEqual(ps[0].tagged, [])
  assert.equal(ps[0].poe, undefined)
})

test('portOfMac finds wired clients only', () => {
  assert.equal(portOfMac(raw, '02:00:00:00:00:02'), 'uplink')
  assert.equal(portOfMac(raw, '02:00:00:00:00:03'), undefined) // on Wi-Fi
  assert.equal(portOfMac(raw, '02:00:00:00:00:FF'), undefined) // the router itself
})

test('speeds and colours', () => {
  assert.equal(shortSpeed('2.5Gbps'), '2.5G')
  assert.equal(speedClass('100Mbps'), 'slow')
  assert.equal(speedClass('1Gbps'), 'gig')
  assert.equal(speedClass('10Gbps'), 'multi')
  assert.equal(vlanColour(1), vlanColour(undefined))
  assert.notEqual(vlanColour(10), vlanColour(11))
  assert.equal(vlanColour(10), vlanColour(18)) // palette wraps
  const [wan, desk, , off] = portInfo(raw)
  assert.equal(colourOf(off, 'link'), 'var(--line)')
  assert.equal(colourOf(desk, 'link'), 'var(--warn)')
  assert.equal(colourOf(desk, 'vlan'), vlanColour(20))
  assert.equal(colourOf(wan, 'vlan'), 'var(--accent)')
  assert.equal(colourOf(desk, 'poe'), 'var(--warn)')
})

test('facePorts keys by default-name and marks highlights', () => {
  const f = facePorts(portInfo(raw), 'vlan', ['uplink'])
  assert.deepEqual(Object.keys(f), ['ether1', 'ether2', 'ether3', 'ether4', 'ether5'])
  assert.equal(f.ether3.highlight, true)
  assert.equal(f.ether3.speed, '2.5G')
  assert.equal(f.ether2.poe, 'powered-on')
  assert.equal(f.ether1.vlan, undefined)
})

test('labels and legend', () => {
  const ps = portInfo(raw)
  assert.equal(portLabel(ps[0]), 'Port 1 (ether1), link up, 1Gbps, internet (WAN)')
  assert.match(portLabel(ps[2], true), /tagged 10 20 40 41 42.*highlighted$/)
  assert.deepEqual(vlansShown(ps).map((v) => [v.id, v.tagged]), [[1, false], [20, false], [30, false], [10, true], [40, true], [41, true], [42, true]])
})
