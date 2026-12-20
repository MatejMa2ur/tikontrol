// Run from the repo root: node --test tests/dhcpguard.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { dhcpGuard, guardProblem } from '../src/ui/src/lib/dhcpguard.ts'

// fictional gateway: ether1 WAN outside the bridge, ether2-4 in the bridge, DHCP served on the bridge
const gateway = {
  ethernet: [{ name: 'ether1' }, { name: 'ether2' }, { name: 'ether3' }, { name: 'ether4' }],
  wan: [{ interface: 'ether1', gateway: '203.0.113.1' }],
  bridges: [{ name: 'bridge', 'dhcp-snooping': false }],
  bridgePorts: [{ interface: 'ether2', bridge: 'bridge', trusted: false }, { interface: 'ether3', bridge: 'bridge', trusted: true }, { interface: 'ether4', bridge: 'bridge' }],
  dhcpServers: [{ name: 'defconf', interface: 'bridge', disabled: false }],
  neighbors: [{ interface: 'ether4,bridge', 'mac-address': '02:00:00:00:00:44' }],
}

// fictional access point: its DHCP client runs on the bridge, the gateway is learned on ether5
const ap = {
  ethernet: [{ name: 'ether5' }, { name: 'ether6' }],
  wan: [{ interface: 'bridge', gateway: '192.0.2.1' }],
  arp: [{ address: '192.0.2.1', 'mac-address': '02:00:00:00:00:01' }],
  bridgeHosts: [{ 'mac-address': '02:00:00:00:00:01', 'on-interface': 'ether5' }, { 'mac-address': '02:00:00:00:00:99', 'on-interface': 'ether6', local: true }],
  bridges: [{ name: 'bridge', 'dhcp-snooping': 'true' }],
  bridgePorts: [{ interface: 'ether5', bridge: 'bridge', trusted: 'true' }, { interface: 'ether6', bridge: 'bridge', trusted: 'false' }, { interface: 'wlan1', bridge: 'bridge' }, { interface: 'cap1', bridge: 'bridge', dynamic: true }],
}

test('a gateway that serves DHCP itself needs no trusted port', () => {
  const g = dhcpGuard(gateway)!
  assert.deepEqual([g.bridge, g.supported, g.on, g.localServer], ['bridge', true, false, true])
  assert.deepEqual(g.ports, ['ether2', 'ether3', 'ether4'])
  assert.deepEqual(g.trusted, ['ether3'])
  assert.deepEqual(g.suggested, [], 'the WAN is outside the bridge and a neighbour switch is never suggested')
  assert.equal(guardProblem(g, []), '')
  assert.match(guardProblem(g, ['ether9']), /not a port of bridge/)
})

test('an access point trusts the port its gateway is learned on', () => {
  const g = dhcpGuard(ap)!
  assert.equal(g.on, true)
  assert.equal(g.localServer, false)
  assert.deepEqual(g.trusted, ['ether5'])
  assert.ok(!g.ports.includes('cap1'), 'dynamic ports are left out')
  assert.deepEqual(g.suggested, [{ port: 'ether5', why: 'toward the DHCP server (gateway 192.0.2.1)' }])
  assert.match(guardProblem(g, []), /own address by DHCP on bridge: trust the port toward its DHCP server \(ether5\)/)
  assert.equal(guardProblem(g, ['ether5']), '')
})

test('WAN list members in the bridge are suggested; no bridge or no setting is reported', () => {
  const g = dhcpGuard({ ...gateway, listMembers: [{ list: 'WAN', interface: 'ether2' }] })!
  assert.deepEqual(g.suggested.map((s) => s.port), ['ether2'])
  assert.equal(dhcpGuard({ bridges: [{ name: 'bridge' }], bridgePorts: [{ interface: 'ether2', bridge: 'bridge' }] })!.supported, false, 'older RouterOS: feature-detected')
  assert.equal(dhcpGuard({}), null)
  assert.equal(dhcpGuard({ bridges: 'x', bridgePorts: null }), null)
})

test("a container that got its address from this router doesn't count as the router's own DHCP client", () => {
  const own = { interface: 'bridge', gateway: '198.51.100.1', 'dhcp-server': '198.51.100.1' }
  const raw = { ...gateway, addresses: [{ address: '198.51.100.1/24', interface: 'bridge' }], wan: [...gateway.wan, own] }
  assert.equal(dhcpGuard(raw)!.localClient, false)
  assert.equal(guardProblem(dhcpGuard(raw)!, []), '')
  // another router's server on the bridge still needs its port trusted
  const other = { ...raw, wan: [...raw.wan, { interface: 'bridge', gateway: '198.51.100.9', 'dhcp-server': '198.51.100.9' }] }
  assert.match(guardProblem(dhcpGuard(other)!, []), /trust the port toward its DHCP server/)
})
