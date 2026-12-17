// Run from the repo root: node --test tests/iot.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { isolationOf, isolationCli, iotRadio, iotBatch, iotWifiProblem, moveDevice, moveTargets, rosQuote } from '../src/ui/src/lib/iot.ts'

const r = (x: Record<string, unknown>) => ({ chain: 'forward', action: 'drop', ...x })

test('isolationOf reads both-way, one-way and none like the server', () => {
  const both = [r({ 'in-interface': 'vlan30', 'out-interface-list': '!WAN', comment: 'tik:net:IoT' }), r({ 'out-interface': 'vlan30', 'in-interface-list': '!WAN', comment: 'tik:net:IoT' })]
  assert.equal(isolationOf(both, 'vlan30', 'IoT'), 'both')
  assert.equal(isolationOf([r({ 'in-interface': 'vlan30', 'out-interface-list': '!WAN', 'connection-state': 'new', comment: 'tik:netiso:IoT' })], 'vlan30', 'IoT'), 'one-way')
  assert.equal(isolationOf([r({ 'in-interface': 'vlan30', 'out-interface-list': '!WAN', 'connection-state': ['new'], comment: 'tik:net:IoT' })], 'vlan30', 'IoT'), 'one-way')
  // the internet-off rule and other networks' or foreign rules don't count
  assert.equal(isolationOf([r({ 'in-interface': 'vlan30', 'out-interface-list': 'WAN', comment: 'tik:net:IoT' }), r({ 'in-interface': 'vlan30', 'out-interface-list': '!WAN' }), r({ 'in-interface': 'vlan40', 'out-interface-list': '!WAN', comment: 'tik:net:IoT' })], 'vlan30', 'IoT'), 'none')
})

test('isolationCli previews the rules the server adds', () => {
  assert.equal(isolationCli('vlan30', 'none', 't').length, 0)
  assert.equal(isolationCli('vlan30', 'both', 't').length, 2)
  assert.match(isolationCli('vlan30', 'one-way', 't')[0], /in-interface=vlan30 out-interface-list=!WAN connection-state=new action=drop/)
})

test('IoT Wi-Fi prefers 2.4 GHz physical radios', () => {
  assert.equal(iotRadio([{ name: 'wifi1', band: '5 GHz' }, { name: 'v', band: '2.4 GHz', master: true }, { name: 'wifi2', band: '2.4 GHz' }])?.name, 'wifi2')
  assert.equal(iotRadio([{ name: 'wifi1', band: '5 GHz' }])?.name, 'wifi1')
  assert.equal(iotRadio([]), undefined)
})

test('the IoT preset is one batch: one-way network, Wi-Fi on its VLAN, optional mDNS', () => {
  const f = { name: 'IoT', vlan: 30, subnet: '10.0.30.0/24', lease: '1d', dns: [], domain: 'iot.lan', internet: true, ssid: 'Things', password: 'example-pass', radio: 'wifi2', pkg: 'wifi' as const, clientIsolation: false, mdns: ['bridge', 'vlan30'] }
  const b = iotBatch(f) as any
  assert.equal(b.kind, 'batch')
  assert.deepEqual(b.intents.map((i: any) => i.kind), ['create-network', 'wifi-guest', 'set-mdns-repeat'])
  assert.equal(b.intents[0].isolation, 'one-way')
  assert.equal(b.intents[1].vlan, 30)
  assert.equal(b.intents[1].isolated, false)
  assert.equal(b.intents[1].wpa2_only, true)
  assert.equal((iotBatch({ ...f, mdns: null, pkg: 'wireless' }) as any).intents.length, 2)
  assert.equal((iotBatch({ ...f, pkg: 'wireless' }) as any).intents[1].wpa2_only, false)
  assert.equal(iotWifiProblem(f), '')
  assert.match(iotWifiProblem({ ...f, password: 'short' }), /password/)
  assert.match(iotWifiProblem({ ...f, ssid: ' x' }), /name/)
  assert.match(iotWifiProblem({ ...f, radio: '' }), /no Wi-Fi radio/)
})

test('moveDevice: Wi-Fi override, wired port PVID only when alone on the port', () => {
  const ports = [{ interface: 'ether3', pvid: 1, 'frame-types': 'admit-all' }, { interface: 'ether4', pvid: 1, 'frame-types': 'admit-only-vlan-tagged' }]
  const on: Record<string, string[]> = { ether3: ['02:00:00:00:00:01'], ether5: ['02:00:00:00:00:01', '02:00:00:00:00:02'] }
  const ctx = { bridgePorts: ports, macsOnPort: (p: string) => on[p] ?? [], wifiPorts: ['wlan1'] }
  const iot = { name: 'IoT', vlan: 30 }
  const w = moveDevice({ mac: '02:00:00:00:00:09', wired: false }, iot, ctx) as any
  assert.deepEqual(w.intent, { kind: 'wifi-client-vlan', mac: '02:00:00:00:00:09', vlan_id: 30 })
  const p = moveDevice({ mac: '02:00:00:00:00:01', wired: true, port: 'ether3' }, iot, ctx) as any
  assert.deepEqual(p.intent, { kind: 'set-bridge-port', interface: 'ether3', pvid: 30, frame_types: 'admit-all' })
  assert.match((moveDevice({ mac: '02:00:00:00:00:01', wired: true, port: 'ether5' }, iot, { ...ctx, bridgePorts: [...ports, { interface: 'ether5', pvid: 1 }] }) as any).why, /1 other device is behind ether5/)
  assert.match((moveDevice({ mac: '02:00:00:00:00:01', wired: true, port: 'ether4' }, iot, ctx) as any).why, /tagged/)
  assert.match((moveDevice({ mac: '02:00:00:00:00:01', wired: true, port: 'ether9' }, iot, ctx) as any).why, /not a bridge port/)
  assert.match((moveDevice({ mac: '02:00:00:00:00:01', wired: true }, iot, ctx) as any).why, /which port/)
  assert.match((moveDevice({ mac: '02:00:00:00:00:01', wired: true, port: 'wlan1' }, iot, ctx) as any).why, /Wi-Fi/)
  assert.match((moveDevice({ mac: '02:00:00:00:00:01', wired: true, port: 'ether3' }, { name: 'Default', vlan: 1 }, { ...ctx, bridgePorts: [{ interface: 'ether3', pvid: 1 }] }) as any).why, /already/)
  assert.match((moveDevice({ mac: '02:00:00:00:00:01', wired: false }, { name: 'X', vlan: 0 }, ctx) as any).why, /no VLAN/)
})

test('disabled isolation rules block nothing', () => {
  assert.equal(isolationOf([r({ 'in-interface': 'vlan30', 'out-interface-list': '!WAN', disabled: 'true', comment: 'tik:net:IoT' })], 'vlan30', 'IoT'), 'none')
  assert.equal(isolationOf([r({ 'in-interface': 'vlan30', 'out-interface-list': '!WAN', disabled: false, comment: 'tik:net:IoT' })], 'vlan30', 'IoT'), 'both')
})

test('moveTargets lists only the networks on the device\'s bridge, Default = its PVID, keyed by name', () => {
  const bridges = [{ name: 'bridge', pvid: 1 }, { name: 'br2', pvid: 5 }]
  const ports = [{ interface: 'ether3', bridge: 'bridge' }, { interface: 'ether7', bridge: 'br2' }]
  const vlans = [{ name: 'vlan30', interface: 'bridge', 'vlan-id': 30, comment: 'tik:net:IoT' }, { name: 'vlan40', interface: 'br2', 'vlan-id': 40 }, { name: 'Default', interface: 'bridge', 'vlan-id': 50 }]
  assert.deepEqual(moveTargets('ether3', bridges, ports, vlans), [{ name: 'Default', vlan: 1 }, { name: 'IoT', vlan: 30 }, { name: 'Default (VLAN 50)', vlan: 50 }])
  assert.deepEqual(moveTargets('ether7', bridges, ports, vlans), [{ name: 'Default', vlan: 5 }, { name: 'vlan40', vlan: 40 }])
  assert.deepEqual(moveTargets('ether9', bridges, ports, vlans), [])
  assert.deepEqual(moveTargets(undefined, bridges, ports, vlans), [])
})

test('moving the device this browser runs on comes with a warning', () => {
  const ctx = { bridgePorts: [{ interface: 'ether3', pvid: 1 }], macsOnPort: () => ['02:00:00:00:00:01'], selfMacs: ['02:00:00:00:00:01'] }
  const w = moveDevice({ mac: '02:00:00:00:00:01', wired: true, port: 'ether3' }, { name: 'IoT', vlan: 30 }, ctx) as any
  assert.equal(w.intent.kind, 'set-bridge-port')
  assert.match(w.warn, /you're using.*Safe apply undoes/)
  assert.match((moveDevice({ mac: '02:00:00:00:00:01', wired: false }, { name: 'IoT', vlan: 30 }, ctx) as any).warn, /you're using/)
  assert.equal((moveDevice({ mac: '02:00:00:00:00:02', wired: false }, { name: 'IoT', vlan: 30 }, ctx) as any).warn, undefined)
  // a refusal stays a refusal
  assert.ok('why' in moveDevice({ mac: '02:00:00:00:00:01', wired: true, port: 'ether9' }, { name: 'IoT', vlan: 30 }, ctx))
})

test('rosQuote escapes quotes, backslashes and $ in the preview', () => {
  assert.equal(rosQuote('a"b\\c$d'), '"a\\"b\\\\c\\$d"')
})
