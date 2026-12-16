// Run from the repo root: node --test tests/twin.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { applianceProblem, blastRadius, buildTwin, downstream, groupUnits, kindOfBoard, orderUnits, portsOfBoard, type Appliance, type TwinInput } from '../src/ui/src/lib/twin.ts'

const ports = [
  { name: 'ether1', up: true, wan: true },
  { name: 'ether2', up: true, wan: false },
  { name: 'ether3', up: true, wan: false },
  { name: 'ether4', up: false, wan: false },
]
const base: TwinInput = {
  router: { identity: 'Home router', model: 'RBD52G-5HacD2HnD', version: '7.20' },
  ports, rates: { ether1: '1Gbps', ether2: '100Mbps', ether3: '1Gbps' }, wanIf: 'ether1',
  neighbors: [
    { interface: 'ether3,bridge', 'mac-address': '02:00:00:00:10:01', identity: 'Office switch', address: '192.0.2.2', board: 'CSS610-8G-2S+', 'interface-name': 'Port1' },
    { interface: 'ether3,bridge', 'mac-address': '02:00:00:00:10:03', identity: 'Desk switch', board: 'CRS305-1G-4S+', 'interface-name': 'ether1' },
    { interface: 'ether4,bridge', 'mac-address': '02:00:00:00:10:02', identity: 'Garage AP', board: 'hAP ax lite', 'interface-name': 'ether1' },
  ],
}
const app = (o: Partial<Appliance> = {}): Appliance => ({ id: 'nas', name: 'Storage', kind: 'nas', u: 2, ports: 2, on: 'router', port: 'ether2', ...o })

test('board names give a kind and front-panel ports with the uplink marked', () => {
  assert.equal(kindOfBoard('CSS610-8G-2S+'), 'switch')
  assert.equal(kindOfBoard('cAP ax'), 'ap')
  assert.equal(kindOfBoard('RB5009UG+S+'), 'router')
  const p = portsOfBoard('CSS610-8G-2S+', 'Port1')
  assert.equal(p.length, 10)
  assert.deepEqual(p.filter((x) => x.uplink).map((x) => x.label), ['1'])
  assert.equal(portsOfBoard('CRS305-1G-4S+', 'sfp-sfpplus2').find((x) => x.uplink)?.label, 'S2')
  // unknown model: only the announced uplink
  assert.deepEqual(portsOfBoard('Weird', 'uplink').map((x) => x.label), ['uplink'])
  assert.equal(portsOfBoard('CRS999-99999G').length, 52, 'untrusted model codes are capped')
})

test('a gateway gets a generic upstream box on its WAN port and neighbours cabled to their ports', () => {
  const t = buildTwin(base)
  assert.deepEqual(t.units.map((u) => u.id), ['upstream', 'router', 'nb:02:00:00:00:10:01', 'nb:02:00:00:00:10:03', 'nb:02:00:00:00:10:02'])
  const wan = t.cables.find((c) => c.id === 'c:upstream')!
  assert.deepEqual([wan.a.unit, wan.b.unit, wan.b.port, wan.speed, wan.up], ['upstream', 'router', 'ether1', '1Gbps', true])
  const sw = t.cables.find((c) => c.b.unit === 'nb:02:00:00:00:10:01')!
  assert.deepEqual([sw.a.port, sw.b.port, sw.inferred], ['ether3', 'Port1', undefined])
  // the second device on ether3 hangs off the first, without a port on the first (nothing reports it)
  const chain = t.cables.find((c) => c.b.unit === 'nb:02:00:00:00:10:03')!
  assert.deepEqual([chain.a.unit, chain.a.port, chain.inferred], ['nb:02:00:00:00:10:01', undefined, true])
  assert.equal(t.cables.find((c) => c.b.unit === 'nb:02:00:00:00:10:02')!.up, false, 'ether4 has no link')
})

test('a switch behind another router puts that router upstream instead of a generic box', () => {
  const t = buildTwin({ ...base, behind: '192.0.2.2' })
  assert.ok(!t.units.some((u) => u.id === 'upstream'))
  const up = t.units.find((u) => u.id === 'nb:02:00:00:00:10:01')!
  assert.equal(up.kind, 'upstream')
  const c = t.cables.find((x) => x.a.unit === up.id)!
  assert.deepEqual([c.b.unit, c.b.port], ['router', 'ether3'])
})

test('neighbour rows without a port or a valid MAC are left out', () => {
  const t = buildTwin({ ...base, neighbors: [{ interface: '', 'mac-address': '02:00:00:00:10:09' }, { interface: 'ether2', 'mac-address': 'nope' }] })
  assert.deepEqual(t.units.map((u) => u.id), ['upstream', 'router'])
})

test('appliances are cabled to the port the user picked; a modem replaces the generic box', () => {
  const t = buildTwin({ ...base, appliances: [app(), app({ id: 'isp', name: 'Fibre box', kind: 'modem', u: 1, ports: 1, port: '' })] })
  const nas = t.units.find((u) => u.id === 'ap:nas')!
  assert.deepEqual([nas.role, nas.ports.length, nas.managed], ['compute', 2, false])
  assert.deepEqual(t.cables.find((c) => c.b.unit === 'ap:nas')!.a, { unit: 'router', port: 'ether2' })
  assert.ok(!t.units.some((u) => u.id === 'upstream'))
  assert.equal(t.units[0].name, 'Fibre box')
  assert.equal(t.cables.find((c) => c.b.unit === 'router' && c.b.port === 'ether1')!.a.unit, 'ap:isp')
})

test('order: the user order first, then by role', () => {
  const t = buildTwin({ ...base, appliances: [app()] })
  assert.deepEqual(groupUnits(t.units).map((g) => g.role), ['edge', 'switching', 'wireless', 'compute'])
  const moved = orderUnits(t.units, ['ap:nas'])
  assert.equal(moved[0].id, 'ap:nas')
})

test('blast radius: a switch takes what is behind it, the WAN cable only the internet', () => {
  const t = buildTwin(base)
  const on = { router: 5, 'nb:02:00:00:00:10:01': 3, 'nb:02:00:00:00:10:03': 2, 'nb:02:00:00:00:10:02': 1 }
  assert.deepEqual(downstream(t, 'nb:02:00:00:00:10:01'), ['nb:02:00:00:00:10:03'])
  const sw = blastRadius(t, { unit: 'nb:02:00:00:00:10:01' }, on)
  assert.deepEqual([sw.units.length, sw.clients, sw.internetOnly], [2, 5, false])
  assert.match(sw.text, /5 clients and 2 devices go offline: Office switch, Desk switch/)
  const wan = blastRadius(t, { cable: 'c:upstream' }, on)
  assert.deepEqual([wan.internetOnly, wan.clients, wan.units], [true, 11, []])
  const gw = blastRadius(t, { unit: 'router' }, on)
  assert.deepEqual([gw.internetOnly, gw.clients, gw.units.length], [false, 11, 4])
  assert.equal(blastRadius(t, { unit: 'nope' }, on).text, 'Nothing depends on it.')
})

test('appliance checks match the server', () => {
  assert.equal(applianceProblem(app()), undefined)
  assert.equal(applianceProblem(app({ on: 'nb:02:00:00:00:10:01' })), undefined)
  assert.ok(applianceProblem(app(), ['nas']))
  assert.ok(applianceProblem(app({ id: 'NAS' })))
  assert.ok(applianceProblem(app({ name: '' })))
  assert.ok(applianceProblem(app({ name: 'a‮b' })))
  assert.ok(applianceProblem(app({ name: 'x'.repeat(41) })))
  assert.ok(applianceProblem(app({ kind: 'toaster' as any })))
  assert.ok(applianceProblem(app({ u: 9 })))
  assert.ok(applianceProblem(app({ ports: 53 })))
  assert.ok(applianceProblem(app({ on: 'nb:02:00:00:00:10:0g' })))
  assert.ok(applianceProblem(app({ port: 'p'.repeat(25) })))
})

test('SFP28 and QSFP cages count; big and hostile neighbour lists stay bounded', () => {
  assert.equal(portsOfBoard('CRS518-16XS-2XQ').length, 18)
  assert.equal(portsOfBoard('CRS326-24G-2S+RM').length, 26)
  assert.equal(portsOfBoard('CRS354-48G-4S+2Q+RM').length, 54)
  const many = Array.from({ length: 60 }, (_, i) => ({ interface: `ether${(i % 5) + 2}`, 'mac-address': `02:00:00:00:${(i >> 8).toString(16).padStart(2, '0')}:${(i & 255).toString(16).padStart(2, '0')}`.toUpperCase(), identity: `sw${i}`, board: 'CRS354-48G-4S+2Q+RM' }))
  const t = buildTwin({ ...base, neighbors: [...many, ...many] })
  assert.equal(t.units.length, 62, 'duplicates dropped: upstream + router + 60')
  assert.equal(new Set(t.cables.map((c) => c.id)).size, t.cables.length)
  // a neighbour that claims to be the upstream router and also sits on a LAN port can't make a loop
  const loop = buildTwin({ ...base, behind: '192.0.2.2', neighbors: [...base.neighbors, { interface: 'ether2', 'mac-address': '02:00:00:00:10:01', address: '192.0.2.2' }] })
  assert.ok(downstream(loop, 'router').length < loop.units.length)
})

test('an appliance whose host is gone is drawn but not cabled', () => {
  const t = buildTwin({ ...base, appliances: [app({ on: 'nb:02:00:00:00:99:99' })] })
  assert.ok(t.units.some((u) => u.id === 'ap:nas'))
  assert.ok(!t.cables.some((c) => c.b.unit === 'ap:nas'))
})

test('links tikontrol can not see are unknown, not down', () => {
  const t = buildTwin({ ...base, appliances: [app({ id: 'nas', on: 'nb:02:00:00:00:10:01', port: 'Port3' })] })
  assert.equal(t.cables.find((c) => c.id === 'c:ap:nas')!.up, undefined, 'a port on a neighbour')
  assert.equal(t.cables.find((c) => c.id === 'c:nb:02:00:00:00:10:03')!.up, undefined, 'a daisy chain behind an up port')
  assert.equal(t.cables.find((c) => c.id === 'c:nb:02:00:00:00:10:02')!.up, false, 'the router port itself is down')
})

test('behind another router: the devices beside it hang off it, and losing it costs the gateway', () => {
  const t = buildTwin({ ...base, behind: '192.0.2.2' })
  const desk = t.cables.find((c) => c.b.unit === 'nb:02:00:00:00:10:03')!
  assert.equal(desk.a.unit, 'nb:02:00:00:00:10:01', 'not drawn below this router')
  assert.equal(t.behind, true)
  const b = blastRadius(t, { unit: 'nb:02:00:00:00:10:01' }, { router: 3 })
  assert.ok(b.internetOnly && /gateway/.test(b.text) && !/keeps working/.test(b.text))
})

test('hostile rows and prefs: odd MACs, prototype keys, duplicate ids', () => {
  const t = buildTwin({ ...base, rates: JSON.parse('{"__proto__": "x"}'), neighbors: [null, { interface: 'ether2', 'mac-address': 42 }, { interface: '__proto__', 'mac-address': '02:00:00:00:10:09' }] as any, appliances: [app(), app({ name: 'Copy' })] })
  assert.equal(t.units.filter((u) => u.id === 'ap:nas').length, 1)
  assert.deepEqual(t.units.filter((u) => u.id.startsWith('nb:')).map((u) => u.id), ['nb:02:00:00:00:10:09'], 'only the row with a real MAC; an odd port name is just a name (Map, not an object)')
  for (const bad of ['a؜b', 'a\u{E0001}b', 'a‎b', 'a\u0007b']) assert.ok(applianceProblem(app({ name: bad })), JSON.stringify(bad))
})
