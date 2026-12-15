// Run from the repo root: node --test tests/provision.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { cleanRules, parseTagged, provisionPlan, ruleFor, ruleProblem, taggedOn, uplinkTagged } from '../src/ui/src/lib/provision.ts'

const rule = { board: 'CRS3', uplink: 'sfp1', pvid: 20, tagged: [30, 40] }

test('ruleProblem checks every field', () => {
  assert.equal(ruleProblem(rule), '')
  assert.match(ruleProblem({ ...rule, board: ' ' }), /Board/)
  assert.match(ruleProblem({ ...rule, board: 'x'.repeat(41) }), /Board/)
  assert.equal(ruleProblem({ ...rule, board: 'x'.repeat(40) }), '')
  assert.match(ruleProblem({ ...rule, tagged: [30, 30] }), /only once/)
  assert.match(ruleProblem({ ...rule, tagged: [20, 30] }), /access VLAN/)
  assert.match(ruleProblem({ ...rule, uplink: 'ether 1' }), /Uplink/)
  assert.match(ruleProblem({ ...rule, pvid: 0 }), /1 to 4094/)
  assert.match(ruleProblem({ ...rule, pvid: 4095 }), /1 to 4094/)
  assert.match(ruleProblem({ ...rule, tagged: [5, NaN] }), /Tagged/)
  assert.match(ruleProblem({ ...rule, tagged: Array.from({ length: 33 }, (_, i) => i + 1) }), /At most 32/)
})

test('parseTagged and cleanRules', () => {
  assert.deepEqual(parseTagged('40, 30,30 10'), [10, 30, 40])
  assert.deepEqual(parseTagged(''), [])
  assert.ok(parseTagged('a').some(Number.isNaN))
  assert.deepEqual(cleanRules('x'), [])
  assert.deepEqual(cleanRules([rule, { board: '', uplink: 'x', pvid: 1 }, { board: 'hEX', uplink: 'ether1', pvid: '5' }]), [rule, { board: 'hEX', uplink: 'ether1', pvid: 5, tagged: [] }])
  assert.equal(cleanRules(Array.from({ length: 30 }, () => rule)).length, 20)
})

test('ruleFor: first rule whose board text is in the board name, any case', () => {
  const rules = [rule, { ...rule, board: 'crs326' }]
  assert.equal(ruleFor('CRS326-24G-2S+', rules), rules[0])
  assert.equal(ruleFor('crs310-8g+2s+', rules), rules[0])
  assert.equal(ruleFor('hAP ax3', rules), undefined)
  assert.equal(ruleFor(undefined, rules), undefined)
  assert.equal(ruleFor('', rules), undefined)
})

const raw = (ports: [string, number][], vlans: any[] = []) => ({ bridgePorts: ports.map(([i, p]) => ({ interface: i, pvid: p, bridge: 'bridge' })), bridgeVlans: vlans })

test('uplink carries the tagged VLANs plus the access VLAN', () => {
  assert.deepEqual(uplinkTagged(rule, 1), [20, 30, 40])
  assert.deepEqual(uplinkTagged({ ...rule, pvid: 1 }, 1), [30, 40])
  assert.deepEqual(taggedOn([{ 'vlan-ids': '20,30-35', tagged: 'bridge,sfp1' }, { 'vlan-ids': [40], tagged: ['ether2'] }], 'sfp1', [20, 33, 40]), [20, 33])
})

test('provisionPlan: one port-profile per port that differs, uplink first', () => {
  const p = provisionPlan(rule, raw([['sfp1', 1], ['ether1', 1], ['ether2', 20], ['ether3', 1]]))
  assert.equal(p.error, undefined)
  assert.equal(p.ports, 4)
  assert.deepEqual(p.skipped, [])
  assert.deepEqual(p.intents, [
    { kind: 'port-profile', interface: 'sfp1', pvid: 1, tagged: [20, 30, 40] },
    { kind: 'port-profile', interface: 'ether1', pvid: 20, tagged: [] },
    { kind: 'port-profile', interface: 'ether3', pvid: 20, tagged: [] },
  ])
})

test('provisionPlan: nothing to do when everything matches; an error without the uplink', () => {
  const done = raw([['sfp1', 1], ['ether1', 20]], [{ 'vlan-ids': '20,30,40', tagged: 'bridge,sfp1' }])
  assert.deepEqual(provisionPlan(rule, done).intents, [])
  const p = provisionPlan(rule, raw([['ether1', 1]]))
  assert.match(p.error!, /sfp1 is not a bridge port/)
  assert.deepEqual(p.intents, [])
  assert.match(provisionPlan(rule, {}).error!, /not a bridge port/)
})

test('provisionPlan leaves other bridges, dynamic and disabled ports, and trunks alone', () => {
  const r = {
    bridgePorts: [
      { interface: 'sfp1', pvid: 1, bridge: 'bridge' },
      { interface: 'ether1', pvid: 1, bridge: 'bridge' },
      { interface: 'ether2', pvid: 1, bridge: 'bridge', dynamic: true },
      { interface: 'ether3', pvid: 1, bridge: 'bridge', disabled: 'true' },
      { interface: 'ether4', pvid: 1, bridge: 'bridge' }, // trunk to an AP
      { interface: 'ether5', pvid: 1, bridge: 'lab' }, // another bridge
    ],
    bridgeVlans: [{ 'vlan-ids': '50', tagged: 'bridge,ether4' }],
  }
  const p = provisionPlan(rule, r)
  assert.equal(p.ports, 5)
  assert.deepEqual(p.intents.map((i) => i.interface), ['sfp1', 'ether1'])
  assert.deepEqual(p.skipped.map((k) => k.interface), ['ether2', 'ether3', 'ether4'])
  assert.match(p.skipped[2].why, /tagged VLANs \(50\)/)
})
