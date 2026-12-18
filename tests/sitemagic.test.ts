// Run from the repo root: node --test tests/sitemagic.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { cleanPlan, stateOf, steps } from '../src/ui/src/lib/sitemagic.ts'

const KEY = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
// made-up sites (RFC 5737 / private addresses, example.net names)
const plan = {
  problems: [], ready: true, range: '10.255.252.0/22', links: 1,
  sites: [
    { id: '', name: 'Main', endpoint: 'home.example.net', subnets: ['192.168.1.0/24'], publicKey: null, transfer: ['10.255.252.1/30'], step: 'key', intent: { kind: 'site-magic-key', listen_port: 13233 } },
    { id: 'a1', name: 'Cabin', endpoint: '203.0.113.9', subnets: ['192.168.2.0/24'], publicKey: KEY, transfer: ['10.255.252.2/30'], step: 'tunnels', intent: null },
    { id: 'b2', name: 'Office', endpoint: null, subnets: [], publicKey: null, transfer: [], step: 'key', intent: { kind: 'site-magic-key', listen_port: 13233 } },
    { id: 'c3', name: 'Evil', intent: { kind: 'set-service', name: 'telnet', enabled: true } },
    { name: 'no id' },
  ],
}

test('cleanPlan drops malformed sites and any intent that is not Site Magic', () => {
  const p = cleanPlan(plan)
  assert.deepEqual(p.sites.map((s) => s.id), ['', 'a1', 'b2', 'c3'])
  assert.equal(p.sites[3].intent, null)
  assert.equal(p.ready, true)
  assert.deepEqual(cleanPlan(null), { problems: [], ready: false, range: '', links: 0, sites: [] })
})

test('steps: keys before tunnels, the main router last in its round', () => {
  const p = cleanPlan(plan)
  assert.deepEqual(steps(p).map((s) => [s.site.id, s.round]), [['b2', 1], ['', 1]])
  const two = cleanPlan({ ...plan, sites: [{ ...plan.sites[0], publicKey: KEY, step: 'tunnels', intent: { kind: 'site-magic', addresses: [], peers: [], routes: [] } }, { ...plan.sites[1], intent: { kind: 'site-magic', addresses: [], peers: [], routes: [] } }] })
  assert.deepEqual(steps(two).map((s) => [s.site.id, s.round]), [['a1', 2], ['', 2]])
})

test('stateOf reads each site', () => {
  const p = cleanPlan(plan)
  assert.equal(stateOf(p.sites[0], p), 'Step 1: create keys')
  assert.equal(stateOf(p.sites[1], p), 'Waiting for the other sites’ keys')
  assert.equal(stateOf(p.sites[0], { ...p, ready: false }), 'Blocked')
})
