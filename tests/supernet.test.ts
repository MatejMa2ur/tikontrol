// Run from the repo root: node --test tests/supernet.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { cleanSites, insideSupernet, siteClash, subnetFor, suggest, supernetProblem } from '../src/ui/src/lib/pool.ts'

// made-up sites and subnets
const sites = [
  { id: '', name: 'Home', subnets: ['192.168.88.0/24'] },
  { id: 'a1', name: 'Cabin', subnets: ['192.168.10.0/24', '10.20.10.0/24'] },
  { id: 'b2', name: 'Office', subnets: ['10.20.0.0/22'] },
]

test('supernetProblem: private IPv4 networks /8 to /24 only', () => {
  assert.equal(supernetProblem(''), '')
  assert.equal(supernetProblem('10.0.0.0/8'), '')
  assert.equal(supernetProblem('10.20.0.0/16'), '')
  assert.equal(supernetProblem('172.16.0.0/12'), '')
  assert.equal(supernetProblem('192.168.4.0/24'), '')
  assert.match(supernetProblem('10.20.0.0/25'), /\/8 to \/24/)
  assert.match(supernetProblem('10.0.0.0/7'), /\/8 to \/24/)
  assert.match(supernetProblem('10.20.1.0/16'), /use 10\.20\.0\.0\/16/)
  assert.match(supernetProblem('8.8.0.0/16'), /private/)
  assert.match(supernetProblem('172.0.0.0/8'), /private/)
  assert.match(supernetProblem('192.168.0.0/8'), /use 192\.0\.0\.0\/8|private/)
  assert.match(supernetProblem('hello'), /network/)
  assert.match(supernetProblem('300.1.1.0/24'), /network/)
  assert.match(supernetProblem('010.0.0.0/8'), /network/)
})

test('suggest skips subnets other sites use', () => {
  const others = sites.filter((s) => s.id !== '').flatMap((s) => s.subnets)
  assert.deepEqual(suggest([], ['192.168.88.1/24'], others), { vlan: 20, subnet: '192.168.20.0/24' })
  // unchanged without other sites
  assert.deepEqual(suggest([], ['192.168.88.1/24']), { vlan: 10, subnet: '192.168.10.0/24' })
})

test('suggest stays inside the supernet', () => {
  const others = ['10.20.0.0/22', '10.20.10.0/24']
  assert.deepEqual(suggest([], [], others, '10.20.0.0/16'), { vlan: 20, subnet: '10.20.20.0/24' })
  assert.deepEqual(suggest([20], [], others, '10.20.0.0/16'), { vlan: 30, subnet: '10.20.30.0/24' })
  // a /24 supernet holds one /24: VLAN IDs no longer map to the third octet
  assert.deepEqual(suggest([], [], [], '192.168.7.0/24'), { vlan: 10, subnet: '192.168.7.0/24' })
  assert.deepEqual(suggest([], ['192.168.7.1/24'], [], '192.168.7.0/24'), { vlan: 10, subnet: '' }, 'nothing left')
  // an invalid supernet is ignored
  assert.deepEqual(suggest([], [], [], '8.8.0.0/16'), { vlan: 10, subnet: '192.168.10.0/24' })
})

test('subnetFor: the VLAN slot when free, else the first free /24', () => {
  assert.equal(subnetFor(30, [], ''), '192.168.30.0/24')
  assert.equal(subnetFor(30, ['192.168.30.1/24'], ''), '192.168.0.0/24')
  assert.equal(subnetFor(30, ['192.168.0.0/23'], '192.168.0.0/22'), '192.168.2.0/24')
  assert.equal(subnetFor(5, [], '10.20.0.0/16'), '10.20.5.0/24')
  assert.equal(subnetFor(300, [], '10.0.0.0/8'), '10.0.0.0/24', 'a VLAN above 254 gets the first free slot')
  assert.equal(subnetFor(1, ['192.168.9.0/24'], '192.168.9.0/24'), undefined)
})

test('siteClash names the other site, never the current one', () => {
  assert.deepEqual(siteClash('10.20.2.0/24', sites, ''), { site: 'Office', subnet: '10.20.0.0/22' })
  assert.deepEqual(siteClash('192.168.10.128/25', sites, ''), { site: 'Cabin', subnet: '192.168.10.0/24' })
  assert.equal(siteClash('192.168.88.0/24', sites, ''), undefined, 'the current site is left to the local check')
  assert.deepEqual(siteClash('192.168.88.0/24', sites, 'a1'), { site: 'Home', subnet: '192.168.88.0/24' })
  assert.equal(siteClash('10.99.0.0/24', sites, ''), undefined)
})

test('insideSupernet and cleanSites', () => {
  assert.ok(insideSupernet('10.20.5.0/24', '10.20.0.0/16'))
  assert.ok(!insideSupernet('10.21.5.0/24', '10.20.0.0/16'))
  assert.ok(insideSupernet('10.21.5.0/24', ''))
  assert.deepEqual(cleanSites('<html>'), [])
  assert.deepEqual(cleanSites({ sites: [{ id: 'x', name: 'X', subnets: ['10.0.0.0/24', 'junk', 5] }, { name: 'no id' }] }), [{ id: 'x', name: 'X', subnets: ['10.0.0.0/24'] }])
})
