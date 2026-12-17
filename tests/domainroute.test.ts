// Run from the repo root: node --test tests/domainroute.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { domainRoutes, parseDomains, ROUTE_NAME } from '../src/ui/src/lib/domainroute.ts'

test('domains are normalised, deduplicated and checked like the server does', () => {
  assert.deepEqual(parseDomains('Example.com, *.example.net\nexample.com.'), ['example.com', 'example.net'])
  assert.equal(parseDomains(''), 'Give at least one domain.')
  assert.match(String(parseDomains('com')), /top-level/)
  assert.match(String(parseDomains('exa_mple.com')), /not a domain/)
  assert.match(String(parseDomains('-bad.example.com')), /not a domain/)
  assert.match(String(parseDomains(Array.from({ length: 17 }, (_, i) => `d${i}.example.com`).join(','))), /16/)
  assert.ok(ROUTE_NAME.test('stream_1') && !ROUTE_NAME.test('a b') && !ROUTE_NAME.test('x'.repeat(21)))
})

test('routes are read back from their tik:droute tags only', () => {
  const raw = {
    routes: [{ comment: 'tik:droute:stream', gateway: '203.0.113.1%ether2' }, { comment: 'tik:droute:news', gateway: 'vpn1' }, { comment: 'defconf', gateway: '198.51.100.1' }],
    dnsStatic: [{ name: 'example.com', comment: 'tik:droute:stream' }, { name: 'example.net', comment: 'tik:droute:stream' }, { name: 'example.org', comment: 'tik:droute:news' }, { name: 'nas.lan', comment: 'tik:dns:nas.lan' }, { name: 'x', comment: 'tik:droute:bad name' }],
  }
  assert.deepEqual(domainRoutes(raw), [
    { name: 'stream', domains: ['example.com', 'example.net'], via: '203.0.113.1 on ether2', table: 'tik-droute-stream' },
    { name: 'news', domains: ['example.org'], via: 'vpn1', table: 'tik-droute-news' },
  ])
  assert.deepEqual(domainRoutes({}), [])
})
