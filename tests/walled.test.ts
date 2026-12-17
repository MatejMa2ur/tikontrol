// Run from the repo root: node --test tests/walled.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { wgHost, wgNet, wgIntent, wgRows, quotaText, quotaOk, rateOk } from '../src/ui/src/lib/walled.ts'

test('hosts, networks and lists become the right intent', () => {
  assert.equal(wgHost('*.Example.net.'), '*.example.net')
  assert.equal(wgHost('*.net'), undefined)
  assert.equal(wgHost('http://example.net/'), undefined)
  assert.equal(wgNet('198.51.100.0/24'), '198.51.100.0/24')
  assert.equal(wgNet('203.0.113.7'), '203.0.113.7/32')
  assert.equal(wgNet('198.51.100.1/24'), undefined, 'host bits set')
  assert.equal(wgNet('0.0.0.0/0'), undefined)
  assert.equal(wgNet('10.0.0.0/7'), undefined)
  assert.equal(wgNet('010.0.0.0/8'), undefined)
  for (const lan of ['192.168.88.0/24', '10.0.0.0/8', '172.16.5.0/24', '100.64.0.0/16', '100.0.0.0/8', '127.0.0.1', '169.254.1.0/24', '224.0.0.0/8']) assert.equal(wgNet(lan), undefined, lan)
  assert.equal(wgHost('*.co.uk'), undefined)
  assert.equal(wgHost('*.example.co.uk'), '*.example.co.uk')
  assert.deepEqual(wgIntent(' example.net '), { kind: 'walled-garden', host: 'example.net' })
  assert.deepEqual(wgIntent('198.51.100.0/24'), { kind: 'walled-garden', address: '198.51.100.0/24' })
  assert.deepEqual(wgIntent('list:pay-sites'), { kind: 'walled-garden', address_list: 'pay-sites' })
  for (const bad of ['', '8.8.8.8/0', 'list:a;b', 'exa mple.net', 'example.net/path']) assert.equal(typeof wgIntent(bad), 'string', bad)
})

test('router rows: ours by tag, hand-made kept read-only, dynamic left out', () => {
  const rows = wgRows(
    [{ 'dst-host': '*.example.net', comment: 'tik:wg:*.example.net' }, { 'dst-host': 'portal.example.org', dynamic: 'true' }, { 'dst-host': 'by.hand.example', disabled: 'true' }],
    [{ 'dst-address': '198.51.100.0/24', comment: 'tik:wg:198.51.100.0/24' }, { 'dst-address-list': 'pay', comment: 'tik:wg:pay' }],
  )
  assert.deepEqual(rows.map((r) => [r.key, r.what, r.type, r.ours, r.disabled]), [
    ['*.example.net', '*.example.net', 'host', true, false],
    ['by.hand.example', 'by.hand.example', 'host', false, true],
    ['198.51.100.0/24', '198.51.100.0/24', 'address', true, false],
    ['pay', 'list pay', 'list', true, false],
  ])
  assert.deepEqual(wgRows(undefined, null), [])
})

test('voucher quota and speed fields', () => {
  assert.equal(quotaText('1073741824'), '1G')
  assert.equal(quotaText(524288000), '500M')
  assert.equal(quotaText('0'), '')
  assert.ok(quotaOk('') && quotaOk('1G') && quotaOk('500M'))
  assert.ok(!quotaOk('1 G') && !quotaOk('1X') && !quotaOk('G'))
  assert.ok(rateOk('') && rateOk('10M') && rateOk('512k'))
  assert.ok(!rateOk('0') && !rateOk('0M') && !rateOk('00') && !rateOk('00M') && !rateOk('10Mb'))
})
