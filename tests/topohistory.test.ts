// Run from the repo root: node --test tests/topohistory.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { changePoints, cleanSnaps, diffLinks, linkKey, linksNow } from '../src/ui/src/lib/topohistory.ts'

// made-up neighbours
const sw = { interface: 'ether2', identity: 'Test switch', mac: '02:00:00:00:00:01', board: 'CRS-test', address: '192.0.2.2' }
const ap = { interface: 'ether3,bridge', identity: 'Test AP', mac: '02:00:00:00:00:02', board: 'AP-test', address: '192.0.2.3' }

test('linkKey: MAC (any case) plus the port, without the bridge part', () => {
  assert.equal(linkKey(ap), '02:00:00:00:00:02@ether3')
  assert.equal(linkKey({ ...ap, mac: ap.mac.toLowerCase(), interface: 'ether3' }), linkKey(ap))
  assert.notEqual(linkKey({ ...ap, interface: 'ether4' }), linkKey(ap))
})

test('cleanSnaps drops malformed entries, sorts by time and converts milliseconds', () => {
  assert.deepEqual(cleanSnaps(null), [])
  assert.deepEqual(cleanSnaps('<html>'), [])
  assert.deepEqual(cleanSnaps({ snaps: 'x' }), [])
  const s = cleanSnaps({ snaps: [{ t: 2000, links: [sw] }, { t: 'x', links: [] }, { t: 1000, links: [ap, { foo: 1 }] }, { t: 1_700_000_000_000, links: [] }, { t: 5 }] })
  assert.deepEqual(s.map((x) => x.t), [1000, 2000, 1_700_000_000])
  assert.equal(s[0].links.length, 1, 'a link with neither MAC nor identity is dropped')
  assert.equal(s[0].links[0].interface, 'ether3,bridge')
})

test('changePoints keeps the first snapshot and each one whose links differ from the one before', () => {
  const snaps = [{ t: 1, links: [sw] }, { t: 2, links: [{ ...sw, address: '192.0.2.9' }] }, { t: 3, links: [sw, ap] }, { t: 4, links: [ap, sw] }, { t: 5, links: [sw] }]
  assert.deepEqual(changePoints(snaps).map((s) => s.t), [1, 3, 5])
  assert.deepEqual(changePoints([]), [])
})

test('diffLinks: added since then, removed since then, kept', () => {
  const moved = { ...ap, interface: 'ether5' }
  const d = diffLinks([sw, ap], [sw, moved])
  assert.deepEqual(d.added, [moved], 'a device on another port counts as a new link')
  assert.deepEqual(d.removed, [ap])
  assert.deepEqual(d.kept, [sw])
  assert.deepEqual(diffLinks([], []), { added: [], removed: [], kept: [] })
})

test('linksNow maps /ip/neighbor rows and skips empty ones', () => {
  const l = linksNow([{ interface: 'ether2,bridge', identity: 'x', 'mac-address': '02:00:00:00:00:09', board: 'b', address: '192.0.2.9' }, {}, null])
  assert.deepEqual(l, [{ interface: 'ether2,bridge', identity: 'x', mac: '02:00:00:00:00:09', board: 'b', address: '192.0.2.9' }])
  assert.deepEqual(linksNow(undefined as any), [])
})
