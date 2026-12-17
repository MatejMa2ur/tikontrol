// Run from the repo root: node --test tests/whatsnew.test.ts
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { cardFor, earlier, latest, parse, releases, type Release } from '../src/ui/src/lib/whatsnew.ts'

const card = (version: string): Release => ({ version, date: '2026-01-01', items: [] })
const list = [card('2.0.0'), card('1.0.0'), card('0.3.0'), card('0.2.0')]
const v = (r: Release | null) => r?.version ?? null

test('parse reads plain, v-prefixed and pre-release versions only', () => {
  assert.deepEqual(parse('1.2.3'), [1, 2, 3])
  assert.deepEqual(parse('v0.10.0'), [0, 10, 0])
  assert.deepEqual(parse('0.2.0-rc.1'), [0, 2, 0])
  assert.deepEqual(parse('1.0.0+build.5'), [1, 0, 0])
  for (const bad of [null, undefined, '', '1.2', '1.2.3.4', 'x.y.z', '1.2.3 junk']) assert.equal(parse(bad), null, String(bad))
})

test('a fresh install or an unreadable last version shows nothing', () => {
  assert.equal(cardFor('0.2.0', null, list), null)
  assert.equal(cardFor('0.2.0', 'garbage', list), null)
  assert.equal(cardFor('nonsense', '0.1.0', list), null)
})

test('before 1.0 a minor bump is major, after it only the first number', () => {
  assert.equal(v(cardFor('0.2.0', '0.1.0', list)), '0.2.0')
  assert.equal(v(cardFor('0.3.0', '0.2.4', list)), '0.3.0')
  assert.equal(v(cardFor('1.0.0', '0.3.0', list)), '1.0.0')
  assert.equal(cardFor('1.1.0', '1.0.0', list), null, '1.x minor bumps are not major')
  assert.equal(v(cardFor('2.0.0', '1.9.9', list)), '2.0.0')
})

test('patch releases, the same version and downgrades show nothing', () => {
  assert.equal(cardFor('0.2.1', '0.2.0', list), null)
  assert.equal(cardFor('0.2.0', '0.2.0', list), null)
  assert.equal(cardFor('0.1.0', '0.2.0', list), null)
  assert.equal(cardFor('0.2.0', '0.2.0-rc.1', list), null, 'the final release after its candidate')
})

test('a patch of a new line still shows that line\'s card', () => {
  assert.equal(v(cardFor('0.2.3', '0.1.0', list)), '0.2.0')
  assert.equal(v(cardFor('v0.2.1', 'v0.1.5', list)), '0.2.0')
})

test('skipping several major releases shows the newest card', () => {
  assert.equal(v(cardFor('2.0.0', '0.1.0', list)), '2.0.0')
  assert.equal(v(cardFor('1.4.2', '0.1.0', list)), '1.0.0')
  // a line without its own entry falls back to the newest skipped one
  assert.equal(v(cardFor('0.4.0', '0.1.0', list)), '0.3.0')
  assert.equal(cardFor('0.4.0', '0.3.1', list), null, 'nothing newer than the last seen line')
})

test('latest gives the card of the current line for Settings', () => {
  assert.equal(v(latest('0.2.5', list)), '0.2.0')
  assert.equal(v(latest('1.3.0', list)), '1.0.0')
  assert.equal(latest('0.1.0', list), null)
  assert.equal(latest('0.9.0', list), null)
})

test('the real entries are well-formed and newest first', () => {
  const pkg = JSON.parse(readFileSync(new URL('../src/ui/package.json', import.meta.url), 'utf8')).version
  assert.ok(parse(pkg))
  const icons = new Set([...readFileSync(new URL('../src/ui/src/lib/Icon.svelte', import.meta.url), 'utf8').matchAll(/^ {4}'?([\w-]+)'?:/gm)].map((m) => m[1]))
  let prev: number[] | null = null
  for (const r of releases) {
    const p = parse(r.version)
    assert.ok(p && p[2] === 0, `${r.version} is an X.Y.0 release`)
    assert.match(r.date, /^\d{4}-\d{2}-\d{2}$/)
    assert.ok(r.items.length >= 3 && r.items.length <= 6, `${r.version}: 3 to 6 items`)
    for (const i of r.items) {
      assert.ok(icons.has(i.icon), `${r.version}: icon ${i.icon} exists`)
      assert.ok(i.title.length > 0 && i.title.length <= 40, `${r.version}: short title "${i.title}"`)
      assert.ok(i.text.length > 0 && i.text.length <= 140, `${r.version}: short text "${i.text}"`)
      assert.doesNotMatch(`${i.title} ${i.text}`, /unifi|ubiquiti/i, 'no comparisons in the card')
    }
    if (prev) assert.ok(p[0] < prev[0] || (p[0] === prev[0] && p[1] < prev[1]), 'newest first')
    prev = p
  }
})

test('earlier lists older cards, newest first, without the current one', () => {
  assert.deepEqual(earlier('1.0.2', list).map(v), ['0.3.0', '0.2.0'])
  assert.deepEqual(earlier('0.2.0', list).map(v), [])
  assert.deepEqual(earlier('nonsense', list), [])
})

test('a browser coming from 0.1.0 sees the 0.2 card', () => {
  assert.equal(v(cardFor('0.2.0', '0.1.0')), '0.2.0')
  assert.equal(v(cardFor('0.2.3', '0.1.0')), '0.2.0')
})
