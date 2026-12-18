// Run from the repo root: node --test tests/i18n.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { readFileSync } from 'node:fs'
import { LANGS, isLang, paramsIn, pickLang, translate, type Key } from '../src/ui/src/lib/i18n.ts'
import { en } from '../src/ui/src/lib/i18n/en.ts'

const keys = Object.keys(en).sort() as Key[]

test('every language has every key, and no extra ones', () => {
  for (const [code, l] of Object.entries(LANGS)) assert.deepEqual(Object.keys(l.dict).sort(), keys, code)
})

test('every translation has the same {params} as English', () => {
  for (const [code, l] of Object.entries(LANGS)) for (const k of keys) assert.deepEqual(paramsIn(l.dict[k]), paramsIn(en[k]), `${code} ${k}`)
})

test('no translation is empty or left with markup', () => {
  for (const [code, l] of Object.entries(LANGS)) for (const k of keys) {
    assert.ok(l.dict[k].trim(), `${code} ${k} is empty`)
    assert.ok(!/[<>]/.test(l.dict[k]), `${code} ${k} has markup: strings are shown as text, never as HTML`)
  }
})

test('params are filled in, unknown ones left as they are', () => {
  assert.equal(translate('en', 'bar.signedInAs', { user: 'admin' }), 'Signed in as admin')
  assert.equal(translate('de', 'sys.days', { n: 7 }), '7 Tage')
  assert.equal(translate('sk', 'sys.matchOf', { match: 2, total: 3 }), '2 z 3 sa zhoduje')
  assert.equal(translate('en', 'sys.days'), '{n} days')
  // a value that looks like a placeholder is not expanded again
  assert.equal(translate('en', 'bar.routerUser', { user: '{group}', group: 'g', policies: 'read' }), 'Router user {group} (group g): read')
})

test('language choice: stored, then the browser, then English', () => {
  assert.equal(pickLang('cs', ['de-DE']), 'cs')
  assert.equal(pickLang(null, ['fr-FR', 'de-AT', 'sk']), 'de')
  assert.equal(pickLang('xx', ['SK-sk']), 'sk')
  assert.equal(pickLang(undefined, ['fr']), 'en')
  assert.equal(pickLang('__proto__', []), 'en')
  assert.ok(!isLang('toString'))
})

test('the legal notice stays English only', () => {
  const legal = readFileSync(new URL('../src/ui/src/lib/legal.ts', import.meta.url), 'utf8')
  assert.match(legal, /English only/)
  for (const l of Object.values(LANGS)) assert.ok(!Object.values(l.dict).some((s) => s.includes('Mikrotīkls')))
})
