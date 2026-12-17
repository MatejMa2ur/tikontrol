// Run from the repo root: node --test tests/invite.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { expiresIn, inviteLink, tokenFromHash } from '../src/ui/src/lib/invite.ts'

const T = `tikinv_${'ab12'.repeat(16)}`

test('the token only ever goes in the fragment', () => {
  assert.equal(inviteLink('https://tik.example.net', T), `https://tik.example.net/invite#${T}`)
  assert.equal(inviteLink('https://tik.example.net:8443', T), `https://tik.example.net:8443/invite#${T}`)
  assert.equal(inviteLink('https://tik.example.net/', T), '', 'an origin, not a URL with a path')
  assert.equal(inviteLink('https://tik.example.net', 'tikinv_short'), '')
  assert.equal(inviteLink('javascript:alert(1)', T), '')
})

test('only a well-formed token is read from the fragment', () => {
  assert.equal(tokenFromHash(`#${T}`), T)
  assert.equal(tokenFromHash(`#${T.toUpperCase()}`), '')
  assert.equal(tokenFromHash('#/dashboard'), '')
  assert.equal(tokenFromHash(`#${T}&x=1`), '')
  assert.equal(tokenFromHash(''), '')
})

test('expiry is shown in hours or minutes', () => {
  assert.equal(expiresIn(1000 + 23 * 3600 + 5, 1000), 'in 23 h')
  assert.equal(expiresIn(1000 + 120, 1000), 'in 2 min')
  assert.equal(expiresIn(1000 + 10, 1000), 'in 1 min')
  assert.equal(expiresIn(999, 1000), 'expired')
})
