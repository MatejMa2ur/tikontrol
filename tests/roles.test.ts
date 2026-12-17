// Run from the repo root: node --test tests/roles.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ROLES, ROLE_HELP, ROLE_LABEL, atLeast } from '../src/ui/src/lib/roles.ts'

test('roles are ordered like the server and unknown roles get nothing', () => {
  assert.deepEqual(ROLES, ['viewer', 'hotspot', 'site-admin', 'admin'])
  assert.equal(atLeast('admin', 'site-admin'), true)
  assert.equal(atLeast('site-admin', 'site-admin'), true)
  assert.equal(atLeast('hotspot', 'site-admin'), false)
  assert.equal(atLeast('viewer', 'hotspot'), false)
  for (const bad of [undefined, null, '', 'root', 'Admin']) assert.equal(atLeast(bad, 'viewer'), false, String(bad))
  for (const r of ROLES) assert.ok(ROLE_LABEL[r] && ROLE_HELP[r])
})
