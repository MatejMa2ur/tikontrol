// Run from the repo root: node --test tests/firmware.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { installedOf, olderPackages, parseNpk, rollbackTargets } from '../src/ui/src/lib/firmware.ts'

test('parseNpk reads version and architecture', () => {
  assert.deepEqual(parseNpk('routeros-7.19.4-arm64.npk'), { version: '7.19.4', arch: 'arm64' })
  assert.deepEqual(parseNpk('flash/routeros-7.18-arm.npk'), { version: '7.18', arch: 'arm' })
  assert.deepEqual(parseNpk('routeros-7.21beta3-mipsbe.npk'), { version: '7.21beta3', arch: 'mipsbe' })
  assert.deepEqual(parseNpk('routeros-7.19.4.npk'), { version: '7.19.4', arch: 'x86' })
  assert.equal(parseNpk('wifi-qcom-7.19.4-arm64.npk'), undefined, 'not the main package')
  assert.equal(parseNpk('routeros-7.21alpha1-arm64.npk'), undefined, 'the server refuses alpha builds')
  assert.equal(parseNpk('routeros-arm64.npk'), undefined)
  assert.equal(parseNpk('routeros-7.19.4-arm64.npk.txt'), undefined)
  assert.equal(parseNpk(undefined as any), undefined)
})

test('rollbackTargets: older versions for this architecture, newest first, flagged below the API minimum', () => {
  const files = [
    { name: 'routeros-7.19.4-arm64.npk', type: 'package', size: 13_000_000 },
    { name: 'routeros-7.20-arm64.npk', type: 'package' }, // the installed one
    { name: 'routeros-7.21-arm64.npk', type: 'package' }, // newer
    { name: 'routeros-7.17.2-arm64.npk', type: 'package' },
    { name: 'routeros-7.19.4-arm.npk', type: 'package' }, // other architecture
    { name: 'routeros-7.20rc2-arm64.npk', type: 'package' },
    { name: 'pub/routeros-7.19.4-arm64.npk', type: 'package' }, // same version twice
    { name: 'backup.rsc' },
  ]
  const t = rollbackTargets(files, '7.20', 'arm64')
  assert.deepEqual(t.map((x) => x.version), ['7.20rc2', '7.19.4', '7.17.2'])
  assert.equal(t[1].size, 13_000_000)
  assert.deepEqual(t.map((x) => x.supported), [true, true, false])
  assert.deepEqual(rollbackTargets(files, '7.20').map((x) => x.version), ['7.20rc2', '7.19.4', '7.17.2'], 'any arch when unknown')
  assert.deepEqual(rollbackTargets(null, '7.20', 'arm64'), [])
  const pc = [{ name: 'routeros-7.19.4.npk' }, { name: 'routeros-7.19.3-arm64.npk' }]
  assert.deepEqual(rollbackTargets(pc, '7.20', 'x86_64').map((x) => x.version), ['7.19.4'], 'x86_64 uses the package without an arch')
  assert.deepEqual(rollbackTargets(pc, '7.20', 'x86').map((x) => x.version), ['7.19.4'])
  assert.deepEqual(rollbackTargets([{ name: 'routeros-7.20rc10-arm64.npk' }, { name: 'routeros-7.20rc2-arm64.npk' }], '7.20', 'arm64').map((x) => x.version), ['7.20rc10', '7.20rc2'])
  assert.deepEqual(rollbackTargets(files, '', 'arm64'), [])
})

test('installedOf strips the channel', () => {
  assert.equal(installedOf('7.20.1 (stable)'), '7.20.1')
  assert.equal(installedOf(undefined), '')
})

test('olderPackages counts every older routeros package file, any architecture', () => {
  const files = [{ name: 'routeros-7.19.4-arm64.npk' }, { name: 'pub/routeros-7.19.4-arm64.npk' }, { name: 'routeros-7.18-arm.npk' }, { name: 'routeros-7.20-arm64.npk' }, { name: 'wifi-qcom-7.19.4-arm64.npk' }]
  assert.deepEqual(olderPackages(files, '7.20'), ['routeros-7.19.4-arm64.npk', 'pub/routeros-7.19.4-arm64.npk', 'routeros-7.18-arm.npk'])
  assert.deepEqual(olderPackages(files, ''), [])
  assert.deepEqual(olderPackages(undefined, '7.20'), [])
})
