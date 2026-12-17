// Run from the repo root: node --test tests/devices.test.ts
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { DEVICES, deviceOf, normModel, parsePorts, portsOf, unplacedLabel } from '../src/ui/src/lib/devices.ts'
import { faceOf } from '../src/ui/src/lib/hardware.ts'

const names = (model: string, ethernet: { name: string; 'default-name'?: string }[] = []) =>
  portsOf(faceOf({ model, ports: ethernet.length }), ethernet)

test('the catalogue is broad and every code finds exactly its own row', () => {
  assert.ok(DEVICES.length >= 100, `${DEVICES.length} models`)
  for (const d of DEVICES) {
    for (const code of d.codes) {
      const hits = DEVICES.filter((x) => x.match.test(code))
      assert.deepEqual(hits.map((h) => h.name), [d.name], code)
      // product codes add packaging suffixes and kits add a modem; both still find the board
      for (const variant of [`${code}-IN`, `${code}RM`, `${code}-TC`, `${code}&EG18-EA`])
        assert.equal(deviceOf(variant)?.name, d.name, variant)
    }
    assert.ok(d.groups.length > 0 && d.groups.every((g) => g.count > 0), d.name)
  }
})

test('outdoor and indoor twins stay apart, unknown codes match nothing', () => {
  assert.equal(deviceOf('CRS305-1G-4S+')?.name, 'CRS305-1G-4S+')
  assert.equal(deviceOf('CRS305-1G-4S+OUT')?.name, 'FiberBox Plus')
  assert.equal(deviceOf('RB5009UPr+S+OUT')?.form, 'outdoor')
  assert.equal(deviceOf('RBD52G-5HacD2HnD-TC')?.name, 'hAP ac²')
  assert.equal(deviceOf('RBD52G-5HacD2HnDX'), undefined)
  assert.equal(deviceOf('CHR'), undefined)
  assert.equal(deviceOf(undefined), undefined)
})

test('every model is in the research list', () => {
  const doc = readFileSync(new URL('../docs/research/devices.md', import.meta.url), 'utf8')
  for (const d of DEVICES) assert.ok(doc.includes(`| ${d.codes.join(', ')} |`), d.codes.join(', '))
})

test('port groups parse speed, PoE, rows and numbering', () => {
  assert.deepEqual(parsePorts('1e2.5G:in 7e1G:io 1s+ 4sfp#9 24e1G:in@1:out@2,24/2'), [
    { kind: 'ether', count: 1, speed: '2.5G', poe: 'in', rows: 1, start: 1 },
    { kind: 'ether', count: 7, speed: '1G', poe: 'io', rows: 1, start: 2 },
    { kind: 'sfp+', count: 1, speed: '10G', rows: 1, start: 1 },
    { kind: 'sfp', count: 4, speed: '1G', rows: 1, start: 9 },
    { kind: 'ether', count: 24, speed: '1G', poeAt: { 1: 'in', 2: 'out', 24: 'out' }, rows: 2, start: 9 },
  ])
  assert.throws(() => parsePorts('3x'), /bad port group/)
  assert.throws(() => parsePorts('5e1G:in@6'), /bad PoE port/)
})

test('portsOf maps slots to default-names and renamed interfaces', () => {
  const s = names('RB5009UG+S+', [
    { name: 'wan', 'default-name': 'ether1' },
    ...[2, 3, 4, 5, 6, 7, 8].map((n) => ({ name: `ether${n}`, 'default-name': `ether${n}` })),
    { name: 'sfp-sfpplus1', 'default-name': 'sfp-sfpplus1' },
  ])
  assert.deepEqual(s.map((x) => x.name), ['ether1', 'ether2', 'ether3', 'ether4', 'ether5', 'ether6', 'ether7', 'ether8', 'sfp-sfpplus1'])
  assert.deepEqual([s[0].iface, s[0].speed, s[0].poe, s[1].speed, s[8].kind, s[8].label], ['wan', '2.5G', 'in', '1G', 'sfp+', 'S+1'])
  const hex = names('RB760iGS')
  assert.deepEqual(hex.map((x) => x.poe ?? '-'), ['in', '-', '-', '-', 'out', '-'])
  assert.deepEqual(hex.map((x) => x.group), [0, 0, 0, 0, 0, 1])
})

test('portsOf: combo, two-row blocks and QSFP breakout lanes', () => {
  const ccr = names('CCR1009-7G-1C-1S+')
  assert.deepEqual(ccr.map((x) => x.name), ['ether1', 'ether2', 'ether3', 'ether4', 'ether5', 'ether6', 'ether7', 'combo1', 'sfp-sfpplus1'])
  assert.equal(ccr[7].kind, 'combo')

  const crs = names('CRS326-24G-2S+')
  const block = crs.filter((x) => x.kind === 'ether')
  assert.equal(block.length, 24)
  // 1 above 2, 3 above 4, …: odd ports on the top row
  assert.deepEqual(block.slice(0, 4).map((x) => [x.name, x.row, x.col]), [['ether1', 0, 0], ['ether2', 1, 0], ['ether3', 0, 1], ['ether4', 1, 1]])
  assert.deepEqual([block[23].name, block[23].row, block[23].col], ['ether24', 1, 11])
  assert.deepEqual([block[0].poe, block[1].poe], ['in', undefined])

  const q = names('CRS504-4XQ', [{ name: 'uplink', 'default-name': 'qsfp28-2-3' }, { name: 'ether1' }])
  assert.deepEqual(q.map((x) => x.name), ['qsfp28-1-1', 'qsfp28-2-1', 'qsfp28-3-1', 'qsfp28-4-1', 'ether1'])
  assert.deepEqual(q[1].lanes, ['qsfp28-2-1', 'qsfp28-2-2', 'qsfp28-2-3', 'qsfp28-2-4'])
  assert.equal(q[1].iface, 'uplink')

  assert.deepEqual(names('CRS112-8G-4S').filter((x) => x.kind === 'sfp').map((x) => x.name), ['sfp9', 'sfp10', 'sfp11', 'sfp12'])
})

test('portsOf keeps ports the catalogue misses and draws unknown models from the router', () => {
  const extra = names('RBD52G-5HacD2HnD', [{ name: 'ether1' }, { name: 'ether6' }])
  assert.deepEqual(extra.map((x) => [x.name, x.group]), [['ether1', 0], ['ether2', 0], ['ether3', 0], ['ether4', 0], ['ether5', 0], ['ether6', 1]])
  const unknown = names('XYZ-FUTURE-1', [{ name: 'ether1' }, { name: 'sfp-sfpplus1' }])
  assert.deepEqual(unknown.map((x) => [x.name, x.kind, x.label]), [['ether1', 'ether', '1'], ['sfp-sfpplus1', 'sfp+', 'S+1']])
  assert.equal(portsOf({ ports: 3 }).length, 3) // nothing reported: a generic box with the port count
})

test('model strings are normalised; the board-name is the fallback', () => {
  assert.equal(normModel('  RouterBOARD 951G-2HnD '), 'RB951G-2HnD')
  assert.equal(deviceOf('RouterBOARD 951G-2HnD')?.name, 'RB951G-2HnD')
  assert.equal(deviceOf(' rbd52g-5hacd2hnd ')?.name, 'hAP ac²')
  assert.equal(deviceOf('RBD52G 5HacD2HnD'), undefined) // a space inside is removed, not a hyphen
  assert.equal(deviceOf('UNKNOWN-1', 'hAP ac^2')?.name, 'hAP ac²')
  assert.equal(deviceOf('UNKNOWN-1', 'L009'), deviceOf('L009UiGS'))
  assert.equal(deviceOf('UNKNOWN-1', 'nothing like it'), undefined)
  assert.equal(faceOf({ model: 'CHR', board: 'hAP ac^2', ports: 5 }).name, 'hAP ac²')
})

test('ports the catalogue does not place get their kind prefix off before the number', () => {
  assert.equal(unplacedLabel('sfp28-1'), 'S28-1')
  assert.equal(unplacedLabel('sfp-sfpplus12'), 'S+12')
  assert.equal(unplacedLabel('qsfp28-2-3'), 'Q2')
  assert.equal(unplacedLabel('ether7'), '7')
  assert.equal(unplacedLabel('wlan1'), 'wlan1')
  const s = names('XYZ-FUTURE-1', [{ name: 'sfp28-1' }, { name: 'sfp28-2' }])
  assert.deepEqual(s.map((x) => x.label), ['S28-1', 'S28-2'])
})

test('interfaces without a default-name are never lost', () => {
  // "ether1" has no default-name and its name is another port's default-name: drawn on its own
  const s = names('RBD52G-5HacD2HnD', [{ name: 'wan', 'default-name': 'ether1' }, { name: 'ether1' }, { name: 'ether2', 'default-name': 'ether2' }])
  assert.equal(s[0].iface, 'wan')
  assert.equal(s.filter((x) => x.iface === 'ether1').length, 1)
  assert.equal(s.at(-1)?.iface, 'ether1')
})

test('case colours and console kinds checked against product photos', () => {
  for (const code of ['L009UiGS', 'L009UiGS-2HaxD', 'RB2011UiAS', 'RB2011UiAS-2HnD', 'RB2011iLS', 'RB2011iL']) assert.equal(deviceOf(code)?.body, 'red', code)
  assert.equal(deviceOf('RB3011UiAS')?.body, 'black')
  assert.equal(faceOf({ model: 'L009UiGS', ports: 9 }).dark, true) // light ink on red
  assert.equal(deviceOf('CRS309-1G-8S+')?.consoleKind, 'db9')
  assert.equal(deviceOf('RB4011iGS+')?.consoleKind, undefined)
})
