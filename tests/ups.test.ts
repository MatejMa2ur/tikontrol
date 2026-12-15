// Run from the repo root: node --test tests/ups.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { limitCli, rosDuration, rosLimit, thresholdProblem, thresholds } from '../src/ui/src/lib/ups.ts'

test('rosDuration reads RouterOS durations, including zero', () => {
  assert.equal(rosDuration('0s'), 0)
  assert.equal(rosDuration('5m'), 300)
  assert.equal(rosDuration('1h30m'), 5400)
  assert.equal(rosDuration('1w2d'), 9 * 86400)
  assert.equal(rosDuration('1d2h3m4s'), 93784)
  assert.equal(rosDuration('500ms'), 0)
  assert.equal(rosDuration('1m500ms'), 60)
  assert.equal(rosDuration('00:20:00'), 1200)
  assert.equal(rosDuration('1d00:05:00'), 86700)
  assert.equal(rosDuration('120'), 120)
  assert.equal(rosDuration(90), 90)
  assert.equal(rosDuration('5x'), undefined)
  assert.equal(rosDuration('m5'), undefined)
  assert.equal(rosDuration(''), undefined)
  assert.equal(rosDuration(undefined), undefined)
  assert.equal(rosDuration(-1), undefined)
})

test('rosLimit reads never and durations', () => {
  assert.equal(rosLimit('never'), 'never')
  assert.equal(rosLimit('Never'), 'never')
  assert.equal(rosLimit('20m'), 20)
  assert.equal(rosLimit('90s'), 2)
  assert.equal(rosLimit('soon'), undefined)
  assert.equal(limitCli('never'), 'never')
  assert.equal(limitCli(5), '5m')
})

test('thresholds in minutes or never, RouterOS defaults when unreadable', () => {
  assert.deepEqual(thresholds({ 'offline-time': '5m', 'min-runtime': '20m' }), { offline: 5, runtime: 20, known: true })
  assert.deepEqual(thresholds({ 'offline-time': '0s', 'min-runtime': 'never' }), { offline: 0, runtime: 'never', known: true })
  assert.deepEqual(thresholds({}), { offline: 0, runtime: 'never', known: false })
})

test('thresholdProblem enforces the ranges and accepts never', () => {
  assert.equal(thresholdProblem(0, 0), '')
  assert.equal(thresholdProblem(1440, 120), '')
  assert.equal(thresholdProblem('never', 'never'), '')
  assert.match(thresholdProblem(1441, 10), /Offline/)
  assert.match(thresholdProblem(-1, 10), /Offline/)
  assert.match(thresholdProblem(1.5, 10), /Offline/)
  assert.match(thresholdProblem(5, 121), /runtime/)
  assert.match(thresholdProblem(5, NaN), /runtime/)
})
