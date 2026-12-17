// Run from the repo root: node --test tests/speedtest.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { fromUtc, toUtc } from '../src/ui/src/lib/speedtest.ts'

test('local slots map to UTC across midnight and the week', () => {
  assert.deepEqual(toUtc(3, 0, 60), { hour: 2, day: 0 })
  assert.deepEqual(toUtc(0, 0, 120), { hour: 22, day: 6 }, 'Monday 00:00 at UTC+2 is Sunday 22:00 UTC')
  assert.deepEqual(toUtc(23, 6, -300), { hour: 4, day: 0 }, 'Sunday 23:00 at UTC-5 is Monday 04:00 UTC')
  for (const off of [-600, -300, 0, 60, 120, 540]) for (let d = 0; d < 7; d++) for (let h = 0; h < 24; h++) {
    const u = toUtc(h, d, off)
    assert.ok(u.hour >= 0 && u.hour < 24 && u.day >= 0 && u.day < 7)
    assert.deepEqual(fromUtc(u.hour, u.day, off), { hour: h, day: d })
  }
})
