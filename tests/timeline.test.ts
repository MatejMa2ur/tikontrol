// Run from the repo root: node --test tests/timeline.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { dayOf, only, parseTime, timeline } from '../src/ui/src/lib/timeline.ts'

// made-up clients and times (local time, so the day grouping holds in any time zone)
const ME = 'AA:BB:CC:00:00:01'
const clients = [{ mac: ME, name: 'Test laptop' }, { mac: 'AA:BB:CC:00:00:02', name: 'Test TV' }]
const at = (d: number, h: number, m = 0) => new Date(2026, 0, d, h, m).getTime() / 1000
const NOW = at(12, 18)
const ev = (time: string, text: string, extra = {}) => ({ time, cat: 'WiFi', level: 'info', text, ...extra })

test('parseTime: RouterOS log time formats, local time', () => {
  assert.equal(parseTime('2026-01-10 08:30:05', NOW), at(10, 8, 30) + 5)
  assert.equal(parseTime('jan/10 08:30:00', NOW), at(10, 8, 30))
  assert.equal(parseTime('jan/10/2025 08:30:00', NOW), new Date(2025, 0, 10, 8, 30).getTime() / 1000)
  assert.equal(parseTime('07:00:00', NOW), at(12, 7))
  assert.equal(parseTime('yesterday', NOW), undefined)
  assert.equal(parseTime('xyz/10 08:30:00', NOW), undefined)
  assert.equal(parseTime('', NOW), undefined)
})

test('parseTime: a log time is never in the future (yearless dates around new year, times around midnight)', () => {
  const jan2 = new Date(2026, 0, 2, 0, 10).getTime() / 1000
  assert.equal(parseTime('dec/31 23:50:00', jan2), new Date(2025, 11, 31, 23, 50).getTime() / 1000, 'last year')
  assert.equal(parseTime('jan/01 23:50:00', jan2), new Date(2026, 0, 1, 23, 50).getTime() / 1000, 'this year')
  assert.equal(parseTime('jan/02 00:30:00', jan2), new Date(2026, 0, 2, 0, 30).getTime() / 1000, 'a little ahead is clock skew')
  assert.equal(parseTime('jan/02 23:00:00', jan2), new Date(2026, 0, 2, 23).getTime() / 1000, 'within a day stays')
  assert.equal(parseTime('jan/05 08:00:00', jan2), new Date(2025, 0, 5, 8).getTime() / 1000, 'days ahead is last year')
  assert.equal(parseTime('dec/31/2026 23:50:00', jan2), new Date(2026, 11, 31, 23, 50).getTime() / 1000, 'an explicit year is kept')
  assert.equal(parseTime('23:50:00', jan2), new Date(2026, 0, 1, 23, 50).getTime() / 1000, 'yesterday')
  assert.equal(parseTime('00:05:00', jan2), new Date(2026, 0, 2, 0, 5).getTime() / 1000, 'today')
  assert.equal(parseTime('00:40:00', jan2), new Date(2026, 0, 2, 0, 40).getTime() / 1000, 'clock skew, still today')
})

test('timeline: kinds come from the message structure, not words in a hostname', () => {
  const odd = [{ mac: ME, name: 'left-tablet roamed' }, { mac: 'AA:BB:CC:00:00:02', name: 'Other' }]
  const days = timeline({
    mac: ME, clients: odd, now: NOW,
    events: [
      ev('2026-01-11 09:00:00', 'gave 10.0.0.50 to left-tablet roamed', { cat: 'Clients' }),
      ev('2026-01-11 09:01:00', 'left-tablet roamed joined 5 GHz (-60 dBm)'),
      ev('2026-01-11 09:02:00', 'left-tablet roamed left 2.4 GHz (-80 dBm)'),
      ev('2026-01-11 09:03:00', 'left-tablet roamed roamed from wlan1 to wlan2', { mac: ME }),
      ev('2026-01-11 09:04:00', 'left-tablet roamed disconnected', { mac: ME }),
      ev('2026-01-11 09:05:00', 'left-tablet roamed connected (wlan1)', { mac: ME }),
      ev('2026-01-11 09:06:00', 'AA:BB:CC:00:00:01@wlan1: disconnected, received deauth'),
    ],
  })
  assert.deepEqual(days[0].entries.map((e) => e.kind).reverse(), ['event', 'join', 'leave', 'roam', 'leave', 'join', 'leave'])
})

test('timeline: duplicates need the same place, not only the same kind and second', () => {
  const days = timeline({
    mac: ME, clients, now: NOW,
    bandLog: [{ time: '2026-01-11 09:00:00', iface: 'wlan2', band: '5 GHz', joined: true, signal: -55 }],
    events: [
      ev('2026-01-11 09:00:00', 'Test laptop joined 5 GHz (-55 dBm)'), // the same join: dropped
      ev('2026-01-11 09:00:00', 'Test laptop joined 2.4 GHz (-70 dBm)'), // another radio in the same second: kept
    ],
  })
  assert.deepEqual(days[0].entries.map((e) => e.text).sort(), ['Joined 5 GHz on wlan2 (-55 dBm)', 'Test laptop joined 2.4 GHz (-70 dBm)'])
})

test('timeline: merges every source into days, newest first', () => {
  const days = timeline({
    mac: ME, online: true, clients, now: NOW,
    bandLog: [
      { time: '2026-01-10 08:00:00', iface: 'wlan1', band: '2.4 GHz', joined: true, signal: -70 },
      { time: '2026-01-11 09:00:00', iface: 'wlan2', band: '5 GHz', joined: true, signal: -55 },
    ],
    stored: [{ t: at(11, 9, 30), cat: 'WiFi', text: 'roamed from wlan2 to wlan1' }],
    events: [
      ev('2026-01-11 10:00:00', 'gave 10.0.0.50 to Test laptop', { cat: 'Clients' }),
      ev('2026-01-11 10:05:00', 'Test TV joined 5 GHz (-60 dBm)'), // another client
      ev('2026-01-12 07:00:00', 'Test laptop left 5 GHz (-80 dBm)', { level: 'warning' }),
    ],
    seen: { first: at(9, 12), last: NOW },
    hours: [[at(11, 20), 5e8, 1e7], [at(11, 21), 1e6, 1e5], [at(12, 8), 2e9, 3e7], [at(12, 9), 0, 0]],
    peaks: 2,
    destinations: [{ name: 'video.example', ip: '192.0.2.10', bytes: 9e8 }, { name: null, ip: '198.51.100.7', bytes: 1e8 }, { name: 'zero.example', ip: '192.0.2.11', bytes: 0 }],
    flowsSince: at(12, 0),
  })
  assert.deepEqual(days.map((d) => d.day), ['2026-01-12', '2026-01-11', '2026-01-10', '2026-01-09'])
  const flat = days.flatMap((d) => d.entries)
  for (let i = 1; i < flat.length; i++) assert.ok(flat[i - 1].t >= flat[i].t, 'sorted newest first')
  assert.deepEqual(days[0].entries.map((e) => e.kind), ['apps', 'traffic', 'leave'])
  assert.deepEqual(days[0].entries[0].items, [{ name: 'video.example', bytes: 9e8 }, { name: '198.51.100.7', bytes: 1e8 }])
  assert.equal(days[0].entries[2].level, 'warning')
  assert.deepEqual(days[1].entries.map((e) => [e.kind, e.text]), [
    ['traffic', 'Busy hour'], ['event', 'gave 10.0.0.50 to Test laptop'], ['roam', 'roamed from wlan2 to wlan1'], ['join', 'Joined 5 GHz on wlan2 (-55 dBm)'],
  ])
  assert.ok(!flat.some((e) => e.text.includes('Test TV')), 'rows about other clients stay out')
  // only the 2 busiest hours become entries, but day totals count every hour
  assert.deepEqual(flat.filter((e) => e.kind === 'traffic').map((e) => e.down), [2e9, 5e8])
  assert.deepEqual([days[1].down, days[1].up], [5e8 + 1e6, 1e7 + 1e5])
  assert.deepEqual(days[3].entries.map((e) => e.text), ['First seen by tikontrol'])
  assert.ok(!flat.some((e) => e.text === 'Last seen'), 'online: no last seen')
})

test('timeline: one join from both the parsed log and the log row', () => {
  const days = timeline({
    mac: ME, clients, now: NOW,
    bandLog: [{ time: '2026-01-11 09:00:00', iface: 'wlan2', band: '5 GHz', joined: true, signal: -55 }],
    events: [ev('2026-01-11 09:00:00', 'Test laptop joined 5 GHz (-55 dBm)')],
  })
  assert.equal(days.length, 1)
  assert.deepEqual(days[0].entries.map((e) => e.text), ['Joined 5 GHz on wlan2 (-55 dBm)'])
})

test('timeline: offline clients show last seen; a server mac field links a row; bad times are skipped', () => {
  const days = timeline({
    mac: ME.toLowerCase(), online: false, clients, now: NOW,
    seen: { first: at(1, 8), last: at(3, 22) },
    events: [ev('2026-01-02 10:00:00', 'no name here', { mac: ME.toLowerCase() }), ev('not a time', 'Test laptop joined')],
  })
  assert.deepEqual(days.flatMap((d) => d.entries.map((e) => e.text)), ['Last seen', 'no name here', 'First seen by tikontrol'])
  assert.equal(dayOf(at(3, 22)), '2026-01-03')
})

test('timeline: rows in the same second keep the log order, newest (later line) on top', () => {
  const days = timeline({
    mac: ME, now: NOW,
    bandLog: [
      { time: '2026-01-10 08:00:00', iface: 'wlan2', band: '5 GHz', joined: false, signal: -80 },
      { time: '2026-01-10 08:00:00', iface: 'wlan1', band: '2.4 GHz', joined: true, signal: -60 },
    ],
  })
  assert.deepEqual(days[0].entries.map((e) => e.kind), ['join', 'leave'])
})

test('timeline: nothing known is an empty list', () => {
  assert.deepEqual(timeline({ mac: ME, now: NOW }), [])
  assert.deepEqual(timeline({ mac: ME, now: NOW, hours: [[at(1, 1), 0, 0]], destinations: [] }), [])
})

test('only: filters by type and drops empty days', () => {
  const days = timeline({
    mac: ME, clients, now: NOW,
    bandLog: [{ time: '2026-01-10 08:00:00', iface: 'wlan1', joined: true, signal: -70 }],
    hours: [[at(11, 20), 5e8, 1e7]],
  })
  assert.equal(days.length, 2)
  assert.equal(days[1].entries[0].text, 'Joined wlan1 (-70 dBm)')
  assert.deepEqual(only(days, ['traffic']).map((d) => d.day), ['2026-01-11'])
  assert.deepEqual(only(days, ['connections']).map((d) => d.day), ['2026-01-10'])
  assert.deepEqual(only(days, ['apps', 'events']), [])
  assert.equal(only(days, []), days)
})
