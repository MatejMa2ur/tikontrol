// Run from the repo root: node --test tests/fwlog.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { fwLogEvents, loggedAs, logName } from '../src/ui/src/lib/fwlog.ts'

const rules = [
  { '.id': '*A', chain: 'forward', action: 'drop', comment: 'tik:zone:IoT:LAN', log: false, 'log-prefix': '' },
  { '.id': '*B', chain: 'input', action: 'drop', log: true, 'log-prefix': 'tik-input-drop' },
  { '.id': '*C', chain: 'input', action: 'accept', log: true, 'log-prefix': 'mine' },
  { '.id': '*D', chain: 'input', action: 'drop', comment: 'defconf: drop all not coming from LAN' },
]

test('only rules tikontrol set to log count as logged', () => {
  assert.equal(loggedAs(rules[1]), 'tik-input-drop')
  assert.equal(loggedAs(rules[2]), '', 'the user\'s own prefix')
  assert.equal(loggedAs({ log: false, 'log-prefix': 'tik-x' }), '')
  assert.equal(loggedAs(null), '')
})

test('log names are short, safe and unique', () => {
  assert.equal(logName(rules[0], rules), 'iot-lan')
  assert.equal(logName({ chain: 'input', action: 'drop' }, rules), 'input-drop-2', 'tik-input-drop is taken')
  assert.equal(logName(rules[3], rules), 'drop-all-not')
  assert.equal(logName({ comment: '"; /system/reboot' }, []), 'system-reboo')
  assert.equal(logName({ comment: '!!!' }, []), 'rule')
  for (const r of [...rules, { comment: 'x'.repeat(80) }]) assert.match(logName(r, rules), /^[a-z0-9-]{1,16}$/)
})

test('firewall log lines become Security events, newest first, as plain text', () => {
  const ev = fwLogEvents([
    { time: '2026-01-01 10:00:00', topics: ['firewall', 'info'], message: 'tik-iot-lan forward: in:bridge out:ether1, proto TCP, 10.0.0.5:5000->192.0.2.1:443' },
    { time: '2026-01-01 10:00:05', topics: ['firewall', 'info'], message: 'tik-iot-lan forward: <img src=x onerror=alert(1)>\nforged line' },
    { time: '2026-01-01 10:00:06', message: 'not ours' },
    null,
  ])
  assert.equal(ev.length, 2)
  assert.equal(ev[0].time, '2026-01-01 10:00:05')
  assert.equal(ev[0].rule, 'tik-iot-lan')
  assert.equal(ev[0].cat, 'Security')
  assert.ok(!ev[0].text.includes('\n'))
  assert.ok(ev[0].text.includes('<img'), 'kept as text: Svelte escapes it')
  assert.deepEqual(fwLogEvents(undefined), [])
})
