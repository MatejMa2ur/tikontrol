// Run from the repo root: node --test tests/resilience.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { resilience, rosTime } from '../src/ui/src/lib/resilience.ts'

const NOW = Date.UTC(2026, 0, 15, 12)
// a made-up router with every single point of failure removed
const good = {
  routes: [
    { 'dst-address': '0.0.0.0/0', gateway: '192.0.2.1', distance: 1, 'check-gateway': 'ping', active: true },
    { 'dst-address': '0.0.0.0/0', gateway: '198.51.100.1', distance: 2, comment: 'tik:failover:ether5' },
    { 'dst-address': '10.20.0.0/24', gateway: 'bridge' },
  ],
  netwatch: [{ host: '192.0.2.1', type: 'icmp' }],
  backups: [{ name: 'flash/a.backup', 'last-modified': '2026-01-10 08:00:00' }],
  dnsCfg: { servers: ['192.0.2.53', '198.51.100.53'], 'use-doh-server': '' },
  ups: [{ name: 'ups1', disabled: false }],
  update: { 'installed-version': '7.20', 'latest-version': '7.20' },
  routerboard: { 'current-firmware': '7.20', 'upgrade-firmware': '7.20' },
  resource: { 'total-memory': 1000, 'free-memory': 500 },
}
const byId = (r: ReturnType<typeof resilience>, id: string) => r.items.find((c) => c.id === id)!

test('rosTime reads both RouterOS date styles and rejects an unset clock', () => {
  assert.equal(rosTime('2026-01-10 08:00:00'), Date.UTC(2026, 0, 10, 8))
  assert.equal(rosTime('jan/10/2026 08:00:00'), Date.UTC(2026, 0, 10, 8))
  assert.equal(rosTime('2026-01-15', '12:00:00'), NOW)
  assert.equal(rosTime('1970-01-12 20:22:09'), undefined)
  assert.equal(rosTime('xyz/10/2026'), undefined)
  assert.equal(rosTime(undefined), undefined)
})

test('a fully covered site scores 100 but still lists the gateway as a single point of failure', () => {
  const r = resilience(good, NOW)
  assert.equal(r.score, 100)
  assert.equal(r.level, 'ok')
  assert.match(r.summary, /apart from the router itself/)
  const gw = byId(r, 'gateway')
  assert.equal(gw.ok, false)
  assert.equal(gw.weight, 0)
  assert.match(gw.detail, /does not set up gateway high availability/)
  for (const c of r.items) assert.ok(c.fix == null || c.fix.startsWith('#/settings/'), c.id)
})

test('a bare single-WAN router loses the weighted points and names the biggest gap first', () => {
  const r = resilience({
    routes: [{ 'dst-address': '0.0.0.0/0', gateway: '192.0.2.1', dynamic: true }],
    netwatch: [], backups: [], exports: [], dnsCfg: { servers: [] }, dnsDyn: { 'dynamic-servers': ['192.0.2.53'] },
    update: { 'installed-version': '7.19', 'latest-version': '7.20' },
    resource: { 'total-memory': 1000, 'free-memory': 100 },
  }, NOW)
  // ups unknown (no key) and excluded: 0 of 90 known points
  assert.equal(byId(r, 'ups').ok, null)
  assert.equal(r.score, 0)
  assert.equal(r.level, 'bad')
  assert.equal(r.summary, 'Missing: second internet connection and 5 more.')
  assert.equal(byId(r, 'wan2').fix, '#/settings/internet')
  assert.match(byId(r, 'firmware').detail, /RouterOS 7\.20 is available/)
  assert.match(byId(r, 'memory').detail, /90% of memory used/)
})

test('unknown items leave the score instead of failing it', () => {
  const r = resilience({ ...good, ups: undefined, update: {}, routerboard: {} }, NOW)
  assert.equal(byId(r, 'ups').ok, null)
  assert.equal(byId(r, 'firmware').ok, null)
  assert.equal(r.score, 100)
  // with nothing known at all there is no score
  const none = resilience({}, NOW)
  assert.equal(none.score, null)
  assert.ok(none.items.filter((c) => c.weight).every((c) => c.ok === null))
  assert.match(none.summary, /Not enough router data/)
})

test('second WAN: two gateways count, two routes to one gateway or another table do not', () => {
  const one = (routes: any[]) => byId(resilience({ ...good, routes }, NOW), 'wan2').ok
  assert.equal(one([{ 'dst-address': '0.0.0.0/0', gateway: '192.0.2.1' }, { 'dst-address': '0.0.0.0/0', gateway: '192.0.2.1%ether1', distance: 2 }]), false)
  assert.equal(one([{ 'dst-address': '0.0.0.0/0', gateway: '192.0.2.1' }, { 'dst-address': '0.0.0.0/0', gateway: '198.51.100.1', 'routing-table': 'vpn' }]), false)
  assert.equal(one([{ 'dst-address': '0.0.0.0/0', gateway: '192.0.2.1' }, { 'dst-address': '0.0.0.0/0', gateway: '198.51.100.1', disabled: true }]), false)
  assert.equal(one([{ 'dst-address': '0.0.0.0/0', gateway: '192.0.2.1' }, { 'dst-address': '0.0.0.0/0', gateway: 'pppoe-out1' }]), true)
  // two DHCP WAN clients count as two connections
  assert.equal(byId(resilience({ ...good, routes: [], wan: [{ interface: 'ether1' }, { interface: 'ether2' }] }, NOW), 'wan2').ok, true)
})

test('monitoring: check-gateway or Netwatch is enough, neither is a gap', () => {
  const mon = (routes: any[], netwatch: any[]) => byId(resilience({ ...good, routes, netwatch }, NOW), 'monitor')
  const r = [{ 'dst-address': '0.0.0.0/0', gateway: '192.0.2.1', 'check-gateway': 'ping' }]
  assert.equal(mon(r, []).ok, true)
  assert.equal(mon([{ 'dst-address': '0.0.0.0/0', gateway: '192.0.2.1' }], [{ host: '192.0.2.1' }]).ok, true)
  const off = mon([{ 'dst-address': '0.0.0.0/0', gateway: '192.0.2.1', 'check-gateway': 'none' }], [])
  assert.equal(off.ok, false)
  assert.match(off.detail, /Nothing on the router watches/)
})

test('backup age uses the router clock and tikontrol exports count', () => {
  const b = (raw: any, now?: number) => byId(resilience({ ...good, ...raw }, now), 'backup')
  assert.equal(b({ backups: [{ 'last-modified': '2025-11-01 00:00:00' }] }, NOW).ok, false)
  assert.match(b({ backups: [{ 'last-modified': '2025-11-01 00:00:00' }] }, NOW).detail, /75 days old, older than 30 days/)
  // no `now`: the router's own clock is the reference
  assert.equal(b({ backups: [{ 'last-modified': '2026-01-14 00:00:00' }], clock: { date: '2026-01-15', time: '12:00:00' } }).ok, true)
  assert.equal(b({ backups: [], exports: [{ name: 'tik-weekly.rsc', 'last-modified': '2026-01-14 00:00:00' }] }, NOW).ok, true)
  assert.equal(b({ backups: [], exports: [{ name: 'someone-else.rsc', 'last-modified': '2026-01-14 00:00:00' }] }, NOW).ok, false)
  // a 1970 date (clock never set): present but age unknown
  assert.equal(b({ backups: [{ 'last-modified': '1970-01-12 20:22:09' }] }, NOW).ok, null)
  assert.equal(b({ backups: 'no such command' }, NOW).ok, null)
  // no .backup file and the exports query failed (left out of the snapshot): unknown, not "no backup"
  assert.equal(b({ backups: [] }, NOW).ok, null)
  assert.match(b({ backups: [] }, NOW).detail, /couldn't list its exports/)
  assert.equal(b({ backups: [], exports: [] }, NOW).ok, false)
  assert.equal(b({ backups: [{ 'last-modified': '2026-01-14 00:00:00' }] }, NOW).ok, true, 'a .backup file is enough without exports')
})

test('DNS: learned servers count, one server or DoH is a single point of failure', () => {
  const d = (raw: any) => byId(resilience({ ...good, ...raw }, NOW), 'dns').ok
  assert.equal(d({ dnsCfg: { servers: ['192.0.2.53'] } }), false)
  assert.equal(d({ dnsCfg: { servers: ['192.0.2.53'] }, dnsDyn: { 'dynamic-servers': ['198.51.100.53'] } }), true)
  assert.equal(d({ dnsCfg: { servers: ['192.0.2.53', '192.0.2.53'] } }), false)
  assert.equal(d({ dnsCfg: { servers: '192.0.2.53,198.51.100.53' } }), true)
  assert.equal(d({ dnsCfg: { servers: ['192.0.2.53', '198.51.100.53'], 'use-doh-server': 'https://doh.example/dns-query' } }), false)
  assert.equal(d({ dnsCfg: undefined }), null)
})

test('UPS: no package is unknown, an empty or disabled list is a gap', () => {
  const u = (ups: any) => byId(resilience({ ...good, ups }, NOW), 'ups').ok
  assert.equal(u(undefined), null)
  assert.equal(u('bad command name ups'), null)
  assert.equal(u([]), false)
  assert.equal(u([{ name: 'ups1', disabled: true }]), false)
  assert.equal(u([{ name: 'ups1', disabled: 'false' }]), true)
})

test('firmware: a pending RouterBOOT upgrade or a newer RouterOS fails, 7.9 < 7.20', () => {
  const f = (raw: any) => byId(resilience({ ...good, ...raw }, NOW), 'firmware')
  assert.equal(f({ routerboard: { 'current-firmware': '7.19', 'upgrade-firmware': '7.20' } }).ok, false)
  assert.equal(f({ update: { 'installed-version': '7.20', 'latest-version': '7.9' } }).ok, true)
  assert.equal(f({ update: { 'installed-version': '7.20', 'latest-version': '7.21' } }).ok, false)
  // no update check yet: judged on RouterBOOT alone
  assert.equal(f({ update: {} }).ok, true)
})

test('score is the weighted share of known checks', () => {
  // only the UPS (10) and DNS (10) fail: 80 of 100 points
  const r = resilience({ ...good, ups: [], dnsCfg: { servers: ['192.0.2.53'] } }, NOW)
  assert.equal(r.score, 80)
  assert.equal(r.level, 'ok')
  const w = resilience({ ...good, ups: undefined, dnsCfg: { servers: ['192.0.2.53'] }, backups: [], exports: [] }, NOW)
  assert.equal(w.score, Math.round((65 / 90) * 100))
  assert.equal(w.level, 'warn')
  assert.equal(w.summary, 'Missing: recent backup and 1 more.')
})
