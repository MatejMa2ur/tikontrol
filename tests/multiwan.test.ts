// Run from the repo root: node --test tests/multiwan.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { probeIntent, probeProblem, probesOf, weightsOf, type ProbeForm } from '../src/ui/src/lib/multiwan.ts'

test('probes: only tikontrol\'s, with status, readings and thresholds', () => {
  const raw = {
    netwatch: [
      { host: '192.0.2.53', type: 'icmp', status: 'up', since: '2026-01-15 10:00:00', 'loss-percent': '0%', 'rtt-avg': '12ms', 'thr-loss-percent': '20%', 'thr-avg': '150ms', 'thr-tcp-conn-time': '10s', comment: 'tik:probe:ether2:192.0.2.53' },
      { host: '203.0.113.7', type: 'tcp-conn', port: 443, status: 'down', 'thr-tcp-conn-time': '300ms', 'thr-avg': '100ms', disabled: false, comment: 'tik:probe:pppoe-out1:203.0.113.7' },
      { host: '198.51.100.1', type: 'icmp', status: 'down', comment: 'tik:failover:ether2' },
      { host: '192.0.2.9', type: 'icmp', status: 'up', disabled: 'true', comment: 'tik:probe:ether1:192.0.2.9' },
      { host: '192.0.2.10', comment: 'tik:probe:ether1:not-an-ip' },
    ],
  }
  const p = probesOf(raw)
  assert.equal(p.length, 3)
  assert.deepEqual([p[0].iface, p[0].host, p[0].status, p[0].loss, p[0].rtt, p[0].limit], ['ether2', '192.0.2.53', 'up', '0%', '12ms', 'loss > 20%, avg > 150ms'])
  assert.deepEqual([p[1].iface, p[1].port, p[1].status, p[1].limit], ['pppoe-out1', 443, 'down', 'connect > 300ms'])
  assert.equal(p[2].status, 'disabled')
  assert.deepEqual(probesOf({}), [])
})

test('weights: counted from the PCC buckets', () => {
  const mangle = [
    { comment: 'tik:pcc', 'per-connection-classifier': 'both-addresses:3/0', 'new-connection-mark': 'tik-pcc-ether1' },
    { comment: 'tik:pcc', 'per-connection-classifier': 'both-addresses:3/1', 'new-connection-mark': 'tik-pcc-ether1' },
    { comment: 'tik:pcc', 'per-connection-classifier': 'both-addresses:3/2', 'new-connection-mark': 'tik-pcc-ether2' },
    { comment: 'tik:pcc', 'new-connection-mark': 'tik-pcc-ether2', action: 'mark-connection' },
    { comment: 'mine', 'per-connection-classifier': 'src-address:2/0', 'new-connection-mark': 'x' },
  ]
  assert.deepEqual(weightsOf({ mangle }), { ether1: 2, ether2: 1 })
  assert.deepEqual(weightsOf({}), {})
})

test('probe form: refused like the server, intent only with the fields of its type', () => {
  const f: ProbeForm = { iface: 'ether2', host: '192.0.2.53', gateway: '198.51.100.1', type: 'icmp', port: '', interval: '10s', loss: 20, latency: 150 }
  assert.equal(probeProblem(f), '')
  assert.deepEqual(probeIntent(f), { kind: 'wan-probe', interface: 'ether2', host: '192.0.2.53', gateway: '198.51.100.1', type: 'icmp', interval: '10s', loss_pct: 20, latency_ms: 150 })
  const t: ProbeForm = { ...f, type: 'tcp-conn', port: 443, latency: '' }
  assert.deepEqual(probeIntent(t), { kind: 'wan-probe', interface: 'ether2', host: '192.0.2.53', gateway: '198.51.100.1', type: 'tcp-conn', interval: '10s', port: 443 })
  for (const bad of [{ host: 'example.net' }, { host: '300.1.1.1' }, { interval: '1s' }, { interval: '2h' }, { interval: '1d' }, { loss: 0 }, { latency: 9000 }, { gateway: 'a;b' }, { iface: '' }]) {
    assert.notEqual(probeProblem({ ...f, ...bad } as ProbeForm), '', JSON.stringify(bad))
  }
  assert.notEqual(probeProblem({ ...t, port: '' }), '')
  assert.equal(probeProblem({ ...f, gateway: 'pppoe-out1', loss: '', latency: '' }), '')
})
