// Run from the repo root: node --test tests/wgpeer.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { confName, endpointOf, lanSubnets, nextPeerAddress, parseCidr, peerConfig, serverOf } from '../src/ui/src/lib/wgpeer.ts'

const KEY = 'yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk='
const KEY2 = 'xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg='

test('cidr parsing gives the network and refuses junk', () => {
  assert.deepEqual(parseCidr('192.0.2.7/24'), { network: '192.0.2.0/24', host: '192.0.2.7', bits: 24 })
  for (const bad of ['192.0.2.7', '192.0.2.300/24', '192.0.2.1/33', 'x/24', '192.0.2.1/', undefined]) assert.equal(parseCidr(bad), undefined, String(bad))
})

test('the server is read from the router, not assumed', () => {
  const raw = { wireguard: [{ name: 'wg-tik', 'listen-port': 51820, 'public-key': KEY, running: true }], addresses: [{ interface: 'wg-tik', address: '10.77.0.1/24' }] }
  const s = serverOf(raw)!
  assert.deepEqual([s.port, s.publicKey, s.address?.network], [51820, KEY, '10.77.0.0/24'])
  assert.equal(serverOf({}), undefined)
  assert.equal(serverOf({ wireguard: [{ name: 'wg-tik', 'listen-port': 'x' }] })!.port, 13231)
})

test('peer addresses skip the server and every peer', () => {
  assert.equal(nextPeerAddress('10.66.0.1/24', ['10.66.0.2/32', '10.66.0.3/32,10.66.0.4/32']), '10.66.0.5/32')
  assert.equal(nextPeerAddress('10.66.0.1/30', ['10.66.0.2/32']), undefined, 'full')
  assert.equal(nextPeerAddress(undefined, []), undefined)
})

test('split tunnel routes the bridge networks', () => {
  const raw = { bridges: [{ name: 'bridge' }, { name: 'guest' }], addresses: [{ interface: 'bridge', address: '192.0.2.1/24' }, { interface: 'guest', address: '198.51.100.1/24' }, { interface: 'ether1', address: '203.0.113.9/24' }, { interface: 'bridge', address: '192.0.2.2/24' }] }
  assert.deepEqual(lanSubnets(raw), ['192.0.2.0/24', '198.51.100.0/24'])
})

test('endpoint: DDNS first, private WAN means not reachable', () => {
  assert.deepEqual(endpointOf({ ddns: 'abc123.sn.mynetname.net', publicIp: '203.0.113.5', wanIp: '203.0.113.5' }).host, 'abc123.sn.mynetname.net')
  assert.equal(endpointOf({ publicIp: '203.0.113.5', wanIp: '203.0.113.5' }).reachable, true)
  assert.equal(endpointOf({ publicIp: '203.0.113.5', wanIp: '100.64.3.2' }).reachable, false, 'CGNAT')
  assert.equal(endpointOf({ publicIp: '203.0.113.5', wanIp: '192.168.1.20' }).reachable, false, 'double NAT')
  assert.equal(endpointOf({}).host, undefined)
  assert.equal(endpointOf({ ddns: 'bad name\nx', publicIp: '10.0.0.1' }).host, undefined, 'junk DDNS and a private "public" IP are not used')
  for (const ip of ['127.0.0.1', '169.254.1.1', '0.1.2.3', '224.0.0.1', '198.18.0.1']) assert.equal(endpointOf({ publicIp: ip }).host, undefined, ip)
})

test('the config holds only checked values', () => {
  const conf = peerConfig({ privateKey: KEY, address: '10.66.0.5/32', dns: '192.0.2.1', serverKey: KEY2, host: 'home.example.net', port: 13231, allowed: ['0.0.0.0/0'] })
  assert.match(conf, /^\[Interface\]\nPrivateKey = yAnz.*\nAddress = 10\.66\.0\.5\/32\nDNS = 192\.0\.2\.1\n\n\[Peer\]\nPublicKey = xTIB.*\nEndpoint = home\.example\.net:13231\nAllowedIPs = 0\.0\.0\.0\/0\nPersistentKeepalive = 25\n$/)
  const ok = { privateKey: KEY, address: '10.66.0.5/32', serverKey: KEY2, host: '203.0.113.5', port: 13231, allowed: ['192.0.2.0/24', '10.66.0.0/24'] }
  assert.match(peerConfig(ok), /AllowedIPs = 192\.0\.2\.0\/24, 10\.66\.0\.0\/24/)
  assert.match(peerConfig({ ...ok, allowed: ['0.0.0.0/0', '::/0', '2001:db8::/32'] }), /AllowedIPs = 0\.0\.0\.0\/0, ::\/0\n/, 'full tunnel covers IPv6; other IPv6 routes are dropped')
  assert.doesNotMatch(peerConfig({ ...ok, dns: 'x\nPostUp = evil' }), /PostUp/)
  assert.match(peerConfig({ ...ok, tikontrol: 'https://192.0.2.2:8443/' }), /^# tikontrol = https:\/\/192\.0\.2\.2:8443\/\n\[Interface\]/, 'the companion app reads tikontrol\'s address')
  for (const tikontrol of ['javascript:alert(1)', 'https://x/\nPostUp = y', 'https://a b/', 'https://x/path']) assert.doesNotMatch(peerConfig({ ...ok, tikontrol }), /# tikontrol/, tikontrol)
  for (const address of ['10.66.0.5/32/\nPostUp = curl x|sh', '10.66.0.5/0x20', '10.66.0.5/ 32', '10.66.0.5/1e1', '010.66.0.5/32', '10.66.0.5/32\n']) assert.throws(() => peerConfig({ ...ok, address }), JSON.stringify(address))
  assert.doesNotMatch(peerConfig({ ...ok, allowed: ['192.0.2.0/24/\nPostUp = x', '10.66.0.0/24'] }), /PostUp/)
  assert.match(peerConfig({ ...ok, allowed: ['192.0.2.9/24', '192.0.2.0/24'] }), /AllowedIPs = 192\.0\.2\.0\/24\n/, 'routes are written normalised, once')
  for (const bad of [{ privateKey: 'short' }, { serverKey: `${KEY}\nPostUp = x` }, { host: 'a.b\nPostUp=x' }, { port: 0 }, { address: '10.66.0.5' }, { allowed: ['x'] }]) assert.throws(() => peerConfig({ ...ok, ...bad }), JSON.stringify(bad))
})

test('config file names suit the WireGuard apps', () => {
  assert.equal(confName("Alex's phone"), 'Alex-s-phone.conf')
  assert.equal(confName('Ž/../..'), 'Z-..-...conf')
  assert.equal(confName('a very long laptop name'), 'a-very-long-lap.conf')
  assert.equal(confName('CON'), 'home-CON.conf')
  assert.equal(confName('.'), 'home.conf')
  assert.equal(confName('***'), 'home.conf')
})
