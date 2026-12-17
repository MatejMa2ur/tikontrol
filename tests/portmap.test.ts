// Run from the repo root: node --test tests/portmap.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { PLUG, SOCKET, badge, caseLabel, colourOf, facePorts, layout, NEUTRAL, PALETTE, portInfo, portLabel, portOfMac, shortSpeed, speedClass, vlanColour, vlanIds, vlansShown, wanPorts } from '../src/ui/src/lib/portmap.ts'

// fictional router: ether1 WAN, ether2 access VLAN 20, ether3 trunk, ether4 disabled, ether5 no link with PoE out
const raw = {
  ethernet: [
    { name: 'ether1', running: true, disabled: false },
    { name: 'ether2', running: true, disabled: false, comment: '<b>desk</b>' },
    { name: 'uplink', 'default-name': 'ether3', running: true, disabled: false },
    { name: 'ether4', running: false, disabled: true },
    { name: 'ether5', running: 'false', disabled: 'false' },
  ],
  etherMon: [
    { name: 'ether1', rate: '1Gbps', 'full-duplex': true },
    { name: 'ether2', rate: '100Mbps', 'full-duplex': false },
    { name: 'uplink', rate: '2.5Gbps', 'full-duplex': true },
    { name: 'ether5', rate: '1Gbps' }, // stale rate on a down port is ignored
  ],
  etherStats: [{ name: 'ether1', 'rx-byte': 1000, 'tx-byte': 200 }],
  wan: [{ interface: 'ether1' }],
  wanTraffic: { name: 'ether1', 'rx-bits-per-second': 5000, 'tx-bits-per-second': 700 },
  bridgePorts: [
    { bridge: 'bridge', interface: 'ether2', pvid: 20 },
    { bridge: 'bridge', interface: 'uplink', pvid: 1, 'frame-types': 'admit-all' },
    { bridge: 'bridge', interface: 'ether5', pvid: '30' },
  ],
  bridgeVlans: [
    { bridge: 'bridge', 'vlan-ids': '10,20', tagged: 'bridge,uplink', untagged: 'ether2' },
    { bridge: 'bridge', 'vlan-ids': ['40-42'], tagged: ['uplink'] },
    { bridge: 'bridge', 'vlan-ids': '99', tagged: 'uplink', disabled: true },
    { bridge: 'bridge', 'vlan-ids': '30', 'current-untagged': 'ether5' },
  ],
  poe: [{ name: 'ether5', 'poe-out': 'auto-on' }, { name: 'ether2', 'poe-out': 'forced-on' }],
  poeMon: [{ name: 'ether2', 'poe-out-status': 'powered-on', 'poe-out-power': '4.2' }],
  bridgeHosts: [
    { 'mac-address': '02:00:00:00:00:01', 'on-interface': 'ether2', local: false },
    { 'mac-address': '02:00:00:00:00:01', 'on-interface': 'ether2', local: false },
    { 'mac-address': '02:00:00:00:00:02', 'on-interface': 'uplink', local: false },
    { 'mac-address': '02:00:00:00:00:FF', 'on-interface': 'uplink', local: true },
    { 'mac-address': '02:00:00:00:00:03', 'on-interface': 'wlan1', local: false },
  ],
  neighbors: [{ interface: 'uplink,bridge', identity: 'Switch <script>' }, { interface: 'ether9', identity: 'elsewhere' }, { interface: 'uplink' }],
  bridges: [{ name: 'bridge', 'vlan-filtering': false }],
}

test('vlanIds expands lists and ranges and drops junk', () => {
  assert.deepEqual(vlanIds('10,20-22'), [10, 20, 21, 22])
  assert.deepEqual(vlanIds(['5', '3']), [3, 5])
  assert.deepEqual(vlanIds('0,4095,x,9-7'), [])
  assert.deepEqual(vlanIds(undefined), [])
})

test('portInfo reads state, speed, WAN, VLANs, PoE, MACs and neighbours', () => {
  const ps = portInfo(raw)
  assert.deepEqual(ps.map((p) => p.state), ['up', 'up', 'up', 'disabled', 'down'])
  const [wan, desk, up, off, five] = ps
  assert.equal(wan.wan, true)
  assert.equal(wan.bridge, undefined)
  assert.equal(wan.rxBps, 5000)
  assert.equal(wan.rxBytes, 1000)
  assert.equal(desk.speed, '100Mbps')
  assert.equal(desk.duplex, 'half')
  assert.equal(desk.pvid, 20)
  assert.deepEqual(desk.untagged, [10, 20])
  assert.equal(desk.comment, '<b>desk</b>') // kept as data; the UI renders it as text
  assert.deepEqual(desk.poe, { mode: 'forced-on', status: 'powered-on', watts: 4.2 })
  assert.deepEqual(desk.macs, ['02:00:00:00:00:01'])
  assert.equal(up.defaultName, 'ether3')
  assert.deepEqual(up.tagged, [10, 20, 40, 41, 42]) // disabled VLAN 99 is not carried
  assert.deepEqual(up.macs, ['02:00:00:00:00:02'])
  assert.deepEqual(up.neighbors, ['Switch <script>']) // the row with no identity, MAC or address is skipped
  assert.equal(up.label, '3') // the case prints the default-name's number
  assert.equal(desk.label, '2')
  assert.equal(desk.filtering, false)
  assert.equal(wan.filtering, undefined)
  assert.equal(off.speed, undefined)
  assert.equal(five.speed, undefined)
  assert.equal(five.pvid, 30)
  assert.deepEqual(five.untagged, [30])
  assert.deepEqual(five.poe, { mode: 'auto-on', status: undefined, watts: undefined })
})

test('portInfo survives missing or error-string menus', () => {
  assert.deepEqual(portInfo({}), [])
  const ps = portInfo({ ethernet: [{ name: 'ether1', running: true }], bridgeVlans: 'no such command prefix', poe: 'no such command prefix' })
  assert.equal(ps[0].state, 'up')
  assert.deepEqual(ps[0].tagged, [])
  assert.equal(ps[0].poe, undefined)
})

test('portOfMac finds wired clients only', () => {
  assert.equal(portOfMac(raw, '02:00:00:00:00:02'), 'uplink')
  assert.equal(portOfMac(raw, '02:00:00:00:00:03'), undefined) // on Wi-Fi
  assert.equal(portOfMac(raw, '02:00:00:00:00:FF'), undefined) // the router itself
})

test('speeds and colours', () => {
  assert.equal(shortSpeed('2.5Gbps'), '2.5G')
  assert.equal(speedClass('100Mbps'), 'slow')
  assert.equal(speedClass('1Gbps'), 'gig')
  assert.equal(speedClass('10Gbps'), 'multi')
  assert.equal(speedClass('100M'), 'slow')
  assert.equal(speedClass('400G'), 'multi')
  assert.equal(speedClass(undefined), undefined)
  assert.equal(vlanColour(1), vlanColour(undefined))
  assert.notEqual(vlanColour(10), vlanColour(11))
  assert.equal(vlanColour(10), vlanColour(22)) // palette wraps after 12; the ID is always printed too
  const [wan, desk, , off] = portInfo(raw)
  assert.equal(colourOf(off, 'link'), 'none')
  assert.equal(colourOf(desk, 'link'), PLUG.slow)
  assert.equal(colourOf(desk, 'vlan'), vlanColour(20))
  assert.equal(colourOf(wan, 'vlan'), PLUG.wan)
  assert.equal(colourOf(desk, 'poe'), PLUG.poe)
})

test('facePorts keys by default-name and marks highlights', () => {
  const f = facePorts(portInfo(raw), 'vlan', ['uplink'], 'ether2')
  assert.deepEqual(Object.keys(f), ['ether1', 'ether2', 'ether3', 'ether4', 'ether5'])
  assert.equal(f.ether3.highlight, true)
  assert.equal(f.ether3.speed, '2.5Gbps')
  assert.equal(f.ether2.poe, true)
  assert.equal(f.ether5.poe, false)
  assert.equal(f.ether1.vlan, undefined)
  assert.equal(f.ether1.wan, true)
  assert.equal(f.ether2.vlan, vlanColour(20))
  assert.equal(f.ether2.selected, true)
  assert.match(f.ether2.text, /^Port 2 \(ether2\).*\(V20\), selected$/)
  assert.match(f.ether3.text, /highlighted/)
  // the VLAN bar only in the VLAN view; the text alternative is there in every view
  const l = facePorts(portInfo(raw), 'link')
  assert.equal(l.ether2.vlan, undefined)
  assert.equal(l.ether2.text, portLabel(portInfo(raw)[1]))
})

test('labels and legend', () => {
  const ps = portInfo(raw)
  assert.equal(portLabel(ps[0]), 'Port 1 (ether1), link up, 1Gbps, internet (WAN)')
  assert.match(portLabel(ps[1]), /VLAN 20 \(VLAN filtering off, not enforced\)/)
  assert.match(portLabel(ps[2], true), /tagged 10, 20, 40, 41, 42.*highlighted$/)
  assert.deepEqual(vlansShown(ps).map((v) => [v.id, v.tagged]), [[1, false], [20, false], [30, false], [10, true], [40, true], [41, true], [42, true]])
})

// WCAG 1.4.11: fills need 3:1 against the light panel (#ffffff) and the darkest dark panels
const lum = (h: string) => { const c = [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)); return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2] }
const ratio = (a: string, b: string) => { const [x, y] = [lum(a), lum(b)].sort((m, n) => m - n); return (y + 0.05) / (x + 0.05) }
test('plug fills keep 3:1 against the socket in every theme', () => {
  for (const c of [...Object.values(PLUG), ...PALETTE, NEUTRAL]) assert.ok(ratio(c, SOCKET) >= 3, `${c} on the socket: ${ratio(c, SOCKET).toFixed(2)}`)
})

test('palette and neutral keep 3:1 in both themes', () => {
  for (const c of [...PALETTE, NEUTRAL]) for (const bg of ['#ffffff', '#000000', '#141517', '#1e2833', '#121a1c']) assert.ok(ratio(c, bg) >= 3, `${c} on ${bg}: ${ratio(c, bg).toFixed(2)}`)
})

test('badges give a text cue for every view', () => {
  const [wan, desk, , off, five] = portInfo(raw)
  assert.equal(badge(wan, 'link'), 'WAN')
  assert.equal(badge(desk, 'link'), '100M')
  assert.equal(badge(desk, 'vlan'), 'V20')
  assert.equal(badge(desk, 'poe'), '4.2 W')
  assert.equal(badge(five, 'poe'), 'PoE off')
  assert.equal(badge(off, 'vlan'), 'off')
})

test('wanPorts follows PPPoE and VLAN WANs down to their Ethernet port', () => {
  const eth = [{ name: 'ether1' }, { name: 'ether2' }, { name: 'ether3' }, { name: 'ether4' }]
  assert.deepEqual([...wanPorts({ ethernet: eth, pppoe: [{ name: 'pppoe-out1', interface: 'vlan7' }], vlans: [{ name: 'vlan7', interface: 'ether2' }] })], ['ether2'])
  assert.deepEqual([...wanPorts({ ethernet: eth, pppoe: [{ name: 'pppoe-out1', interface: 'ether2', disabled: true }], wan: [{ interface: 'ether1' }] })], ['ether1'])
  // bond as WAN: both slaves
  assert.deepEqual([...wanPorts({ ethernet: eth, wan: [{ interface: 'bond1' }], bonds: [{ name: 'bond1', slaves: ['ether3', 'ether4'] }] })], ['ether3', 'ether4'])
  // no DHCP/PPPoE client: the default route, by gateway subnet, by gw%iface or by interface name
  const routes = (gateway: string) => [{ 'dst-address': '0.0.0.0/0', gateway, active: true }, { 'dst-address': '0.0.0.0/0', gateway: '198.51.100.1', active: false }]
  const addresses = [{ address: '192.0.2.10/24', interface: 'ether3' }, { address: '198.51.100.2/24', interface: 'ether4' }]
  assert.deepEqual([...wanPorts({ ethernet: eth, routes: routes('192.0.2.1'), addresses })], ['ether3'])
  assert.deepEqual([...wanPorts({ ethernet: eth, routes: routes('192.0.2.1%ether2'), addresses })], ['ether2'])
  assert.deepEqual([...wanPorts({ ethernet: eth, routes: routes('vlan9'), vlans: [{ name: 'vlan9', interface: 'ether4' }] })], ['ether4'])
  // last: the WAN interface list
  assert.deepEqual([...wanPorts({ ethernet: eth, listMembers: [{ list: 'LAN', interface: 'bridge' }, { list: 'WAN', interface: 'ether4' }] })], ['ether4'])
  assert.deepEqual([...wanPorts({ ethernet: eth })], [])
  // loops end
  assert.deepEqual([...wanPorts({ ethernet: eth, wan: [{ interface: 'v1' }], vlans: [{ name: 'v1', interface: 'v2' }, { name: 'v2', interface: 'v1' }] })], [])
})

test('bond slaves take the bond\'s bridge port, VLANs and MACs', () => {
  const ps = portInfo({
    ethernet: [{ name: 'ether1', running: true }, { name: 'ether2', running: true }, { name: 'ether3', running: true }],
    bonds: [{ name: 'bond1', slaves: 'ether2,ether3' }],
    bridges: [{ name: 'bridge', 'vlan-filtering': true }],
    bridgePorts: [{ bridge: 'bridge', interface: 'bond1', pvid: 10 }],
    bridgeVlans: [{ bridge: 'bridge', 'vlan-ids': '20', tagged: 'bond1' }],
    bridgeHosts: [{ 'mac-address': '02:00:00:00:00:09', 'on-interface': 'bond1' }],
  })
  assert.equal(ps[0].bond, undefined)
  for (const p of ps.slice(1)) {
    assert.equal(p.bond, 'bond1')
    assert.equal(p.pvid, 10)
    assert.equal(p.filtering, true)
    assert.deepEqual(p.tagged, [20])
    assert.deepEqual(p.macs, ['02:00:00:00:00:09'])
  }
  assert.match(portLabel(ps[1]), /bond bond1/)
})

test('layout: ether by number, two rows past 8, SFP after by name', () => {
  const eth = [...Array.from({ length: 10 }, (_, i) => ({ name: `ether${10 - i}` })), { name: 'sfp-sfpplus2' }, { name: 'sfp-sfpplus1' }]
  const l = layout(portInfo({ ethernet: eth }))
  assert.equal(l.rows, 2)
  assert.deepEqual(l.ether.map((p) => p.label), ['1', '2', '3', '4', '5', '6', '7', '8', '9', '10'])
  assert.deepEqual(l.other.map((p) => p.label), ['sfp-sfpplus1', 'sfp-sfpplus2'])
  assert.ok(l.other.every((p) => p.sfp))
  assert.equal(layout(portInfo(raw)).rows, 1)
  assert.equal(caseLabel('ether3', 'uplink'), '3')
  assert.equal(caseLabel('sfp1', 'sfp1'), 'sfp1')
})
