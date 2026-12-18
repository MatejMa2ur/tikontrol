// Run from the repo root: node --test tests/profiles.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { crc32 as nodeCrc } from 'node:zlib'
import { appleEncryption, isHexKey, profileNets, securityOf, crc32, deviceBundle, fileSafe, mobileconfig, stableUuid, wifiProblem, wifiUri, windowsAuth, windowsProfile, xmlEscape, zip } from '../src/ui/src/lib/profiles.ts'

const CONF = '[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.77.0.2/32\n\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nEndpoint = home.example.net:13231\nAllowedIPs = 0.0.0.0/0\n'
const NASTY = `Tom's "net" & <b>]]></b>`

test('xml escaping covers quotes, &, <, > and a CDATA end', () => {
  assert.equal(xmlEscape(NASTY), 'Tom&apos;s &quot;net&quot; &amp; &lt;b&gt;]]&gt;&lt;/b&gt;')
  assert.equal(xmlEscape('café 📶'), 'café 📶')
  assert.equal(xmlEscape('a\tb'), 'a\tb')
})

test('control characters XML cannot hold are refused, not dropped', () => {
  for (const c of ['\u0000', '\u0001', '\u0008', '\u000B', '\u001F', '\uFFFF', '\uD800']) assert.throws(() => xmlEscape(`net${c}x`), /control character/, JSON.stringify(c))
  assert.match(wifiProblem({ ssid: 'a\u0007b', security: 'open' }) ?? '', /control character/)
  assert.match(wifiProblem({ ssid: 'home', security: 'wpa2', password: 'secret\u0000pw' }) ?? '', /control character/)
  assert.throws(() => mobileconfig({ device: 'x', wifi: { ssid: 'a\u0001', security: 'open' } }))
  assert.throws(() => mobileconfig({ device: 'x', wg: { name: 'p', conf: CONF + '\u0002' } }))
})

test('wifi checks: SSID length in bytes and WPA password length', () => {
  assert.equal(wifiProblem({ ssid: 'x'.repeat(32), security: 'open' }), undefined)
  assert.ok(wifiProblem({ ssid: 'é'.repeat(17), security: 'open' })) // 34 bytes
  assert.ok(wifiProblem({ ssid: '', security: 'open' }))
  assert.ok(wifiProblem({ ssid: 'home', security: 'wpa2', password: 'short' }))
  assert.ok(wifiProblem({ ssid: 'home', security: 'wpa2' }))
  assert.equal(wifiProblem({ ssid: 'home', security: 'wpa2' }, false), undefined)
  assert.equal(wifiProblem({ ssid: 'home', security: 'wpa3', password: 'a'.repeat(63) }), undefined)
  assert.equal(wifiProblem({ ssid: 'home', security: 'wpa3', password: 'ab'.repeat(32) }), undefined) // 64 hex
  assert.ok(wifiProblem({ ssid: 'home', security: 'wpa3', password: 'x'.repeat(64) }))
  // a passphrase is printable ASCII, counted in bytes: accents and emoji are refused, not miscounted
  assert.ok(wifiProblem({ ssid: 'home', security: 'wpa2', password: 'heslo-čaj1' }))
  assert.ok(wifiProblem({ ssid: 'home', security: 'wpa2', password: '📶📶📶📶' })) // 8 UTF-16 units
  assert.ok(isHexKey('AB'.repeat(32)) && !isHexKey('ab'.repeat(31)))
})

test('WIFI: URI escapes \\ ; , : " and marks hidden networks', () => {
  assert.equal(wifiUri({ ssid: 'a;b,c', security: 'wpa2', password: 'p:"\\q12345' }), 'WIFI:T:WPA;S:a\\;b\\,c;P:p\\:\\"\\\\q12345;;')
  assert.equal(wifiUri({ ssid: 'Guest', security: 'owe', hidden: true }), 'WIFI:T:nopass;S:Guest;H:true;;')
})

test('WPA2/WPA3 types for Apple and Windows', () => {
  assert.deepEqual(['open', 'owe', 'wpa2', 'wpa3', 'wpa2-wpa3'].map(appleEncryption), ['None', 'None', 'WPA2', 'WPA3', 'WPA2'])
  assert.deepEqual(['open', 'owe', 'wpa2', 'wpa3', 'wpa2-wpa3'].map(windowsAuth), ['open', 'OWE', 'WPA2PSK', 'WPA3SAE', 'WPA2PSK'])
})

test('stable UUIDs: same input same UUID, valid version 8 format', () => {
  const a = stableUuid('wifi', 'home'), b = stableUuid('wifi', 'home'), c = stableUuid('wifi', 'home2')
  assert.equal(a, b)
  assert.notEqual(a, c)
  assert.notEqual(stableUuid('ab', 'c'), stableUuid('a', 'bc'))
  for (const u of [a, c]) assert.match(u, /^[0-9A-F]{8}-[0-9A-F]{4}-8[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}$/)
})

test('mobileconfig: escaped Wi-Fi payload, unsigned, password optional', () => {
  const x = mobileconfig({ device: 'Phone', wifi: { ssid: NASTY, security: 'wpa3', password: 'pa<ss>&word', hidden: true } })
  assert.match(x, /^<\?xml version="1.0" encoding="UTF-8"\?>/)
  assert.ok(x.includes('<string>Tom&apos;s &quot;net&quot; &amp; &lt;b&gt;]]&gt;&lt;/b&gt;</string>'))
  assert.ok(!x.includes(']]></'))
  assert.ok(x.includes('<string>pa&lt;ss&gt;&amp;word</string>'))
  assert.ok(x.includes('<key>EncryptionType</key>\n      <string>WPA3</string>'))
  assert.ok(x.includes('<key>HIDDEN_NETWORK</key>\n      <true/>'))
  assert.ok(x.includes(stableUuid('wifi', 'Phone', NASTY)))
  // two devices with the same SSID get different payload UUIDs, so their profiles don't clash on iOS
  const a = mobileconfig({ device: 'Phone', wifi: { ssid: 'home', security: 'wpa2' } }), b = mobileconfig({ device: 'Tablet', wifi: { ssid: 'home', security: 'wpa2' } })
  const ids = (s: string) => [...s.matchAll(/<key>PayloadUUID<\/key>\s*<string>([^<]+)<\/string>/g)].map((m) => m[1])
  assert.equal(ids(a).length, 2)
  for (const u of ids(a)) assert.ok(!ids(b).includes(u))
  assert.ok(!/<key>Password<\/key>/.test(mobileconfig({ device: 'Phone', wifi: { ssid: 'home', security: 'wpa2' } })))
  assert.ok(!/Signature|PKCS7/.test(x))
  // the same device makes the same file, so installing it again replaces the profile
  assert.equal(x, mobileconfig({ device: 'Phone', wifi: { ssid: NASTY, security: 'wpa3', password: 'pa<ss>&word', hidden: true } }))
})

test('mobileconfig: WireGuard through the WireGuard app provider', () => {
  const x = mobileconfig({ device: 'Laptop', wg: { name: 'Laptop', conf: CONF, platform: 'macos' } })
  assert.ok(x.includes('<string>com.apple.vpn.managed</string>'))
  assert.ok(x.includes('<string>com.wireguard.macos</string>'))
  assert.ok(x.includes('<key>WgQuickConfig</key>'))
  assert.ok(x.includes('<string>home.example.net</string>'))
  assert.ok(mobileconfig({ device: 'P', wg: { name: 'P', conf: CONF } }).includes('com.wireguard.ios'))
  assert.throws(() => mobileconfig({ device: 'P', wg: { name: 'P', conf: 'Endpoint = x' } }), /not a WireGuard/)
  assert.throws(() => mobileconfig({ device: 'P' }), /nothing/)
})

test('Windows profile: escaped name, hex SSID, key only when needed', () => {
  const x = windowsProfile({ ssid: 'A&B<é>', security: 'wpa2-wpa3', password: '"quoted"pw' })
  assert.ok(x.includes('<name>A&amp;B&lt;é&gt;</name>'))
  assert.ok(x.includes('<hex>4126423CC3A93E</hex>'))
  assert.ok(x.includes('<authentication>WPA2PSK</authentication>'))
  assert.ok(x.includes('<keyMaterial>&quot;quoted&quot;pw</keyMaterial>'))
  const o = windowsProfile({ ssid: 'Cafe', security: 'open', hidden: true })
  assert.ok(!o.includes('sharedKey'))
  assert.ok(o.includes('<encryption>none</encryption>') && o.includes('<nonBroadcast>true</nonBroadcast>'))
  assert.throws(() => windowsProfile({ ssid: 'home', security: 'wpa2' }), /password/)
  // a 64-hex-digit raw key is a networkKey, a passphrase is a passPhrase
  assert.ok(windowsProfile({ ssid: 'home', security: 'wpa2', password: 'ab'.repeat(32) }).includes('<keyType>networkKey</keyType>'))
  assert.ok(x.includes('<keyType>passPhrase</keyType>'))
})

test('file names are safe whatever the SSID', () => {
  assert.equal(fileSafe('../../etc/passwd'), 'etc-passwd')
  assert.equal(fileSafe('Alex’s phone'), 'Alex-s-phone')
  assert.equal(fileSafe('📶📶'), 'network')
})

test('zip: readable stored archive with correct CRCs', () => {
  assert.equal(crc32(new TextEncoder().encode('hello')), nodeCrc('hello'))
  const files = deviceBundle({ device: 'Phone', wifi: { ssid: 'home', security: 'wpa2', password: 'correct horse' }, wg: { name: 'Phone', conf: CONF, file: 'Phone.conf' } })
  assert.deepEqual(files.map((f) => f.name), ['Phone.mobileconfig', 'Phone-windows-wifi.xml', 'Phone-android-wifi-qr.txt', 'Phone.conf', 'README.txt'])
  const z = zip(files)
  const v = new DataView(z.buffer)
  assert.equal(v.getUint32(0, true), 0x04034b50)
  // end of central directory: entry count and offset point to real central headers
  const end = z.length - 22
  assert.equal(v.getUint32(end, true), 0x06054b50)
  assert.equal(v.getUint16(end + 10, true), files.length)
  let p = v.getUint32(end + 16, true)
  const dec = new TextDecoder()
  for (const f of files) {
    assert.equal(v.getUint32(p, true), 0x02014b50)
    const size = v.getUint32(p + 24, true), nlen = v.getUint16(p + 28, true), local = v.getUint32(p + 42, true)
    assert.equal(dec.decode(z.slice(p + 46, p + 46 + nlen)), f.name)
    const data = z.slice(local + 30 + nlen, local + 30 + nlen + size)
    assert.equal(dec.decode(data), f.text)
    assert.equal(v.getUint32(p + 16, true), nodeCrc(data))
    p += 46 + nlen
  }
})

test('bundle leaves out Wi-Fi files without a usable password', () => {
  const files = deviceBundle({ device: 'Phone', wifi: { ssid: 'home', security: 'wpa2' } })
  assert.deepEqual(files.map((f) => f.name), ['Phone.mobileconfig', 'README.txt'])
  // the README only describes files that are in the zip
  const readme = files[1].text
  assert.ok(!/Android|Windows|netsh|WireGuard/.test(readme), readme)
  assert.match(readme, /mobileconfig/)
  const full = deviceBundle({ device: 'Phone', wifi: { ssid: 'home', security: 'wpa2', password: 'correct horse' }, wg: { name: 'Phone', conf: CONF, file: 'Phone.conf' } }).at(-1)!.text
  assert.match(full, /Android/); assert.match(full, /netsh/); assert.match(full, /\.conf/)
})

test('security from the router and the SSIDs a profile can be made for', () => {
  assert.deepEqual([undefined, [], ['wpa2-psk'], ['wpa3-psk'], ['wpa2-psk', 'wpa3-psk'], ['owe'], ['wpa2-eap']].map(securityOf), ['unknown', 'open', 'wpa2', 'wpa3', 'wpa2-wpa3', 'owe', 'eap'])
  const rows = [{ ssid: 'home', auth: ['wpa3-psk'] }, { ssid: 'home', auth: ['wpa2-psk'] }, { ssid: 'corp', auth: ['wpa2-eap'] }, { ssid: 'hid', auth: [], 'hide-ssid': true }, { ssid: 'hid2', auth: ['wpa2-psk'], 'hide-ssid': 'true' }, { ssid: 'mystery' }, { name: 'wifi9' }, { ssid: 'tik-uplink', auth: ['wpa2-psk'], comment: 'tik:mesh' }]
  assert.deepEqual(profileNets(rows), [{ name: 'home', security: 'wpa3', hidden: false }, { name: 'hid', security: 'open', hidden: true }, { name: 'hid2', security: 'wpa2', hidden: true }])
  assert.deepEqual(profileNets(null), [])
})
