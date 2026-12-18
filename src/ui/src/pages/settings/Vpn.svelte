<script lang="ts">
  import { raw, internet, clients, parseUptime, dur, isBackend } from '../../lib/data'
  import { review } from '../../lib/apply.svelte'
  import { api, ApiError } from '../../lib/backend'
  import { CA_CERT, CA_FILE, CN_RE, SERVER_CERT, ovpnProfile, profileName, remoteHost, validHost } from '../../lib/ovpn'
  import Icon from '../../lib/Icon.svelte'
  import Section from '../../lib/ui/Section.svelte'
  import Field from '../../lib/ui/Field.svelte'
  import Toggle from '../../lib/ui/Toggle.svelte'
  import Modal from '../../lib/ui/Modal.svelte'
  import Qr from '../../lib/ui/Qr.svelte'
  import DeviceProfiles from '../../lib/ui/DeviceProfiles.svelte'
  import { profileNets } from '../../lib/profiles'
  import { confName, endpointOf, lanSubnets, nextPeerAddress, parseCidr, peerConfig, serverOf } from '../../lib/wgpeer'
  import { inviteLink } from '../../lib/invite'
  import VpnInvites from './VpnInvites.svelte'
  import OvpnSites from './OvpnSites.svelte'
  import SiteMagic from './SiteMagic.svelte'

  const wg: any[] = raw.wireguard ?? []
  const peers: any[] = raw.wgPeers ?? []
  // peers kept to the internet: their firewall rules are tagged tik:wgnet:<public key> (server: intents/vpn.rs)
  const netOnlyKeys = new Set<string>((Array.isArray(raw.filter) ? raw.filter : []).map((f: any) => String(f?.comment ?? '')).filter((c: string) => c.startsWith('tik:wgnet:')).map((c: string) => c.slice(10)))
  const l2tp: any = raw.l2tp ?? {}
  const bth = wg.find((w) => w.name === 'back-to-home-vpn')

  // keys are generated in the browser and never leave it except inside the peer's config/QR
  const b64 = (b: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(b)))
  async function keypair() {
    const k = (await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits'])) as CryptoKeyPair
    const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', k.privateKey))
    return { priv: b64(pkcs8.slice(-32).buffer), pub: b64(await crypto.subtle.exportKey('raw', k.publicKey)) }
  }

  // "Connect a device": address, endpoint, routes and port come from the router (lib/wgpeer.ts), not fixed values
  const server = serverOf(raw)
  const srv = wg.find((w) => w.name === 'wg-tik')
  const where = endpointOf({ ddns: raw.cloud?.['dns-name'], publicIp: internet.publicIp, wanIp: internet.wanIp })
  const homeNets = lanSubnets(raw)
  let add = $state<null | { name: string; ip: string; full: boolean; netOnly: boolean; priv: string; pub: string; err?: string; sent?: boolean }>(null)
  // the server's rule for names (apply.rs ros_name), checked here so "Alex's phone" fails at once and not at review
  const NAME = /^[A-Za-z0-9_. -]{1,40}$/
  // addresses already sent for review in this page: the router data shown here may not have caught up yet
  const given: string[] = []
  async function newPeer() {
    add = { name: 'Phone', ip: nextPeerAddress(server?.address?.host ? `${server.address.host}/${server.address.bits}` : undefined, [...given, ...peers.map((p) => (p['allowed-address'] ?? []).join?.(',') ?? String(p['allowed-address'] ?? ''))]) ?? '', full: true, netOnly: false, priv: '', pub: '' }
    try { Object.assign(add, await keypair()) } catch { add.err = 'This browser has no X25519 in WebCrypto, so it can\'t make the keys. Use a current Chrome, Edge, Firefox or Safari.' }
  }
  const confOrError = $derived.by(() => {
    if (!add) return { conf: '', error: '' }
    if (!server) return { conf: '', error: 'there is no tikontrol WireGuard server yet: create wg-tik first' }
    if (!NAME.test(add.name.trim())) return { conf: '', error: 'the name can have letters, digits, spaces and - _ . only' }
    try {
      return { conf: peerConfig({ privateKey: add.priv, address: add.ip, dns: internet.gatewayIp, serverKey: server?.publicKey ?? '', host: where.host ?? '', port: server?.port ?? 13231, allowed: add.full ? ['0.0.0.0/0', '::/0'] : [...homeNets, ...(server?.address ? [server.address.network] : [])], tikontrol: isBackend ? `${location.origin}/` : undefined }), error: '' }
    } catch (e) { return { conf: '', error: (e as Error).message } }
  })
  const conf = $derived(confOrError.conf)
  function download() {
    if (!conf || !add) return
    const a = document.createElement('a')
    a.href = URL.createObjectURL(new Blob([conf], { type: 'application/octet-stream' }))
    a.download = confName(add.name)
    a.click()
    setTimeout(() => URL.revokeObjectURL(a.href), 30_000) // slow mobile browsers read the blob late
  }

  // a one-time link instead of the QR code (server: invites.rs): the profile is sealed on the tikontrol server until the
  // link is opened once, and only once the peer is on the router
  let inv = $state({ hours: 24, link: '', err: '', busy: false, copied: false })
  async function makeInvite() {
    if (!add || !conf) return
    inv.busy = true
    inv.err = ''
    try {
      const r = await api<{ token: string }>('/invites', { method: 'POST', body: { name: add.name.trim(), public_key: add.pub, profile: conf, hours: +inv.hours } })
      inv.link = inviteLink(location.origin, r.token)
      dispatchEvent(new Event('tik-invites'))
    } catch (e) { inv.err = (e as Error).message } finally { inv.busy = false }
  }
  async function copyInvite() {
    try { await navigator.clipboard.writeText(inv.link); inv.copied = true } catch { inv.copied = false }
  }

  // WireGuard peers tikontrol can pause or remove: everything but Back To Home (managed by /ip/cloud)
  const ownPeer = (p: any) => p.interface !== 'back-to-home-vpn' && !!p['public-key']
  const peerName = (p: any) => p.name || String(p['public-key']).slice(0, 8)
  const removePeer = (p: any) => review(`Remove WireGuard peer ${peerName(p)}`, [`/interface/wireguard/peers/remove [find public-key="${p['public-key']}"]`], { kind: 'remove-wireguard-peer', public_key: p['public-key'] })
  // the server works out the exact rules (and their place in each chain); these lines are only the preview without it
  const peerAccess = (p: any) => {
    const toNet = !netOnlyKeys.has(p['public-key']), ip = String((p['allowed-address'] ?? [])[0] ?? '').split('/')[0], tag = `tik:wgnet:${p['public-key']}`
    review(`${peerName(p)}: ${toNet ? 'internet only' : 'home network and internet'}`,
      toNet ? [`/ip/firewall/filter/add chain=input src-address=${ip} protocol=udp dst-port=53 action=accept comment="${tag}"`, `/ip/firewall/filter/add chain=input src-address=${ip} protocol=tcp dst-port=53 action=accept comment="${tag}"`, `/ip/firewall/filter/add chain=input src-address=${ip} action=drop comment="${tag}"`, `/ip/firewall/filter/add chain=forward src-address=${ip} out-interface-list=WAN action=accept comment="${tag}"`, `/ip/firewall/filter/add chain=forward src-address=${ip} action=drop comment="${tag}"`]
        : [`/ip/firewall/filter/remove [find comment="${tag}"]`],
      { kind: 'wireguard-peer-access', public_key: p['public-key'], internet_only: toNet })
  }
  const togglePeer = (p: any) => review(`${p.disabled ? 'Enable' : 'Disable'} WireGuard peer ${peerName(p)}`, [`/interface/wireguard/peers/set [find public-key="${p['public-key']}"] disabled=${p.disabled ? 'no' : 'yes'}`], { kind: 'wireguard-peer-enabled', public_key: p['public-key'], enabled: !!p.disabled })

  // Connected now: L2TP/OpenVPN sessions plus WireGuard peers with a handshake in the last 3 minutes
  // (WireGuard re-handshakes every 2 minutes while a peer is up). Names come from other devices: text only.
  const HANDSHAKE_S = 180
  const connected = [
    ...(raw.pppActive ?? []).map((a: any) => ({ who: a.name, type: a.service === 'ovpn' ? 'OpenVPN' : a.service === 'l2tp' ? 'L2TP/IPsec' : String(a.service ?? ''), from: a['caller-id'] ?? '', address: a.address ?? '', since: `up ${dur(parseUptime(a.uptime))}`, enc: a.encoding || '—' })),
    ...peers.filter((p) => { const s = parseUptime(p['last-handshake']); return s != null && s <= HANDSHAKE_S && !p.disabled })
      .map((p) => ({ who: peerName(p), type: p.interface === 'back-to-home-vpn' ? 'Back To Home' : 'WireGuard', from: p['endpoint-address'] || '', address: (p['allowed-address'] ?? [])[0] ?? '', since: `handshake ${p['last-handshake']} ago`, enc: 'WireGuard' })),
  ]

  // OpenVPN: 7.17+ lists several servers (disabled=), older versions have one (enabled=)
  const ovpns: any[] = raw.ovpn ?? []
  const ovpnName: string = ovpns[0]?.name ?? ''
  const ovpnOn = (o: any) => (o.name ? !o.disabled : !!o.enabled)
  const noCert = (o: any) => !o.certificate || o.certificate === 'none'
  let ovpn = $state({ on: ovpns.some(ovpnOn) })
  const ovpnMissing = $derived(ovpns.length === 0 ? 'There is no OpenVPN server on this router yet.' : ovpns.every(noCert) ? 'The OpenVPN server has no certificate, so it can\'t accept connections. It needs a certificate authority (CA) and a server certificate signed by it.' : '')

  // tikontrol's own certificates (ovpn-certificates intent): a CA and a server certificate, known by their tik-
  // names (/certificate has no comment). Only one of the two is a leftover or made by hand: tikontrol leaves it alone.
  const certs: any[] = raw.certificates ?? []
  const ourCert = (name: string) => certs.find((c) => c.name === name)
  const ovpnCa = ourCert(CA_CERT)
  const ovpnSrvCert = ourCert(SERVER_CERT)
  const certClash = !(ovpnCa && ovpnSrvCert) && !!(ovpnCa || ovpnSrvCert)
  // the server the profile is for: the one using our certificate, else the first
  const ovpnSrv: any = ovpns.find((o) => o.certificate === SERVER_CERT) ?? ovpns[0] ?? {}
  const usesOurs = ovpns.some((o) => o.certificate === SERVER_CERT)
  const guessHost = remoteHost(raw.cloud)
  let cert = $state({ cn: guessHost, keySize: 2048, use: ovpns.length > 0 && ovpns.every(noCert) })
  const certErr = $derived(cert.cn && !CN_RE.test(cert.cn) ? 'Name: letters, digits, . and - only (the router\'s DDNS name or public address)' : '')
  const useOn = (name: string) => ({ kind: 'ovpn-server-certificate', name })
  const useCmd = (name: string) => `/interface/ovpn-server/server/set ${name ? `[find name="${name}"] ` : ''}certificate=${SERVER_CERT}`
  function certReview() {
    const make = { kind: 'ovpn-certificates', common_name: cert.cn, key_size: +cert.keySize }
    const cmds = [
      `/certificate/add name=${CA_CERT} common-name=tikontrol-ovpn-ca key-size=${cert.keySize} days-valid=3650 key-usage=key-cert-sign,crl-sign`,
      `/certificate/sign [find name="${CA_CERT}"]`,
      `/certificate/add name=${SERVER_CERT} common-name=${cert.cn} key-size=${cert.keySize} days-valid=3650 key-usage=digital-signature,key-encipherment,tls-server`,
      `/certificate/sign [find name="${SERVER_CERT}"] ca=${CA_CERT}`,
      `/certificate/export-certificate [find name="${CA_CERT}"] type=pem file-name=cert_export_${CA_CERT}`,
    ]
    if (cert.use && ovpns.length) review('OpenVPN certificates', [...cmds, useCmd(ovpnName)], { kind: 'batch', title: 'OpenVPN certificates', intents: [make, useOn(ovpnName)] })
    else review('OpenVPN certificates', cmds, make)
  }

  // client profile: built here from the server settings and the CA's public certificate (fetched from
  // the router through tikontrol), then offered as a download. It holds no password and no key.
  let prof = $state({ remote: guessHost, err: '', busy: false, missing: false })
  async function downloadProfile() {
    prof.err = ''
    prof.missing = false
    prof.busy = true
    try {
      const pem = await api<string>(`/tools/export?name=${encodeURIComponent(CA_FILE)}`)
      const text = ovpnProfile({ remote: prof.remote, server: ovpnSrv, caPem: typeof pem === 'string' ? pem : '' })
      const a = document.createElement('a')
      a.href = URL.createObjectURL(new Blob([text], { type: 'application/x-openvpn-profile' }))
      a.download = profileName(prof.remote)
      a.click()
      setTimeout(() => URL.revokeObjectURL(a.href), 10_000)
    } catch (e) {
      prof.err = (e as Error).message
      // the router couldn't read the file (deleted, or never written): offer to write it again
      prof.missing = e instanceof ApiError && (e.status === 404 || e.status === 502)
    } finally { prof.busy = false }
  }
  const reexport = () => review(`Export the public certificate of ${CA_CERT}`, [`/file/remove [find name="${CA_FILE}"]`, `/certificate/export-certificate [find name="${CA_CERT}"] type=pem file-name=cert_export_${CA_CERT}`], { kind: 'export-ovpn-ca' })

  // L2TP always runs over IPsec: enabling sets use-ipsec=required with a pre-shared secret.
  // Secrets are typed or generated here, sent once in the intent, and masked in every preview.
  const ipsecRequired = l2tp['use-ipsec'] === 'required'
  let l2 = $state({ on: !!l2tp.enabled, secret: '', show: false })
  const SECRET_RE = /^[\x21-\x7e]{12,64}$/
  function randomSecret(n = 20) {
    const abc = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
    const v = crypto.getRandomValues(new Uint32Array(n))
    return Array.from(v, (x) => abc[x % abc.length]).join('')
  }
  const l2Ok = $derived(!l2.on || (l2.secret ? SECRET_RE.test(l2.secret) : ipsecRequired))
  function l2Review() {
    const set = `/interface/l2tp-server/server/set enabled=${l2.on ? 'yes use-ipsec=required' : 'no'}${l2.on && l2.secret ? ' ipsec-secret="********"' : ''}`
    review('L2TP server', [set], { kind: 'vpn-server', server: 'l2tp', enabled: l2.on, ...(l2.on && l2.secret ? { ipsec_secret: l2.secret } : {}) })
    l2.secret = ''
    l2.show = false
  }

  // VPN users (/ppp/secret): only the ones tikontrol created (tik:vpn-user:) can be removed here
  const pppSecrets: any[] = raw.pppSecrets ?? []
  const profiles: string[] = (raw.pppProfiles ?? []).map((p: any) => p.name).filter(Boolean)
  const USER_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/
  let user = $state({ name: '', password: '', service: 'l2tp', profile: profiles.includes('default-encryption') || !profiles.length ? 'default-encryption' : profiles[0], show: false })
  const userErr = $derived(!user.name ? '' : !USER_RE.test(user.name) ? 'Name: 1-32 letters, digits, . _ -' : user.password && !SECRET_RE.test(user.password) ? 'Password: 12-64 characters, no spaces' : user.password.toLowerCase().includes(user.name.toLowerCase()) ? 'The password must not contain the name' : '')
  function userReview() {
    review(`VPN user ${user.name}`, [`/ppp/secret/add name=${user.name} password="********" service=${user.service} profile=${user.profile} comment=tik:vpn-user:${user.name}`],
      { kind: 'vpn-user', name: user.name, password: user.password, service: user.service, profile: user.profile })
    user.password = ''
    user.show = false
  }
  const removeUser = (u: any) => review(`Remove VPN user ${u.name}`, [`/ppp/secret/remove [find comment="tik:vpn-user:${u.name}"]`, `/ppp/active/remove [find name="${u.name}"]`], { kind: 'remove-vpn-user', name: u.name })
  const tagged = (k: string) => wg.filter((w) => String(w.comment ?? '').startsWith(`tik:${k}:`))
  const vpnClients = tagged('vpnc')
  const tunnels = tagged('s2s')
  const rules: any[] = raw.routingRules ?? []
  const bthUsers: any[] = raw.bthUsers ?? []
  const peerOf = (n: string) => peers.find((p) => p.interface === n)
  const sourcesOf = (n: string) => rules.filter((r) => r.comment === `tik:vpnc:${n}` && r.table === `tik-vpn-${n}`).map((r) => r['src-address'])
  // kill switch: a blackhole default in the client's table (server: vpn.rs `vpn-kill-switch`)
  const killOn = (n: string) => (raw.routes ?? []).some((r: any) => r?.comment === `tik:killsw:${n}`)
  const kill = (n: string, on: boolean) => review(`${on ? 'Kill switch for' : 'Turn off the kill switch for'} ${n}`, [on ? `/ip/route/add dst-address=0.0.0.0/0 blackhole=yes routing-table=tik-vpn-${n} distance=250 comment=tik:killsw:${n}` : `/ip/route/remove [find comment="tik:killsw:${n}"]`], { kind: 'vpn-kill-switch', name: n, enabled: on })
  const lans = [...new Set<string>((raw.dhcpNetworks ?? []).map((n: any) => n.address as string).filter(Boolean))]
  const splitEp = (s: string): [string, number] => { const [h, p] = s.trim().split(':'); return [h ?? '', +(p || 51820)] }

  // provider's private key is pasted, generated here, or left empty for the router to generate one
  let client = $state({ name: 'vpn1', address: '', publicKey: '', endpoint: '', privateKey: '', myPub: '', all: false, only: [] as string[], err: '' })
  async function genClientKey() {
    try { const k = await keypair(); client.privateKey = k.priv; client.myPub = k.pub } catch { client.err = 'This browser has no X25519 in WebCrypto: leave the key empty and the router generates one.' }
  }
  const clientSources = $derived(client.all ? lans : client.only)
  function clientReview() {
    const [ep, port] = splitEp(client.endpoint)
    review(`VPN client ${client.name}`, [`/interface/wireguard/add name=${client.name}${client.privateKey ? ' private-key="********"' : ''}`, `/interface/wireguard/peers/add interface=${client.name} endpoint-address=${ep} endpoint-port=${port} allowed-address=0.0.0.0/0`, ...clientSources.map((s) => `/routing/rule/add src-address=${s} action=lookup table=tik-vpn-${client.name}`)],
      { kind: 'wireguard-client', name: client.name, private_key: client.privateKey, address: client.address, public_key: client.publicKey.trim(), endpoint: ep, endpoint_port: port, sources: clientSources })
  }

  let s2s = $state({ name: 's2s1', port: 13232, address: '10.255.0.1/30', publicKey: '', endpoint: '', remote: '10.0.1.0/24' })
  function s2sReview() {
    const [ep, port] = s2s.endpoint ? splitEp(s2s.endpoint) : ['', 0]
    const remote = s2s.remote.split(',').map((x) => x.trim()).filter(Boolean)
    review(`Site-to-site ${s2s.name}`, [`/interface/wireguard/add name=${s2s.name} listen-port=${s2s.port}`, `/interface/wireguard/peers/add interface=${s2s.name} allowed-address=${remote.join(',')}`, ...remote.map((r) => `/ip/route/add dst-address=${r} gateway=${s2s.name}`)],
      { kind: 'site-to-site', name: s2s.name, listen_port: +s2s.port, address: s2s.address, public_key: s2s.publicKey.trim(), endpoint: ep, endpoint_port: port || +s2s.port, remote_subnets: remote })
  }
</script>

<Section title="WireGuard server" desc="Phones and laptops connect home. One QR code per device." ros="/interface/wireguard/print proplist=name,listen-port,mtu,running,disabled,comment,public-key; /interface/wireguard/peers/print proplist=interface,name,allowed-address,endpoint-address,endpoint-port,last-handshake,rx,tx,comment,disabled,public-key">
  {#snippet actions()}<button class="btn primary" onclick={newPeer}><Icon name="plus" size={14} /> Add device</button>{/snippet}
  {#if !srv}<div class="muted small">No tikontrol WireGuard server yet. <button class="btn small" onclick={() => review('WireGuard server wg-tik', ['/interface/wireguard/add name=wg-tik listen-port=13231', '/ip/address/add address=10.66.0.1/24 interface=wg-tik', '/interface/list/member/add list=LAN interface=wg-tik', '/ip/firewall/filter/add chain=input protocol=udp dst-port=13231 action=accept comment=tik:wgsrv:wg-tik'], { kind: 'wireguard-server', name: 'wg-tik', listen_port: 13231, address: '10.66.0.1/24', lan: true })}>Create <span class="mono">wg-tik</span> on port 13231</button></div>{/if}
  <table>
    <thead><tr><th>Device</th><th>Interface</th><th>Allowed IPs</th><th>Last handshake</th><th class="r">Traffic</th><th><span class="sr">Actions</span></th></tr></thead>
    <tbody>{#each peers as p}<tr class="nohover"><td><b>{p.name}</b> <span class="muted small">{p.comment ?? ''}</span>{#if p.disabled} <span class="pill">Disabled</span>{/if}{#if netOnlyKeys.has(p['public-key'])} <span class="pill" title="Reaches the internet and the router's DNS only">Internet only</span>{/if}</td><td class="mono small">{p.interface}</td><td class="mono small">{(p['allowed-address'] ?? []).join(', ')}</td><td>{p['last-handshake'] ?? 'never'}</td><td class="r mono small">{p.rx ?? 0} / {p.tx ?? 0}</td>
      <td class="r nowrap">{#if ownPeer(p)}<button class="btn small" onclick={() => togglePeer(p)} aria-label={`${p.disabled ? 'Enable' : 'Disable'} ${peerName(p)}`}>{p.disabled ? 'Enable' : 'Disable'}</button> <button class="btn small" onclick={() => peerAccess(p)} aria-label={`${netOnlyKeys.has(p['public-key']) ? 'Allow the home network for' : 'Limit to internet only:'} ${peerName(p)}`}>{netOnlyKeys.has(p['public-key']) ? 'Allow home' : 'Internet only'}</button> <button class="btn small" onclick={() => removePeer(p)} aria-label={`Remove ${peerName(p)}`}>Remove</button>{:else if p.interface === 'back-to-home-vpn'}<span class="muted small">MikroTik app</span>{/if}</td></tr>{/each}</tbody>
  </table>
</Section>

<VpnInvites />

<Section title="Connected now" desc="VPN users and devices online at the moment: L2TP and OpenVPN sessions, and WireGuard peers with a handshake in the last 3 minutes." ros="/ppp/active/print; /interface/wireguard/peers/print proplist=interface,name,allowed-address,endpoint-address,endpoint-port,last-handshake,rx,tx,comment,disabled,public-key">
  {#if connected.length}
    <table><thead><tr><th>Who</th><th>VPN</th><th>From</th><th>Address</th><th>Connected</th><th>Encryption</th></tr></thead>
      <tbody>{#each connected as c}<tr class="nohover"><td><b>{c.who}</b></td><td>{c.type}</td><td class="mono small">{c.from || '—'}</td><td class="mono small">{c.address || '—'}</td><td class="small">{c.since}</td><td class="small">{c.enc}</td></tr>{/each}</tbody></table>
  {:else}<div class="muted small">Nobody is connected over VPN right now.</div>{/if}
</Section>

<Section title="Back To Home" desc="MikroTik's built-in relay VPN (Teleport). Works behind double NAT; devices are added in the MikroTik app, so this is read-only." ros="/ip/cloud/print proplist=public-address,dns-name,back-to-home-vpn,ddns-enabled; /ip/cloud/back-to-home-users/print proplist=name,allow-lan,disabled,comment,expires">
  <Field label="Status"><span class="pill" class:ok={internet.bth && bth?.running}>{internet.bth ? (bth?.running ? 'Running' : 'Enabled, not running') : (raw.cloud?.['back-to-home-vpn'] ?? 'Not available')}</span></Field>
  {#if bthUsers.length}
    <table><thead><tr><th>User</th><th>LAN access</th><th>Expires</th><th>State</th></tr></thead>
      <tbody>{#each bthUsers as u}<tr class="nohover"><td><b>{u.name}</b> <span class="muted small">{u.comment ?? ''}</span></td><td>{u['allow-lan'] ? 'Yes' : 'Internet only'}</td><td>{u.expires || 'never'}</td><td><span class="pill">{u.disabled ? 'Disabled' : 'Active'}</span></td></tr>{/each}</tbody></table>
  {:else}<Field label="Devices"><span>{peers.filter((p) => p.interface === 'back-to-home-vpn').length}</span></Field>{/if}
</Section>

<Section title="L2TP/IPsec server" desc="For devices without WireGuard: L2TP/IPsec is built into every OS. Each device needs the shared IPsec secret and a VPN user." ros="/interface/l2tp-server/server/print proplist=enabled,use-ipsec">
  <Field label="L2TP / IPsec"><Toggle bind:checked={l2.on} label="L2TP" /></Field>
  <Field label="Encryption"><span class="pill" class:ok={ipsecRequired}>{ipsecRequired ? 'IPsec required' : `IPsec ${l2tp['use-ipsec'] ?? 'unknown'}: not encrypted`}</span></Field>
  {#if l2.on}
    <Field label="IPsec secret" help={ipsecRequired ? 'Leave empty to keep the current secret, or set a new one (every device must then use it).' : 'Required: 12-64 characters, no spaces. Sent to the router once, never stored or shown again by tikontrol: copy it now.'}>
      <input type={l2.show ? 'text' : 'password'} class="mono" bind:value={l2.secret} autocomplete="new-password" aria-label="IPsec secret" />
      <button class="btn small" onclick={() => { l2.secret = randomSecret(); l2.show = true }}>Generate</button>
      <button class="btn small" onclick={() => (l2.show = !l2.show)} aria-pressed={l2.show}>{l2.show ? 'Hide' : 'Show'}</button>
    </Field>
  {/if}
  <div class="r"><button class="btn primary" disabled={!l2Ok} onclick={l2Review}>Review L2TP</button></div>
</Section>

<Section title="OpenVPN server" desc="For devices with an OpenVPN app. It needs a certificate on the router before it can accept connections." ros="/interface/ovpn-server/server/print proplist=name,disabled,enabled,port,protocol,certificate,auth,cipher,mode,require-client-certificate; /certificate/print proplist=name,common-name,invalid-after,trusted,comment">
  {#each ovpns as o}
    <Field label={o.name ? `Server ${o.name}` : 'Server'}><span class="pill" class:ok={ovpnOn(o) && !noCert(o)}>{ovpnOn(o) ? 'On' : 'Off'}</span> <span class="muted small">{o.protocol ?? 'tcp'} {o.port ?? 1194} · certificate: {noCert(o) ? 'none' : o.certificate}</span></Field>
  {/each}
  {#if ovpnMissing}
    <div class="note" role="note"><b>What's missing:</b> {ovpnMissing}{#if ovpns.length && !(ovpnCa && ovpnSrvCert)} tikontrol can create them below.{/if}</div>
  {/if}
  {#if ovpnCa && ovpnSrvCert}
    <Field label="Certificates"><span class="mono small">{CA_CERT}</span> <span class="muted small">and</span> <span class="mono small">{SERVER_CERT}</span> <span class="muted small">for {ovpnSrvCert['common-name'] ?? '—'}{#if ovpnSrvCert['invalid-after']}, valid until {ovpnSrvCert['invalid-after']}{/if}</span></Field>
    {#if ovpns.length && !usesOurs}
      <div class="r"><button class="btn" onclick={() => review(`Use ${SERVER_CERT} on the OpenVPN server`, [useCmd(ovpnName)], useOn(ovpnName))}>Use <span class="mono">{SERVER_CERT}</span> on the server</button></div>
    {/if}
    {#if ovpns.length}
      <Field label="Server address" help="The router's DDNS name or public address, as devices reach it from the internet">
        <input type="text" bind:value={prof.remote} placeholder="vpn.example.net" aria-label="OpenVPN server address" aria-invalid={!!prof.remote && !validHost(prof.remote.trim())} />
      </Field>
      {#if ovpnSrv['require-client-certificate']}<div class="muted small" role="note">The server requires client certificates; this profile logs in with a VPN user only. Set require-client-certificate=no in RouterOS for it to connect.</div>{/if}
      {#if prof.err}<div class="muted small" role="alert">{prof.err}{#if prof.missing} <button class="btn small" onclick={reexport}>Export the CA certificate again</button>{/if}</div>{/if}
      <div class="r">
        {#if !isBackend}<span class="muted small">Downloads need the tikontrol server. </span>{/if}
        <button class="btn primary" disabled={!isBackend || prof.busy || !validHost(prof.remote.trim())} onclick={downloadProfile}><Icon name="download" size={14} /> Download client profile</button>
      </div>
      <div class="muted small">A .ovpn file with the server address, its settings and the CA's public certificate. It holds no password: the OpenVPN app asks for a VPN user (below) when connecting.</div>
    {/if}
  {:else if certClash}
    <div class="note" role="note">This router has certificates named <span class="mono">{CA_CERT}</span> or <span class="mono">{SERVER_CERT}</span> that tikontrol didn't create, so it doesn't touch them. Remove or rename them in RouterOS (/certificate) to create new ones here, or pick a certificate on the server in RouterOS.</div>
  {:else}
    <Field label="Server name" help="Common name of the server certificate: the router's DDNS name or public address. Letters, digits, . and -">
      <input type="text" bind:value={cert.cn} placeholder="vpn.example.net" aria-label="Server certificate common name" aria-invalid={!!certErr} />
    </Field>
    <Field label="Key size" help="4096 bits can take minutes to sign on small routers"><select bind:value={cert.keySize} aria-label="Key size"><option value={2048}>2048 bits</option><option value={4096}>4096 bits</option></select></Field>
    {#if ovpns.length}<Field label="Use it on the server" help={ovpnName ? `Sets the certificate on ${ovpnName} in the same change` : 'Sets the certificate on the OpenVPN server in the same change'}><Toggle bind:checked={cert.use} label="Use on the server" /></Field>{/if}
    {#if certErr}<div class="muted small" role="alert">{certErr}</div>{/if}
    <div class="r"><button class="btn primary" disabled={!cert.cn || !!certErr} onclick={certReview}>Create certificates</button></div>
  {/if}
  {#if ovpns.length}
    <Field label="OpenVPN"><Toggle bind:checked={ovpn.on} label="OpenVPN" /></Field>
    <div class="r"><button class="btn" disabled={ovpn.on && ovpns.every(noCert)} title={ovpn.on && ovpns.every(noCert) ? 'Add a certificate first' : undefined} onclick={() => review('OpenVPN server', [`/interface/ovpn-server/server/set ${ovpnName ? `[find name="${ovpnName}"] disabled=${ovpn.on ? 'no' : 'yes'}` : `enabled=${ovpn.on ? 'yes' : 'no'}`}`], { kind: 'vpn-server', server: 'ovpn', enabled: ovpn.on, name: ovpnName })}>Review OpenVPN</button></div>
  {/if}
</Section>

<OvpnSites />

<SiteMagic />

<Section title="VPN users" desc="Logins for L2TP/IPsec and OpenVPN. Passwords are sent to the router once and never stored or shown by tikontrol." ros="/ppp/secret/print proplist=name,service,profile,disabled,comment; /ppp/profile/print">
  {#if pppSecrets.length}
    <table><thead><tr><th>User</th><th>VPN</th><th>Profile</th><th>State</th><th><span class="sr">Actions</span></th></tr></thead>
      <tbody>{#each pppSecrets as u}<tr class="nohover"><td><b>{u.name}</b></td><td>{u.service === 'ovpn' ? 'OpenVPN' : u.service === 'l2tp' ? 'L2TP' : (u.service ?? 'any')}</td><td class="small">{u.profile ?? ''}</td><td><span class="pill">{u.disabled ? 'Disabled' : 'Active'}</span></td>
        <td class="r">{#if u.comment === `tik:vpn-user:${u.name}`}<button class="btn small" onclick={() => removeUser(u)} aria-label={`Remove VPN user ${u.name}`}>Remove</button>{:else}<span class="muted small">not from tikontrol</span>{/if}</td></tr>{/each}</tbody></table>
  {/if}
  <Field label="Name" help="Letters, digits, . _ -"><input type="text" bind:value={user.name} autocomplete="off" aria-label="VPN user name" /></Field>
  <Field label="Password" help="12-64 characters, no spaces. Copy it now: it can't be shown again.">
    <input type={user.show ? 'text' : 'password'} class="mono" bind:value={user.password} autocomplete="new-password" aria-label="VPN user password" />
    <button class="btn small" onclick={() => { user.password = randomSecret(); user.show = true }}>Generate</button>
    <button class="btn small" onclick={() => (user.show = !user.show)} aria-pressed={user.show}>{user.show ? 'Hide' : 'Show'}</button>
  </Field>
  <Field label="VPN"><select bind:value={user.service} aria-label="VPN type"><option value="l2tp">L2TP/IPsec</option><option value="ovpn">OpenVPN</option></select></Field>
  <Field label="Profile" help="default-encryption requires encryption"><select bind:value={user.profile} aria-label="PPP profile">{#each profiles.length ? profiles : ['default-encryption'] as pr}<option value={pr}>{pr}</option>{/each}</select></Field>
  {#if userErr}<div class="muted small" role="alert">{userErr}</div>{/if}
  <div class="r"><button class="btn primary" disabled={!user.name || !user.password || !!userErr} onclick={userReview}>Review & apply</button></div>
</Section>

<Section title="VPN client" desc="WireGuard tunnel to a VPN provider. Pick which devices or networks go through it (policy-based routing); the rest keeps your normal connection." ros="/interface/wireguard/print proplist=name,listen-port,mtu,running,disabled,comment,public-key; /routing/rule/print">
  {#if vpnClients.length}
    <table><thead><tr><th>Tunnel</th><th>Provider</th><th>Routed through it</th><th>State</th><th><span title="Devices routed through the tunnel get no internet while it is down, instead of using your normal connection">Kill switch</span></th></tr></thead>
      <tbody>{#each vpnClients as v}{@const p = peerOf(v.name)}<tr class="nohover"><td><b>{v.name}</b>{#if v['public-key']}<div class="mono tiny muted">{v['public-key']}</div>{/if}</td><td class="mono small">{p ? `${p['endpoint-address']}:${p['endpoint-port']}` : '—'}</td><td class="mono small">{sourcesOf(v.name).join(', ') || 'nothing'}</td><td><span class="pill" class:ok={v.running}>{v.running ? 'Up' : 'Down'}</span>{#if p?.['last-handshake']} <span class="muted small">{p['last-handshake']}</span>{/if}</td>
        <td>{#if sourcesOf(v.name).length}{@const on = killOn(v.name)}<span class="pill" class:ok={on}>{on ? 'On' : 'Off'}</span> <button class="btn small" aria-label="{on ? 'Turn off' : 'Turn on'} the kill switch for {v.name}" onclick={() => kill(v.name, !on)}>{on ? 'Turn off' : 'Turn on'}</button>{:else}<span class="muted small">—</span>{/if}</td></tr>{/each}</tbody></table>
    <p class="muted small">Kill switch: devices routed through a tunnel lose internet while it is down, instead of quietly using your normal connection.</p>
  {/if}
  <Field label="Name"><input type="text" bind:value={client.name} aria-label="Tunnel name" /></Field>
  <Field label="Tunnel address" help="From the provider's config, e.g. 10.2.0.2/32"><input type="text" bind:value={client.address} aria-label="Tunnel address" /></Field>
  <Field label="Provider public key"><input type="text" class="mono" bind:value={client.publicKey} aria-label="Provider public key" /></Field>
  <Field label="Endpoint" help="host:port"><input type="text" bind:value={client.endpoint} placeholder="vpn.example.com:51820" aria-label="Endpoint" /></Field>
  <Field label="Private key" help="Paste the provider's, generate one here, or leave empty for the router to make one. Sent to the router once, never stored by tikontrol.">
    <input type="password" class="mono" bind:value={client.privateKey} autocomplete="off" aria-label="Private key" /><button class="btn small" onclick={genClientKey}>Generate</button></Field>
  {#if client.myPub}<Field label="Your public key" help="Register this with the provider"><span class="mono small">{client.myPub}</span></Field>{/if}
  {#if client.err}<div class="muted small">{client.err}</div>{/if}
  <Field label="Route all LAN devices" help={lans.join(', ') || 'No DHCP networks found'}><Toggle bind:checked={client.all} label="All LAN devices" /></Field>
  {#if !client.all}<Field label="Only these devices" help="Policy-based routing per device"><select multiple bind:value={client.only} aria-label="Devices routed through the VPN" size="4">{#each clients.filter((c) => c.ip && c.ip !== '—') as c}<option value={`${c.ip}/32`}>{c.name} ({c.ip})</option>{/each}</select></Field>{/if}
  <div class="r"><button class="btn primary" disabled={!client.name || !client.address || !client.publicKey || !client.endpoint} onclick={clientReview}>Review & apply</button></div>
</Section>

<Section title="Site-to-site" desc="Join another office or home network over WireGuard. Both sides need each other's public key." ros="/interface/wireguard/print proplist=name,listen-port,mtu,running,disabled,comment,public-key; /ip/route/print">
  {#if tunnels.length}
    <table><thead><tr><th>Tunnel</th><th>This router's public key</th><th>Remote subnets</th><th>State</th></tr></thead>
      <tbody>{#each tunnels as t}{@const p = peerOf(t.name)}<tr class="nohover"><td><b>{t.name}</b> <span class="muted small">:{t['listen-port']}</span></td><td class="mono tiny">{t['public-key'] ?? '—'}</td><td class="mono small">{(p?.['allowed-address'] ?? []).slice(1).join(', ')}</td><td><span class="pill" class:ok={t.running}>{t.running ? 'Up' : 'Down'}</span>{#if p?.['last-handshake']} <span class="muted small">{p['last-handshake']}</span>{/if}</td></tr>{/each}</tbody></table>
  {/if}
  <Field label="Name"><input type="text" bind:value={s2s.name} aria-label="Tunnel name" /></Field>
  <Field label="Listen port"><input type="number" bind:value={s2s.port} aria-label="Listen port" /></Field>
  <Field label="Tunnel address" help="This side, e.g. 10.255.0.1/30; the other side takes .2"><input type="text" bind:value={s2s.address} aria-label="Tunnel address" /></Field>
  <Field label="Remote public key"><input type="text" class="mono" bind:value={s2s.publicKey} aria-label="Remote public key" /></Field>
  <Field label="Remote router" help="host:port, empty if only the other side connects"><input type="text" bind:value={s2s.endpoint} placeholder="vpn.example.com:13232" aria-label="Remote router" /></Field>
  <Field label="Remote subnets" help="Comma separated"><input type="text" bind:value={s2s.remote} aria-label="Remote subnets" /></Field>
  <div class="r"><button class="btn primary" disabled={!s2s.name || !s2s.publicKey || !s2s.remote} onclick={s2sReview}>Review & apply</button></div>
</Section>

{#if add}
  <Modal title="Connect a device" onclose={() => { add = null; inv = { hours: 24, link: '', err: '', busy: false, copied: false } }} wide>
    <div class="cols">
      <div>
        <ol class="steps small">
          <li>Install the free WireGuard app on the phone or computer (App Store, Google Play, or wireguard.com for Windows, macOS and Linux).</li>
          <li>Name the device below and choose what goes through home.</li>
          <li>Review & apply, then scan the QR code or open the downloaded file in the WireGuard app.</li>
        </ol>
        <Field label="Name"><input type="text" bind:value={add.name} maxlength="40" aria-label="Device name" readonly={add.sent} /></Field>
        <Field label="Address" help={server?.address ? `Next free address in ${server.address.network}` : 'Create the WireGuard server first'}><input type="text" bind:value={add.ip} aria-label="Device VPN address" readonly={add.sent} /></Field>
        <Field label="What it can reach" help={add.netOnly ? 'The internet and the router\'s DNS only: no devices at home, no router settings, no other VPN devices. For guests and devices you trust less.' : 'Everything at home, like a device on the LAN, including the router\'s management.'}>
          <select bind:value={add.netOnly} aria-label="What it can reach" disabled={add.sent} onchange={() => { if (add!.netOnly) add!.full = true }}><option value={false}>Home network and internet</option><option value={true}>Internet only</option></select>
        </Field>
        <Field label="Send all traffic home" help={add.full ? 'Everything, including web browsing, goes through home (safer on public Wi-Fi). IPv6 is sent into the tunnel too, so it can\'t leak past it; apps fall back to IPv4.' : `Only home networks: ${[...homeNets, ...(server?.address ? [server.address.network] : [])].join(', ') || 'none found'}`}><Toggle bind:checked={add.full} label="Send all traffic home" disabled={add.sent || add.netOnly} /></Field>
        <p class="note small" class:warnbox={!where.reachable} role={where.reachable ? undefined : 'alert'}>{where.reachable ? where.why : `${where.why} See Back To Home below.`}</p>
        {#if add.err}<p class="note small warnbox" role="alert">{add.err}</p>{/if}
        {#if add.sent}<p class="note small">Sent for review: the fields are locked so the QR code matches the device being added.</p>{/if}
        {#if confOrError.error && add.priv}<p class="note small warnbox" aria-live="polite">Can't build the profile yet: {confOrError.error}.</p>{/if}
      </div>
      <div class="qr">
        {#if conf}
          <Qr text={conf} size={220} label="QR code of the WireGuard profile for {add.name}" />
          <button class="btn" onclick={download}><Icon name="download" size={14} /> Download {confName(add.name)}</button>
          <details class="more">
            <summary class="small">Apple, Windows and Wi-Fi profiles</summary>
            <DeviceProfiles device={add.name.trim() || 'device'} ssids={profileNets(raw.wifi)} wg={{ name: add.name.trim() || 'device', conf, file: confName(add.name) }} />
          </details>
          {#if inv.link}
            <span class="muted small">The profile with its private key is now stored on the tikontrol server, encrypted, until the link is opened, revoked or expires; then it is erased. Whoever holds the link gets the key. Delete a downloaded file once it is imported: it holds the key.</span>
          {:else}
            <span class="muted small">The private key exists only in this window. tikontrol never stores it unless you create a one-time link below; close the window and it is gone. Delete the downloaded file once it is imported: it holds the key.</span>
          {/if}
          {#if isBackend && add.sent}
            <div class="invite">
              <b class="small">Or send a one-time link</b>
              {#if inv.link}
                <input type="text" class="mono" readonly value={inv.link} aria-label="Invite link" onfocus={(e) => (e.currentTarget as HTMLInputElement).select()} />
                <button class="btn small" onclick={copyInvite}>{inv.copied ? 'Copied' : 'Copy link'}</button>
                <span class="muted small">Works once, until it expires. It opens once the device is kept on the router. Send it over a channel you trust: whoever opens it first gets the profile.</span>
              {:else}
                <span class="muted small">A link stores this profile, private key included, encrypted on the tikontrol server until it is opened once (then deleted), revoked or expired.</span>
                <label class="small">Valid for <select bind:value={inv.hours} aria-label="Invite valid for"><option value={1}>1 hour</option><option value={24}>24 hours</option><option value={72}>3 days</option><option value={168}>7 days</option></select></label>
                <button class="btn small" disabled={inv.busy} onclick={makeInvite}>Send a one-time link</button>
              {/if}
              <div aria-live="polite">{#if inv.err}<span class="small" role="alert">{inv.err}</span>{/if}</div>
            </div>
          {/if}
        {/if}
      </div>
    </div>
    {#snippet footer()}<button class="btn" onclick={() => (add = null)}>Cancel</button><button class="btn primary" disabled={!srv || !add?.pub || !conf} title={srv ? undefined : 'Create the WireGuard server first'} onclick={() => { const name = add!.name.trim(), ip = parseCidr(add!.ip); if (!ip) return; add!.sent = true; given.push(`${ip.host}/32`); review(`VPN device ${name}`, [
      `/interface/wireguard/peers/add interface=wg-tik name="${name}" public-key="${add!.pub}" allowed-address=${ip.host}/${ip.bits} comment="tik:wg:${add!.pub}"`,
      ...(add!.netOnly ? [`/ip/firewall/filter/add chain=input src-address=${ip.host} … (DNS only), chain=forward out-interface-list=WAN action=accept, then drop, comment=tik:wgnet:…`] : []),
    ], { kind: 'wireguard-peer', interface: 'wg-tik', name, public_key: add!.pub, allowed_address: `${ip.host}/${ip.bits}`, internet_only: add!.netOnly }) }}>Review & apply</button>{/snippet}
  </Modal>
{/if}

<style>
  .cols { display: grid; grid-template-columns: minmax(0, 1fr) 260px; gap: 18px; }
  .qr { display: grid; justify-items: center; align-content: start; gap: 8px; text-align: center; }
  .more { width: 100%; text-align: left; }
  .more summary { cursor: pointer; }
  /* the column is narrow: label above the control */
  .more :global(.field) { grid-template-columns: minmax(0, 1fr); gap: 6px; }
  .more :global(.ctl) { justify-content: flex-start; }
  .invite { display: grid; gap: 6px; width: 100%; border-top: 1px solid var(--line); padding-top: 8px; margin-top: 4px; }
  .invite input { width: 100%; box-sizing: border-box; font-size: 11px; }
  .r { text-align: right; margin-top: 10px; }
  .small { font-size: 12px; } .tiny { font-size: 11px; word-break: break-all; }
  .nowrap { white-space: nowrap; }
  .steps { margin: 0 0 10px; padding-left: 18px; line-height: 1.6; }
  .warnbox { border-color: var(--warn) !important; }
  .note { border: 1px solid var(--line); border-radius: 8px; padding: 10px; font-size: 13px; line-height: 1.5; margin: 8px 0; }
  .sr { position: absolute; left: 0; top: 0; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
  @media (max-width: 800px) { .cols { grid-template-columns: minmax(0, 1fr); } }
</style>
