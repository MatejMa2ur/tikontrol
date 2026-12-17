<script lang="ts">
  import { raw, adblock, isBackend, radios, hw } from '../../lib/data'
  import { api, site } from '../../lib/backend'
  import { prefs, prefsSave, canEditShared } from '../../lib/live.svelte'
  import { cleanRules, parseTagged, ruleProblem, MAX_RULES, MAX_TAGGED } from '../../lib/provision'
  import { review, type Intent } from '../../lib/apply.svelte'
  import Icon from '../../lib/Icon.svelte'
  import PortMap from '../../lib/PortMap.svelte'
  import Section from '../../lib/ui/Section.svelte'
  import Field from '../../lib/ui/Field.svelte'
  import Toggle from '../../lib/ui/Toggle.svelte'
  import Modal from '../../lib/ui/Modal.svelte'
  import { ISOLATION, isolationOf, isolationCli, iotRadio, iotBatch, iotWifiProblem, rosQuote, type Isolation } from '../../lib/iot'
  import { poolUsage, overlap, suggest, span, subnetFor, siteClash, insideSupernet, supernetProblem, cleanSites, type SiteNets } from '../../lib/pool'

  const addrs: any[] = raw.addresses ?? []
  const dhcp: any[] = raw.dhcpServers ?? []
  const nets: any[] = raw.dhcpNetworks ?? []
  const pools: any[] = raw.pools ?? []
  const dns: any = raw.dnsCfg ?? {}
  const v6off = raw.ipv6?.['disable-ipv6']
  const bridge: any = (raw.bridges ?? [])[0] ?? {}
  const bports: any[] = (raw.bridgePorts ?? []).filter((p: any) => p.bridge === bridge.name)
  const bvlans: any[] = (raw.bridgeVlans ?? []).filter((v: any) => v.bridge === bridge.name)
  const dhcpOpts: any[] = raw.dhcpOptions ?? []
  const v6srv: any[] = raw.ipv6DhcpServers ?? []
  const fw: any[] = raw.filter ?? []
  const relays: any[] = raw.dhcpRelays ?? []
  // rogue DHCP detection (read-only); undefined when this RouterOS or the reader can't read the alert table
  const dhcpAlerts: any[] | undefined = raw.dhcpAlerts
  const macList = (v: unknown): string[] => (Array.isArray(v) ? v : String(v ?? '').split(',')).map((x) => String(x).trim()).filter(Boolean)
  const ntpOn = raw.ntpServer?.enabled === true || raw.ntpServer?.enabled === 'true'
  const ntpSupported = !!raw.ntpServer && Object.keys(raw.ntpServer).length > 0
  let ntpDhcp = $state(true)
  // VLAN-only networks: a tikontrol bridge VLAN entry with no VLAN interface of its own
  const l2nets = (raw.bridgeVlans ?? []).filter((v: any) => String(v.comment ?? '').startsWith('tik:net:') && !(raw.vlans ?? []).some((x: any) => x.comment === v.comment))

  const vlans: any[] = raw.vlans ?? []
  const v6pools: any[] = raw.ipv6Pools ?? []
  const v6addrs: any[] = raw.ipv6Addresses ?? []
  const FAMILY = '1.1.1.3,1.0.0.3' // Cloudflare for Families: malware + adult content blocked
  // content filter = which resolver the network's DHCP hands out
  const filterOf = (dnsServer: string, gw: string) => (dnsServer === FAMILY ? 'family' : dnsServer === gw && adblock.names ? 'ads' : 'none')
  const dnsFor = (f: string, gw: string, other: string) => (f === 'family' ? FAMILY.split(',') : f === 'ads' ? [gw] : other ? other.split(/[\s,]+/).filter(Boolean) : [gw])
  // what remove-network removes, newest first (server: intents/networks.rs NET_PARTS)
  const NET_PATHS = ['/ipv6/firewall/filter', '/ipv6/address', '/ip/firewall/filter', '/interface/list/member', '/ip/dhcp-server/network', '/ip/dhcp-server', '/ip/pool', '/interface/list', '/ip/address', '/interface/bridge/vlan', '/interface/vlan']
  const RANGE = /^(\d{1,3}\.){3}\d{1,3}-(\d{1,3}\.){3}\d{1,3}$/
  const DURATION = /^\d[\dwdhms:]{0,15}$/

  // existing networks = bridge/VLAN interfaces with an address (+ DHCP server)
  const existing = addrs.filter((a) => a.interface === 'bridge' || vlans.some((v) => v.name === a.interface)).map((a) => {
    const srv = dhcp.find((d) => d.interface === a.interface)
    const net = nets.find((n) => n.address.split('/')[0].split('.').slice(0, 3).join('.') === a.address.split('.').slice(0, 3).join('.'))
    const v = vlans.find((x) => x.name === a.interface)
    const gw = a.address.split('/')[0]
    const v6 = v6addrs.filter((x) => x.interface === a.interface && !String(x.address ?? '').startsWith('fe80'))
    const ranges: string[] = pools.find((p) => p.name === srv?.['address-pool'])?.ranges ?? []
    const tikName = String(v?.comment ?? '').startsWith('tik:net:') ? v.comment.slice(8) : ''
    const d6 = v6srv.find((s) => s.interface === a.interface)
    // internet off: our own rule, or the one a network created without internet carries in its tik:net tag
    const wanDrop = fw.filter((r) => r.chain === 'forward' && r['in-interface'] === a.interface && r['out-interface-list'] === 'WAN' && r.action === 'drop')
    const relay = relays.find((x) => x.interface === a.interface)
    const alert = dhcpAlerts?.find((x) => x.interface === a.interface)
    const valid = macList(alert?.['valid-server']).map((m) => m.toUpperCase())
    return {
      name: a.interface === 'bridge' ? 'Default' : tikName || a.interface, iface: a.interface, vlan: v ? String(v['vlan-id']) : '—', tikName,
      subnet: net?.address ?? a.address, gateway: gw, dhcp: srv ? ranges.join(', ') : 'Off', lease: String(srv?.['lease-time'] ?? ''),
      server: String(srv?.name ?? ''), pool: String(srv?.['address-pool'] ?? ''), range: ranges.join(','), usage: srv ? poolUsage(ranges, raw.leases ?? []) : null,
      domain: net?.domain ?? '', dns: String(net?.['dns-server'] ?? ''), filter: filterOf(String(net?.['dns-server'] ?? ''), gw), hasNet: !!net,
      v6: v6.map((x) => x.address).join(', '), v6tik: v6.some((x) => x.comment === `tik:v6lan:${a.interface}`),
      v6pool: String(v6.find((x) => x['from-pool'])?.['from-pool'] ?? ''), dhcp6: !!d6, dhcp6tik: d6?.comment === `tik:dhcpv6:${a.interface}`,
      noWan: wanDrop.length > 0, noWanTik: wanDrop.some((r) => r.comment === `tik:nowan:${a.interface}`),
      noWanWhy: wanDrop.some((r) => r.comment === `tik:nowan:${a.interface}`) ? '' : wanDrop.some((r) => String(r.comment ?? '').startsWith('tik:net:')) ? 'Off since the network was created; remove and create it again to change that' : wanDrop.length ? 'Off by a firewall rule made outside tikontrol' : '',
      conflict: srv?.['conflict-detection'] === true || srv?.['conflict-detection'] === 'true',
      relay: relay ? String(relay['dhcp-server'] ?? '') : '', relayTik: relay?.comment === `tik:relay:${a.interface}`,
      alertOn: !!alert && alert.disabled !== true && alert.disabled !== 'true', alertExists: !!alert, alertTik: alert?.comment === `tik:dhcp-alert:${a.interface}`,
      rogue: alert?.disabled === true || alert?.disabled === 'true' ? [] : macList(alert?.['unknown-server']).filter((m) => !valid.includes(m.toUpperCase())),
      isolation: (tikName ? isolationOf(fw, a.interface, tikName) : 'none') as Isolation,
    }
  })
  type Net = (typeof existing)[number]
  type Ed = Net & { dnsText: string }
  let ed = $state<Ed | null>(null)
  let v6pool = $state(v6pools[0]?.name ?? '')
  let relayTo = $state('')
  const IPV4 = /^(\d{1,3}\.){3}\d{1,3}$/
  const setInternet = (e: Net, on: boolean) => review(`Internet ${on ? 'on' : 'off'} for ${e.name}`, [on ? `/ip/firewall/filter/remove [find comment="tik:nowan:${e.iface}"]` : `/ip/firewall/filter/add chain=forward in-interface=${e.iface} out-interface-list=WAN connection-state=new action=drop place-before=(first forward rule) comment=tik:nowan:${e.iface}`], { kind: 'set-internet-access', interface: e.iface, enabled: on })
  const setConflict = (e: Net, on: boolean) => review(`Conflict detection ${on ? 'on' : 'off'} on ${e.server}`, [`/ip/dhcp-server/set [find name="${e.server}"] conflict-detection=${on ? 'yes' : 'no'}`], { kind: 'set-dhcp-conflict-detection', server: e.server, enabled: on })
  const addRelay = (e: Net) => review(`DHCP relay on ${e.iface} to ${relayTo.trim()}`, [`/ip/dhcp-relay/add name=tik-relay-${e.iface} interface=${e.iface} dhcp-server=${relayTo.trim()} local-address=${e.gateway} comment=tik:relay:${e.iface}`], { kind: 'dhcp-relay', interface: e.iface, server: relayTo.trim() })
  const setDhcpAlert = (e: Net, on: boolean) => review(`Rogue DHCP alert ${on ? 'on' : 'off'} on ${e.iface}`, [on ? `/ip/dhcp-server/alert/add interface=${e.iface} valid-server=(this router's MAC on ${e.iface}) disabled=no comment=tik:dhcp-alert:${e.iface}` : `/ip/dhcp-server/alert/remove [find comment="tik:dhcp-alert:${e.iface}"]`], { kind: 'dhcp-alert', interface: e.iface, enabled: on })
  const dropRelay = (e: Net) => review(`Remove DHCP relay on ${e.iface}`, [`/ip/dhcp-relay/remove [find comment="tik:relay:${e.iface}"]`], { kind: 'remove-dhcp-relay', interface: e.iface })
  const setNtp = (on: boolean) => review(on ? 'NTP server on' : 'NTP server off', [`/system/ntp/server/set enabled=${on ? 'yes' : 'no'}`, ...(on && ntpDhcp ? ['# and each DHCP network without an NTP server hands out its gateway'] : [])], { kind: 'ntp-server', enabled: on, dhcp: on && ntpDhcp })

  // the edit dialog: only what changed becomes an intent; several changes go as one batch
  function editParts(e: Ed): { intent: Intent; cli: string }[] {
    const before = existing.find((x) => x.iface === e.iface)!
    const out: { intent: Intent; cli: string }[] = []
    const dnsNew = dnsFor(e.filter, e.gateway, e.dnsText)
    if (e.hasNet && (e.domain !== before.domain || dnsNew.join(',') !== before.dns)) {
      out.push({ intent: { kind: 'set-dhcp-network', address: e.subnet, ...(e.domain !== before.domain ? { domain: e.domain } : {}), ...(dnsNew.join(',') !== before.dns ? { dns: dnsNew } : {}) }, cli: `/ip/dhcp-server/network/set [find address="${e.subnet}"] domain=${e.domain || '""'} dns-server=${dnsNew.join(',')}` })
    }
    if (e.server && e.lease.trim() !== before.lease) out.push({ intent: { kind: 'set-dhcp-lease', server: e.server, lease_time: e.lease.trim() }, cli: `/ip/dhcp-server/set [find name="${e.server}"] lease-time=${e.lease.trim()}` })
    if (e.pool && e.range.trim() !== before.range) out.push({ intent: { kind: 'set-dhcp-range', pool: e.pool, range: e.range.trim() }, cli: `/ip/pool/set [find name="${e.pool}"] ranges=${e.range.trim()}` })
    if (e.tikName && e.isolation !== before.isolation) out.push({ intent: { kind: 'set-network-isolation', name: e.tikName, isolation: e.isolation }, cli: [`# isolation of ${e.name}: replace its isolation rules`, ...isolationCli(e.iface, e.isolation, `tik:netiso:${e.tikName}`)].join('\n') })
    return out
  }
  const edBad = $derived(!!ed && ((!!ed.server && !DURATION.test(ed.lease.trim())) || (!!ed.pool && ed.range.trim() !== existing.find((x) => x.iface === ed!.iface)?.range && !RANGE.test(ed.range.trim()))))
  const edParts = $derived(ed ? editParts(ed) : [])
  function applyEdit(e: Ed) {
    const parts = edParts
    const title = `Settings for ${e.name}`
    review(title, parts.map((p) => p.cli), parts.length === 1 ? parts[0].intent : { kind: 'batch', title, intents: parts.map((p) => p.intent) })
    ed = null
  }

  // ---- "New network" form → ~9 RouterOS objects (PLAN §0.6 rule 1) ----
  const mdnsNow: string[] = dns['mdns-repeat-ifaces'] ?? []
  let open = $state(false)
  // suggest a VLAN ID and subnet nothing uses yet; the checks below and the server refuse clashes anyway
  const addrList: string[] = addrs.map((a) => String(a.address))
  const vlanIds: number[] = vlans.map((v) => Number(v['vlan-id']))
  // other sites' subnets (GET /sites/subnets) are never suggested, and the site-wide supernet bounds the suggestion
  let sites = $state<SiteNets[]>([])
  if (isBackend) api('/sites/subnets').then((r) => (sites = cleanSites(r))).catch(() => {})
  const others = $derived(sites.filter((x) => x.id !== site).flatMap((x) => x.subnets))
  const sn = $derived(supernetProblem(prefs.supernet) ? '' : prefs.supernet.trim())
  const first = suggest(vlanIds, addrList)
  function newNet(iot = false) {
    const s0 = suggest(vlanIds, addrList, others, sn)
    n.vlan = s0.vlan
    n.subnet = s0.subnet
    n.iot = iot
    if (iot) Object.assign(n, { l2: false, name: freeName('IoT'), isolation: 'one-way', dhcp: true, internet: true, mdns: mdnsSupported, ssid: freeName('IoT'), pass: '', radio: iotRadio(wifiRadios)?.name ?? '', clientIso: false, igmp: false, ipv6: false })
    open = true
  }
  const freeName = (b: string) => { let x = b, i = 2; while (existing.some((e) => e.name.toLowerCase() === x.toLowerCase())) x = `${b}${i++}`; return x }
  // physical radios for the IoT Wi-Fi (virtual APs ride on a master); 2.4 GHz first, many IoT devices have nothing else
  const wifiPkg: 'wireless' | 'wifi' = hw.wifiPackage === 'wifi' ? 'wifi' : 'wireless'
  const wifiRadios = radios.map((r) => ({ name: r.name, band: r.band, master: !!(raw.wifi ?? []).find((w: any) => w.name === r.name)?.['master-interface'] }))
  let n = $state({ l2: false, name: 'IoT', vlan: first.vlan, subnet: first.subnet, dhcp: true, lease: '1d', dns: 'router', isolation: 'both' as Isolation, internet: true, mdns: false, igmp: false, ipv6: false, domain: 'iot.lan', filter: 'none',
    iot: false, ssid: '', pass: '', radio: '', clientIso: false })
  $effect(() => { n.subnet = subnetFor(n.vlan, [...addrList, ...others], sn) ?? '' })
  // warnings, not refusals: another site's subnet only clashes once the sites are linked (VPN)
  const clash = $derived(span(n.subnet) ? siteClash(n.subnet, sites, site) : undefined)
  const outside = $derived(!!sn && !!span(n.subnet) && !insideSupernet(n.subnet, sn))
  const gw = $derived(n.subnet.replace(/\.0\/(\d+)$/, '.1'))
  const nDns = $derived(n.filter !== 'none' ? dnsFor(n.filter, gw, '') : n.dns === 'router' ? [] : [n.dns])
  const prefix = $derived(n.subnet.split('/')[1] ?? '24')
  const base = $derived(n.subnet.split('.').slice(0, 3).join('.'))
  // the interfaces that repeat mDNS now, else the bridge by its real name: never a guessed one
  const nMdns = $derived([...new Set([...(mdnsNow.length ? mdnsNow : bridge.name ? [String(bridge.name)] : []), `vlan${n.vlan}`])])
  const cmds = $derived(n.l2 ? [
    `/interface/bridge/vlan/add bridge=${bridge.name ?? 'bridge'} vlan-ids=${n.vlan} comment=tik:net:${n.name}`,
    '# the router has no address on this VLAN: add it to ports under Ports',
  ] : [
    ...(bridge['vlan-filtering'] ? [] : ['# VLAN filtering is off: tagged ports need it, which is a separate high-risk change']),
    `/interface/vlan/add name=vlan${n.vlan} interface=bridge vlan-id=${n.vlan} comment="tik:net:${n.name}"`,
    `/interface/bridge/vlan/add bridge=bridge vlan-ids=${n.vlan} tagged=bridge comment="tik:net:${n.name}"`,
    `/ip/address/add address=${gw}/${prefix} interface=vlan${n.vlan} comment="tik:net:${n.name}"`,
    ...(n.dhcp ? [
      `/ip/pool/add name=tik-net-${n.name} ranges=${base}.10-${base}.254`,
      `/ip/dhcp-server/add name=tik-net-${n.name} interface=vlan${n.vlan} address-pool=tik-net-${n.name} lease-time=${n.lease}`,
      `/ip/dhcp-server/network/add address=${n.subnet} gateway=${gw} dns-server=${nDns.length ? nDns.join(',') : gw}${n.domain ? ` domain=${n.domain}` : ''}`,
    ] : []),
    `/interface/list/member/add list=LAN interface=vlan${n.vlan}`,
    ...isolationCli(`vlan${n.vlan}`, n.iot ? 'one-way' : n.isolation, `tik:net:${n.name}`),
    ...(!n.internet ? [`/ip/firewall/filter/add chain=forward in-interface=vlan${n.vlan} out-interface-list=WAN action=drop comment="tik:net:${n.name}"`] : []),
    ...(n.mdns ? [`/ip/dns/set mdns-repeat-ifaces=${nMdns.join(',')}`] : []),
    ...(n.igmp && !bridge['igmp-snooping'] ? [`/interface/bridge/set ${bridge.name ?? 'bridge'} igmp-snooping=yes`] : []),
    ...(n.ipv6 && v6pool ? [`/ipv6/address/add interface=vlan${n.vlan} from-pool=${v6pool} advertise=yes`] : []),
    ...(n.filter !== 'none' ? [`# content filter: clients get DNS ${nDns.join(',')}`] : []),
    // the wifi package joins the VLAN through the virtual AP's datapath; legacy wireless through a bridge port
    ...(n.iot ? (wifiPkg === 'wifi' ? [
      `/interface/wifi/add master-interface=${n.radio} configuration.ssid=${rosQuote(n.ssid)} security.authentication-types=wpa2-psk security.passphrase=(not shown) datapath.client-isolation=${n.clientIso ? 'yes' : 'no'} datapath.bridge=(bridge of ${n.radio}) datapath.vlan-id=${n.vlan}`,
    ] : [
      `/interface/wireless/security-profiles/add mode=dynamic-keys authentication-types=wpa2-psk wpa2-pre-shared-key=(not shown)`,
      `/interface/wireless/add master-interface=${n.radio} ssid=${rosQuote(n.ssid)} default-forwarding=${n.clientIso ? 'no' : 'yes'}`,
      `/interface/bridge/port/add bridge=(bridge of ${n.radio}) interface=(the new Wi-Fi) pvid=${n.vlan}`,
    ]) : []),
  ])
  const objects = $derived(cmds.filter((c) => !c.startsWith('#')).length)
  const nProblem = $derived(
    !/^[A-Za-z0-9_-]{1,32}$/.test(n.name) ? 'Name: letters, digits, - and _ only (up to 32).'
    : existing.some((e) => e.name.toLowerCase() === n.name.toLowerCase()) ? `A network named ${n.name} exists already.`
    : !Number.isInteger(n.vlan) || n.vlan < 2 || n.vlan > 4094 ? 'VLAN ID must be 2 to 4094.'
    : vlanIds.includes(n.vlan) ? `VLAN ${n.vlan} is in use already.`
    : n.l2 ? ''
    : !n.subnet ? `No free /24 left${sn ? ` in the supernet ${sn}` : ''}: type a subnet.`
    : !/^\d+\.\d+\.\d+\.\d+\/(1[6-9]|2[0-9]|30)$/.test(n.subnet) || !span(n.subnet) ? 'Subnet: like 192.168.30.0/24 (prefix /16 to /30).'
    : overlap(n.subnet, addrList) ? `${n.subnet} overlaps ${overlap(n.subnet, addrList)} on this router.`
    : n.ipv6 && !v6pool ? 'IPv6 needs a delegated prefix.'
    : n.iot ? iotWifiProblem({ ssid: n.ssid, password: n.pass, radio: n.radio }) : '')
  // create-network, plus the network-wide extras it asks for, as one batch (one Safe apply, one undo)
  const intent = $derived.by((): Intent | undefined => {
    if (n.l2) return { kind: 'create-network', name: n.name, vlan: n.vlan, l2_only: true }
    if (n.ipv6 && !v6pool) return undefined
    if (n.iot) {
      // network + its Wi-Fi (+ mDNS) as one batch; the extras below (IGMP, IPv6) stay in the plain form
      return iotBatch({ name: n.name, vlan: n.vlan, subnet: n.subnet, lease: n.lease, dns: nDns, domain: n.domain, internet: n.internet, ssid: n.ssid, password: n.pass, radio: n.radio, pkg: wifiPkg, clientIsolation: n.clientIso, mdns: n.mdns && mdnsSupported ? nMdns : null })
    }
    const parts: Intent[] = [
      { kind: 'create-network', name: n.name, vlan: n.vlan, subnet: n.subnet, dhcp: n.dhcp, lease_time: n.lease, dns: nDns, domain: n.domain, isolation: n.isolation, internet: n.internet, ...(n.ipv6 ? { ipv6_pool: v6pool } : {}) },
      ...(n.mdns ? [{ kind: 'set-mdns-repeat', interfaces: nMdns }] : []),
      ...(n.igmp && !bridge['igmp-snooping'] && bridge.name ? [{ kind: 'set-igmp-snooping', bridge: bridge.name, enabled: true }] : []),
    ]
    return parts.length === 1 ? parts[0] : { kind: 'batch', title: `Create network ${n.name}`, intents: parts }
  })
  const FILTER_HELP = 'Sets the DNS server DHCP hands out. Devices with their own DNS or DNS over HTTPS bypass it.'

  const admin = canEditShared()
  const ADMIN_ONLY = 'Only an admin can change this'
  let snText = $state(prefs.supernet)
  const snProblem = $derived(supernetProblem(snText))

  // ---- one-click switch provisioning rules (shared pref, lib/provision.ts); Devices offers "Provision" ----
  const rules = $derived(cleanRules(prefs.provision))
  let rf = $state({ board: '', uplink: '', pvid: 10, tagged: '' })
  const rfRule = $derived({ board: rf.board.trim(), uplink: rf.uplink.trim(), pvid: Number(rf.pvid), tagged: parseTagged(rf.tagged) })
  const rfProblem = $derived(rules.length >= MAX_RULES ? `At most ${MAX_RULES} rules.` : rules.some((r) => r.board.toLowerCase() === rfRule.board.toLowerCase()) ? `A rule for “${rfRule.board}” exists already.` : ruleProblem(rfRule))
  const addRule = () => { prefs.provision = [...rules, rfRule]; rf = { board: '', uplink: '', pvid: 10, tagged: '' } }
  const dropRule = (i: number) => (prefs.provision = rules.filter((_, j) => j !== i))

  // ---- network-wide options ----
  const mdnsSupported = 'mdns-repeat-ifaces' in dns
  const mdnsChoices = [...new Set([...existing.map((e) => e.iface), ...mdnsNow])]
  let mdnsSel = $state<string[]>([...mdnsNow])
  const mdnsChanged = $derived([...mdnsSel].sort().join(',') !== [...mdnsNow].sort().join(','))
  function applyMdns() {
    const list = mdnsChoices.filter((i) => mdnsSel.includes(i))
    if (list.length === 1) return
    review(list.length ? 'mDNS across networks' : 'Turn off mDNS across networks', [`/ip/dns/set mdns-repeat-ifaces=${list.join(',') || '""'}`], { kind: 'set-mdns-repeat', interfaces: list })
  }
  function igmp(on: boolean) {
    review(`${on ? 'Turn on' : 'Turn off'} IGMP snooping`, [`/interface/bridge/set [find name="${bridge.name}"] igmp-snooping=${on ? 'yes' : 'no'}`], { kind: 'set-igmp-snooping', bridge: bridge.name, enabled: on })
  }

  // VLAN filtering is the one lockout risk here: a dialog with the checks and an explicit "I checked" first
  let vf = $state<{ on: boolean; ack: boolean } | null>(null)
  const inVlan = (ids: unknown, v: number) => (Array.isArray(ids) ? ids : String(ids ?? '').split(',')).some((x: string) => { const [a, b] = String(x).split('-').map(Number); return b ? a <= v && v <= b : a === v })
  const orphan = (p: any) => Number(p.pvid ?? 1) !== 1 && !bvlans.some((v) => inVlan(v['vlan-ids'], Number(p.pvid)))
  const orphans = bports.filter(orphan)

  // ---- DHCP options ----
  let opt = $state<{ name: string; code: number; type: string; value: string; network: string } | null>(null)
  const usedBy = (name: string) => nets.filter((x) => (x['dhcp-option'] ?? []).includes(name)).map((x) => x.address)
  const optBad = $derived(!!opt && (!/^[A-Za-z0-9_-]{1,32}$/.test(opt.name) || !(opt.code >= 1 && opt.code <= 254) || !opt.value.trim()
    || (opt.type === 'hex' && !/^([0-9a-fA-F]{2}){1,100}$/.test(opt.value.trim()))
    || (opt.type === 'ip' && !/^(\d{1,3}\.){3}\d{1,3}$/.test(opt.value.trim()))
    || (opt.type === 'text' && !/^[\x20-\x7e]{1,200}$/.test(opt.value.trim())) || /['"\\$]/.test(opt.value)))
  function applyOpt(o: NonNullable<typeof opt>) {
    const v = o.value.trim()
    const val = o.type === 'text' ? `"s'${v}'"` : o.type === 'ip' ? `"'${v}'"` : `0x${v}`
    review(`DHCP option ${o.name}`, [`/ip/dhcp-server/option/add name=${o.name} code=${o.code} value=${val} comment=tik:dhcpopt:${o.name}`, ...(o.network ? [`/ip/dhcp-server/network/set [find address="${o.network}"] dhcp-option=…,${o.name}`] : [])],
      { kind: 'dhcp-option', name: o.name, code: o.code, value_type: o.type, value: v, ...(o.network ? { network: o.network } : {}) })
    opt = null
  }
</script>

<Section title="Networks" desc="Each network is a subnet with its own DHCP, optionally on its own VLAN." ros="/ip/address/print; /ip/pool/print; /ip/dhcp-server/print; /ip/dhcp-server/network/print; /interface/vlan/print; /ipv6/address/print; /ipv6/dhcp-server/print">
  {#snippet actions()}<button class="btn" onclick={() => newNet(true)} title="A network for smart-home devices with its own Wi-Fi: your devices can reach them, they can't reach yours"><Icon name="plus" size={14} /> IoT network</button><button class="btn primary" onclick={() => newNet()}><Icon name="plus" size={14} /> New Network</button>{/snippet}
  <table>
    <thead><tr><th>Name</th><th>VLAN</th><th>Subnet</th><th>Gateway</th><th>DHCP range</th><th>Leases used</th><th>Lease</th><th>Domain</th><th>Filter</th><th>IPv6</th></tr></thead>
    <tbody>
      {#each existing as e}<tr onclick={() => (ed = { ...e, dnsText: e.filter === 'none' ? e.dns : '' })}><td><button class="plain" onclick={(ev) => { ev.stopPropagation(); ed = { ...e, dnsText: e.filter === 'none' ? e.dns : '' } }}><b>{e.name}</b></button> <span class="muted small">{e.iface}</span></td><td>{e.vlan}</td><td class="mono">{e.subnet}</td><td class="mono">{e.gateway}</td><td class="mono small">{e.dhcp}</td><td>{#if e.usage?.size}<span class:warnc={e.usage.pct >= 80} title="{e.usage.used} of {e.usage.size} addresses leased">{e.usage.used}/{e.usage.size}</span>{#if e.usage.pct >= 80} <span class="pill warn">nearly full</span>{/if}{:else}—{/if}</td><td>{e.lease || '—'}</td><td class="mono small">{e.domain || '—'}</td><td>{e.filter === 'family' ? 'Family-safe' : e.filter === 'ads' ? 'Ad-block' : '—'}</td><td class="mono small">{e.v6 || 'Off'}{e.dhcp6 ? ' · DHCPv6' : ''}</td></tr>{/each}
    </tbody>
  </table>
  {#if l2nets.length}
    <h4>VLAN only</h4>
    {#each l2nets as v}{@const nm = String(v.comment).slice(8)}<div class="row"><b>{nm}</b> <span class="muted small" style="flex:1">VLAN {v['vlan-ids']} · no router address, the router only carries it between ports</span>
      <button class="btn small" aria-label="Remove network {nm}" onclick={() => review(`Remove network ${nm}`, [`/interface/bridge/vlan/remove [find comment="tik:net:${nm}"]`], { kind: 'remove-network', name: nm })}>Remove</button></div>{/each}
  {/if}
</Section>

{#if bports.length}
  <Section title="Ports by VLAN" desc="Each port's colour and its V-number are its native VLAN (PVID); the Tagged line lists the VLANs each port carries tagged. Pick a port in the drawing for details; change it under Ports." ros="/interface/bridge/port/print proplist=interface,pvid,frame-types; /interface/bridge/vlan/print">
    {#if bridge['vlan-filtering'] !== true && bridge['vlan-filtering'] !== 'true'}<p class="small warn-note" role="note"><Icon name="alert" size={13} /> VLAN filtering off (not enforced) on {bridge.name}: the native VLANs and tagged VLANs below are configured, but the bridge passes every VLAN on every port until filtering is on.</p>{/if}
    <PortMap colour="vlan" choose />
  </Section>
{/if}

<Section title="Network-wide options" ros="/ip/dns/print; /interface/bridge/print; /ipv6/settings/print; /ipv6/pool/print">
  <Field label="DNS servers"><span class="mono small">{(dns.servers ?? []).join(', ')}</span></Field>
  {#if sites.length >= 2}
    <Field label="Supernet for all sites" help="New networks on every site are suggested inside it, never overlapping another site. A private range, /8 to /24. Saved in tikontrol, nothing changes on the routers.{admin ? '' : ` ${ADMIN_ONLY}.`}">
      <input type="text" bind:value={snText} placeholder="10.20.0.0/16" aria-invalid={!!snProblem} readonly={!admin} />
      {#if admin}<button class="btn small" disabled={!!snProblem || snText.trim() === prefs.supernet} onclick={() => (prefs.supernet = snText.trim())}>Save</button>{/if}
    </Field>
    {#if snProblem}<p class="bad small r" role="alert">{snProblem}</p>{/if}
    {#if prefsSave.error}<p class="bad small r" role="alert">{prefsSave.error}</p>{/if}
  {/if}
  <Field label="mDNS across networks" help="Lets AirPlay/Chromecast work between the networks you tick (at least two)" na={mdnsSupported ? undefined : 'Needs RouterOS 7.16 or later'}>
    {#if mdnsSupported}
      <fieldset class="checks"><legend class="sr">Networks that share mDNS</legend>
        {#each mdnsChoices as i}<label class="small"><input type="checkbox" value={i} bind:group={mdnsSel} /> {existing.find((e) => e.iface === i)?.name ?? i}</label>{/each}
      </fieldset>
      <button class="btn small" disabled={!mdnsChanged || mdnsSel.length === 1} onclick={applyMdns}>Apply</button>
    {:else}<span class="pill">Off</span>{/if}
  </Field>
  <Field label="IGMP snooping" help="Sends multicast (IPTV, some speakers) only to the ports that asked for it" na={bridge.name ? undefined : 'No bridge on this router'}>
    <span class="pill">{bridge['igmp-snooping'] ? 'On' : 'Off'}</span>
    {#if bridge.name}<button class="btn small" onclick={() => igmp(!bridge['igmp-snooping'])}>{bridge['igmp-snooping'] ? 'Turn off' : 'Turn on'}</button>{/if}
  </Field>
  <Field label="VLAN filtering on bridge" help="High risk: decides what every port carries" na={bridge.name ? undefined : 'No bridge on this router'}>
    <span class="pill">{bridge['vlan-filtering'] ? 'On' : 'Off'}</span>
    {#if bridge.name}<button class="btn small danger" onclick={() => (vf = { on: !bridge['vlan-filtering'], ack: false })}>{bridge['vlan-filtering'] ? 'Turn off…' : 'Turn on…'}</button>{/if}
  </Field>
  <Field label="Time server (NTP) for devices" help="The router answers NTP on UDP 123 and DHCP hands it out (option 42) on networks that hand out none" na={ntpSupported ? undefined : 'Needs RouterOS 7 with the NTP server'}>
    <span class="pill" class:ok={ntpOn}>{ntpOn ? 'On' : 'Off'}</span>
    {#if ntpSupported}{#if !ntpOn}<label class="small"><input type="checkbox" bind:checked={ntpDhcp} /> Hand out via DHCP</label>{/if}
      <button class="btn small" onclick={() => setNtp(!ntpOn)}>{ntpOn ? 'Turn off' : 'Turn on'}</button>{/if}
  </Field>
  <Field label="IPv6"><span class="pill">{v6off ? 'Disabled' : 'Enabled'}</span> <span class="muted small">{v6pools.length ? `Delegated pools: ${v6pools.map((p) => p.name).join(', ')}` : 'No delegated prefix yet (Internet → IPv6)'}</span></Field>
  <Field label="Local DNS records" help="Names the router answers for its networks"><span class="muted small">{(raw.dnsStatic ?? []).length} records · edit them under Routing → Local DNS records</span></Field>
</Section>

<Section title="DHCP options" desc="Extra settings DHCP hands out, such as a boot server (code 66) or NTP server (code 42)." ros="/ip/dhcp-server/option/print">
  {#snippet actions()}<button class="btn" onclick={() => (opt = { name: '', code: 66, type: 'text', value: '', network: '' })}><Icon name="plus" size={14} /> Add option</button>{/snippet}
  {#if dhcpOpts.length}
    <table>
      <thead><tr><th>Name</th><th>Code</th><th>Value</th><th>Used by</th><th></th></tr></thead>
      <tbody>
        {#each dhcpOpts as o}<tr><td><b>{o.name}</b></td><td>{o.code}</td><td class="mono small">{String(o.value ?? '')}</td><td class="mono small">{usedBy(o.name).join(', ') || '—'}</td>
          <td class="r">{#if String(o.comment ?? '') === `tik:dhcpopt:${o.name}`}<button class="btn small" onclick={() => review(`Remove DHCP option ${o.name}`, [`/ip/dhcp-server/option/remove [find comment="tik:dhcpopt:${o.name}"]`], { kind: 'remove-dhcp-option', name: o.name })}>Remove</button>{:else}<span class="muted small">{o.comment ?? ''}</span>{/if}</td></tr>{/each}
      </tbody>
    </table>
  {:else}<p class="muted small">No DHCP options.</p>{/if}
</Section>

<Section title="Switch provisioning" desc="Rules for MikroTik switches: when Devices finds one whose model matches, it offers a one-click Provision that sets every bridge port to the access VLAN and the uplink to carry the tagged VLANs. Each change still opens Safe apply and needs your confirmation; nothing is applied automatically.">
  {#if rules.length}
    <table>
      <thead><tr><th>Model contains</th><th>Uplink</th><th>Access VLAN</th><th>Tagged on uplink</th><th><span class="sr">Actions</span></th></tr></thead>
      <tbody>{#each rules as r, i}<tr class="nohover"><td><b>{r.board}</b></td><td class="mono">{r.uplink}</td><td>{r.pvid}</td><td>{r.tagged.join(', ') || '—'}</td><td class="r">{#if admin}<button class="btn small" onclick={() => dropRule(i)} aria-label="Remove the rule for {r.board}">Remove</button>{/if}</td></tr>{/each}</tbody>
    </table>
  {:else}<p class="muted small">No rules yet.</p>{/if}
  {#if !admin}<p class="muted small">{ADMIN_ONLY}: the rules are shared by every site.</p>
  {:else}
  <div class="prov">
    <label class="small">Model contains<input type="text" bind:value={rf.board} placeholder="CRS326" maxlength="40" /></label>
    <label class="small">Uplink port<input type="text" bind:value={rf.uplink} placeholder="sfp-sfpplus1" maxlength="32" /></label>
    <label class="small">Access VLAN<input type="number" bind:value={rf.pvid} min="1" max="4094" /></label>
    <label class="small">Tagged VLANs (up to {MAX_TAGGED})<input type="text" bind:value={rf.tagged} placeholder="10,20,30" /></label>
    <button class="btn" disabled={!!rfProblem} onclick={addRule}><Icon name="plus" size={14} /> Add rule</button>
  </div>
  {#if rfProblem && (rf.board || rf.uplink || rf.tagged)}<p class="bad small" role="alert">{rfProblem}</p>{/if}
  {/if}
  {#if prefsSave.error}<p class="bad small" role="alert">{prefsSave.error}</p>{/if}
</Section>

{#if open}
  <Modal title={n.iot ? 'New IoT network' : 'New network'} onclose={() => (open = false)} wide>
    <div class="cols">
      <div>
        <Field label="Name"><input type="text" bind:value={n.name} /></Field>
        <Field label="VLAN ID"><input type="number" bind:value={n.vlan} min="2" max="4094" /></Field>
        <Field label="Subnet" help="Gateway {gw}{sn ? ` · suggested inside the supernet ${sn}` : ''}"><input type="text" bind:value={n.subnet} /></Field>
        {#if clash}<p class="warnbox small" role="status"><Icon name="alert" size={14} /> {n.subnet} overlaps {clash.subnet} at the site “{clash.site}”. Fine while the sites stay apart; linking them (site-to-site VPN) would make addresses ambiguous.</p>{/if}
        {#if outside}<p class="warnbox small" role="status"><Icon name="alert" size={14} /> {n.subnet} is outside the supernet {sn} set for your sites.</p>{/if}
        {#if !n.iot}<Field label="VLAN only" help="No router address and no DHCP on it: the router only carries the VLAN between ports (the gateway is another device)"><Toggle bind:checked={n.l2} label="VLAN only" /></Field>{/if}
        {#if !n.l2}
        {#if n.iot}
          <p class="muted small">{ISOLATION[2].help}. Devices move here by joining its Wi-Fi, or from a client's settings (Move to network).</p>
          <Field label="Wi-Fi name"><input type="text" bind:value={n.ssid} maxlength="32" autocomplete="off" /></Field>
          <Field label="Wi-Fi password" help="WPA2, 8 to 63 characters: most IoT devices can't join WPA3"><input type="password" bind:value={n.pass} autocomplete="new-password" /></Field>
          <Field label="Radio" help="2.4 GHz reaches further and many IoT devices have nothing else" na={wifiRadios.length ? undefined : 'This router has no Wi-Fi radio'}>
            <select aria-label="Radio" bind:value={n.radio}>{#each wifiRadios.filter((r) => !r.master) as r}<option value={r.name}>{r.band ?? r.name} ({r.name})</option>{/each}</select></Field>
          <Field label="Client isolation" help="Devices on this Wi-Fi can't talk to each other. Off by default: hubs, bridges and speakers often need to"><Toggle bind:checked={n.clientIso} label="Client isolation" /></Field>
          <Field label="Let phones find IoT devices" help="Casting, AirPlay and HomeKit discovery across networks (mDNS repeater)" na={mdnsSupported ? undefined : 'Needs RouterOS 7.16 or later'}><Toggle bind:checked={n.mdns} disabled={!mdnsSupported} label="mDNS across networks" /></Field>
        {:else}
        <fieldset class="iso"><legend>Isolation</legend>
          {#each ISOLATION as o}<label class="small"><input type="radio" name="iso-new" value={o.value} bind:group={n.isolation} /> {o.label}</label>{/each}
          <p class="muted small">{ISOLATION.find((o) => o.value === n.isolation)?.help}</p>
        </fieldset>
        {/if}
        <Field label="Internet access"><Toggle bind:checked={n.internet} label="Internet" /></Field>
        <details><summary class="small">Advanced</summary>
          {#if !n.iot}<Field label="DHCP server"><Toggle bind:checked={n.dhcp} label="DHCP" /></Field>{/if}
          <Field label="Lease time"><select bind:value={n.lease}><option>30m</option><option>1h</option><option>1d</option><option>7d</option></select></Field>
          <Field label="DNS for clients"><select bind:value={n.dns}><option value="router">Router ({gw})</option><option value="1.1.1.1">Cloudflare</option><option value="9.9.9.9">Quad9</option></select></Field>
          <Field label="Domain name"><input type="text" bind:value={n.domain} /></Field>
          <Field label="Content filtering" help={FILTER_HELP}><select bind:value={n.filter}><option value="none">None</option><option value="family">Family-safe (Cloudflare for Families)</option><option value="ads" disabled={!adblock.names}>Block ads (router DNS + ad list){adblock.names ? '' : ': add an ad list first'}</option></select></Field>
          {#if !n.iot}
          <Field label="mDNS reflector" help="Adds this network to mDNS across networks" na={mdnsSupported ? undefined : 'Needs RouterOS 7.16 or later'}><Toggle bind:checked={n.mdns} disabled={!mdnsSupported} label="mDNS" /></Field>
          <Field label="IGMP snooping" help={bridge['igmp-snooping'] ? 'Already on for the bridge' : 'Turns it on for the whole bridge'}><Toggle bind:checked={n.igmp} disabled={!!bridge['igmp-snooping']} label="IGMP" /></Field>
          <Field label="IPv6 (SLAAC)" na={v6pools.length ? undefined : 'Needs a delegated IPv6 prefix: turn on IPv6 under Internet first'} help="From the delegated prefix {v6pool}"><Toggle bind:checked={n.ipv6} disabled={!v6pools.length} label="IPv6" /></Field>
          {/if}
          <p class="muted small">DHCP options are added under DHCP options once the network exists.</p>
        </details>
        {/if}
      </div>
      <div>
        <div class="muted small"><b>{objects}</b> RouterOS objects from one form:</div>
        <pre class="cmds">{cmds.join('\n')}</pre>
      </div>
    </div>
    {#snippet footer()}{#if nProblem}<span class="small bad grow" role="alert">{nProblem}</span>{/if}<button class="btn" onclick={() => (open = false)}>Cancel</button><button class="btn primary" disabled={!!nProblem} onclick={() => { review(`Create network ${n.name}`, cmds.filter((c) => !c.startsWith('#')), intent); open = false }}>Review & apply</button>{/snippet}
  </Modal>
{/if}

{#if ed}
  <Modal title="Edit {ed.name}" onclose={() => (ed = null)}>
    {#if !ed.hasNet}<p class="muted small">This network has no DHCP network entry, so domain and DNS can't be set here.</p>{/if}
    <Field label="Domain name" help="Search domain handed out by DHCP (e.g. home.lan)"><input type="text" bind:value={ed.domain} placeholder="none" disabled={!ed.hasNet} /></Field>
    <Field label="Content filtering" help={FILTER_HELP}><select bind:value={ed.filter} disabled={!ed.hasNet}><option value="none">None</option><option value="family">Family-safe (Cloudflare for Families)</option><option value="ads" disabled={!adblock.names}>Block ads (router DNS + ad list)</option></select></Field>
    {#if ed.filter === 'none'}<Field label="DNS for clients" help="Empty = the router"><input type="text" bind:value={ed.dnsText} placeholder={ed.gateway} disabled={!ed.hasNet} /></Field>{/if}
    <Field label="DHCP range" help="First-last address handed out; current leases stay until they expire" na={ed.pool ? undefined : 'No DHCP server on this network'}><input type="text" aria-label="DHCP range" bind:value={ed.range} placeholder="10.0.30.10-10.0.30.200" disabled={!ed.pool} /></Field>
    <Field label="Lease time" help="e.g. 30m, 1d" na={ed.server ? undefined : 'No DHCP server on this network'}><input type="text" aria-label="Lease time" bind:value={ed.lease} list="lease-times" disabled={!ed.server} /></Field>
    <datalist id="lease-times"><option value="30m"></option><option value="1h"></option><option value="1d"></option><option value="7d"></option></datalist>
    <Field label="Isolation" help={ed.tikName ? ISOLATION.find((o) => o.value === ed!.isolation)?.help : 'Only for networks created by tikontrol'}>
      <select aria-label="Isolation" bind:value={ed.isolation} disabled={!ed.tikName}>{#each ISOLATION as o}<option value={o.value}>{o.label}</option>{/each}</select>
    </Field>
    <Field label="Internet access" help={ed.noWanWhy || 'No new connections to the internet; devices keep reaching the router and, unless isolated, your other networks'}>
      <span class="pill" class:ok={!ed.noWan}>{ed.noWan ? 'Off' : 'On'}</span>
      {#if !ed.noWan || ed.noWanTik}<button class="btn small" onclick={() => { setInternet(ed!, ed!.noWan); ed = null }}>{ed.noWan ? 'Turn on' : 'Turn off'}</button>{/if}
    </Field>
    <Field label="Conflict detection" help="Pings an address before handing it out and skips it when something answers" na={ed.server ? undefined : 'No DHCP server on this network'}>
      {#if ed.server}<span class="pill" class:ok={ed.conflict}>{ed.conflict ? 'On' : 'Off'}</span><button class="btn small" onclick={() => { setConflict(ed!, !ed!.conflict); ed = null }}>{ed.conflict ? 'Turn off' : 'Turn on'}</button>{/if}
    </Field>
    <Field label="Rogue DHCP alert" help={`The router reports DHCP servers other than itself on this network and Alarm Manager raises an alert. Detection only. The router keeps an unknown server listed (and the alarm stays on) until the alert is reset on the router${ed.alertExists && !ed.alertTik ? '. This alert was set up outside tikontrol, so it is shown but not changed here' : ''}`} na={dhcpAlerts === undefined ? 'Not readable on this router' : ed.server ? undefined : 'No DHCP server on this network'}>
      {#if dhcpAlerts !== undefined && ed.server}
        <span class="pill" class:ok={ed.alertOn && !ed.rogue.length} class:bad={ed.rogue.length > 0}>{ed.rogue.length ? `${ed.rogue.length} unknown server${ed.rogue.length > 1 ? 's' : ''}` : ed.alertOn ? 'On' : 'Off'}</span>
        {#if ed.rogue.length}<span class="mono small">{ed.rogue.join(', ')}</span>{/if}
        {#if !ed.alertExists}<button class="btn small" onclick={() => { setDhcpAlert(ed!, true); ed = null }}>Turn on</button>
        {:else if ed.alertTik}<button class="btn small" onclick={() => { setDhcpAlert(ed!, false); ed = null }}>Turn off</button>{/if}
      {/if}
    </Field>
    <Field label="DHCP relay" help="Forwards DHCP to a server elsewhere; the router is the relay agent" na={ed.server ? 'This router serves DHCP here' : undefined}>
      {#if !ed.server}
        {#if ed.relay}<span class="mono small">{ed.relay}</span>{#if ed.relayTik}<button class="btn small" onclick={() => { dropRelay(ed!); ed = null }}>Remove</button>{/if}
        {:else}<input type="text" aria-label="DHCP server address" bind:value={relayTo} placeholder="10.9.0.5" /><button class="btn small" disabled={!IPV4.test(relayTo.trim())} onclick={() => { addRelay(ed!); ed = null }}>Add</button>{/if}
      {/if}
    </Field>
    <Field label="IPv6 (SLAAC)" na={v6pools.length ? undefined : 'Needs a delegated IPv6 prefix: turn on IPv6 under Internet first'} help={ed.v6 || 'Off'}>
      {#if ed.v6tik}<button class="btn small" onclick={() => { review(`Turn off IPv6 on ${ed!.iface}`, [`/ipv6/address/remove [find comment="tik:v6lan:${ed!.iface}"]`], { kind: 'ipv6-lan', interface: ed!.iface, pool: '' }); ed = null }}>Turn off</button>
      {:else if v6pools.length && !ed.v6}<select aria-label="IPv6 pool" bind:value={v6pool}>{#each v6pools as p}<option>{p.name}</option>{/each}</select><button class="btn small" onclick={() => { review(`IPv6 on ${ed!.iface}`, [`/ipv6/address/add interface=${ed!.iface} from-pool=${v6pool} advertise=yes comment=tik:v6lan:${ed!.iface}`], { kind: 'ipv6-lan', interface: ed!.iface, pool: v6pool }); ed = null }}>Turn on</button>{/if}
    </Field>
    <Field label="DHCPv6 server" help={ed.v6pool ? `Hands out addresses from ${ed.v6pool}; SLAAC keeps working` : ''} na={v6off ? 'IPv6 is disabled on this router' : ed.v6pool ? undefined : 'Needs IPv6 (SLAAC) from a delegated pool on this network first'}>
      {#if ed.dhcp6tik}<button class="btn small" onclick={() => { review(`Remove DHCPv6 server on ${ed!.iface}`, [`/ipv6/dhcp-server/remove [find comment="tik:dhcpv6:${ed!.iface}"]`], { kind: 'remove-dhcpv6-server', interface: ed!.iface }); ed = null }}>Turn off</button>
      {:else if ed.dhcp6}<span class="muted small">On (set up outside tikontrol)</span>
      {:else if ed.v6pool && !v6off}<button class="btn small" onclick={() => { review(`DHCPv6 server on ${ed!.iface}`, [`/ipv6/dhcp-server/add name=tik-v6-${ed!.iface} interface=${ed!.iface} address-pool=${ed!.v6pool} comment=tik:dhcpv6:${ed!.iface}`], { kind: 'dhcpv6-server', interface: ed!.iface }); ed = null }}>Turn on</button>{/if}
    </Field>
    {#if ed.tikName}
      <Field label="Remove network" help="Removes everything tikontrol created for it; devices on it go offline"><button class="btn small danger" onclick={() => { review(`Remove network ${ed!.tikName}`, NET_PATHS.map((p) => `${p}/remove [find comment="tik:net:${ed!.tikName}"]`), { kind: 'remove-network', name: ed!.tikName }); ed = null }}>Remove…</button></Field>
    {/if}
    {#snippet footer()}<button class="btn" onclick={() => (ed = null)}>Cancel</button><button class="btn primary" disabled={!edParts.length || edBad} onclick={() => applyEdit(ed!)}>Review & apply</button>{/snippet}
  </Modal>
{/if}

{#if vf}
  <Modal title="{vf.on ? 'Turn on' : 'Turn off'} VLAN filtering" onclose={() => (vf = null)} wide>
    <div class="warnbox small" role="alert"><Icon name="alert" size={14} /> High risk: VLAN filtering changes what every port on {bridge.name} carries. A port whose PVID or tagged VLANs are wrong stops passing traffic, and that can cut off this browser and tikontrol. If that happens, do nothing: the router turns it back {vf.on ? 'off' : 'on'} by itself after 5 minutes.</div>
    {#if vf.on}
      <p class="small">Check before you continue: the port you manage the router from must be untagged in its PVID, and the bridge itself must be tagged in every VLAN the router serves.</p>
      <table>
        <thead><tr><th>Port</th><th>PVID</th><th>Frame types</th><th>Check</th></tr></thead>
        <tbody>{#each bports as p}<tr><td>{p.interface}</td><td>{p.pvid ?? 1}</td><td class="small">{p['frame-types'] ?? '—'}</td><td class="small">{#if orphan(p)}<span class="bad">No bridge VLAN entry for PVID {p.pvid}: untagged traffic will be dropped</span>{:else}OK{/if}</td></tr>{/each}</tbody>
      </table>
      <p class="muted small">{bvlans.length} bridge VLAN entries. Change port VLANs under Ports first.</p>
      {#if orphans.length}<p class="bad small" role="alert">{orphans.length} port(s) above would lose their untagged traffic.</p>{/if}
    {:else}
      <p class="small">With filtering off, the bridge forwards every VLAN on every port: networks that rely on VLANs for separation are no longer kept apart by the switch.</p>
    {/if}
    <label class="small ack"><input type="checkbox" bind:checked={vf.ack} /> I have checked the ports and understand I may be cut off for up to 5 minutes.</label>
    {#snippet footer()}<button class="btn" onclick={() => (vf = null)}>Cancel</button><button class="btn danger" disabled={!vf?.ack} onclick={() => { const on = vf!.on; review(`${on ? 'Turn on' : 'Turn off'} VLAN filtering on ${bridge.name}`, [`/interface/bridge/set [find name="${bridge.name}"] vlan-filtering=${on ? 'yes' : 'no'}`], { kind: 'set-vlan-filtering', bridge: bridge.name, enabled: on }); vf = null }}>Review & apply</button>{/snippet}
  </Modal>
{/if}

{#if opt}
  <Modal title="Add DHCP option" onclose={() => (opt = null)}>
    <Field label="Name" help="Letters, digits, - and _"><input type="text" bind:value={opt.name} placeholder="tftp" /></Field>
    <Field label="Code" help="1-254, e.g. 66 boot server, 42 NTP"><input type="number" bind:value={opt.code} min="1" max="254" /></Field>
    <Field label="Value type"><select bind:value={opt.type}><option value="text">Text</option><option value="ip">IPv4 address</option><option value="hex">Hex bytes</option></select></Field>
    <Field label="Value" help={opt.type === 'hex' ? 'Even number of hex digits, no 0x' : 'No quotes, backslashes or $'}><input type="text" bind:value={opt.value} /></Field>
    <Field label="Attach to network" help="Optional: hand it out on this network"><select bind:value={opt.network}><option value="">None</option>{#each nets as x}<option value={x.address}>{x.address}</option>{/each}</select></Field>
    {#snippet footer()}<button class="btn" onclick={() => (opt = null)}>Cancel</button><button class="btn primary" disabled={optBad} onclick={() => applyOpt(opt!)}>Review & apply</button>{/snippet}
  </Modal>
{/if}

<style>
  .warn-note { display: flex; gap: 6px; align-items: center; margin: 0 0 10px; color: var(--warn); }
  .warnc { color: var(--warn); }
  .bad { color: var(--bad); }
  .grow { flex: 1; }
  .cols { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 18px; }
  .cmds { background: var(--code-bg); border: 1px solid var(--line); border-radius: 8px; padding: 10px; font: 11px/1.6 var(--mono); white-space: pre-wrap; margin-top: 8px; max-height: 60vh; overflow: auto; }
  details { margin-top: 6px; }
  summary { cursor: pointer; color: var(--muted); padding: 6px 0; }
  .small { font-size: 12px; }
  .btn.small { padding: 3px 9px; }
  .checks { border: 0; margin: 0; padding: 0; display: flex; flex-wrap: wrap; gap: 4px 12px; justify-content: flex-end; }
  .checks label, .ack { display: inline-flex; gap: 6px; align-items: center; }
  .ack { margin-top: 10px; }
  .sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
  .warnbox { display: flex; gap: 8px; align-items: flex-start; padding: 8px 10px; border-radius: 8px; background: color-mix(in srgb, var(--warn) 14%, transparent); color: var(--warn); margin: 0 0 8px; }
  .bad { color: var(--bad); }
  .r { text-align: right; }
  p.warnbox { margin: 4px 0 8px; }
  .prov { display: flex; flex-wrap: wrap; gap: 10px; align-items: flex-end; margin-top: 12px; }
  .prov label { display: flex; flex-direction: column; gap: 3px; color: var(--muted); }
  .prov input { width: 150px; }
  .iso { border: 0; padding: 0; margin: 0 0 12px; display: grid; gap: 6px; }
  .iso legend { font-weight: 600; font-size: 13px; margin-bottom: 4px; }
  @media (max-width: 800px) { .cols { grid-template-columns: minmax(0, 1fr); } }
</style>
