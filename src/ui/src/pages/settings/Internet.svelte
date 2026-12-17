<script lang="ts">
  import { internet, raw, bps, ports, dur, hw, router } from '../../lib/data'
  import { freeRadios, wifiWan } from '../../lib/wifiplus'
  import { probesOf, probeIntent, probeProblem, weightsOf, type ProbeForm } from '../../lib/multiwan'
  import { review } from '../../lib/apply.svelte'
  import { isp } from '../../lib/live.svelte'
  import Icon from '../../lib/Icon.svelte'
  import PortMap from '../../lib/PortMap.svelte'
  import Section from '../../lib/ui/Section.svelte'
  import Field from '../../lib/ui/Field.svelte'
  import Toggle from '../../lib/ui/Toggle.svelte'

  const dns: any = raw.dnsCfg ?? {}
  const cloud: any = raw.cloud ?? {}
  let wan = $state({ type: 'dhcp', ip: '', gw: '', user: '', pass: '', vlan: '' })
  // real state: tik-tagged second WAN route, Smart Queue and IPv6 pool from the snapshot
  const routes: any[] = raw.routes ?? []
  const primaryDist = Math.min(...routes.filter((r) => r['dst-address'] === '0.0.0.0/0' && r.active && !String(r.comment ?? '').startsWith('tik:failover:')).map((r) => +r.distance), 99)
  const second = routes.find((r) => String(r.comment ?? '').startsWith('tik:failover:'))
  const secondIf = second ? String(second.comment).slice(13) : ''
  const freePorts = ports.filter((p) => !p.wan).map((p) => p.name)
  const wanUp = (raw.wan ?? [])[0]?.status === 'bound' || routes.some((r) => r['dst-address'] === '0.0.0.0/0' && r.active)
  const sqRow = (raw.queues ?? []).find((q: any) => q.comment === 'tik:smartqueue')
  const mbps = (v?: string) => Math.round(parseInt(v ?? '0') / 1e6) || 0
  let wan2 = $state({ on: !!second, port: secondIf || freePorts.at(-1) || '', gw: second?.gateway ?? '', mode: second && +second.distance <= primaryDist ? 'balance' : 'failover' })
  let sq = $state({ on: !!sqRow, down: mbps(String(sqRow?.['max-limit'] ?? '').split('/')[1]) || 500, up: mbps(String(sqRow?.['max-limit'] ?? '').split('/')[0]) || 50 })
  const servers = Array.isArray(dns.servers) ? dns.servers : String(dns.servers ?? '').split(',').filter(Boolean)
  let d = $state({ servers: servers.join(', '), doh: dns['use-doh-server'] ?? '', ddns: cloud['ddns-enabled'] === true || cloud['ddns-enabled'] === 'yes' || !!cloud['dns-name'] })
  const v6Was = (raw.ipv6Pools ?? []).some((p: any) => p.name === 'tik-v6')
  // tagged WANs tikontrol created (remove-wan-vlan only removes tik:wanvlan:<id>)
  const wanVlans: any[] = (raw.vlans ?? []).filter((v: any) => String(v.comment ?? '') === `tik:wanvlan:${v['vlan-id']}`)
  let v6 = $state({ on: v6Was, pd: 56 })

  // the interface the connection type applies to: the tagged VLAN when one is set
  const wanIf = $derived(wan.vlan ? `wan-vlan${wan.vlan}` : internet.wanIf)
  const wanIntent = () => ({ kind: 'wan-type', interface: wanIf, type: wan.type, address: wan.ip, gateway: wan.gw, user: wan.user, password: wan.pass })
  const wanCmds = () => [
    ...(wan.type === 'dhcp' ? [`/ip/dhcp-client/set [find interface=${wanIf}] disabled=no`] : []),
    ...(wan.type === 'static' ? [`/ip/dhcp-client/set [find interface=${wanIf}] disabled=yes`, `/ip/address/add address=${wan.ip} interface=${wanIf}`, `/ip/route/add dst-address=0.0.0.0/0 gateway=${wan.gw}`] : []),
    ...(wan.type === 'pppoe' ? [`/interface/pppoe-client/add name=pppoe-wan interface=${wanIf} user=${wan.user} password="********" add-default-route=yes use-peer-dns=yes`, '/interface/list/member/add list=WAN interface=pppoe-wan'] : []),
  ]
  // Wi-Fi as backup internet (wifi package): a free radio joins another network as a client, behind the wired WAN
  const wwan = wifiWan(raw)
  const free = freeRadios(raw)
  let ww = $state({ radio: free[0]?.name ?? '', ssid: '', pass: '', distance: 20 })
  const wwProblem = $derived(!ww.radio ? 'Pick a radio.' : !ww.ssid.trim() || new TextEncoder().encode(ww.ssid).length > 32 ? 'SSID: 1 to 32 bytes.' : ww.pass && (ww.pass.length < 8 || ww.pass.length > 63) ? 'Passphrase: 8 to 63 characters (or empty for an open network).' : !Number.isInteger(+ww.distance) || +ww.distance < 1 || +ww.distance > 50 ? 'Distance: 1 to 50.' : '')
  const serverList = () => d.servers.split(/[\s,]+/).filter(Boolean)

  // ISP extras: MAC clone, PPPoE MTU and MSS clamping, DHCP options some ISPs require, IGMP proxy for IPTV
  // the PPPoE client on the WAN port (or the running one), and the ethernet port under the WAN (PPPoE or VLAN on top)
  const pppoes: any[] = (raw.pppoe ?? []).filter((p: any) => p.disabled !== true && p.disabled !== 'true')
  const pppoe: any = pppoes.find((p: any) => p.name === internet.wanIf || p.interface === internet.wanIf) ?? pppoes.find((p: any) => p.running === true || p.running === 'true')
  const under = (n: string): string => (raw.vlans ?? []).find((v: any) => v.name === n)?.interface ?? n
  const macPort = under(pppoe?.interface ?? internet.wanIf)
  const eth: any = (raw.ethernet ?? []).find((e: any) => e.name === macPort)
  const ifNames: string[] = (raw.interfaces ?? []).map((i: any) => String(i.name)).filter(Boolean)
  const outIf: string = pppoe?.name ?? internet.wanIf
  const mssOn = (raw.mangle ?? []).some((m: any) => m.comment === `tik:mss:${outIf}`)
  const dhcpc: any = (raw.wan ?? []).find((w: any) => w.interface === internet.wanIf)
  const ourOpts: any[] = (raw.dhcpClientOptions ?? []).filter((o: any) => o.comment === `tik:dhcpc:${internet.wanIf}`)
  const optText = (code: number) => String(ourOpts.find((o: any) => +o.code === code)?.value ?? '').replace(/^'(.*)'$/, '$1')
  const igmp: any[] = (raw.igmpProxy ?? []).filter((i: any) => i.comment === 'tik:igmp')
  const igmpUp = igmp.find((i: any) => i.upstream === true || i.upstream === 'true' || i.upstream === 'yes')
  const MAC = /^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$/i
  let x = $state({ mac: eth?.['mac-address'] ?? '', mtu: +(pppoe?.['max-mtu'] ?? '') || 1492, mss: mssOn, vendor: optText(60), client: optText(61), user: optText(77), up: igmpUp?.interface ?? internet.wanIf, down: 'bridge' })
  const macProblem = $derived(!MAC.test(x.mac.trim()) ? 'MAC: six hex pairs, e.g. 02:00:5E:10:00:01.' : parseInt(x.mac.trim().slice(0, 2), 16) & 1 ? 'That is a multicast MAC; use a unicast one.' : '')
  // as the server checks: plain printable ASCII without quotes, backslashes or $, or 0x and hex bytes
  const optOk = (v: string) => !v.trim() || (/^0x([0-9a-f]{2}){1,64}$/i.test(v.trim()) || (v.trim().length <= 64 && /^[\x20-\x7e]+$/.test(v.trim()) && !/['"\\$]/.test(v)))
  const optProblem = $derived([x.vendor, x.client, x.user].every(optOk) ? '' : 'Options: up to 64 plain characters (no quotes, backslashes or $), or 0x and hex bytes.')

  // SLA probes and weighted load balancing (intents/multiwan.rs): the WANs are the WAN interface list's members
  const wanList: string[] = [...new Set<string>((raw.listMembers ?? []).filter((m: any) => m.list === 'WAN').map((m: any) => String(m.interface)))]
  const probes = probesOf(raw)
  let pf = $state<ProbeForm>({ iface: wanList[0] ?? internet.wanIf, host: '', gateway: '', type: 'icmp', port: '', interval: '10s', loss: 20, latency: 150 })
  const pfProblem = $derived(probeProblem(pf))
  const weightsNow = weightsOf(raw)
  const weighted = Object.keys(weightsNow).length > 0
  const gwOf = (ifn: string) => String((raw.wan ?? []).find((w: any) => w.interface === ifn)?.gateway ?? (routes.find((r) => String(r.comment ?? '') === `tik:failover:${ifn}`)?.gateway ?? ''))
  let lb = $state(wanList.map((ifn) => ({ ifn, on: weighted ? ifn in weightsNow : true, gw: gwOf(ifn), weight: weightsNow[ifn] ?? 1 })))
  const lbUsed = $derived(lb.filter((w) => w.on))
  const lbProblem = $derived(lbUsed.length < 2 || lbUsed.length > 4 ? 'Pick 2 to 4 WANs.' : lbUsed.find((w) => !w.gw.trim()) ? `Gateway of ${lbUsed.find((w) => !w.gw.trim())!.ifn}: an IPv4 address, or the interface for PPPoE/LTE.` : lbUsed.find((w) => !(Number.isInteger(+w.weight) && +w.weight >= 1 && +w.weight <= 10)) ? 'Weights: 1 to 10.' : '')
  const pct = (w: number) => Math.round((w / Math.max(1, lbUsed.reduce((a, x) => a + +x.weight, 0))) * 100)
</script>

<Section title="Primary WAN · Port {internet.wanPort}" desc="How this router reaches the internet." ros="/ip/dhcp-client/print; /ip/route/print where dst-address=0.0.0.0/0; /ip/cloud/print proplist=public-address; /interface/vlan/print where comment~&quot;tik:wanvlan:&quot;">
  {#snippet actions()}{#if wanUp}<span class="pill ok"><span class="dot ok"></span>Connected</span>{:else}<span class="pill bad"><span class="dot bad"></span>No default route</span>{/if}{/snippet}
  <div class="kv small">
    <span class="muted">WAN IP</span><span class="mono">{internet.wanIp}</span>
    <span class="muted">Gateway</span><span class="mono">{internet.gateway}</span>
    <span class="muted">Public IP</span><span class="mono">{internet.publicIp ?? '—'}</span>
    <span class="muted">Now</span><span><span class="down">↓ {bps(internet.rx)}</span> <span class="up">↑ {bps(internet.tx)}</span></span>
  </div>
  <div class="pmap"><PortMap mini highlight={ports.filter((p) => p.wan).map((p) => p.name)} caption="Internet (WAN) port" /></div>
  {#if internet.doubleNat}<div class="warnbox small"><Icon name="alert" size={14} /> Double NAT: the upstream device at {internet.gateway} also does NAT. Put it in bridge mode for working port forwards.</div>{/if}
  <Field label="VLAN tag" help="Some ISPs need a tagged WAN. Add the VLAN first, then set the connection type on it.">
    <input type="number" min="1" max="4094" bind:value={wan.vlan} placeholder="none" />
    <button class="btn" disabled={!wan.vlan} onclick={() => review(`Tagged WAN VLAN ${wan.vlan}`, [`/interface/vlan/add name=wan-vlan${wan.vlan} interface=${internet.wanIf} vlan-id=${wan.vlan}`, `/interface/list/member/add list=WAN interface=wan-vlan${wan.vlan}`], { kind: 'wan-vlan', interface: internet.wanIf, vlan_id: +wan.vlan })}>Add VLAN</button>
  </Field>
  {#each wanVlans as v}
    <div class="muted small">Tagged WAN: <span class="mono">{v.name}</span> (VLAN {v['vlan-id']} on {v.interface}). <button class="btn small" onclick={() => review(`Remove tagged WAN VLAN ${v['vlan-id']}`, [`/interface/list/member/remove [find comment="tik:wanvlan:${v['vlan-id']}"]`, `/interface/vlan/remove [find comment="tik:wanvlan:${v['vlan-id']}"]`], { kind: 'remove-wan-vlan', vlan_id: +v['vlan-id'] })}>Remove</button></div>
  {/each}
  <Field label="Connection type" help={`Applies to ${wanIf}`}><div class="seg">{#each [['dhcp', 'DHCP'], ['static', 'Static'], ['pppoe', 'PPPoE']] as [v, l]}<button class:on={wan.type === v} onclick={() => (wan.type = v)}>{l}</button>{/each}</div></Field>
  {#if wan.type === 'static'}<Field label="IP / prefix"><input type="text" bind:value={wan.ip} placeholder="203.0.113.10/24" /></Field><Field label="Gateway"><input type="text" bind:value={wan.gw} placeholder="203.0.113.1" /></Field>{/if}
  {#if wan.type === 'pppoe'}<Field label="Username"><input type="text" bind:value={wan.user} autocomplete="off" /></Field><Field label="Password" help="Sent to the router only, never stored or shown"><input type="password" bind:value={wan.pass} autocomplete="new-password" /></Field>{/if}
  <div class="warnbox small"><Icon name="alert" size={14} /> High risk: a wrong setting cuts the internet until it reverts by itself after 5 minutes.</div>
  <div class="r"><button class="btn primary" onclick={() => review('WAN settings', wanCmds(), wanIntent())}>Review & apply</button></div>
</Section>

<Section title="ISP extras" desc="Only when your ISP asks for them. Each is its own change with an undo." ros="/interface/ethernet/print proplist=name,mac-address,orig-mac-address; /interface/pppoe-client/print proplist=name,max-mtu,max-mru; /ip/firewall/mangle/print where comment~&quot;tik:mss:&quot;; /ip/dhcp-client/option/print; /routing/igmp-proxy/interface/print">
  {#if eth}
    <Field label="WAN MAC address" help="Some ISPs only talk to the MAC of the device they registered. Copy it here, or go back to this port's own MAC. The connection drops for a moment.">
      <input id="wan-mac" type="text" class="mono" bind:value={x.mac} spellcheck="false" autocomplete="off" />
    </Field>
    <div class="muted small bad" aria-live="polite">{macProblem && x.mac !== eth['mac-address'] ? macProblem : ''}</div>
    <div class="r">
      <button class="btn" disabled={!eth['orig-mac-address'] || eth['mac-address'] === eth['orig-mac-address']} onclick={() => review(`Reset ${macPort} to its own MAC`, [`/interface/ethernet/set [find name="${macPort}"] mac-address=${eth['orig-mac-address']}`], { kind: 'wan-mac', interface: macPort, mac: '' })}>Use the port's own MAC</button>
      <button class="btn primary" disabled={!!macProblem || x.mac.trim().toUpperCase().replaceAll('-', ':') === String(eth['mac-address']).toUpperCase()} onclick={() => review(`Clone MAC on ${macPort}`, [`/interface/ethernet/set [find name="${macPort}"] mac-address=${x.mac.trim().toUpperCase().replaceAll('-', ':')}`], { kind: 'wan-mac', interface: macPort, mac: x.mac.trim() })}>Review & apply</button>
    </div>
  {/if}
  {#if pppoe}
    <Field label="PPPoE MTU" help="1492 is the usual PPPoE size. Above that needs an ISP with RFC 4638 (baby jumbo frames) and the port under PPPoE set to at least MTU + 8.">
      <input id="pppoe-mtu" type="number" min="1280" max="1500" bind:value={x.mtu} />
    </Field>
    <div class="r"><button class="btn primary" disabled={!(Number.isInteger(+x.mtu) && +x.mtu >= 1280 && +x.mtu <= 1500)} onclick={() => review(`PPPoE MTU ${x.mtu}`, [`/interface/pppoe-client/set [find name="${pppoe.name}"] max-mtu=${x.mtu} max-mru=${x.mtu}`], { kind: 'pppoe-mtu', interface: pppoe.name, mtu: +x.mtu })}>Review & apply</button></div>
  {/if}
  <Field label="Clamp TCP MSS on {outIf}" help="Fixes sites that hang on load behind PPPoE or a tunnel (a smaller MTU on the way out). IPv4 and IPv6. A PPPoE profile often clamps already."><Toggle bind:checked={x.mss} label="Clamp TCP MSS on {outIf}" /></Field>
  {#if x.mss !== mssOn}<div class="r"><button class="btn primary" onclick={() => review(`${x.mss ? 'Clamp' : 'Stop clamping'} TCP MSS on ${outIf}`, (x.mss ? ['/ip/firewall/mangle', '/ipv6/firewall/mangle'].map((m) => `${m}/add chain=forward protocol=tcp tcp-flags=syn out-interface=${outIf} action=change-mss new-mss=clamp-to-pmtu passthrough=yes comment=tik:mss:${outIf}`) : ['/ip/firewall/mangle', '/ipv6/firewall/mangle'].map((m) => `${m}/remove [find comment="tik:mss:${outIf}"]`)), { kind: 'mss-clamp', interface: outIf, enabled: x.mss })}>Review & apply</button></div>{/if}
  {#if dhcpc}
    <h4>DHCP options for the ISP</h4>
    <p class="muted small">Some ISPs only hand out an address when the router sends a vendor class (60), client ID (61) or user class (77). Leave empty what they don't ask for. Text, or 0x and hex bytes (e.g. a client ID with its type byte).</p>
    <Field label="Vendor class (60)"><input id="opt60" type="text" bind:value={x.vendor} autocomplete="off" /></Field>
    <Field label="Client ID (61)"><input id="opt61" type="text" bind:value={x.client} autocomplete="off" /></Field>
    <Field label="User class (77)"><input id="opt77" type="text" bind:value={x.user} autocomplete="off" /></Field>
    <div class="muted small bad" aria-live="polite">{optProblem}</div>
    <div class="r"><button class="btn primary" disabled={!!optProblem || (!x.vendor && !x.client && !x.user && !ourOpts.length)} onclick={() => review(`DHCP options on ${internet.wanIf}`, [`# wan-dhcp-options: options tik-${internet.wanIf}-60/61/77 (comment tik:dhcpc:${internet.wanIf}) added to the DHCP client; a built-in client ID steps aside for option 61`], { kind: 'wan-dhcp-options', interface: internet.wanIf, vendor_class: x.vendor, client_id: x.client, user_class: x.user })}>Review & apply</button></div>
  {/if}
  <h4>IPTV (IGMP proxy)</h4>
  {#if igmpUp}
    <div class="muted small">On: multicast from <span class="mono">{igmpUp.interface}</span> to {igmp.filter((i) => i !== igmpUp).map((i) => i.interface).join(', ')}. <button class="btn small" onclick={() => review('Turn off IGMP proxy', ['# remove-igmp-proxy: the tik:igmp proxy interfaces and the tik:igmp firewall rules'], { kind: 'remove-igmp-proxy' })}>Turn off</button></div>
  {:else}
    <p class="muted small">For ISP TV over multicast: lets TV boxes on the LAN join channels from the WAN, and allows that traffic through the firewall.</p>
    <div class="grid2">
      <Field label="From (upstream)" help="The WAN, or the ISP's IPTV VLAN."><select id="igmp-up" bind:value={x.up}>{#each ifNames as n (n)}<option value={n}>{n}</option>{/each}</select></Field>
      <Field label="To (downstream)" help="Where the TV boxes are, usually the bridge."><select id="igmp-down" bind:value={x.down}>{#each ifNames as n (n)}<option value={n}>{n}</option>{/each}</select></Field>
    </div>
    <div class="r"><button class="btn primary" disabled={!x.up.trim() || !x.down.trim() || x.up.trim() === x.down.trim()} onclick={() => review('IGMP proxy for IPTV', [`/routing/igmp-proxy/interface/add interface=${x.up.trim()} upstream=yes alternative-subnets=0.0.0.0/0 comment=tik:igmp`, `/routing/igmp-proxy/interface/add interface=${x.down.trim()} comment=tik:igmp`, `/ip/firewall/filter/add chain=input in-interface=${x.up.trim()} protocol=igmp action=accept place-before=<first input rule> comment=tik:igmp:in`, `/ip/firewall/filter/add chain=forward in-interface=${x.up.trim()} out-interface=${x.down.trim()} dst-address=224.0.0.0/4 protocol=udp dst-port="!1900" action=accept place-before=<first forward rule> comment=tik:igmp:fwd`], { kind: 'igmp-proxy', upstream: x.up.trim(), downstream: x.down.trim() })}>Review & apply</button></div>
  {/if}
</Section>

<Section title="Second WAN" desc="Failover to another port (e.g. a 4G/5G modem) when the primary gateway stops answering, or load balancing over both." ros="/ip/route/print where comment~&quot;tik:failover&quot;">
  {#if second}<div class="muted small">Active: {+second.distance <= primaryDist ? 'load balancing' : 'failover'} via <span class="mono">{second.gateway}</span> on {secondIf}. <button class="btn small" onclick={() => review('Remove second WAN', [`/ip/route/remove [find comment="${second.comment}"]`], { kind: 'remove-wan-failover', interface: secondIf })}>Remove</button></div>{/if}
  <Field label="Enabled"><Toggle bind:checked={wan2.on} label="Second WAN" /></Field>
  {#if wan2.on}
    <Field label="Port"><select bind:value={wan2.port}>{#each freePorts as p}<option>{p}</option>{/each}</select></Field>
    <Field label="Its gateway"><input type="text" bind:value={wan2.gw} placeholder="192.168.8.1" /></Field>
    <Field label="Mode"><div class="seg"><button class:on={wan2.mode === 'failover'} onclick={() => (wan2.mode = 'failover')}>Failover</button><button class:on={wan2.mode === 'balance'} onclick={() => (wan2.mode = 'balance')}>Load balance</button></div></Field>
    <div class="r">
      {#if wan2.mode === 'failover'}
        <button class="btn primary" disabled={!wan2.gw || !!second} onclick={() => review('Second WAN failover', [
          `/interface/list/member/add list=WAN interface=${wan2.port}`, `/ip/route/add dst-address=0.0.0.0/0 gateway=${wan2.gw} distance=2 check-gateway=ping`, `/tool/netwatch/add host=${wan2.gw} type=icmp interval=10s`,
        ], { kind: 'wan-failover', interface: wan2.port, gateway: wan2.gw })}>Review & apply</button>
      {:else}
        <button class="btn primary" disabled={!wan2.gw || !!second} onclick={() => review('Load balancing', [`/interface/list/member/add list=WAN interface=${wan2.port}`, `/ip/route/add dst-address=0.0.0.0/0 gateway=${wan2.gw} distance=${primaryDist === 99 ? 1 : primaryDist} check-gateway=ping`], { kind: 'wan-balance', interface: wan2.port, gateway: wan2.gw })}>Review & apply</button>
      {/if}
    </div>
  {/if}
</Section>

<Section title="SLA probes" desc="Measure each WAN: a target is checked every interval, and the check fails above the loss or latency you set. Probes only measure; failover still switches on check-gateway." ros="/tool/netwatch/print where comment~&quot;tik:probe:&quot;">
  {#if probes.length}
    <table class="small" aria-label="tikontrol's SLA probes">
      <thead><tr><th scope="col">WAN</th><th scope="col">Target</th><th scope="col">Status</th><th scope="col">Loss / latency now</th><th scope="col">Fails at</th><th scope="col" aria-label="Actions"></th></tr></thead>
      <tbody>
        {#each probes as p (p.iface + p.host)}
          <tr>
            <td class="mono">{p.iface}</td>
            <td class="mono">{p.type === 'tcp-conn' ? `tcp ${p.host}:${p.port}` : p.host}</td>
            <td>{#if p.status === 'up'}<span class="pill ok"><span class="dot ok"></span>Up</span>{:else if p.status === 'down'}<span class="pill bad"><span class="dot bad"></span>Down</span>{:else}<span class="pill">{p.status}</span>{/if}{#if p.since} <span class="muted tiny">since {p.since}</span>{/if}</td>
            <td class="mono">{[p.loss && `${String(p.loss).replace(/%$/, '')}%`, p.rtt].filter(Boolean).join(' · ') || '—'}</td>
            <td>{p.limit || 'no reply'}</td>
            <td><button class="btn small" onclick={() => review(`Remove SLA probe ${p.host} on ${p.iface}`, [`/tool/netwatch/remove [find comment="tik:probe:${p.iface}:${p.host}"]`, `/ip/route/remove [find comment="tik:probe:${p.iface}:${p.host}"]`], { kind: 'remove-wan-probe', interface: p.iface, host: p.host })}>Remove</button></td>
          </tr>
        {/each}
      </tbody>
    </table>
  {:else}
    <p class="muted small">No probes from tikontrol yet.</p>
  {/if}
  <Field label="WAN"><select bind:value={pf.iface}>{#each wanList.length ? wanList : [internet.wanIf] as w}<option>{w}</option>{/each}</select></Field>
  <Field label="Target" help="A public IPv4 address that answers, and that nobody on your network depends on"><input type="text" bind:value={pf.host} placeholder="192.0.2.1" spellcheck="false" /></Field>
  <Field label="Through gateway" help="Optional: an address in this WAN's network, or the WAN itself for PPPoE/LTE. Pins the target to this WAN with a /32 route (and a blackhole if it is down), so the probe measures this WAN and not whichever is active"><input type="text" bind:value={pf.gateway} placeholder={gwOf(pf.iface) || '198.51.100.1'} spellcheck="false" /></Field>
  <Field label="Check"><div class="seg" role="group" aria-label="Check type"><button aria-pressed={pf.type === 'icmp'} class:on={pf.type === 'icmp'} onclick={() => (pf.type = 'icmp')}>Ping</button><button aria-pressed={pf.type === 'tcp-conn'} class:on={pf.type === 'tcp-conn'} onclick={() => (pf.type = 'tcp-conn')}>TCP connect</button></div></Field>
  {#if pf.type === 'tcp-conn'}<Field label="Port"><input type="number" min="1" max="65535" bind:value={pf.port} placeholder="443" /></Field>{/if}
  <Field label="Interval" help="5s to 1h, e.g. 10s or 1m"><input type="text" bind:value={pf.interval} spellcheck="false" /></Field>
  {#if pf.type === 'icmp'}<Field label="Fail above loss (%)" help="Empty: RouterOS default"><input type="number" min="1" max="100" bind:value={pf.loss} /></Field>{/if}
  <Field label={pf.type === 'icmp' ? 'Fail above average latency (ms)' : 'Fail above connect time (ms)'} help="Empty: RouterOS default"><input type="number" min="1" max="5000" bind:value={pf.latency} /></Field>
  {#if pfProblem && pf.host}<p class="bad small" role="alert">{pfProblem}</p>{/if}
  <div class="r"><button class="btn primary" disabled={!!pfProblem} onclick={() => review(`SLA probe on ${pf.iface}`, [...(pf.gateway.trim() ? [`/ip/route/add dst-address=${pf.host.trim()}/32 gateway=${pf.gateway.trim() === pf.iface ? pf.iface : `${pf.gateway.trim()}%${pf.iface}`}`, `/ip/route/add dst-address=${pf.host.trim()}/32 blackhole=yes distance=254`] : []), `/tool/netwatch/add host=${pf.host.trim()} type=${pf.type} interval=${pf.interval.trim()}${pf.type === 'tcp-conn' ? ` port=${pf.port}` : ''} …`], probeIntent(pf))}>Review & apply</button></div>
</Section>

<Section title="Load-balancing weights" desc="Share new connections over several WANs by weight. Each connection stays on one WAN, so logins and downloads don't jump between public IPs." ros="/ip/firewall/mangle/print where comment=tik:pcc; /routing/table/print where comment=tik:pcc">
  {#if weighted}
    <div class="muted small" role="status">Active: {Object.entries(weightsNow).map(([w, n]) => `${w} ${n}`).join(' : ')}. <button class="btn small" onclick={() => review('Turn off weighted load balancing', ['/ip/firewall/mangle/remove [find comment="tik:pcc"]', '/ip/firewall/filter/remove [find comment="tik:pcc"]', '/ip/firewall/address-list/remove [find comment="tik:pcc"]', '/ip/route/remove [find comment="tik:pcc"]', '/routing/table/remove [find comment="tik:pcc"]'], { kind: 'remove-wan-weights' })}>Turn off</button></div>
  {:else if wanList.length < 2}
    <p class="muted small">Needs at least two WANs in the WAN interface list. Add a second WAN above first.</p>
  {:else}
    <div class="warnbox small"><Icon name="alert" size={14} /> High risk: this adds mangle rules, routing marks and a routing table per WAN. tikontrol refuses when other mangle rules already mark connections or routing.</div>
    {#each lb as w (w.ifn)}
      <Field label={w.ifn}>
        <Toggle bind:checked={w.on} label={`Use ${w.ifn}`} />
        {#if w.on}
          <input type="text" bind:value={w.gw} aria-label={`Gateway of ${w.ifn}`} placeholder="gateway" spellcheck="false" />
          <input type="number" min="1" max="10" bind:value={w.weight} aria-label={`Weight of ${w.ifn}`} />
          <span class="muted small">{pct(+w.weight)}%</span>
        {/if}
      </Field>
    {/each}
    {#if lbProblem}<p class="bad small" role="alert">{lbProblem}</p>{/if}
    <div class="r"><button class="btn primary" disabled={!!lbProblem} onclick={() => review('Weighted load balancing', [`# wan-weights: ${lbUsed.map((w) => `${w.ifn} ${w.weight}`).join(' : ')}. A routing table per WAN, per-connection-classifier mangle rules, routing marks, all tagged tik:pcc`], { kind: 'wan-weights', wans: lbUsed.map((w) => ({ interface: w.ifn, gateway: w.gw.trim(), weight: +w.weight })) })}>Review & apply</button></div>
  {/if}
</Section>

<Section title="Wi-Fi as backup internet" desc="Use a free Wi-Fi radio as a client of another network (a phone hotspot, a neighbour's guest Wi-Fi) as a backup way out, behind the wired WAN." ros="/interface/wifi/print proplist=name,configuration.ssid,configuration.mode,disabled,comment where comment~&quot;tik:wifiwan&quot;; /ip/dhcp-client/print">
  {#if hw.wifiPackage !== 'wifi'}
    <Field label="Wi-Fi uplink" na={hw.wifiPackage === 'none' ? `${router.board ?? 'This router'} has no Wi-Fi` : `Needs the new wifi package (hAP ax/be). Not available on ${router.board ?? 'this router'}`}><span></span></Field>
  {:else if wwan}
    <div class="kv small">
      <span class="muted">Radio</span><span class="mono">{wwan.interface || '—'}</span>
      <span class="muted">Network</span><span>{wwan.ssid || '—'}</span>
      <span class="muted">Status</span><span>{#if wwan.status === 'bound'}<span class="pill ok"><span class="dot ok"></span>Connected</span>{:else}<span class="pill warn">{wwan.status || 'not connected'}</span>{/if}</span>
      <span class="muted">Address</span><span class="mono">{wwan.address || '—'}</span>
    </div>
    <div class="r"><button class="btn" onclick={() => review('Remove Wi-Fi backup internet', ['# remove-wifi-wan: the tik:wifiwan interface settings, DHCP client and WAN list entry'], { kind: 'remove-wifi-wan' })}>Remove</button></div>
  {:else if !free.length}
    <p class="muted small">Every Wi-Fi radio on this router serves an access point. A radio can either serve your devices or connect to another network, not both: turn one off under Settings → WiFi → Radios first.</p>
  {:else}
    <Field label="Radio" help="Only radios no access point uses"><select bind:value={ww.radio}>{#each free as r}<option value={r.name}>{r.name}{r.band ? ` (${r.band})` : ''}</option>{/each}</select></Field>
    <Field label="Network name (SSID)"><input type="text" bind:value={ww.ssid} autocomplete="off" spellcheck="false" maxlength="32" /></Field>
    <Field label="Passphrase" help="Sent to the router only, never stored or shown. Empty for an open network."><input type="password" bind:value={ww.pass} autocomplete="new-password" /></Field>
    <Field label="Distance" help="Default route distance: higher than the wired WAN's, so it is only used when that one fails"><input type="number" min="1" max="50" bind:value={ww.distance} /></Field>
    {#if wwProblem && (ww.ssid || ww.pass)}<p class="bad small" role="alert">{wwProblem}</p>{/if}
    <div class="r"><button class="btn primary" disabled={!!wwProblem} onclick={() => review(`Wi-Fi backup internet via ${ww.radio}`, [`# wifi-wan: ${ww.radio} joins ${ww.ssid.trim()} as a station, DHCP client with distance ${ww.distance}, member of WAN`], { kind: 'wifi-wan', radio: ww.radio, ssid: ww.ssid.trim(), passphrase: ww.pass, distance: +ww.distance })}>Review & apply</button></div>
  {/if}
</Section>

<Section title="Smart Queues" desc="Removes bufferbloat (lag while downloading). Set to ~90% of your real line speed." ros="/queue/simple/print where comment=tik:smartqueue">
  <Field label="Enabled"><Toggle bind:checked={sq.on} label="Smart Queues" /></Field>
  {#if sq.on}<Field label="Download / upload (Mbps)"><input type="number" bind:value={sq.down} /><input type="number" bind:value={sq.up} /></Field>{/if}
  <div class="r">
    {#if sq.on}<button class="btn primary" disabled={!(sq.down > 0 && sq.up > 0)} onclick={() => review('Smart Queues', ['/queue/type/add name=tik-cake kind=cake cake-diffserv=diffserv4 cake-nat=yes', `/queue/simple/add name=tik-smartqueue target=${internet.wanIf} max-limit=${sq.up}M/${sq.down}M queue=tik-cake/tik-cake comment=tik:smartqueue`], { kind: 'smart-queue', interface: internet.wanIf, down: `${sq.down}M`, up: `${sq.up}M` })}>Review & apply</button>
    {:else if sqRow}<button class="btn" onclick={() => review('Turn off Smart Queues', ['/queue/simple/remove [find comment="tik:smartqueue"]'], { kind: 'remove-smart-queue' })}>Turn off</button>{/if}
  </div>
</Section>

<Section title="DNS" ros="/ip/dns/print">
  <Field label="Upstream DNS servers"><input type="text" bind:value={d.servers} placeholder="1.1.1.1, 9.9.9.9" /></Field>
  <Field label="Encrypted DNS (DoH)" help="e.g. https://cloudflare-dns.com/dns-query"><input type="text" bind:value={d.doh} placeholder="Off" /></Field>
  <div class="r"><button class="btn primary" disabled={!serverList().length} onclick={() => review('DNS', [`/ip/dns/set servers=${serverList().join(',')} use-doh-server=${d.doh || '""'} verify-doh-cert=${d.doh ? 'yes' : 'no'}`], { kind: 'wan-dns', servers: serverList(), doh: d.doh.trim() })}>Review & apply</button></div>
</Section>

<Section title="Dynamic DNS" desc="A stable name for your public IP, from MikroTik's IP Cloud." ros="/ip/cloud/print proplist=dns-name,ddns-enabled">
  <Field label="Enabled"><Toggle bind:checked={d.ddns} label="DDNS" /></Field>
  <Field label="Name"><span class="mono small">{cloud['dns-name'] ?? '—'}</span></Field>
  <div class="r"><button class="btn primary" onclick={() => review(`${d.ddns ? 'Enable' : 'Disable'} dynamic DNS`, [`/ip/cloud/set ddns-enabled=${d.ddns ? 'yes' : 'no'}`], { kind: 'ddns', enabled: d.ddns })}>Review & apply</button></div>
</Section>

<Section title="IPv6" desc="Ask the ISP for a prefix and hand it out on your networks." ros="/ipv6/pool/print">
  <Field label="IPv6 on WAN"><Toggle bind:checked={v6.on} label="IPv6" /></Field>
  {#if v6.on}<Field label="Prefix delegation size"><select bind:value={v6.pd}><option value={48}>/48</option><option value={56}>/56</option><option value={60}>/60</option><option value={64}>/64</option></select></Field>
    <div class="r"><button class="btn primary" onclick={() => review('IPv6 WAN', [`/ipv6/dhcp-client/add interface=${internet.wanIf} request=prefix pool-name=tik-v6 pool-prefix-length=64 prefix-hint=::/${v6.pd} add-default-route=yes use-peer-dns=yes comment=tik:v6wan`, '/ipv6/address/add interface=bridge from-pool=tik-v6 advertise=yes comment=tik:v6wan'], { kind: 'ipv6-wan', interface: internet.wanIf, lan: 'bridge', prefix_len: +v6.pd })}>Review & apply</button></div>
  {:else if v6Was}<div class="r"><button class="btn" onclick={() => review('Turn off IPv6 WAN', ['/ipv6/address/remove [find comment="tik:v6wan"]', '/ipv6/dhcp-client/remove [find comment="tik:v6wan"]'], { kind: 'remove-ipv6-wan' })}>Turn off</button></div>{/if}
</Section>

<Section title="ISP status" desc="WAN link uptime and outages, from the minutes tikontrol sampled (up to 7 days). Time tikontrol wasn't running counts as unknown.">
  {#if isp.uptime == null}
    <div class="muted small">Nothing recorded yet: tikontrol records this while it runs.</div>
  {:else}
    <div class="kv small">
      <span class="muted">Uptime</span><span><b>{isp.uptime}%</b> of {dur(isp.minutes * 60)} sampled</span>
      <span class="muted">Since</span><span>{new Date(isp.since! * 1000).toLocaleString()}</span>
      <span class="muted">Outages</span><span>{isp.count} · {dur(isp.downMinutes * 60)} down in total</span>
    </div>
    {#if isp.outages.length}
      <table class="small">
        <thead><tr><th>Started</th><th>Duration</th></tr></thead>
        <tbody>{#each isp.outages as o}<tr><td>{new Date(o.start * 1000).toLocaleString()}</td><td>{dur(o.secs)}{#if o.ongoing} <span class="pill bad">ongoing</span>{/if}</td></tr>{/each}</tbody>
      </table>
      {#if isp.count > isp.outages.length}<div class="muted small">Showing the latest {isp.outages.length}.</div>{/if}
    {:else}<div class="muted small">No outages recorded.</div>{/if}
  {/if}
  <div class="muted small">Latency now: {internet.latency.map((l) => `${l.name} ${l.ms ?? '—'} ms`).join(' · ')}</div>
</Section>

<style>
  .pmap { margin: 10px 0 12px; max-width: 520px; }
  .kv { display: grid; grid-template-columns: 110px 1fr 110px 1fr; gap: 6px 12px; margin-bottom: 12px; }
  @media (max-width: 760px) { .kv { grid-template-columns: 90px 1fr; } }
  .warnbox { display: flex; gap: 8px; align-items: center; padding: 8px 10px; border-radius: 8px; background: color-mix(in srgb, var(--warn) 14%, transparent); color: var(--warn); margin: 8px 0; }
  .r { text-align: right; margin-top: 10px; display: flex; gap: 8px; justify-content: flex-end; flex-wrap: wrap; }
  .grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 0 12px; }
  h4 { margin: 16px 0 4px; font-size: 13px; }
  .small { font-size: 12px; }
  .btn.small { padding: 3px 9px; }
  .down { color: var(--down); } .up { color: var(--up); }
  .bad { color: var(--bad); }
</style>
