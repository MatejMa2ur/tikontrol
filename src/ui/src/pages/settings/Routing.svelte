<script lang="ts">
  import { raw, clients, internet, bytes } from '../../lib/data'
  import { review, type Intent } from '../../lib/apply.svelte'
  import Icon from '../../lib/Icon.svelte'
  import Section from '../../lib/ui/Section.svelte'
  import Field from '../../lib/ui/Field.svelte'
  import Toggle from '../../lib/ui/Toggle.svelte'
  import { natRows, loopbackCandidates, sourceNat, oneToOne } from '../../lib/nat'

  const nat: any[] = raw.nat ?? []
  const routes: any[] = raw.routes ?? []
  const dnsStatic: any[] = raw.dnsStatic ?? []
  let fwd = $state({ name: '', port: '', to: '', toPort: '', proto: 'tcp', fix: true })
  // a forward to a dynamic address breaks when the lease moves: offer to fix it in the same change
  const fwdClient = $derived(clients.find((c) => c.ip === fwd.to))
  const okPort = (v: string) => /^\d{1,5}$/.test(v) && +v >= 1 && +v <= 65535
  const fwdWhy = $derived(!fwd.name.trim() ? 'Give it a name.' : !okPort(fwd.port) ? 'WAN port: 1 to 65535.' : fwd.toPort && !okPort(fwd.toPort) ? 'Device port: 1 to 65535.' : !fwd.to ? 'Pick a device.' : '')
  function addForward() {
    const pf: Intent = { kind: 'port-forward', protocol: fwd.proto, port: +fwd.port, to_ip: fwd.to, to_port: +(fwd.toPort || fwd.port), name: fwd.name.trim() }
    const cmd = `/ip/firewall/nat/add chain=dstnat in-interface-list=WAN protocol=${fwd.proto} dst-port=${fwd.port} action=dst-nat to-addresses=${fwd.to} to-ports=${fwd.toPort || fwd.port} comment=tik:pf:${fwd.proto}:${fwd.port}`
    const title = `Port forward ${fwd.name.trim()}`
    if (fwdClient && !fwdClient.fixedIp && fwd.fix) {
      review(title, [`/ip/dhcp-server/lease/make-static [find mac-address=${fwdClient.mac}]`, cmd], { kind: 'batch', title, intents: [{ kind: 'fixed-ip', mac: fwdClient.mac }, pf] })
    } else review(title, [cmd], pf)
  }
  // custom NAT rules (server: intents/nat.rs); interface lists come from their members, the server checks they exist
  const natList = natRows(nat)
  const lists = [...new Set<string>(['WAN', 'LAN', ...(raw.listMembers ?? []).map((m: any) => String(m.list ?? '')).filter(Boolean)])]
  const loops = loopbackCandidates(nat)
  let snat = $state({ src: '', out: 'WAN', to: '' })
  const snatI = $derived(sourceNat(snat.src, snat.out, snat.to))
  let one = $state({ ext: '', int: '' })
  const oneI = $derived(oneToOne(one.ext, one.int))
  let loop = $state('')
  function addSnat() {
    if (typeof snatI === 'string') return
    const i = snatI as { src: string; out_list: string; to_address: string }
    review(`Source NAT ${i.src}`, [`/ip/firewall/nat/add chain=srcnat src-address=${i.src} out-interface-list=${i.out_list} action=${i.to_address ? `src-nat to-addresses=${i.to_address}` : 'masquerade'} place-before=… comment=tik:snat:${i.src}`], snatI)
  }
  function addOne() {
    if (typeof oneI === 'string') return
    const i = oneI as { external: string; internal: string }
    review(`1:1 NAT ${i.external}`, [`/ip/firewall/nat/add chain=dstnat dst-address=${i.external} action=netmap to-addresses=${i.internal} place-before=… comment=tik:nat1:${i.external}:in`, `/ip/firewall/nat/add chain=srcnat src-address=${i.internal} out-interface-list=WAN action=netmap to-addresses=${i.external} place-before=… comment=tik:nat1:${i.external}:out`], oneI)
  }
  function addLoop() {
    const c = loops.find(([p, n]) => `${p}:${n}` === loop)
    if (!c) return
    review(`NAT loopback ${c[0]} ${c[1]}`, [`/ip/firewall/nat/add chain=dstnat in-interface-list=LAN dst-address-type=local protocol=${c[0]} dst-port=${c[1]} action=dst-nat to-addresses=${c[2]} … comment=tik:hairpin:${c[0]}:${c[1]}:in`, `/ip/firewall/nat/add chain=srcnat dst-address=${c[2]} action=masquerade … comment=tik:hairpin:${c[0]}:${c[1]}:out`], { kind: 'hairpin-nat', protocol: c[0], port: c[1] })
  }
  let rt = $state({ dst: '', gw: '' })
  let dns = $state({ name: '', ip: '' })
  // DNS policies beyond A records (server: intents/dns.rs). What the value field means depends on the type.
  const POLICY = { CNAME: ['Alias of', 'nas.lan'], MX: ['Mail server', 'mail.example.lan'], TXT: ['Text', 'v=spf1 -all'], SRV: ['Target host', 'nas.lan'], FWD: ['Ask this DNS server', '192.0.2.53'] } as const
  type PolicyType = keyof typeof POLICY
  let pol = $state<{ type: PolicyType; name: string; value: string; port: string; priority: string; subdomains: boolean }>({ type: 'CNAME', name: '', value: '', port: '', priority: '', subdomains: false })
  const polOf = (d: any) => String(d.comment ?? '').match(/^tik:dnsp:(CNAME|MX|TXT|SRV|FWD):([a-z0-9._-]{1,253})$/)
  // the record's answer, whichever field its type uses
  const answerOf = (d: any): string => {
    const f = (k: string) => (typeof d[k] === 'string' || typeof d[k] === 'number' ? String(d[k]) : '')
    switch (String(d.type || 'A').toUpperCase()) {
      case 'CNAME': return f('cname')
      case 'MX': return `${f('mx-exchange')}${f('mx-preference') ? ` (preference ${f('mx-preference')})` : ''}`
      case 'TXT': return f('text')
      case 'SRV': return `${f('srv-target')}:${f('srv-port')}`
      case 'FWD': return `ask ${f('forward-to')}`
      default: return f('address')
    }
  }
  // the router only answers devices when remote requests are on (Settings → Internet → DNS)
  const dnsAnswers = String(raw.dnsCfg?.['allow-remote-requests']) === 'true'
  const num = (v: string, max: number) => { const t = v.trim(); return t === '' ? undefined : /^\d{1,5}$/.test(t) && +t <= max ? +t : NaN }
  const polErr = $derived.by(() => {
    if (pol.type === 'SRV' && !(num(pol.port, 65535)! >= 1)) return 'Port: 1-65535.'
    if ((pol.type === 'SRV' || pol.type === 'MX') && Number.isNaN(num(pol.priority, 65535))) return 'Priority: a whole number up to 65535.'
    return ''
  })
  function addPolicy() {
    if (polErr) return
    const n = (v: string) => num(v, 65535)
    const intent = { kind: 'dns-policy', type: pol.type, name: pol.name.trim(), value: pol.value.trim(), subdomains: pol.subdomains, ...(pol.type === 'SRV' ? { port: n(pol.port) } : {}), ...(pol.type === 'SRV' || pol.type === 'MX' ? { priority: n(pol.priority) } : {}) }
    review(`DNS ${pol.type} ${intent.name}`, [`/ip/dns/static/add name=${intent.name} type=${pol.type} … comment=tik:dnsp:${pol.type}:${intent.name}`], intent)
  }
  let upnp = $state({ on: !!raw.upnp?.enabled })
  const rules: any[] = raw.routingRules ?? []
  const tables: string[] = (raw.routingTables ?? []).map((t: any) => t.name).filter((n: string) => n && n !== 'main')
  let pbr = $state({ src: '', table: tables[0] ?? '' })
  const ospf: any[] = raw.ospfInstances ?? []
  const ospfN: any[] = raw.ospfNeighbors ?? []
  const bgp: any[] = raw.bgpSessions ?? []
  // only what tikontrol made can be removed here: the server refuses anything without its tik: comment
  const pfOf = (r: any) => String(r.comment ?? '').match(/^tik:pf:(tcp|udp):(\d{1,5})$/)
  const routeOf = (r: any) => String(r.comment ?? '').match(/^tik:route:(\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}):(\d{1,3}(?:\.\d{1,3}){3})$/)
  const dnsOf = (d: any) => String(d.comment ?? '').match(/^tik:dns:([a-z0-9.-]{1,253})$/)
</script>

<Section title="Port forwarding" desc="Open a port from the internet to a device." ros="/ip/firewall/nat/print">
  {#if internet.doubleNat}<div class="muted small warn"><Icon name="alert" size={13} /> Behind double NAT: forwards also need to be set on {internet.gateway}.</div>{/if}
  <table><thead><tr><th>Name</th><th>Chain</th><th>Action</th><th>To</th><th class="r" title="Packets this rule matched">Hits</th><th></th></tr></thead>
    <tbody>{#each nat as r}{@const pf = pfOf(r)}<tr class="nohover"><td>{r.comment ?? '—'}</td><td>{r.chain}</td><td>{r.action}</td><td class="mono small">{r['to-addresses'] ?? ''}{r['to-ports'] ? `:${r['to-ports']}` : ''}</td><td class="r mono small">{#if r.packets != null}<span title="{Number(r.packets).toLocaleString()} packets, {bytes(Number(r.bytes ?? 0))} since the counters were last reset">{Number(r.packets) ? Number(r.packets).toLocaleString(undefined, { notation: 'compact' }) : '0'}</span>{:else}—{/if}</td>
      <td class="r">{#if pf}<button class="btn small" aria-label="Remove port forward {pf[1]} {pf[2]}" onclick={() => review(`Remove port forward ${pf[1]} ${pf[2]}`, [`/ip/firewall/nat/remove [find comment="${r.comment}"]`], { kind: 'remove-port-forward', protocol: pf[1], port: +pf[2] })}>Remove</button>{/if}</td></tr>{/each}</tbody></table>
  <div class="add">
    <input type="text" bind:value={fwd.name} placeholder="Name" aria-label="Forward name" maxlength="32" />
    <select bind:value={fwd.proto} aria-label="Protocol"><option>tcp</option><option>udp</option></select>
    <input type="text" inputmode="numeric" bind:value={fwd.port} placeholder="WAN port" aria-label="WAN port" style="width:90px" />
    <select bind:value={fwd.to} aria-label="Device"><option value="">Device…</option>{#each clients.filter((c) => c.ip) as c}<option value={c.ip}>{c.name} ({c.ip}){c.fixedIp ? '' : ' · dynamic'}</option>{/each}</select>
    <input type="text" inputmode="numeric" bind:value={fwd.toPort} placeholder="Device port" aria-label="Device port" style="width:100px" />
    <button class="btn primary" disabled={!!fwdWhy} onclick={addForward}><Icon name="plus" size={14} /> Add</button>
  </div>
  {#if fwdWhy && (fwd.name || fwd.port || fwd.to)}<p class="muted small">{fwdWhy}</p>{/if}
  {#if fwdClient && !fwdClient.fixedIp}<label class="row small fixnote"><input type="checkbox" bind:checked={fwd.fix} /> {fwdClient.name} has a dynamic address: also make {fwdClient.ip} fixed, so the forward keeps working after its lease changes.</label>{/if}
</Section>

<Section title="NAT rules" desc="Every NAT rule on the router, in order. Rules made here can be removed here; change the others in RouterOS." ros="/ip/firewall/nat/print">
  <table><thead><tr><th>Chain</th><th>Matches</th><th>Action</th><th>To</th><th>Comment</th><th></th></tr></thead>
    <tbody>{#each natList as n}<tr class="nohover" class:off={n.disabled}><td>{n.chain}</td><td class="small">{n.match}</td><td>{n.action}{#if n.disabled} <span class="pill">Disabled</span>{/if}</td><td class="mono small">{n.to || '—'}</td><td class="small">{n.label || '—'}</td>
      <td class="r">{#if n.remove}<button class="btn small" aria-label="Remove NAT rule {n.label}" onclick={() => review(`Remove NAT rule ${n.label}`, [`/ip/firewall/nat/remove [find comment="${n.label}"]`], n.remove)}>Remove</button>{/if}</td></tr>
    {:else}<tr class="nohover"><td colspan="6" class="muted">No NAT rules.</td></tr>{/each}</tbody></table>
  <h4 class="small">Source NAT for a network</h4>
  <p class="muted small">Hide a network behind the router's address (masquerade), or send it out as one fixed address of the router.</p>
  <div class="add">
    <span class="lf small"><label for="snat-1">Network</label><input id="snat-1" type="text" bind:value={snat.src} placeholder="10.0.30.0/24" /></span>
    <span class="lf small"><label for="snat-2">Out of</label><select id="snat-2" bind:value={snat.out}>{#each lists as l}<option>{l}</option>{/each}</select></span>
    <span class="lf small"><label for="snat-3">As address (empty: masquerade)</label><input id="snat-3" type="text" bind:value={snat.to} placeholder="198.51.100.2" /></span>
    <button class="btn primary" disabled={typeof snatI === 'string'} onclick={addSnat}><Icon name="plus" size={14} /> Add</button>
  </div>
  {#if snat.src && typeof snatI === 'string'}<p class="small warn" aria-live="polite">{snatI}</p>{/if}
  {#if snat.out !== 'WAN'}<p class="note small warnbox">NAT out of {snat.out} rather than WAN hides devices' addresses from each other and can cut access to them. High risk.</p>{/if}
  <h4 class="small">1:1 NAT</h4>
  <p class="muted small">Give a device its own public address from your ISP: every port of it reaches the device, and the device goes out as that address.</p>
  <div class="add">
    <span class="lf small"><label for="one-1">Public address</label><input id="one-1" type="text" bind:value={one.ext} placeholder="203.0.113.10" /></span>
    <span class="lf small"><label for="one-2">Device</label><select id="one-2" bind:value={one.int}><option value="">Device…</option>{#each clients.filter((c) => c.ip && c.ip !== '—') as c}<option value={c.ip}>{c.name} ({c.ip})</option>{/each}</select></span>
    <button class="btn primary" disabled={typeof oneI === 'string'} onclick={addOne}><Icon name="plus" size={14} /> Add</button>
  </div>
  {#if one.ext && one.int && typeof oneI === 'string'}<p class="small warn" aria-live="polite">{oneI}</p>{/if}
  <h4 class="small">NAT loopback</h4>
  <p class="muted small">Lets devices at home reach a port forward through your public address or DDNS name, like they would from outside.</p>
  {#if loops.length}
    <div class="add">
      <span class="lf small"><label for="loop-1">Port forward</label><select id="loop-1" bind:value={loop}><option value="">Port forward…</option>{#each loops as [p, n, to]}<option value={`${p}:${n}`}>{p} {n} → {to}</option>{/each}</select></span>
      <button class="btn primary" disabled={!loop} onclick={addLoop}><Icon name="plus" size={14} /> Add</button>
    </div>
  {:else}<p class="muted small">No port forward made by tikontrol is waiting for loopback.</p>{/if}
</Section>

<Section title="Static routes" ros="/ip/route/print">
  <table><thead><tr><th>Destination</th><th>Gateway</th><th>Distance</th><th>Table</th><th>Type</th><th></th></tr></thead>
    <tbody>{#each routes as r}{@const rm = routeOf(r)}<tr class="nohover"><td class="mono">{r['dst-address']}</td><td class="mono">{r.gateway}</td><td>{r.distance}</td><td>{r['routing-table']}</td><td><span class="pill">{r.dynamic ? 'Auto' : 'Static'}</span></td>
      <td class="r">{#if rm}<button class="btn small" aria-label="Remove route {rm[1]} via {rm[2]}" onclick={() => review(`Remove route ${rm[1]} via ${rm[2]}`, [`/ip/route/remove [find comment="${r.comment}"]`], { kind: 'remove-static-route', dst: rm[1], gateway: rm[2] })}>Remove</button>{/if}</td></tr>{/each}</tbody></table>
  <div class="add"><input type="text" bind:value={rt.dst} placeholder="10.0.0.0/8" /><input type="text" bind:value={rt.gw} placeholder="Gateway" />
    <button class="btn primary" disabled={!rt.dst || !rt.gw} onclick={() => review('Static route', [`/ip/route/add dst-address=${rt.dst} gateway=${rt.gw} comment=tik:route:${rt.dst}:${rt.gw}`], { kind: 'static-route', dst: rt.dst, gateway: rt.gw })}><Icon name="plus" size={14} /> Add</button></div>
</Section>

<Section title="Local DNS records" desc="Names for devices on your network." ros="/ip/dns/static/print">
  <table><thead><tr><th>Name</th><th>Type</th><th>Answer</th><th></th></tr></thead>
    <tbody>{#each dnsStatic as d}{@const dn = dnsOf(d)}<tr class="nohover"><td class="mono">{d.name}</td><td>{d.type ?? 'A'}</td><td class="mono">{answerOf(d)}{#if String(d['match-subdomain']) === 'true'} <span class="muted small">(and names under it)</span>{/if}</td>
      <td class="r">{#if polOf(d)}{@const pm = polOf(d)!}<button class="btn small" aria-label="Remove {pm[1]} record {pm[2]}" onclick={() => review(`Remove DNS ${pm[1]} ${pm[2]}`, [`/ip/dns/static/remove [find comment="${d.comment}"]`], { kind: 'remove-dns-policy', comment: d.comment })}>Remove</button>{/if}{#if dn}<button class="btn small" aria-label="Remove DNS record {dn[1]}" onclick={() => review(`Remove DNS record ${dn[1]}`, [`/ip/dns/static/remove [find comment="${d.comment}"]`], { kind: 'remove-dns-record', name: dn[1] })}>Remove</button>{/if}</td></tr>{/each}</tbody></table>
  <div class="add"><input type="text" bind:value={dns.name} placeholder="nas.lan" aria-label="Host name" /><input type="text" bind:value={dns.ip} placeholder="10.0.0.50" aria-label="IPv4 address" />
    <button class="btn primary" disabled={!dns.name || !dns.ip} onclick={() => review(`DNS ${dns.name}`, [`/ip/dns/static/add name=${dns.name} address=${dns.ip} comment=tik:dns:${dns.name}`], { kind: 'dns-record', name: dns.name, address: dns.ip })}><Icon name="plus" size={14} /> Add</button></div>
  {#if !dnsAnswers}<p class="note small warnbox">The router doesn't answer DNS for your devices (remote requests are off), so these records only apply to the router itself. Turn it on in <a href="#/settings/internet">Settings → Internet</a>, and keep port 53 closed on the WAN.</p>{/if}
  <h4 class="small">Other records and forwarding</h4>
  <p class="muted small">CNAME aliases, mail (MX), text (TXT) and service (SRV) records, or send every question for a domain to another DNS server (for example a work VPN's).</p>
  <div class="add">
    <span class="lf small"><label for="dnsp-1">Type</label><select id="dnsp-1" bind:value={pol.type}>{#each Object.keys(POLICY) as t}<option value={t}>{t === 'FWD' ? 'Forward domain' : t}</option>{/each}</select></span>
    <span class="lf small"><label for="dnsp-2">{pol.type === 'FWD' ? 'Domain' : 'Name'}</label><input id="dnsp-2" type="text" bind:value={pol.name} placeholder={pol.type === 'SRV' ? '_http._tcp.home.lan' : pol.type === 'FWD' ? 'corp.example' : 'files.lan'} /></span>
    <span class="lf small"><label for="dnsp-3">{POLICY[pol.type][0]}</label><input id="dnsp-3" type="text" bind:value={pol.value} placeholder={POLICY[pol.type][1]} /></span>
    {#if pol.type === 'SRV'}<span class="lf small"><label for="dnsp-4">Port</label><input id="dnsp-4" type="text" inputmode="numeric" bind:value={pol.port} placeholder="5060" size="6" /></span>{/if}
    {#if pol.type === 'SRV' || pol.type === 'MX'}<span class="lf small"><label for="dnsp-5">{pol.type === 'MX' ? 'Preference' : 'Priority'}</label><input id="dnsp-5" type="text" inputmode="numeric" bind:value={pol.priority} placeholder={pol.type === 'MX' ? '10' : '0'} size="6" /></span>{/if}
    <label class="small cb"><input type="checkbox" bind:checked={pol.subdomains} /> Names under it too</label>
    <button class="btn primary" disabled={!pol.name.trim() || !pol.value.trim() || !!polErr} onclick={addPolicy}><Icon name="plus" size={14} /> Add</button>
  </div>
  {#if polErr && (pol.port || pol.priority)}<p class="small warn" aria-live="polite">{polErr}</p>{/if}
  {#if pol.type === 'FWD'}<p class="muted small">The server you forward to decides where those names point. Use it only for a domain of a network you trust, such as a work VPN.</p>{/if}
</Section>

<Section title="UPnP" desc="Lets games and consoles open ports themselves. Convenient, but any device can use it." ros="/ip/upnp/print">
  <Field label="Enabled"><Toggle bind:checked={upnp.on} label="UPnP" /></Field>
  <div class="r"><button class="btn primary" onclick={() => review('UPnP', upnp.on ? ['/ip/upnp/set enabled=yes', '/ip/upnp/interfaces/add interface=ether1 type=external', '/ip/upnp/interfaces/add interface=bridge type=internal'] : ['/ip/upnp/set enabled=no'], { kind: 'set-upnp', enabled: upnp.on })}>Review & apply</button></div>
</Section>

<Section title="Policy-based routes" desc="Send traffic from one device or subnet through another routing table, e.g. a VPN tunnel's." ros="/routing/rule/print; /routing/table/print">
  <table><thead><tr><th>Source</th><th>Destination</th><th>Action</th><th>Table</th><th></th></tr></thead>
    <tbody>{#each rules as r}<tr class="nohover"><td class="mono">{r['src-address'] ?? 'any'}</td><td class="mono">{r['dst-address'] ?? 'any'}</td><td>{r.action}</td><td>{r.table ?? ''}</td>
      <td class="r">{#if String(r.comment ?? '').startsWith('tik:pbr:')}<button class="btn small" onclick={() => review(`Remove policy route ${r['src-address']}`, [`/routing/rule/remove [find comment="${r.comment}"]`], { kind: 'remove-policy-route', comment: r.comment })}>Remove</button>{:else}<span class="muted small">{r.comment ?? ''}</span>{/if}</td></tr>
    {:else}<tr class="nohover"><td colspan="5" class="muted">No routing rules.</td></tr>{/each}</tbody></table>
  {#if tables.length}
    <div class="add"><select bind:value={pbr.src} aria-label="Source"><option value="">Device…</option>{#each clients.filter((c) => c.ip && c.ip !== '—') as c}<option value={c.ip}>{c.name} ({c.ip})</option>{/each}</select>
      <input type="text" bind:value={pbr.src} placeholder="or subnet 10.0.0.0/24" aria-label="Source subnet" />
      <select bind:value={pbr.table} aria-label="Routing table">{#each tables as t}<option>{t}</option>{/each}</select>
      <button class="btn primary" disabled={!pbr.src || !pbr.table} onclick={() => review(`Route ${pbr.src} via ${pbr.table}`, [`/routing/rule/add src-address=${pbr.src} action=lookup table=${pbr.table}`], { kind: 'policy-route', src: pbr.src, table: pbr.table })}><Icon name="plus" size={14} /> Add</button></div>
  {:else}<div class="muted small">No routing tables besides main. A VPN client creates one; add others in RouterOS.</div>{/if}
</Section>

<Section title="Dynamic routing" desc="OSPF and BGP are shown read-only; configure them in RouterOS." ros="/routing/ospf/instance/print; /routing/ospf/neighbor/print; /routing/bgp/session/print">
  {#if !ospf.length && !bgp.length}<div class="muted small">No OSPF or BGP instances.</div>{/if}
  {#if ospf.length}
    <table><thead><tr><th>OSPF instance</th><th>Version</th><th>Router ID</th><th>Neighbours</th></tr></thead>
      <tbody>{#each ospf as o}<tr class="nohover"><td><b>{o.name}</b>{#if o.disabled} <span class="pill">Disabled</span>{/if}</td><td>v{o.version ?? 2}</td><td class="mono">{o['router-id'] ?? ''}</td>
        <td class="mono small">{ospfN.filter((n) => n.instance === o.name).map((n) => `${n.address} ${n.state ?? ''}`).join(', ') || 'none'}</td></tr>{/each}</tbody></table>
  {/if}
  {#if bgp.length}
    <table><thead><tr><th>BGP session</th><th>Remote</th><th>AS</th><th>State</th><th class="r">Prefixes</th></tr></thead>
      <tbody>{#each bgp as b}<tr class="nohover"><td><b>{b.name}</b></td><td class="mono">{b['remote.address'] ?? ''}</td><td>{b['remote.as'] ?? ''}</td><td><span class="pill" class:ok={b.established}>{b.established ? `Up ${b.uptime ?? ''}` : 'Down'}</span></td><td class="r">{b['prefix-count'] ?? ''}</td></tr>{/each}</tbody></table>
  {/if}
</Section>

<style>
  .fixnote { gap: 6px; margin: 8px 0 0; }
  .add { display: flex; gap: 6px; flex-wrap: wrap; margin-top: 10px; align-items: end; }
  .lf { display: grid; gap: 2px; color: var(--muted); }
  .cb { align-self: center; }
  .warn { color: var(--warn); margin-bottom: 8px; }
  .r { text-align: right; margin-top: 10px; }
  .small { font-size: 12px; }
  .btn.small { padding: 3px 9px; }
  .off { opacity: 0.6; }
  .warnbox { padding: 8px 10px; border-radius: 8px; background: color-mix(in srgb, var(--warn) 14%, transparent); color: var(--warn); margin: 8px 0; }
</style>
