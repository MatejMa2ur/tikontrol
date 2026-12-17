<script lang="ts">
  // Domain-based policy routes (server: intents/domainroute.rs). The router learns each domain's addresses from its
  // own DNS answers, so this only works for devices that use the router for DNS.
  import { raw } from '../../lib/data'
  import { review } from '../../lib/apply.svelte'
  import { domainRoutes, parseDomains, ROUTE_NAME } from '../../lib/domainroute'
  import Section from '../../lib/ui/Section.svelte'
  import Field from '../../lib/ui/Field.svelte'

  const routes = domainRoutes(raw)
  const wans: string[] = [...new Set<string>((raw.listMembers ?? []).filter((m: any) => m?.list === 'WAN' && String(m.disabled) !== 'true').map((m: any) => String(m.interface ?? '')).filter(Boolean))]
  const vpns: string[] = (raw.wireguard ?? []).filter((w: any) => w?.comment === `tik:vpnc:${w?.name}`).map((w: any) => String(w.name))
  // a WAN's gateway as its DHCP client reports it; PPPoE and LTE use the interface itself
  const gwOf = (ifn: string) => String((raw.wan ?? []).find((w: any) => w?.interface === ifn)?.gateway ?? (/^(pppoe|lte)/.test(ifn) ? ifn : ''))
  const dnsAnswers = String(raw.dnsCfg?.['allow-remote-requests']) === 'true'
  const guarded = (raw.nat ?? []).some((n: any) => n?.comment === 'tik:dnsguard')
  const pcc = (raw.mangle ?? []).some((m: any) => m?.comment === 'tik:pcc')
  let f = $state({ name: '', domains: '', via: 'wan', iface: wans[1] ?? wans[0] ?? '', gw: gwOf(wans[1] ?? wans[0] ?? ''), vpn: vpns[0] ?? '' })
  const parsed = $derived(parseDomains(f.domains))
  const why = $derived(!f.name ? '' : !ROUTE_NAME.test(f.name) ? 'Name: 1-20 letters, digits, - and _.' : typeof parsed === 'string' ? (f.domains ? parsed : '') : f.via === 'wan' && (!f.iface || !f.gw.trim()) ? 'Pick a WAN and its gateway.' : f.via === 'vpn' && !f.vpn ? 'Pick a VPN client.' : '')
  function add() {
    if (why || typeof parsed === 'string') return
    const c = `tik:droute:${f.name}`, t = `tik-droute-${f.name}`
    const intent = f.via === 'wan' ? { kind: 'domain-route', name: f.name, domains: parsed, via: 'wan', interface: f.iface, gateway: f.gw.trim() } : { kind: 'domain-route', name: f.name, domains: parsed, via: 'vpn', interface: f.vpn }
    review(`Send ${parsed.join(', ')} over ${f.via === 'wan' ? f.iface : f.vpn}`, [
      `/routing/table/add name=${t} fib comment=${c}`,
      `/ip/route/add dst-address=0.0.0.0/0 gateway=${f.via === 'wan' ? f.gw.trim() : f.vpn} routing-table=${t} comment=${c}`,
      ...parsed.map((d) => `/ip/dns/static/add name=${d} type=FWD match-subdomain=yes address-list=${t} comment=${c}`),
      `/ip/firewall/mangle/add chain=prerouting dst-address-list=${t} action=mark-connection new-connection-mark=${t} … comment=${c}`,
      `/ip/firewall/mangle/add chain=prerouting connection-mark=${t} action=mark-routing new-routing-mark=${t} comment=${c}`,
    ], intent)
  }
  const remove = (n: string) => review(`Stop the domain route ${n}`, [`/ip/firewall/mangle/remove [find comment="tik:droute:${n}"]`, `/ip/dns/static/remove [find comment="tik:droute:${n}"]`, `/ip/route/remove [find comment="tik:droute:${n}"]`, `/routing/table/remove [find comment="tik:droute:${n}"]`], { kind: 'remove-domain-route', name: n })
</script>

<Section title="Domain routes" desc="Send chosen websites over another WAN or through a VPN client, e.g. example.com and its subdomains. Everything else keeps the normal path." ros="/ip/dns/static/print where type=FWD; /ip/firewall/mangle/print; /routing/table/print">
  {#if routes.length}
    <table><thead><tr><th>Name</th><th>Domains</th><th>Goes out</th><th><span class="sr">Actions</span></th></tr></thead>
      <tbody>{#each routes as r}<tr class="nohover"><td><b>{r.name}</b></td><td class="mono small">{r.domains.join(', ') || '—'}</td><td class="mono small">{r.via || '—'}</td>
        <td class="r"><button class="btn small" aria-label="Remove domain route {r.name}" onclick={() => remove(r.name)}>Remove</button></td></tr>{/each}</tbody></table>
  {/if}
  {#if !dnsAnswers}<p class="note small" role="note">The router doesn't answer DNS for devices yet (Settings, Internet, DNS), so it can't see which addresses these names have. Turn that on first.</p>{/if}
  {#if pcc}<p class="note small" role="note">Weighted load balancing is on: it already picks a WAN for every connection, so domain routes are refused until it is off.</p>{/if}
  <p class="muted small">Only devices that use the router for DNS follow these routes. {guarded ? 'Stop DNS bypass is on, so devices on the LAN can\'t skip it.' : 'Turn on Stop DNS bypass (Settings, Security) so devices with their own DNS or DNS over HTTPS can\'t skip it.'}</p>
  <Field label="Name" help="Letters, digits, - and _"><input type="text" bind:value={f.name} maxlength="20" aria-label="Domain route name" /></Field>
  <Field label="Domains" help="Comma or space separated; subdomains are included"><textarea rows="2" bind:value={f.domains} placeholder="example.com, example.net" aria-label="Domains"></textarea></Field>
  <Field label="Send over">
    <select bind:value={f.via} aria-label="Send over"><option value="wan">A WAN</option><option value="vpn" disabled={!vpns.length}>A VPN client{vpns.length ? '' : ' (none yet)'}</option></select>
    {#if f.via === 'wan'}
      <select bind:value={f.iface} aria-label="WAN interface" onchange={() => (f.gw = gwOf(f.iface))}>{#each wans as w}<option>{w}</option>{/each}</select>
      <input type="text" bind:value={f.gw} placeholder="Gateway, e.g. 203.0.113.1" aria-label="WAN gateway" style="width:180px" />
    {:else}
      <select bind:value={f.vpn} aria-label="VPN client">{#each vpns as v}<option>{v}</option>{/each}</select>
    {/if}
  </Field>
  <div aria-live="polite">{#if why}<p class="muted small" role="alert">{why}</p>{/if}</div>
  <div class="r"><button class="btn primary" disabled={!!why || !f.name || typeof parsed === 'string'} onclick={add}>Review & apply</button></div>
</Section>

<style>
  .r { text-align: right; margin-top: 10px; }
  .note { border: 1px solid var(--line); border-radius: 8px; padding: 10px; line-height: 1.5; margin: 8px 0; }
  .small { font-size: 12px; }
  textarea { width: 100%; box-sizing: border-box; }
  .sr { position: absolute; left: 0; top: 0; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
</style>
