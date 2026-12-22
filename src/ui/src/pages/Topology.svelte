<script lang="ts">
  // Whole-network map: Internet → upstream router → this router → ports / Wi-Fi → clients → VMs.
  // Built from bridge hosts (which port a MAC sits on), the Wi-Fi registration table and DHCP leases.
  import { clients, internet, router, raw, signalQuality, bps, isBackend, type Client } from '../lib/data'
  import { live, displayName, prefs } from '../lib/live.svelte'
  import Icon from '../lib/Icon.svelte'
  import PortMap from '../lib/PortMap.svelte'
  import Ros from '../lib/Ros.svelte'
  import { groupByNeighbor, type Downstream } from '../lib/topology'
  import { api, ApiError } from '../lib/backend'
  import { cleanAdopted, describe, type Adopted, type AdoptedDevice } from '../lib/adopted'
  import DeviceFace from '../lib/DeviceFace.svelte'
  import Twin from './Twin.svelte'
  import { changePoints, cleanSnaps, diffLinks, linksNow, portOf, type Link, type Snap } from '../lib/topohistory'

  type N = { id: string; label: string; sub?: string; icon: string; kind: 'net' | 'dev' | 'client'; link?: string; wireless?: boolean; level?: string; href?: string; children: N[]; x?: number; y?: number; face?: AdoptedDevice }
  const mon: any[] = raw.etherMon ?? []
  const speed = (port?: string) => mon.find((m) => m.name === port)?.rate

  const clientNode = (c: Client): N => ({
    id: c.mac, label: displayName(c), sub: c.ip, icon: c.kind, kind: 'client', href: `#/clients/${c.mac}`, wireless: !c.wired,
    link: c.wired ? c.port?.startsWith('veth') ? 'Container' : `Port ${c.port?.replace('ether', '') ?? '?'}${speed(c.port) ? ` · ${speed(c.port)}` : ''}` : `${c.band} · ${c.signal} dBm`,
    level: c.wired ? undefined : signalQuality(c.signal).level, children: [],
  })
  // A QEMU/KVM guest on the same port as a server is drawn under that server (VM on a host).
  const wired = clients.filter((c) => c.wired && c.online)
  const hosts = wired.filter((c) => c.kind === 'server')
  const vmOf = (c: Client) => (c.kind === 'vm' ? hosts.find((h) => h.port === c.port) : undefined)
  const withVms = (list: Client[]) => list.filter((c) => !vmOf(c)).map((c) => {
    const n = clientNode(c)
    n.children = wired.filter((v) => vmOf(v) === c).map((v) => ({ ...clientNode(v), link: 'Virtual machine' }))
    return n
  })
  // switches and APs heard over MNDP/LLDP sit between this router and the clients on their port
  // Adopted switches and APs (src/server/src/adopted.rs) are drawn as themselves, with their own port drawing,
  // and the clients they see sit on their ports instead of behind the gateway's port towards them
  function build(a: Adopted) {
  const at = new Map(a.clients.map((c) => [c.mac, c]))
  const grouped = groupByNeighbor(clients.filter((c) => c.online && !at.has(c.mac)), raw.neighbors ?? [])
  const onDevice = (d: AdoptedDevice): N[] => [
    ...clients.filter((c) => c.online && at.get(c.mac)?.device === d.id).map((c) => ({ ...clientNode(c), link: `Port ${at.get(c.mac)!.port.replace('ether', '')}` })),
    ...a.clients.filter((c) => c.device === d.id && !clients.some((x) => x.mac === c.mac)).map((c): N => ({ id: c.mac, label: c.name ?? c.mac, sub: c.ip ?? undefined, icon: 'unknown', kind: 'client', link: `Port ${c.port.replace('ether', '')}`, children: [] })),
  ]
  const adoptedNode = (d: AdoptedDevice, link?: string): N => ({
    id: `ad:${d.id}`, label: d.name, sub: [describe(d), 'adopted · read only'].filter(Boolean).join(' · '), icon: 'devices', kind: 'dev', link, face: d.model ? d : undefined, children: onDevice(d),
  })
  const devNode = (d: Downstream<Client>): N => {
    const link = `Port ${d.port.replace('ether', '')}${speed(d.port) ? ` · ${speed(d.port)}` : ''}`
    const mine = a.devices.find((x) => x.gatewayMac && `nb:${x.gatewayMac}` === d.id)
    if (mine) {
      const n = adoptedNode(mine, link)
      n.children = [...d.devices.map(devNode), ...n.children, ...withVms(d.clients).map((c) => ({ ...c, link: undefined }))]
      return n
    }
    // the bridge only knows the router's port, which is the switch's uplink: no port label for clients behind it
    return { id: d.id, label: d.label, sub: [d.board, d.sub].filter(Boolean).join(' · '), icon: 'devices', kind: 'dev', href: d.href, link, children: [...d.devices.map(devNode), ...withVms(d.clients).map((n) => ({ ...n, link: undefined }))] }
  }
  // adopted devices this router doesn't hear directly (behind another switch, or discovery off) hang off it unlabelled
  const unheard = a.devices.filter((d) => !d.gatewayMac || !grouped.devices.some((g) => g.id === `nb:${d.gatewayMac}` || g.devices.some((x) => x.id === `nb:${d.gatewayMac}`))).map((d) => adoptedNode(d, d.gatewayPort ? `Port ${d.gatewayPort.replace('ether', '')}` : 'Adopted'))
  // A switch/AP (internet.behind): the neighbour at the default gateway is upstream, so it goes above this
  // router, and what sits behind it (the rest of the network) is not drawn here.
  const up = internet.behind ? grouped.devices.find((d) => d.sub === internet.behind) : undefined
  const neighborNodes = [...grouped.devices.filter((d) => d !== up).map(devNode), ...unheard]
  const topWired = withVms(grouped.direct.filter((c) => c.wired))
  const wireless = grouped.direct.filter((c) => !c.wired).sort((a, b) => (a.band ?? '').localeCompare(b.band ?? '')).map(clientNode)
  // Wi-Fi is a different medium: its clients hang off one Wi-Fi node, set apart from the wired side
  const wifiHub: N[] = wireless.length ? [{ id: 'wifi', label: 'Wi-Fi', sub: `${wireless.length} client${wireless.length === 1 ? '' : 's'}`, icon: 'wifi', kind: 'net', wireless: true, link: 'Wireless', children: wireless }] : []

  const self: N = {
    id: 'gw', label: router.identity, sub: [router.board, internet.gatewayIp].filter(Boolean).join(' · '), icon: 'devices', kind: 'dev', href: '#/device/router', children: [...neighborNodes, ...topWired, ...wifiHub],
  }
  const tree: N = internet.behind ? {
    id: 'internet', label: 'Internet', icon: 'globe', kind: 'net', children: [{
      id: up?.id ?? 'upstream', label: up?.label ?? 'Upstream router', sub: [up?.board, internet.behind].filter(Boolean).join(' · '), icon: 'devices', kind: 'dev', href: up?.href,
      children: [{ ...self, link: up ? `Uplink · Port ${up.port.replace('ether', '')}${speed(up.port) ? ` · ${speed(up.port)}` : ''}` : 'Uplink' }],
    }],
  } : {
    id: 'internet', label: 'Internet', sub: internet.publicIp, icon: 'globe', kind: 'net', children: [{
      id: 'upstream', label: internet.doubleNat ? 'Upstream router' : 'Modem', sub: internet.gateway, icon: 'devices', kind: 'dev', link: `WAN · Port ${internet.wanPort}${speed(internet.wanIf) ? ` · ${speed(internet.wanIf)}` : ''}`, children: [{
        id: 'gw', label: router.identity, sub: [router.board, internet.gatewayIp].filter(Boolean).join(' · '), icon: 'devices', kind: 'dev', href: '#/device/router', link: speed(internet.wanIf), children: [...neighborNodes, ...topWired, ...wifiHub],
      }],
    }],
  }

  // tidy-ish tree layout: leaves get equal slots, parents centre over their children
  const W = 132, H = 150
  let slot = 0
  function place(n: N, depth: number) {
    if (n.id === 'wifi' && slot) slot += 0.75 // a gap between the wired side and Wi-Fi
    n.y = depth * H + 40
    if (!n.children.length) n.x = slot++ * W + W / 2
    else { n.children.forEach((c) => place(c, depth + 1)); n.x = (n.children[0].x! + n.children.at(-1)!.x!) / 2 }
  }
  place(tree, 0)
  const all: N[] = []
  const walk = (n: N) => { all.push(n); n.children.forEach(walk) }
  walk(tree)
  const width = slot * W, height = Math.max(...all.map((n) => n.y!)) + 110
  const edges = all.flatMap((p) => p.children.map((c) => ({ p, c })))
  return { tree, all, width, height, edges }
  }
  let adopted = $state<Adopted>({ devices: [], clients: [] })
  if (isBackend) api('/sites/adopted').then((r) => (adopted = cleanAdopted(r))).catch(() => {})
  const map = $derived(build(adopted))

  // Map: the logical tree down to clients · Rack: the digital twin of the physical side (pages/Twin.svelte)
  let view = $state<'map' | 'rack'>(location.hash.endsWith('/rack') ? 'rack' : 'map')
  const setView = (v: 'map' | 'rack') => { view = v; history.replaceState(null, '', v === 'rack' ? '#/topology/rack' : '#/topology') }
  let q = $state('')
  let zoom = $state(1)
  let hover = $state<string | null>(null)
  const match = (n: N) => !q || `${n.label} ${n.sub ?? ''} ${n.id}`.toLowerCase().includes(q.toLowerCase())
  // Spotlight: highlight matches and their path up to the internet
  const lit = $derived.by(() => {
    if (!q && !hover) return null
    const set = new Set<string>()
    const up = (n: N, path: N[]): boolean => {
      const hit = (q ? match(n) : n.id === hover)
      let any = hit
      for (const c of n.children) if (up(c, [...path, n])) any = true
      if (any) { set.add(n.id); path.forEach((p) => set.add(p.id)) }
      // hovering a device also lights what sits behind it, instead of dimming its whole subtree
      if (hit && !q) { const down = (x: N) => { set.add(x.id); x.children.forEach(down) }; down(n) }
      return any
    }
    up(map.tree, [])
    return set
  })

  const wiredN = clients.filter((c) => c.online && c.wired).length
  const wifiN = clients.filter((c) => c.online && !c.wired).length
  const portsUp = mon.filter((m) => m.status === 'link-ok').length
  // ---- History ("time machine"): neighbour links the server recorded, picked by change point, compared with now ----
  let histOpen = $state(false)
  let hist = $state<{ state: 'idle' | 'loading' | 'ok' | 'error'; points: Snap[]; error: string }>({ state: 'idle', points: [], error: '' })
  let at = $state(0)
  function openHistory() {
    histOpen = !histOpen
    if (!histOpen || hist.state === 'loading' || hist.state === 'ok' || !isBackend) return
    hist.state = 'loading'
    api('/topology/history')
      .then((r) => { hist = { state: 'ok', points: changePoints(cleanSnaps(r)), error: '' }; at = Math.max(0, hist.points.length - 1) })
      .catch((e) => (hist = { state: 'error', points: [], error: e instanceof ApiError && e.status === 404 ? "This tikontrol server doesn't keep topology history yet." : `Couldn't load the history: ${(e as Error).message}` }))
  }
  const nowLinks = linksNow(raw.neighbors ?? [])
  const picked = $derived(hist.points[at])
  const diff = $derived(picked ? diffLinks(picked.links, nowLinks) : null)
  const when = (t: number) => new Date(t * 1000).toLocaleString()
  const gone = $derived(new Set(diff?.removed ?? []))
  const linkName = (l: Link) => prefs.aliases[l.mac.toUpperCase()] || l.identity || l.board || l.mac

  const listed = $derived(clients.filter((c) => c.online).filter((c) => !q || `${displayName(c)} ${c.ip} ${c.mac}`.toLowerCase().includes(q.toLowerCase())))
</script>

<div class="row between toolbar wrap">
  <h1>Topology</h1>
  <div class="seg" role="group" aria-label="Topology view"><button class:on={view === 'map'} aria-pressed={view === 'map'} onclick={() => setView('map')}>Map</button><button class:on={view === 'rack'} aria-pressed={view === 'rack'} onclick={() => setView('rack')}>Rack (digital twin)</button></div>
</div>
{#if view === 'rack'}<Twin />{:else}
<div class="topo">
  <div class="main">
    <div class="row between toolbar wrap">
      <div class="row wrap">
        <div class="stats row wrap small muted">
          <span><b>{2 + map.all.filter((n) => n.id.startsWith('nb:') || n.id.startsWith('ad:')).length}</b> network devices</span><span><b>{wiredN}</b> wired</span><span><b>{wifiN}</b> WiFi</span><span><b>{portsUp}</b>/{mon.length} ports up</span>
        </div>
        <input type="search" placeholder="Spotlight: name, IP, MAC…" bind:value={q} />
        <button class="btn" aria-expanded={histOpen} aria-controls="topo-history" onclick={openHistory}><Icon name="events" size={14} /> History</button>
        <div class="seg"><button onclick={() => (zoom = Math.max(0.5, zoom - 0.15))} aria-label="Zoom out">−</button><button onclick={() => (zoom = 1)}>{Math.round(zoom * 100)}%</button><button onclick={() => (zoom = Math.min(1.6, zoom + 0.15))} aria-label="Zoom in">+</button></div>
      </div>
    </div>

    {#if histOpen}
      <section class="card hist" id="topo-history" aria-label="Topology history">
        <div class="row between wrap"><h3>Network devices over time</h3><button class="btn ghost" onclick={() => (histOpen = false)} aria-label="Close history"><Icon name="close" size={14} /></button></div>
        {#if !isBackend}<p class="muted small">History comes from the tikontrol server, which records the neighbour links (MNDP/LLDP) while it runs. This preview has none.</p>
        {:else if hist.state === 'loading'}<p class="muted small" role="status">Loading…</p>
        {:else if hist.state === 'error'}<p class="err small" role="alert">{hist.error}</p>
        {:else if !hist.points.length}<p class="muted small">Nothing recorded yet: tikontrol stores the links while it runs, and lists a point each time a device appears, moves or disappears.</p>
        {:else}
          <div class="slider row wrap">
            <label for="topo-at" class="small">Change point</label>
            <input id="topo-at" type="range" min="0" max={hist.points.length - 1} step="1" bind:value={at} aria-valuetext={picked ? when(picked.t) : ''} disabled={hist.points.length < 2} />
            <button class="btn small" disabled={at <= 0} onclick={() => (at = Math.max(0, at - 1))}>Earlier</button>
            <button class="btn small" disabled={at >= hist.points.length - 1} onclick={() => (at = Math.min(hist.points.length - 1, at + 1))}>Later</button>
            <span class="small"><b>{picked ? when(picked.t) : ''}</b> <span class="muted">· {at + 1} of {hist.points.length} change points</span></span>
          </div>
          {#if picked && diff}
            <div class="hgrid">
              <div>
                <h4 class="small">Links then ({picked.links.length})</h4>
                {#if picked.links.length}
                  <table class="small"><thead><tr><th>Port</th><th>Device</th><th>Address</th><th>Now</th></tr></thead>
                    <tbody>{#each picked.links as l}<tr class="nohover"><td class="mono">{portOf(l.interface)}</td><td>{linkName(l)}{#if l.board && l.board !== linkName(l)} <span class="muted">{l.board}</span>{/if}</td><td class="mono">{l.address || '—'}</td><td>{#if gone.has(l)}<span class="pill bad">gone</span>{:else}<span class="pill ok">still there</span>{/if}</td></tr>{/each}</tbody></table>
                {:else}<p class="muted small">No network devices were heard then.</p>{/if}
              </div>
              <div>
                <h4 class="small">Since then</h4>
                {#if !diff.added.length && !diff.removed.length}<p class="muted small">Same devices on the same ports as now.</p>{/if}
                {#each diff.added as l}<div class="small chg"><span class="pill ok">added</span> {linkName(l)} <span class="muted">on {portOf(l.interface)}{l.address ? ` · ${l.address}` : ''}</span></div>{/each}
                {#each diff.removed as l}<div class="small chg"><span class="pill bad">removed</span> {linkName(l)} <span class="muted">was on {portOf(l.interface)}{l.address ? ` · ${l.address}` : ''}</span></div>{/each}
              </div>
            </div>
          {/if}
        {/if}
      </section>
    {/if}

    <div class="canvas card">
      <div class="stage" style="width:{map.width * zoom}px;height:{map.height * zoom}px">
        <div style="transform:scale({zoom});transform-origin:0 0;width:{map.width}px;height:{map.height}px;position:relative">
          <svg width={map.width} height={map.height}>
            {#each map.edges as { p, c }}
              {@const top = p.y! + (p.kind === 'client' ? 84 : 70)}
              {@const midY = (top + c.y! - 52) / 2}
              <path d="M{p.x} {top} V{midY} H{c.x} V{c.y! - 30}" class:wifi={c.wireless} class:dim={lit && !lit.has(c.id)} class:hot={lit?.has(c.id)} />
              {#if c.link}<text x={c.x! + 6} y={c.y! - 40} class:dim={lit && !lit.has(c.id)}>{c.link}</text>{/if}
            {/each}
          </svg>
          {#each map.all as n}
            <a class="node {n.kind}" href={n.href} style="left:{n.x}px;top:{n.y}px" class:dim={lit && !lit.has(n.id)} class:hit={q && match(n)}
              onmouseenter={() => (hover = n.id)} onmouseleave={() => (hover = null)} onclick={() => (hover = null)}>
              {#if n.id === 'gw'}<div class="ic gwface" aria-hidden="true"><PortMap mini still /></div>
              {:else if n.face}<div class="ic gwface" aria-hidden="true"><DeviceFace model={n.face.model ?? undefined} ethernet={n.face.ports} ports={Object.fromEntries(n.face.ports.map((p) => [p.name, { state: p.running ? 'up' : 'down' }]))} label="{n.face.name} ports" /></div>
              {:else}<span class="ic {n.level ?? ''}"><Icon name={n.icon} size={n.kind === 'client' ? 18 : 22} /></span>{/if}
              <b>{n.label}</b>
              {#if n.sub}<small>{n.sub}</small>{/if}
              {#if n.kind === 'client'}<small class="rate">↓ {bps(live.rate[n.id]?.rx ?? 0)}</small>{/if}
            </a>
          {/each}
        </div>
      </div>
    </div>
    <div class="legend row small muted"><span><i class="ln"></i> Wired</span><span><i class="ln wifi"></i> WiFi</span><span><span class="dot ok"></span> Good signal</span><span><span class="dot warn"></span> Fair</span><span><span class="dot bad"></span> Poor</span></div>
    <Ros cmd="/interface/bridge/host/print where !local; /interface/wireless/registration-table/print; /ip/neighbor/print; /interface/ethernet/monitor [find] once" />
  </div>

  <aside class="list card">
    <h3>All connected devices <span class="muted">{listed.length}</span></h3>
    {#each listed as c (c.mac)}
      {@const sq = signalQuality(c.signal)}
      <a class="item row" href="#/clients/{c.mac}" onmouseenter={() => (hover = c.mac)} onmouseleave={() => (hover = null)} onclick={() => (hover = null)}>
        <span class="icon-box"><Icon name={c.kind} size={15} /></span>
        <span class="grow"><b>{displayName(c)}</b><small class="muted">{c.ip} · {c.wired ? `Port ${c.port?.replace('ether', '')}` : c.band}</small></span>
        <span class="dot {c.wired ? 'ok' : sq.level}" title={sq.label}></span>
      </a>
    {/each}
  </aside>
</div>
{/if}

<style>
  .topo { display: grid; grid-template-columns: minmax(0, 1fr) 280px; gap: 14px; }
  .toolbar { margin-bottom: 12px; gap: 10px; }
  .stats { gap: 14px; }
  .stats b { color: var(--text); }
  input[type='search'] { width: 220px; }
  .seg button { min-width: 30px; }
  .canvas { overflow: auto; padding: 10px; background-image: radial-gradient(var(--line) 1px, transparent 1px); background-size: 18px 18px; min-height: 560px; }
  .stage { position: relative; margin: 0 auto; }
  svg { position: absolute; inset: 0; overflow: visible; }
  path { fill: none; stroke: var(--muted); stroke-width: 1.5; opacity: .7; }
  path.wifi { stroke-dasharray: 4 4; stroke: var(--down); }
  path.hot { stroke: var(--accent); opacity: 1; stroke-width: 2; }
  text { font: 10.5px var(--font); fill: var(--muted); text-anchor: start; }
  .dim { opacity: .18 !important; }
  .node { position: absolute; transform: translate(-50%, -30px); width: 122px; display: grid; justify-items: center; gap: 2px; text-align: center; color: var(--text); transition: opacity .15s; }
  .node b { font-size: 12px; max-width: 120px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .node small { font-size: 10.5px; color: var(--muted); }
  .node .rate { color: var(--down); }
  .ic { width: 60px; height: 60px; border-radius: 14px; display: grid; place-items: center; background: var(--panel); border: 1.5px solid var(--line); margin-bottom: 4px; }
  .ic.gwface { width: 150px; height: auto; min-height: 60px; padding: 4px 6px; display: block; }
  .client .ic { width: 46px; height: 46px; border-radius: 50%; }
  .dev .ic { border-color: var(--accent); color: var(--accent); }
  .net .ic { border-style: dashed; }
  .ic.ok { border-color: var(--ok); } .ic.warn { border-color: var(--warn); } .ic.bad { border-color: var(--bad); }
  .node:hover .ic, .hit .ic { box-shadow: 0 0 0 5px color-mix(in srgb, var(--accent) 25%, transparent); }
  .legend { flex-wrap: wrap; gap: 4px 16px; margin-top: 8px; }
  .hist { padding: 12px 14px; margin-bottom: 12px; }
  .hist h3 { margin: 0; font-size: 13px; }
  .hist h4 { margin: 10px 0 6px; }
  .slider { gap: 10px; margin: 8px 0; }
  .slider input[type='range'] { flex: 1 1 200px; accent-color: var(--accent-bg); }
  .hgrid { display: grid; grid-template-columns: minmax(0, 1.4fr) minmax(0, 1fr); gap: 18px; }
  .chg { padding: 3px 0; }
  .err { color: var(--bad); }
  @media (max-width: 800px) { .hgrid { grid-template-columns: minmax(0, 1fr); } }
  .ln { display: inline-block; width: 20px; border-top: 2px solid var(--muted); vertical-align: middle; }
  .ln.wifi { border-top: 2px dashed var(--down); }
  .list { padding: 12px; align-self: start; position: sticky; top: 62px; max-height: calc(100vh - 80px); overflow: auto; }
  h3 { margin: 2px 4px 10px; font-size: 13px; }
  .item { padding: 6px; border-radius: 8px; color: var(--text); }
  .item:hover { background: var(--panel2); }
  .grow { flex: 1; min-width: 0; display: grid; }
  .grow b { font-size: 12.5px; font-weight: 550; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .grow small { font-size: 11px; }
  @media (max-width: 1000px) { .topo { grid-template-columns: minmax(0, 1fr); } .list { position: static; max-height: none; } }
</style>
