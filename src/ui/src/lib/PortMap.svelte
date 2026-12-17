<script lang="ts">
  // The router's port side in context (compared with UniFi's device port view): DeviceFace plus a port strip
  // coloured by link speed, VLAN or PoE, a legend and a detail panel. Pages pass `highlight` to point at the
  // ports that matter there (a client's port, the WAN) and `onpick` to take over what a pick does.
  // Comments, identities and client names come from other devices: rendered as Svelte text only, never {@html}.
  import { raw, hw, clients, bps, bytes } from './data'
  import { displayName } from './live.svelte'
  import { faceOf } from './hardware'
  import { colourOf, facePorts, portInfo, portLabel, poeOn, shortSpeed, vlanColour, vlansShown, type ColourBy, type PortInfo } from './portmap'
  import DeviceFace from './DeviceFace.svelte'
  import { untrack } from 'svelte'

  let {
    highlight = [],
    colour = 'link',
    choose = false,
    mini = false,
    still = false,
    selected = null,
    caption = '',
    onpick,
  }: {
    highlight?: string[] // port names to point at
    colour?: ColourBy // what the colours mean
    choose?: boolean // let the user switch link / VLAN / PoE
    mini?: boolean // compact, for drawers and cards
    still?: boolean // no buttons and no panel (inside a link, e.g. a Topology node)
    selected?: string | null // the port a page has open (shown pressed)
    caption?: string // what the highlight means, for the legend ("This client's port")
    onpick?: (name: string) => void // a page's own action; without it a pick opens the detail panel
  } = $props()

  const ports: PortInfo[] = portInfo(raw)
  const hasPoe = ports.some((p) => p.poe)
  const hasVlan = ports.some((p) => p.bridge)
  let by = $state<ColourBy>(untrack(() => colour)) // the page's starting view; the user's choice wins after that
  let open = $state<string | null>(null)
  const current = $derived(selected ?? open)
  const detail = $derived(onpick ? null : ports.find((p) => p.name === open) ?? null)

  function pick(name: string) {
    if (still) return
    if (onpick) onpick(name)
    else open = open === name ? null : name
  }
  // DeviceFace's per-port props (ports, onpick) land with its model catalogue; spread so this compiles either way
  const face: any = $derived({
    ...faceOf(hw),
    ports: facePorts(ports, by, [...highlight, ...(current ? [current] : [])]),
    ...(still ? {} : { onpick: pick }),
  })
  const clientOf = (mac: string) => clients.find((c) => c.mac === mac)
  const vlans = $derived(vlansShown(ports))
  const sub = (p: PortInfo) =>
    by === 'vlan' ? (p.bridge ? `VLAN ${p.pvid}` : p.wan ? 'WAN' : '—')
    : by === 'poe' ? (p.poe ? (poeOn(p) ? `${p.poe.watts ?? '?'} W` : 'off') : '—')
    : p.state === 'up' ? shortSpeed(p.speed) ?? 'up' : p.state === 'disabled' ? 'off' : '—'
  const poeText = (p: PortInfo) => p.poe ? `${(p.poe.status ?? p.poe.mode).replace(/-/g, ' ')}${poeOn(p) && p.poe.watts != null ? ` · ${p.poe.watts} W` : ''}` : ''
</script>

<div class="pm" class:mini>
  <div class="face"><DeviceFace {...face} /></div>

  {#if choose && !still && (hasVlan || hasPoe)}
    <div class="seg" role="radiogroup" aria-label="Colour ports by">
      {#each [['link', 'Link'], ['vlan', 'VLAN'], ...(hasPoe ? [['poe', 'PoE']] : [])] as [id, label]}
        <button role="radio" aria-checked={by === id} class:on={by === id} onclick={() => (by = id as ColourBy)}>{label}</button>
      {/each}
    </div>
  {/if}

  <ul class="strip" aria-label="Ports of {hw.board ?? 'the router'}">
    {#each ports as p (p.name)}
      {@const hi = highlight.includes(p.name)}
      <li>
        {#if still}
          <span class="port" class:hi title={portLabel(p, hi)}>
            <span class="sw {p.state}" style="--c:{colourOf(p, by)}"></span>
            <span class="n">{p.index + 1}</span>
          </span>
        {:else}
          <button class="port" class:hi aria-pressed={current === p.name} aria-label={portLabel(p, hi)} onclick={() => pick(p.name)}>
            <span class="sw {p.state}" style="--c:{colourOf(p, by)}">{#if p.wan}<b>W</b>{/if}</span>
            <span class="n">{p.index + 1}</span>
            {#if !mini}<span class="s">{sub(p)}</span>{/if}
            {#if by === 'vlan' && p.tagged.length}
              <span class="tags" aria-hidden="true">{#each p.tagged.slice(0, 4) as v}<i style="background:{vlanColour(v)}"></i>{/each}{#if p.tagged.length > 4}<em>+{p.tagged.length - 4}</em>{/if}</span>
            {/if}
          </button>
        {/if}
      </li>
    {/each}
  </ul>

  {#if !still}
    <div class="legend tiny muted">
      {#if by === 'vlan'}
        {#each vlans.slice(0, mini ? 6 : 12) as v}<span><i class="key" class:tag={v.tagged} style="--c:{v.colour}"></i>VLAN {v.id}{v.tagged ? ' (tagged)' : ''}</span>{/each}
        {#if ports.some((p) => p.wan)}<span><i class="key" style="--c:var(--accent)"></i>WAN</span>{/if}
        {#if !vlans.length}<span>No bridge VLANs</span>{/if}
      {:else if by === 'poe'}
        <span><i class="key" style="--c:var(--warn)"></i>Powering a device</span><span><i class="key" style="--c:#8a8f98"></i>PoE off / idle</span><span><i class="key" style="--c:var(--line)"></i>No PoE</span>
      {:else}
        <span><i class="key" style="--c:var(--ok)"></i>1 Gbps</span><span><i class="key" style="--c:var(--accent)"></i>Multi-gig</span><span><i class="key" style="--c:var(--warn)"></i>10/100 Mbps</span><span><i class="key" style="--c:#8a8f98"></i>No link</span><span><i class="key off"></i>Disabled</span>
      {/if}
      {#if highlight.length}<span><i class="key ring"></i>{caption || 'Highlighted'}</span>{/if}
    </div>
  {/if}

  {#if detail}
    {@const p = detail}
    <section class="detail" aria-label="Port {p.index + 1} details" aria-live="polite">
      <header class="row">
        <b>Port {p.index + 1} · {p.name}</b>{#if p.defaultName !== p.name}<span class="muted small">({p.defaultName})</span>{/if}
        <button class="btn ghost small close" aria-label="Close port details" onclick={() => (open = null)}>✕</button>
      </header>
      {#if p.comment}<p class="small muted cmt">{p.comment}</p>{/if}
      <dl>
        <dt>Link</dt><dd>{p.state === 'disabled' ? 'Disabled' : p.state === 'up' ? `Up${p.speed ? ` · ${p.speed}${p.duplex ? ` ${p.duplex} duplex` : ''}` : ''}` : 'No link'}</dd>
        <dt>Role</dt><dd>{p.wan ? 'Internet (WAN)' : p.bridge ? `LAN (${p.bridge})` : 'Not in a bridge'}</dd>
        {#if p.bridge}
          <dt>Native VLAN</dt><dd>{p.pvid}{p.frameTypes ? ` · ${p.frameTypes.replace(/-/g, ' ')}` : ''}</dd>
          <dt>Tagged</dt><dd>{p.tagged.length ? p.tagged.join(', ') : 'None'}</dd>
        {/if}
        {#if p.poe}<dt>PoE out</dt><dd>{poeText(p)}</dd>{/if}
        {#if p.rxBps != null}<dt>Now</dt><dd class="mono">↓ {bps(p.wan ? p.rxBps : p.txBps ?? 0)} / ↑ {bps(p.wan ? p.txBps ?? 0 : p.rxBps)}</dd>{/if}
        {#if p.rxBytes != null}<dt>Total</dt><dd class="mono">↓ {bytes(p.wan ? p.rxBytes : p.txBytes ?? 0)} / ↑ {bytes(p.wan ? p.txBytes ?? 0 : p.rxBytes)}</dd>{/if}
        {#if p.neighbors.length}<dt>Device</dt><dd>{p.neighbors.join(', ')}</dd>{/if}
        <dt>Connected</dt>
        <dd>
          {#if p.macs.length}
            {#each p.macs.slice(0, 12) as mac}{@const c = clientOf(mac)}{#if c}<a class="chip" href="#/clients/{mac}">{displayName(c)}</a>{:else}<span class="chip mono">{mac}</span>{/if}{/each}
            {#if p.macs.length > 12}<span class="muted small">+{p.macs.length - 12} more</span>{/if}
          {:else}<span class="muted">{p.wan ? 'Upstream router' : 'Nothing learned'}</span>{/if}
        </dd>
      </dl>
      <a class="small" href="#/ports">Open in Ports</a>
    </section>
  {/if}
</div>

<style>
  .pm { display: grid; gap: 8px; }
  .face { max-width: min(100%, 620px); }
  .mini .face { max-width: 360px; }
  .seg { display: inline-flex; justify-self: start; border: 1px solid var(--line); border-radius: var(--radius-sm); overflow: hidden; }
  .seg button { padding: 3px 10px; background: none; border: 0; color: var(--muted); cursor: pointer; font-size: 12px; }
  .seg button.on { background: var(--panel2); color: var(--text); font-weight: 600; }
  .strip { list-style: none; margin: 0; padding: 0; display: flex; flex-wrap: wrap; gap: 6px; }
  .mini .strip { gap: 4px; }
  .port { display: grid; justify-items: center; gap: 2px; min-width: 34px; padding: 4px 3px; border-radius: 8px; border: 1px solid transparent; background: none; color: var(--text); cursor: pointer; font: inherit; }
  span.port { cursor: default; min-width: 0; padding: 1px; }
  .port:hover { background: var(--panel2); }
  .port[aria-pressed='true'] { border-color: var(--accent); background: var(--panel2); }
  .port:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }
  .sw { width: 24px; height: 18px; border-radius: 3px 3px 6px 6px; background: var(--c); border: 1px solid #0003; display: grid; place-items: center; }
  .mini .sw { width: 18px; height: 14px; }
  span.port .sw { width: 12px; height: 9px; }
  .sw.down { background: color-mix(in srgb, var(--c) 35%, transparent); border-color: var(--muted); }
  .sw.disabled { background: none; border: 1.5px dashed var(--muted); }
  .sw b { font-size: 9px; color: #fff; text-shadow: 0 0 2px #000; }
  .hi .sw { box-shadow: 0 0 0 2px var(--panel), 0 0 0 4px var(--accent); }
  .n { font-size: 11px; font-weight: 600; }
  span.port .n { display: none; }
  .s { font-size: 10.5px; color: var(--muted); }
  .tags { display: flex; gap: 2px; align-items: center; }
  .tags i { width: 6px; height: 6px; border-radius: 50%; display: block; }
  .tags em { font-size: 9px; font-style: normal; color: var(--muted); }
  .legend { display: flex; flex-wrap: wrap; gap: 4px 12px; }
  .legend span { display: inline-flex; align-items: center; gap: 5px; }
  .key { width: 10px; height: 10px; border-radius: 2px; background: var(--c); display: inline-block; }
  .key.tag { background: none; border: 2px solid var(--c); }
  .key.off { background: none; border: 1.5px dashed var(--muted); }
  .key.ring { background: none; box-shadow: 0 0 0 2px var(--accent); }
  .detail { border: 1px solid var(--line); border-radius: var(--radius-sm); padding: 10px 12px; background: var(--panel); }
  .detail header { gap: 8px; }
  .close { margin-left: auto; }
  .cmt { margin: 4px 0 0; overflow-wrap: anywhere; }
  dl { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 4px 12px; margin: 8px 0; font-size: 12.5px; }
  dt { color: var(--muted); }
  dd { margin: 0; overflow-wrap: anywhere; }
  .chip { display: inline-block; margin: 0 4px 4px 0; padding: 1px 8px; border-radius: 99px; background: var(--panel2); font-size: 12px; }
</style>
