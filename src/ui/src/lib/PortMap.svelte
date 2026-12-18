<script lang="ts">
  // The router's port side in context (compared with UniFi's device port view): DeviceFace, coloured by link speed,
  // VLAN or PoE, is the clickable control; under it a text strip (no second set of buttons) gives every port's
  // label and badge, then a legend and a detail panel. Pages pass
  // `highlight` to point at the ports that matter there (a client's port, the WAN) and `onpick` to take over
  // what a pick does. Comments, identities and client names come from other devices: Svelte text only, never {@html}.
  import { raw, hw, clients, bps, bytes } from './data'
  import { displayName } from './live.svelte'
  import { badge, colourOf, facePorts, layout, NEUTRAL, PLUG, portInfo, poeOn, vlansShown, type ColourBy, type PortInfo } from './portmap'
  import DeviceFace from './DeviceFace.svelte'
  import { untrack } from 'svelte'

  let {
    highlight = [],
    wan = false,
    colour = 'link',
    choose = false,
    mini = false,
    still = false,
    selected = null,
    caption = '',
    onpick,
  }: {
    highlight?: string[] // port names to point at
    wan?: boolean // also point at the WAN port(s), however the WAN is built (PPPoE, VLAN, bond)
    colour?: ColourBy // the view to start with
    choose?: boolean // let the user switch link / VLAN / PoE
    mini?: boolean // compact, for drawers and cards
    still?: boolean // no buttons, legend or panel (inside a link, e.g. a Topology node)
    selected?: string | null // the port a page has open (shown pressed)
    caption?: string // what the highlight means, for the legend ("This client's port")
    onpick?: (name: string) => void // a page's own action; without it a pick opens the detail panel
  } = $props()

  // Not reactive on purpose: `raw` is a plain module variable, and when load() swaps in a new snapshot
  // App.svelte re-mounts the page ({#key version}), so this is computed again.
  const ports: PortInfo[] = portInfo(raw)
  const { ether, other, rows } = layout(ports)
  const hasPoe = ports.some((p) => p.poe)
  const hasVlan = ports.some((p) => p.bridge)
  const notEnforced = ports.some((p) => p.bridge && p.filtering === false)
  let by = $state<ColourBy>(untrack(() => colour)) // the page's starting view; the user's choice wins after that
  let open = $state<string | null>(null)
  const current = $derived(selected ?? open)
  const detail = $derived(onpick ? null : ports.find((p) => p.name === open) ?? null)
  const lit = $derived(new Set([...highlight, ...(wan ? ports.filter((p) => p.wan).map((p) => p.name) : [])]))

  let root = $state<HTMLElement>()
  // DeviceFace hands back the default-name; pages and the panel work with the interface's current name
  function pick(defaultName: string) {
    const name = ports.find((p) => p.defaultName === defaultName)?.name
    if (still || !name) return
    if (onpick) onpick(name)
    else open = open === name ? null : name
  }
  function close() {
    const d = ports.find((p) => p.name === open)?.defaultName
    open = null
    if (d) root?.querySelector<SVGElement>(`[data-port="${CSS.escape(d)}"]`)?.focus()
  }
  const faceState = $derived(facePorts(ports, by, [...lit], current))
  // Escape closes the panel (and only the panel: the drawer around it listens on window)
  $effect(() => {
    const el = root
    if (!el) return
    const key = (e: KeyboardEvent) => { if (e.key === 'Escape' && open) { e.stopPropagation(); close() } }
    el.addEventListener('keydown', key)
    return () => el.removeEventListener('keydown', key)
  })

  const clientOf = (mac: string) => clients.find((c) => c.mac === mac)
  const vlans = vlansShown(ports)
  const trunks = ports.filter((p) => p.tagged.length)
  const poeText = (p: PortInfo) => p.poe ? `${(p.poe.status ?? p.poe.mode).replace(/-/g, ' ')}${poeOn(p) && p.poe.watts != null ? ` · ${p.poe.watts} W` : ''}` : ''
</script>

<!-- the drawing always fits its box, so on dense units its ports get small: each strip item is also a full-size
     button for the same port (the equivalent control for WCAG 2.2 target size). In `still` mode it is text only. -->
{#snippet port(p: PortInfo)}
  {@const hi = lit.has(p.name)}
  {@const c = colourOf(p, by)}
  <li class="port" class:hi class:sel={current === p.name} class:sfp={p.sfp}>
    {#if still}
      <span class="sw {p.state}" class:none={c === 'none'} style="--c:{c === 'none' ? 'transparent' : c}"></span>
    {:else}
      <button class="pick" aria-pressed={current === p.name} aria-label="Port {p.label}, {badge(p, by)}" onclick={() => pick(p.defaultName)}>
        <span class="sw {p.state}" class:none={c === 'none'} style="--c:{c === 'none' ? 'transparent' : c}"></span>
        <span class="n">{p.label}</span>
        <span class="s">{badge(p, by)}</span>
        {#if p.bond && !mini}<span class="s">Bond {p.bond}</span>{/if}
      </button>
    {/if}
  </li>
{/snippet}

{#if ports.length}
<div class="pm" class:mini bind:this={root}>
  <div class="face"><DeviceFace model={hw.model} ethernet={raw.ethernet ?? []} label="{hw.board ?? 'Router'}, port side{still ? '' : ': pick a port for details'}" ports={faceState} onpick={still ? undefined : pick} /></div>

  {#if choose && !still && (hasVlan || hasPoe)}
    <div class="seg" role="group" aria-label="Colour ports by">
      {#each [['link', 'Link'], ...(hasVlan ? [['vlan', 'VLAN']] : []), ...(hasPoe ? [['poe', 'PoE']] : [])] as [id, label]}
        <button aria-pressed={by === id} class:on={by === id} onclick={() => (by = id as ColourBy)}>{label}</button>
      {/each}
    </div>
  {/if}

  <div class="strips" class:still aria-hidden={still ? 'true' : undefined}>
    {#if ether.length}<ul class="strip" class:two={rows === 2} aria-label="Ethernet ports">{#each ether as p (p.name)}{@render port(p)}{/each}</ul>{/if}
    {#if other.length}<ul class="strip" aria-label="SFP and other ports">{#each other as p (p.name)}{@render port(p)}{/each}</ul>{/if}
  </div>

  {#if !still}
    {#if by === 'vlan' && trunks.length}
      <p class="tiny tagline">Tagged: {trunks.map((p) => `Port ${p.label}: ${p.tagged.join(', ')}`).join(' · ')}</p>
    {/if}
    <div class="legend tiny muted">
      {#if by === 'vlan'}
        {#each vlans.slice(0, mini ? 6 : 12) as v}<span><i class="key" class:tag={v.tagged} style="--c:{v.colour}"></i>VLAN {v.id}{v.tagged ? ' (tagged only)' : ''}</span>{/each}
        {#if ports.some((p) => p.wan && !p.bridge)}<span><i class="key" style="--c:{PLUG.wan}"></i>WAN</span>{/if}
        {#if !vlans.length}<span>No bridge VLANs</span>{/if}
        {#if notEnforced}<span class="warn-text">VLAN filtering off (not enforced)</span>{/if}
      {:else if by === 'poe'}
        <span><i class="key" style="--c:{PLUG.poe}"></i>Powering a device</span><span><i class="key" style="--c:{NEUTRAL}"></i>PoE off or idle</span><span><i class="key none"></i>No PoE</span>
      {:else}
        <span class="lt">Link speed:</span><span><i class="key" style="--c:{PLUG.gig}"></i>1 Gbps</span><span><i class="key" style="--c:{PLUG.multi}"></i>2.5 Gbps and up</span><span><i class="key" style="--c:{PLUG.slow}"></i>10/100 Mbps</span><span><i class="key none"></i>No link</span><span><i class="key off"></i>Disabled</span>
      {/if}
      {#if lit.size}<span><i class="key ring"></i>{caption || 'Highlighted'}</span>{/if}
    </div>
  {/if}

  {#if detail}
    {@const p = detail}
    <section class="detail" aria-label="Port {p.label} details">
      <header class="row">
        <b>Port {p.label}{p.label !== p.name ? ` · ${p.name}` : ''}</b>{#if p.defaultName !== p.name && p.label !== p.defaultName}<span class="muted small">({p.defaultName})</span>{/if}
        <button class="btn ghost small close" aria-label="Close port details" onclick={close}>✕</button>
      </header>
      {#if p.comment}<p class="small muted cmt">{p.comment}</p>{/if}
      <dl>
        <dt>Link</dt><dd>{p.state === 'disabled' ? 'Disabled' : p.state === 'up' ? `Up${p.speed ? ` · ${p.speed}${p.duplex ? ` ${p.duplex} duplex` : ''}` : ''}` : 'No link'}</dd>
        <dt>Role</dt><dd>{p.wan ? 'Internet (WAN)' : p.bridge ? `LAN (${p.bridge})` : 'Not in a bridge'}</dd>
        {#if p.bond}<dt>Bond</dt><dd>Bond {p.bond}</dd>{/if}
        {#if p.bridge}
          <dt>Native VLAN</dt><dd>{p.pvid}{p.frameTypes ? ` · ${p.frameTypes.replace(/-/g, ' ')}` : ''}</dd>
          <dt>Tagged</dt><dd>{p.tagged.length ? p.tagged.join(', ') : 'None'}</dd>
          {#if p.filtering === false}<dt>VLANs</dt><dd class="warn-text">VLAN filtering off (not enforced): the bridge passes every VLAN on every port</dd>{/if}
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
{/if}

<style>
  .pm { display: grid; grid-template-columns: minmax(0, 1fr); gap: 8px; }
  .face { max-width: 100%; min-width: 0; } /* DeviceFace caps small units itself and scales dense ones to fit */
  .mini .face { max-width: 360px; }
  .seg { display: inline-flex; justify-self: start; border: 1px solid var(--line); border-radius: var(--radius-sm); overflow: hidden; }
  .seg button { padding: 3px 10px; background: none; border: 0; color: var(--muted); cursor: pointer; font-size: 12px; }
  .seg button.on { background: var(--panel2); color: var(--text); font-weight: 600; }
  .seg button:focus-visible { outline: 2px solid var(--accent); outline-offset: -2px; }
  .strips { display: flex; flex-wrap: wrap; gap: 6px 16px; align-items: start; }
  .strip { list-style: none; margin: 0; padding: 0; display: flex; flex-wrap: wrap; gap: 6px; }
  .strip.two { display: grid; grid-template-rows: repeat(2, auto); grid-auto-flow: column; }
  .mini .strip { gap: 4px; }
  .port { display: grid; justify-items: center; gap: 2px; min-width: 34px; padding: 4px 3px; border-radius: 8px; border: 1px solid transparent; color: var(--text); }
  .still .port { min-width: 0; padding: 1px; }
  .port:has(.pick) { padding: 0; }
  .pick { display: grid; justify-items: center; gap: 2px; min-width: 34px; min-height: 24px; padding: 4px 3px; background: none; border: 0; border-radius: 8px; color: inherit; font: inherit; cursor: pointer; }
  .pick:hover { background: var(--panel2); }
  .pick:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }
  .port.sel { border-color: var(--accent); background: var(--panel2); }
  .sw { width: 24px; height: 18px; border-radius: 3px 3px 6px 6px; background: var(--c); border: 1px solid var(--muted); }
  .sfp .sw { width: 28px; height: 12px; border-radius: 2px; }
  .mini .sw { width: 18px; height: 14px; }
  .still .sw { width: 12px; height: 9px; }
  .sw.none { background: none; }
  .sw.disabled { background: none; border: 1.5px dashed var(--muted); }
  .hi .sw { box-shadow: 0 0 0 2px var(--panel), 0 0 0 4px var(--accent); }
  .n { font-size: 11px; font-weight: 600; max-width: 84px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .s { font-size: 10.5px; color: var(--muted); white-space: nowrap; }
  .mini .s { font-size: 9.5px; }
  .tagline { margin: 0; color: var(--muted); overflow-wrap: anywhere; }
  .warn-text { color: var(--warn); }
  .legend { display: flex; flex-wrap: wrap; gap: 4px 12px; }
  .legend span { display: inline-flex; align-items: center; gap: 5px; }
  .key { width: 10px; height: 10px; border-radius: 2px; background: var(--c); border: 1px solid var(--muted); display: inline-block; box-sizing: border-box; }
  .key.tag { background: none; border: 2px solid var(--c); }
  .key.none { background: none; }
  .key.off { background: none; border: 1.5px dashed var(--muted); }
  .key.ring { background: none; border: 1.5px dashed var(--accent); }
  .detail { border: 1px solid var(--line); border-radius: var(--radius-sm); padding: 10px 12px; background: var(--panel); }
  .detail header { gap: 8px; }
  .close { margin-left: auto; }
  .cmt { margin: 4px 0 0; overflow-wrap: anywhere; }
  dl { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 4px 12px; margin: 8px 0; font-size: 12.5px; }
  dt { color: var(--muted); }
  dd { margin: 0; overflow-wrap: anywhere; }
  .chip { display: inline-block; margin: 0 4px 4px 0; padding: 1px 8px; border-radius: 99px; background: var(--panel2); font-size: 12px; }
</style>
