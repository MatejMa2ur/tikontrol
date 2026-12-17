<script lang="ts" module>
  /** Per-port state a page can pass in, keyed by default-name (ether1, sfp-sfpplus1, qsfp28-1-1) or current name. */
  export type PortState = {
    state?: 'up' | 'down' | 'disabled'; speed?: string; poe?: boolean; vlan?: string; wan?: boolean
    // optional, for PortMap: the plug fill of the chosen view ('none' = no fill), a ring around the port, and the
    // full text alternative that replaces the built-in one
    colour?: string; highlight?: boolean; selected?: boolean; text?: string
  }
</script>

<script lang="ts">
  // Our own flat drawing of a device's port side (not a vendor image, no logos or product text): case colour, rack
  // ears, ports in panel order (two-row blocks, SFP cages, QSFP), PoE marks, USB/SD/console from the catalogue in
  // devices.ts. Without props it draws this router with its live link state; unknown models get a generic box.
  import { hw, ports as livePorts, raw } from './data'
  import { faceOf } from './hardware'
  import { portsOf, type Ether, type Slot } from './devices'
  import { PLUG, NEUTRAL, speedClass } from './portmap'

  let { onselect, onpick, ports: given, model, ethernet, label }: {
    onselect?: (port: string) => void // called with the interface's current name (kept for older pages)
    onpick?: (name: string) => void // called with the port's default-name
    ports?: Record<string, PortState>
    model?: string // draw another device (its /system/routerboard model); default: this router
    ethernet?: Ether[] // that device's /interface/ethernet rows (name, default-name)
    label?: string // accessible name of the drawing
  } = $props()

  const own = $derived(!model || model === hw.model)
  const eth = $derived<Ether[]>(ethernet ?? (own ? raw.ethernet ?? [] : []))
  const f = $derived(faceOf({ model: model ?? hw.model, board: own ? hw.board : undefined, ports: own ? hw.ports : eth.length }))
  const slots = $derived(portsOf(f, eth))
  const interactive = $derived(!!(onselect || onpick))

  const rate = (n?: string) => (n ? (raw.etherMon ?? []).find((m: any) => m.name === n)?.rate : undefined)
  const ifaceOf = $derived(new Map(eth.filter((e) => e?.name).map((e) => [e['default-name'] || e.name!, e.name!])))
  function laneState(lane: string): PortState | undefined {
    const iface = ifaceOf.get(lane)
    const g = given?.[lane] ?? (iface ? given?.[iface] : undefined)
    if (g || !own || !iface) return g
    const e = (raw.ethernet ?? []).find((x: any) => x.name === iface)
    const p = livePorts.find((x) => x.name === iface)
    if (!e || !p) return undefined // not in the live data: unknown, not down
    return { state: e.disabled ? 'disabled' : p.up ? 'up' : 'down', speed: rate(iface), wan: p.wan }
  }
  // A QSFP slot carries up to four breakout lanes: up if any lane is up, disabled only if every known lane is
  function stateOf(s: Slot): PortState | undefined {
    const all = s.lanes.map(laneState).filter((x): x is PortState => !!x)
    if (all.length <= 1) return all[0]
    const up = all.find((x) => x.state === 'up')
    return {
      ...(up ?? all[0]),
      state: up ? 'up' : all.every((x) => x.state === 'disabled') ? 'disabled' : 'down',
      poe: all.some((x) => x.poe), wan: all.some((x) => x.wan), highlight: all.some((x) => x.highlight), selected: all.some((x) => x.selected),
    }
  }
  // plug colour by link speed (CHR's virtual NICs report no rate). Fixed colours, not theme ones: each keeps 3:1
  // against the dark socket in both themes (tests/portmap.test.ts). A page's view colour wins (PortMap: VLAN, PoE);
  // 'none' there = nothing to show, drawn neutral.
  const THEMED: Record<string, string> = { 'var(--ok)': PLUG.gig, 'var(--warn)': PLUG.slow, 'var(--accent)': PLUG.multi }
  const plug = (st?: PortState) =>
    st?.colour ? (st.colour === 'none' ? NEUTRAL : THEMED[st.colour] ?? st.colour) : PLUG[speedClass(st?.speed) ?? 'gig']
  const KIND = { ether: '', sfp: 'SFP', 'sfp+': 'SFP+', sfp28: 'SFP28', 'qsfp+': 'QSFP+', qsfp28: 'QSFP28', combo: 'combo RJ45/SFP' }
  const POE = { in: 'PoE in', out: 'PoE out', io: 'PoE in/out' }
  function aria(s: Slot, st?: PortState) {
    if (st?.text) return st.text
    const link = !st?.state ? 'state unknown' : st.state === 'disabled' ? 'disabled' : st.state === 'up' ? `link up${st.speed ? `, ${st.speed}` : ''}` : 'no link'
    return [
      `Port ${s.label} (${s.iface ?? s.name})${KIND[s.kind] ? ` ${KIND[s.kind]}` : ''}: ${link}`,
      st?.wan && 'internet (WAN)', s.poe && POE[s.poe], st?.poe && 'powering a device', st?.vlan && `VLAN colour ${st.vlan}`,
    ].filter(Boolean).join(', ')
  }
  const pick = (s: Slot) => { onselect?.(s.iface ?? s.name); onpick?.(s.name) }
  const key = (e: KeyboardEvent, s: Slot) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick(s) } }

  // ---- geometry ----
  const rack = $derived(f.form === 'rack' || f.form === 'rack10')
  const EAR = 18
  const board = $derived(f.form === 'board' || f.form === 'card')
  const body = $derived(board ? '#3d6b55' : f.body)
  const dark = $derived(board || f.dark)
  // printed text, ≥ 4.5:1 on its case: #eef0f2 on PCB green 5.4:1, #d5d8dc on black 9.7:1 and red 5.1:1,
  // #3f4246 on silver, #5f6267 on white
  const ink = $derived(board ? '#eef0f2' : dark ? '#d5d8dc' : f.body === '#c9ccd1' ? '#3f4246' : '#5f6267')
  const two = $derived(slots.some((s) => s.row === 1))
  const H = $derived(two ? 88 : 66)
  const TOP = $derived(two ? [28, 52] : [19, 19]) // jack top per row
  const LABEL = $derived(two ? [24, 79] : [48, 48]) // label baseline per row
  const MID = $derived(two ? 46 : 29) // centre line for the aux parts
  const W_SLOT = { ether: 26, sfp: 28, 'sfp+': 28, sfp28: 28, 'qsfp+': 40, qsfp28: 40, combo: 56 }
  const STEP = { ether: 30, sfp: 32, 'sfp+': 32, sfp28: 32, 'qsfp+': 46, qsfp28: 46, combo: 62 }

  type Part = { kind: string; x: number; w: number }
  const layout = $derived.by(() => {
    const parts: Part[] = []
    let x = (rack ? EAR : 0) + 16
    const kinds = [
      ...f.power.filter((p) => p !== 'psu' && p !== '2psu').flatMap((p) => (p === 'dc2' ? ['dc', 'dc'] : [p])),
      'reset', ...f.usb, ...(f.sd ? ['sd'] : []), ...(f.sim ? ['sim'] : []), ...(f.console ? [f.consoleKind === 'db9' ? 'db9' : 'con'] : []), ...(f.lcd ? ['lcd'] : []),
    ]
    const WIDTH: Record<string, number> = { dc: 14, terminal: 18, usbc: 16, usbm: 14, reset: 10, A: 20, C: 16, micro: 14, sd: 16, sim: 18, con: 26, db9: 30, lcd: 40 }
    for (const kind of kinds) { parts.push({ kind, x, w: WIDTH[kind] }); x += WIDTH[kind] + 11 }
    const xs = new Map<Slot, number>()
    let gx = x + 6, group = -1, cols = 0
    for (const s of slots) {
      if (s.group !== group) { if (group >= 0) gx += cols + 12; group = s.group; cols = 0 }
      const px = gx + s.col * STEP[s.kind]
      xs.set(s, px)
      cols = Math.max(cols, s.col * STEP[s.kind] + W_SLOT[s.kind])
    }
    gx += cols
    const W = gx + 34 + (rack ? EAR : 0)
    return { parts, xs, W }
  })
  const W = $derived(layout.W)
  const bodyX = $derived(rack ? EAR : 2)
  const bodyW = $derived(W - 2 * bodyX)
</script>

<!-- capped at 2.4 px per unit, so a one-port AP isn't drawn as large as a 48-port switch -->
<!-- an interactive drawing keeps ≥ 1.1 px per unit (port targets ≥ 24 px) and scrolls sideways on dense units;
     PortMap's text strip below lists the same ports -->
<div class="scroll" class:fit={!interactive}>
<svg class="face" class:dark viewBox="0 0 {W} {H}" style="max-width: {Math.round(W * 2.4)}px{interactive ? `; min-width: ${Math.round(W * 1.1)}px` : ''}" role={interactive ? 'group' : 'img'}
  aria-label={label ?? `${(own ? hw.board : undefined) ?? f.name ?? model ?? 'Router'}, port side${f.known ? '' : ' (generic drawing)'}`}>
  <!-- snippets are declared inside <svg> so their elements get the SVG namespace -->
  {#snippet rj45(px: number, t: number, flip: boolean, st: PortState | undefined)}
    {@const up = st?.state === 'up'}
    <!-- socket: dark opening with the clip notch (bottom row of a two-row block is mounted upside down) -->
    <path class="jack" d={flip ? `M${px} ${t + 3}h8v-3h10v3h8v14h-26z` : `M${px} ${t}h26v14h-8v3h-10v-3h-8z`} fill="#1f2124" />
    <rect x={px + 2} y={flip ? t + 13 : t + 1.5} width="5" height="2.5" rx="0.5" fill={up ? PLUG.gig : '#4a4d52'} />
    <rect x={px + 19} y={flip ? t + 13 : t + 1.5} width="5" height="2.5" rx="0.5" fill="#4a4d52" />
    {#if up}
      <!-- plugged in: the plug's boot fills the opening -->
      <g fill={plug(st)}>
        <rect x={px + 2} y={flip ? t + 4 : t + 5} width="22" height="8" rx="2" />
        <rect x={px + 9} y={flip ? t + 0.5 : t + 12.5} width="8" height="4" rx="1" opacity="0.85" />
      </g>
    {/if}
  {/snippet}
  {#snippet cage(px: number, t: number, w: number, st: PortState | undefined)}
    <!-- SFP/QSFP cage: metal frame, dark opening; a fitted module shows its coloured pull tab -->
    <rect class="jack" x={px} y={t + 2} width={w} height="13" rx="1" fill="#8c9096" stroke="#55595e" stroke-width="0.6" />
    <rect x={px + 2} y={t + 4} width={w - 4} height="9" rx="0.5" fill="#1f2124" />
    {#if st?.state === 'up'}
      <rect x={px + 3} y={t + 5} width={w - 6} height="7" rx="0.5" fill="#b9bcc1" />
      <rect x={px + w / 2 - 5} y={t + 12} width="10" height="4" rx="1" fill={plug(st)} />
    {/if}
  {/snippet}
  {#snippet bolt(x: number, y: number, kind: string, on: boolean)}
    <!-- PoE mark: outlined = takes power, filled = gives power -->
    <path d="M{x + 2} {y - 6}l-2 3.5h2l-1 3.5 3-4.5h-2l1.2-2.5z" fill={kind === 'in' ? 'none' : on ? 'var(--accent)' : ink} stroke={on ? 'var(--accent)' : ink} stroke-width="0.6" />
  {/snippet}
  {#snippet slot(s: Slot, titled: boolean)}
    {@const st = stateOf(s)}
    {@const px = layout.xs.get(s) ?? 0}
    {@const t = TOP[s.row]}
    {@const w = W_SLOT[s.kind]}
    {#if titled}<title>{aria(s, st)}</title>{/if}
    <rect class="ring" fill="transparent" class:lit={st?.highlight} class:sel={st?.selected} x={px - 3} y={t - 3} width={w + 6} height="23" rx="3" />
    <g opacity={st?.state === 'disabled' ? 0.45 : 1}>
      {#if s.kind === 'ether'}{@render rj45(px, t, s.row === 1, st)}
      {:else if s.kind === 'combo'}{@render rj45(px, t, s.row === 1, st)}{@render cage(px + 28, t, 28, st)}
      {:else}{@render cage(px, t, w, st)}{/if}
    </g>
    {#if st?.state === 'disabled'}<line x1={px} y1={t + 16} x2={px + w} y2={t} stroke={ink} stroke-width="1.2" />{/if}
    {#if st?.vlan}<rect x={px} y={s.row === 1 ? t - 4 : t + 18} width={w} height="2.5" rx="1" fill={st.vlan} />{/if}
    <!-- printed on the case, so always the case's ink colour (the theme accent can't promise contrast on it) -->
    <text x={px + w / 2} y={LABEL[s.row]} fill={ink} font-weight={st?.wan ? 700 : 500}>{s.label}{st?.wan ? ' WAN' : ''}</text>
    {#if s.poe}{@render bolt(px + w / 2 + (st?.wan ? 15 : 9), LABEL[s.row], s.poe, !!st?.poe)}{/if}
  {/snippet}

  {#if rack}
    <!-- 19"/10" rack ears with their screw slots -->
    {#each [2, W - EAR - 2] as ex}
      <rect x={ex} y="6" width={EAR} height={H - 10} rx="2" fill={body} stroke="var(--line)" />
      <rect x={ex + EAR / 2 - 3} y="14" width="6" height="9" rx="3" fill="#00000040" />
      <rect x={ex + EAR / 2 - 3} y={H - 21} width="6" height="9" rx="3" fill="#00000040" />
    {/each}
  {/if}
  <rect x={bodyX} y="6" width={bodyW} height={H - 10} rx={rack || board ? 3 : f.form === 'outdoor' ? 8 : 12} fill={body} stroke="var(--line)" />
  <!-- shading along the bottom edge, kept below the lowest row of labels -->
  <rect x={bodyX + 6} y={two ? H - 7 : H - 11} width={bodyW - 12} height={two ? 2 : 4} rx="1" fill={dark ? '#ffffff12' : '#0000000d'} />

  {#each layout.parts as p}
    {@const m = MID}
    {#if p.kind === 'dc'}<circle cx={p.x + 7} cy={m} r="7" class="hole" fill="#2a2c30" /><circle cx={p.x + 7} cy={m} r="2" fill="#8a8d92" /><text x={p.x + 7} y={m + 19} fill={ink}>DC</text>
    {:else if p.kind === 'terminal'}<rect x={p.x} y={m - 6} width="18" height="12" rx="1.5" fill="#2f8f4e" /><circle cx={p.x + 5} cy={m} r="2.2" fill="#c9ccd1" /><circle cx={p.x + 13} cy={m} r="2.2" fill="#c9ccd1" /><text x={p.x + 9} y={m + 19} fill={ink}>DC</text>
    {:else if p.kind === 'usbc'}<rect x={p.x + 1} y={m - 3} width="14" height="6" rx="3" class="hole" fill="#2a2c30" /><text x={p.x + 8} y={m + 19} fill={ink}>PWR</text>
    {:else if p.kind === 'usbm'}<path d="M{p.x + 1} {m - 3}h12l-2 6h-8z" class="hole" fill="#2a2c30" /><text x={p.x + 7} y={m + 19} fill={ink}>PWR</text>
    {:else if p.kind === 'reset'}<circle cx={p.x + 5} cy={m} r="2" class="hole" fill="#2a2c30" /><text x={p.x + 5} y={m + 19} fill={ink}>RES</text>
    {:else if p.kind === 'A'}<rect x={p.x} y={m - 5} width="20" height="10" rx="1.5" class="hole" fill="#2a2c30" /><rect x={p.x + 3} y={m - 3} width="14" height="3" fill="#3d7bd9" /><text x={p.x + 10} y={m + 19} fill={ink}>USB</text>
    {:else if p.kind === 'C'}<rect x={p.x + 1} y={m - 3} width="14" height="6" rx="3" class="hole" fill="#2a2c30" /><text x={p.x + 8} y={m + 19} fill={ink}>USB-C</text>
    {:else if p.kind === 'micro'}<path d="M{p.x + 1} {m - 3}h12l-2 6h-8z" class="hole" fill="#2a2c30" /><text x={p.x + 7} y={m + 19} fill={ink}>USB</text>
    {:else if p.kind === 'sd'}<rect x={p.x} y={m - 1.5} width="16" height="3" rx="1" class="hole" fill="#2a2c30" /><text x={p.x + 8} y={m + 19} fill={ink}>SD</text>
    {:else if p.kind === 'sim'}<rect x={p.x} y={m - 2} width="18" height="4" rx="1" class="hole" fill="#2a2c30" /><text x={p.x + 9} y={m + 19} fill={ink}>SIM</text>
    {:else if p.kind === 'con'}<path class="hole" d="M{p.x} {m - 8}h26v14h-8v3h-10v-3h-8z" fill="#2c4766" /><text x={p.x + 13} y={m + 19} fill={ink}>CON</text>
    {:else if p.kind === 'db9'}<path class="hole" d="M{p.x} {m - 6}h30l-3 12h-24z" fill="#2a2c30" /><text x={p.x + 15} y={m + 19} fill={ink}>RS232</text>
    {:else if p.kind === 'lcd'}<rect class="hole" x={p.x} y={m - 11} width="40" height="22" rx="2" fill="#1b1d20" /><rect x={p.x + 3} y={m - 8} width="34" height="16" rx="1" fill="#2c3a44" />{/if}
  {/each}

  {#each slots as s (`${s.name}@${s.iface ?? ''}`)}
    {#if interactive && s.iface}
      <g class="port" role="button" tabindex="0" data-port={s.name} aria-label={aria(s, stateOf(s))} aria-current={stateOf(s)?.selected ? 'true' : undefined} onclick={() => pick(s)} onkeydown={(e) => key(e, s)}>{@render slot(s, false)}</g>
    {:else if interactive}
      <!-- a slot the router lists no interface for (an unfitted lane, a port the model has but this unit lacks) -->
      <g class="port" role="button" aria-disabled="true" aria-label="Port {s.label}: no interface on this router">{@render slot(s, false)}</g>
    {:else}
      <g class="port">{@render slot(s, true)}</g>
    {/if}
  {/each}
  <circle cx={W - (rack ? EAR : 0) - 20} cy={MID} r="2.5" fill="var(--ok)" /><text x={W - (rack ? EAR : 0) - 20} y={MID + 19} fill={ink}>PWR</text>
</svg>
</div>

<style>
  .scroll { overflow-x: auto; max-width: 100%; }
  .scroll.fit { overflow: visible; }
  .face { width: 100%; height: auto; display: block; }
  text { font: 500 6.5px system-ui, sans-serif; text-anchor: middle; }
  /* on a black or PCB-green case, outline the dark sockets so they stay visible */
  .dark :is(.jack, .hole) { stroke: #80848a; stroke-width: 0.8; }
  .port { outline: none; }
  .port[role='button']:not([aria-disabled]) { cursor: pointer; }
  .port[aria-disabled='true'] { cursor: default; }
  /* focus ring: accent line over a light halo, so it stays visible on white, silver and black cases in both themes */
  .ring { fill: none; stroke: transparent; stroke-width: 2; }
  .port[role='button']:not([aria-disabled]):hover .ring { stroke: var(--accent); stroke-width: 1.5; }
  .ring.lit { stroke: var(--accent); stroke-width: 1.5; stroke-dasharray: 3 2; }
  .ring.sel { stroke: var(--accent); stroke-width: 2.5; stroke-dasharray: none; }
  .port:focus-visible .ring { stroke: var(--accent); stroke-width: 2.5; filter: drop-shadow(0 0 1px #fff) drop-shadow(0 0 1px #000); }
</style>
