<script lang="ts">
  // Digital twin (Topology → Rack): the network's physical side as a rack. Units come from this router, the MikroTik
  // devices it hears over MNDP/LLDP and appliances placed by hand (lib/twin.ts). Click a unit or a cable for its health;
  // Blast radius shows what fails with it. Layout only: nothing here writes to a router. Names from neighbours and the
  // user are untrusted and only ever rendered as text.
  import { clients, ports, raw, router, internet, bytes, isBackend, dur, parseUptime } from '../lib/data'
  import { live, prefs, displayName } from '../lib/live.svelte'
  import { api } from '../lib/backend'
  import { groupByNeighbor } from '../lib/topology'
  import { drops24h, type PortEv } from '../lib/porthistory'
  import { APPLIANCE_KINDS, applianceProblem, blastRadius, buildTwin, groupUnits, macOf, type Appliance, type Cable, type Unit } from '../lib/twin'
  import Icon from '../lib/Icon.svelte'
  import Modal from '../lib/ui/Modal.svelte'
  import Field from '../lib/ui/Field.svelte'
  import Toggle from '../lib/ui/Toggle.svelte'

  const list = (v: unknown): any[] => (Array.isArray(v) ? v : [])
  const mon = list(raw.etherMon)
  const rateOf = (p: string) => mon.find((m) => m?.name === p)?.rate as string | undefined
  const statsOf = (p: string) => list(raw.etherStats).find((s) => s?.name === p) ?? {}
  const poeMon = list(raw.poeMon).filter((x) => x && typeof x.name === 'string')
  const health = list(raw.health)
  const sensor = (want: (n: string) => boolean) => { const v = Number(health.find((h) => want(String(h?.name)))?.value); return Number.isFinite(v) ? v : undefined }
  const neighbors = list(raw.neighbors)

  const twin = $derived(buildTwin({
    router: router, ports, wanIf: internet.wanIf, behind: internet.behind, neighbors,
    rates: Object.fromEntries(mon.map((m) => [m.name, m.rate ?? undefined])),
    appliances: prefs.twin.appliances, order: prefs.twin.order,
  }))

  // clients each unit serves directly: neighbours get the ones behind their port, appliances on a port with no
  // neighbour take that port's wired clients, the router keeps the rest (its own ports and Wi-Fi)
  const clientsOn = $derived.by(() => {
    const g = groupByNeighbor(clients.filter((c) => c.online), neighbors.filter((n) => macOf(n))) // same MAC rule as the drawing
    const out: Record<string, number> = {}
    for (const d of g.devices) out[d.id] = d.clients.length
    let direct = g.direct
    for (const a of prefs.twin.appliances) {
      if (a.on !== 'router' || !a.port) continue
      const here = direct.filter((c) => c.wired && c.port === a.port)
      out[`ap:${a.id}`] = here.length
      direct = direct.filter((c) => !here.includes(c))
    }
    out.router = direct.length
    return out
  })

  // link drops per port from the server's events (lib/porthistory.ts)
  let pev = $state<PortEv[]>([])
  if (isBackend) api<any[]>('/events').then((l) => (pev = list(l).filter((e) => e && typeof e.port === 'string' && Number.isFinite(+e.t)).map((e) => ({ t: +e.t, text: String(e.text ?? ''), port: e.port })))).catch(() => {})
  const drops = $derived(drops24h(pev, Math.floor(Date.now() / 1000)))

  let grouped = $state(true)
  let blast = $state(false)
  let sel = $state<{ unit: string } | { cable: string } | null>(null)

  // ---- geometry: one SVG, units stacked in a rack, ports in rows, cables through a cable manager on the right ----
  // 19-inch or 10-inch rack (shared pref): a 10-inch rack is drawn about half as wide, so ports wrap sooner
  const narrow = $derived(prefs.twin.width === '10')
  const setWidth = (w: '10' | '19') => (prefs.twin = { ...prefs.twin, width: w })
  const RAIL = 26, X0 = RAIL + 6, STEP = 22, UH = 44, HEAD = 22
  const W = $derived(narrow ? 500 : 820)
  const X1 = $derived(W - 60)
  const LABEL = $derived(narrow ? 150 : 210)
  const PER_ROW = $derived(Math.floor((X1 - X0 - LABEL - 16) / STEP))
  type Placed = { unit: Unit; y: number; h: number; heading?: string }
  const placed = $derived.by(() => {
    const out: Placed[] = []
    let y = 10
    const put = (u: Unit) => {
      const rows = Math.max(1, Math.ceil(u.ports.length / PER_ROW))
      const h = Math.max(u.u * UH, rows * 20 + 16)
      out.push({ unit: u, y, h }); y += h + 4
    }
    if (grouped) for (const g of groupUnits(twin.units)) { out.push({ unit: g.units[0], y, h: 0, heading: g.label }); y += HEAD; g.units.forEach(put) }
    else twin.units.forEach(put)
    return { rows: out.filter((p) => !p.heading), heads: out.filter((p) => p.heading), height: y + 10 }
  })
  const rowOf = (id: string) => placed.rows.find((p) => p.unit.id === id)
  const portXY = (id: string, port?: string): [number, number] | null => {
    const r = rowOf(id)
    if (!r) return null
    const i = port ? r.unit.ports.findIndex((p) => p.name === port) : -1
    if (i < 0) return [X1 - 6, r.y + r.h / 2] // nothing reports the port: the cable meets the unit's edge
    return [X0 + LABEL + 8 + (i % PER_ROW) * STEP + 8, r.y + 10 + Math.floor(i / PER_ROW) * 20 + 7]
  }
  // the cable manager widens with the number of cables, so each keeps a lane of its own (up to 24, then they share)
  const lanes = $derived(Math.min(24, Math.max(8, twin.cables.length)))
  const laneW = $derived(Math.max(2.5, 40 / lanes))
  // each cable gets its own lane in the cable manager; only that lane takes clicks, so the units stay clickable
  const cablePath = (c: Cable, k: number) => {
    const a = portXY(c.a.unit, c.a.port), b = portXY(c.b.unit, c.b.port)
    if (!a || !b) return null
    const gx = X1 + 8 + (k % lanes) * laneW
    return { d: `M${a[0]} ${a[1]} v9 H${gx} V${b[1] + 9} H${b[0]} V${b[1]}`, lane: `M${gx} ${a[1] + 9} V${b[1] + 9}` }
  }
  const slow = (c: Cable) => /^(10|100)Mbps/.test(c.speed ?? '')
  // drops are counted per port of this router: only a cable with this router at one end has them
  const routerPort = (c: Cable) => (c.a.unit === 'router' ? c.a.port : c.b.unit === 'router' ? c.b.port : undefined)
  const dropsOf = (c: Cable) => { const p = routerPort(c); return p && Object.hasOwn(drops, p) ? drops[p] : 0 }
  const cableState = (c: Cable) => (c.up === false ? 'down' : c.up === undefined ? 'unknown' : slow(c) || dropsOf(c) ? 'warn' : 'ok')
  const linkText = (c: Cable) => (c.up === undefined ? 'not visible to tikontrol' : c.up ? 'up' : 'down')

  // ---- health per unit ----
  const memPct = $derived(live.mem ?? Math.round((1 - router.memFree / router.memTotal) * 100))
  const unitState = (u: Unit): 'ok' | 'warn' | 'down' | 'unknown' => {
    if (u.id === 'router') return live.cpu > 85 || memPct > 90 ? 'warn' : 'ok'
    const c = twin.cables.find((x) => x.b.unit === u.id || x.a.unit === u.id && x.b.unit === 'router')
    return !c || c.up === undefined ? 'unknown' : c.up ? 'ok' : 'down'
  }
  const poeWatts = poeMon.reduce((s, m) => s + (Number(m['poe-out-power']) || 0), 0)
  const poeOn = poeMon.filter((m) => m['poe-out-status'] === 'powered-on').length

  const result = $derived(sel ? blastRadius(twin, sel, clientsOn) : null)
  const hit = $derived(new Set(blast && result ? result.units : []))
  const selUnit = $derived.by(() => { const s = sel; return s && 'unit' in s ? twin.units.find((u) => u.id === s.unit) : undefined })
  const selCable = $derived.by(() => { const s = sel; return s && 'cable' in s ? twin.cables.find((c) => c.id === s.cable) : undefined })
  // 10-inch gear tops out around 10-12 front ports; RM models and the CCR/CRS 24+ port lines are 19-inch
  const fits10 = (u: Unit) => u.ports.length <= 12 && !/(RM|^CCR|^CRS3[0-9]{2}-(2[4-9]|4[0-9]))/i.test(u.model ?? '')
  const clip = (t: string, n: number) => ([...t].length > n ? `${[...t].slice(0, n - 1).join('')}…` : t)
  const nameOf = (id: string) => twin.units.find((u) => u.id === id)?.name ?? id
  const nbRow = (u: Unit) => neighbors.find((n) => String(n['mac-address'] ?? '').toUpperCase() === u.mac)
  const pick = (s: typeof sel) => (sel = sel && JSON.stringify(sel) === JSON.stringify(s) ? null : s)
  const keyed = (e: KeyboardEvent, s: typeof sel) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick(s) } }

  // ---- rack order and appliances (shared prefs; the server checks them again, api.rs twin_ok) ----
  function move(id: string, by: number) {
    const ids = twin.units.map((u) => u.id)
    const i = ids.indexOf(id), j = i + by
    if (i < 0 || j < 0 || j >= ids.length) return
    ;[ids[i], ids[j]] = [ids[j], ids[i]]
    prefs.twin = { ...prefs.twin, order: ids.slice(0, 128) } // the server keeps at most 128; the rest fall back to their role
    grouped = false // a hand-made order only shows without grouping
  }
  let edit = $state<(Appliance & { isNew: boolean }) | null>(null)
  const freeId = () => { let n = 1; while (prefs.twin.appliances.some((a) => a.id === `a${n}`)) n++; return `a${n}` }
  const hosts = $derived(twin.units.filter((u) => u.id === 'router' || u.id.startsWith('nb:')))
  const editProblem = $derived(edit ? applianceProblem(edit, prefs.twin.appliances.filter((a) => a.id !== edit!.id).map((a) => a.id)) : undefined)
  function saveEdit() {
    if (!edit || editProblem) return
    const { isNew, ...a } = edit
    const rest = prefs.twin.appliances.filter((x) => x.id !== a.id)
    prefs.twin = { ...prefs.twin, appliances: [...rest, { ...a, u: +a.u, ports: +a.ports }] }
    sel = { unit: `ap:${a.id}` }
    edit = null
  }
  function removeAppliance(id: string) {
    prefs.twin = { ...prefs.twin, order: prefs.twin.order.filter((o) => o !== `ap:${id}`), appliances: prefs.twin.appliances.filter((a) => a.id !== id) }
    sel = null
  }
  const KIND_LABEL: Record<string, string> = { modem: 'Modem / ISP box', switch: 'Unmanaged switch', patch: 'Patch panel', nas: 'NAS / storage', server: 'Server', ups: 'UPS', pdu: 'Power strip / PDU', other: 'Other' }
  const UNIT_LABEL: Record<string, string> = { ...KIND_LABEL, router: 'This router', upstream: 'Upstream' }
  const labelOf = (u: Unit) => (u.managed && u.kind === 'switch' ? 'MikroTik switch' : u.managed && u.kind === 'ap' ? 'MikroTik access point' : UNIT_LABEL[u.kind] ?? u.kind)
</script>

<div class="twin">
  <div class="rackwrap card">
    <div class="row between wrap toolbar">
      <div class="row small muted"><span><b>{twin.units.length}</b> units</span><span><b>{twin.cables.length}</b> cables</span><span><b>{twin.cables.filter((c) => c.up === false).length}</b> down</span></div>
      <div class="row">
        <div class="seg" role="group" aria-label="Rack width"><button class:on={narrow === false} aria-pressed={!narrow} onclick={() => setWidth('19')}>19-inch</button><button class:on={narrow} aria-pressed={narrow} onclick={() => setWidth('10')}>10-inch</button></div>
        <span class="tg"><Toggle bind:checked={grouped} label="Group by role" /> <span aria-hidden="true">Group by role</span></span>
        <span class="tg"><Toggle bind:checked={blast} label="Blast radius" /> <span aria-hidden="true">Blast radius</span></span>
        <button class="btn" onclick={() => (edit = { id: freeId(), name: '', kind: 'switch', u: 1, ports: 8, on: 'router', port: '', isNew: true })}><Icon name="plus" size={14} /> Add appliance</button>
      </div>
    </div>
    <div class="scroll">
      <svg viewBox="0 0 {W} {placed.height}" width={W} height={placed.height} role="group" aria-label="{narrow ? '10' : '19'}-inch rack: {twin.units.length} devices and {twin.cables.length} cables">
        <rect x="2" y="4" width={RAIL - 4} height={placed.height - 8} rx="3" class="rail" />
        <rect x={W - RAIL + 2} y="4" width={RAIL - 4} height={placed.height - 8} rx="3" class="rail" />
        {#each placed.heads as h}<text x={X0 + 4} y={h.y + 15} class="head">{h.heading}</text>{/each}
        {#each placed.rows as r (r.unit.id)}
          {@const u = r.unit}
          {@const st = unitState(u)}
          <g class="unit" class:sel={selUnit?.id === u.id} class:hit={hit.has(u.id)} class:dim={blast && result && !hit.has(u.id) && selUnit?.id !== u.id}
            role="button" tabindex="0" aria-pressed={selUnit?.id === u.id} aria-label="{u.name}, {labelOf(u)}, {st === 'down' ? 'link down' : st}"
            onclick={() => pick({ unit: u.id })} onkeydown={(e) => keyed(e, { unit: u.id })}>
            <rect x={X0} y={r.y} width={X1 - X0} height={r.h} rx="4" class="body {u.managed ? 'managed' : 'appliance'}" />
            <circle cx={X0 + 12} cy={r.y + 14} r="4" class="led {st}" />
            <text x={X0 + 22} y={r.y + 18} class="name">{clip(u.name, narrow ? 17 : 26)}</text>
            <text x={X0 + 22} y={r.y + 32} class="sub">{clip([labelOf(u), u.model].filter(Boolean).join(' · '), narrow ? 24 : 34)}</text>
            {#each u.ports as p, i}
              {@const px = X0 + LABEL + 8 + (i % PER_ROW) * STEP}
              {@const py = r.y + 10 + Math.floor(i / PER_ROW) * 20}
              <rect x={px} y={py} width="16" height="14" rx="2" class="port" class:up={p.up} class:wan={p.wan} class:uplink={p.uplink}><title>{u.name} port {p.label}{p.up ? ', link up' : ''}{p.wan ? ', WAN' : ''}{p.uplink ? ', uplink' : ''}</title></rect>
              <text x={px + 8} y={py + 10} class="plabel">{p.label.length > 3 ? '·' : p.label}</text>
            {/each}
            <text x={X1 - 8} y={r.y + 16} class="u">{u.u}U{narrow && !fits10(u) ? ' ⚠' : ''}</text>
          </g>
        {/each}
        {#each twin.cables as c, k (c.id)}
          {@const path = cablePath(c, k)}
          {#if path}
            {@const s = cableState(c)}
            <g class="cable {s}" class:inferred={c.inferred} class:sel={selCable?.id === c.id} class:dim={blast && result && !(hit.has(c.b.unit))}
              role="button" tabindex="0" aria-pressed={selCable?.id === c.id} aria-label="Cable {nameOf(c.a.unit)}{c.a.port ? ` ${c.a.port}` : ''} to {nameOf(c.b.unit)}{c.b.port ? ` ${c.b.port}` : ''}: {linkText(c)}{cableState(c) === 'warn' ? (slow(c) ? ', slow' : ', dropped in the last 24 hours') : ''}{c.speed ? `, ${c.speed}` : ''}"
              onclick={() => pick({ cable: c.id })} onkeydown={(e) => keyed(e, { cable: c.id })}>
              <path d={path.d} class="wire" /><path d={path.lane} class="hitbox" />
            </g>
          {/if}
        {/each}
      </svg>
    </div>
    <div class="legend row small muted"><span><i class="ln ok"></i> Link up</span><span><i class="ln warn"></i> Slow or dropped in 24 h</span><span><i class="ln down"></i> Down</span><span><i class="ln unknown"></i> Link not visible</span><span><i class="ln inferred"></i> Inferred (behind another device)</span><span><span class="sq"></span> Read by tikontrol</span><span><span class="sq app"></span> Placed by hand</span></div>
  </div>

  <aside class="card side" aria-live="polite">
    {#if !sel}
      <h3>Digital twin</h3>
      <p class="small muted">Your network as a rack, built from what the router reports: its ports, the MikroTik devices it hears (MNDP/LLDP) and anything you add by hand. Select a device or a cable for its health. Turn on <b>Blast radius</b> to see what goes offline with it.</p>
      <p class="small muted">Devices tikontrol can't read, such as a modem, an unmanaged switch or a NAS, can be added as appliances. They are saved in tikontrol only and never change the router.</p>
    {:else if selUnit}
      {@const u = selUnit}
      <div class="row between"><h3>{u.name}</h3><button class="btn ghost" onclick={() => (sel = null)} aria-label="Close details"><Icon name="close" size={14} /></button></div>
      <p class="small muted">{labelOf(u)}{u.model ? ` · ${u.model}` : ''}</p>
      {#if narrow && !fits10(u)}<p class="small warn" role="note">Probably too wide for a 10-inch rack: {u.ports.length} front ports, or a 19-inch rack-mount model.</p>{/if}
      <dl class="kv small">
        {#if u.id === 'router'}
          <dt>RouterOS</dt><dd>{router.version ?? '—'}</dd>
          <dt>Firmware</dt><dd>{router.firmware ?? '—'}{router.firmwareUpgrade && router.firmwareUpgrade !== router.firmware ? ` (→ ${router.firmwareUpgrade} on reboot)` : ''}</dd>
          <dt>CPU</dt><dd>{live.cpu}%</dd>
          <dt>Memory</dt><dd>{memPct}%</dd>
          <dt>Uptime</dt><dd>{dur(router.uptimeS)}</dd>
          {#if (live.temp ?? sensor((n) => n.includes('temperature'))) != null}<dt>Temperature</dt><dd>{live.temp ?? sensor((n) => n.includes('temperature'))} °C</dd>{/if}
          {#if sensor((n) => n === 'power-consumption') != null}<dt>Power draw</dt><dd>{sensor((n) => n === 'power-consumption')} W</dd>{/if}
          <dt>PoE out</dt><dd>{poeMon.length ? `${poeWatts.toFixed(1)} W on ${poeOn} of ${poeMon.length} ports` : 'not reported by this router'}</dd>
          <dt>Clients here</dt><dd>{clientsOn.router ?? 0}</dd>
        {:else if u.id.startsWith('nb:')}
          {@const n = nbRow(u)}
          <dt>Version</dt><dd>{u.version ?? '—'}</dd>
          <dt>Address</dt><dd class="mono">{u.address || '—'}</dd>
          <dt>MAC</dt><dd class="mono">{u.mac}</dd>
          <dt>Uplink port</dt><dd>{u.ports.find((p) => p.uplink)?.name ?? '—'}</dd>
          <dt>Uptime</dt><dd>{n?.uptime ? dur(parseUptime(n.uptime)) : '—'}</dd>
          <dt>Clients behind it</dt><dd>{clientsOn[u.id] ?? 0}</dd>
          <dd class="full muted">CPU, memory and PoE of this device need it added as a site (Sites), so tikontrol can read it.</dd>
        {:else if u.id.startsWith('ap:')}
          {@const a = prefs.twin.appliances.find((x) => `ap:${x.id}` === u.id)}
          <dt>Height</dt><dd>{u.u} U</dd>
          <dt>Ports</dt><dd>{u.ports.length}</dd>
          <dt>Connected to</dt><dd>{a?.port ? `${nameOf(a.on)} · ${a.port}` : 'not cabled'}</dd>
          <dt>Clients behind it</dt><dd>{clientsOn[u.id] ?? '—'}</dd>
        {:else}
          <dd class="full muted">tikontrol can't read the device in front of this router. Add your modem as an appliance of type "Modem / ISP box" to name it.</dd>
        {/if}
      </dl>
      {#if result}<p class="blast small" class:bad={result.units.length || result.internetOnly}><b>If it fails:</b> {result.text}</p>{/if}
      <div class="row wrap actions">
        <button class="btn small" onclick={() => move(u.id, -1)} aria-label="Move {u.name} up">Move up</button>
        <button class="btn small" onclick={() => move(u.id, 1)} aria-label="Move {u.name} down">Move down</button>
        {#if u.id === 'router'}<a class="btn small" href="#/device/router">Open device</a>{/if}
        {#if u.id.startsWith('nb:') && u.mac}<a class="btn small" href="#/device/{u.mac}">Open device</a>{/if}
        {#if u.id.startsWith('ap:')}
          {@const a = prefs.twin.appliances.find((x) => `ap:${x.id}` === u.id)}
          {#if a}<button class="btn small" onclick={() => (edit = { ...a, isNew: false })}>Edit</button><button class="btn small" onclick={() => removeAppliance(a.id)}>Remove</button>{/if}
        {/if}
      </div>
    {:else if selCable}
      {@const c = selCable}
      {@const rp = c.b.unit === 'router' ? c.b.port : c.a.unit === 'router' ? c.a.port : undefined}
      {@const st = rp ? statsOf(rp) : {}}
      <div class="row between"><h3>Cable</h3><button class="btn ghost" onclick={() => (sel = null)} aria-label="Close details"><Icon name="close" size={14} /></button></div>
      <p class="small">{nameOf(c.a.unit)}{c.a.port ? ` · ${c.a.port}` : ''} → {nameOf(c.b.unit)}{c.b.port ? ` · ${c.b.port}` : ''}</p>
      <dl class="kv small">
        <dt>Link</dt><dd><span class="pill" class:ok={c.up} class:bad={c.up === false}>{c.up === undefined ? 'Not visible' : c.up ? 'Up' : 'Down'}</span></dd>
        <dt>Speed</dt><dd>{c.speed ?? (rp ? rateOf(rp) : undefined) ?? '—'}{slow(c) ? ' (slower than gigabit: check the cable)' : ''}</dd>
        {#if rp}
          <dt>Duplex</dt><dd>{mon.find((m) => m.name === rp)?.['full-duplex'] === false ? 'Half (check auto-negotiation)' : mon.find((m) => m.name === rp)?.['full-duplex'] ? 'Full' : '—'}</dd>
          <dt>Traffic ↓ / ↑</dt><dd>{bytes(+st['tx-byte'] || 0)} / {bytes(+st['rx-byte'] || 0)}</dd>
          <dt>Errors</dt><dd>{(+st['rx-error'] || 0) + (+st['tx-error'] || 0)} errors · {(+st['rx-drop'] || 0) + (+st['tx-drop'] || 0)} drops</dd>
          <dt>Link drops (24 h)</dt><dd>{isBackend && rp ? dropsOf(c) : '—'}</dd>
        {/if}
        {#if c.inferred}<dd class="full muted">Inferred: both devices were heard on the same router port, so this one is drawn behind the first. Neither reports the port between them.</dd>{/if}
      </dl>
      {#if result}<p class="blast small" class:bad={result.units.length || result.internetOnly}><b>If it is unplugged:</b> {result.text}</p>{/if}
      {#if rp}<div class="actions"><a class="btn small" href="#/devices/ports">Open in Ports</a></div>{/if}
    {/if}
  </aside>
</div>

{#if edit}
  <Modal title={edit.isNew ? 'Add appliance' : `Edit ${edit.name}`} onclose={() => (edit = null)}>
    <p class="small muted">A device tikontrol can't read, drawn in the rack. Saved in tikontrol only; nothing is sent to the router.</p>
    <Field label="Name"><input type="text" bind:value={edit.name} maxlength="40" aria-label="Name" /></Field>
    <Field label="Type"><select bind:value={edit.kind} aria-label="Type">{#each APPLIANCE_KINDS as k}<option value={k}>{KIND_LABEL[k]}</option>{/each}</select></Field>
    <Field label="Height" help="Rack units, 1-8"><input type="number" min="1" max="8" bind:value={edit.u} aria-label="Height in rack units" /></Field>
    <Field label="Ports" help="0-52, for the drawing"><input type="number" min="0" max="52" bind:value={edit.ports} aria-label="Number of ports" /></Field>
    <Field label="Connected to"><select bind:value={edit.on} aria-label="Connected to" onchange={() => (edit!.port = '')}>{#each hosts as h}<option value={h.id}>{h.name}</option>{/each}</select></Field>
    <Field label="On port" help={edit.kind === 'modem' ? 'Leave empty for the modem in front of this router' : 'Empty = not cabled'}>
      <select bind:value={edit.port} aria-label="On port"><option value="">—</option>{#each hosts.find((h) => h.id === edit!.on)?.ports ?? [] as p}<option value={p.name}>{p.name}</option>{/each}</select>
    </Field>
    {#if edit.name && editProblem}<p class="small err" role="alert">{editProblem}</p>{/if}
    {#snippet footer()}<button class="btn" onclick={() => (edit = null)}>Cancel</button><button class="btn primary" disabled={!!editProblem} onclick={saveEdit}>Save</button>{/snippet}
  </Modal>
{/if}

<style>
  .twin { display: grid; grid-template-columns: minmax(0, 1fr) 300px; gap: 14px; }
  .rackwrap { padding: 12px; }
  .toolbar { gap: 10px; margin-bottom: 10px; }
  .toolbar .row { gap: 12px; }
  .scroll { overflow: auto; }
  svg { display: block; max-width: none; }
  .rail { fill: var(--panel2); stroke: var(--line); }
  .head { font: 600 11px var(--font); fill: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
  .unit { cursor: pointer; outline: none; transition: opacity .15s; }
  .body { fill: var(--panel2); stroke: var(--line); stroke-width: 1.2; }
  .body.appliance { stroke-dasharray: 5 3; }
  .unit:hover .body, .unit:focus-visible .body, .unit.sel .body { stroke: var(--accent); stroke-width: 2; }
  .unit.hit .body { fill: color-mix(in srgb, var(--bad) 14%, var(--panel2)); stroke: var(--bad); }
  .dim { opacity: .35; }
  .name { font: 600 12px var(--font); fill: var(--text); }
  .sub, .u { font: 10px var(--font); fill: var(--muted); }
  .u { text-anchor: end; }
  .led { fill: var(--muted); } .led.ok { fill: var(--ok); } .led.warn { fill: var(--warn); } .led.down { fill: var(--bad); }
  .port { fill: #2a2c30; stroke: #4a4d52; }
  .port.up { stroke: var(--ok); stroke-width: 1.5; }
  .port.wan { stroke: var(--accent); stroke-width: 2; }
  .port.uplink { stroke-dasharray: 2 1.5; }
  .plabel { font: 8px var(--font); fill: #c9ccd1; text-anchor: middle; pointer-events: none; }
  .cable { cursor: pointer; outline: none; }
  .wire { pointer-events: none; fill: none; stroke-width: 2.5; stroke-linejoin: round; stroke: var(--ok); opacity: .9; }
  .hitbox { fill: none; stroke: transparent; stroke-width: 10; }
  .cable.warn .wire { stroke: var(--warn); stroke-dasharray: 9 2 2 2; } /* a pattern too, not only colour (WCAG 1.4.1) */
  .cable.unknown .wire { stroke: var(--muted); }
  .cable.down .wire { stroke: var(--bad); stroke-dasharray: 5 4; }
  .cable.inferred .wire { stroke-dasharray: 2 4; }
  .cable:hover .wire, .cable:focus-visible .wire, .cable.sel .wire { stroke-width: 4.5; opacity: 1; }
  .legend { gap: 14px; margin-top: 8px; flex-wrap: wrap; }
  .ln { display: inline-block; width: 18px; border-top: 2.5px solid var(--ok); vertical-align: middle; }
  .ln.warn { border-color: var(--warn); border-top-style: dashed; } .ln.unknown { border-color: var(--muted); } .ln.down { border-top-style: dashed; border-color: var(--bad); } .ln.inferred { border-top-style: dotted; }
  .sq { display: inline-block; width: 12px; height: 9px; border: 1.2px solid var(--line); background: var(--panel2); vertical-align: middle; }
  .sq.app { border-style: dashed; }
  .side { padding: 14px; align-self: start; position: sticky; top: 62px; }
  .side h3 { margin: 0; font-size: 14px; }
  .kv { display: grid; grid-template-columns: auto 1fr; gap: 4px 12px; margin: 10px 0; }
  .kv dt { color: var(--muted); } .kv dd { margin: 0; }
  .kv .full { grid-column: 1 / -1; }
  .blast { border: 1px solid var(--line); border-radius: 8px; padding: 8px 10px; }
  .blast.bad { border-color: var(--bad); }
  .actions { gap: 6px; margin-top: 10px; }
  .err { color: var(--bad); }
  .warn { color: var(--warn); }
  .tg { display: inline-flex; align-items: center; gap: 6px; font-size: 12.5px; }
  .small { font-size: 12px; }
  @media (max-width: 1100px) { .twin { grid-template-columns: minmax(0, 1fr); } .side { position: static; } }
</style>
