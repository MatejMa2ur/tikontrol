<script lang="ts">
  import { ports, clients, raw, bytes, router, isBackend } from '../lib/data'
  import { api, ApiError } from '../lib/backend'
  import { framesError, framesIntent, isSfp, sfpInfo, type Frames } from '../lib/sfp'
  import { drops24h, dropsSince, isDrop, portHistory, type PortEv } from '../lib/porthistory'
  import { displayName, prefs } from '../lib/live.svelte'
  import { review, type Intent } from '../lib/apply.svelte'
  import Icon from '../lib/Icon.svelte'
  import PortMap from '../lib/PortMap.svelte'
  import DhcpGuard from '../lib/DhcpGuard.svelte'
  import Ros from '../lib/Ros.svelte'
  import Modal from '../lib/ui/Modal.svelte'
  import Field from '../lib/ui/Field.svelte'
  import Toggle from '../lib/ui/Toggle.svelte'

  let { compact = false }: { compact?: boolean } = $props()
  const mon: any[] = raw.etherMon ?? []
  const stats: any[] = raw.etherStats ?? []
  const bports: any[] = raw.bridgePorts ?? []
  const bridge = (raw.bridges ?? [])[0] ?? {}
  const name = (mac: string) => { const c = clients.find((x) => x.mac === mac); return c ? displayName(c) : mac }
  const m = (p: string) => mon.find((x) => x.name === p) ?? {}
  const st = (p: string) => stats.find((x) => x.name === p) ?? {}

  // port editor
  let edit = $state<string | null>(null)
  let f = $state({ enabled: true, profile: 'all', pvid: 1, tagged: '', speed: 'auto', poe: 'auto-on' })
  const eth = (p: string): any => (Array.isArray(raw.ethernet) ? raw.ethernet : []).find((e: any) => e.name === p) ?? {}
  const speedOf = (p: string) => (eth(p)['auto-negotiation'] === false ? String(eth(p).speed ?? 'auto') : 'auto')
  let start = { enabled: true, profile: 'all', pvid: 1, tagged: '', speed: 'auto' }
  function open(p: string) {
    const bp = bports.find((b) => b.interface === p)
    f = { enabled: !eth(p).disabled, profile: bp ? (bp['frame-types'] === 'admit-only-vlan-tagged' ? 'trunk' : 'all') : 'wan', pvid: bp?.pvid ?? 1, tagged: '', speed: speedOf(p), poe: String(poeOf(p)?.['poe-out'] ?? 'auto-on') }
    start = { enabled: f.enabled, profile: f.profile, pvid: f.pvid, tagged: f.tagged, speed: f.speed }
    const others = ports.map((x) => x.name).filter((n) => n !== p)
    const e = eth(p), n = (v: unknown) => (Number.isFinite(Number(v)) && v !== '' && v != null ? Number(v) : undefined)
    framesWas = { mtu: n(e.mtu), l2mtu: n(e.l2mtu), rx: e['rx-flow-control'] ?? undefined, tx: e['tx-flow-control'] ?? undefined }
    fr = { mtu: framesWas.mtu ?? 1500, l2mtu: framesWas.l2mtu ?? maxL2(p) ?? 1598, rx: framesWas.rx ?? 'off', tx: framesWas.tx ?? 'off' }
    cable = { open: false, agree: false, busy: false, error: '', rows: null }
    a = { mirrorTo: sw['mirror-target'] && sw['mirror-target'] !== 'none' ? sw['mirror-target'] : others.at(-1) ?? '', bondWith: others[0] ?? '', bondMode: '802.3ad', edge: bp?.edge ?? 'auto', bpduGuard: !!bp?.['bpdu-guard'], storm: swp(p)?.['storm-rate'] ?? 100 }
    edit = p
  }
  function save() {
    const p = edit!
    const bp = bports.find((b) => b.interface === p)
    // only what changed; one part goes as is, several as one batch (one Review & apply, undone together)
    const parts: Intent[] = []
    if (f.enabled !== start.enabled) parts.push({ kind: 'set-port-enabled', interface: p, enabled: f.enabled })
    if (f.speed !== start.speed) parts.push({ kind: 'set-port-speed', interface: p, speed: f.speed })
    if (bp && f.profile === 'access' && (start.profile !== 'access' || f.pvid !== start.pvid)) parts.push({ kind: 'set-bridge-port', interface: p, pvid: f.pvid, frame_types: 'admit-only-untagged-and-priority-tagged' })
    if (bp && f.profile === 'trunk' && (start.profile !== 'trunk' || f.tagged !== start.tagged || f.pvid !== start.pvid)) parts.push({ kind: 'port-profile', interface: p, pvid: f.pvid, tagged: (f.tagged || '').split(',').map((v) => Number(v.trim())).filter((v) => v > 0) })
    if (bp && f.profile === 'all' && start.profile !== 'all') parts.push({ kind: 'set-bridge-port', interface: p, pvid: 1, frame_types: 'admit-all' })
    if (!parts.length) { edit = null; return }
    review(`Port ${p}`, parts.map((i) => `# ${i.kind}`), parts.length === 1 ? parts[0] : { kind: 'batch', title: `Port ${p}`, intents: parts })
    edit = null
  }

  // advanced switching: each control is its own Safe apply intent, shown only when the router reports the menu
  const list = (v: unknown): any[] => (Array.isArray(v) ? v : [])
  const sw: any = list(raw.switches)[0] ?? {}
  const mirrorOk = 'mirror-source' in sw
  const mirroring = mirrorOk && sw['mirror-source'] && sw['mirror-source'] !== 'none'
  const swp = (p: string) => list(raw.switchPorts).find((x) => x.name === p && 'storm-rate' in x)
  const bonds = list(raw.bonds)
  const dot1x = list(raw.dot1x)
  const radiusDot1x = list(raw.radius).some((r) => list(r.service).includes('dot1x') && !r.disabled)
  // PoE out: only ports the router lists under /interface/ethernet/poe (feature-detected; PoE-in-only boards have none)
  const poeRows = list(raw.poe).filter((x) => x && typeof x.name === 'string')
  const poeOf = (p: string) => poeRows.find((x) => x.name === p)
  const poeMon = (p: string): any => list(raw.poeMon).find((x) => x?.name === p) ?? {}
  const poeText = (p: string) => {
    const c = poeOf(p), s = poeMon(p)
    if (!c) return ''
    const state = s['poe-out-status'] ? String(s['poe-out-status']).replace(/-/g, ' ') : String(c['poe-out'] ?? '?')
    return s['poe-out-status'] === 'powered-on' && s['poe-out-power'] != null ? `${state} · ${s['poe-out-power']} W` : state
  }
  const disc: any = raw.discovery && typeof raw.discovery === 'object' ? raw.discovery : null
  const UPLINK = 'High risk if this is the port tikontrol or your browser reaches the router through: a mistake cuts you off until the change reverts (5 min).'
  let a = $state({ mirrorTo: '', bondWith: '', bondMode: '802.3ad', edge: 'auto', bpduGuard: false, storm: 100 })
  const go = (title: string, cmd: string | string[], intent: Intent) => { review(title, cmd, intent); edit = null }
  // port lock: tik:portlock:<port> bridge filter rules (lock-port in src/server/src/intents/ports.rs)
  const lockOf = (p: string) => list(raw.bridgeFilter).find((r) => r?.comment === `tik:portlock:${p}`)
  const lockedTo = (p: string) => String(lockOf(p)?.['src-mac-address'] ?? '').replace(/^!/, '').split('/')[0]
  // link history per port: the server's events that carry `port` (lib/porthistory.ts); not on the compact dashboard card
  let pev = $state<{ list: PortEv[]; error: string; loaded: boolean }>({ list: [], error: '', loaded: false })
  $effect(() => { if (isBackend && !compact && !pev.loaded) api<any[]>('/events')
    .then((l) => (pev = { list: (Array.isArray(l) ? l : []).filter((e) => e && typeof e.port === 'string' && Number.isFinite(+e.t)).map((e) => ({ t: +e.t, text: String(e.text ?? ''), level: String(e.level ?? ''), port: e.port })), error: '', loaded: true }))
    .catch((e) => (pev = { list: [], error: e instanceof ApiError && e.status === 404 ? '' : (e as Error).message, loaded: true })) })
  const nowS = Math.floor(Date.now() / 1000)
  const drops = $derived(drops24h(pev.list, nowS))
  const when = (t: number) => new Date(t * 1000).toLocaleString()
  // SFP cages: transceiver details from `sfpMon` (lib/sfp.ts); vendor and part number come from the module: text only
  const sfpPort = (p: string) => isSfp(p, eth(p)['default-name'])
  const sfpOf = (p: string) => (sfpPort(p) ? sfpInfo(list(raw.sfpMon).find((x) => x?.name === p)) : null)
  // jumbo frames and flow control (set-port-frames): only the fields the router reported are offered
  let framesWas = $state<Partial<Frames>>({})
  let fr = $state<Frames>({ mtu: 1500, l2mtu: 1598, rx: 'off', tx: 'off' })
  const maxL2 = (p: string) => { const v = Number(eth(p)['max-l2mtu']); return Number.isFinite(v) && v > 0 ? v : undefined }
  const frErr = $derived(edit ? framesError(fr, maxL2(edit)) : '')
  const frIntent = $derived(edit ? framesIntent(edit, framesWas, fr) : null)
  const frCmd = (p: string, i: Record<string, unknown>) => `/interface/ethernet/set [find name="${p}"]` + [['l2mtu', 'l2mtu'], ['mtu', 'mtu'], ['rx_flow_control', 'rx-flow-control'], ['tx_flow_control', 'tx-flow-control']].filter(([k]) => k in i).map(([k, r]) => ` ${r}=${i[k]}`).join('')
  // cable test: one run, confirmed, admin + write access (server: POST /tools/cable-test); the link drops while it runs
  let cable = $state({ open: false, agree: false, busy: false, error: '', rows: null as Record<string, string>[] | null })
  async function runCable(p: string) {
    cable.busy = true; cable.error = ''
    try { cable.rows = (await api<{ rows: Record<string, string>[] }>('/tools/cable-test', { method: 'POST', body: { interface: p, confirm: true } })).rows }
    catch (e) { cable.error = (e as Error).message } finally { cable.busy = false }
  }
  const lockCmds = (p: string, mac: string) => ['forward', 'input'].map((c) => `/interface/bridge/filter/add chain=${c} in-interface=${p} src-mac-address=!${mac}/FF:FF:FF:FF:FF:FF action=drop comment=tik:portlock:${p}`)
</script>

<div class="grid">
  {#if !compact}
    <section class="card face"><PortMap choose selected={edit} onpick={open} /></section>
  {/if}

  <section class="card flush">
    <table>
      <thead><tr><th>Port</th><th>Status</th><th>Speed</th>{#if !compact && poeRows.length}<th>PoE out</th>{/if}{#if !compact}<th>Role</th><th>Profile</th><th class="r">Traffic ↓ / ↑</th><th class="r">Errors</th>{/if}<th>Connected</th></tr></thead>
      <tbody>
        {#each ports as p}
          {@const bp = bports.find((b) => b.interface === p.name)}
          <tr onclick={() => open(p.name)}>
            <td class="row"><Icon name="ports" size={14} /> <button class="plain" onclick={(e) => { e.stopPropagation(); open(p.name) }}><b>{p.name}</b></button>{#if lockOf(p.name)}<span class="pill lock" title="Locked to {name(lockedTo(p.name))}"><Icon name="lock" size={11} /> Locked</span>{/if}</td>
            <td><span class="pill {p.up ? 'ok' : ''}">{p.up ? 'Link up' : 'No link'}</span>{#if sfpOf(p.name)?.warnings.length} <span class="pill warn" title={sfpOf(p.name)?.warnings.join(' ')}>SFP warning</span>{/if}{#if drops[p.name]} <span class="pill warn" title="Link went down {drops[p.name]} time{drops[p.name] === 1 ? '' : 's'} in the last 24 hours">{drops[p.name]} drop{drops[p.name] === 1 ? '' : 's'} / 24 h</span>{/if}</td>
            <!-- virtual NICs (CHR) report no rate or duplex -->
            <td>{p.up && m(p.name).rate ? `${m(p.name).rate}${m(p.name)['full-duplex'] ? ' FD' : ' HD'}` : p.up ? 'Unknown' : '—'}</td>
            {#if !compact && poeRows.length}<td class="muted">{poeText(p.name) || '—'}</td>{/if}
            {#if !compact}
              <td class="muted">{p.wan ? 'Internet (WAN)' : bp ? `LAN (${bp.bridge})` : 'Not in a bridge'}</td>
              <td class="muted">{bp ? `All · native VLAN ${bp.pvid}` : p.wan ? 'WAN' : '—'}</td>
              <!-- download is what the router sends to the port, except on the WAN where it is what arrives -->
              <td class="r mono">{bytes(st(p.name)[p.wan ? 'rx-byte' : 'tx-byte'] ?? 0)} / {bytes(st(p.name)[p.wan ? 'tx-byte' : 'rx-byte'] ?? 0)}</td>
              <td class="r {(st(p.name)['rx-error'] ?? 0) + (st(p.name)['tx-error'] ?? 0) ? 'bad' : 'muted'}">{(st(p.name)['rx-error'] ?? 0) + (st(p.name)['tx-error'] ?? 0)}</td>
            {/if}
            <td>
              {#if p.clients.length}{#each p.clients as mac}<a class="chip" href="#/clients/{mac}" onclick={(e) => e.stopPropagation()}>{name(mac)}</a>{/each}
              {:else if p.wan}<span class="muted">Upstream router</span>
              {:else}<span class="muted">—</span>{/if}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </section>
  {#if !compact}
    <section class="card small muted">Bridge <b>{bridge.name}</b> · STP mode <b>{bridge['protocol-mode']}</b> · VLAN filtering <b>{bridge['vlan-filtering'] ? 'on' : 'off'}</b> · IGMP snooping <b>{bridge['igmp-snooping'] ? 'on' : 'off'}</b>{#if 'dhcp-snooping' in bridge}{' '}· DHCP Guarding <b>{bridge['dhcp-snooping'] ? 'on' : 'off'}</b>{/if} · PoE out: <b>{poeRows.length ? `${poeRows.length} port${poeRows.length === 1 ? '' : 's'}` : 'not reported by this router'}</b></section>
    <DhcpGuard />
    <Ros cmd="/interface/ethernet/monitor [find] once; /interface/print stats where type=ether; /interface/bridge/port/print; /interface/bridge/host/print where !local; /interface/bridge/filter/print where comment~&quot;tik:portlock:&quot;" />
  {/if}
</div>

{#if edit}
  <Modal title="Port {edit}" onclose={() => (edit = null)} wide>
    <Field label="Enabled"><Toggle bind:checked={f.enabled} label="Enabled" /></Field>
    <Field label="Port profile" help="Access = one untagged VLAN · Trunk = tagged VLANs">
      <div class="seg">{#each [['all', 'Allow all'], ['access', 'Access'], ['trunk', 'Trunk']] as [v, l]}<button class:on={f.profile === v} onclick={() => (f.profile = v)}>{l}</button>{/each}</div>
      {#if prefs.portProfiles.length}<select aria-label="Use a saved port profile" onchange={(e) => { const pp = prefs.portProfiles.find((x) => x.name === (e.target as HTMLSelectElement).value); if (pp) { f.pvid = pp.native; f.tagged = pp.tagged.join(','); f.profile = pp.tagged.length ? 'trunk' : 'access' } }}><option value="">Saved profile…</option>{#each prefs.portProfiles as pp}<option>{pp.name}</option>{/each}</select>{/if}
    </Field>
    {#if f.profile === 'access'}<Field label="VLAN ID"><input type="number" bind:value={f.pvid} min="1" max="4094" /></Field>{/if}
    {#if f.profile === 'trunk'}<Field label="Native VLAN" help="Untagged traffic on this port"><input type="number" bind:value={f.pvid} min="1" max="4094" /></Field><Field label="Tagged VLANs" help="Comma separated"><input type="text" bind:value={f.tagged} placeholder="10,20,30" /></Field>{/if}
    <Field label="Link speed"><select bind:value={f.speed}><option value="auto">Auto</option><option>1G-baseT-full</option><option>100M-baseT-full</option><option>10M-baseT-full</option></select></Field>
    {#if edit && bports.some((b) => b.interface === edit)}
      {@const seen = ports.find((x) => x.name === edit)?.clients ?? []}
      <Field label="Port lock" help="Only one device may use this port; anything else gets no network. The router lists only devices active lately, so if a switch is behind this port, quiet devices on it may be missing here and get cut off too.">
        {#if lockOf(edit)}<span class="pill"><Icon name="lock" size={11} /> Locked to {name(lockedTo(edit))}</span>
          <button class="btn" onclick={() => go(`Unlock ${edit}`, `/interface/bridge/filter/remove [find comment="tik:portlock:${edit}"]`, { kind: 'unlock-port', interface: edit })}>Unlock</button>
        {:else if seen.length === 1}<button class="btn" onclick={() => go(`Lock ${edit} to ${name(seen[0])}`, lockCmds(edit ?? "", seen[0]), { kind: 'lock-port', interface: edit, mac: seen[0] })}><Icon name="lock" size={14} /> Lock to {name(seen[0])}</button>
        {:else}<span class="muted small">Needs exactly one device seen on this port ({seen.length} now)</span>{/if}
      </Field>
    {/if}
    {#if edit && sfpPort(edit)}
      {@const t = sfpOf(edit)}
      <div class="hist">
        <b class="small">Transceiver</b>
        {#if !t}<p class="muted small">{isBackend ? 'This router reported no module details for this port.' : 'No module details in this preview.'}</p>
        {:else if !t.present}<p class="muted small">No module in this cage.</p>
        {:else}
          <dl class="sfp small">
            <dt>Module</dt><dd>{t.vendor ?? 'Unknown vendor'}{t.part ? ` · ${t.part}` : ''}{t.type ? ` · ${t.type}` : ''}</dd>
            {#if t.wavelengthNm != null}<dt>Wavelength</dt><dd>{t.wavelengthNm} nm</dd>{/if}
            {#if t.tempC != null}<dt>Temperature</dt><dd>{t.tempC} °C</dd>{/if}
            {#if t.voltageV != null}<dt>Supply</dt><dd>{t.voltageV} V</dd>{/if}
            {#if t.txDbm != null || t.rxDbm != null}<dt>Optical power</dt><dd>tx {t.txDbm ?? '—'} dBm · rx <span class:warn={t.rxDbm != null && t.rxDbm < -20}>{t.rxDbm ?? '—'} dBm</span></dd>{/if}
          </dl>
          {#each t.warnings as w}<p class="small warn">{w}</p>{/each}
        {/if}
      </div>
    {/if}
    {#if edit}
      {@const hist = portHistory(pev.list, edit)}
      {@const n = dropsSince(pev.list, edit, nowS - 86400)}
      <div class="hist">
        <div class="row between"><b class="small">Link history</b>{#if pev.loaded}<span class="pill {n ? 'warn' : ''}">{n} link drop{n === 1 ? '' : 's'} in the last 24 h</span>{/if}</div>
        {#if !isBackend}<p class="muted small">Recorded by the tikontrol server while it runs; this preview has none.</p>
        {:else if !pev.loaded}<p class="muted small" role="status">Loading…</p>
        {:else if pev.error}<p class="bad small" role="alert">Couldn't load the events: {pev.error}</p>
        {:else if !hist.length}<p class="muted small">No link changes recorded for {edit}.</p>
        {:else}
          <ul class="evs small">{#each hist as e}<li><span class="muted mono">{when(e.t)}</span> <span class:bad={isDrop(e)}>{e.text}</span></li>{/each}</ul>
        {/if}
      </div>
    {/if}
    <details><summary class="small">Advanced</summary>
      <p class="tiny warn">{UPLINK}</p>
      {#if edit && poeOf(edit)}
        {@const pc = poeOf(edit)}
        <Field label="PoE output" help="Now: {poeText(edit)}{pc['poe-priority'] != null ? ` · priority ${pc['poe-priority']}` : ''}{pc['poe-voltage'] ? ` · voltage ${pc['poe-voltage']}` : ''}">
          <select bind:value={f.poe} aria-label="PoE output mode"><option value="auto-on">Auto (powers detected PoE devices)</option><option value="off">Off</option><option value="forced-on">Forced on</option></select>
          <button class="btn" disabled={f.poe === pc['poe-out']} onclick={() => go(`PoE ${f.poe} on ${edit}`, `/interface/ethernet/poe/set [find name="${edit}"] poe-out=${f.poe}`, { kind: 'set-poe', interface: edit, mode: f.poe })}>Review</button>
          {#if pc['poe-out'] !== 'off'}<button class="btn" title="Cut power for 5 seconds to restart the powered device" onclick={() => go(`Power-cycle ${edit}`, `/interface/ethernet/poe/power-cycle [find name="${edit}"] duration=5s`, { kind: 'poe-power-cycle', interface: edit, seconds: 5 })}>Power-cycle</button>{/if}
        </Field>
      {:else}<Field label="PoE output" na="{router.board ?? 'This router'} reports no PoE output on {edit}"><span></span></Field>{/if}
      {#if mirrorOk}
        <Field label="Port mirroring" help={mirroring ? `Now: ${sw['mirror-source']} → ${sw['mirror-target']}` : `Copy ${edit}'s traffic to a capture port (switch chip ${sw.type ?? ''})`}>
          <select bind:value={a.mirrorTo} aria-label="Mirror target">{#each ports.filter((x) => x.name !== edit) as o}<option>{o.name}</option>{/each}</select>
          <button class="btn" onclick={() => go(`Mirror ${edit}`, `/interface/ethernet/switch/set ${sw.name} mirror-source=${edit} mirror-target=${a.mirrorTo}`, { kind: 'set-port-mirror', source: edit, target: a.mirrorTo })}>Review</button>
          {#if mirroring}<button class="btn" onclick={() => go('Stop mirroring', `/interface/ethernet/switch/set ${sw.name} mirror-source=none mirror-target=none`, { kind: 'remove-port-mirror' })}>Stop</button>{/if}
        </Field>
      {:else}<Field label="Port mirroring" na="This router's switch chip reports no mirroring. /tool/sniffer can capture on the CPU instead."><span></span></Field>{/if}
      <Field label="Link aggregation" help={bonds.length ? `Bonds: ${bonds.map((b) => `${b.name} (${list(b.slaves).join('+')})`).join(', ')}` : 'Bond with another port; the other end must match (LACP)'}>
        <select bind:value={a.bondWith} aria-label="Bond with">{#each ports.filter((x) => x.name !== edit && !x.wan) as o}<option>{o.name}</option>{/each}</select>
        <select bind:value={a.bondMode} aria-label="Bond mode"><option value="802.3ad">LACP</option><option>active-backup</option><option>balance-xor</option></select>
        <button class="btn" onclick={() => go(`Bond ${edit}`, `/interface/bonding/add name=bond1 slaves=${edit},${a.bondWith} mode=${a.bondMode}`, { kind: 'create-bond', name: 'bond1', slaves: [edit, a.bondWith], mode: a.bondMode })}>Review</button>
        {#each bonds.filter((b) => String(b.comment ?? '').startsWith('tik:bond:')) as b}<button class="btn" onclick={() => go(`Remove ${b.name}`, `/interface/bonding/remove ${b.name}`, { kind: 'remove-bond', name: b.name })}>Remove {b.name}</button>{/each}
      </Field>
      {#if bports.some((b) => b.interface === edit)}
        <Field label="Loop protection (STP)" help="Bridge mode {bridge['protocol-mode'] ?? '?'} · edge = end-device port · BPDU guard shuts the port if a switch appears">
          <select bind:value={a.edge} aria-label="Edge"><option>auto</option><option>yes</option><option>no</option></select>
          <Toggle bind:checked={a.bpduGuard} label="BPDU guard" />
          <button class="btn" onclick={() => go(`STP on ${edit}`, `/interface/bridge/port/set [find interface=${edit}] edge=${a.edge} bpdu-guard=${a.bpduGuard ? 'yes' : 'no'}`, { kind: 'set-port-stp', interface: edit, edge: a.edge, bpdu_guard: a.bpduGuard })}>Review</button>
          {#if bridge['protocol-mode'] !== 'rstp'}<button class="btn" onclick={() => go('Bridge RSTP', `/interface/bridge/set ${bridge.name} protocol-mode=rstp`, { kind: 'set-bridge-stp', bridge: bridge.name, protocol_mode: 'rstp' })}>Use RSTP</button>{/if}
        </Field>
      {/if}
      {#if edit && swp(edit)}
        <Field label="Storm control" help="Max broadcast / unknown-unicast, % of link speed">
          <input type="number" min="0" max="100" bind:value={a.storm} aria-label="Storm rate" />
          <button class="btn" onclick={() => go(`Storm control on ${edit}`, `/interface/ethernet/switch/port/set ${edit} storm-rate=${a.storm}`, { kind: 'set-storm-rate', interface: edit, percent: a.storm })}>Review</button>
        </Field>
      {:else}<Field label="Storm control" na="This router's switch chip reports no storm-rate (CRS3xx switches have it). STP still stops loops."><span></span></Field>{/if}
      {#if edit && (framesWas.mtu != null || framesWas.rx != null)}
        <Field label="Jumbo frames and flow control" help="MTU {framesWas.mtu ?? '?'} · L2 MTU {framesWas.l2mtu ?? '?'}{maxL2(edit) ? ` (max ${maxL2(edit)})` : ''}{framesWas.rx != null ? ` · flow control rx ${framesWas.rx}, tx ${framesWas.tx ?? '?'}` : ''}. Every device on the network must agree on jumbo frames.">
          {#if framesWas.mtu != null}
            <label class="small">MTU <input type="number" min="1280" max={fr.l2mtu} bind:value={fr.mtu} /></label>
            {#if framesWas.l2mtu != null}<label class="small">L2 MTU <input type="number" min="1280" max={maxL2(edit) ?? 16000} bind:value={fr.l2mtu} /></label>{/if}
          {/if}
          {#if framesWas.rx != null}<label class="small">Flow control rx <select bind:value={fr.rx}><option>auto</option><option>on</option><option>off</option></select></label>{/if}
          {#if framesWas.tx != null}<label class="small">tx <select bind:value={fr.tx}><option>auto</option><option>on</option><option>off</option></select></label>{/if}
          <button class="btn" disabled={!!frErr || !frIntent} onclick={() => frIntent && go(`Frames on ${edit}`, frCmd(edit ?? '', frIntent), frIntent as Intent)}>Review</button>
          <p class="small bad" aria-live="polite">{frErr}</p>
        </Field>
      {/if}
      {#if edit && !/sfp/i.test(String(eth(edit)['default-name'] || edit))}
        <Field label="Cable test" help="Checks the copper pairs for faults and their distance (if the port's chip supports it)">
          {#if !cable.open}<button class="btn" onclick={() => (cable.open = true)}>Cable test…</button>
          {:else}
            <div class="cable">
              <p class="small warn">The test takes {edit}'s link down for a few seconds: <b>every device on {edit} loses the network</b>, including this browser if it connects through {edit}. tikontrol never runs it on its own; it runs once, as the writer, when you confirm.</p>
              <label class="small"><input type="checkbox" bind:checked={cable.agree} /> Devices on {edit} may lose the network for a few seconds</label>
              <div class="row">
                <button class="btn" onclick={() => review(`Cable test on ${edit} (drops its link)`, `/interface/ethernet/cable-test ${edit} once`)}>Show command</button>
                {#if isBackend}<button class="btn danger" disabled={!cable.agree || cable.busy} onclick={() => runCable(edit ?? '')}>{cable.busy ? 'Testing…' : 'Run test'}</button>{/if}
              </div>
              <div aria-live="polite">
                {#if cable.error}<p class="small bad" role="alert">{cable.error}</p>{/if}
                {#if cable.rows}
                  {#each cable.rows as c}<p class="small">{c.status ?? 'No status'}{c['cable-pairs'] ? ` · pairs: ${c['cable-pairs']}` : ''}</p>{:else}<p class="small muted">No result reported.</p>{/each}
                {/if}
              </div>
            </div>
          {/if}
        </Field>
      {/if}
      {#if dot1x.some((d) => d.interface === edit)}
        <Field label="802.1X authentication" help="On: devices log in through RADIUS">
          {#if dot1x.some((d) => d.interface === edit && String(d.comment ?? '').startsWith('tik:dot1x:'))}<button class="btn" onclick={() => go(`Stop 802.1X on ${edit}`, `/interface/dot1x/server/remove [find interface=${edit}]`, { kind: 'remove-dot1x-port', interface: edit })}>Turn off</button>{:else}<span class="muted small">Set up outside tikontrol</span>{/if}
        </Field>
      {:else if radiusDot1x}
        <Field label="802.1X authentication" help="Devices get no network until they log in through RADIUS">
          <button class="btn" onclick={() => go(`802.1X on ${edit}`, `/interface/dot1x/server/add interface=${edit} auth-types=dot1x`, { kind: 'add-dot1x-port', interface: edit })}>Review</button>
        </Field>
      {:else}<Field label="802.1X authentication" na="Needs a RADIUS server with service dot1x under /radius first (tikontrol never handles RADIUS secrets)."><span></span></Field>{/if}
      {#if disc}
        <Field label="LLDP / neighbour discovery" help="Router-wide: discovery on {disc['discover-interface-list'] ?? '?'}{disc.protocol ? ` (${list(disc.protocol).join(', ')})` : ''}">
          <button class="btn" onclick={() => go('Discovery on LAN only', '/ip/neighbor/discovery-settings/set discover-interface-list=LAN', { kind: 'set-discovery', interface_list: 'LAN' })}>LAN only</button>
          {#if 'protocol' in disc}<button class="btn" onclick={() => go('LLDP only', '/ip/neighbor/discovery-settings/set discover-interface-list=LAN protocol=lldp', { kind: 'set-discovery', interface_list: 'LAN', protocols: ['lldp'] })}>LLDP only</button>{/if}
        </Field>
      {/if}
    </details>
    {#snippet footer()}<button class="btn" onclick={() => (edit = null)}>Cancel</button><button class="btn primary" onclick={save}>Review & apply</button>{/snippet}
  </Modal>
{/if}

<style>
  .face { display: grid; justify-items: center; padding: 22px; background: linear-gradient(var(--panel2), var(--panel)); }
  /* full width and centred, so the drawing keeps its size when Link and VLAN have longer or shorter legends */
  .face :global(:is(.pm, .pm > .face, .scroll)) { width: 100%; }
  .face :global(svg.face) { margin-inline: auto; }
  .face :global(.pm > .seg) { justify-self: center; }
  .face :global(:is(.strips, .legend)) { justify-content: center; }
  .face > :global(svg) { max-width: 640px; }
  .tiny { font-size: 10.5px; }
  .flush { padding: 4px 6px; overflow-x: auto; }
  .r { text-align: right; }
  .bad { color: var(--bad); }
  .chip { display: inline-block; padding: 2px 8px; margin-right: 6px; border-radius: 6px; background: var(--panel2); color: var(--text); font-size: 12px; }
  details { margin-top: 8px; }
  .warn { color: var(--warn); }
  .lock { margin-left: 6px; font-size: 11px; }
  summary { cursor: pointer; color: var(--muted); padding: 6px 0; }
  .hist { padding: 10px 0; border-top: 1px solid var(--line); }
  .evs { list-style: none; margin: 6px 0 0; padding: 0; max-height: 180px; overflow-y: auto; line-height: 1.7; }
  .small { font-size: 12px; }
  .sfp { display: grid; grid-template-columns: max-content 1fr; gap: 2px 12px; margin: 6px 0 0; }
  .sfp dt { color: var(--muted); }
  .sfp dd { margin: 0; }
  .cable { display: grid; gap: 6px; }
</style>
