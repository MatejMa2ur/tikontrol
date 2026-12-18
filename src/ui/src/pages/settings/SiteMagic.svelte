<script lang="ts">
  // Site Magic (server: src/server/src/sitemagic.rs plans, intents/sitemagic.rs applies): a WireGuard mesh between
  // the sites tikontrol manages. A multi-router change, applied one site at a time, each through that site's own
  // Safe apply with its own revert job: preview → apply (armed) → keep, then the next site. Round 1 creates the
  // keys on each router (private keys never leave it); round 2 adds the tunnels once every public key is known.
  import { isBackend } from '../../lib/data'
  import { api, session } from '../../lib/backend'
  import { atLeast } from '../../lib/roles'
  import { cleanPlan, stateOf, steps, type MagicPlan, type Step } from '../../lib/sitemagic'
  import Icon from '../../lib/Icon.svelte'
  import Section from '../../lib/ui/Section.svelte'
  import Field from '../../lib/ui/Field.svelte'

  type Preview = { id: string; title: string; risk: string; warnings: string[]; commands: string[]; undo: string[]; canApply: boolean; reason: string | null }
  let opts = $state({ topology: 'mesh' as 'mesh' | 'hub', hub: '', range: '10.255.252.0/22', port: 13233 })
  let plan = $state<MagicPlan | null>(null)
  let err = $state('')
  let busy = $state(false)
  // the change in flight: one site at a time
  let cur = $state<{ step: Step; preview: Preview | null; armed: boolean; deadline: number; error: string } | null>(null)
  let done = $state<string[]>([])
  let now = $state(Date.now())
  $effect(() => { const i = setInterval(() => (now = Date.now()), 1000); return () => clearInterval(i) })
  const canApply = atLeast(session.me?.role, 'site-admin')

  async function load() {
    err = ''
    busy = true
    const q = new URLSearchParams({ topology: opts.topology, range: opts.range.trim(), port: String(opts.port) })
    if (opts.topology === 'hub') q.set('hub', opts.hub)
    try { plan = cleanPlan(await api(`/sites/magic?${q}`)) } catch (e) { err = (e as Error).message; plan = null } finally { busy = false }
  }
  const next = $derived(plan ? steps(plan) : [])

  async function preview(s: Step) {
    cur = { step: s, preview: null, armed: false, deadline: 0, error: '' }
    try { cur.preview = await api<Preview>('/apply/preview', { method: 'POST', body: { intent: s.site.intent }, site: s.site.id }) } catch (e) { cur.error = (e as Error).message }
  }
  async function start() {
    if (!cur?.preview) return
    cur.error = ''
    try {
      const r = await api<{ state: string; deadline: number | null }>('/apply/start', { method: 'POST', body: { id: cur.preview.id }, site: cur.step.site.id })
      if (r.state === 'armed' && r.deadline) { cur.armed = true; cur.deadline = r.deadline * 1000 } else finish()
    } catch (e) { cur.error = (e as Error).message }
  }
  async function keep() {
    if (!cur?.preview) return
    try { await api('/apply/keep', { method: 'POST', body: { id: cur.preview.id }, site: cur.step.site.id }); finish() } catch (e) { cur.error = (e as Error).message }
  }
  async function revert() {
    if (!cur?.preview) return
    await api('/apply/revert', { method: 'POST', body: { id: cur.preview.id }, site: cur.step.site.id }).catch(() => {})
    cur = null
  }
  function finish() {
    if (cur) done = [...done, `${cur.step.site.name}: ${cur.preview?.title ?? ''}`]
    cur = null
    // a new key shows up in the plan after that router's next read (every 30 seconds)
    setTimeout(load, 2000)
  }
  const left = $derived(cur?.armed ? Math.max(0, Math.round((cur.deadline - now) / 1000)) : 0)
</script>

{#if isBackend}
<Section title="Site Magic" desc="Links all your sites with WireGuard and routes each site's LAN subnets to the others automatically. tikontrol plans it from what each router shows; you apply it site by site." ros="/interface/wireguard/print proplist=name,listen-port,public-key,comment; /interface/wireguard/peers/print proplist=interface,allowed-address,endpoint-address,last-handshake,comment; /ip/route/print where comment=tik:magic">
  <p class="warnbox small" role="note"><Icon name="alert" size={14} /> <span><b>High risk, several routers.</b> This changes the input firewall and the routes of every site. Each site is a separate change with its own 5-minute auto-revert: keep one before starting the next. The main router goes last, so tikontrol can still reach the others if something breaks.</span></p>
  <p class="muted small" role="note">Each link keeps its transfer network when sites come and go. After you remove a site (or switch between mesh and hub), apply step 2 again on every remaining site: until then they keep tunnels and routes to the old layout. Devices sent through a VPN client don't reach the other sites.</p>
  <div class="opts row wrap">
    <Field label="Layout" help={opts.topology === 'mesh' ? 'Every site talks to every other site directly; every site needs a public address or DDNS name.' : 'Every site talks through the hub; only the hub needs a public address or DDNS name.'}>
      <select bind:value={opts.topology} aria-label="Layout"><option value="mesh">Full mesh</option><option value="hub">Hub and spokes</option></select></Field>
    {#if opts.topology === 'hub'}
      <Field label="Hub"><select bind:value={opts.hub} aria-label="Hub site"><option value="" disabled>Pick a site</option>{#each plan?.sites ?? [] as s (s.id)}<option value={s.id}>{s.name}</option>{/each}</select></Field>
    {/if}
    <Field label="Transfer range" help="Reserved for the /30 links between sites; must not be used anywhere else"><input type="text" class="mono" bind:value={opts.range} aria-label="Transfer range" /></Field>
    <Field label="UDP port"><input type="number" min="1024" max="65535" bind:value={opts.port} aria-label="WireGuard UDP port" /></Field>
    <div class="r"><button class="btn" onclick={load} disabled={busy || (opts.topology === 'hub' && !opts.hub)}>{busy ? 'Planning…' : plan ? 'Plan again' : 'Plan'}</button></div>
  </div>
  {#if err}<p class="err small" role="alert">{err}</p>{/if}

  {#if plan}
    {#if plan.problems.length}
      <div class="problems" role="alert"><b class="small">Can't link the sites yet:</b><ul class="small">{#each plan.problems as p}<li>{p}</li>{/each}</ul></div>
    {/if}
    <table><thead><tr><th>Site</th><th>Reached at</th><th>LAN subnets</th><th>Transfer addresses</th><th>State</th></tr></thead>
      <tbody>{#each plan.sites as s (s.id)}<tr class="nohover"><td><b>{s.name}</b></td><td class="mono small">{s.endpoint ?? '—'}</td><td class="mono small">{s.subnets.join(', ') || '—'}</td><td class="mono small">{s.transfer.join(', ') || '—'}</td><td>{stateOf(s, plan)}</td></tr>{/each}</tbody></table>
    {#if plan.ready && !next.length}<p class="muted small" role="status">Nothing to apply: every site has its keys and tunnels, or is waiting for the other sites' keys to be read (refresh in a minute).</p>{/if}

    {#if next.length && !cur}
      <h4 class="small">Next steps, one site at a time</h4>
      <ol class="small steps">{#each next as s, i (s.site.id + s.round)}<li>{s.round === 1 ? 'Step 1, keys' : 'Step 2, tunnels'} on <b>{s.site.name}</b>{#if i === 0} <button class="btn small primary" onclick={() => preview(s)}>Review on {s.site.name}</button>{/if}</li>{/each}</ol>
    {/if}
  {/if}

  {#if cur}
    <div class="change card" aria-live="polite">
      <h4>{cur.step.site.name} · {cur.preview?.title ?? 'Preparing…'}</h4>
      {#if cur.preview}
        {#if cur.preview.risk === 'high'}<p class="pill bad">High risk</p>{/if}
        {#each cur.preview.warnings as w}<p class="warn small" role="note"><Icon name="alert" size={13} /> {w}</p>{/each}
        <pre class="cmds">{cur.preview.commands.join('\n')}</pre>
        {#if cur.preview.undo.length}<details><summary class="muted small">Exact undo on {cur.step.site.name}</summary><pre class="cmds">{cur.preview.undo.join('\n')}</pre></details>{/if}
        {#if !cur.preview.canApply}<p class="muted small" role="note"><Icon name="lock" size={13} /> {cur.preview.reason}</p>{/if}
      {/if}
      {#if cur.error}<p class="err small" role="alert">{cur.error}</p>{/if}
      <div class="row r">
        {#if cur.armed}
          <span class="small" role="status">Applied on <b>{cur.step.site.name}</b>. It reverts in {Math.floor(left / 60)}:{String(left % 60).padStart(2, '0')} unless you keep it.</span>
          <button class="btn" onclick={revert}>Revert now</button><button class="btn primary" onclick={keep}>Keep on {cur.step.site.name}</button>
        {:else}
          <button class="btn" onclick={() => (cur = null)}>Cancel</button>
          {#if cur.preview?.canApply && canApply}<button class="btn primary" onclick={start}><Icon name="check" size={14} /> Apply on {cur.step.site.name} with auto-revert</button>{/if}
        {/if}
      </div>
    </div>
  {/if}
  {#if done.length}<ul class="muted small" aria-label="Kept in this session">{#each done as d}<li><Icon name="check" size={12} /> {d}</li>{/each}</ul>{/if}
</Section>
{/if}

<style>
  .opts { gap: 12px; align-items: flex-end; margin: 10px 0; }
  .warnbox { border: 1px solid var(--warn); border-radius: 8px; padding: 8px 10px; display: flex; gap: 8px; }
  .problems { border: 1px solid var(--bad); border-radius: 8px; padding: 8px 12px; margin: 8px 0; }
  .problems ul { margin: 4px 0 0 16px; }
  .err { color: var(--bad); }
  .warn { color: var(--warn); margin: 4px 0; display: flex; gap: 6px; align-items: flex-start; }
  .change { padding: 12px 14px; margin-top: 12px; }
  .change h4 { margin: 0 0 8px; }
  .cmds { background: var(--code-bg); border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; font: 12px/1.7 var(--mono); white-space: pre-wrap; max-height: 40vh; overflow: auto; }
  .steps { margin: 6px 0 0 18px; }
  .steps li { padding: 3px 0; }
  .r { justify-content: flex-end; gap: 8px; }
</style>
