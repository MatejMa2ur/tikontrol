<script lang="ts">
  // Opens on the target site after "Push" (Settings → System → Policies across sites) or "Provision" (Devices).
  // Builds the intent from this router's own snapshot, asks for what can't be read (a Wi-Fi passphrase), then
  // hands it to the normal Safe apply review. Nothing is sent before the user confirms there.
  import { raw, hw, router } from '../data'
  import { review, type Intent } from '../apply.svelte'
  import { push } from '../push.svelte'
  import { passOk, pushIntent, securityLabel } from '../policy'
  import { provisionPlan } from '../provision'
  import { overlap } from '../pool'
  import Modal from './Modal.svelte'
  import Field from './Field.svelte'
  import Icon from '../Icon.svelte'

  const BATCH = 8 // most intents one batch holds (src/server/src/apply.rs BATCH_MAX)
  const addrs: string[] = (Array.isArray(raw.addresses) ? raw.addresses : []).map((a: any) => String(a.address))
  const W: any[] = Array.isArray(raw.wifi) ? raw.wifi : []
  const phys = W.filter((w) => !w['master-interface'] && typeof w.name === 'string')
  const pkg = hw.wifiPackage === 'wifi' ? 'wifi' : 'wireless'
  // the mockup shows the intent instead of commands; the server compiles the real ones
  const cmds = (i: Intent) => [`# ${i.kind}: ${JSON.stringify({ ...i, kind: undefined, passphrase: i.passphrase ? '********' : undefined })}`]

  let pass = $state('')
  let master = $state(phys[0]?.name ?? '')
  const p = $derived(push.open)
  const close = () => { push.open = null; pass = '' }

  // ---- Wi-Fi: the passphrase is never readable, so it is typed here ----
  const ssidPlan = $derived.by((): { title: string; intent?: Intent; error?: string; needsPass: boolean; note: string } => {
    if (!p || !('item' in p) || p.item.type !== 'ssid') return { title: '', needsPass: false, note: '' }
    const it = p.item
    if (hw.wifiPackage === 'none') return { title: it.ssid, error: `${router.board ?? 'This router'} has no Wi-Fi.`, needsPass: false, note: '' }
    if (it.security === 'open' || it.security === 'owe') return { title: it.ssid, error: `${securityLabel(it.security)} networks are set up in Settings → WiFi on this router, not pushed.`, needsPass: false, note: '' }
    if (it.security === 'wpa3' && pkg === 'wireless') return { title: it.ssid, error: 'WPA3 needs the wifi package, which this router does not run.', needsPass: false, note: '' }
    const here = W.filter((w) => w.ssid === it.ssid).map((w) => String(w.name))
    if (here.length) {
      return { title: `Security of ${it.ssid}`, needsPass: true, note: `${it.ssid} is on ${here.join(', ')} here. Its security becomes ${securityLabel(it.security)}; every client reconnects with the passphrase.`,
        intent: passOk(pass) ? { kind: 'wifi-network', package: pkg, interfaces: here, security: it.security, passphrase: pass } : undefined }
    }
    if (!master) return { title: it.ssid, error: 'No Wi-Fi radio on this router to add it to.', needsPass: false, note: '' }
    return { title: `Create SSID ${it.ssid}`, needsPass: true, note: 'Added as its own network on the radio you pick, like Create New in Settings → WiFi. Set its VLAN and security there afterwards if they should differ.',
      intent: passOk(pass) ? { kind: 'wifi-guest', package: pkg, master, ssid: it.ssid, passphrase: pass } : undefined }
  })
  const other = $derived(p && 'item' in p && p.item.type !== 'ssid' ? pushIntent(p.item, raw, (s) => overlap(s, addrs)) : null)
  const prov = $derived(p && 'rule' in p ? provisionPlan(p.rule, raw) : null)

  function go() {
    if (!p) return
    if (prov) {
      const parts = prov.intents.slice(0, BATCH)
      const title = `Provision ${router.identity}`
      review(title, parts.flatMap(cmds), parts.length === 1 ? parts[0] : { kind: 'batch', title, intents: parts })
    } else {
      const r = other ?? ssidPlan
      if (!r.intent) return
      review(r.title, cmds(r.intent), r.intent)
    }
    close()
  }
</script>

{#if p}
  <Modal title={'rule' in p ? `Provision ${router.identity}` : `Push from ${p.from}`} onclose={close}>
    {#if 'rule' in p && prov}
      <p class="small">Rule for boards containing <b>{p.rule.board}</b>: uplink <span class="mono">{p.rule.uplink}</span> tagged in VLAN {p.rule.tagged.length ? p.rule.tagged.join(', ') : '(none)'}, every other port of its bridge an access port (untagged) in VLAN {p.rule.pvid}.</p>
      {#if prov.skipped.length}
        <p class="small muted">Left as they are:</p>
        <ul class="small list muted">{#each prov.skipped as k}<li><span class="mono">{k.interface}</span>: {k.why}</li>{/each}</ul>
      {/if}
      {#if prov.error}<p class="err small" role="alert">{prov.error}</p>
      {:else if !prov.intents.length}<p class="small" role="status"><Icon name="check" size={13} /> The {prov.ports} ports of this bridge match the rule already{prov.skipped.length ? ' (apart from the ones left as they are)' : ''}. Nothing to change.</p>
      {:else}
        <ul class="small list">{#each prov.intents as i}<li><span class="mono">{String(i.interface)}</span>: {(i.tagged as number[]).length ? `tagged ${(i.tagged as number[]).join(', ')}, untagged ${i.pvid}` : `untagged VLAN ${i.pvid}`}</li>{/each}</ul>
        {#if prov.intents.length > BATCH}<p class="muted small">One change holds at most {BATCH} ports: the first {BATCH} now; press Provision again after Keep for the other {prov.intents.length - BATCH}.</p>{/if}
        <div class="warnbox small" role="note"><Icon name="alert" size={14} /> High risk: every port listed above other than the uplink becomes an access port in VLAN {p.rule.pvid}, so a device behind it that expects other or tagged VLANs loses its network. The uplink's VLANs change too: if VLAN filtering is on and the rule is wrong, the switch can drop off the network until the change reverts by itself (5 minutes).</div>
      {/if}
    {:else if 'item' in p}
      {#if p.item.type === 'ssid'}
        {#if ssidPlan.error}<p class="err small" role="alert">{ssidPlan.error}</p>
        {:else}
          <p class="small">{ssidPlan.note}</p>
          {#if !W.some((w) => 'item' in p && p.item.type === 'ssid' && w.ssid === p.item.ssid)}
            <Field label="Radio"><select bind:value={master}>{#each phys as r}<option value={r.name}>{r.name}{r.band ? ` (${r.band})` : ''}</option>{/each}</select></Field>
          {/if}
          <Field label="Passphrase" help="tikontrol can't read it from {p.from}: type it here. It goes to this router only and is never stored."><input type="password" bind:value={pass} autocomplete="new-password" minlength="8" maxlength="63" /></Field>
          {#if pass && !passOk(pass)}<p class="err small" role="alert">8 to 63 characters.</p>{/if}
        {/if}
      {:else if other}
        {#if other.error}<p class="err small" role="alert">{other.error}</p>
        {:else}<p class="small">{other.title} on <b>{router.identity}</b>, as it is on {p.from}.{#if p.item.type === 'vlan'} With DHCP, internet access and the router as DNS; change them in Settings → Networks afterwards.{/if}</p>{/if}
      {/if}
    {/if}
    {#snippet footer()}
      <button class="btn" onclick={close}>Cancel</button>
      <button class="btn primary" onclick={go} disabled={prov ? !!prov.error || !prov.intents.length : !(other ?? ssidPlan).intent}>Review & apply</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .small { font-size: 12px; }
  .err { color: var(--bad); }
  .list { margin: 6px 0 10px; padding-left: 18px; line-height: 1.7; }
  .warnbox { display: flex; gap: 8px; align-items: flex-start; padding: 8px 10px; border-radius: 8px; background: color-mix(in srgb, var(--warn) 14%, transparent); color: var(--warn); margin: 8px 0; }
</style>
