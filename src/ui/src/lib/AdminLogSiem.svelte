<script lang="ts">
  // tikontrol's own admin activity log (sign-ins, Safe apply changes) sent to a syslog server / SIEM by the
  // tikontrol server (src/server/src/siem.rs). Off by default: turning it on makes tikontrol send to that host.
  import { api } from './backend'
  import Field from './ui/Field.svelte'
  import Toggle from './ui/Toggle.svelte'

  type Cfg = { enabled: boolean; host: string; port: number; transport: 'udp' | 'tcp' | 'tls' }
  type View = { config: Cfg; status: { running: boolean; sent: number; dropped: number; lastError: string } }
  let cfg = $state<Cfg>({ enabled: false, host: '', port: 6514, transport: 'tls' })
  let st = $state<View['status'] | null>(null)
  let saved = $state('')
  let msg = $state('')
  let err = $state('')
  let busy = $state(false)
  const show = (v: View) => { cfg = { ...v.config }; st = v.status; saved = JSON.stringify(v.config) }
  api<View>('/siem').then(show).catch((e) => (err = (e as Error).message))
  const dirty = $derived(JSON.stringify(cfg) !== saved)
  function transport(t: Cfg['transport']) {
    // keep a custom port; switch the standard one with the transport
    if (cfg.port === 514 || cfg.port === 6514) cfg.port = t === 'tls' ? 6514 : 514
    cfg.transport = t
  }
  async function save() {
    busy = true; err = ''; msg = ''
    try { show(await api<View>('/siem', { method: 'PUT', body: { ...cfg, port: Number(cfg.port) } })); msg = cfg.enabled ? 'Saved: tikontrol now sends its admin log to this server.' : 'Saved: nothing is sent.' }
    catch (e) { err = (e as Error).message } finally { busy = false }
  }
  async function test() {
    err = ''; msg = ''
    try { const r = await api<{ queued: boolean }>('/siem/test', { method: 'POST', body: {} }); msg = r.queued ? 'Test message sent. Check your syslog server.' : 'Not sent: the rate limit or the queue is full.' }
    catch (e) { err = (e as Error).message }
  }
</script>

<Field label="tikontrol's admin log" help="Sign-ins, failed sign-ins and every Safe apply change, sent by the tikontrol server (RFC 5424 syslog). Remote syslog above covers the router only.">
  <Toggle bind:checked={cfg.enabled} label="Send tikontrol's admin log" />
</Field>
{#if cfg.enabled}
  <p class="small warn" role="note">Off by default. When on, tikontrol connects out to this server and sends each admin event: user names, addresses and change titles, never passwords or keys. At most 30 messages at once, then one a second; the rest are dropped and counted.</p>
  <Field label="Server" help="IP address or host name">
    <input type="text" bind:value={cfg.host} placeholder="siem.example.net" aria-label="Admin log syslog server" maxlength="253" />
    <input type="number" min="1" max="65535" bind:value={cfg.port} aria-label="Admin log syslog port" style="width:90px" />
  </Field>
  <Field label="Transport" help={cfg.transport === 'tls' ? 'Encrypted (RFC 5425). The server needs a certificate from a public CA.' : 'Unencrypted: allowed only to a local or private address.'}>
    <div class="seg" role="group" aria-label="Transport">{#each [['tls', 'TLS'], ['tcp', 'TCP'], ['udp', 'UDP']] as [v, l]}<button class:on={cfg.transport === v} aria-pressed={cfg.transport === v} onclick={() => transport(v as Cfg['transport'])}>{l}</button>{/each}</div>
  </Field>
{/if}
{#if st?.running}<p class="muted tiny">Sent {st.sent} · dropped {st.dropped}{st.lastError ? ` · last error: ${st.lastError}` : ''}</p>{/if}
<div class="r" aria-live="polite">
  {#if err}<span class="small bad" role="alert">{err}</span>{/if}
  {#if msg}<span class="small muted">{msg}</span>{/if}
  {#if st?.running && !dirty}<button class="btn" onclick={test}>Send test</button>{/if}
  {#if dirty}<button class="btn primary" disabled={busy || (cfg.enabled && !cfg.host.trim())} onclick={save}>Save</button>{/if}
</div>

<style>
  .warn { color: var(--warn); }
  .bad { color: var(--bad); }
  .r { display: flex; justify-content: flex-end; align-items: center; gap: 8px; flex-wrap: wrap; }
</style>
