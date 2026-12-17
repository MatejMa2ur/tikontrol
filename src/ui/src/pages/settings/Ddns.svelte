<script lang="ts">
  // Third-party Dynamic DNS (server: ddns.rs). Off by default: once on, the tikontrol server sends the router's public
  // address and the token to the chosen provider over HTTPS. The token is write-only: it is never shown again.
  import { onMount } from 'svelte'
  import { api } from '../../lib/backend'
  import { isBackend } from '../../lib/data'
  import Section from '../../lib/ui/Section.svelte'
  import Field from '../../lib/ui/Field.svelte'
  import Toggle from '../../lib/ui/Toggle.svelte'

  type View = { enabled: boolean; provider: string; hostname: string; zoneId: string; recordId: string; server: string; username: string; hasToken: boolean; lastIp: string; lastOk: number | null; lastError: string; nextTry: number | null }
  const WHERE: Record<string, string> = { cloudflare: 'api.cloudflare.com', duckdns: 'www.duckdns.org', dyndns2: 'the update server below' }
  let v = $state<View | null>(null)
  let f = $state({ enabled: false, provider: 'cloudflare', hostname: '', zone_id: '', record_id: '', server: '', username: '', token: '' })
  let err = $state('')
  let busy = $state(false)
  function load(x: View) {
    v = x
    f = { enabled: x.enabled, provider: x.provider || 'cloudflare', hostname: x.hostname, zone_id: x.zoneId, record_id: x.recordId, server: x.server, username: x.username, token: '' }
  }
  onMount(() => { if (isBackend) api<View>('/ddns').then(load).catch((e) => (err = (e as Error).message)) })
  async function call(method: string, path = '/ddns', body?: unknown) {
    busy = true
    err = ''
    try {
      const r = await api<View | { ok: boolean }>(path, { method, body })
      if (method === 'DELETE') load(await api<View>('/ddns')); else load(r as View)
    } catch (e) { err = (e as Error).message } finally { busy = false; f.token = '' }
  }
  const when = (t: number | null) => (t ? new Date(t * 1000).toLocaleString() : '—')
</script>

<Section title="Dynamic DNS with another provider" desc="Keep your own name at Cloudflare, DuckDNS or a dyndns2 service (No-IP, Dynu, …) pointing at the router's public address. The tikontrol server does the update, so the token never goes on the router.">
  {#if !isBackend}
    <p class="muted small">This needs the tikontrol server.</p>
  {:else}
    <p class="note small" role="note"><b>Outbound call, off by default.</b> When on, the tikontrol server sends the router's public IPv4 address and your token to {WHERE[f.provider] ?? 'the provider'} over HTTPS (certificate checked), when the address changes and once a week. Nothing else is sent. A private or CGNAT address is never sent.</p>
    <Field label="Provider"><select bind:value={f.provider} aria-label="Dynamic DNS provider"><option value="cloudflare">Cloudflare</option><option value="duckdns">DuckDNS</option><option value="dyndns2">dyndns2 (No-IP, Dynu, …)</option></select></Field>
    <Field label="Name" help={f.provider === 'duckdns' ? 'e.g. home.duckdns.org' : 'The full name, e.g. home.example.net'}><input type="text" bind:value={f.hostname} autocomplete="off" aria-label="Dynamic DNS name" /></Field>
    {#if f.provider === 'cloudflare'}
      <Field label="Zone ID" help="Cloudflare dashboard, the domain's Overview page"><input type="text" class="mono" bind:value={f.zone_id} autocomplete="off" aria-label="Cloudflare zone ID" /></Field>
      <Field label="DNS record ID" help="The A record to update (Cloudflare API: list DNS records)"><input type="text" class="mono" bind:value={f.record_id} autocomplete="off" aria-label="Cloudflare DNS record ID" /></Field>
    {:else if f.provider === 'dyndns2'}
      <Field label="Update server" help="Host name only, e.g. dynupdate.example.net (HTTPS)"><input type="text" bind:value={f.server} autocomplete="off" aria-label="Update server" /></Field>
      <Field label="User name"><input type="text" bind:value={f.username} autocomplete="off" aria-label="Dynamic DNS user name" /></Field>
    {/if}
    <Field label={f.provider === 'cloudflare' ? 'API token' : f.provider === 'duckdns' ? 'Token' : 'Password or key'} help={v?.hasToken ? 'Stored, encrypted. Leave empty to keep it.' : f.provider === 'cloudflare' ? 'A token allowed to edit DNS of that zone only' : 'Stored encrypted; never shown again'}>
      <input type="password" class="mono" bind:value={f.token} autocomplete="new-password" aria-label="Dynamic DNS token" />
    </Field>
    <Field label="Update automatically"><Toggle bind:checked={f.enabled} label="Third-party Dynamic DNS" /></Field>
    {#if v && (v.lastOk || v.lastError)}
      <Field label="Status"><span class="small">{#if v.lastError}<span class="pill bad">Not updated</span> {v.lastError}{#if v.nextTry} · next try {when(v.nextTry)}{/if}{:else}<span class="pill ok">Up to date</span> {v.lastIp} since {when(v.lastOk)}{/if}</span></Field>
    {/if}
    <div aria-live="polite">{#if err}<p class="muted small" role="alert">{err}</p>{/if}</div>
    <div class="r">
      {#if v?.hasToken}<button class="btn" disabled={busy} onclick={() => call('DELETE')}>Remove</button>{/if}
      {#if v?.enabled}<button class="btn" disabled={busy} onclick={() => call('POST', '/ddns/update')}>Update now</button>{/if}
      <button class="btn primary" disabled={busy || !f.hostname} onclick={() => call('PUT', '/ddns', f)}>Save</button>
    </div>
  {/if}
</Section>

<style>
  .r { text-align: right; margin-top: 10px; display: flex; gap: 8px; justify-content: flex-end; }
  .note { border: 1px solid var(--line); border-radius: 8px; padding: 10px; line-height: 1.5; margin: 0 0 8px; }
  .small { font-size: 12px; }
</style>
