<script lang="ts">
  // A VPN invite link (server: invites.rs). No sign-in: the token from the fragment is posted once, the profile shown
  // once. It is never stored here; close the page and it is gone.
  import { NOTICE } from '../lib/legal'
  import { api } from '../lib/backend'
  import { tokenFromHash } from '../lib/invite'
  import { confName } from '../lib/wgpeer'
  import Qr from '../lib/ui/Qr.svelte'

  const token = tokenFromHash(location.hash)
  // out of the address bar and the history at once, before anything else can read it
  history.replaceState(null, '', location.pathname)
  let step = $state<'ready' | 'busy' | 'done' | 'error'>(token ? 'ready' : 'error')
  let error = $state(token ? '' : 'This link is incomplete. Open the whole link you were sent.')
  let got = $state<{ name: string; profile: string } | null>(null)
  async function open() {
    step = 'busy'
    try {
      got = await api<{ name: string; profile: string }>('/invites/redeem', { method: 'POST', body: { token } })
      step = 'done'
    } catch (e) { error = (e as Error).message; step = 'error' }
  }
  function download() {
    if (!got) return
    const a = document.createElement('a')
    a.href = URL.createObjectURL(new Blob([got.profile], { type: 'application/octet-stream' }))
    a.download = confName(got.name)
    a.click()
    setTimeout(() => URL.revokeObjectURL(a.href), 30_000)
  }
</script>

<main class="auth">
  <section class="card">
    <h1>VPN invite</h1>
    {#if step === 'ready' || step === 'busy'}
      <p class="small">This link sets up one device to reach home over WireGuard. It works <b>once</b>: open it on the device you want to connect (or on a computer, to scan the QR code with a phone).</p>
      <ol class="small">
        <li>Install the free WireGuard app (App Store, Google Play, or wireguard.com).</li>
        <li>Get the profile below, then import it in the app (or let the tikontrol desktop app pick up the download).</li>
      </ol>
      <button class="btn primary" disabled={step === 'busy'} onclick={open}>{step === 'busy' ? 'Opening…' : 'Get my VPN profile'}</button>
    {/if}
    <div aria-live="assertive" aria-atomic="true">{#if step === 'error'}<p class="err">{error}</p>{/if}</div>
    {#if step === 'done' && got}
      <p class="small" role="status">Profile for <b>{got.name}</b>. The link is used up now: keep this page open until the app has the profile.</p>
      <div class="qr"><Qr text={got.profile} size={220} label="QR code of the WireGuard profile for {got.name}" /></div>
      <button class="btn primary" onclick={download}>Download {confName(got.name)}</button>
      <p class="muted small">The file and the QR code hold this device's private key. Delete the download once it is imported, and don't share it.</p>
    {/if}
    <p class="muted small notice">{NOTICE}</p>
  </section>
</main>

<style>
  .auth { min-height: 100vh; display: grid; place-items: center; padding: 16px; }
  section { width: min(420px, 100%); display: grid; gap: 12px; padding: 24px; }
  h1 { font-size: 16px; margin: 0; }
  ol { margin: 0; padding-left: 18px; line-height: 1.6; }
  .qr { display: grid; justify-items: center; }
  .err { color: var(--bad); margin: 0; }
  button { justify-content: center; }
  .notice { margin: 4px 0 0; font-size: 11px; line-height: 1.4; }
</style>
