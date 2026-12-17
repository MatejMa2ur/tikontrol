<script lang="ts">
  import { NOTICE } from '../lib/legal'
  import { api } from '../lib/backend'
  import TrustCa from '../lib/ui/TrustCa.svelte'
  let name = $state('')
  let password = $state('')
  let remember = $state(localStorage.getItem('tik.remember') !== 'false')
  let error = $state('')
  let busy = $state(false)
  // second step for a tikontrol account with MFA: the server holds the sign-in in an HttpOnly cookie
  let step = $state<'password' | 'code'>('password')
  let code = $state('')
  let codeInput = $state<HTMLInputElement | null>(null)
  $effect(() => { if (step === 'code') codeInput?.focus() })
  async function submit(e: SubmitEvent) {
    e.preventDefault()
    busy = true
    error = ''
    try {
      if (step === 'password') {
        const r = await api<{ mfa?: boolean }>('/login', { method: 'POST', body: { name, password, remember } })
        password = ''
        if (r?.mfa) { step = 'code'; return }
      } else {
        const r = await api<{ recoveryLeft?: number | null }>('/login/mfa', { method: 'POST', body: { code: code.trim() } })
        if (typeof r?.recoveryLeft === 'number') alert(`You signed in with a recovery code. ${r.recoveryLeft} left: set up MFA again in Settings → System if your authenticator is lost.`)
      }
      localStorage.setItem('tik.remember', String(remember))
      location.reload()
    } catch (err) {
      error = (err as Error).message
      password = ''
      code = ''
      // the pending sign-in expired or ran out of tries: back to the password
      if (step === 'code' && /password again/.test(error)) step = 'password'
    } finally {
      busy = false
    }
  }
  function back() { step = 'password'; code = ''; error = '' }
</script>

<main class="auth">
  <form class="card" onsubmit={submit}>
    <div class="logo" aria-hidden="true">tik</div>
    <h1>Sign in to tikontrol</h1>
    {#if step === 'password'}<p class="muted small">Sign in with your <b>MikroTik username and password</b>, the same as in WinBox. Your router group decides what you can do. If the router is unreachable, use tikontrol's local account instead.</p>{/if}
    {#if step === 'password'}
      <label>Username<input type="text" autocomplete="username" bind:value={name} required maxlength="64" /></label>
      <label>Password<input type="password" autocomplete="current-password" bind:value={password} required maxlength="256" /></label>
    {:else}
      <p class="small">Enter the 6-digit code from your authenticator app for <b>{name}</b>. Lost it? Use one of your recovery codes instead.</p>
      <label>Code<input bind:this={codeInput} type="text" inputmode="numeric" autocomplete="one-time-code" bind:value={code} required maxlength="24" spellcheck="false" aria-describedby={error ? 'login-err' : undefined} /></label>
    {/if}
    <div aria-live="assertive" aria-atomic="true">{#if error}<p class="err" id="login-err">{error}</p>{/if}</div>
    {#if step === 'password'}<label class="keep"><input type="checkbox" bind:checked={remember} /> Keep me signed in on this browser for 30 days <span class="muted small">(also across updates; Sign out ends it)</span></label>{/if}
    <button class="btn primary" disabled={busy}>{busy ? 'Signing in…' : step === 'code' ? 'Verify' : 'Sign in'}</button>
    {#if step === 'code'}<button type="button" class="btn" onclick={back}>Back</button>{/if}
    <details class="small">
      <summary>Certificate warning? Trust this tikontrol</summary>
      <TrustCa />
    </details>
    <p class="muted small notice">{NOTICE}</p>
  </form>
</main>

<style>
  .auth { min-height: 100vh; display: grid; place-items: center; padding: 16px; }
  form { width: min(360px, 100%); display: grid; gap: 12px; padding: 24px; }
  .logo { font: 800 18px var(--font); letter-spacing: -.03em; }
  h1 { font-size: 16px; margin: 0 0 4px; }
  label { display: grid; gap: 4px; font-weight: 550; }
  label input { width: 100%; box-sizing: border-box; }
  .err { color: var(--bad); margin: 0; }
  button { justify-content: center; }
  .keep { display: flex; gap: 8px; align-items: baseline; font-weight: 500; }
  summary { cursor: pointer; margin-bottom: 8px; }
  .notice { margin: 4px 0 0; font-size: 11px; line-height: 1.4; }
</style>
