<script lang="ts">
  import { NOTICE } from '../lib/legal'
  import { api } from '../lib/backend'
  import TrustCa from '../lib/ui/TrustCa.svelte'
  import { t } from '../lib/lang.svelte'
  let name = $state('')
  let password = $state('')
  let remember = $state(localStorage.getItem('tik.remember') !== 'false')
  let error = $state('')
  let busy = $state(false)
  // second step for a tikontrol account with MFA: the server holds the sign-in in an HttpOnly cookie
  let step = $state<'password' | 'code' | 'done'>('password')
  let notice = $state('')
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
        if (typeof r?.recoveryLeft === 'number') {
          // signed in: say so before the app loads, so the warning isn't missed
          localStorage.setItem('tik.remember', String(remember))
          notice = t('login.recovery', { left: r.recoveryLeft })
          step = 'done'
          return
        }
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
    <h1>{t('login.title')}</h1>
    {#if step === 'password'}<p class="muted small">{t('login.intro')}</p>{/if}
    <div role="status">{#if step === 'done'}<p class="small">{notice}</p>{/if}</div>
    {#if step === 'done'}
      <button type="button" class="btn primary" onclick={() => location.reload()}>{t('login.continue')}</button>
    {:else if step === 'password'}
      <label>{t('login.username')}<input type="text" autocomplete="username" bind:value={name} required maxlength="64" /></label>
      <label>{t('login.password')}<input type="password" autocomplete="current-password" bind:value={password} required maxlength="256" /></label>
    {:else}
      <p class="small">{t('login.codeHelp', { name })}</p>
      <label>{t('login.code')}<input bind:this={codeInput} type="text" inputmode="numeric" autocomplete="one-time-code" bind:value={code} required maxlength="24" spellcheck="false" aria-describedby={error ? 'login-err' : undefined} /></label>
    {/if}
    <div aria-live="assertive" aria-atomic="true">{#if error}<p class="err" id="login-err">{error}</p>{/if}</div>
    {#if step === 'password'}<label class="keep"><input type="checkbox" bind:checked={remember} /> {t('login.keep')} <span class="muted small">{t('login.keepNote')}</span></label>{/if}
    {#if step !== 'done'}<button class="btn primary" disabled={busy}>{busy ? t('login.signingIn') : step === 'code' ? t('login.verify') : t('login.signIn')}</button>{/if}
    {#if step === 'code'}<button type="button" class="btn" onclick={back}>{t('common.back')}</button>{/if}
    <details class="small">
      <summary>{t('login.trust')}</summary>
      <TrustCa />
    </details>
    <p class="muted small notice" lang="en">{NOTICE}</p>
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
