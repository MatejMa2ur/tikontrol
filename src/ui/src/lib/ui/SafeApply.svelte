<script lang="ts">
  import { apply, confirm, keep, revert } from '../apply.svelte'
  import { isBackend } from '../data'
  import Modal from './Modal.svelte'
  import Icon from '../Icon.svelte'
  import { t } from '../lang.svelte'
  let now = $state(Date.now())
  // with the server the router reverts by itself; locally we only stop showing the banner
  $effect(() => { const i = setInterval(() => { now = Date.now(); if (apply.armed && now > apply.deadline) apply.armed = false }, 1000); return () => clearInterval(i) })
  const left = $derived(Math.max(0, Math.round((apply.deadline - now) / 1000)))
  const p = $derived(apply.preview)
  const close = () => { if (!apply.starting) apply.open = false }
  const manual = $derived(isBackend && !apply.intent)
  // the commands shown so far are a placeholder: the server is still working out the real ones
  const loading = $derived(isBackend && !manual && !p && !apply.error)
</script>

<!-- closing the tab while a change waits for Keep: the router undoes it at the deadline, so warn first -->
<svelte:window onbeforeunload={(e) => { if (apply.armed) e.preventDefault() }} />

{#if apply.open}
  <Modal title={t('apply.review', { title: apply.title })} onclose={close} wide>
    {#if manual}
      <p class="muted small">{t('apply.manual')}</p>
    {:else}
      <p class="muted small">{t('apply.intro')}</p>
    {/if}
    {#if p?.risk === 'high'}<p class="pill bad" role="alert">{t('apply.highRisk')}</p>{/if}
    {#each p?.warnings ?? [] as w}<p class="warn small" role="note"><Icon name="alert" size={13} /> {w}</p>{/each}
    {#if loading}<p class="small" role="status"><span class="spin" aria-hidden="true"></span> {t(now - apply.since > 8000 ? 'apply.slow' : 'apply.loading')}</p>{/if}
    <pre class="cmds" class:wait={loading}>{#each apply.cmds as c, i}<span class="n">{i + 1}</span>{c}{'\n'}{/each}</pre>
    {#if p?.undo?.length}<details><summary class="muted small">{t('apply.undo')}</summary><pre class="cmds">{p.undo.join('\n')}</pre></details>{/if}
    {#if apply.error}<p class="err" role="alert">{apply.error}</p>{/if}
    {#if p && !p.canApply}<p class="muted small" role="note"><Icon name="lock" size={13} /> {p.reason}</p>{/if}
    {#if !isBackend}<p class="muted tiny">{t('apply.mockup')}</p>{/if}
    {#snippet footer()}
      <button class="btn" disabled={apply.starting} onclick={close}>{manual || (p && !p.canApply) ? t('common.close') : t('common.cancel')}</button>
      {#if manual}
        <button class="btn" onclick={() => navigator.clipboard?.writeText(apply.cmds.join('\n'))}><Icon name="code" size={14} /> {t('apply.copy')}</button>
      {:else}
        <!-- hidden, not just disabled, when this role may not apply it (a hotspot operator outside vouchers): the note above says why -->
        {#if !(p && !p.canApply)}<button class="btn primary" onclick={confirm} disabled={apply.busy || (isBackend && !p)}><Icon name="check" size={14} /> {p && !p.revertible ? t('apply.apply') : t('apply.applyRevert')}</button>{/if}
      {/if}
    {/snippet}
  </Modal>
{/if}

{#if apply.armed}
  <div class="banner row" role="status">
    <Icon name="alert" size={16} />
    <span><b>{apply.title}</b> {t('apply.reverting', { time: `${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}` })}</span>
    {#if apply.error}<span class="err">{apply.error}</span>{/if}
    {#if apply.notice}<span class="note" role="alert">{apply.notice}</span>{/if}
    <button class="btn" onclick={revert}>{t('apply.revertNow')}</button>
    <button class="btn primary" onclick={keep}>{t('apply.keep')}</button>
  </div>
{/if}

<style>
  .cmds { background: var(--code-bg); border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; font: 12px/1.7 var(--mono); white-space: pre-wrap; max-height: 50vh; overflow: auto; }
  .wait { opacity: .5; }
  .spin { display: inline-block; width: 12px; height: 12px; border: 2px solid var(--line); border-top-color: var(--accent); border-radius: 50%; vertical-align: -2px; animation: spin .8s linear infinite; }
  @keyframes spin { to { transform: rotate(360deg); } }
  @media (prefers-reduced-motion: reduce) { .spin { animation: none; } }
  .n { display: inline-block; width: 22px; color: var(--muted); user-select: none; }
  .tiny { font-size: 11.5px; }
  .warn { color: var(--warn); margin: 4px 0; display: flex; gap: 6px; align-items: flex-start; }
  .err { color: var(--bad); }
  .note { color: var(--warn); font-weight: 600; }
  .banner { position: fixed; bottom: 18px; left: 50%; transform: translateX(-50%); z-index: 45; background: var(--panel); border: 1px solid var(--warn); box-shadow: var(--shadow); border-radius: 10px; padding: 10px 14px; gap: 12px; color: var(--text); }
  .banner :global(svg) { color: var(--warn); }
</style>
