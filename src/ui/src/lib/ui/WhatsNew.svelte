<script lang="ts" module>
  // The "What's new" card (lib/whatsnew.ts): shown once after an upgrade to a new major release, and from
  // Settings → System → About. The version it was shown for is stored only when the card is closed, so a reload
  // before pressing Continue shows it again.
  import { cardFor, earlier, latest, type Release } from '../whatsnew'
  import { VERSION } from '../version'

  const KEY = 'tik.whatsNewSeen'
  export const whatsNew = $state<{ open: Release | null }>({ open: null })
  const seen = () => { try { return localStorage.getItem(KEY) } catch { return null } }
  const remember = () => { try { localStorage.setItem(KEY, VERSION) } catch { /* private mode: shown again next time */ } }

  /** After sign-in: open the card if this browser last ran an older release line; otherwise just note the version. */
  export function checkWhatsNew() {
    // 0.1.0 stored no version, so a browser without one is taken as coming from 0.1.0 (a fresh install then sees the
    // current card once, as an introduction)
    const card = cardFor(VERSION, seen() ?? '0.1.0')
    if (card) whatsNew.open = card
    else remember()
  }
  /** The current version's card for Settings, or null before the first major release has one. */
  export const currentCard = () => latest(VERSION)
  /** Older releases' cards, newest first. */
  export const earlierCards = () => earlier(VERSION)
</script>

<script lang="ts">
  import { onMount, tick } from 'svelte'
  import Icon from '../Icon.svelte'

  let { release }: { release: Release } = $props()
  let card: HTMLDivElement
  let button: HTMLButtonElement
  const id = `whatsnew-${Math.random().toString(36).slice(2, 8)}`
  const short = $derived(release.version.replace(/^(\d+)\.(\d+)\.0$/, '$1.$2'))
  const date = $derived(new Date(`${release.date}T00:00:00Z`).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' }))

  onMount(() => {
    const back = document.activeElement as HTMLElement | null
    tick().then(() => button?.focus())
    return () => { if (back?.isConnected) back.focus() }
  })

  function close() { remember(); whatsNew.open = null }

  // keep Tab inside the card; Escape closes it like Continue
  function keydown(e: KeyboardEvent) {
    if (e.key === 'Escape') { e.preventDefault(); close(); return }
    if (e.key !== 'Tab') return
    const f = [...card.querySelectorAll<HTMLElement>('button, [href], [tabindex]:not([tabindex="-1"])')]
    if (!f.length) return
    const first = f[0], last = f[f.length - 1]
    if (!card.contains(document.activeElement)) { e.preventDefault(); first.focus() }
    else if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus() }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus() }
  }
</script>

<svelte:window onkeydown={keydown} />
<div class="scrim" aria-hidden="true"></div>
<div class="card" bind:this={card} role="dialog" aria-modal="true" aria-labelledby="{id}-t" aria-describedby="{id}-d">
  <h2 id="{id}-t">What’s new in tikontrol {short}</h2>
  <p class="meta" id="{id}-d">Version {release.version} · {date}</p>
  <ul>
    {#each release.items as it, i}
      <li>
        <span class="ic" style:--c="var(--series-{(i % 8) + 1})"><Icon name={it.icon} size={22} /></span>
        <div><b>{it.title}</b><span>{it.text}</span></div>
      </li>
    {/each}
  </ul>
  <button class="go" bind:this={button} onclick={close}>Continue</button>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 50; background: color-mix(in srgb, var(--bg) 55%, #0009); backdrop-filter: blur(6px); }
  .card {
    position: fixed; z-index: 51; top: 50%; left: 50%; transform: translate(-50%, -50%);
    width: min(480px, calc(100vw - 32px)); max-height: calc(100vh - 32px); overflow-y: auto; box-sizing: border-box;
    padding: 40px 36px 28px; background: var(--panel); color: var(--text); border: 1px solid var(--line);
    border-radius: 22px; box-shadow: var(--shadow);
  }
  h2 { margin: 0; font-size: 26px; line-height: 1.2; font-weight: 750; letter-spacing: -.02em; color: var(--text); text-align: center; }
  .meta { margin: 8px 0 28px; text-align: center; color: var(--muted); font-size: 12px; }
  ul { list-style: none; margin: 0 0 32px; padding: 0; display: flex; flex-direction: column; gap: 20px; }
  li { display: flex; gap: 16px; align-items: flex-start; }
  .ic { flex: none; width: 44px; height: 44px; border-radius: 50%; display: grid; place-items: center; color: var(--c); background: color-mix(in srgb, var(--c) 16%, transparent); }
  li div { display: flex; flex-direction: column; gap: 2px; min-width: 0; padding-top: 2px; }
  li b { font-size: 14px; font-weight: 650; }
  li span { color: var(--muted); font-size: 13px; line-height: 1.4; }
  .go { display: block; width: 100%; padding: 12px; border: 0; border-radius: 12px; background: var(--accent-bg); color: #fff; font: 600 15px var(--font); cursor: pointer; }
  .go:hover { filter: brightness(1.08); }
  .go:focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; }
  @media (prefers-reduced-motion: no-preference) {
    .scrim { animation: fade .25s ease-out; }
    .card { animation: rise .35s cubic-bezier(.2, .8, .2, 1); }
  }
  @keyframes fade { from { opacity: 0; } }
  @keyframes rise { from { opacity: 0; transform: translate(-50%, -46%) scale(.97); } }
</style>
