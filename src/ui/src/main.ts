import { mount } from 'svelte'
import './app.css'
import { api, boot, preload } from './lib/backend'
import { applyTheme } from './lib/themes'
import './lib/lang.svelte' // sets <html lang> before any page shows

// Decide what to show before the app (and data.ts, which reads the first snapshot) is loaded.
const target = document.getElementById('app')!
const stored = (k: string, d: string) => { try { return String(JSON.parse(localStorage.getItem(k) ?? '') ?? d) } catch { return d } }
const q = new URLSearchParams(location.search)
const auto = !q.has('theme') && stored('tik.themeAuto', 'false') === 'true'
const mode = auto ? (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light') : q.get('theme') ?? stored('tik.theme', 'light')
applyTheme(document.documentElement, mode === 'light' ? 'light' : 'dark', q.get('palette') ?? stored('tik.palette', ''), q.get('design') ?? stored('tik.design', ''))

// a VPN invite link (/invite#<token>): its own page, no sign-in and no app data
if (location.pathname === '/invite') {
  mount((await import('./pages/Invite.svelte')).default, { target })
} else {
  const b = await boot().catch((e) => ({ mode: 'error' as const, error: String(e) }))
  if (b.mode === 'login') mount((await import('./pages/Login.svelte')).default, { target })
  else if (b.mode === 'setup') mount((await import('./pages/Setup.svelte')).default, { target, props: { step: 'admin', hint: b.hint } })
  else if (b.mode === 'router') mount((await import('./pages/Setup.svelte')).default, { target, props: { step: 'router', me: b.me } })
  else if (b.mode === 'error') target.textContent = `tikontrol: ${b.error}`
  else {
    if (b.mode === 'app') {
      preload.snapshot = b.snapshot
      // device identification on/off decides how data.ts builds the client list
      preload.disc = await api('/discovery').catch(() => null)
      // tikontrol's own address toward the router: its container and an old lease show as one client (lib/selfclient.ts)
      preload.self = (await api<{ selfAddress?: string | null }>('/router').catch(() => null))?.selfAddress ?? null
    }
    mount((await import('./App.svelte')).default, { target })
  }
}
