// Live state. With the tikontrol server the numbers arrive over Server-Sent Events (/api/v1/live)
// and history comes from its store; in the mockup they are a random walk around the snapshot values.
import { clients, internet, router, isBackend } from './data'
import { api, site, ApiError, session } from './backend'
import type { TwinPrefs } from './twin'
import { atLeast } from './roles'
import { applyTheme, cleanTweaks, designs, palettes, DEFAULT_DESIGN, DEFAULT_PALETTE, type Tweaks } from './themes'

const N = 120 // seconds of history in the WAN chart
const now = () => Math.floor(Date.now() / 1000)
const walk = (v: number, base: number, spread = 0.12) => Math.max(0, v + (Math.random() - 0.5) * base * spread + (base - v) * 0.05)

// Share of WAN traffic per client, from their byte counters (wired clients get a small share)
const total = clients.reduce((s, c) => s + c.bytesDown + c.bytesUp, 0) || 1
const share = Object.fromEntries(clients.map((c) => [c.mac, c.wired ? 0.04 : (c.bytesDown + c.bytesUp) / total]))

const history = (base: number) => { let v = base; return Array.from({ length: N }, () => (v = walk(v, base))) }

export const live = $state({
  t: Array.from({ length: N }, (_, i) => now() - N + i),
  rx: history(internet.rx || 1e6),
  tx: history(internet.tx || 2e5),
  cpu: router.cpuLoad,
  /** memory % and board temperature (°C, null = no sensor) from the server's sampler */
  mem: null as number | null,
  temp: null as number | null,
  rate: Object.fromEntries(clients.map((c) => [c.mac, { rx: 0, tx: 0 }])) as Record<string, { rx: number; tx: number }>,
  wanUp: true,
})

function push(rx: number, tx: number, t = now()) {
  live.t = [...live.t.slice(1), t]
  live.rx = [...live.rx.slice(1), rx]
  live.tx = [...live.tx.slice(1), tx]
}

if (isBackend) {
  live.rx = live.rx.map(() => 0)
  live.tx = live.tx.map(() => 0)
  const es = new EventSource(site ? `/api/v1/live?site=${encodeURIComponent(site)}` : '/api/v1/live')
  es.onmessage = (m) => {
    try {
      const f = JSON.parse(m.data)
      push(f.rx, f.tx, f.t)
      live.cpu = f.cpu
      live.mem = typeof f.mem === 'number' ? Math.round(f.mem) : null
      live.temp = typeof f.temp === 'number' ? Math.round(f.temp) : null
      live.wanUp = f.wanUp
      // rates are keyed by MAC from the router: only numbers are taken from them
      for (const [mac, r] of Object.entries(f.rate ?? {}) as [string, any][]) live.rate[mac] = { rx: +r.rx || 0, tx: +r.tx || 0 }
    } catch { /* ignore a malformed frame */ }
  }
} else setInterval(() => {
  const rx = walk(live.rx.at(-1)!, internet.rx || 1e6)
  const tx = walk(live.tx.at(-1)!, internet.tx || 2e5)
  push(rx, tx)
  live.cpu = Math.round(walk(live.cpu, router.cpuLoad + 3, 0.6))
  for (const c of clients) live.rate[c.mac] = { rx: rx * share[c.mac] * (0.5 + Math.random()), tx: tx * share[c.mac] * (0.5 + Math.random()) }
}, 1000)

// ---------- local prefs (aliases live in our DB in the real app) ----------
const load = <T>(k: string, d: T): T => { try { return JSON.parse(localStorage.getItem(k) ?? '') } catch { return d } }
const q = new URLSearchParams(location.search) // ?theme= ?palette= ?design= for screenshots
export const prefs = $state({
  aliases: load<Record<string, string>>('tik.aliases', {}),
  theme: (q.get('theme') as 'dark' | 'light' | null) ?? load<'dark' | 'light'>('tik.theme', 'light'),
  // Colour and design theme (lib/themes.ts). Unknown names from storage fall back to the defaults.
  palette: ((p: string) => (Object.hasOwn(palettes, p) ? p : DEFAULT_PALETTE))(q.get('palette') ?? load<string>('tik.palette', DEFAULT_PALETTE)),
  design: ((d: string) => (Object.hasOwn(designs, d) ? d : DEFAULT_DESIGN))(q.get('design') ?? load<string>('tik.design', DEFAULT_DESIGN)),
  // per-browser fine-tuning on top of the design: corners, spacing, card edges, font, icon lines
  tweaks: (q.has('design') ? {} : cleanTweaks(load<unknown>('tik.tweaks', {}))) as Tweaks,
  // follow the OS light/dark setting; off by default, so new browsers get the light Router admin look
  auto: q.has('theme') ? false : load<boolean>('tik.themeAuto', false),
  showRos: load<boolean>('tik.showRos', false),
  icons: load<Record<string, string>>('tik.icons', {}),
  notes: load<Record<string, string>>('tik.notes', {}),
  // short labels per client for filtering and search (MAC -> tags; the server allows 8 of 1-24 characters)
  tags: load<Record<string, string[]>>('tik.tags', {}),
  // a 64x64 picture per client, scaled in this browser (MAC -> PNG/JPEG/WebP data URL); never sent anywhere but our server
  photos: load<Record<string, string>>('tik.photos', {}),
  // example groups only without the server; with it the groups come from /prefs and a router starts with none
  groups: isBackend ? [] as { name: string; limit: string; members: string[] }[] : load<{ name: string; limit: string; members: string[] }[]>('tik.groups', [{ name: 'Family', limit: '', members: [] }, { name: 'IoT', limit: '10M/10M', members: [] }]),
  hidden: load<string[]>('tik.hidden', []),
  // dashboard layout: card ids in order, and the hidden ones (pages/Dashboard.svelte)
  cardOrder: load<string[]>('tik.cardOrder', []),
  hiddenCards: load<string[]>('tik.hiddenCards', []),
  // cards drawn full width (Internet Activity by default)
  wideCards: load<string[]>('tik.wideCards', ['activity']),
  portProfiles: load<{ name: string; native: number; tagged: number[] }[]>('tik.portProfiles', []),
  // site-wide IPv4 supernet new networks are suggested from ('' = none; lib/pool.ts supernetProblem)
  supernet: load<string>('tik.supernet', ''),
  // one-click switch provisioning rules (lib/provision.ts), at most 20
  provision: load<{ board: string; uplink: string; pvid: number; tagged: number[] }[]>('tik.provision', []),
  // digital twin rack (lib/twin.ts): unit order and hand-placed appliances
  twin: load<TwinPrefs>('tik.twin', { order: [], appliances: [] }),
})
// Names, icons, notes, tags, photos, groups, hidden clients, the dashboard layout and the rack live on the server when there is one (shared by every
// browser and by MCP); the theme (mode, palette, design) and "show RouterOS" stay per browser, which is
// per user as long as people don't share a browser profile.
const SHARED = ['aliases', 'icons', 'notes', 'tags', 'photos', 'groups', 'hidden', 'cardOrder', 'hiddenCards', 'wideCards', 'portProfiles', 'supernet', 'provision', 'twin'] as const
let loaded = !isBackend
if (isBackend) api('/prefs').then((p) => { for (const k of SHARED) if (p?.[k]) (prefs as any)[k] = p[k]; loaded = true }).catch(() => (loaded = true))
const dark = matchMedia('(prefers-color-scheme: dark)')
const follow = () => { if (prefs.auto) prefs.theme = dark.matches ? 'dark' : 'light' }
dark.addEventListener('change', follow)
$effect.root(() => { $effect(follow) })
let saveTimer: ReturnType<typeof setTimeout> | undefined
/** Why the last save of the shared prefs failed ('' once saved). The change stays in this browser and goes out again with
 * the next change, or by itself after a network error; it is lost on reload until then. Shown by ClientDrawer. */
export const prefsSave = $state({ error: '' })
function pushPrefs(body: unknown) {
  api('/prefs', { method: 'PUT', body }).then(() => (prefsSave.error = '')).catch((e) => {
    // the server says which check failed (tags, photos, size...) in its own fixed words, never our text back
    const refused = e instanceof ApiError && e.status >= 400 && e.status < 500
    prefsSave.error = refused && e.status === 403 ? `Not saved: ${e.message}. Only an admin can change the site-wide settings (supernet, provisioning rules, port profiles); undo the change.`
      : refused ? `Not saved: ${e.message}. Undo the last change and try again.` : 'Not saved: tikontrol could not be reached. Trying again in 15 seconds.'
    if (!refused) { clearTimeout(saveTimer); saveTimer = setTimeout(() => pushPrefs(body), 15_000) }
  })
}
$effect.root(() => {
  $effect(() => {
    localStorage.setItem('tik.theme', JSON.stringify(prefs.theme))
    localStorage.setItem('tik.themeAuto', JSON.stringify(prefs.auto))
    localStorage.setItem('tik.palette', JSON.stringify(prefs.palette))
    localStorage.setItem('tik.design', JSON.stringify(prefs.design))
    localStorage.setItem('tik.tweaks', JSON.stringify(prefs.tweaks))
    localStorage.setItem('tik.showRos', JSON.stringify(prefs.showRos))
    applyTheme(document.documentElement, prefs.theme, prefs.palette, prefs.design, { ...prefs.tweaks })
  })
  $effect(() => {
    const shared = JSON.stringify(Object.fromEntries(SHARED.map((k) => [k, prefs[k]])))
    if (!isBackend) { for (const k of SHARED) localStorage.setItem(`tik.${k}`, JSON.stringify(prefs[k])); return }
    if (!loaded) return
    clearTimeout(saveTimer)
    saveTimer = setTimeout(() => pushPrefs(JSON.parse(shared)), 600)
  })
})
/** Whether this user may change the site-wide prefs (supernet, provisioning rules, port profiles): the server refuses
 *  roles below site admin with 403. Everyone may in the mockup. */
export const canEditShared = () => !isBackend || atLeast(session.me?.role, 'site-admin')
/** Set by discovery.svelte.ts: the name a client announces (mDNS/UPnP/DHCP) when the router knows none, cleaned. */
export const announced = { of: (_c: { mac: string; name: string }): string | undefined => undefined }
/** Your alias, else the name the router knows, else the one the device announces, else the generated "Maker 12:34". */
export const displayName = (c: { mac: string; name: string }) => prefs.aliases[c.mac] || announced.of(c) || c.name
/** The shown name is what the device announced about itself (untrusted, so the UI marks it "(announced)"). */
export const isAnnounced = (c: { mac: string; name: string }) => !prefs.aliases[c.mac] && !!announced.of(c)
export const iconOf = (c: { mac: string; kind: string }) => prefs.icons[c.mac] || c.kind
export const tagsOf = (mac: string): string[] => prefs.tags[mac] ?? []
/** Bytes the shared prefs take as JSON: the server refuses more than 200 000 (api.rs put_prefs). */
export const sharedSize = () => new TextEncoder().encode(JSON.stringify(Object.fromEntries(SHARED.map((k) => [k, prefs[k]])))).length
export const PREFS_MAX = 200_000

// ---------- Internet Activity history ----------
// ponytail: synthetic until the backend stores samples (SQLite, PLAN §2). Seeded so it doesn't reshuffle on every render.
export type Range = '1H' | '1D' | '1W'
type Peak = { rx: number; tx: number }
type Series = { t: number[]; clients: number[]; rx: number[]; tx: number[]; peak?: Peak; peakAll?: Peak }
const stored = $state<Partial<Record<Range, Series>>>({})
const fetched: Partial<Record<Range, number>> = {}
function fromServer(range: Range): Series {
  if (!fetched[range] || Date.now() - fetched[range]! > 60_000) {
    fetched[range] = Date.now()
    api<Series>(`/history?range=${range}`).then((s) => (stored[range] = s)).catch(() => {})
  }
  const s = stored[range] ?? { t: [], clients: [], rx: [], tx: [] }
  if (!s.rx.length) return s
  return { ...s, rx: [...s.rx.slice(0, -1), live.rx.at(-1) ?? 0], tx: [...s.tx.slice(0, -1), live.tx.at(-1) ?? 0] }
}
const seeded = (seed: number) => () => ((seed = (seed * 1664525 + 1013904223) % 4294967296) / 4294967296)
const online = clients.filter((c) => c.online).length
const peakOf = (s: { rx: (number | null)[]; tx: (number | null)[] }): Peak => ({ rx: Math.max(0, ...s.rx.map(Number)), tx: Math.max(0, ...s.tx.map(Number)) })
/** The series plus its peak down/up (this range) and peakAll (all stored history; the mockup uses its 1W data). */
export function activity(range: Range): Series & { peak: Peak; peakAll: Peak } {
  if (isBackend) {
    const s = fromServer(range)
    return { ...s, peak: s.peak ?? peakOf(s), peakAll: s.peakAll ?? peakOf(s) }
  }
  const s = synth(range), p = peakOf(s), w = peakOf(synth('1W'))
  return { ...s, peak: p, peakAll: { rx: Math.max(p.rx, w.rx), tx: Math.max(p.tx, w.tx) } }
}
function synth(range: Range) {
  const [n, step] = { '1H': [60, 60], '1D': [96, 900], '1W': [168, 3600] }[range]
  const rnd = seeded(n), end = Math.floor(Date.now() / 1000 / step) * step
  const t: number[] = [], cl: number[] = [], rx: number[] = [], tx: number[] = []
  let c = online
  for (let i = 0; i < n; i++) {
    const ts = end - (n - 1 - i) * step
    const hour = new Date(ts * 1000).getHours()
    const day = hour >= 7 && hour <= 23 ? 1 : 0.55 // fewer devices overnight
    if (rnd() < 0.25) c = Math.round(Math.max(2, Math.min(online + 3, online * day + (rnd() - 0.5) * 4)))
    const spike = rnd() < 0.04 ? 8 + rnd() * 25 : 1 // occasional downloads, like a real home
    t.push(ts); cl.push(c)
    rx.push((internet.rx || 1e6) * day * (0.12 + rnd() * 0.3) * spike)
    tx.push((internet.tx || 2e5) * day * (0.1 + rnd() * 0.25) * (spike > 1 ? 2 : 1))
  }
  rx[n - 1] = live.rx.at(-1) ?? rx[n - 1]
  tx[n - 1] = live.tx.at(-1) ?? tx[n - 1]
  return { t, clients: cl, rx, tx }
}
// Internet health bar (-12h → now): 48 slots of 15 min. From stored samples with the server ('none' = no data yet).
export const health = $state<string[]>(Array.from({ length: 48 }, (_, i) => (isBackend ? 'none' : i === 7 ? 'warn' : 'ok')))
// ISP status: WAN uptime % and outages over stored minutes (server: live::isp_status). Mockup: made-up demo values.
export type Isp = { since: number | null; minutes: number; downMinutes: number; uptime: number | null; count: number; outages: { start: number; secs: number; ongoing: boolean }[] }
const demoT = Math.floor(Date.now() / 1000 / 60) * 60
export const isp = $state<Isp>(isBackend
  ? { since: null, minutes: 0, downMinutes: 0, uptime: null, count: 0, outages: [] }
  : { since: demoT - 7 * 86400, minutes: 10080, downMinutes: 6, uptime: 99.94, count: 2, outages: [{ start: demoT - 9 * 3600, secs: 240, ongoing: false }, { start: demoT - 3 * 86400, secs: 120, ongoing: false }] })
const refreshHealth = () => {
  api<Isp>('/health/isp').then((v) => Object.assign(isp, v)).catch(() => {})
  return api<string[]>('/health/internet').then((h) => health.splice(0, health.length, ...h)).catch(() => {})
}
if (isBackend) { refreshHealth(); setInterval(refreshHealth, 5 * 60_000) }
