// One client's history in one list (ClientDrawer → Timeline): joins and leaves, roaming, first/last seen, its busiest
// hours, top destinations and the router log rows about it, newest first and grouped by local day.
// Event text, hostnames and destination names come from the router and other devices: they are only matched and
// rendered as text, never as HTML.
import { macOf, type Ev } from './events.ts'

export type Kind = 'join' | 'leave' | 'roam' | 'seen' | 'traffic' | 'apps' | 'event'
export type Entry = {
  t: number // unix seconds
  kind: Kind
  text: string
  level: 'info' | 'warning' | 'error'
  /** traffic: bytes in that hour */
  down?: number
  up?: number
  /** apps: top destinations (name or address) and their bytes */
  items?: { name: string; bytes: number }[]
}
export type Day = { day: string; entries: Entry[]; down: number; up: number }

/** The type filter in the UI: each choice covers one or more kinds. */
export const FILTERS = {
  connections: { label: 'Connections', kinds: ['join', 'leave', 'roam', 'seen'] },
  traffic: { label: 'Traffic', kinds: ['traffic'] },
  apps: { label: 'Destinations', kinds: ['apps'] },
  events: { label: 'Log', kinds: ['event'] },
} as const satisfies Record<string, { label: string; kinds: readonly Kind[] }>
export type Filter = keyof typeof FILTERS

export type Input = {
  mac: string
  online?: boolean
  /** every client, to tell which log rows are about this one (events.ts macOf) */
  clients?: { mac: string; name?: string }[]
  /** router log rows (lib/data.ts events), any client */
  events?: Ev[]
  /** joins and leaves from the router log, oldest first (Client.bandLog) */
  bandLog?: { time: string; iface: string; band?: string; joined: boolean; signal: number }[]
  /** events the server stored for this MAC (/history/client), e.g. "roamed from wlan1 to wlan2" */
  stored?: { t: number; cat: string; text: string; level?: string }[]
  /** when the server first and last saw this MAC */
  seen?: { first: number; last: number } | null
  /** stored hourly bytes [unix hour, down, up] */
  hours?: [number, number, number][]
  /** how many of the busiest hours to show (default 3) */
  peaks?: number
  /** top destinations from the flow collector, and since when it collected them */
  destinations?: { name: string | null; ip: string; bytes: number }[]
  flowsSince?: number
  /** unix seconds, for log times without a date and for the destinations entry */
  now?: number
}

const MONTHS = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec']

/** A router log time in local time: "2026-01-10 08:00:00", "jan/10 08:00:00" or "08:00:00" (today). A log time can't be
 * in the future: "dec/31 23:50:00" read on 2 January is last year's, "23:50:00" read just after midnight is yesterday's
 * (a little ahead is clock skew between router and browser, left as it is). */
export function parseTime(s: string, now = Date.now() / 1000): number | undefined {
  const at = (y: number, mo: number, d: number, h: string, mi: string, se: string) => {
    const t = new Date(y, mo, d, +h, +mi, +se).getTime() / 1000
    return Number.isFinite(t) ? t : undefined
  }
  const today = new Date(now * 1000)
  let m = s.match(/^(\d{4})-(\d\d)-(\d\d)[ T](\d\d):(\d\d):(\d\d)$/)
  if (m) return at(+m[1], +m[2] - 1, +m[3], m[4], m[5], m[6])
  m = s.match(/^([a-z]{3})\/(\d\d)(?:\/(\d{4}))? (\d\d):(\d\d):(\d\d)$/i)
  if (m && MONTHS.includes(m[1].toLowerCase())) {
    const mo = MONTHS.indexOf(m[1].toLowerCase())
    if (m[3]) return at(+m[3], mo, +m[2], m[4], m[5], m[6])
    const t = at(today.getFullYear(), mo, +m[2], m[4], m[5], m[6])
    return t !== undefined && t > now + 86_400 ? at(today.getFullYear() - 1, mo, +m[2], m[4], m[5], m[6]) : t
  }
  m = s.match(/^(\d\d):(\d\d):(\d\d)$/)
  if (m) {
    const t = at(today.getFullYear(), today.getMonth(), today.getDate(), m[1], m[2], m[3])
    return t !== undefined && t > now + 3600 ? at(today.getFullYear(), today.getMonth(), today.getDate() - 1, m[1], m[2], m[3]) : t
  }
  return undefined
}

/** Local calendar day of a unix time, YYYY-MM-DD. */
export function dayOf(t: number): string {
  const d = new Date(t * 1000)
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`
}

const lvl = (l?: string): Entry['level'] => (l === 'error' || l === 'warning' ? l : 'info')
/** What a log or stored event says happened to the client, and where (band or interface). Matched on the fixed end
 * tikontrol and RouterOS put after the client's name, never on words anywhere: a hostname like "left-tablet" or
 * "roaming-phone" must not turn a row into a leave or a roam. The greedy `^.*` takes the last match, after the name. */
function kindOf(text: string): { kind: Kind; where?: string } {
  let m = text.match(/^.* (joined|left) ([^()]+) \(-?\d+ dBm\)$/) // lib/data.ts: "<name> joined 5 GHz (-60 dBm)"
  if (m) return { kind: m[1] === 'joined' ? 'join' : 'leave', where: m[2] }
  m = text.match(/^[0-9A-F]{2}(?::[0-9A-F]{2}){5}@([\w-]+): (connected|disconnected)\b/i) // a raw RouterOS wifi line
  if (m) return { kind: m[2].toLowerCase() === 'connected' ? 'join' : 'leave', where: m[1] }
  m = text.match(/^.* (?:joined for the first time|connected) \(([\w-]+)\)$/) // live.rs: "<name> connected (wlan1)"
  if (m) return { kind: 'join', where: m[1] }
  m = text.match(/^(?:.* )?roamed from ([\w-]+) to ([\w-]+)$/) // live.rs: "<name> roamed from wlan1 to wlan2"
  if (m) return { kind: 'roam', where: m[2] }
  if (/^.* disconnected$/.test(text)) return { kind: 'leave' } // live.rs: "<name> disconnected"
  return { kind: 'event' }
}

/** Merge everything known about one client into days (newest first), each with its entries newest first. */
export function timeline(input: Input): Day[] {
  const now = input.now ?? Date.now() / 1000
  const mac = input.mac.toUpperCase()
  const out: Entry[] = []
  const where = new Map<Entry, string>() // band or interface of a join, leave or roam, for the duplicate check below
  const add = (e: Entry, at?: string) => { out.push(e); if (at) where.set(e, at) }
  for (const l of input.bandLog ?? []) {
    const t = parseTime(l.time, now)
    if (t !== undefined) add({ t, kind: l.joined ? 'join' : 'leave', level: 'info', text: `${l.joined ? 'Joined' : 'Left'} ${l.band ?? l.iface}${l.band ? ` on ${l.iface}` : ''} (${l.signal} dBm)` }, l.band ?? l.iface)
  }
  for (const e of input.stored ?? []) if (Number.isFinite(e.t)) { const k = kindOf(e.text); add({ t: e.t, kind: k.kind, level: lvl(e.level), text: e.text }, k.where) }
  for (const e of input.events ?? []) {
    if (macOf(e, input.clients ?? [{ mac }]) !== mac) continue
    const t = parseTime(e.time, now)
    const k = kindOf(e.text)
    if (t !== undefined) add({ t, kind: k.kind, level: lvl(e.level), text: e.text }, k.where)
  }
  if (input.seen) {
    out.push({ t: input.seen.first, kind: 'seen', level: 'info', text: 'First seen by tikontrol' })
    if (!input.online && input.seen.last > input.seen.first) out.push({ t: input.seen.last, kind: 'seen', level: 'info', text: 'Last seen' })
  }
  const hours = (input.hours ?? []).filter(([t, d, u]) => Number.isFinite(t) && d + u > 0)
  for (const [t, down, up] of [...hours].sort((a, b) => b[1] + b[2] - (a[1] + a[2])).slice(0, input.peaks ?? 3)) {
    out.push({ t, kind: 'traffic', level: 'info', text: 'Busy hour', down, up })
  }
  const dest = (input.destinations ?? []).filter((d) => d.bytes > 0).sort((a, b) => b.bytes - a.bytes).slice(0, 5)
  if (dest.length) out.push({ t: now, kind: 'apps', level: 'info', text: input.flowsSince ? 'Top destinations since flows started' : 'Top destinations', items: dest.map((d) => ({ name: d.name || d.ip, bytes: d.bytes })) })

  // the same join or leave often arrives twice (the parsed log and the log row itself): keep the first one. Same
  // second, same band or interface (or the same text); a leave from 2.4 GHz and a join on 5 GHz in one second both stay
  const seenKey = new Set<string>()
  const unique = out.filter((e) => {
    if (e.kind !== 'join' && e.kind !== 'leave' && e.kind !== 'roam') return true
    const k = `${e.kind}@${Math.floor(e.t)}@${where.get(e) ?? e.text}`
    if (seenKey.has(k)) return false
    seenKey.add(k)
    return true
  })
  // newest first; rows in the same second keep their source order, reversed (the log's later line on top)
  const order = new Map(unique.map((e, i) => [e, i]))
  unique.sort((a, b) => b.t - a.t || order.get(b)! - order.get(a)!)

  const days: Day[] = []
  for (const e of unique) {
    const day = dayOf(e.t)
    if (days.at(-1)?.day !== day) days.push({ day, entries: [], down: 0, up: 0 })
    days.at(-1)!.entries.push(e)
  }
  // each day's total traffic from every stored hour, not only the busy ones shown
  for (const [t, d, u] of hours) {
    const day = days.find((x) => x.day === dayOf(t))
    if (day) { day.down += d; day.up += u }
  }
  return days
}

/** Only the entries of the chosen filters; days left empty are dropped. No filter chosen shows everything. */
export function only(days: Day[], filters: Filter[]): Day[] {
  if (!filters.length) return days
  const kinds = new Set<Kind>(filters.flatMap((f) => FILTERS[f].kinds))
  return days.map((d) => ({ ...d, entries: d.entries.filter((e) => kinds.has(e.kind)) })).filter((d) => d.entries.length)
}
