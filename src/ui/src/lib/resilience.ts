// Resilience score: which single points of failure this site still has (ISP, power, config, the
// gateway itself). Pure, on the raw snapshot (src/server/src/ros/queries.rs). Tested in tests/resilience.test.ts.
//
// Each check has a weight; checks tikontrol can't judge (ok: null) leave the score, so a router without
// the `ups` package isn't marked down for it. The gateway check is shown but never scored: tikontrol runs
// one router per site and does no gateway high availability, so that point of failure always stays.

import { cmpVersion } from './security.ts'

export type Check = { id: string; label: string; ok: boolean | null; detail: string; fix?: string; weight: number }
export type Resilience = { score: number | null; level: 'ok' | 'warn' | 'bad'; summary: string; items: Check[] }

const on = (v: unknown) => v === true || v === 'true' || v === 'yes'
const str = (v: unknown) => (typeof v === 'string' ? v : v == null ? '' : String(v))
const isObj = (v: unknown) => !!v && typeof v === 'object' && !Array.isArray(v)
const arr = (v: unknown): string[] => (Array.isArray(v) ? v.map(str) : str(v).split(',')).map((s) => s.trim()).filter(Boolean)

/** Backups older than this count as stale. */
export const BACKUP_DAYS = 30
/** Used memory above this share leaves too little headroom. */
export const MEM_MAX = 0.8

const MON = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec']
/** RouterOS date (+ time) as UTC ms: "2026-01-10 08:46:47", "jan/10/2026 08:46:47" (before 7.10). 1970 = clock never set. */
export function rosTime(date: unknown, time?: unknown): number | undefined {
  const s = `${str(date)} ${str(time)}`.trim()
  let m = s.match(/^(\d{4})-(\d\d)-(\d\d)(?:[ T](\d\d):(\d\d)(?::(\d\d))?)?/)
  let y: number, mo: number, d: number, rest: string[]
  if (m) [y, mo, d, rest] = [+m[1], +m[2] - 1, +m[3], m.slice(4)]
  else {
    m = s.match(/^([a-z]{3})\/(\d\d)\/(\d{4})(?: (\d\d):(\d\d)(?::(\d\d))?)?/i)
    if (!m || !MON.includes(m[1].toLowerCase())) return
    ;[y, mo, d, rest] = [+m[3], MON.indexOf(m[1].toLowerCase()), +m[2], m.slice(4)]
  }
  if (y < 2000) return
  return Date.UTC(y, mo, d, +(rest[0] ?? 0), +(rest[1] ?? 0), +(rest[2] ?? 0))
}

export function resilience(raw: any, now?: number): Resilience {
  const items: Check[] = []
  const add = (c: Check) => items.push(c)

  // ---- ISP: a second way out, and something that notices when the first one fails ----
  const routes = Array.isArray(raw?.routes) ? raw.routes : null
  const defaults = (routes ?? []).filter((r: any) => r?.['dst-address'] === '0.0.0.0/0' && !on(r.disabled) && (str(r['routing-table']) || 'main') === 'main')
  const gws = new Set(defaults.map((r: any) => str(r.gateway).split('%')[0]).filter(Boolean))
  const wans = Array.isArray(raw?.wan) ? new Set(raw.wan.map((w: any) => str(w?.interface)).filter(Boolean)).size : 0
  const n = Math.max(gws.size, wans)
  add({
    id: 'wan2', label: 'Second internet connection', weight: 30, fix: '#/settings/internet',
    ok: routes ? n >= 2 : null,
    detail: !routes ? "tikontrol couldn't read the routes." : n >= 2
      ? `${n} ways to the internet (${n} default routes or WAN ports). If one ISP fails, traffic can take the other.`
      : 'One internet connection: when it goes down, so does everything. A 4G/5G modem on a free port as failover removes this.',
  })
  const watched = defaults.filter((r: any) => str(r['check-gateway']) && str(r['check-gateway']) !== 'none').length
  const netwatch = Array.isArray(raw?.netwatch) ? raw.netwatch.length : null
  add({
    id: 'monitor', label: 'Internet link monitoring', weight: 15, fix: '#/settings/internet',
    ok: routes == null && netwatch == null ? null : watched > 0 || (netwatch ?? 0) > 0,
    detail: watched || netwatch
      ? [watched && `${watched} default route${watched > 1 ? 's' : ''} with check-gateway`, netwatch && `${netwatch} Netwatch check${netwatch > 1 ? 's' : ''}`].filter(Boolean).join(' and ') + ': the router notices a dead link on its own.'
      : n >= 2
        ? 'There is a second route, but nothing checks the first one (no check-gateway, no Netwatch), so the router may not switch when the ISP fails.'
        : 'Nothing on the router watches the internet link (no check-gateway, no Netwatch). tikontrol records outages while it runs, but the router itself can’t react.',
  })

  // ---- configuration: a recent backup ----
  // a query that fails is left out of the snapshot: with no .backup file, unreadable exports leave the check unknown
  const noExports = Array.isArray(raw?.backups) && !raw.backups.length && !Array.isArray(raw?.exports)
  const files = Array.isArray(raw?.backups)
    ? [...raw.backups, ...(Array.isArray(raw.exports) ? raw.exports : []).filter((f: any) => /(^|\/)tik-[\w-]+\.rsc$/.test(str(f?.name)))]
    : null
  const ref = now ?? rosTime(raw?.clock?.date, raw?.clock?.time) ?? Date.now()
  const times = (files ?? []).map((f: any) => rosTime(f?.['last-modified'])).filter((t: number | undefined): t is number => t != null)
  const newest = times.length ? Math.max(...times) : undefined
  const age = newest == null ? undefined : Math.max(0, Math.floor((ref - newest) / 86400000))
  add({
    id: 'backup', label: 'Recent backup', weight: 15, fix: '#/settings/control',
    ok: files == null || noExports ? null : !files.length ? false : age == null ? null : age <= BACKUP_DAYS,
    detail: files == null ? "tikontrol couldn't list the router's files."
      : noExports ? "No .backup file on the router, and tikontrol couldn't list its exports (.rsc), so it can't tell whether there is a recent one."
      : !files.length ? 'No backup or export on the router. If its configuration is lost, it has to be rebuilt by hand.'
      : age == null ? `${files.length} backup file${files.length > 1 ? 's' : ''}, but their dates can't be read (is the router clock set?).`
      : `Newest backup is ${age === 0 ? 'from today' : `${age} day${age > 1 ? 's' : ''} old`}${age > BACKUP_DAYS ? `, older than ${BACKUP_DAYS} days` : ''}. A backup kept only on the router is lost with it: download a copy.`,
  })

  // ---- DNS: a second resolver ----
  const cfg = isObj(raw?.dnsCfg) ? raw.dnsCfg : null
  const servers = new Set([...arr(cfg?.servers), ...arr(raw?.dnsDyn?.['dynamic-servers'])])
  const doh = str(cfg?.['use-doh-server'])
  add({
    id: 'dns', label: 'Second DNS server', weight: 10, fix: '#/settings/internet',
    ok: cfg == null ? null : !doh && servers.size >= 2,
    detail: cfg == null ? "tikontrol couldn't read the DNS settings."
      : doh ? 'Every lookup goes to one DNS-over-HTTPS server. If it is unreachable, names stop resolving for the whole network.'
      : servers.size >= 2 ? `${servers.size} upstream DNS servers: if one fails, the router asks another.`
      : servers.size ? 'Only one upstream DNS server. If it fails, names stop resolving; add a second one.'
      : 'No upstream DNS server is set or learned from the ISP.',
  })

  // ---- power ----
  const ups = Array.isArray(raw?.ups) ? raw.ups.filter((u: any) => !on(u?.disabled)) : null
  add({
    id: 'ups', label: 'UPS', weight: 10,
    ok: ups == null ? null : ups.length > 0,
    detail: ups == null ? "Unknown: the router has no UPS package (or tikontrol can't read it), so it can't tell whether one is connected."
      : ups.length ? `${ups.length} UPS connected to the router: short power cuts don't take the network down.`
      : 'No UPS connected to the router. A small UPS for the router and modem rides out short power cuts. One that is only plugged in, not connected over USB, is invisible to the router.',
  })

  // ---- software ----
  const u = raw?.update ?? {}, rb = raw?.routerboard ?? {}
  const latest = str(u['latest-version']), installed = str(u['installed-version']) || str(raw?.resource?.version).split(' ')[0]
  const cur = str(rb['current-firmware']), up = str(rb['upgrade-firmware'])
  const osKnown = !!(latest && installed), rbKnown = !!(cur && up)
  const osOld = osKnown && cmpVersion(latest, installed) > 0, rbOld = rbKnown && cmpVersion(up, cur) > 0
  add({
    id: 'firmware', label: 'Software up to date', weight: 10, fix: '#/settings/control',
    ok: !osKnown && !rbKnown ? null : !osOld && !rbOld,
    detail: !osKnown && !rbKnown ? "tikontrol couldn't read the installed and latest versions."
      : osOld ? `RouterOS ${latest} is available (you run ${installed}). Updates fix bugs that can crash or hang the router.${rbOld ? ` RouterBOOT ${up} is waiting for a reboot too.` : ''}`
      : rbOld ? `RouterBOOT ${cur} → ${up} is ready and applies on the next reboot.`
      : osKnown ? `RouterOS ${installed} is the latest on this channel.` : 'RouterBOOT is current. tikontrol has no "latest version" yet: check for updates.',
  })

  // ---- the gateway's own headroom ----
  const total = +raw?.resource?.['total-memory'], free = +raw?.resource?.['free-memory']
  const used = total > 0 && free >= 0 ? 1 - free / total : null
  add({
    id: 'memory', label: 'Memory headroom', weight: 10,
    ok: used == null ? null : used <= MEM_MAX,
    detail: used == null ? "tikontrol couldn't read the router's memory."
      : `${Math.round(used * 100)}% of memory used${used > MEM_MAX ? `: above ${MEM_MAX * 100}%, a traffic spike or a big list can run it out and make it restart.` : ', enough headroom.'}`,
  })

  // ---- the honest one: never scored, never fixed by tikontrol ----
  add({
    id: 'gateway', label: 'Gateway redundancy', weight: 0, ok: false,
    detail: 'This router is the only gateway: if it fails, the network is down. tikontrol manages one router per site and does not set up gateway high availability (a second router with VRRP), so this point of failure always stays.',
  })

  const scored = items.filter((c) => c.weight > 0 && c.ok != null)
  const all = scored.reduce((s, c) => s + c.weight, 0)
  const score = all ? Math.round((scored.reduce((s, c) => s + (c.ok ? c.weight : 0), 0) / all) * 100) : null
  const gaps = scored.filter((c) => !c.ok).sort((a, b) => b.weight - a.weight)
  const level = score == null ? 'warn' : score >= 80 ? 'ok' : score >= 50 ? 'warn' : 'bad'
  const summary = score == null ? "Not enough router data to judge the network's resilience."
    : !gaps.length ? 'No single point of failure found apart from the router itself.'
    : `Missing: ${gaps[0].label.toLowerCase()}${gaps.length > 1 ? ` and ${gaps.length - 1} more` : ''}.`
  return { score, level, summary, items }
}
