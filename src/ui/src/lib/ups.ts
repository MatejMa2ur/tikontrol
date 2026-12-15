// UPS thresholds (/system/ups offline-time, min-runtime) and the RouterOS durations they are written in.
// min-runtime defaults to never (hibernate at the UPS's battery-low signal); offline-time 0 waits for min-runtime only.
// Pure, tested in tests/ups.test.ts.

/** RouterOS duration → seconds: "5m", "0s", "1h30m", "1w2d", "00:20:00", "1d00:05:00", a plain number of seconds. undefined = unreadable. */
export function rosDuration(v: unknown): number | undefined {
  if (typeof v === 'number') return Number.isFinite(v) && v >= 0 ? Math.floor(v) : undefined
  const s = String(v ?? '').trim().toLowerCase()
  if (!s) return undefined
  if (/^\d+$/.test(s)) return +s
  const clock = /^(?:(\d+)w)?(?:(\d+)d)?(\d+):(\d\d):(\d\d)(?:\.\d+)?$/.exec(s)
  if (clock) return (+(clock[1] ?? 0)) * 604800 + (+(clock[2] ?? 0)) * 86400 + +clock[3] * 3600 + +clock[4] * 60 + +clock[5]
  if (!/^(\d+(w|d|h|ms|m|s))+$/.test(s)) return undefined
  let t = 0
  for (const [, n, u] of s.matchAll(/(\d+)(w|d|h|ms|m|s)/g)) t += u === 'ms' ? 0 : +n * { w: 604800, d: 86400, h: 3600, m: 60, s: 1 }[u as 'w']
  return t
}

export const OFFLINE_MAX = 1440
export const RUNTIME_MAX = 120

/** A threshold: whole minutes, or 'never' (RouterOS writes "never"). */
export type Limit = number | 'never'

/** "never" → 'never', a duration → whole minutes, anything else → undefined */
export function rosLimit(v: unknown): Limit | undefined {
  if (typeof v === 'string' && v.trim().toLowerCase() === 'never') return 'never'
  const s = rosDuration(v)
  return s === undefined ? undefined : Math.round(s / 60)
}

/** A UPS row's thresholds (RouterOS defaults when unreadable: offline-time 0, min-runtime never). */
export function thresholds(row: any): { offline: Limit; runtime: Limit; known: boolean } {
  const o = rosLimit(row?.['offline-time']), r = rosLimit(row?.['min-runtime'])
  return { offline: o ?? 0, runtime: r ?? 'never', known: o !== undefined && r !== undefined }
}

/** Why the values can't be sent ('' = fine). */
export function thresholdProblem(offline: Limit, runtime: Limit): string {
  if (offline !== 'never' && (!Number.isInteger(offline) || offline < 0 || offline > OFFLINE_MAX)) return `Offline time: 0 to ${OFFLINE_MAX} minutes, or never.`
  if (runtime !== 'never' && (!Number.isInteger(runtime) || runtime < 0 || runtime > RUNTIME_MAX)) return `Minimum runtime: 0 to ${RUNTIME_MAX} minutes, or never.`
  return ''
}

/** As RouterOS writes it, for the mockup's command preview: 'never' or "<n>m". */
export const limitCli = (l: Limit) => (l === 'never' ? 'never' : `${l}m`)
