// Scheduled speed tests (src/server/src/speedtest.rs). The server keeps the slot in UTC; the UI shows local time.
export type Every = 'off' | 'daily' | 'weekly'
export type Schedule = { every: Every; hour: number; day: number; minDown: number; minUp: number }
export const OFF: Schedule = { every: 'off', hour: 3, day: 0, minDown: 0, minUp: 0 }
export const DAYS = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday']
const WEEK = 7 * 1440
const shift = (hour: number, day: number, by: number) => {
  const m = (((day * 1440 + hour * 60 + by) % WEEK) + WEEK) % WEEK
  return { hour: Math.floor((m % 1440) / 60), day: Math.floor(m / 1440) }
}
/** Local hour and weekday (0 = Monday) to UTC, for a UTC offset in minutes east (+60 for UTC+1). */
export const toUtc = (hour: number, day: number, offset: number) => shift(hour, day, -offset)
export const fromUtc = (hour: number, day: number, offset: number) => shift(hour, day, offset)
/** The browser's offset east of UTC, in minutes. */
export const localOffset = () => -new Date().getTimezoneOffset()
