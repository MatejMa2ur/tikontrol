// Port link history: the server's events may carry `port` (category "Ports", e.g. "ether3 went down").
// Pure helpers for the port panel: that port's recent events and how often its link dropped.
// Tested in tests/porthistory.test.ts. Event text is only matched and shown as text.

export type PortEv = { t: number; text: string; level?: string; cat?: string; port?: string }

/** A link going down: "ether3 went down", "ether3 link down". Coming back up is not a drop. */
export const isDrop = (e: Pick<PortEv, 'text'>) => /\b(went down|link down|link lost)\b/i.test(e.text)

/** The events about one port, newest first, at most `limit`. Only the server's `port` field counts. */
export function portHistory<E extends PortEv>(events: E[], port: string, limit = 20): E[] {
  if (!port) return []
  return events.filter((e) => e.port === port).sort((a, b) => b.t - a.t).slice(0, limit)
}

/** How many times the port's link went down since `since` (seconds). */
export function dropsSince(events: PortEv[], port: string, since: number): number {
  return events.filter((e) => e.port === port && e.t >= since && isDrop(e)).length
}

/** Link drops per port in the last 24 hours before `now` (seconds); ports without drops are left out. */
export function drops24h(events: PortEv[], now: number): Record<string, number> {
  const out: Record<string, number> = {}
  for (const e of events) if (e.port && e.t >= now - 86400 && e.t <= now && isDrop(e)) out[e.port] = (out[e.port] ?? 0) + 1
  return out
}
