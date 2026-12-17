// Traffic logging per firewall rule (intent `firewall-log`, src/server/src/intents/fwlog.rs): the rule logs with
// `log-prefix=tik-<name>`, and the server keeps those log lines apart as `fwLog`. The lines are written by the
// router from packet headers (addresses, ports, interface names): plain text in the UI, never {@html}.

export const PREFIX = 'tik-'
const list = (v: unknown): any[] => (Array.isArray(v) ? v : [])

/** `tik-<name>` when tikontrol turned logging on for this rule, else ''. */
export function loggedAs(rule: any): string {
  const p = typeof rule?.['log-prefix'] === 'string' ? rule['log-prefix'] : ''
  return (rule?.log === true || rule?.log === 'true') && p.startsWith(PREFIX) ? p : ''
}

/** A log name for a rule, unique among the prefixes in use: from its comment (a zone `tik:zone:IoT:LAN` → `iot-lan`), else chain and action. */
export function logName(rule: any, rules: any[]): string {
  const c = typeof rule?.comment === 'string' ? rule.comment.replace(/^tik:(zone|fw|input|rule):/, '').replace(/^defconf:\s*/, '') : ''
  const base = (c || `${rule?.chain ?? 'rule'}-${rule?.action ?? ''}`).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 12).replace(/-+$/, '') || 'rule'
  const taken = new Set(list(rules).map((r) => r?.['log-prefix']).filter((p) => typeof p === 'string'))
  for (let i = 1; i < 100; i++) {
    const n = i === 1 ? base : `${base.slice(0, 13)}-${i}`
    if (!taken.has(PREFIX + n)) return n
  }
  return base
}

export type FwEvent = { time: string; cat: 'Security'; level: 'info'; text: string; rule: string }

/** Log lines of logged rules, as Events rows (newest first). `text` is the router's line, cut to 300 characters. */
export function fwLogEvents(rows: unknown): FwEvent[] {
  return list(rows)
    .filter((l) => typeof l?.message === 'string' && l.message.startsWith(PREFIX))
    .map((l) => {
      const msg = String(l.message).replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 300)
      return { time: String(l.time ?? ''), cat: 'Security' as const, level: 'info' as const, text: `Firewall log ${msg}`, rule: msg.split(/\s/)[0] }
    })
    .reverse()
}
