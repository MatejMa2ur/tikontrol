// SLA probes and weighted load balancing (src/server/src/intents/multiwan.rs), read from the snapshot.
// Probe hosts and statuses come from the router: shown as text only.

export type Probe = { iface: string; host: string; type: string; port?: number; status: string; since?: string; loss?: string; rtt?: string; limit: string; disabled: boolean }

const PROBE = /^tik:probe:([^:]+):(\d{1,3}(?:\.\d{1,3}){3})$/
const on = (v: unknown) => v === true || v === 'true' || v === 'yes'
const str = (v: unknown) => (v == null || v === '' ? undefined : String(v))

/** tikontrol's own netwatch probes (tik:probe:<wan>:<host>), per WAN, with what the router reports. */
export function probesOf(raw: any): Probe[] {
  const rows: any[] = Array.isArray(raw?.netwatch) ? raw.netwatch : []
  return rows.flatMap((n) => {
    const m = String(n?.comment ?? '').match(PROBE)
    if (!m) return []
    const limit = [str(n['thr-loss-percent']) && `loss > ${String(n['thr-loss-percent']).replace(/%$/, '')}%`, str(n['thr-avg']) && n.type !== 'tcp-conn' && `avg > ${n['thr-avg']}`, str(n['thr-tcp-conn-time']) && n.type === 'tcp-conn' && `connect > ${n['thr-tcp-conn-time']}`].filter(Boolean).join(', ')
    return [{
      iface: m[1], host: m[2], type: String(n.type ?? 'icmp'), port: n.type === 'tcp-conn' && +n.port ? +n.port : undefined,
      status: on(n.disabled) ? 'disabled' : String(n.status ?? 'unknown'), since: str(n.since), loss: str(n['loss-percent']), rtt: str(n['rtt-avg'] ?? n['tcp-conn-time']), limit, disabled: on(n.disabled),
    }]
  })
}

/** WAN -> weight of tikontrol's weighted load balancing (tik:pcc), counted from its PCC buckets; empty when off. */
export function weightsOf(raw: any): Record<string, number> {
  const out: Record<string, number> = {}
  for (const m of Array.isArray(raw?.mangle) ? raw.mangle : []) {
    if (m?.comment !== 'tik:pcc' || !m['per-connection-classifier']) continue
    const wan = String(m['new-connection-mark'] ?? '').replace(/^tik-pcc-/, '')
    if (wan) out[wan] = (out[wan] ?? 0) + 1
  }
  return out
}

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/

export type ProbeForm = { iface: string; host: string; gateway: string; type: 'icmp' | 'tcp-conn'; port: number | ''; interval: string; loss: number | ''; latency: number | '' }

/** What the server would refuse, in words; '' when the form is fine (the server checks again). */
export function probeProblem(f: ProbeForm): string {
  if (!f.iface) return 'Pick a WAN.'
  if (!IPV4.test(f.host.trim())) return 'Target: an IPv4 address, e.g. 192.0.2.1.'
  if (f.gateway.trim() && !IPV4.test(f.gateway.trim()) && !/^[\w.-]{1,64}$/.test(f.gateway.trim())) return 'Gateway: an IPv4 address or the WAN interface.'
  const s = f.interval.trim().match(/^(\d{1,4})([smh])$/)
  const secs = s ? +s[1] * { s: 1, m: 60, h: 3600 }[s[2] as 's'] : 0
  if (secs < 5 || secs > 3600) return 'Interval: 5s to 1h, e.g. 10s or 1m.'
  if (f.type === 'tcp-conn' && !(Number.isInteger(+f.port) && +f.port >= 1 && +f.port <= 65535)) return 'Port: 1 to 65535.'
  if (f.type === 'icmp' && f.loss !== '' && !(Number.isInteger(+f.loss) && +f.loss >= 1 && +f.loss <= 100)) return 'Loss: 1 to 100 %.'
  if (f.latency !== '' && !(Number.isInteger(+f.latency) && +f.latency >= 1 && +f.latency <= 5000)) return 'Latency: 1 to 5000 ms.'
  return ''
}

/** The wan-probe intent for a valid form. */
export function probeIntent(f: ProbeForm) {
  return {
    kind: 'wan-probe', interface: f.iface, host: f.host.trim(), gateway: f.gateway.trim(), type: f.type, interval: f.interval.trim(),
    ...(f.type === 'tcp-conn' ? { port: +f.port } : {}),
    ...(f.type === 'icmp' && f.loss !== '' ? { loss_pct: +f.loss } : {}),
    ...(f.latency !== '' ? { latency_ms: +f.latency } : {}),
  }
}
