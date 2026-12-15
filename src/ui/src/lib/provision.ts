// One-click switch provisioning: rules (a shared pref) say how a switch whose board name contains `board`
// should have its bridge ports: every port except the uplink untagged in `pvid`, the uplink tagged in `tagged`.
// Pure, tested in tests/provision.test.ts. Nothing here writes: the intents go through Safe apply and are
// confirmed in the browser like any other change.

export type Rule = { board: string; uplink: string; pvid: number; tagged: number[] }
export type Intent = { kind: string; [k: string]: unknown }

export const MAX_RULES = 20
export const MAX_TAGGED = 32
const IFNAME = /^[A-Za-z0-9._-]{1,32}$/

/** Why a rule can't be saved ('' = fine). */
export function ruleProblem(r: Rule): string {
  if (!r.board.trim() || [...r.board.trim()].length > 40 || /[\u0000-\u001f]/.test(r.board)) return 'Board: 1 to 40 characters of the model name, like CRS326.'
  if (!IFNAME.test(r.uplink.trim())) return 'Uplink: an interface name like sfp-sfpplus1 or ether1.'
  if (!Number.isInteger(r.pvid) || r.pvid < 1 || r.pvid > 4094) return 'Access VLAN must be 1 to 4094.'
  if (r.tagged.length > MAX_TAGGED) return `At most ${MAX_TAGGED} tagged VLANs.`
  if (r.tagged.some((v) => !Number.isInteger(v) || v < 1 || v > 4094)) return 'Tagged VLANs must be 1 to 4094.'
  if (new Set(r.tagged).size !== r.tagged.length) return 'Each tagged VLAN only once.'
  if (r.tagged.includes(r.pvid)) return `VLAN ${r.pvid} is the access VLAN: it can't be tagged too.`
  return ''
}

/** "10, 20,30" → [10, 20, 30] (sorted, no repeats); NaN entries stay so ruleProblem can name them. */
export const parseTagged = (s: string) => [...new Set(s.split(/[\s,]+/).filter(Boolean).map(Number))].sort((a, b) => a - b)

/** The pref as stored (it comes back from the server): valid rules only, at most MAX_RULES. */
export function cleanRules(v: unknown): Rule[] {
  if (!Array.isArray(v)) return []
  return v.map((r: any) => ({ board: String(r?.board ?? '').trim(), uplink: String(r?.uplink ?? '').trim(), pvid: Number(r?.pvid), tagged: Array.isArray(r?.tagged) ? r.tagged.map(Number) : [] }))
    .filter((r) => !ruleProblem(r)).slice(0, MAX_RULES)
}

/** The first rule whose board text is part of this board name (case-insensitive). */
export function ruleFor(board: string | undefined, rules: Rule[]): Rule | undefined {
  const b = (board ?? '').toLowerCase()
  return b ? rules.find((r) => r.board && b.includes(r.board.toLowerCase())) : undefined
}

const list = (v: unknown): any[] => (Array.isArray(v) ? v : [])
const ids = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : String(v ?? '').split(',')).map((s) => s.trim()).filter(Boolean)
const inIds = (v: unknown, id: number) => ids(v).some((x) => { const [a, b] = x.split('-').map(Number); return b ? a <= id && id <= b : a === id })

/** VLAN IDs the bridge VLAN table tags on this interface. */
export function taggedOn(bridgeVlans: any[], iface: string, wanted: number[]): number[] {
  return wanted.filter((id) => list(bridgeVlans).some((v) => ids(v?.tagged).includes(iface) && inIds(v?.['vlan-ids'], id)))
}

/** What the uplink must carry tagged: the rule's tagged VLANs plus the access VLAN, so the access ports reach the router. */
export const uplinkTagged = (r: Rule, uplinkPvid: number) => [...new Set([...r.tagged, ...(r.pvid !== uplinkPvid ? [r.pvid] : [])])].sort((a, b) => a - b)

const on = (v: unknown) => v === true || v === 'true' || v === 'yes'

/**
 * The port-profile intents that make this router's bridge ports match the rule, one per port that differs
 * (an empty list = it matches already). Only ports of the uplink's bridge are touched; dynamic and disabled
 * ports, and ports that carry tagged VLANs now (trunks to APs or other switches), are left alone and listed
 * in `skipped`. `error` when the uplink is not a bridge port here.
 */
export function provisionPlan(r: Rule, raw: any): { intents: Intent[]; skipped: { interface: string; why: string }[]; error?: string; ports: number } {
  const bports = list(raw?.bridgePorts).filter((p) => typeof p?.interface === 'string')
  const up = bports.find((p) => p.interface === r.uplink)
  if (!up) return { intents: [], skipped: [], ports: bports.length, error: `${r.uplink} is not a bridge port on this router, so tikontrol can't tell the uplink apart. Check the rule's uplink.` }
  const intents: Intent[] = []
  const skipped: { interface: string; why: string }[] = []
  const mine = bports.filter((p) => p.bridge === up.bridge)
  for (const p of mine) {
    if (p === up) continue
    if (on(p.dynamic)) { skipped.push({ interface: p.interface, why: 'dynamic port (added by the router)' }); continue }
    if (on(p.disabled)) { skipped.push({ interface: p.interface, why: 'disabled' }); continue }
    const trunk = list(raw?.bridgeVlans).filter((v) => ids(v?.tagged).includes(p.interface)).flatMap((v) => ids(v?.['vlan-ids']))
    if (trunk.length) { skipped.push({ interface: p.interface, why: `carries tagged VLANs (${trunk.join(', ')}): a trunk to an AP or switch` }); continue }
    if (Number(p.pvid ?? 1) !== r.pvid) intents.push({ kind: 'port-profile', interface: p.interface, pvid: r.pvid, tagged: [] })
  }
  const upPvid = Number(up.pvid ?? 1)
  const want = uplinkTagged(r, upPvid)
  if (want.length && taggedOn(raw?.bridgeVlans, r.uplink, want).length !== want.length) intents.unshift({ kind: 'port-profile', interface: r.uplink, pvid: upPvid, tagged: want })
  return { intents, skipped, ports: mine.length }
}
