// Site Magic (GET /api/v1/sites/magic, src/server/src/sitemagic.rs): a WireGuard mesh between the user's sites,
// applied site by site through each site's own Safe apply. Pure, tested in tests/sitemagic.test.ts.

export type MagicSite = {
  id: string; name: string; endpoint: string | null; subnets: string[]; publicKey: string | null; transfer: string[]
  step: 'key' | 'tunnels'; intent: { kind: string; [k: string]: unknown } | null
}
export type MagicPlan = { problems: string[]; ready: boolean; range: string; links: number; sites: MagicSite[] }

const str = (v: unknown, max = 120) => (typeof v === 'string' ? v.slice(0, max) : '')
const strs = (v: unknown, max = 64) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string').map((x) => x.slice(0, 64)).slice(0, max) : [])
const KINDS = ['site-magic-key', 'site-magic']

/** The server's plan with malformed rows dropped; an intent of another kind is never passed on. */
export function cleanPlan(v: unknown): MagicPlan {
  const o = (v ?? {}) as Record<string, unknown>
  const sites = (Array.isArray(o.sites) ? o.sites : []).flatMap((s: any): MagicSite[] => {
    if (typeof s?.id !== 'string' || !str(s.name, 40)) return []
    const intent = s.intent && typeof s.intent === 'object' && KINDS.includes(s.intent.kind) ? s.intent : null
    return [{ id: s.id.slice(0, 32), name: str(s.name, 40), endpoint: str(s.endpoint) || null, subnets: strs(s.subnets), publicKey: str(s.publicKey, 44) || null, transfer: strs(s.transfer), step: s.step === 'tunnels' ? 'tunnels' : 'key', intent }]
  })
  return { problems: strs(o.problems, 50).map((p) => p.slice(0, 300)), ready: o.ready === true, range: str(o.range, 18), links: Number(o.links) || 0, sites }
}

export type Step = { site: MagicSite; round: 1 | 2 }

/** What to apply next, in order: every site's keys first, then every site's tunnels. The main router ('') goes
 *  last in each round: tikontrol usually runs in its network, so the far sites change while it can still reach them. */
export function steps(p: MagicPlan): Step[] {
  const order = [...p.sites].sort((a, b) => Number(a.id === '') - Number(b.id === ''))
  return order.filter((s) => s.intent).map((s) => ({ site: s, round: s.intent!.kind === 'site-magic-key' ? 1 : 2 }))
}

/** A one-line state for each site in the plan table. */
export function stateOf(s: MagicSite, p: MagicPlan): string {
  if (!p.ready) return 'Blocked'
  if (s.intent?.kind === 'site-magic-key') return 'Step 1: create keys'
  if (s.intent?.kind === 'site-magic') return 'Step 2: tunnels'
  return 'Waiting for the other sites’ keys'
}
