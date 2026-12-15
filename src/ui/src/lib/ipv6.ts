// IPv6 readiness: does the ISP hand this router IPv6, and if not, why not. Pure, on the raw snapshot
// (src/server/src/ros/queries.rs: ipv6, ipv6Dhcp, ipv6Addresses). Tested in tests/ipv6.test.ts.

export type V6State = 'ok' | 'off' | 'no-prefix' | 'disabled' | 'missing'
export type V6 = { state: V6State; title: string; detail: string; prefix?: string }

const on = (v: unknown) => v === true || v === 'true' || v === 'yes'
const list = (v: unknown): any[] => (Array.isArray(v) ? v : [])
const isObj = (v: unknown) => !!v && typeof v === 'object' && !Array.isArray(v)
/** 2000::/3 is the global unicast range; link-local (fe80::), ULA (fc00::/7) and loopback are not. */
export const isGlobal6 = (a: unknown) => /^[23][0-9a-f]{3}:/i.test(String(a ?? '').trim())

const STEPS = 'To turn it on: open Settings → Internet → IPv6 and switch on IPv6 on WAN. The router asks the ISP for a prefix (DHCPv6 prefix delegation) and gives each network its own /64. Safe apply undoes it if the internet stops working. Devices get public IPv6 addresses, so keep the IPv6 firewall from the default configuration (or add input and forward rules) before you do.'

export function ipv6Status(raw: any): V6 {
  const failed = list(raw?._errors).some((e) => e?.key === 'ipv6')
  if (failed || !isObj(raw?.ipv6)) return {
    state: 'missing', title: 'IPv6 is not available on this router',
    detail: "The router didn't answer IPv6 queries, so the IPv6 feature is missing or tikontrol's user can't read it. RouterOS 7 has IPv6 built in: check that the router runs RouterOS 7 and that IPv6 isn't removed.",
  }
  if (on(raw.ipv6['disable-ipv6'])) return {
    state: 'disabled', title: 'IPv6 is turned off on the router',
    detail: `IPv6 → Settings has "Disable IPv6" on, so the router ignores IPv6 entirely. Turn that off first. ${STEPS}`,
  }
  const clients = list(raw.ipv6Dhcp).filter((c) => !on(c?.disabled))
  const withPrefix = clients.find((c) => String(c.prefix ?? '').includes(':'))
  if (withPrefix) {
    const prefix = String(withPrefix.prefix).split(',')[0].trim()
    return { state: 'ok', title: 'IPv6 is on', detail: `The ISP hands out ${prefix} on ${withPrefix.interface}.`, prefix }
  }
  if (clients.length) {
    const c = clients[0]
    const got = clients.find((x) => String(x.address ?? '').includes(':'))
    if (!clients.some((x) => !Array.isArray(x.request) || x.request.includes('prefix'))) return {
      state: 'no-prefix', title: 'The router does not ask for an IPv6 prefix',
      detail: `The DHCPv6 client on ${c.interface} only requests an address, so your networks get no IPv6. Set it to request a prefix too, or remove it and use Settings → Internet → IPv6.`,
    }
    return {
      state: 'no-prefix', title: 'The ISP did not hand out an IPv6 prefix',
      detail: `The DHCPv6 client on ${c.interface} is ${c.status ? `"${c.status}"` : 'running'} but got no prefix${got ? ' (only an address for the router itself)' : ''}, so your networks get no IPv6. Ask the ISP whether IPv6 is on for your line; some turn it on in their portal or need their modem in bridge mode. If another router sits in front of this one, it has to delegate a prefix too.`,
    }
  }
  const global = list(raw.ipv6Addresses).find((a) => isGlobal6(a?.address))
  if (global) return { state: 'ok', title: 'IPv6 is on', detail: `Global address ${String(global.address)} on ${global.interface} (set by hand, no DHCPv6 client).` }
  return { state: 'off', title: 'IPv6 is not set up', detail: `The router has no DHCPv6 client and no global IPv6 address, so everything uses IPv4 only. That works, but most ISPs now offer IPv6 (dual stack). ${STEPS}` }
}
