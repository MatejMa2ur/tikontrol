// Custom NAT rules (Settings → Routing): reads `/ip/firewall/nat` rows for the table and turns the forms into intents.
// The server (src/server/src/intents/nat.rs) validates everything again; comments come from the router and are shown as text.

export type NatIntent =
  | { kind: 'source-nat'; src: string; out_list: string; to_address: string }
  | { kind: 'one-to-one-nat'; external: string; internal: string; out_list: string }
  | { kind: 'hairpin-nat'; protocol: 'tcp' | 'udp'; port: number }
  | { kind: 'remove-nat'; comment: string }

export type NatRow = { chain: string; match: string; action: string; to: string; label: string; ours: 'snat' | 'nat1' | 'hairpin' | 'pf' | ''; remove?: NatIntent; disabled: boolean }

const ip4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/
const str = (v: unknown) => (typeof v === 'string' || typeof v === 'number' ? String(v) : '')

/** "10.0.30.7/24" → "10.0.30.0/24", a bare address → "/32"; undefined if it isn't IPv4. */
export function cidr(s: string): string | undefined {
  const [a, n = '32', ...rest] = s.trim().split('/')
  if (rest.length || !ip4.test(a) || !/^\d{1,2}$/.test(n) || +n > 32) return undefined
  const v = a.split('.').reduce((x, o) => x * 256 + +o, 0)
  const m = +n === 0 ? 0 : (0xffffffff << (32 - +n)) >>> 0
  const net = (v & m) >>> 0
  return `${[24, 16, 8, 0].map((b) => (net >>> b) & 255).join('.')}/${n}`
}

export const isIp = (s: string) => ip4.test(s.trim())

/** The intent that removes a tikontrol NAT rule (a 1:1 or loopback pair goes together), or undefined. */
export function removeOf(comment: string): NatIntent | undefined {
  return /^tik:(snat:[\d./]+|nat1:[\d./]+:(in|out)|hairpin:(tcp|udp):\d{1,5}:(in|out))$/.test(comment) ? { kind: 'remove-nat', comment } : undefined
}

export function natRows(nat: any[]): NatRow[] {
  return nat.map((r) => {
    const c = str(r?.comment)
    const ours = (/^tik:(snat|nat1|hairpin|pf):/.exec(c)?.[1] ?? '') as NatRow['ours']
    const m = [
      str(r['src-address']) && `from ${str(r['src-address'])}`,
      str(r['dst-address']) && `to ${str(r['dst-address'])}`,
      str(r['dst-address-type']) === 'local' && 'to the router',
      str(r.protocol) && `${str(r.protocol)}${str(r['dst-port']) ? ` ${str(r['dst-port'])}` : ''}`,
      str(r['in-interface-list'] || r['in-interface']) && `in ${str(r['in-interface-list'] || r['in-interface'])}`,
      str(r['out-interface-list'] || r['out-interface']) && `out ${str(r['out-interface-list'] || r['out-interface'])}`,
    ].filter(Boolean)
    const to = `${str(r['to-addresses'])}${str(r['to-ports']) ? `:${str(r['to-ports'])}` : ''}`
    const disabled = r?.disabled === true || r?.disabled === 'true'
    return { chain: str(r?.chain), match: m.join(' · ') || 'everything', action: str(r?.action), to, label: c, ours, remove: removeOf(c), disabled }
  })
}

/** Port forwards made by tikontrol without a complete NAT loopback: `[protocol, port, device, device port]`.
 *  A half pair left behind still offers the forward (the server then asks to remove the old half first). */
export function loopbackCandidates(nat: any[]): ['tcp' | 'udp', number, string, string][] {
  const comments = new Set(nat.map((r) => str(r?.comment)))
  return nat.flatMap((r) => {
    const m = /^tik:pf:(tcp|udp):(\d{1,5})$/.exec(str(r?.comment))
    const done = m && comments.has(`tik:hairpin:${m[1]}:${m[2]}:in`) && comments.has(`tik:hairpin:${m[1]}:${m[2]}:out`)
    return m && !done ? [[m[1] as 'tcp' | 'udp', +m[2], str(r['to-addresses']), str(r['to-ports']) || m[2]] as ['tcp' | 'udp', number, string, string]] : []
  })
}

/** The commands the server will run for a NAT intent, for the review dialog (placement shown as `place-before=…`). */
export function natPreview(i: NatIntent, fwd?: [string, number, string, string]): string[] {
  const add = '/ip/firewall/nat/add'
  switch (i.kind) {
    case 'source-nat':
      return [`${add} chain=srcnat src-address=${i.src} out-interface-list=${i.out_list} ${i.to_address ? `action=src-nat to-addresses=${i.to_address}` : 'action=masquerade'} place-before=… comment=tik:snat:${i.src}`]
    case 'one-to-one-nat':
      return [`${add} chain=dstnat dst-address=${i.external} action=netmap to-addresses=${i.internal} place-before=… comment=tik:nat1:${i.external}:in`, `${add} chain=srcnat src-address=${i.internal} out-interface-list=${i.out_list} action=netmap to-addresses=${i.external} place-before=… comment=tik:nat1:${i.external}:out`]
    case 'hairpin-nat': {
      const [, , host = '', to = String(i.port)] = fwd ?? []
      return [`${add} chain=dstnat in-interface-list=LAN dst-address-type=local protocol=${i.protocol} dst-port=${i.port} action=dst-nat to-addresses=${host} to-ports=${to} place-before=… comment=tik:hairpin:${i.protocol}:${i.port}:in`, `${add} chain=srcnat src-address=(the device's subnet) dst-address=${host} protocol=${i.protocol} dst-port=${to} action=masquerade place-before=… comment=tik:hairpin:${i.protocol}:${i.port}:out`]
    }
    case 'remove-nat':
      return [`/ip/firewall/nat/remove [find comment="${i.comment}"]`]
  }
}

/** Source NAT form → intent, or why not. `to` empty means masquerade. */
export function sourceNat(src: string, outList: string, to: string): NatIntent | string {
  const s = cidr(src)
  if (!s || s === '0.0.0.0/0') return 'Network: an IPv4 subnet such as 10.0.30.0/24.'
  if (!/^[\w.-]{1,64}$/.test(outList)) return 'Pick an interface list.'
  if (to.trim() && !isIp(to)) return 'Address: one of the router\u2019s IPv4 addresses, or empty to masquerade.'
  return { kind: 'source-nat', src: s, out_list: outList, to_address: to.trim() }
}

/** 1:1 NAT form → intent, or why not. Both sides the same size; the server checks the rest. */
export function oneToOne(external: string, internal: string): NatIntent | string {
  const e = cidr(external), i = cidr(internal)
  if (!e || !i) return 'Both addresses: IPv4, optionally a range like /29.'
  if (e.split('/')[1] !== i.split('/')[1]) return 'Both ranges must be the same size.'
  return { kind: 'one-to-one-nat', external: e, internal: i, out_list: 'WAN' }
}
