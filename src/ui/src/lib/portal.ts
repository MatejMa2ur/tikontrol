// Guest portal extras on the Hotspot page: RADIUS, an external captive portal, HTTPS, and the branded page's image,
// languages and after-login page. The server (src/server/src/intents/hotspot.rs) validates everything again; these
// only check the form and build the intent. The RADIUS secret goes into the intent and nowhere else.

const label = /^(?!-)[a-z0-9-]{1,63}$/i

/** An https URL guests are sent to: https only, a domain name, no user name or password, no fragment, nothing that
 *  needs escaping in HTML or RouterOS pages. Returns { url, host } or an error message. */
export function httpsUrl(s: string): { url: string; host: string } | string {
  if (/[\u0000-\u001f\u007f-\u009f]/.test(s)) return 'No control characters.'
  const t = s.trim()
  if (t.length > 300) return 'At most 300 characters.'
  if (!/^https:\/\//i.test(t)) return 'The URL must start with https://'
  const rest = t.slice(8)
  // ; too: a meta refresh may read `;url=` in its content as another URL
  if (!/^[\x21-\x7e]*$/.test(rest) || /["'<>\\`{}|^$#;]/.test(rest)) return 'No spaces, quotes, <, >, $, # or ;.'
  const end = rest.search(/[/?]/)
  const auth = end < 0 ? rest : rest.slice(0, end)
  const path = end < 0 ? '' : rest.slice(end)
  if (auth.includes('@')) return 'No user name or password in the URL.'
  const [h, p, ...more] = auth.split(':')
  if (more.length || (p !== undefined && (!/^\d{1,5}$/.test(p) || +p < 1 || +p > 65535))) return 'Invalid port.'
  const host = h.toLowerCase().replace(/\.$/, '')
  const parts = host.split('.')
  if (parts.length < 2 || host.length > 253 || !parts.every((l) => label.test(l)) || /^\d+$/.test(parts[parts.length - 1])) return 'Use a domain name such as portal.example.net.'
  return { url: `https://${host}${p !== undefined ? `:${+p}` : ''}${path}`, host }
}

/** A language code such as en, de or pt-BR (region upper-cased); undefined if it isn't one. */
export function langTag(s: string): string | undefined {
  const m = /^([a-z]{2,3})(?:-([a-z0-9]{2,8}))?$/i.exec(s.trim())
  if (!m) return undefined
  const r = m[2] === undefined ? '' : /^[a-z]{2}$/i.test(m[2]) ? `-${m[2].toUpperCase()}` : `-${m[2]}`
  return m[1].toLowerCase() + r
}

/** The RADIUS shared secret rule: 8-64 printable ASCII characters. */
export const secretOk = (s: string) => /^[\x20-\x7e]{8,64}$/.test(s)

/** A full DNS name such as wifi.example.net. */
export const dnsNameOk = (s: string) => {
  const p = s.trim().replace(/\.$/, '').split('.')
  return p.length >= 2 && p.every((l) => label.test(l)) && !/^\d+$/.test(p[p.length - 1])
}

export type Translation = { lang: string; title: string; message: string }

/** Why the translations can't be sent ('' when they can): codes valid and distinct (the page's own included), titles given. */
export function translationsWhy(main: string, ts: Translation[]): string {
  const seen = new Set([langTag(main || 'en') ?? ''])
  if (ts.length > 4) return 'At most 5 languages.'
  for (const t of ts) {
    const l = langTag(t.lang)
    if (!l) return `Language "${t.lang}": use a code such as de or pt-BR.`
    if (seen.has(l.toLowerCase()) || seen.has(l)) return `${l} is given twice.`
    seen.add(l.toLowerCase())
    if (!t.title.trim()) return `Give the ${l} title.`
    if (t.title.length > 60 || t.message.length > 240) return `The ${l} title is at most 60 characters and its message 240.`
  }
  return ''
}

/** The PNG, JPEG or WebP type read from a file's first bytes (what the server checks too), or undefined. */
export function imageType(b: Uint8Array): 'png' | 'jpeg' | 'webp' | undefined {
  const at = (o: number, s: number[]) => s.every((x, i) => b[o + i] === x)
  if (at(0, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) return 'png'
  if (at(0, [0xff, 0xd8, 0xff])) return 'jpeg'
  if (at(0, [0x52, 0x49, 0x46, 0x46]) && at(8, [0x57, 0x45, 0x42, 0x50])) return 'webp'
  return undefined
}

/** About 100 KB: guests load it before they log in. */
export const MAX_IMAGE_BYTES = 100_000
