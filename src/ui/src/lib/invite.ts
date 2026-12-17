// VPN invite links (server: src/server/src/invites.rs). The token travels in the URL fragment, which browsers never
// send to a server, log or Referer; the page posts it once and removes it from the address bar. Tested in
// tests/invite.test.ts.

const TOKEN = /^tikinv_[0-9a-f]{64}$/

/** https://tik.example.net/invite#tikinv_… for a token the server just returned; '' for anything else. */
export function inviteLink(origin: string, token: string): string {
  if (!TOKEN.test(token) || !/^https?:\/\/[^/#?\s]+$/.test(origin)) return ''
  return `${origin}/invite#${token}`
}

/** The token from location.hash, or '' (nothing else in the fragment is read). */
export function tokenFromHash(hash: string): string {
  const t = hash.replace(/^#/, '').trim()
  return TOKEN.test(t) ? t : ''
}

/** "in 23 h", "in 40 min", "expired" for an expiry in seconds since the epoch. */
export function expiresIn(expires: number, now = Date.now() / 1000): string {
  const s = expires - now
  if (s <= 0) return 'expired'
  return s >= 3600 ? `in ${Math.floor(s / 3600)} h` : `in ${Math.max(1, Math.floor(s / 60))} min`
}
