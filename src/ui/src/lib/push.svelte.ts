// Pushing a policy item or a switch provisioning rule to another site. Switching sites reloads the page
// (backend.ts switchSite), so the request rides along in sessionStorage and lib/ui/PushDialog.svelte opens it
// on the target site, where its own snapshot builds the intents. Nothing secret is stored: a Wi-Fi passphrase
// is typed in that dialog. Nothing is applied either: the dialog only opens the normal Safe apply review.
import { site, switchSite } from './backend'
import { cleanItem, type Item } from './policy'
import { cleanRules, type Rule } from './provision'

export type Push = { from: string; item: Item } | { from: string; rule: Rule; device: string }
export const push = $state<{ open: Push | null }>({ open: null })
const KEY = 'tik.push'

export function pushTo(target: string, p: Push) {
  if (target === site) { push.open = p; return }
  sessionStorage.setItem(KEY, JSON.stringify({ site: target, ...p }))
  switchSite(target)
}

// after the switch: open what was asked for on the site we came from (only once, and only on that site).
// Browser storage is not trusted: the item and the rule are checked again before anything is built from them.
try {
  const s = JSON.parse(sessionStorage.getItem(KEY) ?? 'null')
  sessionStorage.removeItem(KEY)
  if (s && typeof s === 'object' && s.site === site && typeof s.from === 'string' && s.from.length <= 64) {
    const item = s.item ? cleanItem(s.item) : undefined
    const rule = s.rule ? cleanRules([s.rule])[0] : undefined
    const device = typeof s.device === 'string' ? s.device.slice(0, 64) : ''
    if (item) push.open = { from: s.from, item }
    else if (rule) push.open = { from: s.from, rule, device }
  }
} catch { sessionStorage.removeItem(KEY) }
