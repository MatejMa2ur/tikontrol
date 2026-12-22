// Safe apply (PLAN §3). With the tikontrol server and an intent, the server compiles and validates the
// change, arms a revert job on the router, applies it, and waits for "Keep" from this browser; without a
// confirmation the router reverts by itself. Without an intent (or without the server) the commands are
// shown for the user to run in RouterOS, nothing is sent.
import { api } from './backend'
import { cleanName, cutBytes } from './identify'
import { isBackend } from './data'

export type Intent = { kind: string; [k: string]: unknown }
type Preview = { id: string; title: string; risk: 'low' | 'medium' | 'high'; warnings: string[]; commands: string[]; undo: string[]; revertible: boolean; window: number; canApply: boolean; reason: string | null }

export const apply = $state({
  open: false, title: '', cmds: [] as string[], armed: false, deadline: 0, done: [] as { title: string; at: string }[],
  intent: null as Intent | null, preview: null as Preview | null, busy: false, error: '', id: '', notice: '', since: 0,
  starting: false, // the change is on its way to the router: the dialog stays until the answer
})

export function review(title: string, cmds: string | string[], intent?: Intent) {
  // one change at a time: the router holds one revert job, and a second change would be undone with it
  // (the waiting change keeps its title and commands: the banner and Keep still refer to it)
  if (apply.armed) {
    apply.notice = `Keep or revert this first, then try "${title}" again.`
    return
  }
  apply.notice = ''
  apply.title = title
  apply.cmds = Array.isArray(cmds) ? cmds : [cmds] // one entry per command; RouterOS scripts may contain ';' themselves
  // a batch carries its title to the server, which allows 1-120 bytes (an announced name can be long in UTF-8)
  if (intent?.kind === 'batch' && typeof intent.title === 'string') intent = { ...intent, title: cutBytes(cleanName(intent.title, 120), 120) }
  apply.intent = intent ?? null
  apply.preview = null
  apply.error = ''
  apply.open = true
  apply.busy = false
  const mine = (apply.since = Math.max(Date.now(), apply.since + 1))
  if (isBackend && intent) {
    apply.busy = true
    // a late answer for a dialog that was closed and opened for another change must not replace that one
    const current = () => apply.since === mine
    api<Preview>('/apply/preview', { method: 'POST', body: { intent } })
      .then((p) => { if (current()) { apply.preview = p; apply.title = p.title; apply.cmds = p.commands } })
      .catch((e) => { if (current()) apply.error = e.message })
      .finally(() => { if (current()) apply.busy = false })
  }
}

export async function confirm() {
  if (isBackend && apply.preview) {
    const { id } = apply.preview
    apply.busy = apply.starting = true
    apply.error = ''
    try {
      const r = await api<{ state: string; deadline: number | null }>('/apply/start', { method: 'POST', body: { id } })
      apply.id = id
      apply.open = false
      if (r.state === 'armed' && r.deadline) { apply.armed = true; apply.deadline = r.deadline * 1000 }
      else apply.done = [{ title: apply.title, at: new Date().toLocaleTimeString() }, ...apply.done]
    } catch (e) { apply.error = (e as Error).message } finally { apply.busy = apply.starting = false }
    return
  }
  apply.open = false
  apply.armed = true
  apply.deadline = Date.now() + 5 * 60_000
}

export async function keep() {
  if (isBackend && apply.id) {
    try { await api('/apply/keep', { method: 'POST', body: { id: apply.id } }) } catch (e) { apply.error = (e as Error).message; return }
  }
  apply.armed = false
  apply.notice = ''
  apply.done = [{ title: apply.title, at: new Date().toLocaleTimeString() }, ...apply.done]
}

export async function revert() {
  if (isBackend && apply.id && apply.armed) await api('/apply/revert', { method: 'POST', body: { id: apply.id } }).catch(() => {})
  apply.armed = false
  apply.notice = ''
}
