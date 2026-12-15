// Firmware rollback: which older RouterOS packages are already in the router's files (/file rows, snapshot
// key `npk`). Pure, tested in tests/firmware.test.ts. File names come from the router: parsed, never run.

import { cmpVersion } from './security.ts'

/** The lowest RouterOS tikontrol talks to over the API: rolling back below it cuts tikontrol off. */
export const MIN_API = '7.18'

/** "routeros-7.19.4-arm64.npk" → { version: "7.19.4", arch: "arm64" }; x86 packages carry no arch ("routeros-7.19.4.npk"). */
export function parseNpk(name: string): { version: string; arch: string } | undefined {
  const base = String(name ?? '').split('/').pop() ?? ''
  const m = /^routeros-(\d+\.\d+(?:\.\d+)?(?:(?:beta|rc)\d+)?)(?:-([a-z0-9]+))?\.npk$/i.exec(base)
  return m ? { version: m[1], arch: (m[2] ?? 'x86').toLowerCase() } : undefined
}

/** RouterOS calls 64-bit PCs x86_64 in some places; their package has no arch in the name, like x86's. */
const archOf = (a: string) => (a.toLowerCase() === 'x86_64' ? 'x86' : a.toLowerCase())

/** Versions older than `installed` that a RouterOS package for this architecture is uploaded for, newest first. */
export function rollbackTargets(files: unknown, installed: string, arch?: string): { version: string; file: string; size?: number; supported: boolean }[] {
  const rows = Array.isArray(files) ? files : []
  const seen = new Map<string, { version: string; file: string; size?: number; supported: boolean }>()
  for (const f of rows) {
    const name = String(f?.name ?? '')
    const p = parseNpk(name)
    if (!p || (arch && p.arch !== archOf(arch))) continue
    if (!installed || cmpVersion(p.version, installed) >= 0 || seen.has(p.version)) continue
    seen.set(p.version, { version: p.version, file: name, size: Number.isFinite(+f?.size) ? +f.size : undefined, supported: cmpVersion(p.version, MIN_API) >= 0 })
  }
  return [...seen.values()].sort((a, b) => cmpVersion(b.version, a.version))
}

/** The older routeros-*.npk files in Files (any architecture): the router downgrades with whatever it finds, so the server
 *  refuses a rollback while there is more than one. */
export function olderPackages(files: unknown, installed: string): string[] {
  return (Array.isArray(files) ? files : []).map((f) => String(f?.name ?? '')).filter((n) => { const p = parseNpk(n); return !!p && !!installed && cmpVersion(p.version, installed) < 0 })
}

/** "7.20.1 (stable)" → "7.20.1" */
export const installedOf = (v: unknown) => String(v ?? '').trim().split(' ')[0]
