// UI language: a tiny i18n with no library. English (i18n/en.ts) is the source of truth; each other language is a
// Record of the same keys, so a missing key is a type error and tests/i18n.test.ts checks keys and {params} too.
// Pure and DOM-free: the reactive part (current language, t()) is lib/lang.svelte.ts.
//
// To translate another page: add its strings to en.ts (grouped by a key prefix), then to sk, cs and de, and use
// t('key') in the page's markup. Strings in the script part must be read inside $derived or a function so they
// change with the language.

import { en } from './i18n/en.ts'
import { sk } from './i18n/sk.ts'
import { cs } from './i18n/cs.ts'
import { de } from './i18n/de.ts'

export type Key = keyof typeof en
export type Dict = { readonly [K in Key]: string }

/** Names of the {params} in an English string, as a type: 'Signed in as {user}' → 'user'. */
type ParamNames<S extends string> = S extends `${string}{${infer P}}${infer R}` ? P | ParamNames<R> : never
export type Params<K extends Key> = ParamNames<(typeof en)[K]>
/** t('key') for strings without params, t('key', { user }) for ones with: both checked by TypeScript. */
export type ParamArgs<K extends Key> = [Params<K>] extends [never] ? [] : [Record<Params<K>, string | number>]

// Each language names itself, so the picker reads right whatever language is on
export const LANGS = {
  en: { label: 'English', dict: en as Dict },
  sk: { label: 'Slovenčina', dict: sk },
  cs: { label: 'Čeština', dict: cs },
  de: { label: 'Deutsch', dict: de },
} as const
export type Lang = keyof typeof LANGS
export const isLang = (v: unknown): v is Lang => typeof v === 'string' && Object.hasOwn(LANGS, v)

/** The stored choice if valid, else the first browser language we have ('de-AT' → 'de'), else English. */
export function pickLang(stored: string | null | undefined, browser: readonly string[] = []): Lang {
  if (isLang(stored)) return stored
  for (const b of browser) { const l = String(b).toLowerCase().split('-')[0]; if (isLang(l)) return l }
  return 'en'
}

/** {name} placeholders in a string, sorted, for comparing languages. */
export const paramsIn = (s: string) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort()

/** The string for a key in a language, with {params} filled in. Falls back to English, then to the key itself. */
export function translate(lang: Lang, key: Key, params?: Record<string, string | number>): string {
  const s = LANGS[lang]?.dict[key] ?? en[key] ?? key
  return params ? s.replace(/\{(\w+)\}/g, (m, p: string) => (Object.hasOwn(params, p) ? String(params[p]) : m)) : s
}
