// The current UI language and t(): stored per browser (localStorage tik.lang), else the browser's own language when we
// have it, else English. Changing it re-renders every t() call and sets <html lang> for screen readers (WCAG 3.1.1).
import { LANGS, pickLang, translate, type Key, type Lang, type ParamArgs } from './i18n.ts'

const KEY = 'tik.lang'
const stored = (() => { try { return localStorage.getItem(KEY) } catch { return null } })()

export const lang = $state<{ code: Lang }>({ code: pickLang(stored, typeof navigator === 'undefined' ? [] : navigator.languages ?? [navigator.language]) })
if (typeof document !== 'undefined') document.documentElement.lang = lang.code

export function setLang(code: Lang) {
  lang.code = code
  try { localStorage.setItem(KEY, code) } catch { /* private mode: the choice lasts for this page only */ }
  document.documentElement.lang = code
}

export function t<K extends Key>(key: K, ...params: ParamArgs<K>): string {
  return translate(lang.code, key, params[0])
}

export { LANGS }
