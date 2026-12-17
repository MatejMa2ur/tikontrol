// tikontrol's version, from src/ui/package.json at build time (vite.config.ts `define`).
declare const __TIK_VERSION__: string
export const VERSION: string = typeof __TIK_VERSION__ === 'string' ? __TIK_VERSION__ : '0.0.0'
