// SFP / transceiver details and per-port frame settings for the Ports page. Pure helpers, tested in tests/sfp.test.ts.
// The sfp-* values come from `/interface/ethernet/monitor once` (server key `sfpMon`, SFP cages only); vendor and part
// number come from the module, so they are only ever shown as text.

/** SFP, SFP+, SFP28, QSFP cages and combo ports by default-name (sfp1, sfp-sfpplus1, sfp28-1, qsfp28-1-1, combo1), as the
 *  server's is_sfp. Ports can be renamed, so the name only counts when the router reports no default-name. */
export const isSfp = (name: string, defaultName?: unknown) => {
  const n = typeof defaultName === 'string' && defaultName ? defaultName : name
  return /sfp/i.test(n) || /^combo/i.test(n)
}

/** Low optical power: below about -20 dBm most receivers are near their limit (dirty or bent fibre, wrong module). */
export const RX_LOW_DBM = -20
/** Hot module: most commercial-grade SFPs are rated to 70 °C. */
export const HOT_C = 70

export type Sfp = {
  present: boolean
  type?: string
  vendor?: string
  part?: string
  wavelengthNm?: number
  tempC?: number
  voltageV?: number
  txDbm?: number
  rxDbm?: number
  warnings: string[]
}

/** A number from a RouterOS value that may carry a unit ("-7.5dBm", "33C", "1310nm", "3.3V"); undefined if none. */
export function num(v: unknown): number | undefined {
  if (typeof v === 'number') return Number.isFinite(v) ? v : undefined
  if (typeof v !== 'string') return undefined
  const m = /^\s*(-?\d+(?:\.\d+)?)/.exec(v)
  return m ? Number(m[1]) : undefined
}

const text = (v: unknown) => (typeof v === 'string' && v.trim() ? v.trim().slice(0, 64) : typeof v === 'number' ? String(v) : undefined)

/** The transceiver in one SFP port's monitor row, with warnings for low rx power or a hot module. */
export function sfpInfo(row: Record<string, unknown> | undefined): Sfp | null {
  if (!row || typeof row !== 'object') return null
  const flag = row['sfp-module-present']
  const s: Sfp = {
    // older RouterOS has no sfp-module-present: a vendor name means there is a module
    present: flag === true || flag === 'true' || flag === 'yes' || (flag == null && !!text(row['sfp-vendor-name'])),
    type: text(row['sfp-type']),
    vendor: text(row['sfp-vendor-name']),
    part: text(row['sfp-vendor-part-number']),
    wavelengthNm: num(row['sfp-wavelength']),
    tempC: num(row['sfp-temperature']),
    voltageV: num(row['sfp-supply-voltage']),
    txDbm: num(row['sfp-tx-power']),
    rxDbm: num(row['sfp-rx-power']),
    warnings: [],
  }
  if (!s.present) return s
  if (s.rxDbm != null && s.rxDbm < RX_LOW_DBM) s.warnings.push(`Weak signal received: ${s.rxDbm} dBm (below ${RX_LOW_DBM} dBm). Clean the connectors, check the fibre for tight bends, and check that both modules match (wavelength, single/multi-mode).`)
  if (s.tempC != null && s.tempC >= HOT_C) s.warnings.push(`The module runs hot: ${s.tempC} °C (most are rated to ${HOT_C} °C). Check airflow; copper RJ45 SFP+ modules run hottest.`)
  return s
}

export type Frames = { mtu: number; l2mtu: number; rx: string; tx: string }

/** The set-port-frames intent for what changed, or null. Fields the router didn't report are never sent. */
export function framesIntent(port: string, was: Partial<Frames>, now: Frames): Record<string, unknown> | null {
  const i: Record<string, unknown> = { kind: 'set-port-frames', interface: port }
  if (was.l2mtu != null && now.l2mtu !== was.l2mtu) i.l2mtu = now.l2mtu
  if (was.mtu != null && now.mtu !== was.mtu) i.mtu = now.mtu
  if (was.rx != null && now.rx !== was.rx) i.rx_flow_control = now.rx
  if (was.tx != null && now.tx !== was.tx) i.tx_flow_control = now.tx
  return Object.keys(i).length > 2 ? i : null
}

/** A browser-side check for the frame settings (the server checks again): an error message, or ''. */
export function framesError(f: Frames, maxL2?: number): string {
  const max = Math.min(maxL2 ?? 16000, 16000)
  if (!Number.isInteger(f.l2mtu) || f.l2mtu < 1280 || f.l2mtu > max) return `L2 MTU must be 1280-${max}`
  if (!Number.isInteger(f.mtu) || f.mtu < 1280 || f.mtu > f.l2mtu) return `MTU must be 1280-${f.l2mtu} (no larger than the L2 MTU)`
  return ''
}
