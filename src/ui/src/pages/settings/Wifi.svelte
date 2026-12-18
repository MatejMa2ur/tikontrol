<script module lang="ts">
  // The uplink script (with its passphrase) of the last reviewed wireless uplink: the page re-mounts after an apply,
  // so it lives here and stays visible until the user leaves Settings → WiFi. Never stored anywhere else.
  export const meshKept = $state({ script: '' })
  if (typeof window !== 'undefined') addEventListener('hashchange', () => { if (!location.hash.startsWith('#/settings/wifi')) meshKept.script = '' })
</script>

<script lang="ts">
  import { ssids, radios, raw, clients, hw, router } from '../../lib/data'
  import { displayName } from '../../lib/live.svelte'
  import { review, type Intent } from '../../lib/apply.svelte'
  import Icon from '../../lib/Icon.svelte'
  import Section from '../../lib/ui/Section.svelte'
  import Field from '../../lib/ui/Field.svelte'
  import Toggle from '../../lib/ui/Toggle.svelte'
  import Modal from '../../lib/ui/Modal.svelte'
  import Qr from '../../lib/ui/Qr.svelte'
  import { cmr, loadCmr } from '../../lib/cmr.svelte'
  import { nightOptimise, validTime, tuningOf, tuningIntent, tuningValid, validRekey, MIN_RATES, sigRangeOf, sigRangeIntent, SIG_MIN, SIG_MAX, type Tuning } from '../../lib/wifiplus'
  import { wifiDoctor } from '../../lib/wifidoctor'
  import { eapIfaces, enterpriseIntent, enterpriseProblem, radiusForWifi, type Enterprise } from '../../lib/wifiwatch'
  import { apRows, apSsids, generatePassphrase, linkQuality, meshUplink, remoteScript, uplinkCmds, validRemoteName, validUplinkSsid, MESH_TAG } from '../../lib/meshlink'

  const legacy = hw.wifiPackage !== 'wifi'
  // WiFi Doctor (lib/wifidoctor.ts): config mistakes with a Safe-apply fix where one exists
  // pages re-mount after a new snapshot loads (App.svelte), so this follows applied fixes
  const doctor = $derived(wifiDoctor(raw))
  const pkg = legacy ? 'wireless' : 'wifi'
  const NEW_PKG = `Needs the new wifi package (hAP ax/be). Not available on ${router.board ?? 'this router'}`

  // real rows: the snapshot's wifi interfaces (normalizeWifi: auth, master band), bridge ports, VLANs, schedules
  // the wireless uplink (tik:mesh) is managed only in its own section: never offered as an ordinary SSID
  const ALL: any[] = raw.wifi ?? []
  const W: any[] = apRows(ALL)
  const pvidOf = (ifn: string) => +((raw.bridgePorts ?? []).find((p: any) => p.interface === ifn)?.pvid ?? 1)
  const networks: { id: number; name: string }[] = [{ id: 1, name: 'Default' }, ...(raw.vlans ?? []).map((v: any) => ({ id: +v['vlan-id'], name: String(v.comment ?? '').startsWith('tik:net:') ? v.comment.slice(8) : v.name }))]
  const netName = (id: number) => networks.find((n) => n.id === id)?.name ?? `VLAN ${id}`
  const secOf = (auth?: string[]) => (!auth ? 'wpa2' : !auth.length ? 'open' : auth.includes('owe') ? 'owe' : auth.includes('wpa3-psk') ? (auth.includes('wpa2-psk') ? 'wpa2-wpa3' : 'wpa3') : 'wpa2')
  const mbit = (n: unknown) => (+(n ?? 0) ? `${+(+n! / 1e6).toFixed(1)}M` : '0')
  const sched = (ifn: string, on: boolean) => String((raw.scheduler ?? []).find((x: any) => x.name === `tik-wifi-${on ? 'on' : 'off'}-${ifn}`)?.['start-time'] ?? '').slice(0, 5)
  // physical radios (virtual APs ride on their master); one checkbox per band
  const phys = radios.filter((r) => !ALL.find((w) => w.name === r.name)?.['master-interface'])

  type Ssid = { name: string; password: string; security: string; bands: string[]; ifaces: string[]; network: number; hidden: boolean; isolation: boolean; guest: boolean; schedule: boolean; from: string; to: string; limit: string; ft: boolean; steer: boolean; passpoint: boolean }
  const fromRouter = (s: (typeof ssids)[number]): Ssid => {
    const rows = W.filter((w) => w.ssid === s.ssid), w0 = rows[0] ?? {}
    const lim = rows.length && (+w0['default-ap-tx-limit'] || +w0['default-client-tx-limit']) ? `${mbit(w0['default-ap-tx-limit'])}/${mbit(w0['default-client-tx-limit'])}` : ''
    return { name: s.ssid, password: '', security: secOf(w0.auth), bands: s.radios.map((r) => r.band), ifaces: s.radios.map((r) => r.name), network: w0.name ? pvidOf(w0.name) : 1, hidden: !!w0['hide-ssid'], isolation: w0['default-forwarding'] === false, guest: String(w0.comment ?? '').startsWith('tik:guest') && !(w0.name && pvidOf(w0.name) !== 1), schedule: !!(w0.name && sched(w0.name, true)), from: (w0.name && sched(w0.name, true)) || '07:00', to: (w0.name && sched(w0.name, false)) || '23:00', limit: lim, ft: w0.ft === true, steer: w0.steering !== false, passpoint: String(w0.interworking ?? '').startsWith('tik-passpoint-') }
  }
  // CMR networks select APs by label (src/server/src/cmr.rs resolves the selector)
  $effect(() => { loadCmr() })
  const cmrAps = (ssid: string) => cmr.data?.wifi?.find((w) => w.ssid === ssid)
  let list = $state(apSsids(ssids, ALL).map(fromRouter))
  let edit = $state<Ssid | null>(null)
  let editIdx = $state(-1)
  let qr = $state<Ssid | null>(null)
  let qrPass = $state('')

  // PMF, DTIM, rekey, multicast to unicast, minimum rate (server: wifi-tuning), read from the SSID's first interface
  let tune = $state<Tuning | null>(null), tuneWas = $state<Tuning | null>(null)
  // minimum signal per interface (server: wifi-signal-range / remove-wifi-signal-range); '' = off
  let sigEd = $state<Record<string, string>>({})
  const sigNow = (ifn: string) => { const n = sigRangeOf(raw, ifn); return n === null ? '' : String(n) }
  const SIG_STEPS = Array.from({ length: (SIG_MAX - SIG_MIN) / 5 + 1 }, (_, k) => SIG_MIN + 5 * k)
  const sigOpts = (ifn: string) => [...new Set([...SIG_STEPS, ...(sigNow(ifn) ? [+sigNow(ifn)] : [])])].sort((a, b) => a - b)
  const sigIntent = (ifn: string) => sigRangeIntent(pkg, ifn, sigNow(ifn) ? +sigNow(ifn) : null, sigEd[ifn] ? +sigEd[ifn] : null)
  function reviewSig(ifn: string) {
    const i = sigIntent(ifn) as Intent | undefined
    if (i) review(i.kind === 'wifi-signal-range' ? `${ifn} only accepts clients at ${i.min} dBm or better` : `Remove the signal limit on ${ifn}`, cmds(i), i)
  }
  function open(i: number) { sigEd = Object.fromEntries((i >= 0 ? list[i].ifaces : []).map((f) => [f, sigNow(f)]));
    tuneWas = i >= 0 && list[i].ifaces[0] ? tuningOf(raw, legacy, list[i].ifaces[0]) : null; tune = tuneWas && { ...tuneWas }; editIdx = i; edit = i < 0 ? { ...fromRouter({ ssid: '', radios: phys.map((r) => ({ name: r.name, band: r.band, running: true })), clients: 0 }), name: '' } : structuredClone($state.snapshot(list[i])) }
  // Safe apply intents (server: src/server/src/intents/wifi.rs). One intent per review.
  function intentFor(s: Ssid): Intent | undefined {
    if (editIdx < 0) { const m = phys.find((r) => s.bands.includes(r.band)); return m && s.password.length >= 8 ? { kind: 'wifi-guest', package: pkg, master: m.name, ssid: s.name, passphrase: s.password } : undefined }
    const before = list[editIdx]
    // keep this SSID's own interfaces on ticked bands, add the physical radio of a newly ticked band, switch off unticked ones
    const keep = before.ifaces.filter((i) => s.bands.includes(radios.find((r) => r.name === i)?.band ?? ''))
    const added = phys.filter((r) => s.bands.includes(r.band) && !before.bands.includes(r.band)).map((r) => r.name)
    const ifs = [...keep, ...added]
    if (!ifs.length) return
    const [down, up] = s.limit ? s.limit.split('/') : ['0', '0']
    return {
      kind: 'wifi-network', package: pkg, interfaces: ifs,
      ...(s.name !== before.name || added.length ? { ssid: s.name } : {}),
      ...(s.hidden !== before.hidden ? { hidden: s.hidden } : {}),
      ...(s.isolation !== before.isolation ? { isolated: s.isolation } : {}),
      ...(s.security !== before.security && s.security !== 'open' ? { security: s.security } : {}),
      ...(s.password && s.security !== 'owe' ? { passphrase: s.password } : {}),
      ...(before.ifaces.some((i) => !keep.includes(i)) ? { off: before.ifaces.filter((i) => !keep.includes(i)) } : {}),
      ...(s.network !== before.network ? { vlan: s.network } : {}),
      ...(legacy && s.limit !== before.limit ? { limit_down: down || '0', limit_up: up || down || '0' } : {}),
    }
  }
  // offline mockup only: with the server the review shows the commands it compiled
  const cmds = (i?: Intent) => (i ? [`# ${i.kind}: ${JSON.stringify({ ...i, kind: undefined, passphrase: i.passphrase ? '********' : undefined })}`] : ['# pick at least one band (and a password of 8+ characters for a new network)'])
  function save() {
    const i = intentFor(edit!)
    review(editIdx < 0 ? `Create SSID ${edit!.name}` : `Update SSID ${edit!.name}`, cmds(i), i)
    edit = null
  }
  function reviewSchedule(s: Ssid) {
    const r = s.ifaces[0]
    if (r) { const i: Intent = { kind: 'wifi-schedule', package: pkg, interface: r, on: s.from, off: s.to }; review(`Wi-Fi schedule for ${s.name}`, cmds(i), i) }
  }
  const tuneIntent = $derived(edit && tune && tuneWas ? tuningIntent(pkg, edit.ifaces, tuneWas, tune) : undefined)
  function reviewTuning(s: Ssid) {
    if (tuneIntent) review(`Wi-Fi tuning for ${s.name}`, cmds(tuneIntent as Intent), tuneIntent as Intent)
  }
  // 802.11r (ft) and 802.11k/v (steering) per SSID, new wifi package only (server: wifi-roaming)
  function reviewRoaming(s: Ssid) {
    const b = list[editIdx]
    const i: Intent = { kind: 'wifi-roaming', interfaces: s.ifaces, ...(s.ft !== b.ft ? { ft: s.ft } : {}), ...(s.steer !== b.steer ? { steering: s.steer } : {}) }
    review(`Roaming for ${s.name}`, cmds(i), i)
  }
  // Passpoint: one tagged interworking profile per interface; switching it off removes it
  let pp = $state({ domain: '', method: 'eap-tls', type: 'private', internet: true })
  function reviewPasspoint(s: Ssid) {
    const ifn = s.ifaces[0]
    if (!ifn) return
    const i: Intent = s.passpoint
      ? { kind: 'wifi-passpoint', interface: ifn, domain: pp.domain, realm_method: pp.method, network_type: pp.type, internet: pp.internet }
      : { kind: 'remove-wifi-passpoint', interface: ifn }
    review(`Passpoint on ${ifn}`, cmds(i), i)
  }
  // MLO: only offered when a radio reports a multi-link group (Wi-Fi 7)
  const wifiNets: { name: string; mlo?: boolean }[] = raw.wifiNetworks ?? []
  const mloOk = !legacy && (raw.wifiRadios ?? []).some((r: any) => r['ml-group'])
  // WIFI: QR payload; \ ; , : " are escaped (zxing spec). The password is typed here and never leaves the browser.
  const esc = (v: string) => v.replace(/([\\;,:"])/g, '\\$1')
  const noPass = (s: Ssid) => s.security === 'open' || s.security === 'owe'
  const wifiQr = (s: Ssid) => `WIFI:T:${noPass(s) ? 'nopass' : 'WPA'};S:${esc(s.name)};${noPass(s) ? '' : `P:${esc(qrPass)};`}${s.hidden ? 'H:true;' : ''};`
  const SEC_LABEL: Record<string, string> = { wpa2: 'WPA2', wpa3: 'WPA3', open: 'Open', owe: 'Enhanced Open', 'wpa2-wpa3': 'WPA2/WPA3' }

  // nightly channel optimisation (wifi package): a tik-chanopt scheduler re-picks channels at a quiet hour
  const night = nightOptimise(raw)
  let nightEd = $state({ on: night.on, time: night.time })
  const nightDirty = $derived(nightEd.on !== night.on || (nightEd.on && nightEd.time !== night.time))
  function reviewNight() {
    const i: Intent = nightEd.on ? { kind: 'wifi-night-optimise', time: nightEd.time } : { kind: 'remove-wifi-night-optimise' }
    review(nightEd.on ? `Optimise Wi-Fi channels nightly at ${nightEd.time}` : 'Stop the nightly channel optimisation', cmds(i), i)
  }

  // per-radio channel / power
  let rf = $state(phys.map((r) => ({ name: r.name, band: r.band, widths: r.widths.filter((w) => w <= r.maxWidth), channel: 'auto', width: r.width ?? r.maxWidth, power: 'default', on: r.running })))
  type Rf = (typeof rf)[number]
  const pkgPath = pkg === 'wifi' ? '/interface/wifi' : '/interface/wireless'
  const freqOf = (r: Rf) => (r.channel === 'auto' ? 'auto' : String((r.band.startsWith('2') ? 2407 : r.band.startsWith('6') ? 5950 : 5000) + 5 * +r.channel))
  const WIDTHS: Record<string, Record<number, string>> = {
    wifi: { 20: '20mhz', 40: '20/40mhz', 80: '20/40/80mhz', 160: '20/40/80/160mhz', 320: '20/40/80/160/320mhz' },
    wireless: { 20: '20mhz', 40: '20/40mhz-XX', 80: '20/40/80mhz-XXXX', 160: '20/40/80/160mhz-XXXXXXXX' },
  }
  const widthOf = (r: Rf) => WIDTHS[pkg][r.width] ?? '20mhz'
  const powerOf = (r: Rf) => (r.power === 'default' ? 'default' : String(r.power === 'high' ? 20 : r.power === 'medium' ? 14 : 8))
  const radioCli = (r: Rf) => pkg === 'wifi'
    ? `/interface/wifi/set [find name="${r.name}"] channel.frequency=${freqOf(r)} channel.width=${widthOf(r)}${r.power === 'default' ? '' : ` configuration.tx-power=${powerOf(r)}`}`
    : `/interface/wireless/set [find name="${r.name}"] frequency=${freqOf(r)} channel-width=${widthOf(r)}${r.power === 'default' ? ' tx-power-mode=default' : ` tx-power-mode=all-rates-fixed tx-power=${powerOf(r)}`}`
  const radioIntent = (r: Rf): Intent => ({ kind: 'wifi-radio', package: pkg, interface: r.name, frequency: freqOf(r), width: widthOf(r), tx_power: powerOf(r) })
  // Access rules: tikontrol's own access-list entries (tik:acl / tik:sigrange) and schedules (tik-wifi-on/off-<if>).
  // raw.accessList is already the right package's list (normalizeWifi). Only tik-tagged objects get a Remove button:
  // the remove intents refuse anything else.
  const acl: any[] = Array.isArray(raw.accessList) ? raw.accessList : []
  const macRules = acl.filter((a) => String(a.comment ?? '').startsWith('tik:acl:'))
  const allowed = (a: any) => (a.action != null ? a.action === 'accept' : a.authentication !== false)
  const sigIfs = [...new Set(acl.map((a) => String(a.comment ?? '')).filter((c) => c.startsWith('tik:sigrange:')).map((c) => c.slice(13)))]
  const sigMin = (ifn: string) => String(acl.find((a) => a.comment === `tik:sigrange:${ifn}` && a['signal-range'])?.['signal-range'] ?? '').split('..')[0]
  const otherRules = acl.filter((a) => !String(a.comment ?? '').startsWith('tik:')).length
  const schedIfs = (raw.scheduler ?? []).map((x: any) => String(x.name ?? '')).filter((n: string) => n.startsWith('tik-wifi-on-')).map((n: string) => n.slice(12))
  const guestOf = (s: Ssid) => W.find((w) => w.ssid === s.name && String(w.comment ?? '').startsWith('tik:guest:') && w['master-interface'])
  let mf = $state({ mac: '', allow: false, iface: '' })
  const macOk = $derived(/^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i.test(mf.mac.trim()))
  function reviewMac() {
    const mac = mf.mac.trim().toUpperCase().replaceAll('-', ':')
    const i: Intent = { kind: 'wifi-access-list', package: pkg, mac, allow: mf.allow, ...(mf.iface ? { interface: mf.iface } : {}) }
    review(`${mf.allow ? 'Allow' : 'Deny'} ${mac} on Wi-Fi`, [`${pkgPath}/access-list/add mac-address=${mac}${mf.iface ? ` interface=${mf.iface}` : ''} ${legacy ? `authentication=${mf.allow ? 'yes' : 'no'} forwarding=${mf.allow ? 'yes' : 'no'}` : `action=${mf.allow ? 'accept' : 'reject'}`} comment=tik:acl:${mac}`], i)
  }
  // WPA2/WPA3-Enterprise (server: wifi-enterprise / remove-wifi-enterprise in intents/wifisec.rs). The shared secret
  // goes to the server once, for this change; it is masked in the review and never shown or read back.
  const onEap = eapIfaces(raw)
  let ent = $state<Enterprise>({ interfaces: [], radius: '', secret: '', vlan: '' })
  const entWhy = $derived(enterpriseProblem(raw, ent))
  const backProfiles: string[] = (raw.secProfiles ?? []).map((p: any) => String(p.name)).filter((n: string) => n !== 'tik-eap')
  let back = $state({ profile: backProfiles[0] ?? '', security: 'wpa2-wpa3' })
  function reviewEnterprise() {
    const i = enterpriseIntent(ent) as Intent, has = radiusForWifi(raw, ent.radius)
    const set = ent.interfaces.map((f) => legacy ? `/interface/wireless/set [find name="${f}"] security-profile=tik-eap${ent.vlan ? ` vlan-mode=use-tag vlan-id=${+ent.vlan}` : ''}` : `/interface/wifi/set [find name="${f}"] security.authentication-types=wpa2-eap,wpa3-eap${ent.vlan ? ` datapath.vlan-id=${+ent.vlan}` : ''}`)
    review(`WPA-Enterprise on ${ent.interfaces.join(', ')}`, [
      ...(has ? [] : [`/radius/add address=${ent.radius.trim()} secret="********" service=wireless comment=tik:radius:${ent.radius.trim()}`]),
      ...(legacy && !(raw.secProfiles ?? []).some((p: any) => p.name === 'tik-eap') ? ['/interface/wireless/security-profiles/add name=tik-eap mode=dynamic-keys authentication-types=wpa2-eap eap-methods=passthrough comment=tik:eap'] : []),
      ...set,
    ], i)
    ent.secret = ''
  }
  function reviewBack() {
    const i: Intent = legacy ? { kind: 'remove-wifi-enterprise', interfaces: onEap, security_profile: back.profile } : { kind: 'remove-wifi-enterprise', interfaces: onEap, security: back.security }
    review(`Wi-Fi password instead of Enterprise on ${onEap.join(', ')}`, onEap.map((f) => legacy ? `/interface/wireless/set [find name="${f}"] security-profile=${back.profile}` : `/interface/wifi/set [find name="${f}"] security.authentication-types=${back.security === 'wpa2' ? 'wpa2-psk' : back.security === 'wpa3' ? 'wpa3-psk' : 'wpa2-psk,wpa3-psk'}`), i)
  }
  // Wireless uplink to another AP (server: wifi-mesh-uplink in intents/wifimesh.rs). The passphrase is made in this
  // browser, sent to the router once and shown only in the script for the other AP; tikontrol never reads it back.
  const uplink = meshUplink(raw)
  const meshRadios = phys.filter((r) => !String(W.find((w) => w.name === r.name)?.mode ?? '').includes('station') && W.find((w) => w.name === r.name)?.comment !== 'tik:wifiwan')
  let mesh = $state({ radio: meshRadios.find((r) => r.band.startsWith('5'))?.name ?? meshRadios[0]?.name ?? '', ssid: 'tik-uplink', pass: generatePassphrase(), pkg: pkg as 'wireless' | 'wifi', remoteRadio: legacy ? 'wlan1' : 'wifi1', remoteBridge: 'bridge', copied: false, saved: false })
  const meshBridge = $derived(String((raw.bridgePorts ?? []).find((p: any) => p.interface === mesh.radio)?.bridge ?? '') || undefined)
  const meshScript = $derived(remoteScript(mesh.ssid, mesh.pass, { pkg: mesh.pkg, radio: mesh.remoteRadio, bridge: mesh.remoteBridge }))
  async function copyMesh() {
    try { await navigator.clipboard.writeText(meshScript ?? ''); mesh.copied = true } catch { mesh.copied = false }
  }
  function reviewMesh() {
    const i: Intent = { kind: 'wifi-mesh-uplink', radio: mesh.radio, ssid: mesh.ssid, passphrase: mesh.pass }
    meshKept.script = meshScript ?? ''
    review(`Wireless uplink ${mesh.ssid} on ${mesh.radio}`, uplinkCmds(pkg, mesh.radio, mesh.ssid, meshBridge), i)
  }
  function reviewMeshRemove() {
    review('Remove the wireless uplink', [...(legacy ? [`/interface/bridge/port/remove [find comment="${MESH_TAG}"]`] : []), `${pkgPath}/remove [find comment="${MESH_TAG}"]`, ...(legacy ? [`/interface/wireless/security-profiles/remove [find comment="${MESH_TAG}"]`] : [])], { kind: 'remove-wifi-mesh-uplink' })
  }
  const channels = (band: string) => (band.startsWith('2') ? ['auto', '1', '6', '11'] : band.startsWith('6') ? ['auto', '5', '37', '69', '101', '133', '165', '197'] : ['auto', '36', '44', '52', '100', '116', '132', '149'])
</script>

{#if doctor.length}
  <Section title="WiFi Doctor" desc="Checks of the current Wi-Fi settings. Each fix opens Safe apply: you see the change first, and it reverts unless you keep it." ros={legacy ? '/interface/wireless/print proplist=name,ssid,band,frequency,channel-width,security-profile,default-forwarding,rate-set,supported-rates-b,wps-mode; /interface/wireless/security-profiles/print proplist=name,mode,authentication-types,management-protection; /interface/wireless/monitor [find] once' : '/interface/wifi/print proplist=name,configuration.ssid,channel.band,channel.frequency,channel.width,security.authentication-types,security.management-protection,security.wps,datapath.client-isolation; /interface/wifi/monitor [find] once'}>
    <ul class="doctor">
      {#each doctor as d (d.id)}
        <li><span class="dot {d.level}" aria-hidden="true"></span><div><b>{d.title}</b><span class="muted small"> · {d.level === 'bad' ? 'problem' : d.level === 'warn' ? 'warning' : 'note'}</span><div class="muted small">{d.detail}</div></div>
          {#if d.fix}{@const f = d.fix}<button class="btn small" onclick={() => review(f.title, cmds(f.intent as Intent), f.intent as Intent)}>Review fix: {f.label}</button>{/if}</li>
      {/each}
    </ul>
  </Section>
{/if}

<Section title="WiFi networks" desc="Each SSID can broadcast on one or more bands." ros={legacy ? '/interface/wireless/print; /interface/wireless/security-profiles/print proplist=name,mode,authentication-types,management-protection' : '/interface/wifi/print proplist=name,configuration.ssid,channel.band,master-interface,security.authentication-types,configuration.hide-ssid,running,disabled,comment; /interface/wifi/network/print'}>
  {#snippet actions()}<button class="btn primary" onclick={() => open(-1)}><Icon name="plus" size={14} /> Create New</button>{/snippet}
  <table>
    <thead><tr><th>Name</th><th>Security</th><th>Bands</th><th>Network</th><th>Clients</th><th></th></tr></thead>
    <tbody>
      {#each list as s, i}
        <tr onclick={() => open(i)}>
          <td><span class="row"><Icon name="wifi" size={15} /><button class="plain" onclick={(e) => { e.stopPropagation(); open(i) }}><b>{s.name}</b></button>{#if s.hidden}<span class="pill">hidden</span>{/if}{#if s.guest}<span class="pill">guest</span>{/if}</span></td>
          <td>{SEC_LABEL[s.security] ?? s.security}</td>
          <td>{s.bands.join(' + ')}</td>
          <td>{netName(s.network)}</td>
          <td>{clients.filter((c) => c.ssid === s.name).length}</td>
          <td class="r">
            <button class="btn small" onclick={(e) => { e.stopPropagation(); qr = s; qrPass = '' }}>QR code</button>
            {#if guestOf(s)}{@const g = guestOf(s)}<button class="btn small" onclick={(e) => { e.stopPropagation(); review(`Remove guest network ${s.name}`, [`${pkgPath}/remove [find comment="${g.comment}"]`, ...(legacy ? [`/interface/wireless/security-profiles/remove [find comment="${g.comment}"]`] : [])], { kind: 'remove-wifi-guest', package: pkg, master: g['master-interface'], ssid: s.name }) }}>Remove</button>{/if}
          </td>
        </tr>
      {/each}
    </tbody>
  </table>
</Section>

<Section title="Radios" desc="Channel, width and transmit power per band. Auto picks the quietest channel at boot." ros={legacy ? '/interface/wireless/print where interface-type!=virtual' : '/interface/wifi/print proplist=name,channel.band,channel.width,running,disabled where !master-interface; /interface/wifi/radio/print'}>
  {#each rf as r}
    <Field label="{r.band} · {r.name}">
      <select bind:value={r.channel}>{#each channels(r.band) as c}<option value={c}>{c === 'auto' ? 'Auto channel' : `Channel ${c}`}</option>{/each}</select>
      <select bind:value={r.width}>{#each r.widths as w}<option value={w}>{w} MHz</option>{/each}</select>
      <select bind:value={r.power}><option value="default">Auto power</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select>
      <button class="btn small" onclick={() => review(`Radio settings for ${r.name}`, [radioCli(r)], radioIntent(r))}>Apply</button>
      <button class="btn small" onclick={() => review(`${r.on ? 'Turn off' : 'Turn on'} ${r.name}`, [`${pkgPath}/${r.on ? 'disable' : 'enable'} [find name="${r.name}"]`], { kind: 'wifi-radio-enabled', package: pkg, interface: r.name, enabled: !r.on })}>{r.on ? 'Turn off' : 'Turn on'}</button>
    </Field>
  {/each}
  <Field label="Optimise channels nightly" help={legacy ? undefined : `Each night at this time the router scans and moves its radios to the quietest channels. Clients drop for a few seconds.${night.disabled ? ' The schedule is disabled on the router now.' : ''}`} na={legacy ? NEW_PKG : undefined}>
    <Toggle bind:checked={nightEd.on} disabled={legacy} label="Optimise channels nightly" />
    {#if !legacy && nightEd.on}<input type="time" bind:value={nightEd.time} aria-label="Time of the nightly optimisation" required />{/if}
    {#if !legacy && nightDirty}<button class="btn small" disabled={nightEd.on && !validTime(nightEd.time)} onclick={reviewNight}>Review</button>{/if}
  </Field>
  <div class="r"><button class="btn" disabled={!rf.length} onclick={() => review('Radio settings', rf.map(radioCli), rf.length === 1 ? radioIntent(rf[0]) : { kind: 'batch', title: 'Radio settings', intents: rf.slice(0, 8).map(radioIntent) })}>Apply all radios</button></div>
</Section>

<Section title="Wireless uplink to another access point" desc="Connect a second MikroTik access point over Wi-Fi instead of a cable: this router gets a hidden uplink network in its LAN, and the other access point joins it as a station-bridge. tikontrol only changes this router: you run the script on the other one." ros={legacy ? '/interface/wireless/print proplist=name,ssid,master-interface,comment; /interface/wireless/registration-table/print proplist=interface,mac-address,signal-strength,tx-rate,uptime' : '/interface/wifi/print proplist=name,configuration.ssid,master-interface,comment; /interface/wifi/registration-table/print proplist=interface,mac-address,signal,tx-rate,uptime'}>
  {#if uplink}
    <p class="small">Uplink (hidden, for access points): <b>{uplink.ssid}</b> on <b>{uplink.radio}</b>, interface {uplink.iface}.</p>
    {#if meshKept.script}
      <label class="small" for="mesh-kept"><b>Script for the other access point</b> (not for this router). Copy it now: it disappears when you leave this page, and tikontrol can't show the passphrase again.</label>
      <textarea id="mesh-kept" class="mono script" readonly rows="9" value={meshKept.script}></textarea>
      <div class="row"><button class="btn small" onclick={async () => { try { await navigator.clipboard.writeText(meshKept.script); mesh.copied = true } catch { mesh.copied = false } }}>Copy script</button><span class="muted small" role="status" aria-live="polite">{mesh.copied ? 'Copied' : ''}</span></div>
    {/if}
    {#if uplink.peers.length}
      <table>
        <caption class="muted small">Access points connected now</caption>
        <thead><tr><th>Access point (MAC)</th><th>Signal</th><th>Rate</th><th>Connected for</th></tr></thead>
        <tbody>
          {#each uplink.peers as p (p.mac)}
            <tr><td class="mono">{p.mac}</td><td>{p.signal ?? '?'} dBm <span class="pill {linkQuality(p.signal) === 'good' ? 'ok' : linkQuality(p.signal) === 'weak' ? 'bad' : ''}">{linkQuality(p.signal)}</span></td><td>{p.rate || '?'}</td><td>{p.uptime || '?'}</td></tr>
          {/each}
        </tbody>
      </table>
      {#if uplink.peers.some((p) => linkQuality(p.signal) === 'weak')}<p class="muted small">A weak uplink is slow and drops: move the access point closer, or use a cable.</p>{/if}
    {:else}<p class="muted small">No access point is connected to the uplink yet. Run the script on the other access point, then reload.</p>{/if}
    <div class="r"><button class="btn" onclick={reviewMeshRemove}>Remove uplink…</button></div>
  {:else if meshRadios.length}
    <Field label="Radio on this router" help="The uplink shares this radio's channel with its clients. 5 GHz is faster, 2.4 GHz reaches further">
      <select bind:value={mesh.radio} aria-label="Radio for the uplink">{#each meshRadios as r}<option value={r.name}>{r.band} · {r.name}</option>{/each}</select>
    </Field>
    <Field label="Uplink network name" help="Hidden, used only by your access points. Letters, digits, '.', '_' and '-'">
      <input type="text" bind:value={mesh.ssid} maxlength="32" autocomplete="off" spellcheck="false" aria-invalid={!validUplinkSsid(mesh.ssid)} aria-describedby="mesh-ssid-err" />
      {#if !validUplinkSsid(mesh.ssid)}<span id="mesh-ssid-err" class="err small" role="alert">1-32 letters, digits, '.', '_' or '-'</span>{/if}
    </Field>
    <Field label="Passphrase" help="Generated in this browser (24 random characters). Sent to the router once; tikontrol never reads it back">
      <span class="muted small">In the script below</span>
      <button class="btn small" onclick={() => { mesh.pass = generatePassphrase(); mesh.copied = false; mesh.saved = false }}>New passphrase</button>
    </Field>
    <h4 class="sub">The other access point</h4>
    <Field label="Its Wi-Fi package" help={mesh.pkg !== pkg ? 'Station-bridge needs the same package on both: this router uses ' + pkg : 'MikroTik station-bridge works only between MikroTik devices'}>
      <select bind:value={mesh.pkg} aria-label="Wi-Fi package of the other access point"><option value="wireless">wireless (older models)</option><option value="wifi">wifi (hAP ax and newer)</option></select>
    </Field>
    <Field label="Its radio and bridge" help="Names on the other access point, e.g. wlan1 or wifi1, and bridge. Its radio must be on the same band as the radio above. If it has only one radio, that radio stops serving its own clients">
      <input type="text" bind:value={mesh.remoteRadio} maxlength="32" aria-label="Radio name on the other access point" spellcheck="false" aria-invalid={!validRemoteName(mesh.remoteRadio)} />
      <input type="text" bind:value={mesh.remoteBridge} maxlength="32" aria-label="Bridge name on the other access point" spellcheck="false" aria-invalid={!validRemoteName(mesh.remoteBridge)} />
    </Field>
    {#if meshScript}
      <label class="small" for="mesh-script"><b>Script for the other access point</b> (not for this router). Copy it now: the passphrase can't be shown again later.</label>
      <textarea id="mesh-script" class="mono script" readonly rows="9" value={meshScript}></textarea>
      <div class="row"><button class="btn small" onclick={copyMesh}>Copy script</button><span class="muted small" role="status" aria-live="polite">{mesh.copied ? 'Copied' : ''}</span></div>
    {:else}<p class="err small" role="alert">Fix the names above to see the script.</p>{/if}
    <label class="chk"><input type="checkbox" bind:checked={mesh.saved} /> I saved the script (it holds the only copy of the passphrase)</label>
    <div class="r"><button class="btn" disabled={!meshScript || !mesh.radio || !(mesh.copied || mesh.saved)} aria-describedby="mesh-why" onclick={reviewMesh}>Review uplink on this router…</button>
      {#if meshScript && !(mesh.copied || mesh.saved)}<div id="mesh-why" class="muted small">Copy the script or tick "I saved the script" first.</div>{/if}</div>
  {:else}<Field label="Wireless uplink" na="This router has no radio that can serve an uplink"><span></span></Field>{/if}
</Section>

<Section title="Access rules" desc="Allow or deny single devices by MAC address. The router uses the first matching rule, so tikontrol puts new ones on top." ros={legacy ? '/interface/wireless/access-list/print proplist=mac-address,interface,signal-range,authentication,forwarding,vlan-id,comment; /system/scheduler/print where name~"^tik-wifi-"' : '/interface/wifi/access-list/print proplist=mac-address,interface,signal-range,action,vlan-id,comment; /system/scheduler/print where name~"^tik-wifi-"'}>
  {#if W.length}
    <Field label="MAC address filter" help="Deny blocks the device. Allow only restricts once the interface stops accepting unknown devices">
      <input type="text" bind:value={mf.mac} placeholder="02:00:00:00:00:01" aria-label="Device MAC address" autocomplete="off" spellcheck="false" />
      <select bind:value={mf.allow} aria-label="Allow or deny"><option value={false}>Deny</option><option value={true}>Allow</option></select>
      <select bind:value={mf.iface} aria-label="Wi-Fi interface"><option value="">All Wi-Fi interfaces</option>{#each W as w}<option value={w.name}>{w.name}{w.ssid ? ` (${w.ssid})` : ''}</option>{/each}</select>
      <button class="btn small" disabled={!macOk} onclick={reviewMac}>Review</button>
    </Field>
  {:else}<Field label="MAC address filter" na="This router reports no Wi-Fi interfaces"><span></span></Field>{/if}
  {#if macRules.length || sigIfs.length || schedIfs.length}
    <table>
      <thead><tr><th>Rule</th><th>Applies to</th><th></th></tr></thead>
      <tbody>
        {#each macRules as a}
          {@const mac = String(a['mac-address'] ?? a.comment.slice(8))}
          <tr><td><span class="pill {allowed(a) ? 'ok' : 'bad'}">{allowed(a) ? 'Allow' : 'Deny'}</span> <span class="mono">{mac}</span>{#if clients.find((c) => c.mac.toUpperCase() === mac.toUpperCase())} <span class="muted">{displayName(clients.find((c) => c.mac.toUpperCase() === mac.toUpperCase())!)}</span>{/if}</td>
            <td>{a.interface && a.interface !== 'any' ? a.interface : 'All Wi-Fi interfaces'}</td>
            <td class="r"><button class="btn small" onclick={() => review(`Remove Wi-Fi access rule for ${mac}`, [`${pkgPath}/access-list/remove [find comment="${a.comment}"]`], { kind: 'remove-wifi-access-list', package: pkg, mac })}>Remove</button></td></tr>
        {/each}
        {#each sigIfs as ifn}
          <tr><td>Minimum signal {sigMin(ifn) || '?'} dBm</td><td>{ifn}</td>
            <td class="r"><button class="btn small" onclick={() => review(`Remove the signal limit on ${ifn}`, [`${pkgPath}/access-list/remove [find comment="tik:sigrange:${ifn}"]`], { kind: 'remove-wifi-signal-range', package: pkg, interface: ifn })}>Remove</button></td></tr>
        {/each}
        {#each schedIfs as ifn}
          <tr><td>Schedule: on {sched(ifn, true) || '?'}, off {sched(ifn, false) || '?'}</td><td>{ifn}</td>
            <td class="r"><button class="btn small" onclick={() => review(`Remove the Wi-Fi schedule for ${ifn}`, [`/system/scheduler/remove [find comment="tik:wifisched:${ifn}"]`], { kind: 'remove-wifi-schedule', interface: ifn })}>Remove</button></td></tr>
        {/each}
      </tbody>
    </table>
  {:else}<div class="muted small">No access rules, signal limits or schedules from tikontrol.</div>{/if}
  {#if otherRules}<div class="muted small">{otherRules} more access-list {otherRules === 1 ? 'entry was' : 'entries were'} set up outside tikontrol (left as they are).</div>{/if}
  <div class="muted small">Signal limits and schedules are set in a network's Advanced settings (signal limits also per device on the Clients page).</div>
</Section>

<Section title="WPA-Enterprise (802.1X)" desc="Each person or device joins with its own login, checked by a RADIUS server, which can also put them on their own VLAN." ros={legacy ? '/radius/print proplist=address,service,disabled; /interface/wireless/print proplist=name,security-profile,vlan-mode,vlan-id; /interface/wireless/security-profiles/print proplist=name,mode,authentication-types' : '/radius/print proplist=address,service,disabled; /interface/wifi/print proplist=name,security.authentication-types,datapath.bridge,datapath.vlan-id'}>
  {#if W.length}
    {#if onEap.length}<p class="small">On WPA-Enterprise now: <b>{onEap.join(', ')}</b></p>{/if}
    <Field label="Interfaces" help="Every client on them must log in again">{#each W as w (w.name)}<label class="chk"><input type="checkbox" checked={ent.interfaces.includes(w.name)} onchange={() => (ent.interfaces = ent.interfaces.includes(w.name) ? ent.interfaces.filter((x) => x !== w.name) : [...ent.interfaces, w.name])} /> {w.name}{w.ssid ? ` (${w.ssid})` : ''}</label>{/each}</Field>
    <Field label="RADIUS server" help="IPv4 address of the server that checks the logins"><input type="text" bind:value={ent.radius} placeholder="192.0.2.10" autocomplete="off" spellcheck="false" /></Field>
    <Field label="Shared secret" help={ent.radius && radiusForWifi(raw, ent.radius) ? 'The router already has this server for Wi-Fi: its own secret is kept' : 'Sent to the router once; tikontrol never stores, shows or reads it back'}><input type="password" bind:value={ent.secret} autocomplete="new-password" placeholder="8-64 characters" disabled={!!ent.radius && radiusForWifi(raw, ent.radius)} /></Field>
    <Field label="Default VLAN" help="For users the RADIUS reply gives no VLAN (empty: the interface's own network)"><input type="text" inputmode="numeric" bind:value={ent.vlan} placeholder="none" /></Field>
    {#if legacy}<p class="muted small">Legacy wireless supports WPA2-Enterprise only; the VLAN comes from the Mikrotik-Wireless-VLANID attribute, and only applies with a default VLAN set (vlan-mode=use-tag).</p>{/if}
    <p class="small muted" role="status" aria-live="polite">{entWhy}</p>
    <div class="r"><button class="btn" disabled={!!entWhy} onclick={reviewEnterprise}>Review…</button></div>
    {#if onEap.length}
      <Field label="Back to a password" help={legacy ? 'The security profile (with its password) the interfaces use again' : 'The password already stored on the interfaces is used again'}>
        {#if legacy}<select bind:value={back.profile} aria-label="Security profile">{#each backProfiles as p}<option value={p}>{p}</option>{/each}</select>
        {:else}<select bind:value={back.security} aria-label="Security"><option value="wpa2">WPA2</option><option value="wpa2-wpa3">WPA2/WPA3</option><option value="wpa3">WPA3</option></select>{/if}
        <button class="btn small" disabled={legacy && !back.profile} onclick={reviewBack}>Review</button>
      </Field>
    {/if}
  {:else}<Field label="WPA-Enterprise" na="This router reports no Wi-Fi interfaces"><span></span></Field>{/if}
</Section>

{#if edit}
  <Modal title={editIdx < 0 ? 'Create WiFi network' : `Edit ${edit.name}`} onclose={() => (edit = null)} wide>
    <Field label="Name (SSID)"><input type="text" bind:value={edit.name} /></Field>
    {#if edit.security !== 'owe'}<Field label="Password" help="Never read back from the router"><input type="password" bind:value={edit.password} placeholder="unchanged" autocomplete="new-password" /></Field>{/if}
    <Field label="Security" help={edit.security === 'owe' ? 'Encrypted without a password: anyone can join, but nobody can read the traffic of others. Devices from before 2020 may not see the network.' : !legacy && editIdx < 0 ? 'For Enhanced Open, create the network first, then edit it' : undefined}><select bind:value={edit.security}><option value="wpa2">WPA2</option><option value="wpa2-wpa3">WPA2/WPA3</option><option value="wpa3">WPA3</option>{#if !legacy}<option value="owe" disabled={editIdx < 0}>Enhanced Open (OWE, no password)</option>{/if}<option value="open">Open</option></select></Field>
    <Field label="Bands" help={editIdx < 0 ? 'A new network starts on one radio' : 'Unticking a band turns that radio off; ticking one renames the SSID that radio broadcasts'}>{#each phys as r}<label class="chk"><input type="checkbox" checked={edit.bands.includes(r.band)} onchange={() => (edit!.bands = edit!.bands.includes(r.band) ? edit!.bands.filter((b) => b !== r.band) : [...edit!.bands, r.band])} /> {r.band}</label>{/each}{#if !hw.bands.includes('6 GHz')}<label class="chk na" title="No 6 GHz radio on this router"><input type="checkbox" disabled /> 6 GHz</label>{/if}</Field>
    <Field label="Network" help={editIdx < 0 ? 'Set it after creating the network' : 'Bridge VLAN (PVID) for this SSID'}><select bind:value={edit.network} disabled={editIdx < 0}>{#each networks as n}<option value={n.id}>{n.name}{n.id > 1 ? ` (VLAN ${n.id})` : ''}</option>{/each}</select></Field>
    {@const cw = cmrAps(edit.name)}
    {#if cw}
      <Field label="Broadcasting APs" help="CMR network: labels {(cw.labels ?? ['all']).join(', ')} select these adopted devices (only those with a radio broadcast it)"><span class="small">{cw.aps.join(', ') || 'none'}</span></Field>
    {:else}
      <Field label="Broadcasting APs" na="Only this router: more APs need MikroTik CMR/CAPsMAN"><span class="muted small">{router.identity}</span></Field>
    {/if}
    <Field label="Guest network" help="Isolated, internet only, optional portal"><Toggle bind:checked={edit.guest} disabled={editIdx >= 0} label="Guest" /></Field>
    <Field label="Client isolation" help="Clients can't see each other"><Toggle bind:checked={edit.isolation} label="Isolation" /></Field>
    <Field label="Hide SSID"><Toggle bind:checked={edit.hidden} label="Hide" /></Field>
    <details><summary class="small">Advanced</summary>
      <Field label="WiFi schedule"><Toggle bind:checked={edit.schedule} label="Schedule" /></Field>
      {#if edit.schedule}<Field label="On between" help="Applies to one radio"><input type="time" bind:value={edit.from} /><input type="time" bind:value={edit.to} /><button class="btn small" onclick={() => reviewSchedule(edit!)}>Review schedule</button></Field>{/if}
      <Field label="Speed limit per client" help="Download/upload, e.g. 50M/10M" na={legacy ? undefined : 'Not supported on the wifi package by tikontrol'}><input type="text" bind:value={edit.limit} placeholder="Unlimited" disabled={!legacy || editIdx < 0} /></Field>
      <Field label="MAC address filter" help="Router-wide or per interface: Access rules, below the radios"><span class="muted small">{macRules.length} rule{macRules.length === 1 ? '' : 's'} from tikontrol</span></Field>
      <Field label="Private PSK" help="Different password per device: open the device on the Clients page, Settings, Own Wi-Fi password"><a class="btn small" href="#/clients">Clients…</a></Field>
      {#if editIdx >= 0}
        <Field label="Fast roaming (802.11r)" na={legacy ? NEW_PKG : undefined} help="Faster hand-over between interfaces with this SSID"><Toggle bind:checked={edit.ft} disabled={legacy} label="Fast roaming" /></Field>
        <Field label="Band steering (802.11k/v)" na={legacy ? NEW_PKG : undefined} help="Suggest a better band or AP to clients"><Toggle bind:checked={edit.steer} disabled={legacy} label="Band steering" />
          {#if !legacy}<button class="btn small" onclick={() => reviewRoaming(edit!)}>Review roaming</button>{/if}</Field>
        <Field label="Hotspot 2.0 / Passpoint" na={legacy ? NEW_PKG : undefined} help="Needs WPA2/WPA3-Enterprise with RADIUS on this SSID"><Toggle bind:checked={edit.passpoint} disabled={legacy} label="Hotspot 2.0" /></Field>
        {#if !legacy && edit.passpoint}
          <Field label="Operator domain"><input type="text" bind:value={pp.domain} placeholder="example.com" /></Field>
          <Field label="Realm method"><select bind:value={pp.method}><option value="eap-tls">EAP-TLS</option><option value="eap-sim">EAP-SIM</option><option value="eap-aka">EAP-AKA</option><option value="not-specified">Not specified</option></select></Field>
          <Field label="Network type"><select bind:value={pp.type}>{#each ['private', 'private-with-guest', 'public-free', 'public-chargeable', 'personal-device'] as t}<option value={t}>{t}</option>{/each}</select><Toggle bind:checked={pp.internet} label="Internet" /></Field>
        {/if}
        {#if !legacy && (edit.passpoint || list[editIdx].passpoint)}<Field label=""><button class="btn small" onclick={() => reviewPasspoint(edit!)}>Review Passpoint</button></Field>{/if}
        <Field label="Minimum signal" help="Disconnects clients weaker than this, so they move to a closer access point or another band. Off lets every client stay">
          {#each edit.ifaces as ifn}
            <span class="row sig"><label class="small" for="sig-{ifn}">{ifn}</label>
              <select id="sig-{ifn}" bind:value={sigEd[ifn]}><option value="">Off</option>{#each sigOpts(ifn) as d}<option value={String(d)}>{d} dBm</option>{/each}</select>
              {#if sigIntent(ifn)}<button class="btn small" aria-label="Review minimum signal on {ifn}" onclick={() => reviewSig(ifn)}>Review</button>{/if}</span>
          {/each}
        </Field>
        {#if tune}
          <h4 class="sub">Tuning</h4>
          <Field label="Protected management frames (802.11w)" help={legacy ? 'Set on the security profile, which other SSIDs may share' : 'WPA3 needs it; "Allowed" lets older devices in too'}><select bind:value={tune.pmf}><option value="disabled">Off</option><option value="allowed">Allowed</option><option value="required">Required</option></select></Field>
          <Field label="DTIM period" na={legacy ? NEW_PKG : undefined} help="Beacons between broadcast deliveries: higher saves phone battery, lower suits casting and calls"><input type="number" min="1" max="15" bind:value={tune.dtim} disabled={legacy} /></Field>
          <Field label="Group rekey interval" help="How often the broadcast key changes, 30s to 1d (e.g. 1h)"><input type="text" bind:value={tune.rekey} maxlength="8" aria-invalid={tune.rekey !== tuneWas?.rekey && !validRekey(tune.rekey)} aria-describedby="rekey-err" />{#if tune.rekey !== tuneWas?.rekey && !validRekey(tune.rekey)}<span id="rekey-err" class="err small" role="alert">Use a number and s, m, h or d, from 30s to 1d</span>{/if}</Field>
          <Field label="Multicast to unicast" help="Sends multicast (IPTV, casting) to each client separately: more reliable on busy Wi-Fi"><Toggle bind:checked={tune.mcast} label="Multicast to unicast" /></Field>
          <Field label="Minimum data rate" na={legacy ? undefined : 'Not available on the wifi package'} help="Higher drops old 802.11b devices and makes clients at the edge roam sooner"><select bind:value={tune.minRate} disabled={!legacy}>{#each MIN_RATES as m}<option value={m}>{m === 1 ? 'All rates (default)' : `${m} Mbps`}</option>{/each}</select></Field>
          <Field label=""><button class="btn small" disabled={!tuneIntent || !tuneWas || !tuningValid(tuneWas, tune)} onclick={() => reviewTuning(edit!)}>Review tuning</button></Field>
        {/if}
      {/if}
      <Field label="MLO (WiFi 7)" na={mloOk ? undefined : hw.wifiStandard === 'WiFi 7' ? 'No radio reports a multi-link group (needs wifi-qcom-be or wifi-mediatek and a recent RouterOS)' : 'Needs WiFi 7 hardware (e.g. hAP be³)'}>
        {#each wifiNets as n}<label class="chk"><input type="checkbox" checked={n.mlo !== false} onchange={(e) => review(`${(e.target as HTMLInputElement).checked ? 'Enable' : 'Disable'} MLO on ${n.name}`, [`/interface/wifi/network/set [find name="${n.name}"] mlo=${(e.target as HTMLInputElement).checked ? 'yes' : 'no'}`], { kind: 'wifi-mlo', network: n.name, enabled: (e.target as HTMLInputElement).checked })} /> {n.name}</label>{:else}<Toggle checked={false} disabled label="MLO" />{/each}
      </Field>
    </details>
    {#snippet footer()}<button class="btn" onclick={() => (edit = null)}>Cancel</button><button class="btn primary" disabled={!edit?.name} onclick={save}>Review & apply</button>{/snippet}
  </Modal>
{/if}

{#if qr}
  <Modal title="Join {qr.name}" onclose={() => { qr = null; qrPass = '' }}>
    <p class="muted small">tikontrol never reads Wi-Fi passwords from the router. Type it to make the code; it stays in this browser.</p>
    {#if !noPass(qr)}<Field label="Password"><input type="password" bind:value={qrPass} autocomplete="off" /></Field>{/if}
    <div class="qrbox">{#if noPass(qr) || qrPass.length >= 8}<Qr text={wifiQr(qr)} />{:else}<span class="muted small">Type the password to show the code</span>{/if}<span class="muted small">Point a phone camera at it</span></div>
  </Modal>
{/if}

<style>
  .r { text-align: right; margin-top: 10px; }
  .btn.small { padding: 3px 9px; }
  .sub { margin: 14px 0 4px; font-size: 13px; }
  .err { color: var(--bad); display: block; }
  .chk { display: inline-flex; gap: 5px; align-items: center; margin-left: 10px; }
  .chk.na { opacity: .45; }
  details { margin-top: 6px; }
  summary { cursor: pointer; color: var(--muted); padding: 6px 0; }
  .small { font-size: 12px; }
  .qrbox { display: grid; justify-items: center; gap: 8px; margin-top: 12px; }
  .pill { margin-left: 6px; }
  .sig { gap: 6px; margin-right: 12px; }
  .script { width: 100%; font-size: 12px; margin: 6px 0; resize: vertical; }
  .doctor { list-style: none; margin: 0; padding: 0; }
  .doctor li { display: flex; gap: 10px; align-items: flex-start; padding: 8px 0; border-bottom: 1px solid var(--line); }
  .doctor li > div { flex: 1; }
  .doctor .dot { margin-top: 6px; }
</style>
