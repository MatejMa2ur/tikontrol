<script lang="ts">
  import { atLeast } from '../lib/roles'
  import { keep, kept } from '../lib/keep'
  import { untrack, onMount } from 'svelte'
  import { subtitle, signalQuality, bps, bytes, dur, events, clients, isBackend, whyBand, raw, ports, hw, type Client } from '../lib/data'
  import PortMap from '../lib/PortMap.svelte'
  import type { Intent } from '../lib/apply.svelte'
  import { api, session } from '../lib/backend'
  import { live, prefs, prefsSave, displayName, isAnnounced, iconOf, tagsOf, sharedSize, PREFS_MAX } from '../lib/live.svelte'
  import { timeline, only, FILTERS, type Filter, type Kind } from '../lib/timeline'
  import ClientIcon from '../lib/ClientIcon.svelte'
  import { review } from '../lib/apply.svelte'
  import { trafficDraft } from './settings/Security.svelte'
  import { heardFrom, identity, loadDiscovery, saidBy, SOURCES } from '../lib/discovery.svelte'
  import { moveDevice, moveTargets } from '../lib/iot'
  import { apLockOf, lockTargets } from '../lib/wifiwatch'
  import Icon from '../lib/Icon.svelte'
  import Ros from '../lib/Ros.svelte'
  import Field from '../lib/ui/Field.svelte'
  import Toggle from '../lib/ui/Toggle.svelte'

  let { client: c, onclose: close }: { client: Client; onclose: () => void } = $props()
  // focus moves into the panel and back to whatever opened it (WCAG 2.4.3)
  let panel: HTMLElement
  onMount(() => {
    const back = document.activeElement as HTMLElement | null
    panel.focus()
    return () => { if (back?.isConnected) back.focus() }
  })
  let tab = $state<'overview' | 'insights' | 'timeline' | 'settings'>(kept('client.tab', 'overview'))
  let editing = $state(false)
  let draft = $state('')

  const sq = $derived(signalQuality(c.signal))
  // device isolation: tikontrol's tik:isolate:<MAC> bridge filters (isolate-device / unisolate-device)
  const isolated = $derived((raw.bridgeFilter ?? []).some((r: any) => r.comment === `tik:isolate:${c.mac}`))
  // maker/model/type improved by what the device itself said over mDNS/SSDP (untrusted, text only)
  const me = $derived(identity(c))
  const lease = (raw.leases ?? []).find((l: any) => String(l['mac-address'] ?? '').toUpperCase() === c.mac.toUpperCase())

  // Ping from the router (server tools.rs: runs as the reader, one diagnostic per 2 s per session)
  let ping = $state<{ busy: boolean; text: string; ok?: boolean }>({ busy: false, text: '' })
  async function runPing() {
    ping = { busy: true, text: '' }
    try {
      const r = await api<{ rows: Record<string, string>[] }>('/tools/ping', { method: 'POST', body: { host: c.ip, count: 3 } })
      const last = r.rows.at(-1) ?? {}
      const got = Number(last.received ?? r.rows.filter((x) => x.time).length)
      ping = { busy: false, ok: got > 0, text: got > 0 ? `${got} of ${last.sent ?? 3} replies${last['avg-rtt'] ? `, ${last['avg-rtt']} average` : ''}` : 'No reply. Phones and laptops that sleep or block ping often don\'t answer.' }
    } catch (e) { ping = { busy: false, ok: false, text: (e as Error).message } }
  }
  const said = $derived(saidBy(c))
  // Forget and identify again (server discovery.rs): drops what this device said and its DHCP fingerprint
  let forgot = $state({ busy: false, text: '' })
  async function forget() {
    forgot = { busy: true, text: '' }
    try {
      await api('/discovery/forget', { method: 'POST', body: { mac: c.mac, ...(c.ip && c.ip !== '—' ? { ip: c.ip } : {}) } })
      await loadDiscovery()
      forgot = { busy: false, text: 'Forgotten. tikontrol identifies this device again from what it sends next.' }
    } catch (e) { forgot = { busy: false, text: (e as Error).message } }
  }
  const heard = $derived(heardFrom(c))
  const history = $derived(events.filter((e) => e.text.includes(displayName(c)) || e.text.includes(c.name)).slice(0, 12))
  const save = () => { prefs.aliases[c.mac] = draft.trim(); if (!draft.trim()) delete prefs.aliases[c.mac]; editing = false }

  // settings form (seeded from the client)
  let s = $state({ fixedIp: untrack(() => c.ip), dns: '', vlan: '', limit: '', pause: false, days: 'Mon-Sun', from: '22:00', to: '07:00' })
  // this device's tikontrol access-list entries (VLAN override, own password); the password itself is never read
  const acl = (tag: string) => (raw.accessList ?? []).find((a: any) => a.comment === `tik:${tag}:${c.mac.toUpperCase()}`)
  const vlanNow = $derived(acl('vlan')?.['vlan-id'] as number | undefined)
  const ppskNow = $derived(!!acl('ppsk'))
  // AP lock (server: wifi-ap-lock / remove-wifi-ap-lock, tik:aplock:<MAC>): accepted on one interface, rejected on the rest
  const lockedTo = $derived(apLockOf(raw, c.mac))
  const targets = lockTargets(raw)
  let lockTo = $state(untrack(() => apLockOf(raw, c.mac) ?? c.port ?? ''))
  const wpath = () => (hw.wifiPackage === 'wifi' ? '/interface/wifi' : '/interface/wireless')
  function reviewLock() {
    const mac = c.mac.toUpperCase(), tag = `tik:aplock:${mac}`, legacy = wpath() === '/interface/wireless'
    const verdict = (ok: boolean) => (legacy ? `authentication=${ok ? 'yes' : 'no'} forwarding=${ok ? 'yes' : 'no'}` : `action=${ok ? 'accept' : 'reject'}`)
    review(`Lock ${displayName(c)} to ${lockTo}`, [
      `${wpath()}/access-list/remove [find comment="${tag}"]`,
      `${wpath()}/access-list/add mac-address=${mac} interface=${lockTo} ${verdict(true)} comment=${tag}`,
      `${wpath()}/access-list/add mac-address=${mac} ${verdict(false)} comment=${tag}`,
    ], { kind: 'wifi-ap-lock', mac: c.mac, interface: lockTo })
  }
  // Block and Pause each add a forward drop rule tagged tik:block:<MAC> / tik:pause:<MAC> (src/server/src/apply.rs)
  const ruled = (kind: 'block' | 'pause') => (raw.filter ?? []).some((r: any) => r.comment === `tik:${kind}:${c.mac.toUpperCase()}`)
  const blocked = $derived(ruled('block'))
  const paused = $derived(ruled('pause'))
  const dropCmd = (kind: string) => `/ip/firewall/filter/add chain=forward src-mac-address=${c.mac} action=drop comment=tik:${kind}:${c.mac} place-before=[first forward rule]`
  const removeCmd = (kind: string) => `/ip/firewall/filter/remove [find comment="tik:${kind}:${c.mac}"]`
  let psk = $state('')
  // "Move to network": Wi-Fi → per-client VLAN override, wired → its port's PVID when it's alone on that port (lib/iot.ts)
  const bports: any[] = raw.bridgePorts ?? []
  // only networks on the bridge this device's port (or Wi-Fi interface) belongs to; Default = that bridge's PVID
  const moveNets = $derived(moveTargets(c.port, raw.bridges ?? [], bports, raw.vlans ?? []))
  let moveTo = $state('')
  const moveNet = $derived(moveNets.find((x) => x.name === moveTo))
  // the device this browser runs on, by the address the server sees (not reliable behind a proxy: a hint, not a guard)
  const selfMacs = $derived.by(() => {
    const you = session.me?.you?.toLowerCase()
    if (!you) return []
    // IPv4 from the client list, IPv6 from the router's neighbour table
    return [...clients.filter((x) => x.ip === you).map((x) => x.mac), ...(raw.ipv6Neighbors ?? []).filter((n: any) => String(n.address ?? '').toLowerCase() === you).map((n: any) => String(n['mac-address'] ?? ''))].filter(Boolean)
  })
  const move = $derived(moveNet ? moveDevice({ mac: c.mac, wired: c.wired, port: c.port }, moveNet, {
    bridgePorts: bports,
    macsOnPort: (p) => (raw.bridgeHosts ?? []).filter((h: any) => !h.local && h['on-interface'] === p).map((h: any) => String(h['mac-address'] ?? '')),
    wifiPorts: (raw.wifi ?? []).map((w: any) => String(w.name)),
    selfMacs,
  }) : undefined)
  // Wi-Fi networks already on that VLAN: joining one of them moves the device too, with no per-device entry
  const moveSsids = $derived(moveNet && !c.wired ? [...new Set((raw.wifi ?? []).filter((w: any) => +(bports.find((p) => p.interface === w.name)?.pvid ?? -1) === moveNet.vlan).map((w: any) => String(w.ssid ?? '')).filter(Boolean))] : [])
  const KINDS = ['phone', 'computer', 'server', 'vm', 'speaker', 'iot', 'devices', 'unknown']

  // 24h per-client traffic (synthetic, seeded by MAC) until history is stored
  const pts = $derived.by(() => {
    let seed = [...c.mac].reduce((a, ch) => a * 31 + ch.charCodeAt(0), 7) >>> 0
    const rnd = () => ((seed = (seed * 1664525 + 1013904223) % 4294967296) / 4294967296)
    const base = (c.bytesDown || 2e7) / 86400 * 8
    return Array.from({ length: 48 }, (_, i) => base * (0.2 + rnd() * (i > 30 ? 1.6 : 0.8)) * (rnd() < 0.05 ? 6 : 1))
  })
  const max = $derived(Math.max(...pts, 1))

  // stored hourly bytes from the server: [unix hour, down, up]
  let allHours = $state<[number, number, number][]>([])
  const hours = $derived(allHours.slice(-24))
  // events the server stored for this MAC; roaming history uses the WiFi ones ("roamed from X to Y" seen in the registration table)
  let storedAll = $state<{ t: number; cat: string; level?: string; text: string }[]>([])
  const stored = $derived(storedAll.filter((e) => e.cat === 'WiFi'))
  // first/last time the server saw this MAC
  let seen = $state<{ first: number; last: number } | null>(null)
  if (isBackend) api<{ hours: [number, number, number][]; seen?: { first: number; last: number } | null; events?: { t: number; cat: string; level?: string; text: string }[] }>(`/history/client?mac=${encodeURIComponent(untrack(() => c.mac))}`).then((h) => { allHours = Array.isArray(h?.hours) ? h.hours : []; seen = h?.seen ?? null; storedAll = Array.isArray(h?.events) ? h.events : [] }).catch(() => {})
  const when = (t: number) => new Date(t * 1000).toLocaleString()
  const hhmm = (t: number) => new Date(t * 1000).toTimeString().slice(0, 5)
  const roams = $derived([
    ...c.bandLog.filter((l) => l.joined).map((l) => ({ time: l.time.slice(11, 16) || l.time, text: `Joined ${l.iface} (${l.band ?? '?'}, ${l.signal} dBm)` })),
    ...stored.map((e) => ({ time: hhmm(e.t), text: e.text })),
  ].slice(-12).reverse())
  const hourMax = $derived(Math.max(...hours.map(([, d, u]) => d + u), 1))
  // one Review & apply for the whole form: the server compiles each part and undoes them together
  const pauseRule = () => `pause-${c.mac.replaceAll(':', '').toLowerCase()}`
  function settingsIntents(): Intent[] {
    const out: Intent[] = []
    if (s.fixedIp && (!c.fixedIp || s.fixedIp !== c.ip)) out.push({ kind: 'fixed-ip', mac: c.mac, address: s.fixedIp })
    if (s.dns.trim()) out.push({ kind: 'dns-record', name: `${s.dns.trim()}.lan`, address: s.fixedIp || c.ip })
    if (s.vlan.trim() && !c.wired) out.push({ kind: 'wifi-client-vlan', mac: c.mac, vlan_id: Number(s.vlan) })
    if (s.pause) out.push({ kind: 'traffic-rule', name: pauseRule(), target: 'mac', value: c.mac, action: 'block', from: s.from, to: s.to })
    return out
  }
  const limitIntent = () => { const [down, up] = s.limit.split('/').map((x) => x.trim()); return { kind: 'limit-client', mac: c.mac, ip: c.ip, down: down ?? '', up: up ?? down ?? '' } }
  // "Why is this client on 2.4 GHz?" and the Safe apply fixes for it
  const why = $derived(whyBand(c))
  let minSig = $state(-72)
  const fixes = $derived.by(() => {
    if (!why) return []
    const r = why.r5, path = `/interface/${r.pkg}`, legacy = r.pkg === 'wireless'
    const set = (k: string, v: string) => `${path}/set [find name="${r.name}"] ${k}=${v}`
    // channel 36 at the control position of the current width ("20/40/80mhz-eCee" -> 2nd 20 MHz -> 5200)
    const freq = String(5180 + 20 * Math.max(0, (r.widthSetting?.split('-')[1] ?? 'C').indexOf('C')))
    const width = legacy ? '20/40mhz-XX' : '20/40mhz'
    const ssid = `${(r.ssid ?? '').slice(0, 29)}-5G`
    const out: { title: string; what: string; risk: string; cmds: string[]; intent: Intent }[] = []
    if (r.dfs || r.auto) out.push({ title: 'Fix 5 GHz on channel 36', risk: 'Medium', what: 'No radar moves and no 60 s outages. Trade-off (EU): channels 36–48 allow 200 mW EIRP, channels 100–140 allow 1 W, so leaving DFS can shorten 5 GHz range.',
      cmds: [set(legacy ? 'frequency' : 'channel.frequency', freq)], intent: { kind: 'wifi-radio', package: r.pkg, interface: r.name, frequency: freq } })
    if ((r.width ?? 0) >= 80) out.push({ title: 'Narrow 5 GHz to 40 MHz', risk: 'Medium', what: 'Stronger, steadier edge of coverage; top speed close to the router drops.',
      cmds: [set(legacy ? 'channel-width' : 'channel.width', width)], intent: { kind: 'wifi-radio', package: r.pkg, interface: r.name, width } })
    if (why.sameSsid) out.push({ title: `Give 5 GHz its own name (${ssid})`, risk: 'Medium', what: 'Then you choose the band: join this device to the 5 GHz name and it stays there. Devices on 5 GHz must join the new name once.',
      cmds: [set(legacy ? 'ssid' : 'configuration.ssid', `"${ssid}"`)], intent: { kind: 'wifi-network', package: r.pkg, interfaces: [r.name], ssid } })
    if (!why.limited) out.push({ title: `Only accept good signal on 5 GHz (${minSig} dBm or better)`, risk: 'Medium', what: 'A simple band steering: devices too far away for 5 GHz are turned away and stay on 2.4 GHz instead of bouncing.',
      cmds: [`${path}/access-list/add interface=${r.name} signal-range=${minSig}..120 ${legacy ? 'authentication=yes forwarding=yes' : 'action=accept'} comment=tik:sigrange:${r.name}`, `${path}/access-list/add interface=${r.name} ${legacy ? 'authentication=no forwarding=no' : 'action=reject'} comment=tik:sigrange:${r.name}`],
      intent: { kind: 'wifi-signal-range', package: r.pkg, interface: r.name, min: minSig } })
    return out
  })
  // ---------- tags (prefs.tags; the server allows 8 per client of 1-24 printable characters) ----------
  let tagDraft = $state('')
  let tagErr = $state('')
  const allTags = $derived([...new Set(Object.values(prefs.tags).flat())].sort())
  function addTag() {
    const t = tagDraft.trim().replace(/\s+/g, ' ')
    tagErr = ''
    if (!t) return
    const cur = tagsOf(c.mac)
    if (/\p{C}/u.test(t)) tagErr = 'Use letters, digits, spaces and punctuation only.'
    else if ([...t].length > 24) tagErr = 'A tag is at most 24 characters.'
    else if (!cur.includes(t) && cur.length >= 8) tagErr = 'At most 8 tags per device.'
    if (tagErr) return
    if (!cur.includes(t)) prefs.tags[c.mac] = [...cur, t]
    tagDraft = ''
  }
  function removeTag(t: string) {
    const rest = tagsOf(c.mac).filter((x) => x !== t)
    if (rest.length) prefs.tags[c.mac] = rest
    else delete prefs.tags[c.mac]
  }

  // ---------- picture (prefs.photos): scaled to 64x64 here, nothing leaves the browser except to our server ----------
  let photoErr = $state('')
  const PHOTO_MAX = 12 * 1024 // decoded bytes, checked again by the server (api.rs photo_ok)
  const decoded = (url: string) => Math.floor(((url.length - url.indexOf(',') - 1) * 3) / 4)
  async function pickPhoto(e: Event) {
    const input = e.target as HTMLInputElement
    const f = input.files?.[0]
    input.value = ''
    photoErr = ''
    if (!f) return
    if (!/^image\/(png|jpeg|webp)$/.test(f.type)) { photoErr = 'Choose a PNG, JPEG or WebP picture.'; return }
    try {
      const bmp = await createImageBitmap(f)
      const cv = document.createElement('canvas')
      cv.width = cv.height = 64
      const g = cv.getContext('2d')!
      const side = Math.min(bmp.width, bmp.height) // centre square crop
      const draw = () => g.drawImage(bmp, (bmp.width - side) / 2, (bmp.height - side) / 2, side, side, 0, 0, 64, 64)
      draw()
      let url = cv.toDataURL('image/webp', 0.82)
      // browsers without a WebP encoder return PNG; a PNG photo can be too big, then JPEG on white
      if (!url.startsWith('data:image/webp') && decoded(url) > PHOTO_MAX) { g.fillStyle = '#fff'; g.fillRect(0, 0, 64, 64); draw(); url = cv.toDataURL('image/jpeg', 0.85) }
      bmp.close()
      if (!/^data:image\/(png|jpeg|webp);base64,/.test(url) || decoded(url) > PHOTO_MAX) { photoErr = 'This picture could not be made small enough.'; return }
      if (sharedSize() - (prefs.photos[c.mac]?.length ?? 0) + url.length > PREFS_MAX - 8000) { photoErr = 'No room for another picture: names, notes, tags and pictures share about 200 KB. Remove a picture from another device first.'; return }
      prefs.photos[c.mac] = url
    } catch { photoErr = 'This file could not be read as a picture.' }
  }

  // ---------- timeline (lib/timeline.ts) ----------
  // top destinations of this client's address from the flow collector, when it runs
  let flowDest = $state<{ ip: string; bytes: number; name: string | null }[]>([])
  let flowsSince = $state<number | undefined>()
  $effect(() => {
    if (!isBackend || tab !== 'timeline') return
    api<{ since?: number; talkers?: { ip: string; destinations?: { ip: string; bytes: number; name: string | null }[] }[] }>('/flows')
      .then((f) => { flowDest = f?.talkers?.find((x) => x.ip === c.ip)?.destinations ?? []; flowsSince = f?.since }).catch(() => {})
  })
  let tlFilter = $state<Filter[]>(((v: unknown) => (Array.isArray(v) ? v.filter((f): f is Filter => Object.hasOwn(FILTERS, f)) : []))(kept<unknown>('client.tlFilter', [])))
  const days = $derived(timeline({ mac: c.mac, online: c.online, clients, events, bandLog: c.bandLog, stored: storedAll, seen, hours: allHours, destinations: flowDest, flowsSince }))
  const shownDays = $derived(only(days, tlFilter))
  const toggleFilter = (f: Filter) => (tlFilter = tlFilter.includes(f) ? tlFilter.filter((x) => x !== f) : [...tlFilter, f])
  const KIND_ICON: Record<Kind, string> = { join: 'wifi', leave: 'close', roam: 'route', seen: 'pin', traffic: 'traffic', apps: 'globe', event: 'events' }
  const KIND_LABEL: Record<Kind, string> = { join: 'Joined', leave: 'Left', roam: 'Roamed', seen: 'Seen', traffic: 'Traffic', apps: 'Destinations', event: 'Log' }
  function dayLabel(day: string) {
    const [y, m, d] = day.split('-').map(Number)
    const date = new Date(y, m - 1, d), today = new Date()
    const diff = Math.round((new Date(today.getFullYear(), today.getMonth(), today.getDate()).getTime() - date.getTime()) / 86_400_000)
    return diff === 0 ? 'Today' : diff === 1 ? 'Yesterday' : date.toLocaleDateString(undefined, { weekday: 'short', day: 'numeric', month: 'short', year: date.getFullYear() === today.getFullYear() ? undefined : 'numeric' })
  }

  const area = $derived(`0,60 ${pts.map((v, i) => `${(i / 47) * 300},${60 - (v / max) * 56}`).join(' ')} 300,60`)
  $effect(() => { keep('client.tab', tab); keep('client.tlFilter', tlFilter) })
</script>

<!-- a dialog opened from the panel closes first; one Esc closes one layer -->
<svelte:window onkeydown={(e) => e.key === 'Escape' && !document.querySelector('[role="dialog"]') && close()} />
<button class="side-scrim" aria-label="Close" onclick={close}></button>
<aside class="side-panel" aria-label="Client details" tabindex="-1" bind:this={panel}>
  <header class="row between">
    <div class="row">
      <div class="icon-box lg"><ClientIcon client={me} size={22} /></div>
      <div>
        {#if editing}
          <!-- svelte-ignore a11y_autofocus -->
          <input type="text" bind:value={draft} autofocus onkeydown={(e) => e.key === 'Enter' && save()} onblur={save} placeholder={c.name} />
        {:else}
          <button class="title" onclick={() => { draft = displayName(me); editing = true }} title="Rename">{displayName(me)}{#if isAnnounced(c)} <span class="muted small">(announced)</span>{/if} <Icon name="edit" size={13} /></button>
        {/if}
        <div class="muted small">{subtitle(me, displayName(me))}</div>
      </div>
    </div>
    <button class="btn ghost" onclick={close} aria-label="Close"><Icon name="close" /></button>
  </header>

  <div class="seg tabs">
    <button class:on={tab === 'overview'} onclick={() => (tab = 'overview')}>Overview</button>
    <button class:on={tab === 'insights'} onclick={() => (tab = 'insights')}>Insights</button>
    <button class:on={tab === 'timeline'} onclick={() => (tab = 'timeline')}>Timeline</button>
    <button class:on={tab === 'settings'} onclick={() => (tab = 'settings')}>Settings</button>
  </div>

  {#if tab === 'overview'}
    <div class="live row">
      <div><div class="muted small"><Icon name="down" size={12} /> Download</div><div class="big">{bps(live.rate[c.mac]?.rx ?? 0)}</div></div>
      <div><div class="muted small"><Icon name="up" size={12} /> Upload</div><div class="big">{bps(live.rate[c.mac]?.tx ?? 0)}</div></div>
    </div>
    <div class="actions">
      {#if paused}
        <button class="btn" onclick={() => review(`Resume internet for ${displayName(c)}`, [removeCmd('pause')], { kind: 'resume-client', mac: c.mac })}><Icon name="check" size={14} /> Resume</button>
      {:else}
        <button class="btn" onclick={() => review('Pause internet', [dropCmd('pause')], { kind: 'pause-client', mac: c.mac })}><Icon name="pause" size={14} /> Pause</button>
      {/if}
      <button class="btn" onclick={() => (tab = 'settings')}><Icon name="gauge" size={14} /> Limit</button>
      <button class="btn" disabled={c.fixedIp} onclick={() => review('Fixed IP', `/ip/dhcp-server/lease/make-static [find mac-address=${c.mac}]`, { kind: 'fixed-ip', mac: c.mac })}><Icon name="pin" size={14} /> {c.fixedIp ? 'Fixed IP' : 'Fix IP'}</button>
      {#if !c.wired}<button class="btn" onclick={() => review('Reconnect client', `/interface/wireless/registration-table/remove [find mac-address=${c.mac}]`, { kind: 'kick-wifi', mac: c.mac })}><Icon name="wifi" size={14} /> Reconnect</button>{/if}
      <button class="btn" onclick={() => { trafficDraft.mac = c.mac; location.hash = '#/settings/security' }}><Icon name="shield" size={14} /> Traffic rule</button>
      <button class="btn" onclick={() => review(isolated ? `End isolation for ${displayName(c)}` : `Isolate ${displayName(c)}`, [`/interface/bridge/filter/${isolated ? 'remove' : 'add'} … comment=tik:isolate:${c.mac}`], { kind: isolated ? 'unisolate-device' : 'isolate-device', mac: c.mac })}><Icon name="lock" size={14} /> {isolated ? 'End isolation' : 'Isolate'}</button>
      {#if isBackend && c.ip}<button class="btn" disabled={ping.busy} onclick={runPing}><Icon name="gauge" size={14} /> {ping.busy ? 'Pinging…' : 'Ping'}</button>{/if}
      {#if blocked}
        <button class="btn" onclick={() => review(`Unblock ${displayName(c)}`, [removeCmd('block')], { kind: 'unblock-client', mac: c.mac })}><Icon name="check" size={14} /> Unblock</button>
      {:else}
        <button class="btn danger" onclick={() => review('Block client', [dropCmd('block')], { kind: 'block-client', mac: c.mac })}><Icon name="block" size={14} /> Block</button>
      {/if}
    </div>
    {#if ping.text}<p class="small" class:state={!ping.ok} role="status">{ping.text}</p>{/if}
    {#if blocked || paused}<p class="small state" role="status"><Icon name="alert" size={13} /> {blocked ? 'Blocked: this device has no network access through the router.' : 'Paused: this device\'s internet is paused.'}</p>{/if}
    {#if c.wired && c.port && ports.some((p) => p.name === c.port)}
      <div class="pmap"><PortMap mini highlight={[c.port]} caption="This client's port" /></div>
    {/if}
    <dl>
      <dt>Experience</dt><dd><span class="pill {sq.level}">{sq.label}</span>{#if c.signal}<span class="mono muted"> {c.signal} dBm</span>{/if}</dd>
      <dt>Connection</dt><dd>{c.wired ? `Wired · ${c.port ?? 'unknown port'}` : `${c.ssid} · ${c.band} · ${c.port}`}</dd>
      {#if c.standard}<dt>WiFi standard</dt><dd>{c.standard}</dd>{/if}
      {#if c.txRate}<dt>Link rate</dt><dd class="mono">{c.txRate}</dd>{/if}
      {#if c.ccq != null}<dt>Link quality</dt><dd>{c.ccq}% CCQ</dd>{/if}
      <dt>IP address</dt><dd class="mono">{c.ip} {c.fixedIp ? '(fixed)' : '(DHCP)'}</dd>
      <dt>MAC address</dt><dd class="mono">{c.mac}</dd>
      {#if c.self}<dt>tikontrol</dt><dd>This is tikontrol itself.{#if c.aliases?.length} Also seen as <span class="mono">{c.aliases.join(', ')}</span>, for example an old fixed lease on the same address.{/if}</dd>{/if}
      <dt>Maker</dt><dd>{me.vendor ?? (c.privateMac ? (c.wired ? 'Private address' : 'Private Wi-Fi address') : 'Unknown')}{#if c.privateMac && !me.vendor}<div class="tiny muted">The device made up this address for privacy, so it can't name its maker.</div>{/if}</dd>
      {#if me.product || me.model}<dt>Model</dt><dd>{me.product ?? me.model}{#if me.product && me.model && me.product !== me.model} <span class="muted small mono">{me.model}</span>{/if}</dd>{/if}
      {#if me.type || me.os}<dt>Type</dt><dd>{[me.type, me.os].filter(Boolean).join(' · ')}{#if me.source}<div class="tiny muted">{SOURCES[me.source].label}{me.from ? ` for ${me.from}` : ''} · {SOURCES[me.source].confidence} confidence</div>{/if}</dd>{/if}
      {#if c.hostname && c.hostname !== displayName(c)}<dt>Hostname</dt><dd class="mono">{c.hostname}</dd>{/if}
      {#if c.classId}<dt>DHCP vendor class</dt><dd class="mono">{c.classId}</dd>{/if}
      {#if seen}<dt>First seen</dt><dd>{when(seen.first)}</dd><dt>Last seen</dt><dd>{when(seen.last)}</dd>{/if}
      <dt>Connected for</dt><dd>{dur(c.uptimeS)}</dd>
      {#if lease?.['expires-after']}<dt>Lease renews</dt><dd>in {lease['expires-after']}</dd>{/if}
      {#if c.bytesDown || c.bytesUp}<dt>Total traffic</dt><dd>{bytes(c.bytesDown)} down · {bytes(c.bytesUp)} up</dd>{/if}
      {#if prefs.notes[c.mac]}<dt>Notes</dt><dd>{prefs.notes[c.mac]}</dd>{/if}
      {#if tagsOf(c.mac).length}<dt>Tags</dt><dd class="tags">{#each tagsOf(c.mac) as t}<span class="pill">{t}</span>{/each}</dd>{/if}
    </dl>
    {#if said || heard}
      <section>
        <h3>What the device says</h3>
        {#each said?.kv ?? [] as [src, k, v]}<div class="row small ev"><span class="pill tiny">{src === 'mdns' ? 'mDNS' : 'SSDP'}</span> <span class="muted">{k}:</span> <span class="said">{v}</span></div>{/each}
        {#if heard}{#each [['asks for (55)', heard.prl], ['vendor class (60)', heard.class], ['host name (12)', heard.host], ['FQDN (81)', heard.fqdn]].filter(([, v]) => v) as [k, v]}<div class="row small ev"><span class="pill tiny">DHCP</span> <span class="muted">{k}:</span> <span class="said mono">{v}</span></div>{/each}{/if}
        <p class="tiny muted">{#if said}Asked {new Date(said.t * 1000).toLocaleString()} at {said.ip}. {/if}{#if heard}DHCP request heard {new Date(heard.t * 1000).toLocaleString()}. {/if}Devices describe themselves; treat it as a hint.</p>
        {#if isBackend && atLeast(session.me?.role, 'site-admin')}<button class="btn small" disabled={forgot.busy} onclick={forget}>{forgot.busy ? 'Forgetting…' : 'Forget and identify again'}</button>{/if}
        {#if forgot.text}<p class="small" role="status">{forgot.text}</p>{/if}
      </section>
    {/if}
    {#if why}
      <section class="why" id="why-band">
        <h3>{why.switching ? 'Why does it keep switching bands?' : 'Why is it on 2.4 GHz?'}</h3>
        <ul>{#each why.reasons as r}<li>{r}</li>{/each}</ul>
        <h4>Band history</h4>
        {#each c.bandLog.slice(-10) as l}
          <div class="row small ev"><span class="muted mono">{l.time.slice(11, 16) || l.time}</span> {l.joined ? 'Joined' : 'Left'} {l.band ?? '?'} <span class="mono muted">{l.signal} dBm</span></div>
        {:else}<div class="muted small">No band changes in the recent log. Now: {c.band}{c.signal != null ? `, ${c.signal} dBm` : ''}.</div>{/each}
        {#if fixes.length}
          <h4>Fixes</h4>
          {#each fixes as f}
            <div class="fix">
              <div class="row between"><b class="small">{f.title}</b><span class="pill warn">{f.risk} risk</span></div>
              <p class="tiny muted">{f.what} Wi-Fi clients on {why.r5.band} reconnect when it applies; it reverts by itself unless you confirm.</p>
              {#if f.intent.kind === 'wifi-signal-range'}<label class="tiny">Minimum signal <input type="number" min="-90" max="-50" bind:value={minSig} /> dBm</label>{/if}
              <button class="btn small" onclick={() => review(f.title, f.cmds, f.intent)}>Review…</button>
            </div>
          {/each}
        {/if}
      </section>
    {/if}
  {:else if tab === 'insights'}
    <h3>Traffic, last 24 h</h3>
    {#if isBackend}
      {#each hours as [t, d, u]}
        <div class="hour small"><span class="muted mono">{new Date(t * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</span>
          <span class="track"><i class="d" style="width:{(d / hourMax) * 100}%"></i><i class="u" style="width:{(u / hourMax) * 100}%"></i></span>
          <span class="mono">{bytes(d + u)}</span></div>
      {:else}<div class="muted small">No stored history for this device yet.</div>{/each}
    {:else}
      <svg viewBox="0 0 300 60" class="chart" preserveAspectRatio="none"><polygon points={area} /></svg>
      <div class="row between tiny muted"><span>-24h</span><span>peak {bps(max)}</span><span>now</span></div>
    {/if}
    {#if !c.wired}
      <h3>Roaming history</h3>
      {#each roams as e}<div class="row small ev"><span class="muted mono">{e.time}</span> {e.text}</div>
      {:else}<div class="muted small">Stayed on one band.</div>{/each}
    {/if}
    <h3>Recent activity</h3>
    {#each history as e}<div class="row small ev"><span class="muted mono">{e.time.slice(11, 16)}</span> {e.text}</div>
    {:else}<div class="muted small">Nothing recent.</div>{/each}
    {#if !isBackend}<p class="tiny muted">Traffic chart is simulated without the tikontrol server.</p>{/if}
  {:else if tab === 'timeline'}
    <div class="tl-filter" role="group" aria-label="Show in the timeline">
      {#each Object.entries(FILTERS) as [k, f] (k)}
        <button class="chip" aria-pressed={tlFilter.includes(k as Filter)} onclick={() => toggleFilter(k as Filter)}>{f.label}</button>
      {/each}
      {#if tlFilter.length}<button class="btn ghost small" onclick={() => (tlFilter = [])}>Show all</button>{/if}
    </div>
    {#each shownDays as d (d.day)}
      <section class="tl-day" aria-label={dayLabel(d.day)}>
        <h3 class="row between"><span>{dayLabel(d.day)}</span>{#if d.down + d.up}<span class="muted tiny">{bytes(d.down)} down · {bytes(d.up)} up</span>{/if}</h3>
        <ol class="tl">
          {#each d.entries as e, i (i)}
            <li class="tl-row small" class:warn={e.level !== 'info'}>
              <span class="muted mono">{hhmm(e.t)}</span>
              <span class="tl-dot {e.kind}" title={KIND_LABEL[e.kind]}><Icon name={KIND_ICON[e.kind]} size={12} /></span>
              <div>
                <span class="sr">{KIND_LABEL[e.kind]}: </span>
                {#if e.kind === 'traffic'}Busy hour: {bytes(e.down ?? 0)} down · {bytes(e.up ?? 0)} up{:else}{e.text}{/if}
                {#if e.items}<ul class="dest">{#each e.items as it}<li><span class="said mono">{it.name}</span> <span class="muted">{bytes(it.bytes)}</span></li>{/each}</ul>{/if}
              </div>
            </li>
          {/each}
        </ol>
      </section>
    {:else}
      <p class="muted small">{days.length ? 'Nothing of this type.' : 'Nothing recorded for this device yet.'}</p>
    {/each}
    <p class="tiny muted">From the router log{isBackend ? ', the history tikontrol stores and, when flows are on, the flow collector' : ''}. Times are in your time zone.</p>
  {:else}
    {#if prefsSave.error}<p class="small bad err" role="alert">{prefsSave.error}</p>{/if}
    <Field label="Icon"><div class="icons">{#each KINDS as k}<button class="ico" class:on={iconOf(c) === k} onclick={() => (prefs.icons[c.mac] = k)} aria-label={k}><Icon name={k} size={15} /></button>{/each}</div></Field>
    <Field label="Picture" help="Shown instead of the icon. Scaled to 64×64 in this browser and kept by tikontrol only.">
      <span class="icon-box lg"><ClientIcon client={me} size={22} /></span>
      <label class="btn"><Icon name="plus" size={14} /> {prefs.photos[c.mac] ? 'Replace' : 'Upload'}<input class="sr" type="file" accept="image/png,image/jpeg,image/webp" onchange={pickPhoto} aria-label="Upload a picture for {displayName(me)}" /></label>
      {#if prefs.photos[c.mac]}<button class="btn ghost" onclick={() => { delete prefs.photos[c.mac]; photoErr = '' }}><Icon name="trash" size={14} /> Remove picture</button>{/if}
      {#if photoErr}<p class="small bad err" role="alert">{photoErr}</p>{/if}
    </Field>
    <Field label="Tags" help="Up to 8 short labels to filter and search clients by">
      <div class="tags">
        {#each tagsOf(c.mac) as t (t)}<span class="pill tag">{t}<button class="x" aria-label="Remove tag {t}" onclick={() => removeTag(t)}><Icon name="close" size={11} /></button></span>{/each}
      </div>
      <input type="text" list="tik-tags" maxlength="48" bind:value={tagDraft} aria-label="New tag" placeholder="e.g. kids" onkeydown={(e) => { if (!e.isComposing && (e.key === 'Enter' || e.key === ',')) { e.preventDefault(); addTag() } }} />
      <datalist id="tik-tags">{#each allTags.filter((t) => !tagsOf(c.mac).includes(t)) as t}<option value={t}></option>{/each}</datalist>
      <button class="btn" disabled={!tagDraft.trim()} onclick={addTag}>Add tag</button>
      {#if tagErr}<p class="small bad err" role="alert">{tagErr}</p>{/if}
    </Field>
    <Field label="Notes"><input type="text" value={prefs.notes[c.mac] ?? ''} oninput={(e) => (prefs.notes[c.mac] = (e.target as HTMLInputElement).value)} placeholder="e.g. Living room TV" /></Field>
    <Field label="Fixed IP"><input type="text" bind:value={s.fixedIp} /></Field>
    <Field label="Local DNS name" help="Reach it as name.lan"><input type="text" bind:value={s.dns} placeholder="tv" /></Field>
    <Field label="Move to network" help={c.wired ? 'Changes the network of the port this device is plugged into' : 'This device reconnects onto the network you pick'}>
      {#if moveNets.length}
        <select aria-label="Network to move to" bind:value={moveTo}><option value="">Choose a network</option>{#each moveNets as x (x.name)}<option value={x.name}>{x.name} (VLAN {x.vlan})</option>{/each}</select>
        <button class="btn" disabled={!move || 'why' in move} aria-describedby="move-why" onclick={() => { if (move && !('why' in move)) review(move.title, move.cmds, move.intent) }}>Move</button>
      {/if}
      <p class="small muted" id="move-why" role="status">{!moveNets.length ? "The router doesn't know which bridge this device is on, so there is no network to move it to." : !move ? 'Choose a network first.' : 'why' in move ? move.why : (move.warn ?? '')}</p>
      {#if moveSsids.length}<p class="small muted">Or join it to the Wi-Fi {moveSsids.map((x) => `“${x}”`).join(', ')}, which is on that network already.</p>{/if}
    </Field>
    <Field label="Network override" help={c.wired ? 'Wi-Fi clients only: this router\'s switch chip has no per-device VLAN for wired ports (use a port profile instead)' : 'Put this Wi-Fi device on another VLAN'}><input type="text" inputmode="numeric" bind:value={s.vlan} placeholder={vlanNow ? `VLAN ${vlanNow} now` : 'VLAN ID (none)'} disabled={c.wired} />
      {#if vlanNow}<button class="btn ghost" onclick={() => review(`Remove VLAN override for ${displayName(c)}`, [`# remove-wifi-client-vlan ${c.mac}`], { kind: 'remove-wifi-client-vlan', mac: c.mac })}>Remove</button>{/if}</Field>
    {#if !c.wired}
      <Field label="Own Wi-Fi password" help={ppskNow ? 'Set: this device joins with its own password (never shown)' : 'Private PSK: this device joins with its own password instead of the shared one'}>
        <input type="password" bind:value={psk} autocomplete="new-password" placeholder="8-63 characters" />
        <button class="btn" disabled={psk.length < 8} onclick={() => { review(`Own Wi-Fi password for ${displayName(c)}`, [`# wifi-private-psk ${c.mac} (password not shown)`], { kind: 'wifi-private-psk', mac: c.mac, passphrase: psk }); psk = '' }}>Set</button>
        {#if ppskNow}<button class="btn ghost" onclick={() => review(`Remove own Wi-Fi password for ${displayName(c)}`, [`# remove-wifi-private-psk ${c.mac}`], { kind: 'remove-wifi-private-psk', mac: c.mac })}>Remove</button>{/if}</Field>
      <Field label="Lock to access point" help={lockedTo ? `Locked: joins ${lockedTo} only, refused everywhere else` : 'Only this Wi-Fi interface accepts the device; every other radio, band and virtual AP of the router refuses it'}>
        {#if targets.length}
          <select aria-label="Access point to lock {displayName(c)} to" bind:value={lockTo}><option value="">Choose an interface</option>{#each targets as t (t.name)}<option value={t.name}>{t.name}{t.ssid ? ` · ${t.ssid}` : ''}{t.band ? ` (${t.band})` : ''}</option>{/each}</select>
          <button class="btn" disabled={!lockTo || lockTo === lockedTo} onclick={reviewLock}>Lock</button>
          {#if lockedTo}<button class="btn ghost" onclick={() => review(`Unlock ${displayName(c)} from ${lockedTo}`, [`${wpath()}/access-list/remove [find comment="tik:aplock:${c.mac.toUpperCase()}"]`], { kind: 'remove-wifi-ap-lock', mac: c.mac })}>Unlock</button>{/if}
        {:else}<p class="small muted">This router has no Wi-Fi access point interface.</p>{/if}
      </Field>
    {/if}
    <Field label="Speed limit" help="Download/upload, e.g. 20M/5M"><input type="text" bind:value={s.limit} placeholder="Unlimited" />
      <button class="btn" disabled={!s.limit} onclick={() => { const i = limitIntent(); review(`Limit ${displayName(c)}`, [`/queue/simple/add name=tik-limit-${c.mac.replaceAll(':', '')} target=${c.ip}/32 max-limit=${i.up}/${i.down} comment=tik:limit:${c.mac}`], i) }}>Apply limit</button>
      <button class="btn ghost" onclick={() => review(`Remove limit for ${displayName(c)}`, [`/queue/simple/remove [find comment="tik:limit:${c.mac}"]`], { kind: 'unlimit-client', mac: c.mac })}>Remove</button></Field>
    <Field label="Scheduled pause"><Toggle bind:checked={s.pause} label="Scheduled pause" /></Field>
    {#if s.pause}<Field label="Pause between"><input type="text" bind:value={s.from} /><input type="text" bind:value={s.to} /></Field>{/if}
    <div class="save"><button class="btn primary" disabled={!settingsIntents().length} onclick={() => { const parts = settingsIntents(); review(`Settings for ${displayName(c)}`, parts.map((i) => `# ${i.kind}`), parts.length === 1 ? parts[0] : { kind: 'batch', title: `Settings for ${displayName(c)}`, intents: parts }) }}>Review & apply</button></div>
  {/if}
  <Ros cmd={`/ip/dhcp-server/lease/print where mac-address=${c.mac}; /interface/wireless/registration-table/print where mac-address=${c.mac}`} />
</aside>

<style>
  .pmap { margin: 10px 0; }
  .lg { width: 44px; height: 44px; border-radius: 12px; }
  .title { background: none; border: 0; padding: 0; font-size: 17px; font-weight: 650; cursor: text; display: inline-flex; gap: 6px; align-items: center; }
  .title :global(svg) { color: var(--muted); }
  .tabs { margin: 16px 0 6px; }
  .live { gap: 32px; margin: 14px 0; }
  .actions { display: flex; gap: 8px; flex-wrap: wrap; }
  .state { color: var(--warn); margin: 10px 0 0; display: flex; gap: 6px; align-items: center; }
  dl { display: grid; grid-template-columns: 120px 1fr; gap: 8px 12px; margin: 20px 0; }
  dt { color: var(--muted); }
  dd { margin: 0; }
  h3 { font-size: 12.5px; margin: 18px 0 8px; }
  .chart { width: 100%; height: 70px; }
  .chart polygon { fill: color-mix(in srgb, var(--down) 30%, transparent); stroke: var(--down); stroke-width: 1; vector-effect: non-scaling-stroke; }
  .ev { padding: 4px 0; align-items: baseline; }
  .why ul { margin: 0; padding-left: 18px; display: grid; gap: 6px; font-size: 12.5px; }
  h4 { font-size: 12px; margin: 14px 0 6px; color: var(--muted); }
  .fix { border: 1px solid var(--line); border-radius: 8px; padding: 10px; margin-bottom: 8px; }
  .fix p { margin: 6px 0; }
  .fix input { width: 64px; }
  .tiny { font-size: 11px; }
  .said { overflow-wrap: anywhere; }
  .icons { display: flex; gap: 4px; flex-wrap: wrap; }
  .ico { width: 30px; height: 30px; border-radius: 7px; border: 1px solid var(--line); background: var(--panel2); display: grid; place-items: center; cursor: pointer; color: var(--muted); }
  .ico.on { border-color: var(--accent); color: var(--accent); }
  .save { text-align: right; margin-top: 12px; }
  .hour { display: grid; grid-template-columns: 50px 1fr 70px; gap: 8px; align-items: center; padding: 2px 0; }
  .track { display: flex; height: 8px; background: var(--panel2); border-radius: 4px; overflow: hidden; }
  .track i { display: block; height: 100%; }
  .d { background: var(--down); } .u { background: var(--up); }
  .sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
  label.btn { position: relative; cursor: pointer; }
  label.btn:focus-within { outline: 2px solid var(--accent); outline-offset: 2px; }
  .err { flex-basis: 100%; text-align: right; margin: 0; color: var(--bad); }
  .tags { display: flex; gap: 4px; flex-wrap: wrap; }
  .tag { padding-right: 3px; color: var(--text); }
  .x { border: 0; background: none; padding: 1px; border-radius: 99px; cursor: pointer; color: var(--muted); display: grid; place-items: center; }
  .x:hover { color: var(--text); }
  .tl-filter { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; margin: 10px 0 4px; }
  .chip { padding: 3px 10px; border-radius: 99px; border: 1px solid var(--line); background: none; cursor: pointer; font-size: 12px; color: var(--muted); }
  .chip[aria-pressed='true'] { border-color: var(--accent); color: var(--text); background: color-mix(in srgb, var(--accent) 12%, transparent); }
  .btn.small { padding: 3px 9px; }
  .tl { list-style: none; margin: 0; padding: 0; }
  .tl-row { display: grid; grid-template-columns: 40px 22px 1fr; gap: 8px; align-items: start; padding: 4px 0; }
  .tl-row > span.mono { line-height: 22px; }
  .tl-row > div { padding-top: 3px; overflow-wrap: anywhere; }
  .tl-row.warn { color: var(--warn); }
  .tl-dot { width: 22px; height: 22px; border-radius: 99px; display: grid; place-items: center; background: var(--panel2); color: var(--muted); border: 1px solid var(--line); margin-left: 2px; }
  .tl-dot.join { color: var(--ok); } .tl-dot.leave { color: var(--muted); } .tl-dot.roam { color: var(--accent); }
  .tl-dot.traffic { color: var(--down); } .tl-dot.apps { color: var(--up); }
  .dest { margin: 4px 0 0; padding-left: 16px; }
</style>
