<script lang="ts">
  import { raw, ssids, radios, hw, parseUptime } from '../lib/data'
  import { review } from '../lib/apply.svelte'
  import Icon from '../lib/Icon.svelte'
  import Tabs from '../lib/ui/Tabs.svelte'
  import Section from '../lib/ui/Section.svelte'
  import Field from '../lib/ui/Field.svelte'
  import Toggle from '../lib/ui/Toggle.svelte'
  import { wgIntent, wgRows, quotaText, quotaOk, rateOk } from '../lib/walled'
  import { httpsUrl, langTag, secretOk, dnsNameOk, translationsWhy, imageType, MAX_IMAGE_BYTES, type Translation } from '../lib/portal'
  import { api } from '../lib/backend'
  import { isBackend } from '../lib/data'

  let { tab = 'portal' }: { tab?: string } = $props()
  const list = (v: unknown): any[] => (Array.isArray(v) ? v : [])
  const hotspots = list(raw.hotspot)
  const guests = list(raw.hotspotActive)
  const mb = (b: unknown) => `${((Number(b) || 0) / 1e6).toFixed(1)} MB`

  // the router's current guest hotspot (set up by tikontrol as tik-guest); the defaults below only when there is none
  const ours = hotspots.find((h) => h.name === 'tik-guest')
  const others = hotspots.filter((h) => h.name !== 'tik-guest')
  const hprof = list(raw.hotspotProfiles).find((p) => p.name === 'tik-guest')
  const uprof = list(raw.hotspotUserProfiles).find((p) => p.name === 'tik-guest')
  const addr = list(raw.addresses).find((a) => a.comment === 'tik:hotspot')
  const branded = hprof?.['html-directory'] === 'tik-guest-html'
  // rate-limit is rx/tx as the router sees it: guest upload / guest download
  const [rUp, rDown] = String(uprof?.['rate-limit'] ?? '').split('/')
  const loginBy = list(hprof?.['login-by'])
  let portal = $state({
    on: !!ours,
    iface: String(ours?.interface ?? 'guest-vlan'),
    address: String(addr?.address ?? '10.10.10.1/24'),
    ssid: 'Guest', pass: '', title: 'Welcome', text: 'Free Wi-Fi for our guests.', color: '#2672f5',
    auth: hprof && !loginBy.includes('trial') ? 'voucher' : 'terms',
    duration: String(uprof?.['session-timeout'] || hprof?.['trial-uptime-limit'] || '1d'),
    limit: rUp && rDown ? `${rDown}/${rUp}` : ours ? '' : '20M/5M',
  })
  // guest Wi-Fi in the same change: a wifi-guest virtual AP on a physical radio, the portal on its own interface
  // (src/server/src/intents/wifi.rs guest_iface). Without a radio the portal needs an existing guest interface or VLAN.
  const W: any[] = raw.wifi ?? []
  const phys = radios.filter((r) => !W.find((w) => w.name === r.name)?.['master-interface'])
  const wifiPkg = hw.wifiPackage === 'wifi' ? 'wifi' : 'wireless'
  const canWifi = hw.wifiPackage !== 'none' && phys.length > 0
  let via = $state(canWifi && !ours ? 'ssid' : 'iface')
  let master = $state(phys[0]?.name ?? '')
  const useSsid = $derived(via === 'ssid' && canWifi)
  const ssidOk = $derived(portal.ssid.trim().length > 0 && new TextEncoder().encode(portal.ssid).length <= 32 && portal.ssid === portal.ssid.trim())
  const passOk = $derived(/^[\x20-\x7e]{8,63}$/.test(portal.pass))
  const durations = [...new Set(['1h', '8h', '1d', '7d', portal.duration])]

  // new vouchers are generated in this browser (crypto.getRandomValues) and shown once for printing, then created as
  // /ip/hotspot/user entries; nothing is kept in the browser. Existing ones are read back from the router (never a password).
  type V = { code: string; duration: string; uses: number; quota: string; down: string; up: string; created: string }
  let vouchers = $state<V[]>([])
  // quota: data per voucher (download + upload); down/up: speed per device through the batch's own user profile
  let gen = $state({ count: 10, duration: '1d', uses: 1, quota: '', down: '', up: '' })
  const genWhy = $derived(!quotaOk(gen.quota) ? 'Data quota: a number with k, M, G or T, e.g. 1G.' : !rateOk(gen.down) || !rateOk(gen.up) ? 'Speed: e.g. 10M down and 2M up.' : !gen.down.trim() !== !gen.up.trim() ? 'Give both a download and an upload speed, or neither.' : '')
  const code = () => Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'[b % 32]).join('')
  function generate() {
    const created = new Date().toLocaleString()
    const { duration, uses } = gen
    const [quota, down, up] = [gen.quota.trim(), gen.down.trim(), gen.up.trim()]
    vouchers = [...Array.from({ length: gen.count }, () => ({ code: code(), duration, uses, quota, down, up, created })), ...vouchers]
  }
  const saved = (() => {
    const by = new Map<string, any[]>()
    for (const u of list(raw.hotspotUsers)) {
      const c = String(u.comment ?? '')
      if (c.startsWith('tik:voucher:')) by.set(c.slice(12), [...(by.get(c.slice(12)) ?? []), u])
    }
    return [...by].map(([batch, users]) => ({ batch, profile: String(users[0]?.profile ?? ''), users: users.map((u) => ({ code: String(u.name), limit: String(u['limit-uptime'] ?? ''), quota: quotaText(u['limit-bytes-total']), used: (parseUptime(u.uptime) ?? 0) > 0, disabled: !!u.disabled })) }))
  })()
  const savedCount = saved.reduce((n, b) => n + b.users.length, 0)
  const [down, up] = $derived(portal.limit.split('/').map((x) => x.trim()))
  const hotspotIntent = () => ({ kind: 'guest-hotspot', ...(useSsid ? { guest_ssid: { master, ssid: portal.ssid } } : { interface: portal.iface }), address: portal.address, down: down ?? '', up: up ?? '', session: portal.duration, login: portal.auth === 'voucher' ? 'voucher' : 'terms' })
  // one batch: the guest SSID first, then the portal on its interface; a revert removes the portal, then the SSID
  const applyPortal = () => useSsid ? review('Guest Wi-Fi with portal', [
    `# ${wifiPkg === 'wifi' ? '/interface/wifi' : '/interface/wireless'}/add master-interface=${master} ssid="${portal.ssid}" (guest SSID, its own interface)`,
    `# guest portal (address, pool, DHCP, hotspot) on that new interface, ${portal.address}`,
  ], { kind: 'batch', title: 'Guest Wi-Fi with portal', intents: [
    { kind: 'wifi-guest', package: wifiPkg, master, ssid: portal.ssid, passphrase: portal.pass },
    hotspotIntent(),
  ] }) : review('Guest portal', [
    `/ip/address/add address=${portal.address} interface=${portal.iface} comment=tik:hotspot`,
    '/ip/pool/add name=tik-guest ranges=… comment=tik:hotspot',
    '/ip/dhcp-server/network/add … comment=tik:hotspot',
    `/ip/dhcp-server/add name=tik-guest interface=${portal.iface} address-pool=tik-guest comment=tik:hotspot`,
    `/ip/hotspot/user/profile/add name=tik-guest session-timeout=${portal.duration}${portal.limit ? ` rate-limit=${up}/${down}` : ''}`,
    `/ip/hotspot/profile/add name=tik-guest login-by=${portal.auth === 'voucher' ? 'http-chap,http-pap' : 'trial'}`,
    `/ip/hotspot/add name=tik-guest interface=${portal.iface} address-pool=tik-guest profile=tik-guest`,
  ], hotspotIntent())
  const removePortal = () => review('Remove guest portal', [
    '/ip/hotspot/remove [find name="tik-guest"]', '/ip/hotspot/profile/remove [find name="tik-guest"]', '/ip/hotspot/user/profile/remove [find name="tik-guest"]',
    '/ip/dhcp-server/remove [find name="tik-guest"]', '/ip/dhcp-server/network/remove [find comment="tik:hotspot"]', '/ip/pool/remove [find name="tik-guest"]', '/ip/address/remove [find comment="tik:hotspot"]',
  ], { kind: 'remove-guest-hotspot' })
  const colourOk = $derived(/^#[0-9a-fA-F]{6}$/.test(portal.color))
  // why a primary button is disabled, said next to it
  const portalWhy = $derived(!portal.on ? 'Turn the guest portal on first.' : !useSsid ? '' : !master ? 'No Wi-Fi radio to put the guest SSID on.' : !ssidOk ? 'Guest SSID: 1 to 32 bytes, no spaces at the ends.' : !passOk ? 'Guest password: 8 to 63 plain characters.' : '')
  // page extras: its text in more languages, a page after login, and a logo or background image (checked here and on the
  // server by its magic bytes, then uploaded to the router by hand: the RouterOS API can't write image files)
  let extra = $state({ lang: 'en', translations: [] as Translation[], redirect: '', imageUse: 'logo' as 'logo' | 'background', image: null as null | { type: string; logo: string; background: string; url: string }, imageErr: '' })
  const redirectErr = $derived(extra.redirect.trim() ? (typeof httpsUrl(extra.redirect) === 'string' ? `After login: ${httpsUrl(extra.redirect)}` : '') : '')
  const langErr = $derived(!langTag(extra.lang || 'en') ? 'Language: a code such as en, de or pt-BR.' : translationsWhy(extra.lang, extra.translations))
  const imageFile = $derived(extra.image ? (extra.imageUse === 'logo' ? extra.image.logo : extra.image.background) : '')
  async function pickImage(e: Event) {
    const f = (e.currentTarget as HTMLInputElement).files?.[0]
    extra.image = null
    extra.imageErr = ''
    if (!f) return
    const bytes = new Uint8Array(await f.arrayBuffer())
    if (!imageType(bytes)) { extra.imageErr = 'Use a PNG, JPEG or WebP image.'; return }
    if (bytes.length > MAX_IMAGE_BYTES) { extra.imageErr = 'The image is at most about 100 KB: guests load it before they log in.'; return }
    const url = await new Promise<string>((ok) => { const r = new FileReader(); r.onload = () => ok(String(r.result)); r.readAsDataURL(f) })
    if (!isBackend) { const t = imageType(bytes)!; const x = t === 'jpeg' ? 'jpg' : t; extra.image = { type: t, logo: `logo.${x}`, background: `background.${x}`, url }; return }
    try { extra.image = { ...(await api<{ type: string; logo: string; background: string }>('/hotspot/portal-image', { method: 'POST', body: { image: url } })), url } } catch (err) { extra.imageErr = (err as Error).message }
  }
  const pageWhy = $derived(!ours ? '' : !portal.on ? 'Turn the guest portal on first.' : !portal.title.trim() ? 'Give the page a title.' : !colourOk ? 'Pick a brand colour.' : langErr || redirectErr || extra.imageErr)
  const pageIntent = () => ({ kind: 'hotspot-page', title: portal.title, message: portal.text, color: portal.color, lang: langTag(extra.lang || 'en') ?? 'en',
    translations: extra.translations.map((t) => ({ lang: langTag(t.lang) ?? t.lang, title: t.title, message: t.message })), redirect: extra.redirect.trim(), image: imageFile })
  const uploadPage = () => review('Branded login page', ['/file/add name=tik-guest-html type=directory', '/file/add name=tik-guest-html/login.html contents=…', '/ip/hotspot/profile/set [find name="tik-guest"] html-directory=tik-guest-html'], pageIntent())
  const defaultPage = () => review("Use RouterOS's default login page", ['/ip/hotspot/profile/set [find name="tik-guest"] html-directory=hotspot', '/file/remove [find name="tik-guest-html"]', '/ip/hotspot/walled-garden/remove [find comment~"^tik:portal:"]', '/ip/hotspot/walled-garden/ip/remove [find comment~"^tik:portal:"]'], { kind: 'remove-hotspot-page' })

  // guest login: RADIUS, an external captive portal, HTTPS. Read back from the guest profile and the walled garden.
  const yes = (v: unknown) => v === true || v === 'true' || v === 'yes'
  const usesRadius = yes(hprof?.['use-radius'])
  const usesHttps = loginBy.includes('https')
  const portalHost = String(list(raw.walledGarden).find((w) => String(w.comment ?? '').startsWith('tik:portal:'))?.['dst-host'] ?? '')
  const certs = list(raw.certificates).map((c) => String(c.name ?? '')).filter(Boolean)
  // the secret lives only in this field and the intent sent to the server; it is never shown back or kept
  let rad = $state({ address: '', secret: '', accounting: false })
  const radWhy = $derived(!/^\d{1,3}(\.\d{1,3}){3}$/.test(rad.address.trim()) ? 'RADIUS server: an IPv4 address.' : rad.secret && !secretOk(rad.secret) ? 'Shared secret: 8-64 plain characters.' : '')
  const applyRadius = () => { review('Guest logins through RADIUS', [`/radius/add address=${rad.address.trim()} secret="********" service=hotspot comment=tik:hsradius:${rad.address.trim()}`, `/ip/hotspot/profile/set [find name="tik-guest"] use-radius=yes radius-accounting=${rad.accounting ? 'yes' : 'no'}`], { kind: 'hotspot-radius', address: rad.address.trim(), secret: rad.secret, accounting: rad.accounting }); rad.secret = '' }
  const removeRadius = () => review('Guest logins without RADIUS', ['/ip/hotspot/profile/set [find name="tik-guest"] use-radius=no radius-accounting=no'], { kind: 'remove-hotspot-radius' })
  let ext = $state('')
  const extParsed = $derived(ext.trim() ? httpsUrl(ext) : undefined)
  const extErr = $derived(typeof extParsed === 'string' ? extParsed : '')
  const applyExternal = () => { if (typeof extParsed !== 'object') return; review(`External captive portal at ${extParsed.host}`, ['/file/set [find name="tik-guest-html/login.html"] contents=… (redirect page)', `/ip/hotspot/walled-garden/add dst-host=${extParsed.host} action=allow comment=tik:portal:${extParsed.host}`, `/ip/hotspot/walled-garden/ip/add dst-host=${extParsed.host} action=accept comment=tik:portal:${extParsed.host}`], { kind: 'hotspot-external-portal', url: extParsed.url }) }
  let tls = $state({ certificate: String(hprof?.['ssl-certificate'] ?? '') === 'none' ? '' : String(hprof?.['ssl-certificate'] ?? ''), dns: String(hprof?.['dns-name'] ?? '') })
  const tlsWhy = $derived(!tls.certificate ? 'Pick a certificate (with its private key) on the router.' : !dnsNameOk(tls.dns) ? 'DNS name: a full name such as wifi.example.net.' : '')
  const applyHttps = () => review('Guest login page over HTTPS', [`/ip/hotspot/profile/set [find name="tik-guest"] login-by=…,https ssl-certificate=${tls.certificate} dns-name=${tls.dns.trim()}`], { kind: 'hotspot-https', certificate: tls.certificate, dns_name: tls.dns.trim() })
  const removeHttps = () => review('Guest login page over plain HTTP', ['/ip/hotspot/profile/set [find name="tik-guest"] login-by=… ssl-certificate=none'], { kind: 'remove-hotspot-https' })
  const batch = (vs: V[]) => vs.filter((v) => v.created === vs[0].created)
  // a batch's own speed limit lives on its user profile tik-voucher-<batch>; rate-limit is upload/download as the router sees it
  const speedOf = (profile: string) => {
    if (!profile.startsWith('tik-voucher-')) return ''
    const [u, d] = String(list(raw.hotspotUserProfiles).find((p) => p.name === profile)?.['rate-limit'] ?? '').split('/')
    return u && d ? `${d}/${u}` : ''
  }
  const saveBatch = (b: V[]) => {
    const v = b[0]
    const lines = b.map((x) => `/ip/hotspot/user/add name=${x.code} limit-uptime=${x.duration}${v.quota ? ` limit-bytes-total=${v.quota}` : ''}${v.down ? ` profile=tik-voucher-${v.code}` : ''} comment=tik:voucher:${v.code}`)
    const st = uprof?.['session-timeout'] ? ` session-timeout=${uprof['session-timeout']}` : ''
    if (v.down) lines.unshift(`/ip/hotspot/user/profile/add name=tik-voucher-${v.code} shared-users=${v.uses}${st} rate-limit=${v.up}/${v.down}`)
    review(`Create ${b.length} vouchers`, lines, { kind: 'hotspot-vouchers', codes: b.map((x) => x.code), uptime: v.duration, shared_users: v.uses, ...(v.quota ? { quota: v.quota } : {}), ...(v.down ? { down: v.down, up: v.up } : {}) })
  }

  // walled garden: hosts and networks guests reach before logging in. Only tik:wg: entries can be removed here.
  const garden = wgRows(raw.walledGarden, raw.walledGardenIp)
  let wgText = $state('')
  const wgParsed = $derived(wgText.trim() ? wgIntent(wgText) : undefined)
  const wgErr = $derived(typeof wgParsed === 'string' ? wgParsed : '')
  const wgTaken = $derived(typeof wgParsed === 'object' && garden.some((g) => g.key === (wgParsed.host ?? wgParsed.address ?? wgParsed.address_list)))
  function addGarden() {
    if (typeof wgParsed !== 'object' || wgTaken) return
    const key = wgParsed.host ?? wgParsed.address ?? wgParsed.address_list ?? ''
    const line = wgParsed.host ? `/ip/hotspot/walled-garden/add dst-host=${key} action=allow comment=tik:wg:${key}` : `/ip/hotspot/walled-garden/ip/add ${wgParsed.address ? 'dst-address' : 'dst-address-list'}=${key} action=accept comment=tik:wg:${key}`
    review(`Walled garden: allow ${key}`, [line], wgParsed)
  }
  const removeGarden = (g: { key: string; type: string }) => review(`Walled garden: remove ${g.key}`, [`/ip/hotspot/walled-garden${g.type === 'host' ? '' : '/ip'}/remove [find comment="tik:wg:${g.key}"]`], { kind: 'remove-walled-garden', key: g.key })
</script>

<div class="grid">
  <h1>Hotspot</h1>
  <Tabs base="hotspot" active={tab} tabs={[{ id: 'portal', label: 'Guest portal' }, { id: 'vouchers', label: 'Vouchers', count: vouchers.length + savedCount }, { id: 'guests', label: 'Guests', count: guests.length }, { id: 'payments', label: 'Payments' }]} />

  {#if tab === 'portal'}
    <div class="two">
      <Section title="Captive portal" desc="A guest network with a login page: RouterOS Hotspot, optionally with a branded page served from the router." ros="/ip/hotspot/print; /ip/hotspot/profile/print; /ip/hotspot/user/profile/print; /ip/address/print where comment=tik:hotspot">
        <Field label="Enabled" help={ours ? 'Turn off and review to remove the guest portal' : ''}><Toggle bind:checked={portal.on} label="Guest portal" /></Field>
        {#if others.length}<div class="muted small">This router has other hotspots ({others.map((h) => h.name).join(', ')}); tikontrol leaves them alone.</div>{/if}
        {#if !ours}
          <Field label="Guests connect via" help={canWifi ? '' : "This router has no Wi-Fi radio, so tikontrol can't create a guest SSID: use a guest VLAN or port"}>
            <select bind:value={via} disabled={!canWifi}><option value="ssid" disabled={!canWifi}>A new guest Wi-Fi (SSID)</option><option value="iface">An existing interface or VLAN</option></select>
          </Field>
        {/if}
        {#if useSsid && !ours}
          <Field label="Guest SSID" help="Created with the portal, as its own network (not in your LAN bridge)"><input type="text" bind:value={portal.ssid} maxlength="32" /></Field>
          <Field label="Guest Wi-Fi password" help="8-63 characters; give it to guests with the voucher or terms"><input type="password" bind:value={portal.pass} autocomplete="new-password" /></Field>
          <Field label="Radio"><select bind:value={master}>{#each phys as r}<option value={r.name}>{r.name} · {r.band}</option>{/each}</select></Field>
        {:else}
          <Field label="Guest interface" help="Only guests should use it: a guest VLAN or guest Wi-Fi, never your main LAN"><input type="text" bind:value={portal.iface} disabled={!!ours} /></Field>
        {/if}
        <Field label="Guest network" help="The router's address on it"><input type="text" bind:value={portal.address} disabled={!!ours} /></Field>
        <Field label="Authentication">
          <select bind:value={portal.auth} disabled={!!ours}><option value="terms">Accept terms</option><option value="voucher">Voucher</option></select>
        </Field>
        <Field label="Session length"><select bind:value={portal.duration} disabled={!!ours}>{#each durations as d}<option>{d}</option>{/each}</select></Field>
        <Field label="Speed limit per guest" help="Download/upload, e.g. 20M/5M; empty for none"><input type="text" bind:value={portal.limit} disabled={!!ours} /></Field>
        {#if ours && String(ours.interface ?? '').startsWith('tik-guest-')}<div class="muted small">The portal runs on a guest SSID made by tikontrol. Removing the portal leaves that SSID; remove it in Settings › <a href="#/settings/wifi">WiFi</a>.</div>{/if}
        {#if ours}<div class="muted small">These are the router's current settings. To change them, turn the portal off, apply, then set it up again.</div>{/if}
        <div class="r">
          {#if ours && !portal.on}<button class="btn primary" onclick={removePortal}>Review removal</button>
          {:else if !ours}{#if portalWhy}<span class="muted small">{portalWhy} </span>{/if}<button class="btn primary" disabled={!!portalWhy} onclick={applyPortal}>Review & apply</button>{/if}
        </div>
        <h3 class="sub">Branded login page</h3>
        <Field label="Title"><input type="text" bind:value={portal.title} maxlength="60" /></Field>
        <Field label="Message"><input type="text" bind:value={portal.text} maxlength="240" /></Field>
        <Field label="Brand colour"><input type="color" bind:value={portal.color} /></Field>
        <Field label="Language" help="Of the title and message, e.g. en"><input type="text" bind:value={extra.lang} maxlength="12" style="width:90px" /></Field>
        {#each extra.translations as t, i}
          <div class="row tr">
            <input type="text" bind:value={t.lang} maxlength="12" placeholder="de" aria-label={`Language ${i + 2} code`} style="width:70px" />
            <input type="text" bind:value={t.title} maxlength="60" placeholder="Title" aria-label={`Language ${i + 2} title`} />
            <input type="text" bind:value={t.message} maxlength="240" placeholder="Message" aria-label={`Language ${i + 2} message`} />
            <button class="btn small" onclick={() => (extra.translations = extra.translations.filter((_, j) => j !== i))} aria-label={`Remove language ${i + 2}`}>Remove</button>
          </div>
        {/each}
        {#if extra.translations.length < 4}<div><button class="btn small" onclick={() => (extra.translations = [...extra.translations, { lang: '', title: '', message: '' }])}><Icon name="plus" size={12} /> Add a language</button> <span class="muted small">Guests see the one their browser prefers and can switch.</span></div>{/if}
        <Field label="After login, open" help="An https page instead of the one the guest asked for; empty to keep theirs"><input type="url" bind:value={extra.redirect} maxlength="300" placeholder="https://www.example.net/welcome" /></Field>
        <Field label="Image" help="PNG, JPEG or WebP, up to about 100 KB. You upload it to the router yourself (WinBox or WebFig: Files). tikontrol checks the file you pick here and names it, but never sees the one you upload: the check is advisory, so upload this same file.">
          <input type="file" accept="image/png,image/jpeg,image/webp" onchange={pickImage} />
        </Field>
        {#if extra.image}<Field label="Show it as"><select bind:value={extra.imageUse}><option value="logo">Logo above the title</option><option value="background">Page background</option></select></Field>
          <div class="muted small">Upload it as <span class="mono">tik-guest-html/{imageFile}</span>. <button class="btn small" onclick={() => (extra.image = null)}>No image</button></div>{/if}
        <div class="muted small">{#if !ours}Set up the guest portal first; then the page can be written to the router.{:else if branded}The router serves a branded page. Its title, message and colour aren't read back: uploading again replaces it.{:else}The router serves its default login page.{/if}</div>
        <div class="r">
          {#if branded}<button class="btn" onclick={defaultPage}>Use default page</button>{/if}
          {#if pageWhy}<span class="muted small">{pageWhy} </span>{/if}<button class="btn primary" disabled={!ours || !!pageWhy} onclick={uploadPage}>{branded ? 'Replace page' : 'Upload page'}</button>
        </div>
      </Section>
      <div class="preview">
        <div class="phone">
          <div class="screen" style="--brand:{portal.color}" style:background-image={extra.image && extra.imageUse === 'background' ? `url(${extra.image.url})` : undefined}>
            {#if extra.image && extra.imageUse === 'logo'}<img class="plogo" src={extra.image.url} alt="" />{:else}<div class="logo"><Icon name="wifi" size={22} /></div>{/if}
            <h2>{portal.title}</h2>
            <p>{portal.text}</p>
            {#if portal.auth === 'voucher'}<input type="text" placeholder="Voucher code" disabled />{/if}
            {#if portal.auth === 'terms'}<label class="terms"><input type="checkbox" checked disabled /> I accept the terms of use</label>{/if}
            <button class="go">Connect</button>
          </div>
        </div>
        <div class="muted small c">Preview{useSsid && !ours ? ` · ${portal.ssid}` : ''}</div>
      </div>
    </div>
    <Section title="Guest login" desc="Who checks a guest's login and where the login page lives. Each is a change of its own through Safe apply." ros="/ip/hotspot/profile/print proplist=login-by,use-radius,radius-accounting,ssl-certificate,dns-name; /radius/print proplist=address,service,comment,disabled">
      {#if !ours}<div class="muted small">Set up the guest portal first.</div>{:else}
        <h3 class="sub">RADIUS</h3>
        <div class="muted small">{usesRadius ? `Guests log in through RADIUS${yes(hprof?.['radius-accounting']) ? ', with accounting' : ''}.` : 'Guests log in with vouchers or the terms only.'} RADIUS is asked for user name and password logins (vouchers or an external portal), not for accept-terms.</div>
        {#if usesRadius}<div class="r"><button class="btn" onclick={removeRadius}>Stop using RADIUS</button></div>{:else}
          <Field label="RADIUS server"><input type="text" bind:value={rad.address} placeholder="192.0.2.10" /></Field>
          <Field label="Shared secret" help="Only if the router has no RADIUS entry for this server yet. Sent to the router once; tikontrol never stores or shows it."><input type="password" bind:value={rad.secret} autocomplete="off" /></Field>
          <Field label="Accounting" help="Report each guest's session and data to the server"><Toggle bind:checked={rad.accounting} label="RADIUS accounting" /></Field>
          <div class="r"><span class="muted small" aria-live="polite">{rad.address ? radWhy : ''} </span><button class="btn primary" disabled={!!radWhy} onclick={applyRadius}>Review & apply</button></div>
        {/if}
        <h3 class="sub">External captive portal</h3>
        <div class="muted small">{portalHost ? `Guests are sent to ${portalHost}. "Use default page" above stops it.` : 'Send guests to a login page on another site (a hotspot service you use). It sees each guest\'s MAC and IP address and decides who gets online. Its host opens before login by name and, for HTTPS, by its addresses: on a shared hosting or CDN address that opens other sites too.'}</div>
        <div class="row wg">
          <label for="ext-url" class="small">Portal URL</label>
          <input id="ext-url" type="url" bind:value={ext} maxlength="300" placeholder="https://portal.example.net/login" aria-describedby={extErr ? 'ext-err' : undefined} aria-invalid={!!extErr} />
          <button class="btn primary" disabled={typeof extParsed !== 'object'} onclick={applyExternal}>Review</button>
        </div>
        <div class="muted small" aria-live="polite">{#if extErr}<span id="ext-err">{extErr}</span>{/if}</div>
        <h3 class="sub">HTTPS login page</h3>
        <div class="muted small">{usesHttps ? `The login page is served over HTTPS (${hprof?.['ssl-certificate'] ?? ''}).` : 'The login page is plain HTTP.'} Guests see a certificate error unless the certificate is issued for the hotspot's DNS name by an authority their devices trust.</div>
        {#if usesHttps}<div class="r"><button class="btn" onclick={removeHttps}>Use plain HTTP</button></div>{:else}
          <Field label="Certificate" help="One on the router, with its private key"><select bind:value={tls.certificate}><option value="">Choose…</option>{#each certs as c}<option value={c}>{c}</option>{/each}</select></Field>
          <Field label="Hotspot DNS name" help="The name in the certificate, e.g. wifi.example.net"><input type="text" bind:value={tls.dns} placeholder="wifi.example.net" /></Field>
          <div class="r"><span class="muted small" aria-live="polite">{tlsWhy} </span><button class="btn primary" disabled={!!tlsWhy} onclick={applyHttps}>Review & apply</button></div>
        {/if}
      {/if}
    </Section>
    <Section title="Walled garden" desc="Sites and networks guests can reach before they log in, e.g. a payment page or your own website. Everything else waits for the login." ros="/ip/hotspot/walled-garden/print; /ip/hotspot/walled-garden/ip/print">
      <div class="row wg">
        <label for="wg-new" class="small">Allow before login</label>
        <input id="wg-new" type="text" bind:value={wgText} placeholder="example.net, *.example.net, 198.51.100.0/24 or list:name" aria-describedby={wgErr || wgTaken ? 'wg-err' : undefined} aria-invalid={!!wgErr || wgTaken} onkeydown={(e) => e.key === 'Enter' && addGarden()} />
        <button class="btn primary" disabled={typeof wgParsed !== 'object' || wgTaken} onclick={addGarden}><Icon name="plus" size={14} /> Review</button>
      </div>
      <div class="muted small" aria-live="polite">{#if wgErr || wgTaken}<span id="wg-err">{wgErr || 'Already in the walled garden.'}</span>{/if}</div>
      <table><thead><tr><th>Reachable before login</th><th>Type</th><th></th></tr></thead>
        <tbody>{#each garden as g}<tr class="nohover"><td class="mono">{g.what}{#if g.disabled} <span class="muted small">(disabled)</span>{/if}</td><td class="small">{g.type === 'host' ? 'Host' : g.type === 'list' ? 'Address list' : 'Network'}</td>
          <td class="r">{#if g.ours}<button class="btn small" onclick={() => removeGarden(g)} aria-label={`Remove ${g.what} from the walled garden`}>Remove</button>{:else}<span class="muted small">made by hand</span>{/if}</td></tr>
        {:else}<tr class="nohover"><td colspan="3" class="muted">{hotspots.length ? 'Nothing: guests reach only the login page until they log in.' : 'The walled garden is used once a guest portal is set up.'}</td></tr>{/each}</tbody></table>
    </Section>
  {:else if tab === 'vouchers'}
    <Section title="Vouchers" desc="Codes for guests: each code is a hotspot login. New codes are generated in this browser and shown once for printing; the router keeps them." ros="/ip/hotspot/user/print proplist=name,profile,limit-uptime,limit-bytes-total,uptime,comment,disabled where comment~&quot;^tik:voucher:&quot;">
      {#snippet actions()}
        <input type="number" bind:value={gen.count} min="1" max="100" style="width:70px" aria-label="Number of vouchers" />
        <select bind:value={gen.duration} aria-label="Time per voucher"><option>1h</option><option>1d</option><option>7d</option><option>30d</option></select>
        <label class="small vl">Data <input type="text" bind:value={gen.quota} placeholder="e.g. 1G" style="width:80px" title="Data per voucher, download and upload together; empty for none" /></label>
        <label class="small vl">Down <input type="text" bind:value={gen.down} placeholder="10M" style="width:60px" title="Download speed per device; empty for the portal's limit" /></label>
        <label class="small vl">Up <input type="text" bind:value={gen.up} placeholder="2M" style="width:60px" title="Upload speed per device; empty for the portal's limit" /></label>
        <button class="btn primary" disabled={!!genWhy} onclick={generate}><Icon name="plus" size={14} /> Create</button>
        <button class="btn" disabled={!vouchers.length} onclick={() => print()}>Print</button>
      {/snippet}
      <div class="muted small" aria-live="polite">{genWhy}</div>
      {#if vouchers.length}{@const b = batch(vouchers)}
        <div class="vgrid">
          {#each vouchers as v}
            <div class="voucher"><span class="muted small">Wi-Fi voucher · {v.duration}{v.quota ? ` · ${v.quota}` : ''}{v.down ? ` · ${v.down}/${v.up}` : ''}</span><b class="mono">{v.code}</b><span class="muted tiny">{ssids[0]?.ssid ?? ''} guest</span></div>
          {/each}
        </div>
        <div class="r"><span class="muted small">Not on the router yet; these codes are gone when you leave this page. </span><button class="btn primary" onclick={() => saveBatch(b)}>Save latest batch to router</button></div>
      {/if}
      <h3 class="sub">On the router</h3>
      {#each saved as s}{@const used = s.users.filter((u) => u.used).length}
        <div class="row between small batch"><span>Batch <b class="mono">{s.batch}</b> · {s.users.length} voucher{s.users.length === 1 ? '' : 's'} · {used} used · {s.users[0]?.limit || 'no time limit'}{s.users[0]?.quota ? ` · ${s.users[0].quota} data` : ''}{speedOf(s.profile) ? ` · ${speedOf(s.profile)}` : ''}</span>
          <button class="btn small" onclick={() => review(`Remove batch ${s.batch}`, [`/ip/hotspot/user/remove [find comment="tik:voucher:${s.batch}"]`, ...(s.profile === `tik-voucher-${s.batch}` ? [`/ip/hotspot/user/profile/remove [find name="tik-voucher-${s.batch}"]`] : [])], { kind: 'remove-hotspot-vouchers', batch: s.batch })} aria-label={`Remove voucher batch ${s.batch}`}>Remove batch</button></div>
        <div class="vgrid">
          {#each s.users as u}<div class="voucher" class:used={u.used}><b class="mono">{u.code}</b><span class="muted tiny">{u.used ? 'used' : 'unused'}{u.disabled ? ' · disabled' : ''}</span></div>{/each}
        </div>
      {:else}<div class="muted small">No vouchers on the router.</div>{/each}
    </Section>
  {:else if tab === 'guests'}
    <Section title="Guest sessions" desc="Who's logged in to the portal right now." ros="/ip/hotspot/active/print">
      <table><thead><tr><th>Guest</th><th>IP</th><th>Login</th><th>Time left</th><th class="r">Data</th><th></th></tr></thead>
        <tbody>{#each guests as g}<tr class="nohover"><td><b>{g.user ?? '—'}</b> <span class="muted mono small">{g['mac-address'] ?? ''}</span></td><td class="mono">{g.address}</td><td>{g['login-by'] ?? ''} <span class="muted small">{g.uptime ?? ''}</span></td><td>{g['session-time-left'] || 'no limit'}</td><td class="r mono small">{mb(g['bytes-out'])} ↓ / {mb(g['bytes-in'])} ↑</td><td class="muted small">{g.server ?? ''}</td></tr>
          {:else}<tr class="nohover"><td colspan="6" class="muted">{hotspots.length ? 'No active guests.' : 'Guest portal is not set up yet.'}</td></tr>{/each}</tbody></table>
    </Section>
  {:else}
    <Section title="Payments">
      <div class="muted small">Paid Wi-Fi isn't supported: hand out or sell vouchers instead.</div>
    </Section>
  {/if}
</div>

<style>
  .two { display: grid; grid-template-columns: minmax(0, 1fr) 300px; gap: 14px; align-items: start; }
  .r { text-align: right; margin-top: 10px; }
  .sub { font-size: 13px; margin: 18px 0 6px; }
  .vl { display: inline-flex; gap: 4px; align-items: center; }
  .wg { gap: 8px; align-items: center; } .wg input { flex: 1; min-width: 0; }
  .tr { gap: 6px; margin: 4px 0; } .tr input { flex: 1; min-width: 0; }
  .plogo { max-width: 120px; max-height: 60px; }
  .screen { background-size: cover; background-position: center; }
  .batch { margin-top: 10px; padding: 4px 0; gap: 8px; }
  .preview { display: grid; justify-items: center; gap: 8px; position: sticky; top: 62px; }
  .phone { width: 250px; height: 480px; border-radius: 34px; border: 8px solid #222; background: #fff; overflow: hidden; box-shadow: var(--shadow); }
  .screen { height: 100%; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 10px; padding: 24px; color: #222; text-align: center; background: linear-gradient(180deg, color-mix(in srgb, var(--brand) 18%, #fff), #fff 45%); }
  .logo { width: 48px; height: 48px; border-radius: 14px; display: grid; place-items: center; background: var(--brand); color: #fff; }
  .screen h2 { margin: 6px 0 0; font-size: 20px; }
  .screen p { margin: 0; font-size: 13px; color: #555; }
  .screen input[type='text'] { width: 100%; background: #f3f4f6; color: #222; border: 1px solid #ddd; }
  .terms { font-size: 12px; color: #444; display: flex; gap: 6px; align-items: center; }
  .go { width: 100%; padding: 10px; border: 0; border-radius: 10px; background: var(--brand); color: #fff; font-weight: 650; }
  .c { text-align: center; }
  .vgrid { display: grid; grid-template-columns: repeat(auto-fill, minmax(150px, 1fr)); gap: 8px; }
  .voucher { display: grid; gap: 2px; padding: 10px 12px; border: 1px dashed var(--line); border-radius: 8px; }
  .voucher b { font-size: 17px; letter-spacing: .08em; }
  .used b { text-decoration: line-through; }
  .used { opacity: .6; }
  .small { font-size: 12px; } .tiny { font-size: 11px; }
  @media (max-width: 900px) { .two { grid-template-columns: minmax(0, 1fr); } .preview { position: static; } }
  @media print { :global(.appbar), :global(.rail), :global(.tabs), :global(header) { display: none !important; } }
</style>
