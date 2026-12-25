<script lang="ts">
  import { atLeast } from '../../lib/roles'
  import { NOTICE } from '../../lib/legal'
  import { VERSION } from '../../lib/version'
  import { whatsNew, currentCard, earlierCards } from '../../lib/ui/WhatsNew.svelte'
  const card = currentCard()
  const pastCards = earlierCards()
  import { raw, router, isBackend, bytes } from '../../lib/data'
  import { site as siteId } from '../../lib/backend'
  import { canPush, cleanPolicy, compliance, score, type SitePolicy, type State } from '../../lib/policy'
  import { pushTo } from '../../lib/push.svelte'
  import { installedOf, olderPackages, rollbackTargets, MIN_API } from '../../lib/firmware'
  import { thresholds, thresholdProblem, limitCli, OFFLINE_MAX, RUNTIME_MAX, type Limit } from '../../lib/ups'
  import { review } from '../../lib/apply.svelte'
  import { api, session } from '../../lib/backend'
  import Section from '../../lib/ui/Section.svelte'
  import Field from '../../lib/ui/Field.svelte'
  import Toggle from '../../lib/ui/Toggle.svelte'
  import Icon from '../../lib/Icon.svelte'
  import TrustCa from '../../lib/ui/TrustCa.svelte'
  import AdminLogSiem from '../../lib/AdminLogSiem.svelte'
  import { prefs } from '../../lib/live.svelte'
  import { disc, loadDiscovery } from '../../lib/discovery.svelte'
  import { designs, looks, palettes, tweaks, type Tweaks } from '../../lib/themes'
  import { t, lang, setLang, LANGS } from '../../lib/lang.svelte'
  import { isLang } from '../../lib/i18n'

  const clock: any = raw.clock ?? {}
  const ntp: any = raw.ntp ?? {}
  const snmp: any = raw.snmp ?? {}
  const flow: any = raw.trafficFlow ?? {}
  const INSECURE = ['telnet', 'ftp', 'www', 'api']
  // ponytail: dedupe by name, the router lists ssh/resolver/detnet several times
  const services = [...new Map((raw.services ?? []).filter((s: any, _: number, all: any[]) => !s.name.startsWith('detnet') && !(String(s.dynamic) === 'true' && all.some((o) => o.name === s.name && String(o.dynamic) !== 'true'))).map((s: any) => [s.name, s])).values()] as any[]
  let svc = $state(Object.fromEntries(services.map((s) => [s.name, !s.disabled])))
  const ourSyslog = (raw.loggingRules ?? []).some((r: any) => r.action === 'tikremote')

  const servers = (Array.isArray(ntp.servers) ? ntp.servers : []).join(', ')
  const siteInit = { name: router.identity, tz: clock['time-zone-name'] ?? 'UTC', ntp: !!ntp.enabled, servers: servers || 'pool.ntp.org' }
  let site = $state({ name: router.identity, tz: clock['time-zone-name'] ?? 'UTC', ntp: !!ntp.enabled, servers: servers || 'pool.ntp.org' })
  let mon = $state({ snmp: !!snmp.enabled, contact: snmp.contact ?? '', location: snmp.location ?? '', syslog: '', topics: 'info,warning,error,critical', flow: '', flowVersion: '9' })
  // apply buttons show only once a form differs from the router; Cancel puts it back
  const snmpInit = { snmp: mon.snmp, contact: mon.contact, location: mon.location }
  const siteDirty = $derived(JSON.stringify(site) !== JSON.stringify(siteInit))
  const snmpDirty = $derived(mon.snmp !== snmpInit.snmp || mon.contact !== snmpInit.contact || mon.location !== snmpInit.location)
  const webfigCert = $derived(services.find((s) => s.name === 'www-ssl' && !s.disabled && String(s.certificate ?? '').startsWith('tik-webfig-'))?.certificate as string | undefined)
  const svcDirty = $derived(services.some((s) => svc[s.name] === !!s.disabled))
  let safe = $state({ minutes: 5 })
  // tikontrol's own history (src/server/src/live.rs prune): days kept, stored on the tikontrol server
  const isAdmin = isBackend && atLeast(session.me?.role, 'site-admin') // these settings need a site admin or admin
  let keep = $state({ days: 90, saved: 90, msg: '' })
  if (isBackend) api<{ days: number }>('/retention').then((r) => { keep.days = keep.saved = r.days }).catch(() => {})
  async function saveRetention() {
    keep.msg = ''
    if (+keep.days < keep.saved && !confirm(t('sys.retentionConfirm'))) return
    try { await api('/retention', { method: 'PUT', body: { days: +keep.days } }); keep.saved = +keep.days; keep.msg = t('sys.retentionSaved') } catch (e) { keep.msg = (e as Error).message }
  }
  // Device identification (src/server/src/discovery.rs): guesses on by default; asking and listening on the LAN are opt-in.
  // Turning the guesses on or off reloads the page, since the client list is built with them.
  let idMsg = $state('')
  async function setIdent(body: { ident?: boolean; auto?: boolean; dhcp?: boolean }) {
    idMsg = ''
    if (!isBackend) { if (body.ident != null) { localStorage.setItem('tik.ident', String(body.ident)); location.reload() } return }
    try {
      await api('/discovery', { method: 'PUT', body })
      if (body.ident != null) return location.reload()
      await loadDiscovery()
      if (body.dhcp) setTimeout(loadDiscovery, 6000) // the listener binds within 5 s
    } catch (e) { idMsg = (e as Error).message }
  }
  // Forget and identify again, for every client: drops saved DHCP fingerprints and what devices said
  let forgetMsg = $state('')
  async function forgetAll() {
    if (!confirm(t('sys.forgetConfirm'))) return
    try { const r = await api<{ forgotten: number }>('/discovery/forget', { method: 'POST', body: { all: true } }); await loadDiscovery(); forgetMsg = t('sys.forgotten', { n: r.forgotten }) } catch (e) { forgetMsg = (e as Error).message }
  }
  const serverOnly = $derived(isBackend ? (isAdmin ? undefined : t('sys.onlyAdmin')) : t('sys.needServer'))
  let diag = $state({ tool: 'ping', host: '1.1.1.1', count: 4 })
  let out = $state<{ command: string; rows: Record<string, string>[]; note?: string | null } | null>(null)
  let diagErr = $state('')
  let busy = $state(false)

  const q = (s: string) => `"${s.replace(/["\\$]/g, (c) => '\\' + c)}"`
  const list = (s: string) => s.split(',').map((x) => x.trim()).filter(Boolean)

  function siteReview() {
    const ns = list(site.servers)
    review('Site settings', [`/system/identity/set name=${q(site.name)}`, `/system/clock/set time-zone-autodetect=no time-zone-name=${site.tz}`, `/system/ntp/client/set enabled=${site.ntp ? 'yes' : 'no'} servers=${ns.join(',')}`],
      { kind: 'site-settings', identity: site.name, time_zone: site.tz, ntp_enabled: site.ntp, ntp_servers: ns })
  }
  function snmpReview() {
    review(`${mon.snmp ? 'Enable' : 'Disable'} SNMP`, [`/snmp/set enabled=${mon.snmp ? 'yes' : 'no'} contact=${q(mon.contact)} location=${q(mon.location)}`],
      { kind: 'set-snmp', enabled: mon.snmp, contact: mon.contact, location: mon.location })
  }
  function syslogReview() {
    const [addr, port] = mon.syslog.split(':')
    const topics = list(mon.topics)
    review('Remote syslog', [`/system/logging/action/add name=tikremote target=remote remote=${addr} remote-port=${port || 514}`, ...topics.map((t) => `/system/logging/add topics=${t} action=tikremote`)],
      { kind: 'remote-syslog', address: addr, port: +(port || 514), topics })
  }
  function flowReview() {
    const [addr, port] = mon.flow.split(':')
    review('Traffic-flow export', ['/ip/traffic-flow/set enabled=yes', ...(addr ? [`/ip/traffic-flow/target/add dst-address=${addr} port=${port || 2055} version=${mon.flowVersion}`] : [])],
      { kind: 'set-traffic-flow', enabled: true, ...(addr ? { address: addr, port: +(port || 2055), version: mon.flowVersion } : {}) })
  }

  const cli = () => diag.tool === 'ping' ? `/ping ${diag.host} count=${diag.count}` : diag.tool === 'traceroute' ? `/tool/traceroute ${diag.host} count=1` : `/ip/dns/cache/print where name=${diag.host}`
  async function runDiag() {
    out = null
    diagErr = ''
    if (!isBackend) { review(`Run ${diag.tool}`, [cli()]); return }
    busy = true
    try {
      const body = diag.tool === 'dns' ? { name: diag.host } : diag.tool === 'ping' ? { host: diag.host, count: diag.count } : { host: diag.host }
      out = await api(`/tools/${diag.tool}`, { method: 'POST', body })
    } catch (e) { diagErr = (e as Error).message } finally { busy = false }
  }
  const cols = $derived(out ? [...new Set(out.rows.flatMap((r) => Object.keys(r)))] : [])
  // ---- Policies across sites (GET /sites/policy): this site is the reference, the others are compared with it ----
  let pol = $state<{ sites: SitePolicy[]; error: string; loaded: boolean }>({ sites: [], error: '', loaded: false })
  if (isBackend) api('/sites/policy').then((r) => (pol = { sites: cleanPolicy(r), error: '', loaded: true })).catch((e) => (pol = { sites: [], error: (e as Error).message, loaded: true }))
  const ref = $derived(pol.sites.find((x) => x.id === siteId))
  const otherSites = $derived(pol.sites.filter((x) => x !== ref))
  const rows = $derived(ref ? compliance(ref, otherSites) : [])
  const groups = $derived([...new Set(rows.map((r) => r.group))])
  const STATE: Record<State, { label: () => string; cls: string }> = { match: { label: () => t('sys.stateMatch'), cls: 'ok' }, missing: { label: () => t('sys.stateMissing'), cls: 'bad' }, different: { label: () => t('sys.stateDifferent'), cls: 'warn' }, unknown: { label: () => t('sys.stateUnknown'), cls: '' } }

  // ---- RouterOS rollback: older routeros-*.npk files already on the router (snapshot key npk) ----
  const installed = installedOf(raw.update?.['installed-version'] || raw.resource?.version)
  const arch = raw.resource?.['architecture-name'] as string | undefined
  const npkKnown = Array.isArray(raw.npk)
  const older = rollbackTargets(raw.npk, installed, arch)
  // the router downgrades with whatever older package it finds, so exactly one may be in Files (the server refuses more)
  const olderFiles = olderPackages(raw.npk, installed)
  let rb = $state({ version: older.find((o) => o.supported)?.version ?? '', ack: false })

  // ---- UPS thresholds (/system/ups offline-time, min-runtime) ----
  const upsRows: any[] = Array.isArray(raw.ups) ? raw.ups.filter((u: any) => u && typeof u.name === 'string') : []
  // each value is minutes or "never"; the number field keeps its last minutes while Never is ticked
  const minutesOr = (l: Limit, d: number) => (l === 'never' ? d : l)
  let upsEd = $state(upsRows.map((u) => { const t = thresholds(u); return { name: u.name as string, offNever: t.offline === 'never', offline: minutesOr(t.offline, 0), rtNever: t.runtime === 'never', runtime: minutesOr(t.runtime, 20), was: t } }))
  const limitsOf = (u: (typeof upsEd)[number]): [Limit, Limit] => [u.offNever ? 'never' : Number(u.offline), u.rtNever ? 'never' : Number(u.runtime)]
  const reset = (i: number) => { const t = upsEd[i].was; upsEd[i] = { ...upsEd[i], offNever: t.offline === 'never', offline: minutesOr(t.offline, 0), rtNever: t.runtime === 'never', runtime: minutesOr(t.runtime, 20) } }

  // every switched service as its own set-service (api-ssl, tikontrol's own link, is refused by the server)
  const serviceIntents = () => services.filter((s) => svc[s.name] === !!s.disabled).slice(0, 8).map((s) => ({ kind: 'set-service', name: s.name as string, enabled: !!svc[s.name] }))
</script>

<Section title={t('sys.site')} ros="/system/identity/print; /system/clock/print; /system/ntp/client/print">
  <Field label={t('sys.name')}><input type="text" bind:value={site.name} aria-label={t('sys.routerName')} /></Field>
  <Field label={t('sys.tz')} help={t('sys.tzHelp')}><input type="text" bind:value={site.tz} aria-label={t('sys.tz')} /></Field>
  <Field label={t('sys.ntp')}><Toggle bind:checked={site.ntp} label="NTP" /></Field>
  <Field label={t('sys.ntpServers')} help={t('sys.ntpServersHelp')}><input type="text" bind:value={site.servers} aria-label={t('sys.ntpServers')} /></Field>
  {#if siteDirty}<div class="r"><button class="btn" onclick={() => (site = { ...siteInit })}>{t('common.cancel')}</button> <button class="btn primary" disabled={!site.name.trim()} onclick={siteReview}>{t('common.reviewApply')}</button></div>{/if}
</Section>

<Section title={t('sys.services')} desc={t('sys.servicesDesc')} ros="/ip/service/print">
  <div class="svc">{#each services as s}<label class="row" class:bad={INSECURE.includes(s.name) && svc[s.name]}><Toggle bind:checked={svc[s.name]} label={s.name} /><span>{s.name}</span><span class="muted mono small">:{s.port}</span></label>{/each}</div>
  {#if svcDirty}<div class="r"><button class="btn" onclick={() => (svc = Object.fromEntries(services.map((s) => [s.name, !s.disabled])))}>{t('common.cancel')}</button> <button class="btn primary" onclick={() => { const parts = serviceIntents(); review('Router services', services.filter((s) => svc[s.name] === !!s.disabled).map((s) => `/ip/service/set ${s.name} disabled=${svc[s.name] ? 'no' : 'yes'}`), parts.length === 1 ? parts[0] : { kind: 'batch', title: 'Router services', intents: parts }) }}>{t('common.reviewApply')}</button></div>{/if}
</Section>

<Section title={t('sys.ros')} desc={t('sys.rosDesc')} ros="/system/package/update/print; /file/print proplist=name,type,size where name~&quot;\\.npk$&quot;">
  <Field label={t('sys.installed')}><span>{installed || t('common.unknown')}{arch ? ` · ${arch}` : ''}</span></Field>
  {#if !npkKnown}
    <p class="muted small">{t('sys.noFiles')}</p>
  {:else if !older.length}
    <p class="muted small">{t('sys.noOlder', { file: `routeros-<version>-${arch ?? '<arch>'}.npk` })}</p>
  {:else}
    <Field label={t('sys.rollTo')} help={t('sys.rollToHelp')}>
      <select bind:value={rb.version} onchange={() => (rb.ack = false)} aria-label={t('sys.rollToAria')}>{#each older as o}<option value={o.version} disabled={!o.supported}>{o.version}{o.size ? ` · ${bytes(o.size)}` : ''}{o.supported ? '' : ` ${t('sys.needsMin', { min: MIN_API })}`}</option>{/each}</select>
    </Field>
    {#if olderFiles.length > 1}
      <p class="bad small" role="alert">{t('sys.manyNpk', { n: olderFiles.length, files: olderFiles.join(', ') })}</p>
    {:else if rb.version}
      <div class="warnbox small" role="alert"><Icon name="alert" size={14} /> {t('sys.rollWarn', { version: rb.version })}</div>
      <label class="small ack"><input type="checkbox" bind:checked={rb.ack} /> {t('sys.rollAck', { version: rb.version })}</label>
      <div class="r"><button class="btn danger" disabled={!rb.ack} onclick={() => review(`Roll back to RouterOS ${rb.version}`, ['/system/package/downgrade'], { kind: 'firmware-rollback', version: rb.version })}>{t('sys.rollBtn', { version: rb.version })}</button></div>
    {/if}
  {/if}
</Section>

{#if upsRows.length}
<Section title={t('sys.ups')} desc={t('sys.upsDesc')} ros="/system/ups/print">
  {#each upsEd as u, i}
    {@const [off, rt] = limitsOf(u)}
    {@const bad = thresholdProblem(off, rt)}
    <Field label={t('sys.upsOffline', { name: u.name })} help={t('sys.upsOfflineHelp')}>
      <input type="number" min="0" max={OFFLINE_MAX} step="1" bind:value={u.offline} disabled={u.offNever} aria-label={t('sys.upsOfflineAria', { name: u.name })} />
      <label class="small ack"><input type="checkbox" bind:checked={u.offNever} /> {t('common.never')}</label></Field>
    <Field label={t('sys.upsRuntime', { name: u.name })} help={t('sys.upsRuntimeHelp')}>
      <input type="number" min="0" max={RUNTIME_MAX} step="1" bind:value={u.runtime} disabled={u.rtNever} aria-label={t('sys.upsRuntimeAria', { name: u.name })} />
      <label class="small ack"><input type="checkbox" bind:checked={u.rtNever} /> {t('common.never')}</label></Field>
    {#if !u.was.known}<p class="muted small">{t('sys.upsDefaults')}</p>{/if}
    {#if bad}<p class="bad small" role="alert">{bad}</p>{/if}
    {#if off !== u.was.offline || rt !== u.was.runtime}
      <div class="r"><button class="btn" onclick={() => reset(i)}>{t('common.cancel')}</button> <button class="btn primary" disabled={!!bad} onclick={() => review(`UPS ${u.name} thresholds`, [`/system/ups/set [find name="${u.name}"] offline-time=${limitCli(off)} min-runtime=${limitCli(rt)}`], { kind: 'ups-thresholds', name: u.name, offline_time_min: off, min_runtime_min: rt })}>{t('common.reviewApply')}</button></div>
    {/if}
  {/each}
</Section>
{/if}

{#if pol.error || otherSites.length}
<Section title={t('sys.policies')} desc={t('sys.policiesDesc', { name: ref?.name ?? router.identity })} ros="/ip/dns/print; /interface/vlan/print; /interface/wifi/print proplist=name,configuration.ssid,security.authentication-types; /ip/dns/adlist/print">
  {#if pol.error}<p class="bad small" role="alert">{t('sys.policiesError', { error: pol.error })}</p>
  {:else if !ref}<p class="muted small">{t('sys.policiesNotYet')}</p>
  {:else if !rows.length}<p class="muted small">{t('sys.policiesNone')}</p>
  {:else}
    <div class="scroll"><table class="matrix">
      <thead><tr><th scope="col">{ref.name}</th>{#each otherSites as o}{@const sc = score(rows, o.id)}<th scope="col">{o.name}<div class="muted small">{o.error ? t('sys.cantRead') : t('sys.matchOf', { match: sc.match, total: sc.total })}</div></th>{/each}</tr></thead>
      <tbody>
        {#each groups as g}
          <tr class="nohover grp"><th scope="colgroup" colspan={otherSites.length + 1}>{g}</th></tr>
          {#each rows.filter((r) => r.group === g) as r}
            <tr class="nohover"><th scope="row" class="item"><span class:mono={r.group !== 'SSIDs' && r.group !== 'VLANs'}>{r.label}</span>{#if r.detail}<div class="muted small">{r.detail}</div>{/if}</th>
              {#each otherSites as o}{@const c = r.cells[o.id]}
                <td><span class="pill {STATE[c.state].cls}">{STATE[c.state].label()}</span>{#if c.note}<div class="muted small">{c.note}</div>{/if}
                  {#if canPush(r, c.state)}<button class="btn small" title={t('sys.pushTitle', { site: o.name })} aria-label={t('sys.pushAria', { item: r.label, site: o.name })} onclick={() => pushTo(o.id, { from: ref.name, item: $state.snapshot(r.item) })}>{t('sys.push')}</button>{/if}</td>
              {/each}</tr>
          {/each}
        {/each}
      </tbody>
    </table></div>
    {#each otherSites.filter((o) => o.error) as o}<p class="muted small">{o.name}: {o.error}</p>{/each}
  {/if}
</Section>
{/if}

<Section title={t('sys.webfig')} desc={t('sys.webfigDesc')} ros="/ip/service/print where name~&quot;www&quot;; /certificate/print">
  {#if webfigCert}<p class="small">{t('sys.webfigUses', { cert: webfigCert })}</p>{/if}
  <p class="muted small">{t('sys.webfigHow')}</p>
  <Field label={t('sys.step1')} help={t('sys.step1Help')} na={serverOnly}><button class="btn" disabled={!!serverOnly} onclick={() => review("HTTPS for WebFig, step 1: the router makes its key", ['/certificate/add name=tik-webfig-request common-name=router key-size=prime256v1', '/certificate/create-certificate-request template=tik-webfig-request key-passphrase=…'], { kind: 'webfig-key' })}>{t('sys.step1Btn')}</button></Field>
  <Field label={t('sys.step2')} help={t('sys.step2Help')} na={serverOnly}><button class="btn primary" disabled={!!serverOnly} onclick={() => review('HTTPS for WebFig', ['/certificate/import …', '/ip/service/set www-ssl certificate=tik-webfig-… disabled=no', '/ip/service/set www disabled=yes'], { kind: 'webfig-https' })}>{t('sys.step2Btn')}</button></Field>
</Section>

<Section title="SNMP" desc={t('sys.snmpDesc')} ros="/snmp/print">
  <Field label="SNMP"><Toggle bind:checked={mon.snmp} label="SNMP" /></Field>
  <Field label={t('sys.contact')}><input type="text" bind:value={mon.contact} aria-label="SNMP {t('sys.contact')}" /></Field>
  <Field label={t('sys.location')}><input type="text" bind:value={mon.location} aria-label="SNMP {t('sys.location')}" /></Field>
  {#if snmpDirty}<div class="r"><button class="btn" onclick={() => Object.assign(mon, snmpInit)}>{t('common.cancel')}</button> <button class="btn primary" onclick={snmpReview}>{t('common.reviewApply')}</button></div>{/if}
</Section>

<Section title={t('sys.logging')} ros="/system/logging/print; /ip/traffic-flow/print">
  {#if ourSyslog}
    <Field label={t('sys.syslog')} help={t('sys.syslogOurs')}><button class="btn" onclick={() => review('Stop remote syslog', ['/system/logging/remove [find action=tikremote]', '/system/logging/action/remove [find name=tikremote]'], { kind: 'remove-remote-syslog' })}>{t('common.remove')}</button></Field>
  {:else}
    <Field label={t('sys.syslog')} help={t('sys.syslogHelp')}><input type="text" bind:value={mon.syslog} placeholder="192.0.2.50:514" aria-label={t('sys.syslogServer')} /></Field>
    <Field label={t('sys.topics')} help={t('common.commaSeparated')}><input type="text" bind:value={mon.topics} aria-label="Syslog {t('sys.topics')}" /></Field>
    <div class="r"><button class="btn primary" disabled={!mon.syslog} title={mon.syslog ? '' : t('sys.syslogFirst')} onclick={syslogReview}>{t('common.reviewApply')}</button></div>
  {/if}
  {#if isBackend && session.me?.role === 'admin'}<AdminLogSiem />{/if}
  <Field label="NetFlow / IPFIX" help={flow.enabled ? t('sys.flowOn') : t('sys.flowHelp')}><input type="text" bind:value={mon.flow} placeholder="192.0.2.60:2055" aria-label={t('sys.flowCollector')} /><select bind:value={mon.flowVersion} aria-label={t('sys.flowVersion')}><option value="9">v9</option><option value="ipfix">IPFIX</option><option value="5">v5</option></select></Field>
  <div class="r">{#if flow.enabled}<button class="btn" onclick={() => review('Disable traffic-flow', ['/ip/traffic-flow/set enabled=no'], { kind: 'set-traffic-flow', enabled: false })}>{t('common.turnOff')}</button> {/if}<button class="btn primary" disabled={!mon.flow.trim()} title={mon.flow.trim() ? '' : t('sys.flowFirst')} onclick={flowReview}>{t('common.reviewApply')}</button></div>
</Section>

{#if isBackend}
<Section title={t('sys.trust')} desc={t('sys.trustDesc')}>
  <TrustCa />
</Section>
{/if}

<Section title={t('sys.ident')} desc={t('sys.identDesc')}>
  <Field label={t('sys.identOn')} help={t('sys.identOnHelp')} na={isBackend && !isAdmin ? t('sys.onlyAdmin') : undefined}>
    <Toggle bind:checked={() => disc.ident, (v) => setIdent({ ident: v })} disabled={isBackend && !isAdmin} label={t('sys.identOn')} /></Field>
  <Field label={t('sys.identAsk')} help={t('sys.identAskHelp')} na={serverOnly ?? (disc.ident ? undefined : t('sys.identNeeds'))}>
    <Toggle bind:checked={() => disc.auto, (v) => setIdent({ auto: v })} disabled={!!serverOnly || !disc.ident} label={t('sys.identAskShort')} /></Field>
  <Field label={t('sys.identDhcp')} help={t('sys.identDhcpHelp')} na={serverOnly ?? (disc.ident ? undefined : t('sys.identNeeds'))}>
    <Toggle bind:checked={() => disc.dhcp, (v) => setIdent({ dhcp: v })} disabled={!!serverOnly || !disc.ident} label={t('sys.identDhcpShort')} /></Field>
  {#if isBackend && disc.ident && disc.dhcp}
    <div class="small" class:muted={disc.listening} class:err={!disc.listening && disc.dhcpError} role="status">{disc.listening ? t('sys.identListening', { n: disc.fingerprints.length }) : disc.dhcpError ? t('sys.identNotListening', { error: disc.dhcpError }) : t('sys.starting')}</div>
  {/if}
  <Field label={t('sys.forget')} help={t('sys.forgetHelp')} na={serverOnly}>
    <button class="btn" disabled={!!serverOnly} onclick={forgetAll}>{t('sys.forgetAll')}</button></Field>
  {#if forgetMsg}<div class="small" role="status">{forgetMsg}</div>{/if}
  {#if idMsg}<div class="err small" role="alert">{idMsg}</div>{/if}
</Section>

<Section title={t('sys.retention')} desc={t('sys.retentionDesc')}>
  <Field label={t('sys.keepFor')} help={isBackend ? (isAdmin ? t('sys.keepForHelp') : t('sys.onlyAdmin')) : t('sys.needServer')}>
    <select bind:value={keep.days} disabled={!isAdmin} aria-label={t('sys.keepForAria')}>{#each [1, 7, 30, 90] as d}<option value={d}>{d === 1 ? t('sys.oneDay') : t('sys.days', { n: d })}</option>{/each}</select>
    <button class="btn" disabled={!isAdmin || +keep.days === keep.saved} onclick={saveRetention}>{t('common.save')}</button></Field>
  {#if keep.msg}<div class="muted small" role="status">{keep.msg}</div>{/if}
</Section>

<Section title={t('sys.debug')} desc={t('sys.debugDesc')}>
  <div class="add">
    <select bind:value={diag.tool} aria-label={t('sys.tool')}><option value="ping">Ping</option><option value="traceroute">Traceroute</option><option value="dns">{t('sys.dnsLookup')}</option></select>
    <input type="text" bind:value={diag.host} aria-label={t('sys.host')} />
    {#if diag.tool === 'ping'}<select bind:value={diag.count} aria-label={t('sys.count')}>{#each [1, 4, 10] as n}<option value={n}>{n}×</option>{/each}</select>{/if}
    <button class="btn" disabled={busy || !diag.host} onclick={runDiag}>{busy ? t('common.running') : t('common.run')}</button>
  </div>
  {#if diagErr}<div class="err small" role="alert">{diagErr}</div>{/if}
  {#if out}
    <div class="mono muted small cmd">{out.command}</div>
    {#if out.rows.length}
      <div class="scroll"><table><thead><tr>{#each cols as c}<th>{c}</th>{/each}</tr></thead>
        <tbody>{#each out.rows as row}<tr class="nohover">{#each cols as c}<td class="mono small">{row[c] ?? ''}</td>{/each}</tr>{/each}</tbody></table></div>
    {:else}<div class="muted small">{t('common.noResults')}</div>{/if}
    {#if out.note}<div class="muted small">{out.note}</div>{/if}
  {/if}
</Section>

<Section title={t('sys.language')} desc={t('sys.languageDesc')}>
  <Field label={t('sys.language')}>
    <select value={lang.code} onchange={(e) => { const v = e.currentTarget.value; if (isLang(v)) setLang(v) }} aria-label={t('sys.language')}>
      {#each Object.entries(LANGS) as [code, l] (code)}<option value={code} lang={code}>{l.label}</option>{/each}
    </select></Field>
</Section>

<Section title={t('sys.appearance')} desc={t('sys.appearanceDesc')}>
  <Field label={t('sys.look')} help={t('sys.lookHelp')}><div class="opts" role="radiogroup" aria-label={t('sys.look')}>
    {#each Object.entries(looks) as [id, l]}{@const c = palettes[l.palette][l.mode]}
      <label class="opt" class:on={!prefs.auto && prefs.theme === l.mode && prefs.palette === l.palette && prefs.design === l.design} title={l.desc}><input type="radio" name="look" value={id} onchange={() => Object.assign(prefs, { auto: false, theme: l.mode, palette: l.palette, design: l.design, tweaks: {} })} />
        <span class="sw" style:background={c.bg} style:border-color={c.line} style:border-radius={designs[l.design].radiusSm} aria-hidden="true"><i style:background={c.panel}></i><i style:background={c.accentBg}></i><i style:background={c.text}></i></span>{l.label}</label>
    {/each}
  </div></Field>
  <Field label={t('sys.mode')}><div class="opts" role="radiogroup" aria-label={t('sys.mode')}>
    {#each [['auto', t('sys.modeAuto')], ['dark', t('sys.modeDark')], ['light', t('sys.modeLight')]] as const as [v, l]}{@const on = v === 'auto' ? prefs.auto : !prefs.auto && prefs.theme === v}
      <label class="opt" class:on><input type="radio" name="mode" value={v} checked={on} onchange={() => { prefs.auto = v === 'auto'; if (v !== 'auto') prefs.theme = v }} />{l}</label>{/each}
  </div></Field>
  <Field label={t('sys.colours')} help={t('sys.coloursHelp')}><div class="opts" role="radiogroup" aria-label={t('sys.colours')}>
    {#each Object.entries(palettes) as [id, p]}{@const c = p[prefs.theme]}
      <label class="opt" class:on={prefs.palette === id}><input type="radio" name="palette" value={id} bind:group={prefs.palette} />
        <span class="sw" style:background={c.bg} style:border-color={c.line} aria-hidden="true"><i style:background={c.panel}></i><i style:background={c.accentBg}></i><i style:background={c.text}></i></span>{p.label}</label>
    {/each}
  </div></Field>
  <Field label={t('sys.design')} help={t('sys.designHelp')}><div class="opts" role="radiogroup" aria-label={t('sys.design')}>
    {#each Object.entries(designs) as [id, d]}
      <label class="opt" class:on={prefs.design === id}><input type="radio" name="design" value={id} bind:group={prefs.design} />
        <span class="shape" style:border-radius={d.radiusSm} style:border-width={d.cardBorder} style:box-shadow={d.cardShadow} aria-hidden="true"></span>{d.label}</label>
    {/each}
  </div></Field>
  <Field label={t('sys.fineTune')} help={t('sys.fineTuneHelp')}><div class="tweaks">
    {#each Object.entries(tweaks) as [k, tw]}
      <label class="tw"><span class="small muted">{tw.label}</span>
        <select value={prefs.tweaks[k as keyof Tweaks] ?? ''} onchange={(e) => { const v = e.currentTarget.value; const n: Tweaks = { ...prefs.tweaks }; if (v) n[k as keyof Tweaks] = v; else delete n[k as keyof Tweaks]; prefs.tweaks = n }} aria-label={tw.label}>
          <option value="">{t('sys.designDefault')}</option>
          {#each Object.entries(tw.options) as [id, o]}<option value={id}>{o.label}</option>{/each}
        </select></label>
    {/each}
    {#if Object.keys(prefs.tweaks).length}<button class="btn small" type="button" onclick={() => (prefs.tweaks = {})}>{t('common.reset')}</button>{/if}
  </div></Field>
  <div class="preview" role="group" aria-label={t('sys.preview')}>
    <div class="card"><div class="row between"><b>{t('sys.preview')}</b><span class="pill ok"><span class="dot ok"></span>{t('sys.previewOnline')}</span></div>
      <p class="muted small">{t('sys.previewText')} <a href="#/settings/system">{t('sys.previewLink')}</a> {t('sys.previewStatus')} <span class="pill warn">{t('sys.previewWarning')}</span> <span class="pill bad">{t('sys.previewOffline')}</span></p>
      <div class="row"><button class="btn primary" type="button">{t('sys.previewPrimary')}</button><button class="btn" type="button"><Icon name="edit" size={14} />{t('sys.previewButton')}</button><Toggle checked label={t('sys.previewSwitch')} /></div>
    </div>
  </div>
</Section>

<Section title={t('sys.safeApply')} desc={t('sys.safeApplyDesc')}>
  <Field label={t('sys.revertAfter')} help={t('sys.revertAfterHelp')}><select bind:value={safe.minutes} disabled={isBackend}>{#each [2, 5, 10] as n}<option value={n}>{t('sys.minutes', { n })}</option>{/each}</select></Field>
</Section>

<Section title={t('sys.about')} desc={t('sys.aboutDesc')}>
  <!-- the legal notice is English only on purpose (lib/legal.ts) -->
  <p class="muted small about" lang="en">{NOTICE}</p>
  <p class="small about">tikontrol {VERSION}{#if card} · <button class="link" onclick={() => (whatsNew.open = card)}>{t('sys.whatsNew')}</button>{/if}{#if pastCards.length} · {t('sys.earlier')}{#each pastCards as r (r.version)} <button class="link" onclick={() => (whatsNew.open = r)} aria-label={t('sys.whatsNewIn', { version: r.version })}>{r.version}</button>{/each}{/if}</p>
</Section>

<style>
  .tweaks { display: flex; flex-wrap: wrap; gap: 10px; align-items: flex-end; }
  .tw { display: flex; flex-direction: column; gap: 3px; }
  .svc { display: grid; grid-template-columns: repeat(auto-fill, minmax(190px, 1fr)); gap: 6px 14px; }
  .svc .row { gap: 8px; }
  .bad span:nth-child(2) { color: var(--bad); }
  .add { display: flex; gap: 6px; flex-wrap: wrap; }
  .r { text-align: right; margin-top: 10px; }
  .small { font-size: 12px; }
  .opts { display: flex; flex-wrap: wrap; gap: 6px; justify-content: flex-end; }
  .opt { display: inline-flex; align-items: center; gap: 7px; padding: 5px 10px; border: 1px solid var(--line); border-radius: var(--radius-sm); background: var(--panel2); cursor: pointer; font-weight: 550; }
  .opt.on { border-color: var(--accent); }
  .opt input { margin: 0; accent-color: var(--accent-bg); }
  .sw { display: inline-flex; gap: 2px; padding: 2px; border: 1px solid; border-radius: 4px; }
  .sw i { width: 9px; height: 12px; border-radius: 2px; }
  .shape { width: 18px; height: 14px; background: var(--line); border: 0 solid var(--muted); }
  .preview { margin-top: 12px; padding: var(--pad); background: var(--bg); border-radius: var(--radius); }
  .preview p { margin: 8px 0 10px; }
  @media (max-width: 700px) { .opts { justify-content: flex-start; } }
  .err { color: var(--bad); margin-top: 8px; }
  .cmd { margin: 10px 0 4px; }
  .scroll { overflow-x: auto; }
  .about { margin: 0; max-width: 70ch; line-height: 1.5; }
  .about + .about { margin-top: 8px; }
  .link { border: 0; background: none; padding: 0; font: inherit; color: var(--accent); cursor: pointer; }
  .link:hover { text-decoration: underline; }
  .warnbox { display: flex; gap: 8px; align-items: flex-start; padding: 8px 10px; border-radius: 8px; background: color-mix(in srgb, var(--warn) 14%, transparent); color: var(--warn); margin: 8px 0; }
  .ack { display: inline-flex; gap: 6px; align-items: center; }
  .bad { color: var(--bad); }
  .matrix th, .matrix td { vertical-align: top; text-align: left; }
  .matrix .item { font-weight: 550; max-width: 280px; overflow-wrap: anywhere; }
  .matrix .grp th { padding-top: 12px; font-size: 11.5px; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); }
  .matrix td .btn { margin-top: 4px; }
</style>
