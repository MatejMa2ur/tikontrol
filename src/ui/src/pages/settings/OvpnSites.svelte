<script lang="ts">
  // OpenVPN site-to-site (server: intents/vpn.rs ovpn-client-certificate, ovpn-site, ovpn-client). Certificates are
  // made and signed on the router; the client's key leaves it only in the bundle, encrypted with a passphrase
  // generated here (20 characters, or one typed, at least 20), sent once and never stored. After the download the
  // page offers to remove the exported key file from the router (remove-ovpn-site-key).
  import { raw, isBackend } from '../../lib/data'
  import { review } from '../../lib/apply.svelte'
  import { api } from '../../lib/backend'
  import { CA_CERT } from '../../lib/ovpn'
  import Icon from '../../lib/Icon.svelte'
  import Section from '../../lib/ui/Section.svelte'
  import Field from '../../lib/ui/Field.svelte'

  const SITE = /^[A-Za-z0-9][A-Za-z0-9-]{0,23}$/
  const SECRET = /^[\x21-\x7e]{12,64}$/
  const PASSPHRASE = /^[\x21-\x7e]{20,64}$/
  const certs: any[] = raw.certificates ?? []
  const hasCa = certs.some((c) => c.name === CA_CERT)
  const sites: any[] = (raw.pppSecrets ?? []).filter((s: any) => String(s.comment ?? '').startsWith('tik:ovpn-site:'))
  const siteCerts: string[] = certs.map((c) => String(c.name ?? '')).filter((n) => n.startsWith('tik-ovpn-site-'))
  const clients: any[] = (raw.interfaces ?? []).filter((i: any) => i.type === 'ovpn-out' && String(i.comment ?? '').startsWith('tik:ovpnc:'))
  const nets = (s: string) => s.split(',').map((x) => x.trim()).filter(Boolean)
  const random = (n = 20) => { const abc = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'; return Array.from(crypto.getRandomValues(new Uint32Array(n)), (x) => abc[x % abc.length]).join('') }

  let srv = $state({ name: '', passphrase: random(), password: '', local: '10.254.0.1', remote: '10.254.0.2', subnets: '', show: false })
  const srvErr = $derived(!srv.name ? '' : !SITE.test(srv.name) ? 'Site name: 1-24 letters, digits and -.' : srv.passphrase && !PASSPHRASE.test(srv.passphrase) ? 'Passphrase: 20-64 characters, no spaces (or Generate).' : srv.password && !SECRET.test(srv.password) ? 'Password: 12-64 characters, no spaces.' : '')
  function serverReview() {
    const cert = { kind: 'ovpn-client-certificate', name: srv.name, passphrase: srv.passphrase }
    const site = { kind: 'ovpn-site', name: srv.name, password: srv.password, local_address: srv.local, remote_address: srv.remote, remote_subnets: nets(srv.subnets) }
    review(`OpenVPN site ${srv.name}`, [
      `/certificate/add name=tik-ovpn-site-${srv.name} common-name=${srv.name} key-usage=digital-signature,key-encipherment,tls-client`,
      `/certificate/sign [find name="tik-ovpn-site-${srv.name}"] ca=${CA_CERT}`,
      `/certificate/export-certificate [find name="tik-ovpn-site-${srv.name}"] type=pem export-passphrase="********" file-name=cert_export_tik-ovpn-site-${srv.name}`,
      `/ppp/secret/add name=${srv.name} password="********" service=ovpn local-address=${srv.local} remote-address=${srv.remote} routes=… comment=tik:ovpn-site:${srv.name}`,
    ], { kind: 'batch', title: `OpenVPN site ${srv.name}`, intents: [cert, site] })
    // the passphrase stays on screen to be passed on; the login password is cleared
    srv.password = ''
    srv.show = false
  }
  let dl = $state({ busy: false, err: '', done: '' })
  async function bundle(name: string) {
    dl = { busy: true, err: '', done: '' }
    try {
      const pem = await api<string>(`/tools/ovpn-bundle?name=${encodeURIComponent(name)}`)
      const a = document.createElement('a')
      a.href = URL.createObjectURL(new Blob([typeof pem === 'string' ? pem : ''], { type: 'application/x-pem-file' }))
      a.download = `tik-ovpn-site-${name}.pem`
      a.click()
      setTimeout(() => URL.revokeObjectURL(a.href), 10_000)
      dl = { busy: false, err: '', done: name }
    } catch (e) { dl = { busy: false, err: (e as Error).message, done: '' } }
  }
  // the downloaded key file isn't needed on the router any more; the key itself stays in /certificate
  function removeKey(name: string) {
    review(`Remove the exported key of site ${name}`, [`/file/remove [find name="cert_export_tik-ovpn-site-${name}.key"]`], { kind: 'remove-ovpn-site-key', name })
    dl.done = ''
  }

  let cli = $state({ name: 'ovpn-hq', host: '', port: 1194, user: '', password: '', cert: siteCerts[0] ?? '', subnets: '' })
  const cliErr = $derived(!cli.name ? '' : !/^[A-Za-z0-9_.-]{1,40}$/.test(cli.name) ? 'Interface name: letters, digits, - _ .' : cli.password && !SECRET.test(cli.password) ? 'Password: 12-64 characters, no spaces.' : '')
  function clientReview() {
    review(`OpenVPN client ${cli.name}`, [
      `/interface/ovpn-client/add name=${cli.name} connect-to=${cli.host} port=${cli.port} user=${cli.user} password="********" certificate=${cli.cert} verify-server-certificate=yes comment=tik:ovpnc:${cli.name}`,
      ...nets(cli.subnets).map((s) => `/ip/route/add dst-address=${s} gateway=${cli.name} comment=tik:ovpnc:${cli.name}`),
    ], { kind: 'ovpn-client', name: cli.name, connect_to: cli.host.trim(), port: +cli.port, user: cli.user.trim(), password: cli.password, certificate: cli.cert, remote_subnets: nets(cli.subnets) })
    cli.password = ''
  }
</script>

<Section title="OpenVPN site-to-site" desc="Join another router's network over OpenVPN with certificates. On this router (the server): a certificate and a login for the other site. On the other router: import the bundle, then add the client." ros="/ppp/secret/print proplist=name,service,remote-address,comment; /certificate/print proplist=name,common-name,invalid-after; /interface/ovpn-client/print proplist=name,connect-to,port,user,certificate,running,comment">
  {#if sites.length || clients.length}
    <table><thead><tr><th>Site</th><th>Role</th><th>Tunnel</th><th><span class="sr">Bundle</span></th></tr></thead>
      <tbody>
        {#each sites as s}<tr class="nohover"><td><b>{s.name}</b></td><td>Other site logs in here</td><td class="mono small">{s['remote-address'] ?? '—'}</td>
          <td class="r">{#if siteCerts.includes(`tik-ovpn-site-${s.name}`)}<button class="btn small" disabled={!isBackend || dl.busy} onclick={() => bundle(s.name)} aria-label="Download the bundle for {s.name}"><Icon name="download" size={13} /> Bundle</button>{/if}</td></tr>{/each}
        {#each clients as c}<tr class="nohover"><td><b>{c.name}</b></td><td>This router connects out</td><td><span class="pill" class:ok={c.running}>{c.running ? 'Connected' : 'Not connected'}</span></td><td></td></tr>{/each}
      </tbody></table>
    <div aria-live="polite">{#if dl.err}<p class="muted small" role="alert">{dl.err}</p>{/if}
      {#if dl.done}<p class="note small" role="status">Bundle for {dl.done} downloaded. Its key file (encrypted) is still in the router's files: remove it now that you have the bundle. The key also stays in /certificate with tik-ovpn-site-{dl.done}; remove that certificate in RouterOS once the site is gone.
        <button class="btn small" onclick={() => removeKey(dl.done)}>Remove the key file</button></p>{/if}</div>
  {/if}
  <h4 class="small">This router is the server: add a site</h4>
  {#if !hasCa}
    <p class="note small" role="note">This needs tikontrol's certificate authority ({CA_CERT}): create the OpenVPN certificates above first.</p>
  {:else}
    <Field label="Site name" help="Letters, digits and -; also its login"><input type="text" bind:value={srv.name} maxlength="24" aria-label="Site name" /></Field>
    <Field label="Bundle passphrase" help="Generated (20 characters); a typed one needs at least 20. Encrypts the site's private key in the bundle. Give it to whoever sets up the other router; tikontrol doesn't keep it.">
      <input type="text" class="mono" autocomplete="off" spellcheck="false" bind:value={srv.passphrase} aria-label="Bundle passphrase" />
      <button class="btn small" onclick={() => (srv.passphrase = random())}>Generate</button></Field>
    <Field label="Login password" help="12-64 characters; the other router's client uses it">
      <input type={srv.show ? 'text' : 'password'} class="mono" bind:value={srv.password} autocomplete="new-password" aria-label="Site login password" />
      <button class="btn small" onclick={() => { srv.password = random(); srv.show = true }}>Generate</button>
      <button class="btn small" onclick={() => (srv.show = !srv.show)} aria-pressed={srv.show}>{srv.show ? 'Hide' : 'Show'}</button></Field>
    <Field label="Tunnel addresses" help="This side, then the other side"><input type="text" bind:value={srv.local} aria-label="Tunnel address on this router" style="width:130px" /> <input type="text" bind:value={srv.remote} aria-label="Tunnel address of the other site" style="width:130px" /></Field>
    <Field label="Subnets at the other site" help="Comma separated, e.g. 10.0.1.0/24"><input type="text" bind:value={srv.subnets} aria-label="Subnets at the other site" /></Field>
    <div aria-live="polite">{#if srvErr}<p class="muted small" role="alert">{srvErr}</p>{/if}</div>
    <div class="r"><button class="btn primary" disabled={!srv.name || !srv.passphrase || !srv.password || !srv.subnets || !!srvErr} onclick={serverReview}>Review & apply</button></div>
  {/if}
  <h4 class="small">This router is the other site: connect to the server</h4>
  <ol class="small steps">
    <li>On the server's tikontrol, download the site's bundle (a .pem file with the CA, the site certificate and its encrypted key).</li>
    <li>Upload it to this router (WinBox or WebFig: Files) and import it: <span class="mono">/certificate/import file-name=tik-ovpn-site-NAME.pem passphrase=…</span> with the bundle passphrase. Check that the site certificate shows a private key (K flag).</li>
    <li>Then add the client here.</li>
  </ol>
  <Field label="Interface name"><input type="text" bind:value={cli.name} aria-label="OpenVPN client interface name" /></Field>
  <Field label="Server" help="The server router's DDNS name or public address"><input type="text" bind:value={cli.host} placeholder="vpn.example.net" aria-label="OpenVPN server address" /> <input type="number" bind:value={cli.port} aria-label="OpenVPN server port" style="width:90px" /></Field>
  <Field label="Login"><input type="text" bind:value={cli.user} autocomplete="off" aria-label="Site login name" /></Field>
  <Field label="Password"><input type="password" class="mono" bind:value={cli.password} autocomplete="new-password" aria-label="Site login password on the server" /></Field>
  <Field label="Certificate" help="The site certificate imported from the bundle">
    {#if siteCerts.length}<select bind:value={cli.cert} aria-label="Client certificate">{#each siteCerts as c}<option>{c}</option>{/each}</select>{:else}<input type="text" bind:value={cli.cert} placeholder="tik-ovpn-site-NAME" aria-label="Client certificate" />{/if}
  </Field>
  <Field label="Subnets at the server's side" help="Comma separated"><input type="text" bind:value={cli.subnets} aria-label="Subnets at the server's side" /></Field>
  <div aria-live="polite">{#if cliErr}<p class="muted small" role="alert">{cliErr}</p>{/if}</div>
  <div class="r"><button class="btn primary" disabled={!cli.name || !cli.host || !cli.user || !cli.password || !cli.cert || !cli.subnets || !!cliErr} onclick={clientReview}>Review & apply</button></div>
</Section>

<style>
  .r { text-align: right; margin-top: 10px; }
  .small { font-size: 12px; }
  .note { border: 1px solid var(--line); border-radius: 8px; padding: 10px; line-height: 1.5; margin: 8px 0; }
  .steps { margin: 0 0 10px; padding-left: 18px; line-height: 1.6; }
  .sr { position: absolute; left: 0; top: 0; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
</style>
