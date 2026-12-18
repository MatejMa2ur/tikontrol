<script lang="ts">
  // Wi-Fi and VPN provisioning profiles for one device (lib/profiles.ts), made in this browser from what the user types
  // and, in "Connect a device", the WireGuard profile already in the window. Nothing is stored or sent.
  import qrcode from 'qrcode-generator'
  import { deviceBundle, fileSafe, mobileconfig, noPassword, wifiProblem, wifiUri, windowsProfile, zip, type WifiNet } from '../profiles'
  import Field from './Field.svelte'
  import Qr from './Qr.svelte'
  import Icon from '../Icon.svelte'

  type Net = { name: string; security: string; hidden?: boolean }
  let { device, ssids, ssid = '', wg, showQr = false }: { device: string; ssids: Net[]; ssid?: string; wg?: { name: string; conf: string; file: string }; showQr?: boolean } = $props()

  let pick = $derived(ssid) // starts on the SSID it was opened for; the select overrides it
  let password = $state('')
  let apple = $state<'ios' | 'macos'>('ios')
  let err = $state('')
  const net = $derived(ssids.find((s) => s.name === pick))
  const wifi = $derived<WifiNet | undefined>(net ? { ssid: net.name, security: net.security, hidden: net.hidden, password } : undefined)
  const problem = $derived(wifi ? wifiProblem(wifi) : undefined)
  // the Apple profile can leave the password out: iOS asks for it while installing
  const appleProblem = $derived(wifi ? wifiProblem(wifi, false) : undefined)
  const uri = $derived(wifi && !problem ? wifiUri(wifi) : '')
  const wgOf = $derived(wg ? { ...wg, platform: apple } : undefined)

  function save(name: string, body: BlobPart, type: string) {
    const a = document.createElement('a')
    a.href = URL.createObjectURL(new Blob([body], { type }))
    a.download = name
    a.click()
    setTimeout(() => URL.revokeObjectURL(a.href), 30_000) // slow mobile browsers read the blob late
  }
  function run(f: () => void) { err = ''; try { f() } catch (e) { err = (e as Error).message } }
  const base = () => fileSafe(device, 'device')
  const svg = (text: string) => { const q = qrcode(0, 'M'); q.addData(text); q.make(); return q.createSvgTag({ cellSize: 6, margin: 4 }) }
</script>

<div class="profiles">
  {#if ssid && !ssids.some((s) => s.name === ssid)}<p class="muted small" role="note">{ssid} uses WPA-Enterprise (each person joins with their own login), or the router didn't report its security, so tikontrol makes no profile or QR code for it.</p>{/if}
  {#if ssids.length}
    <Field label="Wi-Fi network" help={wg ? 'Optional: add a Wi-Fi network to the same download' : undefined}>
      <select bind:value={pick} aria-label="Wi-Fi network for the profiles">
        {#if wg}<option value="">None</option>{/if}
        {#each ssids as s (s.name)}<option value={s.name}>{s.name}</option>{/each}
      </select></Field>
    {#if net && !noPassword(net.security)}
      <Field label="Wi-Fi password" help="tikontrol never reads Wi-Fi passwords from the router. Type it; it stays in this browser and is not saved."><input type="password" bind:value={password} autocomplete="new-password" aria-label="Wi-Fi password for {net.name}" /></Field>
    {/if}
  {/if}
  {#if showQr && net}
    <div class="qrbox">{#if uri}<Qr text={uri} label="Wi-Fi QR code for {net.name}" />{:else}<span class="muted small">Type the password to show the code</span>{/if}<span class="muted small">Point a phone camera at it (Android: Wi-Fi settings → QR code icon)</span></div>
  {/if}
  {#if wg}
    <Field label="Apple device" help="The VPN in the Apple profile is run by the WireGuard app"><select bind:value={apple} aria-label="Apple device type"><option value="ios">iPhone or iPad</option><option value="macos">Mac</option></select></Field>
  {/if}
  <div class="row btns">
    <button class="btn small" disabled={!!appleProblem || (!wifi && !wg)} onclick={() => run(() => save(`${base()}.mobileconfig`, mobileconfig({ device, wifi, wg: wgOf }), 'application/x-apple-aspen-config'))}><Icon name="download" size={13} /> Apple (.mobileconfig)</button>
    {#if wifi}<button class="btn small" disabled={!!problem} onclick={() => run(() => save(`${base()}-windows-wifi.xml`, windowsProfile(wifi!), 'application/xml'))}><Icon name="download" size={13} /> Windows Wi-Fi (.xml)</button>{/if}
    <button class="btn small" disabled={!!appleProblem || (!wifi && !wg)} onclick={() => run(() => save(`${base()}-profiles.zip`, zip(deviceBundle({ device, wifi, wg: wgOf, qrSvg: uri ? svg(uri) : undefined })) as Uint8Array<ArrayBuffer>, 'application/zip'))}><Icon name="download" size={13} /> All files (.zip)</button>
  </div>
  <div aria-live="polite">
    {#if err}<p class="err small">{err}</p>{:else if wifi && password && problem}<p class="muted small">{problem}.</p>{/if}
  </div>
  <p class="muted small">The .zip holds the Apple profile{wifi ? ', a Windows Wi-Fi profile (netsh wlan add profile filename=…), the Android Wi-Fi QR code' : ''}{wg ? ', the WireGuard .conf' : ''} and a short README. The Apple profile is <b>unsigned</b>: iOS and macOS show it as “Unsigned” or “Not Verified” when you install it. That is expected.{wg ? ' iOS and macOS have no built-in WireGuard, so install the WireGuard app before the profile.' : ''} The files hold {wg ? 'a private key and ' : ''}passwords: delete them once the device is set up.</p>
</div>

<style>
  .profiles { display: grid; gap: 8px; width: 100%; text-align: left; }
  .btns { flex-wrap: wrap; gap: 6px; }
  .qrbox { display: grid; justify-items: center; gap: 8px; margin-top: 4px; text-align: center; }
  .err { color: var(--bad); margin: 0; }
  p { margin: 0; }
</style>
