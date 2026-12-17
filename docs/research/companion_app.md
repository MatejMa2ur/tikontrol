# Companion app for phones and computers

Status: the desktop app is built (`src/companion`, see [../COMPANION.md](../COMPANION.md), 2026-12-17, Rust + egui
rather than Tauri to stay small). Phones stay on the PWA plus the WireGuard app. Original status: proposal, not built. Written 2026-12-16 after the owner asked for "a local application for all devices" to
make reaching the network simpler, like UniFi's companion apps.

## What UniFi has, and what "UniFi Remote" is

- **Teleport, WiFiman and Identity Endpoint** are UniFi's "get in from anywhere" apps. One tap turns on a VPN to the
  console, or WiFiman shows the current access point, signal and a speed test. Identity Endpoint also pushes Wi-Fi and
  VPN profiles to managed devices.
- **UniFi Remote** (announced 2026-12-15) is *not* a VPN. It is remote desktop: screen sharing through the UniFi
  Endpoint app, Mac/PC control from Site Manager (Early Access) and a US$199 PoE hardware KVM, all relayed through
  Ubiquiti's cloud. RouterOS has nothing to back it, and a cloud relay goes against tikontrol's "no outbound calls by
  default" rule. Not planned.

## What tikontrol already has

| Need | Today |
|---|---|
| VPN from a phone or laptop | Settings → VPN → **Connect a device**: keys made in the browser, address, routes, port and endpoint read from the router (`lib/wgpeer.ts`), QR code and a `.conf` download for the official WireGuard app (iOS, Android, Windows, macOS, Linux). The private key is never stored. |
| VPN when the router has no public address (CGNAT) | Back To Home, MikroTik's own relay, set up in the MikroTik app; tikontrol detects a private WAN and points to it. |
| The app itself on every device | tikontrol is an installable web app (manifest, no service worker), so it gets its own window and icon on phones and computers. |
| Join Wi-Fi | Wi-Fi QR code (password typed in the browser, never stored). |

So the "small local application" is, for now, **the official WireGuard app plus the installed tikontrol web app**.
Both are free, audited and already on every platform. That is simpler and safer than shipping our own VPN client.

## A native companion app: when it would pay off

Worth building only if we want things a browser can't do:

1. **One-tap import** without a QR code or file: needs a native app with the WireGuard library (wireguard-apple,
   wireguard-android, wireguard-windows/wireguard-go: MIT or Apache-2.0, so licence-compatible).
2. **Find the router on the LAN** (MNDP on UDP 5678, mDNS `tikontrol.lan`): browsers can't listen for UDP broadcasts.
3. **Wi-Fi details of the device itself** (SSID, BSSID, band, signal, link rate) for a WiFiman-style view: native APIs
   only, and iOS limits them heavily.
4. **Invite links** that open the app and import a one-time profile that expires (Teleport-style).

### Shape, if built

- **One codebase:** Tauri 2 (Rust, already our server language) for Windows, macOS, Linux, iOS and Android, reusing
  the Svelte UI. The VPN part needs a small platform module on each OS: NetworkExtension on iOS and macOS, VpnService
  on Android, wireguard-nt on Windows, kernel WireGuard or wireguard-go on Linux.
- **Pairing:** the app trusts one tikontrol server by its certificate fingerprint, shown in Settings and scanned once
  as a QR code. It never takes a router credential.
- **Invites:** the server makes a one-time token (stored as a hash, expires in 24 h, one device). The app sends its
  own public key, the server adds the peer through Safe apply after an admin confirms, and the private key never
  leaves the device. This is safer than today's flow, where the browser sees the key once.
- **Security:** code signing on every OS, no telemetry, no analytics, no cloud relay, no auto-update unless the user
  opts in, store-review privacy labels showing no data collected, and an independent review before release.

### Cost and risks

- **Effort:** large. It means 5 platforms, VPN entitlements (Apple's NetworkExtension needs a paid developer account
  and review) and store listings.
- **Legal:** app store accounts and their developer agreements; no MikroTik or Ubiquiti names in the app's name or
  icon (see the README "Trademarks" section).
- **Maintenance:** every OS release can break VPN modules. The official WireGuard apps already carry that burden.

## Recommendation

Keep the browser flow plus the official WireGuard app now (done). Build the native app only after the expiring
invites are in the server (tracked in FEATURES.md, Gaps from the December 2026 audit: VPN invites, companion app),
and start with Android and desktop, where VPN APIs need no store entitlement.
