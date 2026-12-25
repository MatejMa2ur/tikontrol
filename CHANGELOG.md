# Changelog

All notable changes to tikontrol are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/). Before 1.0.0, a minor version (0.x) may change
settings or behaviour; the notes say how. [docs/FEATURES.md](docs/FEATURES.md) tracks every feature and what is
still waiting for a test on real hardware.

## [Unreleased]

## [0.3.2] - 2026-12-25

- **Fixed: the router's own undo.** After a lost connection the router could not undo removing a WAN probe, weighted load
  balancing or a domain route, or turning off a VPN kill switch, because it refused one word in the undo job. A new SSH
  key also stayed, and a removed WAN probe could come back without its safety route.
- **Fixed: router services.** Turning a service such as SSH on or off failed while somebody was connected to it.
- **Fixed: Apply could stay grey for many minutes.** After the router missed one answer, tikontrol kept using the same
  connection. It is now replaced at once, one slow answer is asked for again, and a change you are reviewing no longer
  waits for tikontrol's regular reading of the router.
- **A change that times out** is no longer reported as undone. The router undoes it by itself, tikontrol says so, and
  new changes to that router wait until it has.
- **Easier to read:** better contrast for small labels, and the Topology page fits on phones.
- **Reviewing a change** shows that tikontrol is still reading the router, and says so when it takes long.
- **WiFi Doctor** no longer offers to turn off the old 1 to 11 Mbps rates while a connected device uses them, and points
  out a 5 GHz radio that is set narrower than 80 MHz.
- **Known gap:** the mDNS switch doesn't add the firewall rule that isolated networks need, so devices there may not be
  found. [The notes](docs/research/smart_tv_isolated_network.md) explain the rule to add by hand.

## [0.3.1] - 2026-12-20

- **Dashboard fits every screen:** the WiFi Technology card no longer cuts off its Clients column, and the Dashboard no longer
  scrolls sideways on phones.
- **Fixed: a wrong DHCP Guarding warning.** When tikontrol runs as a container on the router's bridge, it was mistaken for the
  router getting its own address there, and DHCP Guarding couldn't be turned on without a trusted port.
- **Ports:** the drawing keeps its size when you switch between Link and VLAN.

## [0.3.0] - 2026-12-20

### Highlights

- **WiFi Doctor and wireless uplink:** WiFi Doctor now flags WPS, and a second access point can connect to the router over Wi-Fi.
- **Setup profiles:** one download per device sets up Wi-Fi and the VPN on iPhone, Mac, Windows and Android.
- **Your language:** tikontrol speaks Slovak, Czech and German, starting with the main screens and Settings.
- **Guest login options:** guests can sign in through RADIUS or an external portal, on an HTTPS page with your logo and languages.
- **Adopted devices:** switches and access points join their site read-only, with one client list and topology.
- **Site Magic:** plans WireGuard tunnels between all your sites and sets them up one site at a time.

These changes are still waiting for a test on real hardware where [docs/HARDWARE_TESTS.md](docs/HARDWARE_TESTS.md) lists
them.

### Fixes and safer defaults

- **Port drawings always fit:** the router drawing on the Dashboard, drawers and pages scales to the space it has
  instead of scrolling sideways. On dense switches the ports in the list under the drawing are buttons too, so each
  port still has a full-size target.
- **Fixed: the server could freeze.** Reading the router at the same moment as a page request could make both wait for each
  other, and tikontrol stopped answering until a restart.
- **Fixed: the server could crash** when the router failed to answer the question about the internet connection. Only that
  part is now missing until the next read.
- **Fixed: one slow site held up the others,** and Stop did not work on an extra site while a tool ran.
- **Safer assistant proposals (MCP):** an assistant can no longer propose rules that allow traffic, removing rules or block
  lists, SSH keys, DNS and gateway changes for clients, sending traffic or logs elsewhere, or restoring old backups.
- **High-risk changes always keep their automatic revert:** they can no longer be combined with one that has no undo.
- **Router access rules:** "from everywhere" or "every port" written out in full is now refused for a block too.

### Changes

- **WiFi Doctor: WPS and hotspot networks.** WPS switched on is now a finding, with a "Turn WPS off" fix through Safe
  apply (`wifi-tuning` takes `wps`; turning WPS on is refused over MCP). On the wifi package, a missing `security.wps`
  is read as on (its default). An open SSID behind the hotspot login or made
  as a guest network is no longer flagged. The snapshot now reads `wps-mode` (legacy wireless) and `security.wps`
  (wifi package). Not yet checked on real hardware.
- **Wireless uplink to another access point** (Settings → WiFi): connect a second MikroTik AP over Wi-Fi instead of a
  cable. tikontrol adds a hidden uplink network to this router's LAN bridge (`wifi-mesh-uplink`, High risk, exact undo;
  web UI only: an assistant over MCP can't propose it) with a 24-character passphrase generated in the browser, and
  shows a RouterOS script to paste on the other AP, which joins as a station-bridge. tikontrol only changes the router
  it manages. Access points on the uplink are listed with their signal and rate. Removing it is one-shot (the
  passphrase is never read back) and web UI only too. The uplink is not offered as an ordinary SSID. Not yet checked on real hardware.
- **Wi-Fi and VPN profiles:** Settings → WiFi (QR & profiles, per SSID) and VPN → Connect a device offer one download
  per device: an Apple `.mobileconfig` with the Wi-Fi network and, from Connect a device, the WireGuard tunnel (run by
  the WireGuard app's own VPN provider, since iOS and macOS have no built-in WireGuard; install the app first), a
  Windows Wi-Fi profile (`netsh wlan add profile`), the Android Wi-Fi QR code and the WireGuard `.conf`, together in a
  `.zip`. Everything is made in the browser from the password typed there; the server stores nothing new. The Apple
  profile is unsigned, so iOS shows it as “Unsigned”. SSIDs and passwords are escaped, and control characters a
  profile can't hold are refused. WPA-Enterprise networks, and ones whose security the router doesn't report, get no profile. Not yet tested on a real iPhone, Android
  phone or Windows PC.
- **UI language:** English, Slovak, Czech and German, picked in Settings → System → Language and kept in this browser
  (`tik.lang`); without a choice, the browser's language is used when tikontrol has it. The page sets `<html lang>`.
  Translated so far: navigation, top bar, sign-in screen, the Safe apply dialog, common buttons, the Settings menu and
  Settings → System; other pages stay in English for now. The legal notice stays in English.
- **Guest login through RADIUS** (Hotspot › Guest portal › Guest login): the guest hotspot asks a RADIUS server
  (`hotspot-radius`, High risk), optionally with accounting. The shared secret goes to the router only: masked in
  every preview, never stored, read back or put in the revert job. Turning it off leaves the `/radius` entry.
- **External captive portal:** the guest login page redirects to an https portal on another site with the standard
  hotspot variables (MAC, IP and the login link, not the page the guest was opening), and its host goes into the walled
  garden by name and, for HTTPS, by address, which opens every site on a shared or CDN address too
  (`hotspot-external-portal`, High risk: guests and their MAC and IP addresses go to a third party). Both are refused
  over MCP, and hotspot operators can't apply them.
- **Branded page extras:** the text in up to five languages, a page to open after login, and a logo or background
  image (PNG, JPEG or WebP up to about 100 KB, checked by its magic bytes with the new
  `POST /api/v1/hotspot/portal-image`; you upload it to the router by hand, so the check is advisory only). Everything
  stays escaped and local. A page with an after-login redirect is refused over MCP.
- **HTTPS login page** (`hotspot-https`): with a certificate on the router and a DNS name, with a warning that guests
  see certificate errors unless the certificate is trusted for that name. Refused over MCP (the DNS name could be a real site's).
- **Fix:** the admin log forwarding rate limit belongs to each tikontrol instance instead of the whole process, so
  parallel tests no longer trip it (`siem::tests::api_is_admin_only_validated_and_off_by_default` was flaky).
- **Adopted devices:** a switch, AP or cap can be added to a site as an adopted device (Settings → Control plane →
  Routers, or "Adopt into this site" in the Devices setup guide). It gets its own read-only user and pinned
  certificate; tikontrol never stores a writer for it and Safe apply refuses it. Its clients join the site's client
  list (with the device and port they are on, named from the gateway's DHCP leases and ARP) and the topology draws it
  under the gateway port with its port drawing. `GET /api/v1/sites/adopted`; `POST /api/v1/sites` takes `parent`.
  Adopted devices are left out of the site selector, Supernets and Blueprints.
- **Site Magic** (VPN): plans a WireGuard full mesh or hub and spokes between your sites, with each site's LAN subnets
  routed to the others, and applies it site by site through each site's own Safe apply (`site-magic-key`,
  `site-magic`, `remove-site-magic`, all High risk, not over MCP). Keys are made on each router; overlapping subnets and
  sites without a public address or DDNS name are refused. `GET /api/v1/sites/magic`.
  Links keep their transfer network when sites come and go. The router refuses public subnets, routes outside their
  peer's subnets and anything that overlaps its own addresses, routes or DHCP pools.

## [0.2.0] - 2026-12-17

### Highlights

- **Routing and VPN:** NAT rules, a VPN kill switch, routes by domain, OpenVPN site-to-site, one-time VPN invite links and more DDNS providers.
- **Two internet connections:** use a second connection as a backup, or share traffic across both.
- **IoT network:** one step sets up an isolated network and Wi-Fi for smart devices; your phones still reach them.
- **Port map on every page:** drawings of many MikroTik models show each port's speed, VLAN and PoE where you need them.
- **Network security:** DHCP Guarding, AP lock, WPA-Enterprise and a watch for unknown access points.
- **Logs, alarms and admin:** traffic logging, a syslog forwarder, new alarms, finer roles, scheduled speed tests and off-router backups.

Every change that writes to the router goes through Safe apply and is still waiting for a test on real hardware where
[docs/HARDWARE_TESTS.md](docs/HARDWARE_TESTS.md) lists it.

### Changes

- **Release images only:** container images are built only for release tags, no longer for every commit on the main
  branch. Each release moves `:X.Y.Z`, `:X.Y`, `:stable` and `:latest` (which installs from before v0.2.0 follow), and
  the image carries its version (`org.opencontainers.image.version`, shown in RouterOS under the container's
  image-labels). tikontrol also logs `tikontrol X.Y.Z starting` as its first line.
- **Clean stop:** tikontrol saves its history and exits on SIGTERM or SIGINT instead of being killed by the container
  runtime (up to 5 minutes of history was lost on each stop).
- **What's new card:** after an upgrade to a new major release (a new minor version before 1.0), the web UI shows a
  short card with the highlights once, and Settings → System → About shows tikontrol's version and opens the card
  again. The browser remembers the last version it showed (`tik.whatsNewSeen`); a browser that has none (0.1.0 or a fresh install) sees the current card once.
  docs/RELEASING.md now asks for a Highlights list and a card for every major release.
- **DHCP Guarding** (Ports page): the bridge drops DHCP offers from untrusted ports (`dhcp-snooping`, High risk).
  Trusted ports are picked on the port drawing; tikontrol suggests the port toward the DHCP server (an AP's gateway,
  followed through ARP and the bridge host table) and WAN/uplink ports, and refuses a setup that would leave every
  device, or the router's own DHCP client on the bridge, without DHCP. Ports are changed by their `.id` (dynamic
  ports left alone), with an exact undo of every `trusted` flag and the bridge setting; the warnings cover Option 82
  and the hardware-offloaded ports, and ask to renew a client before keeping the change.
- **Alarm Manager:** STP topology change alarm (`stpChange`): a bridge port that took another role between polls,
  held until the topology was quiet for 10 minutes. Reads the port `role` (new `stp` snapshot key).
- **Traffic logging** (Security → Firewall rules → Log): `log=yes log-prefix=tik-<name>` on one filter or zone rule
  (`firewall-log`), exact undo. The lines are kept apart in the snapshot (`fwLog`, newest 100) and shown in Events as
  Security; the router's remote syslog sends them to a SIEM. The filter snapshot now includes `.id`, `log` and
  `log-prefix` (`.id` is ignored by config drift).
- **Admin log to syslog / SIEM** (Settings → System → Remote logging, opt-in): the tikontrol server sends its Admin
  events (sign-ins, failed sign-ins, Safe apply changes) as RFC 5424 syslog over UDP, TCP or TLS
  (`GET/PUT /api/v1/siem`, `POST /api/v1/siem/test`). Off by default; plain UDP/TCP only to private addresses;
  control characters replaced and octet-counted framing, so an event text can't forge a line; rate-limited, with a
  "N messages dropped" line once there is room. A failed sign-in names the account only when it exists. Every save
  of these settings is audited, and a new destination is announced to the old one first.
- **Safe apply:** a change that sets or removes one row by its `.id` fails (and is undone) when that row is gone.
- **MCP:** turning DHCP Guarding off, choosing its trusted ports, turning a rule's traffic logging off, or logging an
  accept or fasttrack rule can't be proposed by an assistant.
- **Wi-Fi: lock a client to an access point** (client drawer → Settings): the device is accepted on one interface
  and refused on every other radio, band and virtual AP (`wifi-ap-lock` / `remove-wifi-ap-lock`, access-list entries
  tagged `tik:aplock:<MAC>`, exact undo; High risk, web only, refused while another access-list entry has that MAC).
- **Wi-Fi: WPA2/WPA3-Enterprise** (Settings → WiFi → WPA-Enterprise): 802.1X logins checked by a RADIUS server, which
  can also hand out the VLAN (`wifi-enterprise`, High risk, both Wi-Fi packages; legacy wireless is WPA2-Enterprise
  only). The RADIUS shared secret goes to the router once: masked in the review, never stored, logged or put in the
  revert job, and an assistant can't propose it over MCP. `remove-wifi-enterprise` goes back to the stored password.
- **Rogue AP watch** (Radios, Alarm Manager `rogueAp`): warns about an unknown access point with your Wi-Fi name or
  one using your radio's address. tikontrol only looks at scans: the neighbour scan you run by hand, or an opt-in
  background scan (off by default, turned on with an explicit confirm; read-write mode with a stored writer), with a
  list of your own other APs to ignore. One alert per spoofed radio and one for all look-alikes together.
- **Time Machine for Wi-Fi radios** (Radios): each radio's channel, width, transmit power, noise floor and clients
  every 10 minutes for up to 7 days, with a time slider and the latest channel changes (`GET /api/v1/history/radios`).
- **Roles:** besides Admin and View only there are now **Hotspot operator** (creates and removes voucher batches,
  nothing else) and **Site admin** (applies changes through Safe apply and sets tikontrol's schedules, discovery,
  drift and alert rules, but manages no users, router credentials, API keys, MCP, alert channels or backups). Admins
  assign roles in Settings → Control Plane; a changed role ends that user's sessions, and every request reads the
  account's current role, so a demotion or removal also applies to a request already on its way. A hotspot operator
  can keep or revert only a change they started, and the UI hides the Apply button they can't use (`/me` now lists
  the role's `can`). Only admins see other users' roles. The server checks every
  signed-in route against one table (`src/server/src/roles.rs`) before it runs, and a route missing from the table is
  refused, with a test that tries every route as every role. An MCP token now acts with the role of the admin who
  turned MCP on, as it is now: it stops proposing changes when they are demoted and stops working when their account
  is removed (turn MCP on again to bind an older token to you). An owner signed in with a MikroTik account counts as
  site admin at most, and the setup-token session can't turn MCP on. Discovery, drift, retention, the floor plan, cable test,
  Wi-Fi scan, alert rules and MCP proposals move from Admin to Site admin. Existing `admin` and `viewer` users keep
  their role. API `1.1.0`: `PUT /api/v1/admins`, roles `hotspot` and `site-admin`.
- **Scheduled speed tests:** off by default; daily or weekly at a chosen hour (Dashboard → Speed Test → History).
  Each run contacts the same outside server as Run Now (Cloudflare unless you set your own endpoint), keeps to the
  last 50 results and raises a warning alert on your alert channels when download or upload falls below the minimum
  you set. A site admin sets the schedule; changing the endpoint stays admin-only.
- **Off-router backup copies:** tikontrol can keep the last N (1-30) copies of the router's automatic export
  (`tik-auto.rsc`, now daily or weekly) on its own storage, encrypted at rest, at most 48 MB, with download and delete
  for admins (Settings → Control Plane → Backups). Off by default; reading the file needs the stored write user with
  the `ftp` policy. The encryption key is tikontrol's store key in the same data folder, so it protects a copy taken
  out on its own, not someone who can read the whole folder. Not yet checked on real hardware.
- **Client names:** a client the router knows no name for now shows the name it announces (UPnP friendly name, mDNS
  name or host, or the DHCP host name it asked for) on every page, not only the client list. The name is cleaned
  first: control, bidi-override, zero-width and blank filler characters are dropped and it is cut at 63 characters;
  the server drops the same characters from everything discovery hears, also from what it saved earlier. An
  announced name is marked "(announced)" in the client list and drawer.
- **Routing: domain routes.** Send chosen domains (and their subdomains) over another WAN or through a tikontrol VPN
  client (`domain-route`, `remove-domain-route`, exact undo, web-only over MCP). The router's own DNS answers fill an
  address list (`/ip/dns/static type=FWD address-list=`), mangle marks those connections, and a table of their own
  sends them out. Private, CGNAT and the router's own networks are never marked, whatever DNS answers. Refused for public suffixes (co.uk, github.io, …), on a RouterOS without `address-list` on DNS records (checked in the preview), next to weighted load balancing or other marking mangle rules, and out of a WAN while a VPN
  kill switch is on (the kill switch now refuses the other way round too). Only devices that use the router for DNS
  follow it; the plan says so and points at Stop DNS bypass.
- **VPN: one-time invite links.** From Add device, "Send a one-time link" gives a device its WireGuard profile through
  `https://<tikontrol>/invite#<token>`: 256-bit token in the URL fragment, only its hash stored, the profile sealed like
  router passwords, single use, 24 hours by default (1 hour to 7 days). Opening it needs no sign-in, is rate-limited
  by a limiter of its own and answers the same for invalid, used and expired links; it works once the device's peer is
  on the router. Revoking a link offers to remove its peer. New routes: `/api/v1/invites`, `/api/v1/invites/redeem`.
- **VPN: OpenVPN site-to-site.** A client certificate per site, signed by tikontrol's CA on the router and exported
  with its key encrypted by a passphrase (`ovpn-client-certificate`; generated, 20 characters, by default), the site's login with routes to its subnets
  (`ovpn-site`), a bundle download that refuses an unencrypted key (`/api/v1/tools/ovpn-bundle`), and the client for
  the other router (`ovpn-client`, server certificate verified, AES-256-GCM). After the download the page offers to delete the exported key file (`remove-ovpn-site-key`, not revertible). Importing the bundle on the other router is a manual
  step. `export-passphrase` joins the masked secret arguments.
- **Internet: Dynamic DNS with another provider.** Cloudflare, DuckDNS or dyndns2 (No-IP, Dynu, …) updated by the
  tikontrol server when the router's public address changes (`/api/v1/ddns`). Off by default and labelled as an
  outbound call; HTTPS with certificate checks, the token sealed and never returned, back-off on failures, private and
  CGNAT addresses never sent, and the update server must resolve to a public address. The outbound client
  (`outbound.rs`) gained GET/PUT/PATCH requests that read the answer.

- **Routing:** NAT rules section: every `/ip/firewall/nat` rule in order, plus Safe-apply source NAT per network
  (`source-nat`), 1:1 NAT (`one-to-one-nat`, High risk) and NAT loopback for tikontrol port forwards (`hairpin-nat`,
  High risk), each removable with `remove-nat`, which puts the rules back where they were; removing a port forward
  also removes its loopback.
- **VPN:** kill switch per VPN client (`vpn-kill-switch`): a blackhole default route in the client's table, so routed
  devices lose internet while the tunnel is down instead of falling back to the normal connection.
- **Project website:** a small static site in `site/` (plain HTML and CSS, light and dark, no scripts, fonts or
  outside requests) with a home page and a project page (features, install, security model, screenshots on fictional
  sample data, the non-affiliation notice and no warranty), published to GitHub Pages by `pages.yml`. Pages has to be
  enabled once with Source: GitHub Actions (docs/RELEASING.md).
- **Security reports:** SECURITY.md asks for vulnerabilities to be reported privately through GitHub's "Report a
  vulnerability"; the website points there too.
- **Companion: remote desktop.** Save a few home computers (name, address, RDP or VNC) and open one from Settings or
  the tray menu in the computer's own remote desktop app (Remote Desktop Connection, Windows App, Screen Sharing,
  Remmina). Away from home it connects the VPN first. It only checks the saved computers, only while the window is
  open, and never forwards ports or relays anything (docs/COMPANION.md).
- **Networks: IoT made easy.** A network can now be isolated one way ("IoT: others can reach it, it can't reach
  them"): your phones and computers still open the devices on it and get replies, while the devices can only reach
  the internet and the router. Choose it on New network (`create-network` `isolation`: `none`, `both`, `one-way`;
  `isolated: true` still means both ways) or change it later on networks tikontrol created (`set-network-isolation`,
  exact undo). The new **IoT network** button creates the network, its own WPA2 Wi-Fi on that VLAN (2.4 GHz by
  default, client isolation off) and, where RouterOS has it, the mDNS repeater so phones find casting and HomeKit
  devices, all in one Safe apply (`wifi-guest` gains `vlan`, `isolated` and `wpa2_only`). The client drawer gets
  **Move to network**: Wi-Fi devices through a per-client VLAN override, wired devices by changing their port's
  PVID when nothing else is behind that port and it isn't the device this browser runs on (`/me` now returns `you`,
  the address the server sees). On a network with IPv6, isolation and "no internet" apply to the IPv6 firewall too, also when IPv6 is
  turned on later. An assistant
  over MCP can't propose loosening isolation or a Wi-Fi on a VLAN without client isolation: those are made in the
  web UI. Not yet checked on real hardware.
- **Device drawings:** model codes are matched case-insensitively after trimming and shortening "RouterBOARD " to
  "RB" (the board-name is the fallback); red cases (L009, RB2011) and other case colours corrected from product photos;
  the CRS309 console drawn as RS232; ports the catalogue doesn't place labelled from their own number (`sfp28-1` →
  S28-1); QSFP breakout lanes shown together; a port without live data shows as unknown; plug and LED colours fixed
  so they stay visible on the socket in light themes; dense units (48-port) scroll sideways with 24 px port targets.
- **Port map:** the router's ports are shown in context on Dashboard, Ports, Clients (Wired), the client, device and
  neighbour panels, Networks (new "Ports by VLAN"), Internet and the Topology router node: coloured by link speed,
  native VLAN (tagged VLANs as dots) or PoE, with the page's port highlighted; picking a port in the drawing (mouse or keyboard)
  opens a detail panel (comment, speed, PoE, PVID and tagged VLANs, learned clients, neighbour, traffic). Read-only.
  Every port has a text badge next to its colour; WAN ports are found through PPPoE, VLAN and bond WANs (else the
  default route or the WAN list); bond slaves show their bond's VLANs; a bridge with VLAN filtering off is flagged
  "not enforced". The bridge VLAN read now includes `current-tagged`, `current-untagged`, `disabled` and `dynamic`.
- **Device drawing:** the port-side drawing now knows 176 MikroTik models (hAP, hEX, Chateau, cAP, wAP, RB, L009,
  CCR, CRS, CSS, netPower and outdoor CPEs; docs/research/devices.md): rack ears, two-row port blocks, SFP and QSFP
  cages, combo ports, PoE marks, USB, microSD, console and LCD, drawn as our own flat schematic. Ports follow the
  router's default names (a renamed port still lands in its slot), and pages can pass per-port state (link, speed,
  PoE, VLAN colour) and get keyboard-accessible clicks. Unknown models keep the generic box. Case colour and panel
  order are not yet checked on real devices.
- **Companion:** the release can sign and notarise the macOS app with a Developer ID, and sign the Windows app
  through SignPath Foundation's free open-source signing, each when its optional secrets are set
  (docs/RELEASING.md, docs/CODE_SIGNING.md); without them the builds stay unsigned as before.
- **Ports:** SFP ports show their transceiver (vendor, part number, wavelength, temperature, optical power) with a
  warning on weak rx power or a hot module; jumbo frames and flow control per ethernet port through Safe apply
  (`set-port-frames`, High risk); and a confirmed, one-shot cable test on copper ports (`POST /tools/cable-test`,
  admin and read-write mode only, the link drops while it runs).
- **Adding a router in one sign-in:** connecting another router (or reconnecting one) asks for that router's admin
  account once; tikontrol creates its read-only user there, and with "a stored writer user" also a separate
  `tikontrol-write` user, both with random passwords stored encrypted. The admin password is never stored. The
  commands-by-hand way stays available.

### Added
- **Alarm Manager: more triggers.** Rogue DHCP server (from the router's DHCP alert), IP conflict (one address on two
  devices, or a fixed address inside the DHCP pool), loop detected (loop protection turned a port off), PoE fault,
  VPN user connected or disconnected (PPP sessions and WireGuard handshakes), sign-in to tikontrol from a new address
  (password, MFA or a restored "keep me signed in" session),
  and RouterBOOT firmware waiting next to the existing RouterOS update rule. All read-only over data tikontrol already
  polls (plus `/ip/dhcp-server/alert` and the ethernet loop-protect status); no outbound check for updates. Each new
  rule is on by default and can be turned off. Not yet checked on real hardware, except the sign-in rule.
- **Settings › Networks: rogue DHCP alert.** Shows unknown DHCP servers per network and turns the router's DHCP alert
  on or off through Safe apply (`dhcp-alert`, Medium, valid server = the router's own MAC on that interface, exact
  undo). Turning it off is refused over MCP.
- **Internet › SLA probes.** Per WAN, a ping or TCP-connect check toward a target with an interval and loss/latency
  thresholds (`/tool/netwatch`, tagged `tik:probe:<wan>:<host>`), optionally pinned to that WAN by a /32 route with a
  blackhole fallback (public targets only); the page shows each probe's status, loss and latency. They measure only: no scripts, and failover still switches on
  check-gateway. Not yet checked on real hardware.
- **Internet › Load-balancing weights** (High risk). New connections are shared over 2-4 WANs by weight with
  per-connection-classifier mangle rules, connection and routing marks and a routing table per WAN; every
  connection between a device and a server stays on one WAN, and a connection that came in on a WAN answers through
  it. Refused when other mangle rules already mark connections or routing. IPv4 only. Like failover, pinned probes and
  load balancing can't be proposed by an assistant over MCP. Not yet checked on real hardware.
- **Clients: Forget and identify again.** An admin can drop the saved DHCP fingerprints and what devices said about
  themselves for one client (client panel) or for all (Settings › System), so identification starts over
  (`POST /api/v1/discovery/forget`, recorded as an Admin event). Icon choices stay.
- **Clients: tikontrol shows itself as one client,** "tikontrol (this app)": its container and an old fixed lease on
  the same address are one entry, with the other MACs listed as "also seen as". Run on a device of its own,
  that device keeps its name.
- **Hotspot › Guest portal: walled garden.** Hosts (`example.net` or `*.example.net`), public networks (never LAN, CGNAT or the router's own addresses) and address lists
  guests reach before they log in, each added and removed through Safe apply with an exact undo. Entries made by
  hand are listed but left alone. Web UI only: an assistant over MCP can't propose them. Not yet checked on real hardware.
- **Hotspot › Vouchers: data quota and speed limit.** A voucher batch can carry a quota (e.g. 1G, download and upload
  together) and a speed limit per device (e.g. 10M/2M, through the batch's own user profile, removed with the
  batch). Not yet checked on real hardware.
- **WiFi Doctor:** checks the Wi-Fi settings for common mistakes (2.4 GHz at 40 MHz, old WPA, different security
  per band, WPA3 with protected management frames off, a radio on a DFS channel, overlapping 2.4 GHz channels,
  802.11b rates still on, an open SSID without client isolation). Findings show in the Dashboard's Health Checks
  and on Settings → WiFi, where most have a "Review fix" button that goes through Safe apply. Not yet checked on
  real hardware.
- **WiFi › Minimum signal** (edit an SSID, Advanced): per interface and on any band, disconnect clients weaker than
  -90 to -50 dBm, or switch it off. The signal-limit warnings no longer assume 5 GHz. Not yet checked on real
  hardware.
- **Two-step sign-in (MFA)** for tikontrol accounts, optional (Settings → Control Plane): scan a QR code with any
  TOTP authenticator app, confirm with a code, and keep the 8 one-time recovery codes shown once. Signing in then
  asks for the 6-digit code after the password; the password alone opens no session. Codes can't be reused, wrong
  codes count against the sign-in rate limit, and turning MFA on signs out your other sessions and remembered
  browsers. The key is stored encrypted like router passwords. MikroTik-account sign-ins are not affected.
- **WiFi › Tuning** (edit an SSID): protected management frames (802.11w), DTIM period (wifi package), group
  rekey interval, multicast to unicast, and a minimum data rate that drops 802.11b (legacy wireless). Only the
  changed settings are sent, each with an exact undo. Not yet checked on real hardware.
- **VPN:** "Internet only" per device in Connect a device: the device gets the internet and the router's DNS, and
  reaches nothing at home (no LAN devices, VLANs, tunnels, router settings or other VPN devices): it may only forward
  out of the WAN interface list. The rules go with the peer, and an existing device can be switched either way from
  the peers table.
- **Desktop companion** for Windows, macOS and Linux (`src/companion`, [docs/COMPANION.md](docs/COMPANION.md)): a
  small tray app. It picks up the VPN profile downloaded from Connect a device in one click, connects home through
  the computer's own WireGuard (by itself when away), and shows this computer's Wi-Fi and delay, whether tikontrol is
  reachable and the MikroTik devices nearby. Releases attach builds for each OS.
- **Security › DNS protection:** SafeSearch for Google (every country domain), Bing and DuckDuckGo, with YouTube
  Restricted Mode off, moderate or strict; and "Stop DNS bypass", which answers DNS sent to other servers from the
  router and blocks DNS over TLS and well-known DNS-over-HTTPS resolvers for devices on the LAN list (IPv4). A LAN
  DNS server the router itself uses (Pi-hole, AdGuard Home) and resolvers that DHCP hands out keep working; it is
  refused when another NAT rule already handles DNS. An assistant (MCP) can't propose turning either off.
- **Internet › ISP extras:** WAN MAC clone (and back to the port's own MAC), PPPoE MTU up to 1500 and TCP MSS
  clamping, DHCP options 60/61/77 that some ISPs require, and an IGMP proxy for ISP IPTV with the firewall rules it
  needs. An assistant (MCP) can't propose the IGMP proxy, since it opens the firewall.
- **Networks:** internet on or off for any existing network; DHCP conflict detection; a DHCP relay to a server
  elsewhere for networks this router doesn't serve; VLAN-only networks (no router address, the router only carries
  the VLAN between ports); and the router as NTP server for devices, handed out over DHCP.
- **Desktop companion:** it now lives in the tray. The icon opens tikontrol in the browser (Windows: click; macOS and
  Linux: first menu item); the menu shows
  the VPN and home state, connects and disconnects, and switches "connect by itself" and "start with the computer";
  the restyled window is only for settings and opens by itself for a new profile or the "is this home?" question.
  Only the start-up entry starts it in the tray alone; on macOS it has no Dock icon; on Linux it uses X11 (XWayland).
  Windows asks for admin rights once, at the first connect, instead of on every connect and disconnect, and refuses
  when WireGuard profile scripts are enabled; a "Copy report" button for issues (no addresses, names or messages);
  slow reads pause while the window is hidden.
- Profiles from Connect a device carry tikontrol's address as a comment, so the companion needs no typing.

## [0.1.0] - 2026-12-16

### Highlights

- **Install in one paste:** a RouterOS App installer for routers that run containers, or a small server of your own.
- **Read-only by default:** tikontrol reads through its own limited router user; nothing changes until you allow writes.
- **Safe apply:** every change is previewed, confirmed in your browser and undone automatically if you lose access.
- **Dashboard and clients:** clients, devices, topology, traffic and events from your router in one place.
- **Wi-Fi, networks and security:** SSIDs, networks and VLANs, port forwards, firewall and routing settings.
- **VPN and assistants:** WireGuard with a QR code per device, and read-only AI assistant tools over MCP.

The first release. tikontrol is an unofficial personal project, not by MikroTik: a self-hosted, read-only-by-default
web UI for a MikroTik router running RouterOS 7.18 or later (7.25 or later for REST). Of 338 tracked features, 133 are
done and tested against real router data, and 132 are built but still wait for a test on real hardware.

### Added
- **Install:** a one-paste RouterOS App installer and uninstaller for routers that can run containers, and
  `deploy/selfhost.sh` with `compose.yaml` for a home server with Docker or Podman (update, private backups, checked
  restore, uninstall that keeps data unless confirmed).
- **Sign-in and roles:** MikroTik accounts sign in through the router (admins and viewers by router policy), local
  accounts, rate-limited login, CSRF protection, a local CA for trusted HTTPS on the LAN.
- **Read-only by default:** tikontrol creates its own reader user in a custom group without `write`, `sensitive`,
  `password`, `policy` or `reboot`, and the router enforces it.
- **Safe apply:** every change is a checked intent with an exact undo, confirmed in the browser, applied with a
  rollback, and listed in Recent Changes.
- **Dashboard, clients, devices and topology:** clients with identification, leases and history; neighbour MikroTik
  devices; a map and a rack view (digital twin) for 19-inch and 10-inch racks with port health and what fails with a
  unit or cable.
- **Wi-Fi, networks, internet, routing and security settings:** SSIDs, networks and VLANs, port forwards, static
  routes, policy routes, local DNS records and DNS policies (CNAME, MX, TXT, SRV, forward a domain), UPnP, firewall
  insights.
- **VPN:** WireGuard server and peers, "Connect a device" with a QR code and a `.conf` file for the official WireGuard
  app (keys made in the browser), L2TP and OpenVPN users, site-to-site, Back To Home.
- **AI assistants (MCP):** read-only tools, and proposed changes that a person approves in Review & apply. Changes
  that grant access or redirect traffic can't be proposed by an assistant.
- **Install as an app** on phones and computers (web app manifest; no service worker, so router data is never cached).

### Security
- Router credentials are encrypted at rest; the API is used over TLS (8729) with the certificate checked.
- Untrusted values from other devices (host names, SSIDs, comments) are escaped in the UI and never joined into
  RouterOS commands; the server validates every input again.

[Unreleased]: https://github.com/MatejMa2ur/tikontrol/compare/v0.3.2...HEAD
[0.3.2]: https://github.com/MatejMa2ur/tikontrol/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/MatejMa2ur/tikontrol/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/MatejMa2ur/tikontrol/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/MatejMa2ur/tikontrol/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/MatejMa2ur/tikontrol/releases/tag/v0.1.0
