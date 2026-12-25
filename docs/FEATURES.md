# Feature & page tracker

This is the single source of truth for **what UniFi Network has** and **where tikontrol stands** on each item.
Update the Status column whenever a feature changes state. The progress numbers at the top are recounted by
`src/scripts/progress.py` (run it after editing).

Reference: UniFi Network Application 10.x and 11.x (up to 11.1, Nov 2026), taken from public docs and release notes.
The release-by-release mapping for 10.1–11.1 is in [UniFi Network 10.1 – 11.1 releases](#unifi-network-101--111-releases).
Clean-room: we copy the behaviour, never the assets.

**Status:** ⬜ todo · 🎨 mockup (UI only, fake/snapshot data) · 🟨 in progress · ✅ done (real data, tested) · ➖ won't do
**Hardware flag:** 🔌 = built and unit-tested, but needs a test on real equipment (MikroTik hardware, a Wi-Fi AP, a physical port, a real ISP line or a real outside service). The text after 🔌 says what to check; all of them are listed in [HARDWARE_TESTS.md](HARDWARE_TESTS.md).
**Backing:** `ROS` = RouterOS API on the router · `CMR` = MikroTik CMR server · `tik` = our own logic/DB · `✗` = nothing can back it

<!-- progress:start -->
**Progress:** 139 ✅ · 190 🟨 · 0 🎨 · 60 ⬜ · 25 ➖ (414 items, 36% done) · 202 🔌 waiting for a hardware test ([list](HARDWARE_TESTS.md))
<!-- progress:end -->

---

## Pages (navigation)

| # | UniFi page | tikontrol page | Phase | Status |
|---|---|---|---|---|
| P1 | Dashboard | Dashboard | 1 | ✅ |
| P2 | UniFi Devices (list) | Devices | 3 | ✅ |
| P3 | Topology 🔌 a real downstream MikroTik switch and AP heard over MNDP/LLDP | Topology (tab in Devices) | 2 | 🟨 |
| P4 | Device detail (overview / ports / insights / settings) | Device drawer | 3 | ✅ |
| P5 | Client Devices (list) | Clients | 1 | ✅ |
| P6 | Client detail (overview / insights / settings) | Client drawer | 1 | ✅ |
| P7 | Ports (port manager) | Ports | 2 | ✅ |
| P8 | Radios (Radio Manager, coverage, connectivity; needs hardware (Wi-Fi AP)) 🔌 a real Wi-Fi AP: radios, monitor, scan, coverage | Radios | 3 | 🟨 |
| P9 | Insights / Traffic flows | Traffic | 3 | ✅ |
| P10 | Alarm Manager | Alerts | 2 | ✅ |
| P11 | System Log (events, admin activity, security, updates) | Events | 1 | ✅ |
| P12 | Hotspot Manager (loads the router's guest hotspot, vouchers, branded login page) 🔌 run the guest portal checks below on a CHR with a client | Guest portal | 4 | 🟨 |
| P13 | Settings → WiFi 🔌 a real AP on both the `wireless` and `wifi` packages: create, edit and remove SSIDs | Settings · WiFi | 2 | 🟨 |
| P14 | Settings → Networks (every control sends an intent: DHCP range/lease, options, mDNS, IGMP, VLAN filtering, remove) 🔌 toggle IGMP and VLAN filtering on a CHR and let the 5-minute revert undo a lockout | Settings · Networks | 3 | 🟨 |
| P15 | Settings → Internet 🔌 a real ISP line: DHCP/PPPoE/static, tagged WAN VLAN, failover, prefix delegation | Settings · Internet | 3 | 🟨 |
| P16 | Settings → VPN 🔌 connect a phone over a real WAN with WireGuard and L2TP/IPsec | Settings · VPN | 2 | 🟨 |
| P17 | Settings → Security / CyberSecure (all sections on real data and intents) 🔌 run the security checks below on a CHR | Settings · Security | 3 | 🟨 |
| P18 | Settings → Routing (add and remove port forwards, routes, DNS records): add, remove and revert each verified on CHR, removing hand-made rows refused | Settings · Routing | 2 | ✅ |
| P19 | Settings → Profiles (real speed profiles, QoS rules and RADIUS servers, with remove) 🔌 remove a speed profile, a QoS rule and a tagged RADIUS server on a CHR | Settings · Profiles | 3 | 🟨 |
| P20 | Settings → Control Plane (admins, backups, updates, integrations, console) 🔌 backups, update window, console and API keys on a CHR | Settings · System | 2 | 🟨 |
| P21 | Settings → System (site, logging, SNMP, device auth) 🔌 site settings, remote syslog, SNMP and service hardening on a CHR | Settings · System | 2 | 🟨 |
| P22 | Site Manager (multi-site, cloud) | Sites switcher (local routers only; no cloud: tikontrol never phones home) | 4 | ✅ |
| P23 | Login / onboarding wizard | Login + first-run wizard | 1 | ✅ |
| P24 | Global search (⌘K): clients, devices, SSIDs, settings pages | Command palette | 2 | ✅ |

---

## Dashboard
| Feature | Backing | Phase | Status |
|---|---|---|---|
| Status-first summary with insights (insecure services, double NAT, low RAM, band flapping, pending firmware) | tik on ROS data | 1 | ✅ |
| Internet health (WAN up, latency, packet loss) | ROS netwatch + tik | 1 | ✅ |
| WAN live throughput (down/up) graph | ROS monitor-traffic | 1 | ✅ |
| Max download/upload speed indicators | tik | 1 | ✅ |
| ISP name, public IP, WAN IP (needs a real ISP WAN: the CHR sits behind QEMU NAT) 🔌 a real ISP WAN: public IP and WAN IP shown; the ISP name has no source without an outside lookup, so it is not shown | ROS `/ip/cloud`, dhcp-client | 1 | 🟨 |
| Client count (wired / wireless / guest; guests from hotspot users, guest Wi-Fi interfaces and guest subnets) 🔌 a real guest SSID and hotspot: guests counted, main-LAN clients not | ROS | 1 | 🟨 |
| Gateway resources (CPU, RAM, temp, uptime) (CPU/RAM/uptime verified on CHR; temperature needs a sensor) 🔌 temperature on a board with a `/system/health` sensor | ROS `/system/resource`, health | 1 | 🟨 |
| Top clients by traffic (Wi-Fi from the registration table, wired from kid-control's device table) 🔌 check that `/ip/kid-control/device` counts wired clients on a real router (it may need a kid-control profile) | ROS kid-control + tik | 1 | 🟨 |
| Top applications | CMR apptraffic | 3 | ✅ |
| Traffic Identification card (by client now, by app once CMR is wired) 🔌 by-app view with a real CMR server | ROS reg-table bytes · CMR | 1 | 🟨 |
| WiFi Technology card (clients by standard + band, activity, experience) 🔌 Wi-Fi clients on a real AP (standards and bands) | ROS reg-table | 1 | 🟨 |
| Most active clients / access points strips 🔌 real Wi-Fi clients and traffic | ROS + tik | 1 | 🟨 |
| Internet Activity chart: client count cells + down/up, 1H/1D/1W | tik history | 2 | ✅ |
| Gateway column (WAN/gateway IP, uptime from stored history, latency to 3 resolvers, channel widths) 🔌 real WAN latency and Wi-Fi channel widths | ROS | 1 | 🟨 |
| WiFi experience / satisfaction score 🔌 scores match how real Wi-Fi clients behave | tik (signal + rate heuristic) | 2 | 🟨 |
| Recent critical events 🔌 real log errors and a WAN flap show up | ROS log + tik | 1 | 🟨 |
| Recent changes card: the latest Safe apply changes, sign-ins and mode switches (server Admin events) 🔌 real changes and sign-ins on the router | tik | 2 | 🟨 |
| Firmware update available banner 🔌 a router with a real pending RouterOS/RouterBOOT update | ROS / CMR | 2 | 🟨 |
| Speed test (run + history) 🔌 run against Cloudflare on a real WAN; results near the line speed | tik server (HTTPS, Cloudflare by default, opt-in) | 3 | 🟨 |
| Customisable widgets / layout (reorder, hide/show, normal or full width per card; stored on the server and checked in a browser) | tik | 4 | ✅ |

## UniFi Devices / Topology
| Feature | Backing | Phase | Status |
|---|---|---|---|
| Device list (name, model, IP, version, uptime, state; other devices' stats need the CMR server) (this router and CMR-managed devices verified on CHR); a neighbour that is also a tikontrol site shows that site's uptime, CPU, memory and clients (a switch counts the hosts on its ports off the uplink, server test), opens the site on click, and shows "Can't read" with the error when its read fails (verified with a real switch site) | ROS this router + `/ip/neighbor` · CMR `/cmr/device` | 3 | ✅ |
| Device adoption (one-click; needs CMR server) | CMR pairing | 3 | ✅ |
| Guided setup for a newly found MikroTik (update, API-SSL certificate, add as router; RouterOS 6/SwOS get a "RouterOS 7 needed" note) (API-SSL commands run on a fresh CHR, then added as a router; the firmware step needs a RouterBOARD) | tik + `policy::api_ssl_commands` · ROS `/ip/neighbor` | 3 | ✅ |
| Auto-detect make, model, CPU, memory and WiFi capabilities | ROS `/system/resource`, `/system/routerboard` | 1 | ✅ |
| Device drawing: our own SVG of the port side per detected model (case colour, ports, USB, live link LEDs; generic box for unknown models) | tik (`hardware.ts` faceOf) | 2 | ✅ |
| Device drawing for the whole MikroTik range: a catalogue of 176 models (port groups in panel order, two-row blocks, SFP/SFP+/SFP28/QSFP cages, combo ports, PoE in/out, USB, microSD, console, LCD, rack ears), ports mapped to RouterOS default-names, clickable by keyboard, coloured by link state, speed, PoE and VLAN 🔌 layouts from spec memory, confirm against devices: case colour, panel order, two-row blocks and management port per model (docs/research/devices.md lists the unsure rows) | tik (`devices.ts` portsOf, DeviceFace) | 2 | 🟨 |
| Device detail: CPU/RAM/temperature history (this router; temperature only where `/system/health` has a sensor) 🔌 temperature history on a board with a sensor | tik history · CMR dashboard for others | 3 | 🟨 |
| Device restart / locate (blink LED) 🔌 the LED blinks on a real RouterBOARD; restart through CMR | CMR reboot · ROS `/system/routerboard` LED | 3 | 🟨 |
| Firmware update per device 🔌 CMR upgrade of a real managed device | CMR / ROS | 3 | 🟨 |
| Scheduled / rolling fleet updates (needs CMR server) | CMR upgrade rules | 3 | ✅ |
| Topology map (auto layout, wired + wireless links; MNDP/LLDP neighbours as intermediate switch/AP nodes with their port's clients) 🔌 check with a real switch and AP behind the router, including a daisy chain | CMR layout · ROS neighbor + bridge host | 2 | 🟨 |
| Neighbour device panel (read-only `#/device/<MAC>` from Topology, Devices and search: name, model, IP, MAC, version, port, uptime, clients behind it, https WebFig link; no actions; a device that is also a tikontrol site gets "Open <site>" instead) 🔌 check with a real switch behind the router | ROS `/ip/neighbor` + bridge host | 3 | 🟨 |
| Switch/AP site: role detected read-only (default route into its own subnet, no DHCP server, no NAT), its upstream router drawn above it, bridge hosts off the uplink as its clients; never an invented Modem or "undefined" 🔌 check with a real switch behind the router | tik · ROS route, dhcp-server, nat, bridge host | 2 | 🟨 |
| Adopted devices: switches/APs/caps inside one site, one merged topology and client list, clients named from the gateway (plan: docs/research/multi_device.md). A site entry with a `parent` (`sites.rs`, added from Settings → Control plane → Routers or the Devices setup guide's "Adopt into this site"), its own reader sealed per device and pinned certificate like any router; read only, enforced on the server (no writer, no read-write mode, Safe apply refused), hidden from the site selector and from Supernets/Blueprints/Site Magic. `adopted.rs` merges each device into its gateway: found in the gateway's neighbours by MAC (identity only when unique), bridge hosts off its uplink and off ports towards another adopted device (deepest device wins), named from the gateway's leases then ARP. Devices lists them with their port drawing, Clients shows "<device> · <port>" and clients seen only there, Topology draws them under the gateway port 🔌 two CHRs (docs/research/multi_device.md §7): a client behind the switch appears once, under the switch port, named from the gateway's lease; the switch's reader is refused on every write; CAPsMAN caps and role-aware pages (§6 steps 1, 5, 6, 7) are not built yet | tik (sites with a parent) | 3 | 🟨 |
| Topology Spotlight (highlight/filter) 🔌 check on a real multi-device topology | tik | 3 | 🟨 |
| Device Supervisor (health anomalies; needs CMR server) | CMR state alerts | 4 | ✅ |
| Blueprints / config drift inspector (diff of the reader's structured prints, not `/export`: over the API with only `read` it returns an empty `!done`, and exports risk secrets) | tik (snapshot diff) | 4 | ✅ |
| Device SSH credentials management (public keys only; writer needs the `policy` policy) | ROS `/user/ssh-keys` | 3 | ✅ |
| Device LED control / Etherlighting 🔌 `set-leds` turns the LEDs off on a real board | ROS LED · Etherlighting ✗ (UI hw) | 4 | 🟨 |
| Switch mode: turn a MikroTik router into a managed switch (every ethernet port on one bridge; DHCP, NAT, other addresses, WAN and optionally Wi-Fi turned off, not deleted; default route + DNS via the upstream router; LAN-only input firewall; management address kept; Leave switch mode restores) 🔌 check on a real small router (hAP lite: legacy `wireless`) | ROS bridge, `/ip/*`, `/interface/wireless` or `/interface/wifi` | 3 | 🟨 |
| Shadow mode / gateway HA | ✗ (VRRP is possible but out of scope) | – | ➖ |

## Client Devices
| Feature | Backing | Phase | Status |
|---|---|---|---|
| Client list: name, IP, MAC, vendor, connection, uptime (leases + ARP verified on CHR; wireless rows need Wi-Fi hardware) 🔌 wireless rows on a real AP | ROS leases + ARP + reg-table + bridge host | 1 | 🟨 |
| Device fingerprint / auto icon (phone, TV, PC…): maker from the MAC (embedded IEEE table, private-address note), type + OS guess from hostname, DHCP vendor class and MNDP/LLDP neighbours, first/last seen | tik (OUI + hostname + DHCP class-id) · ROS `/ip/neighbor` | 1 | ✅ |
| Active LAN discovery, opt-in: mDNS/DNS-SD + SSDP/UPnP names and models ("What the device says"), improves maker and type 🔌 mDNS/SSDP answers from real LAN devices (TV, printer, speaker) | tik (server on the LAN, link-local multicast only) | 2 | 🟨 |
| Device identification setting (Settings → System): guesses on by default; LAN queries and DHCP listening opt-in and labelled as listening on the network; off shows no guesses, refuses discovery and stops the listener. Source + confidence in the client panel | tik (`/api/v1/discovery`) | 2 | ✅ |
| Learn from your icon choice: other clients with the same DHCP request list/vendor class or host-name pattern and maker get it as a suggestion ("Learned from your choice") | tik (prefs) | 2 | ✅ |
| Model identifiers to kind: mDNS TXT `model`/`md`/`ty` and UPnP `modelName`/`deviceType` mapped with our own table (iPhone, AppleTV, AudioAccessory, Chromecast, printers…), Apple-only services (`_apple-mobdev2`, `_remotepairing`) and the name a device announces | tik | 2 | ✅ |
| Public device lists, bundled at build time: Home Assistant discovery matchers (Apache-2.0) for brand/kind, Apple model identifiers (MIT) for product names (`src/scripts/devdata.py`) | tik (UI) | 2 | ✅ |
| Passive DHCP listener, opt-in: receive-only on UDP 67, options 55/60/12/81 per MAC, bounded parser with tests; the image grants `cap_net_bind_service` permitted-only, raised just for the bind; option 55 prefixes give the OS family (Apple, Android, Windows) | tik (server on the LAN) | 2 | ✅ |
| "Forget and identify again" per client (client panel) and for all (Settings → System): drops the saved DHCP fingerprints and what devices said, admin only, CSRF, Admin event; your own icon choices stay | tik (`POST /api/v1/discovery/forget`) | 2 | ✅ |
| tikontrol shows itself as one client ("tikontrol (this app)"): every client and offline lease on tikontrol's own address (the server's `selfAddress`) merged into the container's veth entry, the other MACs shown as "also seen as"; tikontrol on a device of its own keeps that device's name | tik · ROS lease + container veth | 2 | ✅ |
| Show a device's announced name (UPnP friendly name, mDNS `fn` or host, else the DHCP host name/FQDN it asked for) when the router knows no name (no lease comment or DHCP host name), on every page that names clients (`displayName`); untrusted text: control, bidi-override and zero-width characters dropped, whitespace collapsed, at most 63 characters (`identify.ts` cleanName/announcedName and the server's `discovery::clean`, tested) | tik discovery | 2 | ✅ |
| Wired: switch port · Wireless: SSID, band, signal, rate 🔌 physical ports with clients and a real AP | ROS bridge host + reg-table | 1 | 🟨 |
| Live per-client throughput (wired via kid-control device counters) 🔌 compare a wired client's rate with `/interface/monitor-traffic` on its port | ROS kid-control / reg-table bytes | 1 | 🟨 |
| Per-client traffic history (hourly bytes, wired and Wi-Fi) 🔌 a day of history on a real router with wired and Wi-Fi clients | tik SQLite | 2 | 🟨 |
| Per-client apps / domains (flow destinations per client, named from the DNS cache; the cache itself has no client field) | tik flows + DNS cache (CMR is per-device) 🔌 real traffic-flow export plus the DNS cache | 3 | 🟨 |
| Rename / alias, custom icon, notes (stored on the server, checked end to end in a browser: `src/scripts/ui-e2e.mjs`) | tik | 1 | ✅ |
| Fixed IP (reservation) | ROS lease make-static | 2 | ✅ |
| Leases tab: every DHCP lease, pool fill level, network filter, CSV, Make fixed (sample data only so far) 🔌 a real router's leases and expiry times | ROS `/ip/dhcp-server/lease`, `/ip/pool` | 2 | 🟨 |
| Ping a client from the router (runs as the reader) 🔌 a real ping from the client panel | ROS `/ping` | 2 | 🟨 |
| Local DNS record for client | ROS `/ip/dns/static` | 2 | ✅ |
| Block / unblock | ROS address-list + filter | 2 | ✅ |
| Pause internet / schedules | ROS kid-control | 2 | ✅ |
| Speed limit (client groups) | ROS simple queues | 2 | ✅ |
| "Why is this client on 2.4 GHz?": reasons, band history from the log, Safe apply fixes (channel 36, 40 MHz, own 5 GHz SSID, signal-range access list) 🔌 a dual-band AP with a client that hops bands | tik from log + monitor · ROS wireless/wifi | 3 | 🟨 |
| Kick / reconnect wireless client 🔌 kick a client on a real AP with each Wi-Fi package | ROS reg-table remove | 2 | 🟨 |
| Override network/VLAN for client (client drawer: set/remove; needs hardware (Wi-Fi AP), CHR refusal tested) 🔌 a client lands in the chosen VLAN on a real AP | ROS (MAC-based VLAN / access list) | 4 | 🟨 |
| Offline / historical clients list | tik | 2 | ✅ |
| Roaming history (which AP, when) 🔌 several APs and a client walking between them | tik (reg-table changes) · CMR wifi-logs | 3 | 🟨 |
| Filters (wired / wireless / guest / offline) and search | tik | 1 | ✅ |
| Client groups (deleting one offers to remove its address list, mangle and queue objects in one batch; leftovers listed) 🔌 apply members and a limit, then delete with "Remove from router" and revert | tik | 3 | 🟨 |

## Ports
| Feature | Backing | Phase | Status |
|---|---|---|---|
| Port grid with link state, speed, duplex (link state verified on CHR; speed/duplex need a physical port (virtio reports none)) | ROS `/interface/ethernet` monitor 🔌 speed and duplex on physical ports | 2 | 🟨 |
| Which client is on which port 🔌 physical switch ports with clients | ROS bridge host | 2 | 🟨 |
| Per-port traffic / errors | ROS | 2 | ✅ |
| PoE status / power cycle (status, auto/off/forced per port, 5 s power-cycle) 🔌 power-cycle a powered device too; a PoE-out board (hEX PoE, CRS…P): print/monitor field names, set-poe and its revert; a board without PoE only logs a `poe` error | ROS `/interface/ethernet/poe` (hw dependent) | 3 | 🟨 |
| Port profile (VLAN access/trunk, native VLAN) | ROS bridge VLAN · CMR vlan | 3 | ✅ |
| Port map in context (the router's ports drawn on Dashboard, Ports, Clients wired view, client and device drawers, neighbour panel, Networks → Ports by VLAN, Internet and Topology; coloured by link speed, native VLAN with tagged dots, or PoE; the page's port highlighted; a port detail panel with comment, speed, PoE, PVID/tagged, learned MACs, neighbour and traffic; WAN through PPPoE/VLAN/bond; bond slaves; VLAN filtering off flagged) 🔌 PPPoE and bonded ports on real hardware; physical ports: speeds, PoE-out status and bridge VLANs with VLAN filtering on a real switch-chip router | tik `portmap.ts` · ROS ethernet monitor, bridge port/vlan/host, PoE | 2 | 🟨 |
| Port disable / enable | ROS | 2 | ✅ |
| Port mirroring | ROS switch mirror 🔌 a switch chip that supports mirroring | 4 | 🟨 |
| Link aggregation | ROS bonding | 4 | ✅ |
| STP / loop protection settings | ROS bridge protocol-mode | 4 | ✅ |
| Storm control 🔌 a CRS3xx switch with storm-rate | ROS switch (hw dependent) | 4 | 🟨 |
| 802.1X port auth | ROS dot1x | 4 | ✅ |
| LLDP-MED / voice VLAN 🔌 an LLDP-MED phone gets the voice VLAN | ROS lldp | 4 | 🟨 |

## Radios / WiFi monitoring
| Feature | Backing | Phase | Status |
|---|---|---|---|
| Radio list per AP: band, channel, width, tx power, clients (needs hardware (Wi-Fi AP)) 🔌 a real Wi-Fi AP | ROS wireless/wifi · CMR | 3 | 🟨 |
| Channel utilisation (channel, width, DFS, tx power, noise, CCQ; busy time not reported by RouterOS; needs hardware (Wi-Fi AP)) 🔌 monitor values from a real AP | ROS monitor (driver dependent) | 3 | 🟨 |
| Neighbouring networks / interference scan (one-shot, confirmed, admin + write access, max 10 s, disconnects the radio's clients; or copy the command; needs hardware (Wi-Fi AP)) 🔌 a confirmed scan on a real AP returns neighbours | ROS `scan` | 3 | 🟨 |
| Signal strength distribution (needs hardware (Wi-Fi AP)) 🔌 real Wi-Fi clients | tik from reg-table | 3 | 🟨 |
| WiFi connectivity success (association / auth / DHCP / DNS) 🔌 real associations and auth failures in the log | tik from log + leases | 2 | 🟨 |
| Radio link quality (CCQ buckets, channel, power, noise; needs hardware (Wi-Fi AP)) 🔌 CCQ and noise from a real AP | ROS wireless monitor | 2 | 🟨 |
| Roaming journeys (Connectivity view) 🔌 several APs, or CMR wifi-logs | tik · CMR wifi-logs | 3 | 🟨 |
| Coverage map / floorplan (Design Center): saved plan, drag/arrow-key AP pins, server-validated (PNG/JPEG/WebP, 200 KB, 32 APs); predicted Wi-Fi heatmap per band (2.4/5/6 GHz) from a log-distance model with drawn walls and materials, set scale, measured points and fit of the path-loss exponent; model and grid tested, checked end to end in a browser (`src/scripts/ui-e2e.mjs`) 🔌 calibrate on a real AP: measure 5-10 points per band, check wall losses and that linked tx power is real output | tik (floorplan + RF prediction, Web Worker) | 4 | ✅ |
| WiFiman (client-side speed/coverage app) | ✗ | – | ➖ |

## Insights / Traffic
| Feature | Backing | Phase | Status |
|---|---|---|---|
| Traffic by application / category | CMR apptraffic | 3 | ✅ |
| Traffic by client over time (top clients per hour or day, 24 h / 7 d, stacked chart with a totals table) 🔌 a few hours on a real router: Wi-Fi and wired clients both appear, per-client sums match the client drawer, days group correctly across midnight | tik | 2 | 🟨 |
| Top domains | ROS DNS cache + tik | 3 | ✅ |
| Flow log (src, dst, port, bytes) | ROS traffic-flow (IPFIX) → tik collector | 3 | ✅ |
| Traffic by country (opt-in `TIK_GEOIP` local CSV, nothing downloaded) 🔌 real traffic-flow export with a `TIK_GEOIP` CSV | tik GeoIP on flows | 4 | 🟨 |
| Blocked threats view | ✗ (no IDS) | – | ➖ |

## Alarm Manager / Notifications
| Feature | Backing | Phase | Status |
|---|---|---|---|
| Alert rules (device offline, WAN down, new client, CPU/RAM) 🔌 real WAN down, router unreachable and CPU/RAM thresholds fire and clear | tik · CMR alerts | 2 | 🟨 |
| Channels: email (SMTP, TLS/STARTTLS), push (ntfy), Telegram, webhook 🔌 send a test through each real service (an SMTP provider on 465 and 587, ntfy.sh, a Telegram bot, a Home Assistant webhook) | tik | 2 | 🟨 |
| Alert history / acknowledge | tik | 2 | ✅ |
| Quiet hours / per-rule severity 🔌 a real channel holds alerts back in quiet hours | tik | 3 | 🟨 |

## System Log / Events
| Feature | Backing | Phase | Status |
|---|---|---|---|
| Live event stream | ROS `/log follow` | 1 | ✅ |
| Categories: clients, devices, admin activity, security, updates | tik (topic mapping) | 1 | ✅ |
| Derived events (client joined/left, WAN flap) (shown from the server; joins need Wi-Fi clients, a WAN flap a real WAN) 🔌 real Wi-Fi joins and a real WAN flap | tik | 2 | 🟨 |
| Search / filter / export CSV | tik | 2 | ✅ |
| Severity filter, repeats folded into one row (×N), rows link to their client and show its icon and name instead of its MAC (`lib/events.ts`, tested) | tik | 2 | ✅ |
| Sign-in audit: every sign-in, failed sign-in and lockout as an Admin event (server test) | tik | 2 | ✅ |
| Remote syslog / SIEM forwarding | ROS logging action | 3 | ✅ |

## WiFi settings
| Feature | Backing | Phase | Status |
|---|---|---|---|
| Create/edit SSID (name, password, security WPA2/WPA3) 🔌 create and edit an SSID on both Wi-Fi packages; a phone joins with WPA2 and WPA3 | ROS wireless/wifi · CMR wifi | 2 | 🟨 |
| Band selection (2.4 / 5 / 6 GHz) 🔌 a real multi-band AP | ROS | 2 | 🟨 |
| Which APs broadcast it (label selection verified on CHR; broadcasting needs hardware AP) 🔌 real APs through CMR labels broadcast the SSID | CMR labels | 3 | 🟨 |
| Network/VLAN per SSID 🔌 a Wi-Fi client gets an address from the SSID's VLAN | ROS bridge port PVID | 3 | 🟨 |
| Guest network (isolation, portal, remove; guest SSID + portal in one change) 🔌 a phone joins the new guest SSID and sees the portal; on the wifi package check the virtual AP isn't bridged; create and remove a guest SSID on both Wi-Fi packages; guests isolated | ROS + hotspot | 3 | 🟨 |
| Client isolation 🔌 two clients on one SSID can't reach each other | ROS default-forwarding / wifi datapath | 2 | 🟨 |
| Hide SSID 🔌 the SSID disappears from a phone's list; joining by name still works | ROS | 2 | 🟨 |
| WiFi schedule (on/off by time, remove) 🔌 the radio turns off and on at the set times | ROS scheduler | 3 | 🟨 |
| Per-SSID speed limit (per client, legacy `wireless` default-*-tx-limit) | ROS wireless 🔌 a legacy `wireless` AP limits each client | 3 | 🟨 |
| MAC filter (allow/deny per MAC, remove) 🔌 add and remove a rule on a `wireless` board and a `wifi` board | ROS access-list | 3 | 🟨 |
| Private PSK (per-client passwords, client drawer; needs hardware (Wi-Fi AP)) | ROS access-list `passphrase` (wifi) / `private-pre-shared-key` (wireless) 🔌 a client joins only with its own password | 4 | 🟨 |
| Band steering / fast roaming (802.11r/k/v; needs hardware (Wi-Fi AP on the new wifi package)) 🔌 an AP on the new wifi package; a client roams fast | ROS wifi `security.ft`, `steering.rrm/wnm` (new pkg) | 4 | 🟨 |
| MLO (WiFi 7; needs hardware (Wi-Fi 7 AP: wifi-qcom-be / wifi-mediatek)) 🔌 a Wi-Fi 7 AP and an MLO-capable client | ROS `/interface/wifi/network mlo` | 4 | 🟨 |
| Hotspot 2.0 / Passpoint (needs hardware (Wi-Fi AP on the new wifi package) + WPA-Enterprise/RADIUS) 🔌 a wifi-package AP with RADIUS; a Passpoint phone connects | ROS wifi interworking | 4 | 🟨 |
| QR code to join WiFi (password typed in the browser, never stored) 🔌 scan with a real phone and join | tik (browser) | 2 | 🟨 |
| Channel / tx power per radio 🔌 set channel and power on a real AP radio | ROS · CMR radio | 3 | 🟨 |

## Networks
| Feature | Backing | Phase | Status |
|---|---|---|---|
| Create network: name, VLAN, subnet, DHCP in one form | ROS composite (Safe apply) | 3 | ✅ |
| DHCP range, lease time, DNS, gateway | ROS dhcp-server | 3 | ✅ |
| Leases used per pool, "nearly full" from 80 %; New Network suggests a free VLAN and subnet and refuses overlaps (`lib/pool.ts`, tested; server refuses overlaps too) | tik on ROS pools + leases | 3 | ✅ |
| DHCP options (custom) | ROS dhcp option | 4 | ✅ |
| Network isolation | ROS firewall | 3 | ✅ |
| IPv6 (prefix delegation, SLAAC, DHCPv6 server per network) 🔌 a real ISP prefix: check `address-pool` with a delegated pool on 7.18+, a client getting an address with the RA managed flag, and remove + revert | ROS ipv6 | 4 | 🟨 |
| IGMP snooping / multicast | ROS bridge igmp-snooping | 4 | ✅ |
| mDNS reflector across networks (gap: adds no input rule for UDP 5353, so it has no effect for isolated networks whose input is dropped, see [research](research/smart_tv_isolated_network.md)) | ROS `/ip/dns mdns-repeat-ifaces` | 3 | 🟨 |
| Content filtering per network (DHCP DNS: family-safe resolver or router ad list; bypassable) 🔌 a client on that network gets the filtered DNS | ROS DNS / adlist per network (limited) | 4 | 🟨 |
| Domain name / local DNS 🔌 the DHCP domain reaches clients; names resolve | ROS dhcp network domain + dns static | 3 | 🟨 |

## Internet (WAN)
| Feature | Backing | Phase | Status |
|---|---|---|---|
| WAN type: DHCP / static / PPPoE | ROS | 3 | ✅ |
| VLAN tagged WAN | ROS | 3 | ✅ |
| Multi-WAN failover | ROS routes + check-gateway / netwatch | 3 | ✅ |
| Load balancing (ECMP second default route) 🔌 two real WANs share traffic | ROS PCC / ECMP | 4 | 🟨 |
| Smart Queues (bufferbloat / CAKE / fq_codel) | ROS queue types | 3 | ✅ |
| DNS servers / DoH (encrypted DNS) | ROS `/ip/dns` use-doh-server | 2 | ✅ |
| Dynamic DNS | ROS `/ip/cloud` ddns | 2 | ✅ |
| IPv6 WAN | ROS | 4 | ✅ |
| ISP status / outage history (uptime % and outages from 7 days of minute samples; "down" = WAN link not running) 🔌 pull the WAN cable for 2+ minutes: an outage with the right length appears and uptime drops | tik | 2 | 🟨 |

## VPN
| Feature | Backing | Phase | Status |
|---|---|---|---|
| WireGuard server + peers + QR (enable/disable and remove peers) 🔌 a phone peer connects over a real WAN, disable stops it, remove + revert | ROS `/interface/wireguard` | 2 | 🟨 |
| Connect a device (one flow for phones and laptops): next free VPN address, endpoint from DDNS or the public address, the server's real listen port, full or split tunnel over the router's own LAN subnets, a warning with Back To Home when the WAN address is private or CGNAT, QR code and a `.conf` download for the official WireGuard app; every value checked and written normalised, one per line (`lib/wgpeer.ts`, tested); the full tunnel also takes IPv6 so it can't leak; the server refuses a peer that isn't a free single address in the WireGuard subnet; per device "Internet only" (firewall rules above the first rule of input and forward: the router's DNS, forwarding only out of the WAN list, nothing at home; removed with the peer; an existing device switches either way from the peers table) 🔌 a phone and a laptop import the profile and connect over a real WAN; the split tunnel reaches only the LAN; an internet-only phone can browse but reaches neither a LAN device nor WebFig | tik (browser) + ROS `/interface/wireguard` | 2 | 🟨 |
| Install tikontrol as an app on phones and computers (web app manifest with SVG and 180/192/512 PNG icons; no service worker, so router data is never cached; browsers offer installing only over trusted HTTPS, so trust the local CA first) 🔌 install on Android, iOS and a desktop browser | tik | 2 | 🟨 |
| OpenVPN server (on/off, VPN users; refuses without a certificate and explains how to make one; generates its own CA and server certificate, signs them on the router and offers the CA for download; certificates created, signed, exported and reverted on CHR) 🔌 older versions print `certificate=none`; log in with an ovpn VPN user | ROS ovpn-server | 4 | 🟨 |
| L2TP/IPsec server (`use-ipsec=required` with a masked IPsec secret, VPN users add/remove) 🔌 enable with a secret, check the dynamic IPsec peer, log in from a phone, revert leaves `use-ipsec` as it was | ROS | 4 | 🟨 |
| VPN client (to a provider) | ROS wg / ovpn client | 3 | ✅ |
| Site-to-site (WireGuard / IPsec) | ROS | 3 | ✅ |
| Teleport (one-click remote access) | ROS Back To Home (`/ip/cloud`) | 2 | ✅ |
| Policy-based routing through VPN | ROS routing rules / mangle | 3 | ✅ |
| Connected VPN users view (`/ppp/active` + WireGuard peers with a handshake in the last 3 minutes) 🔌 field names `caller-id`/`encoding` on 7.18+ and WireGuard `last-handshake` format over the API | ROS | 2 | 🟨 |

## Security / CyberSecure
| Feature | Backing | Phase | Status |
|---|---|---|---|
| Zone-based firewall (zone matrix) | ROS interface-lists → filter rules | 3 | ✅ |
| Firewall policies (custom rules) | ROS filter | 3 | ✅ |
| Simple app blocking (saved state, several apps in one batch, unblock; a batch and its revert keep firewall rules and DNS entries in place, verified on CHR) 🔌 check the apps really stop on real clients | ROS tls-host + DNS · CMR app classes | 3 | 🟨 |
| Traffic rules (block/limit by client, app, time) | ROS filter + queues + scheduler | 3 | ✅ |
| Ad blocking | ROS `/ip/dns/adlist` | 2 | ✅ |
| Content filtering (family, adult): presets (adult, gambling, family: third-party lists the router fetches, labelled), plus add, enable/disable and remove ad-lists by URL 🔌 add each preset: `name-count` > 0 and memory OK on a small router; `set-adlist` on an https list; a blocked name stops resolving | ROS adlist / DNS | 2 | 🟨 |
| Region (country) blocking | ROS address-lists + tik feed | 4 | ✅ |
| IP groups / port groups | ROS address-lists | 3 | ✅ |
| Device isolation (per client) | ROS bridge filter | 4 | ✅ |
| IDS/IPS (signature-based) | ✗ | – | ➖ |
| Honeypot | ✗ | – | ➖ |
| Threat intelligence feeds (CyberSecure) | tik blocklist into address-list (partial) | 4 | ✅ |
| Security audit (insecure services, unrestricted management services, open DNS resolver, default admin user, UPnP, outdated RouterOS) 🔌 check that an unrestricted service's empty `address` comes back over the API and the finding clears once restricted | tik | 2 | 🟨 |

## Routing
| Feature | Backing | Phase | Status |
|---|---|---|---|
| Port forwarding | ROS NAT dst-nat | 2 | ✅ |
| Hit counters on firewall and port-forward rules 🔌 counters from a real router | ROS `bytes`, `packets` | 2 | 🟨 |
| Static routes | ROS `/ip/route` | 2 | ✅ |
| Policy-based routes | ROS routing rules | 3 | ✅ |
| UPnP / NAT-PMP | ROS `/ip/upnp` | 2 | ✅ |
| Local DNS records | ROS dns static | 2 | ✅ |
| Dynamic routing (OSPF / BGP) 🔌 a router with OSPF/BGP neighbours | ROS (advanced: show only) | 4 | 🟨 |

## Profiles
| Feature | Backing | Phase | Status |
|---|---|---|---|
| Speed limit profiles (client groups) | ROS queues | 3 | ✅ |
| Port profiles | ROS bridge VLAN | 3 | ✅ |
| RADIUS profiles | ROS `/radius` | 4 | ✅ |
| QoS / DSCP rules | ROS mangle + queue tree | 4 | ✅ |

## Hotspot / Guest portal
| Feature | Backing | Phase | Status |
|---|---|---|---|
| Captive portal (branded: title, message and colour written as an escaped `login.html` in its own folder) 🔌 `/file/add` with contents over the API; whether RouterOS serves its built-in status/logout pages for files missing from `tik-guest-html`; trial and voucher logins work | ROS `/ip/hotspot` + custom html | 4 | 🟨 |
| Vouchers (create, print, expiry) | ROS User Manager | 4 | ✅ |
| Terms acceptance / password portal | ROS hotspot | 4 | ✅ |
| Payments (Stripe etc.) | ✗ out of scope | – | ➖ |
| Guest session overview (active guests, vouchers grouped by batch with used state) 🔌 real hotspot guests logged in; a used voucher shows uptime | ROS hotspot active | 4 | 🟨 |

## Control plane / System
| Feature | Backing | Phase | Status |
|---|---|---|---|
| Admin users + roles | tik (own users) + ROS `/user` | 2 | ✅ |
| SSO / cloud account | ✗ local auth only | – | ➖ |
| Sign in with MikroTik account (role from router group, password only in session memory, changes run as that user) 🔌 sign in with a router admin and a read-only user on a CHR | tik + ROS login | 2 | 🟨 |
| Backups (scheduled, download, restore): list verified on CHR; tikontrol downloads its own `tik-*.rsc` exports (admin only, no secrets) through the writer: `/file/read` needs the `ftp` policy, which the reader must not have (verified on CHR, read-only mode can't download); full `.backup` files stay on the router 🔌 restore a backup on a spare router (it restarts) | ROS `/system/backup` + `/export` | 2 | 🟨 |
| Firmware/app updates (channel, auto-update window: daily or weekly check, optional install; on CHR the window fires and logs, and a job without the `policy` permission logs a warning instead of stopping silently: RouterOS gives a job only its creator's rights, and the check needs `policy`, install also `reboot`, which the least-privilege writer lacks) 🔌 on a spare router with internet: a real check and an install + restart, with a writer whose group has policy,reboot | ROS / CMR | 2 | 🟨 |
| Integrations / local API (+ API keys) | tik REST | 4 | ✅ |
| Console (terminal in browser) | ROS (SSH/API terminal) | 3 | ✅ |
| Site settings (name, country, timezone, NTP) | ROS `/system/clock`, ntp | 2 | ✅ |
| SNMP | ROS `/snmp` | 3 | ✅ |
| Remote logging / NetFlow export settings | ROS | 3 | ✅ |
| Data retention settings | tik | 2 | ✅ |
| Trusted HTTPS: local CA (name-constrained) signs a 397-day server cert, auto-renewed; CA download + per-device trust steps | tik `/api/v1/ca.crt` | 2 | ✅ |
| Device auth / SSH settings, service hardening | ROS `/ip/service` | 2 | ✅ |
| HTTPS for WebFig: the router makes its own key + request, tikontrol's local CA signs it, www-ssl on, www off (two Safe apply steps; CHR e2e) | ROS `/certificate/create-certificate-request`, `/certificate/import`, `/ip/service` | 2 | 🟨 |
| Debug tools: ping, traceroute, DNS cache lookup (verified on CHR) | ROS `/ping`, `/tool/traceroute`, DNS cache | 3 | ✅ |
| Packet capture: not offered, because it needs the `sniff` policy, which tikontrol's users must not have (least privilege); use WinBox Tools → Packet Sniffer | ✗ by design | – | ➖ |
| Safe apply (auto-revert) | tik + ROS scheduler | 3 | ✅ |
| "Show in RouterOS" for every object (every router-backed section; read-only commands with secret fields left out, guarded by `tests/ros.test.ts`) 🔌 paste the `proplist=`, `count-only` and `where` forms on a router, incl. dotted wifi fields | tik | 2 | 🟨 |

## Platform
| Feature | Backing | Phase | Status |
|---|---|---|---|
| Multi-site / multi-router (own sealed credentials, data, history and Safe apply per router) | tik | 4 | ✅ |
| Mobile app | ✗ → responsive PWA instead | – | ➖ |
| Responsive layout / PWA install | tik | 1 | ✅ |
| Dark / light theme, or Auto following the OS setting | tik | 1 | ✅ |
| Runs as RouterOS container (arm/v7, arm64) 🔌 an arm/v7 and an arm64 router: the container reaches its own API on 8729 within its memory limit | tik build | 1 | 🟨 |
| Runs on Docker (home server) 🔌 a Docker host reaches a real router through NAT | tik build | 0 | 🟨 |
| One-paste RouterOS installer (`deploy/install.rsc`, checks, api-ssl, App, static lease, DNS) and uninstaller ([INSTALL.md](INSTALL.md)) 🔌 run `install.rsc` and `uninstall.rsc` on a real router | tik + ROS `/app` | 1 | 🟨 |
| Home server in one command (`deploy/selfhost.sh` + `compose.yaml`: finds the router and the LAN address and publishes the port only there, hardened container, prints the link and setup token; update, private backups, a restore that checks the archive and backs up first, uninstall that keeps data unless confirmed; tested end to end with Docker against a local image, including broken and hostile backups) 🔌 run it on a real home server against a real router, and once on Podman | tik + Docker/Podman | 1 | 🟨 |
| CHR dev/test router (`src/scripts/chr.sh`, QEMU) | – | 0 | ✅ |
| "What's new" card once after an upgrade to a new major release (0.Y before 1.0), and from Settings → System → About; highlights match the changelog (`lib/whatsnew.ts`, `tests/whatsnew.test.ts`) | tik | 1 | ✅ |

## UniFi Network 10.1 – 11.1 releases
What each release announcement added, mapped to tikontrol. Rows for features already covered elsewhere point to their section and carry no status of their own, so they are not counted twice.
Sources: the "Introducing UniFi Network" posts for 10.1, 10.2, 10.4, 10.5, 10.6, 11 and 11.1 on blog.ui.com (10.3 has no post; the 10.4 post says Time Machine arrived in 10.3).

Already covered elsewhere: Topology Spotlight (10.6) → Topology · Device Supervisor (10.2) → Topology · Drift Inspector / Blueprints (10.6) → Topology · firewall rule hit statistics (10.5) → Routing · eBGP / OSPF view (10.4) → Routing · Test & Confirm and automatic rollback (10.5, 10.6 management VLAN) → Safe apply · STP edge, Auto STP Edge, BPDU Guard (10.2, 10.5) → Ports STP settings (`edge=auto` is the RouterOS default) · granular bulk updates (10.6) → scheduled fleet updates · roaming insights (10.1) → Client roaming history · enhanced system log filtering (10.1) → Events · Site Manager (10.1) → Sites switcher.

| Release | Feature | Backing | Phase | Status |
|---|---|---|---|---|
| 11 | Network lists from a URL: an IP group filled from an https list the router fetches daily, usable in firewall rules (`url-group`; not in policy routes: RouterOS routing rules have no address-list match) 🔌 a real https list fills the group, refreshes daily, fits in memory on a small router, and a rule using it matches | ROS script + scheduler → address-list | 3 | 🟨 |
| 10.6 | Port lock: lock a bridge port to the one device seen on it (`lock-port`, bridge filter drop in forward and input for any other MAC; refused unless exactly that device is on the port; High risk: the bridge host table only lists recently active devices, so quiet ones behind an unmanaged switch can be cut off; unlock's undo puts the rules back at the top of their chains) 🔌 a second device on the locked port gets no DHCP, LAN or internet; check hardware-offloaded ports between two switch-chip ports | ROS bridge filter | 3 | 🟨 |
| 10.1 | Client tags: up to 8 per client, edited in the client panel, shown on rows, a tag filter and search (server-checked: printable, no bidi/format characters; checked end to end in a browser) | tik (prefs) | 2 | ✅ |
| 11 | Custom device picture: upload a photo to label a device tikontrol doesn't recognise, cropped to 64×64 WebP in the browser; the server takes only PNG/JPEG/WebP data URLs ≤ 12 KB whose bytes match the type (no SVG); checked end to end in a browser. Pictures share the 200 KB prefs limit, so the server takes at most 100 | tik (prefs) | 2 | ✅ |
| 10.5 | Client timeline (client panel tab): joins, leaves, stored events, linked log rows, first/last seen, busiest hours and top destinations by day, with filters (`lib/timeline.ts`, tested) 🔌 a day of real history and flows on a router: traffic and destination entries match the other tabs | tik | 2 | 🟨 |
| 10.6 | Resilience score (dashboard card): which single points of failure are left (second WAN, WAN monitoring, backup age, second DNS server, UPS, firmware, memory), unknown checks left out of the score, and the router itself always named as one (`lib/resilience.ts`, tested) 🔌 a real router with a second WAN, `check-gateway`, a UPS and backups: fields and dates read as expected | tik on ROS data | 2 | 🟨 |
| 10.4 | IPv6 readiness insight: IPv6 off, turned off, missing, or a DHCPv6 client that got no prefix, with the steps to turn it on (`lib/ipv6.ts`, tested) 🔌 `/ipv6/dhcp-client` `status`/`prefix` values on a real ISP line | tik on ROS `/ipv6` | 2 | 🟨 |
| 11 | Topology history ("time machine"): the neighbour set stored on each change (500 change points), a History control in Topology showing the links at a past time and the diff with now, and "appeared / disappeared" Topology events (MAC only in the text, name shown from aliases; at most 8 per change, and a spoofed flood can't evict real neighbours or push Admin events out of the log) 🔌 plug a real MikroTik switch in and out: change points and events appear | tik (stored neighbour snapshots) | 3 | 🟨 |
| 10.4 | Port history: up/down and speed-change events per port from the snapshot's ethernet state and rate (no extra router read), shown in the port panel with link drops in the last 24 h 🔌 unplug a cable and force 100 Mbps on a real port: one event each | tik history on ROS `/interface/ethernet` | 3 | 🟨 |
| 11.1 | Supernets: an optional private address block shared by all sites (server-checked), New Network suggests only free subnets inside it and warns when a subnet overlaps another site (`GET /api/v1/sites/subnets`) 🔌 two real routers as sites | tik (sites) | 4 | 🟨 |
| 11.1 | Blueprints: DNS servers, VLANs, SSIDs and ad-block lists of this site compared with every other site (`GET /api/v1/sites/policy`, no secrets), and Push opens Safe apply on the other site with the same intent (Wi-Fi asks for the password, which is never read back) 🔌 two real routers as sites: push each kind and confirm | tik (sites + intents) | 4 | 🟨 |
| 11.1 | Switch provisioning rules: board match, uplink, access VLAN and tagged VLANs (shared, server-checked); a matching switch gets a one-click Provision that opens Safe apply with `port-profile` intents. Not automatic: every write is still confirmed in the browser 🔌 a real switch as a site: rule matches and the plan sets the ports | tik (sites + port-profile intent) | 4 | 🟨 |
| 10.2 | Enhanced Open (OWE) password-free encrypted Wi-Fi: `security:"owe"` on the `wifi` package only, refused on legacy `wireless`, with a warning that older devices can't see it 🔌 a real AP on the `wifi` package: a phone joins encrypted without a password | ROS wifi security | 4 | 🟨 |
| 11 | Wi-Fi as WAN (`wifi-wan`): a free radio (disabled, no AP on it) joins a hotspot as a station with a DHCP client at a higher route distance than the main WAN, in the WAN list; High risk; refused on a radio that serves an AP; password masked and never in the revert script 🔌 a real AP radio joins a phone hotspot and takes over when the main WAN fails | ROS wifi station + dhcp-client | 4 | 🟨 |
| 10.2 | Firmware rollback (`firmware-rollback`): offered for each older `routeros-<version>.npk` already in the router's files, High risk, reboots, no automatic way back; tikontrol never downloads packages 🔌 on a CHR: the `package` file type, and `/system/package/downgrade` over the API without a prompt | ROS `/system/package/downgrade` | 4 | 🟨 |
| 10.6 | Nightly channel optimisation (`wifi-night-optimise`): a daily scheduler `tik-chanopt` running a fixed script that restarts each radio on automatic channel, so it picks the least busy one; clients drop for a few seconds at that time 🔌 a real AP on the `wifi` package: the script runs and the channel changes | ROS wifi + scheduler | 4 | 🟨 |
| 10.4 | UPS thresholds (`ups-thresholds`): time on battery and minimum runtime before the router hibernates, each a number of minutes or never, High risk when a short offline time or a long minimum runtime would take the router down on a power blip, with undo 🔌 a real USB UPS: confirm what `0s` and `never` mean for `offline-time` and `min-runtime` (the manual was unreachable, so the help text is from the older manual) and that the router hibernates at the threshold | ROS `/system/ups` | 4 | 🟨 |
| 10.2 | Digital twin (Topology → Rack): this router, the device in front of it and the MikroTik devices heard over MNDP/LLDP drawn as rack units with their front-panel ports, cables between the ports (link state, speed, slow links and 24 h link drops), a health panel per unit (RouterOS and firmware version, CPU, memory, temperature, power draw, PoE budget) and per cable (speed, duplex, traffic, errors), and blast radius (what goes offline, or only loses the internet, with a unit or cable); 19-inch or 10-inch rack, with a warning for gear too wide for 10-inch (`lib/twin.ts`, tested) 🔌 a real MikroTik switch and AP behind the router, including a daisy chain: cables land on the right ports and link drops show | tik on ROS `/ip/neighbor`, ethernet monitor, `/system/health`, PoE monitor | 3 | 🟨 |
| 10.4 | Digital twin: third-party appliances (modem, unmanaged switch, patch panel, NAS, server, UPS, power strip) placed by hand and cabled to a port, smart grouping by role, and your own rack order; saved in tikontrol's shared prefs and checked by the server (`twin`), never sent to a router (checked in a browser on sample data) | tik (prefs) | 3 | ✅ |
| 11.1 | Guest-managed private passwords (guests create their own PPSK and VLAN) | ✗ needs a guest-facing write path; out of scope for a home router | – | ➖ |
| 11.1 | Hotspot fields linked to property management systems | ✗ out of scope (commercial) | – | ➖ |
| 11 | Matter and Thread devices in the topology | ✗ no RouterOS source | – | ➖ |
| 11 | AI explanations for threat signatures (subscription) | ✗ no IDS | – | ➖ |
| 11 | SD-WAN application routing across sites | ✗ beyond site-to-site VPN and policy routes | – | ➖ |
| 10.6 | Multicast Suppressor, Link Debounce (10.5), AP name broadcasting (10.1) | ✗ UniFi device firmware features with no RouterOS setting | – | ➖ |
| 10.4 | 4G/5G radio telemetry and LEO satellite RF view (10.1) | ✗ needs cellular/satellite hardware we don't target | – | ➖ |
| 10.1 | Gateway high availability (shadow gateway) | ✗ see Shadow mode above | – | ➖ |

## Gaps from the December 2026 audit
UniFi Network 10.x–11.1 features (and its companion apps) that had no row above, from a feature-by-feature check on
2026-12-16. Most sources were search summaries of help.ui.com and blog.ui.com, so check a row against the UniFi docs
before building it. Each row names the RouterOS feature that could back it.

| Area | Feature | Backing | Phase | Status |
|---|---|---|---|---|
| Radios / WiFi monitoring | Time Machine for Wi-Fi radios: history of each radio's channel, width, tx power, noise and client count, with a time slider (10.6). Sampled by the server from each snapshot's radio monitor, one point per radio every 10 minutes, 7 days and 16 radios at most, kept in `history.json` and pruned by data retention (`src/server/src/wifiwatch.rs`, `GET /history/radios`); Radios → Time Machine has the slider and the channel changes (`lib/wifiwatch.ts`, tested) 🔌 a real AP on both packages: check the monitor's `channel` text (frequency, `Ceee` width pattern, `(NdBm)` tx power on legacy), `noise-floor` and `registered-clients` on legacy, and whether the wifi package's monitor reports `tx-power`, `registered-peers` or any noise field at all | tik history on ROS `/interface/wifi` or `/interface/wireless` monitor + reg-table | 3 | 🟨 |
| Dashboard | WiFi Doctor (10.1): checks the Wi-Fi config for problems (2.4 GHz at 40 MHz, old WPA/TKIP or different security per band, WPA3 with PMF off, a radio on a DFS channel with no fallback, overlapping or shared 2.4 GHz channels, 802.11b minimum rate, an open SSID that isn't a guest or hotspot network, WPS on) on both Wi-Fi packages, with plain explanations in the Dashboard's health checks and on Settings → WiFi; fixes go through Safe apply (`wifi-radio`, `wifi-network`, `wifi-tuning` incl. `wps`) 🔌 the `wps-mode` / `security.wps` values a real AP reports (whether a wifi-package AP leaves `security.wps` out when it is push-button, the default: WiFi Doctor reads a missing value as on), and each fix applied and reverted on a legacy and a wifi-package AP | tik on ROS wifi/wireless config (lib/wifidoctor.ts) | 3 | 🟨 |
| Ports | SFP/transceiver details: module vendor, part number, type, wavelength, temperature, supply voltage, rx/tx optical power, with a warning below -20 dBm rx or at 70 °C (one `monitor once` of the SFP/combo ports only, found by `default-name`, explicit `sfp-*` proplist and filtered again in code, no serial number; `src/ui/src/lib/sfp.ts`) 🔌 a board with an SFP cage and a module: check the `sfp-*` field names and units over the API, an empty cage, and a module without DDM | ROS `/interface/ethernet/monitor` `sfp-*` fields | 2 | 🟨 |
| Ports | Cable test: cable diagnostics per copper port (pair status and fault distance; one run with `once`, only when the user confirms that the port's link drops; admin + read-write mode, runs as the writer like the Wi-Fi scan; the port must be in the router's ethernet list, SFP cages refused by `default-name`, combo ports allowed with a note; one test per admin every 2 s) 🔌 a physical copper port: check that `cable-test … once` returns, the `status`/`cable-pairs` fields, how long the link drops, and whether the reader's `test` policy alone would be enough | ROS `/interface/ethernet/cable-test` (hardware dependent) | 3 | 🟨 |
| Ports | Jumbo frames and flow control per ethernet port (`set-port-frames`: MTU 1280 up to the L2 MTU, L2 MTU up to the port's `max-l2mtu`, flow control on/off/auto; only fields the router reports; separate sets ordered so the MTU always fits (raise L2 MTU first, lower MTU first) with an exact undo in reverse; L2 MTU at least MTU + 4 when the port or its bridge carries VLANs; a bridge-member warning; High risk with the management-port warning) 🔌 a physical port: set L2 MTU 9216 / MTU 9000 and flow control, check the link and that the 5-minute revert restores them; a switch chip without flow control | ROS `/interface/ethernet` `mtu`/`l2mtu`, `rx-flow-control`/`tx-flow-control` | 4 | 🟨 |
| Networks | Rogue DHCP server detection: alert when an unknown DHCP server answers (Alarm Manager `rogueDhcp`, Settings → Networks shows unknown servers and turns the alert on through Safe apply `dhcp-alert`, Medium, valid server = the router's own MAC on that interface) 🔌 a second DHCP server on a real LAN shows up in `unknown-server` and fires the alarm; check the `valid-server`/`unknown-server` property names and list format | ROS `/ip/dhcp-server/alert` (read-only detect; enabling it is a write) | 3 | 🟨 |
| Networks | DHCP Guarding: block DHCP offers except from trusted ports (Ports page: pick trusted ports on the port drawing, auto-suggests the port toward the DHCP server and WAN/uplinks; High risk, exact undo; turning it off or choosing trusted ports is refused over MCP) 🔌 on a CRS3xx and a hAP: check the field names `dhcp-snooping` (bridge) and `trusted` (bridge port), that a rogue server on an untrusted port is blocked while this router's own DHCP server still answers with no trusted port, whether hardware offload stays on for the hw=yes ports, that a router getting its own address by DHCP on the bridge keeps it, and whether DHCP packets that already carry Option 82 (from a downstream switch or relay) are dropped on untrusted ports | ROS bridge `dhcp-snooping=yes` with `trusted=yes` on uplinks | 3 | 🟨 |
| Client Devices | IP conflict detection: "multiple devices are using the same IP" (per interface: one IP with two MACs in ARP or in bound leases; ARP and lease disagreeing is a *possible* conflict because MAC-NAT repeaters do that; a device with a fixed address or static ARP entry inside that interface's DHCP pool, only when ARP, leases and pools were all read), as Alarm Manager `ipConflict` 🔌 two real devices on one address and a fixed-IP device inside the pool raise it, and normal lease churn doesn't | tik on ROS ARP + leases (`src/server/src/detect.rs`); ROS `/ip/dhcp-server` `conflict-detection` | 2 | 🟨 |
| Client Devices | Lock client to AP: pin a Wi-Fi client to one access point (client drawer → Settings → Lock to access point; Safe apply `wifi-ap-lock` / `remove-wifi-ap-lock`, High, web only (MCP refuses), unicast MACs only: an accept entry on that interface and a reject entry for the MAC everywhere else, tagged `tik:aplock:<MAC>`, on top of the access list, refused while any other access-list entry has that MAC and the other per-client entries refuse a locked device, exact undo incl. an earlier lock back on top; legacy CAPsMAN radios use their own access list (warned); tested) 🔌 on both packages a locked phone joins only the chosen interface and is refused on the other band; on a CAPsMAN controller (wifi package) that `interface=` matches a CAP interface; that `place-before` puts both entries on top | ROS wifi/wireless access-list: accept the MAC on that AP's interface, reject it everywhere else (CAPsMAN/CMR for remote APs) | 4 | 🟨 |
| WiFi settings | Multicast to Unicast ("Multicast Enhancement") per SSID (SSID → Tuning; multicast-helper / configuration.multicast-enhance) 🔌 apply on a real AP and check the router accepts the property name | ROS legacy `wireless` `multicast-helper=full`; on the `wifi` package, check whether there is an equivalent | 4 | 🟨 |
| WiFi settings | Minimum data rate per band (raises the basic rate, drops legacy 802.11b, makes clients roam earlier) (SSID → Tuning; legacy rates only) 🔌 apply on a real AP and check the router accepts the property name | ROS legacy `basic-rates-*`/`supported-rates-*`; the `wifi` package has much less rate control (check) | 4 | 🟨 |
| WiFi settings | PMF (802.11w): Protected Management Frames, set to required, optional or off (SSID → Tuning; security profile or security.management-protection) 🔌 apply on a real AP and check the router accepts the property name | ROS legacy security-profile `management-protection`; `wifi` `security.management-protection` | 3 | 🟨 |
| WiFi settings | DTIM period and group rekey interval (SSID → Tuning; DTIM on the wifi package only) 🔌 apply on a real AP and check the router accepts the property name | ROS `wifi` `configuration.dtim-period`, `security.group-key-update`; legacy `group-key-update` (check DTIM on legacy) | 4 | 🟨 |
| WiFi settings | Proxy ARP (the AP answers ARP for its clients) and UAPSD | ✗ mostly: ROS `arp=proxy-arp` is per interface at L3 and does not do the same thing; I found no UAPSD knob | – | ➖ |
| WiFi settings | Minimum RSSI per SSID or radio: disconnect clients below a signal level. Per interface in the SSID editor (Advanced: off or -90 to -50 dBm), read from the tik:sigrange:<if> access-list rule; also in the client drawer's 2.4 GHz fix. 🔌 check on both packages that the accept rule with `signal-range` plus the reject rule disconnect weak clients only, and that removing it restores access. | ROS access-list `signal-range` (+ `allow-signal-out-of-range`) | 3 | 🟨 |
| WiFi settings | WPA2/WPA3-Enterprise SSID with a RADIUS-assigned VLAN (802.1X Wi-Fi) (Settings → WiFi → WPA-Enterprise; Safe apply `wifi-enterprise`, High: a `/radius` entry for service wireless only when the router has none, the secret masked everywhere and never stored or in the undo; legacy: key-less profile `tik-eap` with `eap-methods=passthrough`, `vlan-mode=use-tag` only with a default VLAN; wifi package: `security.authentication-types=wpa2-eap,wpa3-eap` and `datapath.vlan-id` as the default VLAN; `remove-wifi-enterprise` goes back to the stored password; MCP refuses both; tested) 🔌 a RADIUS server (e.g. FreeRADIUS) on both packages: a phone logs in with PEAP and lands on the VLAN from `Tunnel-Private-Group-ID` / `Mikrotik-Wireless-VLANID`; check whether the wifi package also needs `security.eap-methods` or `/interface/wifi/aaa` settings, that the RADIUS VLAN applies only with `datapath.bridge` set, that legacy security profiles accept `comment`, and on legacy that a RADIUS VLAN applies with `vlan-mode=use-tag` + `vlan-id` and is ignored without it | ROS `wifi` `security.authentication-types=wpa2-eap,wpa3-eap` + `/interface/wifi/aaa`; legacy `eap-methods=passthrough`; VLAN from RADIUS attributes | 4 | 🟨 |
| WiFi settings | Wireless meshing / wireless uplink between APs: Settings → WiFi adds a hidden uplink SSID in this router's LAN bridge (`wifi-mesh-uplink`, High risk, web only, exact undo; removing it is web only too) and gives a copyable RouterOS script that puts a second MikroTik AP in station-bridge mode; the APs on the uplink show with signal and rate 🔌 a second AP (legacy wireless and wifi package) joins as station-bridge with the script, its clients get addresses from the main LAN, the signal shows, and the undo removes the uplink | ROS `wifi` station-bridge, legacy `station-bridge` to a virtual AP; CAPsMAN over a wireless backhaul not covered | 4 | 🟨 |
| Alarm Manager | More alarm triggers: rogue DHCP, IP conflict, loop detected, PoE fault (short circuit, overload, bad voltage), VPN user connected/disconnected (PPP; WireGuard connects on a handshake within 3 min and disconnects after 10 min without one), RouterOS and RouterBOOT firmware update available (versions compared numerically, only what the router already knows, never a check-for-updates). One alert per interface for rogue DHCP and IP conflicts, the list in the alert's local detail; a loop alert clears 15 min after the last sighting. Pure detectors in `src/server/src/detect.rs` 🔌 a real port loop (`loop-protect-status` value), a real PoE short or overload (`poe-out-status` values), a real L2TP/WireGuard client connecting and leaving | ROS `/ip/dhcp-server/alert`, ethernet `loop-protect-status`, `/interface/ethernet/poe/monitor` `poe-out-status`, `/ppp/active`, WireGuard peer `last-handshake`, `/system/package/update`, `/system/routerboard` | 2 | 🟨 |
| Alarm Manager | Admin sign-in from a new address: a tikontrol sign-in from an address not seen for that user before (first sign-in only remembers) | tik | 2 | ✅ |
| Alarm Manager | STP topology change alarm (stpChange: a bridge port in both polls took another role; link up/down alone doesn't count; held 10 min after the last change) 🔌 check that `/interface/bridge/port/print` returns `role` over the API (else the rule is not evaluated) and pull the root port's cable on a switch with two uplinks: one alert, cleared 10 min later | ROS bridge port `role` between polls | 3 | 🟨 |
| Alarm Manager | Rogue AP detection: an unknown AP broadcasting our SSID or spoofing our BSSID (Alarm Manager `rogueAp`: one alert per spoofed radio plus one for all look-alikes with the list in its detail, held an hour so it clears after 1-2 scans without them; hidden SSIDs, radar channels and CAPsMAN radios don't count as spoofing; Radios → Rogue AP watch. Data only from scans: the manual neighbour scan, or an opt-in background scan every 15 min to 1 day, off by default, turned on with an explicit confirm, admin, read-write with a stored writer (turned off again when that goes), runs as the writer; trusted BSSIDs for the user's other APs; a scan counts for a day; pure detector in `src/server/src/wifiwatch.rs`, tested) 🔌 a real AP on both packages: whether `scan … background=yes` exists and really keeps clients connected (else the background scan must stay off on that radio), the scan row field names (`address`, `ssid`, `channel`), and a second AP with our SSID raising the alert. The legacy snooper wasn't used: it takes the radio off-channel too | ROS legacy `/interface/wireless/snooper` or a scheduled `scan` (a scan disconnects clients, so it must be opt-in) | 4 | 🟨 |
| System Log / Events | Traffic logging per firewall or zone rule (CyberSecure → Traffic Logging), shown in Events and sent to SIEM (Security → Firewall rules → Log; lines in Events as Security, newest 100; exact undo by `.id`) 🔌 check that `set [find .id=*N]` works in the revert script, that log lines carry topic `firewall` and start with the prefix, and that the remote syslog row forwards them | ROS filter `log=yes` + `log-prefix=tik-…`, logging action → remote syslog | 3 | 🟨 |
| System Log / Events | tikontrol's own admin activity log sent to SIEM/syslog (sign-ins and Safe apply changes). The remote syslog row covers the router only. Opt-in (Settings → System → Remote logging), UDP/TCP to private addresses only, TLS verified; rate-limited 🔌 send to a real collector (rsyslog, Graylog or a SIEM) over UDP, TCP and TLS and check it parses RFC 5424 with octet counting | tik (syslog/RFC 5424 over UDP, TCP or TLS) | 3 | 🟨 |
| Networks | VLAN-only network (no router IP and no DHCP: the gateway is another device, or the VLAN is L2 only) 🔌 a VLAN-only network crosses two tagged ports with VLAN filtering on | ROS bridge VLAN entry + `/interface/vlan` without `/ip/address` | 3 | 🟨 |
| Networks | DHCP relay to an external DHCP server per network (Edit network, when this router serves no DHCP there) 🔌 a device on that network gets a lease from the outside server | ROS `/ip/dhcp-relay` | 4 | 🟨 |
| Networks | Ping conflict detection before handing out a lease (Edit network) 🔌 an address answering ping is skipped | ROS `/ip/dhcp-server` `conflict-detection=yes` | 3 | 🟨 |
| Networks | Router as NTP server, handed out over DHCP (Network-wide options) 🔌 a device gets the gateway as NTP server and syncs from it | ROS `/system/ntp/server` + dhcp-server network `ntp-server` | 3 | 🟨 |
| Networks | Internet access on/off per network, also for existing networks (Edit network) 🔌 a device there reaches the router and LAN but not the internet, over IPv6 too (`/ipv6/firewall/filter`, also when IPv6 is turned on later) | ROS filter forward `out-interface-list=WAN` drop for that network | 3 | 🟨 |
| Networks | One-way isolation for IoT ("others can reach it, it can't reach them": a forward drop for new connections out of the network, replies still flow), as a choice on New network and changeable on existing tikontrol networks (Edit network, `set-network-isolation`, exact undo, tested) 🔌 a phone on the LAN opens a device on the IoT network, that device can't open a connection back, and both still reach the internet and the router's DNS/DHCP; on a network with IPv6 the same holds over IPv6 (`/ipv6/firewall/filter` rules), and a disabled isolation rule comes back disabled on revert | ROS filter forward `in-interface=<vlan> out-interface-list=!WAN connection-state=new` drop | 3 | 🟨 |
| Networks | IoT network preset: network (one-way isolated) + its own WPA2 Wi-Fi on that VLAN (2.4 GHz by default, client isolation off) + optional mDNS repeater, one Safe apply (`wifi-guest` with `vlan`, tested) 🔌 on both Wi-Fi packages: the virtual AP joins the bridge with that PVID (wifi package: `datapath.bridge` + `datapath.vlan-id` on the virtual AP give a dynamic bridge port with PVID = that VLAN; legacy: a static bridge port), a 2.4 GHz-only device joins and gets an address from the IoT network, casting is found from the LAN with the mDNS repeater on, and removing the SSID removes its bridge port | ROS composite: VLAN network + virtual AP + bridge port `pvid` + `/ip/dns mdns-repeat-ifaces` | 3 | 🟨 |
| Clients | Move a device to another network in one click (client drawer): Wi-Fi → per-client VLAN override, wired → its port's PVID, refused when other devices share that port or it is this browser's own device; only networks on the device's bridge are offered (`lib/iot.ts`, tested) 🔌 a Wi-Fi client reconnects onto the IoT VLAN; a wired device alone on a port moves with the PVID change (VLAN filtering on) | ROS wifi access-list `vlan-id` / bridge port `pvid` | 3 | 🟨 |
| Internet (WAN) | IGMP proxy for ISP IPTV (common with European ISPs) (ISP extras) 🔌 a TV box on the LAN plays a multicast channel; turning it off removes the proxy and firewall rules | ROS `/routing/igmp-proxy` (upstream = WAN or IPTV VLAN) | 4 | 🟨 |
| Internet (WAN) | WAN MAC address clone (ISP extras) 🔌 the ISP hands out an address to the cloned MAC; "use the port's own MAC" restores it | ROS `/interface/ethernet set mac-address=` | 3 | 🟨 |
| Internet (WAN) | DHCP client options for the ISP: option 60 vendor class, 61 client-id, 77 user class, often with 802.1p CoS on the WAN VLAN (some EU fibre ISPs require them). Options done (ISP extras); CoS still to do 🔌 the ISP's DHCP server answers with the options set | ROS `/ip/dhcp-client/option` + `dhcp-options=`; CoS via bridge filter or mangle `set-priority` on the WAN VLAN | 4 |🟨 |
| Internet (WAN) | Custom WAN SLA probes (Internet → SLA probes): ping or TCP-connect target, interval, loss/latency thresholds per WAN, optionally pinned to the WAN (a /32 route via `<gw>%<wan>` plus a blackhole fallback at distance 254; public targets only); status, loss and latency shown read-only. Measuring only, no scripts: switching stays with check-gateway. Pinned probes are web-only (not proposable over MCP) 🔌 the thresholds (`thr-loss-percent`, `thr-avg`, `thr-tcp-conn-time`) are accepted, the probe goes down when the WAN's target stops answering, and the status/loss/rtt fields show | ROS `/tool/netwatch` (icmp/tcp-conn with thresholds) + /32 route + blackhole | 3 | 🟨 |
| Internet (WAN) | Load-balancing weights per WAN, with sessions kept on one WAN (Internet → Load-balancing weights, High risk): 2-4 WANs, weights 1-10, gateways bound to their WAN (`<gw>%<wan>`), LAN networks never balanced, IPv4 only, web-only (not proposable over MCP); refused when other mangle rules mark connections or routing or end prerouting first 🔌 two WANs on CHR: new connections split by weight, a port forward answers on the WAN it came in on, LAN-to-LAN and VLAN traffic untouched, a dead WAN's connections move to the other table route, FastTrack exemption works, and turning it off removes every `tik:pcc` row | ROS PCC mangle (`per-connection-classifier=both-addresses` with weighted buckets) + connection/routing marks + a fib table per WAN | 4 | 🟨 |
| Internet (WAN) | PPPoE MTU and MSS clamping (ISP extras) 🔌 1500 with an RFC 4638 ISP; a site that hung on load now opens with clamping on | ROS pppoe-client `max-mtu`/`max-mru`, ppp profile `change-tcp-mss`, or mangle `change-mss` | 3 | 🟨 |
| Internet (WAN) | Third-party Dynamic DNS (Cloudflare, DuckDNS, No-IP, dyndns2). `/ip/cloud` only gives `*.sn.mynetname.net`. Settings → Internet → "Dynamic DNS with another provider" (`ddns.rs`): off by default and labelled as an outbound call; the tikontrol server sends only the router's public IPv4 (from `/ip/cloud` or a DHCP/PPPoE WAN; private and CGNAT never) and the token, over HTTPS with certificate checks, when the address changes and weekly; the token is sealed like router passwords and never returned; failures back off 1 min → 6 h, a refused token waits 6 h. Tested with a mock HTTP server 🔌 a real Cloudflare token (zone DNS edit), a DuckDNS name and a dyndns2 account (No-IP or Dynu) each update once and then stay quiet until the WAN address changes; check Cloudflare's PATCH answer and the dyndns2 `good`/`nochg` words | tik server update (token sealed like router credentials) | 3 | 🟨 |
| Routing | Custom NAT rules page (source NAT/masquerade per network, 1:1 NAT, hairpin/NAT loopback for port forwards): every NAT rule listed in order (comments as text), `source-nat` (masquerade or src-nat to one of the router's own addresses, out of an existing interface list; High risk off the WAN list), `one-to-one-nat` (netmap pair, refused on the router's own address), `hairpin-nat` for a tikontrol port forward (refused on any port the router answers on for that protocol; removing the forward removes its loopback too), each before the first rule of its chain, duplicates and clashes with other rules refused, `remove-nat` puts rules back in place 🔌 on a real router: a masqueraded VLAN browses, a spare public address reaches its device both ways, a LAN phone opens a forwarded port through the DDNS name | ROS `/ip/firewall/nat` srcnat/masquerade, `netmap`, hairpin srcnat | 3 | 🟨 |
| Routing | DNS policies beyond A records: CNAME, MX, TXT, SRV and Forward Domain (conditional forwarding). Settings → Routing adds and removes them through Safe apply (`intents/dns.rs`, tested); forwarding warns that the other server sees those names 🔌 add each type on a CHR, resolve it from a client, remove it | ROS `/ip/dns/static` type CNAME, MX, TXT, SRV, FWD | 2 | 🟨 |
| Routing | Domain-based policy routes (UniFi Traffic Routes by domain: "send example.com over WAN2/VPN"). Settings → Routing → Domain routes (`intents/domainroute.rs`, `domain-route` / `remove-domain-route`, exact undo, web-only over MCP): per route one `type=FWD match-subdomain=yes address-list=tik-droute-<name>` entry per domain, mark-connection + mark-routing in prerouting, a `tik-droute-<name>` table with one default route (a WAN's `<gw>%<wan>` with check-gateway, or a tikontrol VPN client), FastTrack exemption. Private, CGNAT and the router's own LAN networks (`tik-droute-<name>-lan`, like `tik-pcc-local`) and `dst-address-type=local` are never marked, whatever DNS answers. Refused when `/ip/dns/static add` has no `address-list` (checked with `/console/inspect` in the preview), for public suffixes (co.uk, github.io, duckdns.org, …), when the router doesn't answer DNS, next to weighted load balancing (`tik:pcc`) or other marking mangle rules, and out of a WAN while a VPN kill switch is on (the kill switch refuses the other way round); warns that only devices using the router for DNS follow it and points at Stop DNS bypass 🔌 on RouterOS 7: `address-list=` on a FWD entry fills the list (and which version added it), a LAN device's connections to the domain leave by WAN2 / the VPN, others by WAN1; check whether `/routing/rule` src rules of a VPN client win over the routing mark; removing deletes the dynamic list entries; `/console/inspect request=child path=ip,dns,static,add` answers for the reader user; with the chosen WAN down the domains are unreachable (no fallback, the plan warns) | ROS `/ip/dns/static type=FWD address-list=` → mangle connection/routing marks → own fib table | 3 | 🟨 |
| VPN | Kill switch for VPN-client policy routes: selected clients lose internet when the tunnel is down instead of falling back to the WAN (`vpn-kill-switch` per tikontrol VPN client: blackhole default at distance 250 in `tik-vpn-<name>`, tagged `tik:killsw:<name>`, exact undo; IPv4 only, the plan warns that IPv6 still uses the main table) 🔌 on a real router: disable the tunnel, a routed device gets no internet while others keep it; `blackhole=yes` accepted over the API | ROS routing table with only the tunnel route + `blackhole` default at a higher distance | 3 | 🟨 |
| VPN | Teleport-style invites: a one-time link that expires (UniFi: 24 h, one device) and gives a new device its VPN profile, opened in the companion app or the OS VPN client. From Add device (`invites.rs`): the keys are made in the admin's browser and the peer added through Safe apply as before; "Send a one-time link" hands the finished profile to the server, sealed like router passwords, and returns `https://<tikontrol>/invite#<token>` once (token in the fragment: 256 random bits, only its SHA-256 stored, 1 h-7 d, 24 h by default). The public page posts the token once: rate-limited by a limiter of its own (guessing links can't lock out sign-in), no session, one answer for invalid/used/expired, profile only once the peer is on the router and enabled (read with the reader, nothing written), then erased. QR code and `.conf` download as in Add device, so the desktop companion picks it up. Revoking deletes the invite and offers `remove-wireguard-peer`. Tests: expiry, reuse, enumeration, rate limit ⚠️ the profile, private key included, is stored sealed on the server until the link is used, revoked or expires (docs/PLAN.md §3); to open links from outside, expose only `/invite` and `POST /api/v1/invites/redeem` through a reverse proxy, never the rest of tikontrol 🔌 a phone opens a real link over the LAN and through such a proxy, imports the profile and connects; a second open is refused | tik (expiring one-time WireGuard profile) | 3 | 🟨 |
| VPN | OpenVPN site-to-site (only WireGuard and IPsec are tracked). VPN → OpenVPN site-to-site (`intents/vpn.rs`): on the server router `ovpn-client-certificate` (a `tik-ovpn-site-<name>` certificate signed by `tik-ovpn-ca` on the router, exported with `export-passphrase` so its key leaves the router only encrypted) plus `ovpn-site` (a `/ppp/secret` service ovpn with fixed tunnel addresses and `routes=` to the site's subnets), one Safe-apply batch with exact undo; `GET /api/v1/tools/ovpn-bundle` downloads CA + certificate + encrypted key as one PEM and refuses a key that isn't encrypted; the passphrase is generated (20 characters) by default, a typed one needs 20+, and after the download the page offers `remove-ovpn-site-key` (deletes the exported `.key` file; not revertible, the key stays in /certificate). On the other router, after importing the bundle by hand (documented step: tikontrol doesn't upload files or send the passphrase), `ovpn-client` (verify-server-certificate=yes, routes). All web-only over MCP 🔌 on two CHRs: the export writes `<file>.crt` and an encrypted `<file>.key` (PKCS#8 or `Proc-Type: 4,ENCRYPTED`), `/certificate/import` of the bundle gives the key (K flag), `routes="<net> <gw> 1"` is accepted on the secret, `cipher=aes256-gcm auth=sha256` connect (and which cipher `export-passphrase` encrypts the key with: PEM `DEK-Info` or PKCS#8 PBES2 AES-256), the client refuses a server with another CA, and `require-client-certificate=yes` then works | ROS ovpn-server + ovpn-client with certificates | 4 | 🟨 |
| VPN | Site Magic: automatic mesh of site-to-site tunnels between all of the user's sites, with subnets exchanged automatically. VPN → Site Magic: `sitemagic.rs` plans a full mesh or hub and spokes from every site's snapshot (pure, tested): LAN subnets (private, not WAN or WireGuard), endpoint (IP → Cloud DDNS name, else a really public address), one /30 per link from a reserved range (default 10.255.252.0/22; adding a site keeps the existing links), allowed-address = link /30 + the peer's LANs (through the hub for spokes), routes to them; refuses overlapping subnets, a range that overlaps a site, and sites the others must dial without an endpoint. Links keep their /30 when sites come and go (read back by peer key). Applied site by site, each through that site's own Safe apply with exact undo (`intents/sitemagic.rs`): `site-magic-key` (interface `tik-magic`, key pair made on the router, UDP accept on input after drop-invalid and tikontrol's own drops, before the final drop), then `site-magic` (replaces `tik:magic` addresses, peers and routes; the undo re-adds the old rows as read, `disabled` included), `remove-site-magic` (removes them, disables the interface; the undo restores the previous on/off state). The server refuses non-private allowed subnets and routes, a route outside its peer's subnets, overlapping peers, public-looking but private/reserved/documentation endpoints, and anything overlapping the router's addresses, other routes or DHCP pools. Devices routed through a tikontrol VPN client (with or without its kill switch) don't reach the other sites. All three are High risk and refused over MCP; the page orders the steps (keys first, the main router last in each round) 🔌 three CHRs: keys are generated on each, a mesh and a hub come up (handshakes, pings between LANs), the undo of each step restores the router, a /30 transfer address and `endpoint-address` as a DDNS name are accepted | tik across sites → ROS WireGuard + routes per site (Supernets already prevent overlaps) | 4 | 🟨 |
| Security / CyberSecure | Enforce SafeSearch / YouTube Restricted Mode for the whole router (Settings › Security › DNS protection; per network is not possible with one router resolver) 🔌 a device gets forcesafesearch.google.com for www.google.com and google.de (regexp entry), and restrict.youtube.com for YouTube | ROS `/ip/dns/static` CNAME (or FWD) to forcesafesearch.google.com, strict.bing.com, restrict(moderate).youtube.com, safe.duckduckgo.com | 3 | 🟨 |
| Security / CyberSecure | Force local DNS / stop DNS bypass: redirect port 53, block DoT 853 and known DoH resolvers, so ad blocking and content filtering can't be skipped (IPv4; IPv6 DNS is not redirected) 🔌 `nslookup example.com 9.9.9.9` from the LAN is answered by the router, DoT to 1.1.1.1:853 fails, Firefox turns its DoH off | ROS dst-nat `dst-port=53 to router`, filter 853, address-list of DoH endpoints | 3 | 🟨 |
| Profiles | Granular admin roles: View only, Hotspot operator (voucher batches only), Site admin (applies changes and tikontrol's schedules, no users, credentials, tokens, alert channels or backups) and Admin, assigned in Settings → Control Plane (a role change ends that user's sessions); every signed-in route is listed with its least role in `roles.rs` and checked before it runs, unlisted routes refused (table-driven test: every route × every role); MCP tokens act with their owner's current role. Per-site access and custom permission sets are not done | tik | 3 | ✅ |
| Control plane / System | MFA for sign-in (TOTP and/or WebAuthn passkeys). UniFi requires MFA for cloud accounts and offers it for local ones. Optional TOTP (RFC 6238) for tikontrol accounts: set up in Settings → Control Plane with a QR code, 8 one-time recovery codes, a second sign-in step with no session until the code, replay and rate limits. MikroTik-account sign-ins stay with the router. Passkeys not done. | tik | 2 | ✅ |
| Control plane / System | Off-router backup copies with retention: the router exports `tik-auto.rsc` daily or weekly (`backup-schedule`), tikontrol checks hourly and keeps the last N (1-30, default 7) copies on its own storage, encrypted at rest, at most 48 MB, an identical copy not kept twice; download and delete for admins (`backups.rs`, tested with a stand-in router). Exports leave out passwords and keys; full `.backup` files stay on the router 🔌 on a CHR with a write user that has the `ftp` policy: the scheduled job writes tik-auto.rsc, tikontrol copies it within the hour and the download matches the router's file | tik + ROS `/file/read` (writer with `ftp`) | 3 | 🟨 |
| Control plane / System | UI language / localisation (UniFi ships many languages; the owner asked for European users). Partial: shell + System translated. English, Slovak, Czech and German; picked in Settings → System → Language, stored per browser (`tik.lang`), else the browser's language, else English; sets `<html lang>`. Translated: navigation, top bar, sign-in screen, Safe apply dialog and banner, common buttons, Settings menu and Settings → System. Other pages stay English until moved to `t()` page by page (`lib/i18n.ts`, typed keys and params; test: every language has every key with the same params). The legal notice stays English only | tik i18n (no library) | 3 | 🟨 |
| Hotspot / Guest portal | Pre-authorization access (walled garden): hosts (`example.net`, `*.example.net`), public networks (/8 or smaller; never private, CGNAT, link-local, loopback or the router's own addresses) and address lists reachable before login, added and removed on Hotspot › Guest portal (`intents/hotspot.rs`, tested; web UI only, not from MCP) 🔌 on a CHR with a guest client: an allowed host opens before login over HTTP and HTTPS, an allowed network answers ping, removing it closes it again, and dynamic entries RouterOS adds stay out of the list | ROS `/ip/hotspot/walled-garden`, `/ip/hotspot/walled-garden/ip` | 4 | 🟨 |
| Hotspot / Guest portal | RADIUS and external-portal authentication for guests (Hotspot › Guest portal › Guest login; `intents/hotspot.rs`, tested). `hotspot-radius` (High): a `/radius` entry with `service=hotspot` only when the router has none for that server, the secret masked everywhere, never stored, read back or in the undo, then `use-radius=yes` and `radius-accounting` on the guest profile; `remove-hotspot-radius` turns it off and leaves the entry. `hotspot-external-portal` (High, warns that guests go to a third party): the guest folder's `login.html` redirects to an https URL (no credentials, no control characters, nothing to escape) with `$(mac-esc)`, `$(ip)` and `$(link-login-only-esc)` (not the page the guest was opening), and the portal host goes into the walled garden (`tik:portal:<host>`) by name (`walled-garden`, HTTP) and by address (`walled-garden/ip` with `dst-host`, HTTPS; warns that this opens every site on a shared or CDN address); an enabled entry for the host is reused; `remove-hotspot-page` takes them out. Both refused over MCP; hotspot operators can't apply them 🔌 check on a CHR that `walled-garden/ip` accepts `dst-host` and lets an https portal through before login, and that `$(mac-esc)` and `$(link-login-only-esc)` expand in a custom `login.html`; on a CHR with a guest client and a RADIUS server (e.g. FreeRADIUS): a RADIUS user logs in, accounting records arrive, a voucher still works with RADIUS on; check `use-radius`/`radius-accounting` property names; an external portal page opens, receives the variables (check the `-esc` names exist) and logs the guest in through `link-login-only`; the portal host opens before login over HTTPS | ROS hotspot profile `use-radius=yes`, `/radius service=hotspot`; external portal through a custom `login.html` redirect | 4 | 🟨 |
| Hotspot / Guest portal | Data quota and rate limit per voucher batch: a quota (e.g. 1G, download and upload together) on each voucher and a speed limit (e.g. 10M/2M) through the batch's own user profile, removed with the batch (`intents/hotspot.rs`, tested). Vouchers are hotspot users, not User Manager 🔌 on a CHR with a guest client: the guest is logged out at the quota and can't log in again, the speed limit holds per device, and removing the batch takes its profile | ROS `/ip/hotspot/user` `limit-bytes-total`, `/ip/hotspot/user/profile` `rate-limit` | 4 | 🟨 |
| Hotspot / Guest portal | Portal extras: logo/background image, several languages, redirect URL after login, HTTPS portal certificate (`intents/hotspot.rs`, tested). The branded page takes up to 4 more languages (shown by the browser's language, with buttons to switch; form labels stay English), an https page to open after login (the form's `dst`), and a logo or background: PNG/JPEG/WebP up to about 100 KB, magic bytes checked in the browser and by `POST /api/v1/hotspot/portal-image`, then uploaded to `tik-guest-html` by hand (the API can't write binary files) with steps in the plan; the check is advisory only, as tikontrol never sees the uploaded file. A page with a redirect, and `hotspot-https`, are refused over MCP. Every text is HTML-escaped (`$` too), nothing loads from another site. `hotspot-https` adds `https` to `login-by` with `ssl-certificate` (must have its private key) and `dns-name`, warning that guests see certificate errors unless it is trusted for that name; `remove-hotspot-https` (an empty `login-by` is restored as RouterOS's default) 🔌 on a CHR with a guest client: an uploaded logo and background show before login, the page switches language, the guest lands on the redirect page after login, the login page answers over HTTPS with the certificate; check `private-key` reads back on `/certificate` and `ssl-certificate=none` clears it | ROS hotspot html dir + profile `login-by=https` `ssl-certificate=` | 4 | 🟨 |
| Platform | Companion app for every device (WiFiman / Identity Endpoint style): **desktop app done as [COMPANION.md](COMPANION.md)** (`src/companion`, Rust + egui, about 6 MB, Windows/macOS/Linux): picks up the profile downloaded from Connect a device (one click; the download is deleted), VPN home from the tray through the OS's WireGuard, auto-connect away from home, home found by itself when the router announces itself (MNDP), this computer's Wi-Fi, gateway and delay, tikontrol reachable and Open, MikroTik devices nearby. Parsers and profile checks tested; runs on Linux under Xvfb with a stand-in nmcli. 🔌 connect and auto-connect on a real Windows, macOS and Linux laptop. Still open: phones (PWA only), speed test (invite links download the same `.conf`, so the app picks those up too) | tik · OS WireGuard (nmcli, wireguard.exe, scutil) · MNDP | 4 | 🟨 |
| Platform | Remote desktop (companion): a short list of home computers (name, address, RDP or VNC, port) in the companion's Settings and tray menu; each opens in the OS's own client (Windows: Remote Desktop Connection; macOS: Screen Sharing, or a minimal .rdp file in Windows App; Linux: Remmina through `xdg-open`), with the VPN brought up first when away. Reachability is one TCP connect per saved computer, only while the window is open, never on another network with the VPN off. No own protocol, relay, cloud or port forwarding ([COMPANION.md](COMPANION.md#remote-desktop)). Checks, commands and the .rdp file tested; opening and the error path run on Linux under Xvfb. 🔌 open a Windows PC from Windows and macOS, and a Mac (Screen Sharing) from macOS and Linux, at home and over the VPN; check the .rdp file opens in Windows App | tik companion · OS remote desktop clients | 4 | 🟨 |
| Platform | Wi-Fi and VPN provisioning profiles: an Apple `.mobileconfig`, Android/Windows Wi-Fi profiles and a WireGuard tunnel in one download per device (Identity Endpoint pushes Wi-Fi and VPN). Settings → WiFi (QR & profiles, per SSID) and VPN → Connect a device: Apple `.mobileconfig` (Wi-Fi payload; the WireGuard VPN through the WireGuard app's provider, so that app must be installed first; unsigned, iOS shows it as “Unsigned”), Android Wi-Fi QR code (`WIFI:`), Windows WLAN profile XML, the WireGuard `.conf`, all in one `.zip`. WPA-Enterprise SSIDs, and ones whose security the router doesn't report, get no profile. Escaping, stable UUIDs, WPA2/WPA3 types and the zip tested (`lib/profiles.ts`) 🔌 install the profile on a real iPhone (Wi-Fi joins, the VPN shows in the WireGuard app), scan the QR on Android, `netsh wlan add profile` on Windows 11 for a WPA2, a WPA3 and a WPA2/WPA3 SSID | tik generates profiles in the browser; secrets never stored | 4 | 🟨 |
| Dashboard | Scheduled speed tests: off by default; daily or weekly at a chosen hour, the same outside server as Run Now (Cloudflare by default, said in the card), the last 50 results with scheduled ones marked, and a `speedTestSlow` warning alert on the alert channels when download or upload is below a set minimum (`speedtest.rs` Schedule, tested) 🔌 a week of scheduled runs on a real WAN: they run in the chosen hour and an alert arrives when the minimum is above the line speed | tik server scheduler (opt-in, outbound) | 3 | 🟨 |

## Gaps from the UniFi OS Server walkthrough
From a page-by-page walkthrough of UniFi OS Server 6.0.24 with UniFi Network 11.1.61 on 2026-12-19: every page,
tab and Create form, read from a local test install with no UniFi hardware. Only features that had no row above are
listed. The walkthrough's screenshots and texts are Ubiquiti's UI and stay outside this repo.

| Area | Feature | Backing | Phase | Status |
|---|---|---|---|---|
| Routing | Policy table: every rule the router enforces in one list (firewall, NAT, port forwards, policy-based and static routes, QoS, DNS records, switch ACLs) with a type filter, built-in rules shown on request, search and column choice; each row opens its own editor | tik over ROS filter, nat, route, routing rule, mangle, queue, dns static | 3 | ⬜ |
| Routing | Object manager: say once what a device, network or client group may do (internet: allow list, block list or none, for everything or for apps, domains, IPs or regions, with a schedule; local access: inherit, allow, block or quarantine; send all or some traffic through a chosen WAN or VPN; limit or prioritise its traffic on a WAN), and tikontrol creates and keeps the matching rules and routes, shown as one object in the policy table | tik composite → ROS filter, address lists, routing rules, queues (Safe apply) | 4 | ⬜ |
| Routing | Routing table: every active route (connected, static, DHCP, VPN, OSPF, BGP) with gateway, interface, distance and where it came from, IPv4 and IPv6, read-only | ROS `/ip/route`, `/ipv6/route` | 3 | ⬜ |
| Routing | Switch ACL rules: allow or drop by MAC, IP, VLAN or port in the switch chip 🔌 a CRS3xx or CRS5xx switch chip applies the rule | ROS `/interface/ethernet/switch/rule` | 4 | ⬜ |
| Security / CyberSecure | Default security posture: a site setting that new networks follow, either allow all traffic between networks or block it (then allow per rule) | ROS filter (Safe apply) | 3 | ⬜ |
| Ports | Device auto-recovery: power-cycle a device on a PoE port when it stops answering for a set time (heartbeat interval and silence threshold per port; works for any device, not only MikroTik) 🔌 a hung PoE device gets power-cycled and comes back | ROS PoE `power-cycle-ping-enabled`, `power-cycle-ping-address`, `power-cycle-interval` | 4 | ⬜ |
| Ports | MLAG: two MikroTik switches act as one for a bonded device below them (peer port, MLAG ID per bond, status of both sides) 🔌 two CRS3xx or CRS5xx switches with a bonded server | ROS bridge `mlag`, bonding `mlag-id` | 4 | ⬜ |
| Ports | Switch stacking (up to four switches managed as one) | ✗ RouterOS has no stacking; MLAG and adopted devices cover the use | – | ➖ |
| WiFi settings | Channel plan: a grid of every channel per band and width that shows in use, DFS and not allowed in the country; click a channel to keep automatic selection away from it; country setting 🔌 a real AP never picks an excluded channel | ROS wifi `channel.frequency`, `skip-dfs-channels`; legacy `scan-list` | 3 | ⬜ |
| WiFi settings | Default Wi-Fi speeds for the site: maximum, conservative or custom channel width per band, used by every radio on automatic width 🔌 radios on a real AP follow the site setting | ROS wifi `channel.width`, legacy `channel-width` | 3 | ⬜ |
| WiFi settings | IoT optimisation per SSID (lock 2.4 GHz to one channel, Wi-Fi 4 only, fixed DTIM) and a multicast and broadcast blocker 🔌 check what each Wi-Fi package can set on a real AP | ROS wifi channel and datapath settings (per package) | 4 | ⬜ |
| Client Devices | Bulk edit: select several clients and set their group, network, block or pause in one change | tik → the per-client actions as one Safe apply batch | 3 | ⬜ |
| UniFi Devices / Topology | Device tags: free tags on devices as on clients, shown on rows, with a tag filter and search | tik | 3 | ⬜ |
| Insights / Traffic | Flow view live refresh (10, 30, 45 or 60 s) and filters by zone, network, region, interface in and out and matching rule | tik collector | 3 | ⬜ |
| Alarm Manager | More triggers from the 11.1 list: DHCP pool exhausted, monthly data limit on a WAN, bridge host (MAC) table near capacity, port errors or dropped traffic, fan fault, several devices restarted at once, slow RADIUS replies 🔌 each trigger fires on real hardware | ROS health, bridge host, ethernet stats, DHCP pools + tik | 3 | ⬜ |
| Alarm Manager | Alarm actions beyond a notification: call a webhook for one alarm, or power-cycle a PoE port | tik + ROS PoE | 4 | ⬜ |
| Alarm Manager | Per-admin notification choices: each admin picks push or email per alarm and can mute their own notifications; repeats of an alarm can be ignored for a while | tik | 3 | ⬜ |
| Control plane / System | Import admins from a CSV file (name, e-mail, role), checked on the server row by row | tik | 4 | ⬜ |
| Control plane / System | API key expiry and status: a description, expiry (never, 1, 3 or 6 months, 1 or 3 years), active, expiring soon or expired, and when it was last used | tik `apikeys.rs` | 3 | ⬜ |
| Control plane / System | "Keep me signed in" duration setting (1 day to 1 year; fixed at 30 days now) | tik `auth.rs` | 3 | ⬜ |
| Control plane / System | Upload your own HTTPS certificate for tikontrol instead of the local CA's | tik | 4 | ⬜ |
| Control plane / System | Support file: one download with tikontrol's diagnostics (versions, health, recent errors, no secrets) and, if asked, the router's `supout.rif`, with a warning that it describes the network (check which policy `sup-output` needs) | tik + ROS `/system/sup-output` | 4 | ⬜ |
| Control plane / System | Notifications about tikontrol itself: update available, updated, update failed, rolled back; admin added, removed or role changed; backup created or restored; server under load | tik alert rules | 3 | ⬜ |
| Control plane / System | Roll tikontrol back to the previous version from Updates | tik + RouterOS App / image tag | 4 | ⬜ |
| Control plane / System | Time format setting (12 or 24 hours) | tik | 2 | ⬜ |
| Control plane / System | Export a site (settings, names, history) and import it into another tikontrol | tik | 4 | ⬜ |
| Control plane / System | Usage analytics sent to the maker | ✗ no telemetry by design | – | ➖ |
| Dashboard | TX retries and airtime per radio (dashboard chart) 🔌 check what each Wi-Fi package reports on a real AP | ROS wifi registration table and monitor | 3 | ⬜ |

## RouterOS features beyond UniFi
Step 2 after the UniFi rows: what RouterOS 7 can do that UniFi Network has no page for, so tikontrol can offer it too.
Every write still goes through Safe apply, and the rows marked High risk need the explicit warnings from docs/PLAN.md §3.
Packet capture stays out (it needs the `sniff` policy, see Control plane / System).

| Area | Feature | Backing | Phase | Status |
|---|---|---|---|---|
| Interfaces | Tunnels: EoIP, GRE, IPIP and VXLAN (create, keepalive, optional IPsec secret kept masked, remove) | ROS `/interface/eoip`, `gre`, `ipip`, `vxlan` | 4 | ⬜ |
| Interfaces | ZeroTier networks: join, status, peers (needs the zerotier package) | ROS `/zerotier` | 4 | ⬜ |
| Interfaces | Ethernet link settings per port: auto-negotiation, advertised speeds, forced speed and duplex 🔌 a physical port links at the forced speed | ROS `/interface/ethernet` | 3 | ⬜ |
| Interfaces | PPPoE server (profiles, users, active sessions) for a building or a lab | ROS `/interface/pppoe-server`, `/ppp` | 5 | ⬜ |
| Interfaces | LTE / 5G modem: signal (RSRP, RSRQ, SINR), band, operator, APN settings, SMS inbox 🔌 a router with an LTE or 5G modem | ROS `/interface/lte` | 4 | ⬜ |
| Routing | OSPF and BGP configuration (instances, areas, peers, route filters); today they are show-only 🔌 routers with real neighbours | ROS `/routing/ospf`, `/routing/bgp`, `/routing/filter` | 5 | ⬜ |
| Routing | VRF: separate routing tables for a network or a VPN | ROS `/ip/vrf` | 5 | ⬜ |
| Routing | MPLS / VPLS | ✗ carrier features, out of scope for a home or small-office tool | – | ➖ |
| Security / CyberSecure | Connection tracking: live connections (source, destination, state, timeout, bytes) with filters, and the tracking settings (timeouts, maximum entries) | ROS `/ip/firewall/connection`, `/ip/firewall/connection/tracking` | 3 | ⬜ |
| Security / CyberSecure | FastTrack on or off, with the warning that it bypasses queues and some rules; raw rules for early drops | ROS filter `fasttrack-connection`, `/ip/firewall/raw` | 4 | ⬜ |
| Security / CyberSecure | Temporary blocks: address-list entries that expire after a set time | ROS address-list `timeout` | 3 | ⬜ |
| Security / CyberSecure | Web proxy / SOCKS | ✗ legacy; DNS-based filtering covers blocking | – | ➖ |
| Profiles | Fair share per client (PCQ): every client gets an equal part of the WAN when it is busy | ROS PCQ queue types + queue tree | 4 | ⬜ |
| Hotspot / Guest portal | User Manager page: the router's RADIUS server (users, profiles, limits, active sessions) beyond voucher batches | ROS `/user-manager` | 4 | ⬜ |
| Debug tools | Torch: live traffic on one interface by source, destination, port and protocol | ROS `/tool/torch` | 3 | ⬜ |
| Debug tools | Bandwidth test to another MikroTik (client only; the btest server stays off) | ROS `/tool/bandwidth-test` | 4 | ⬜ |
| Debug tools | Wake-on-LAN from a client's panel | ROS `/tool/wol` | 2 | ⬜ |
| Debug tools | IP scan of a network: who answers, MAC, DNS name | ROS `/tool/ip-scan` | 3 | ⬜ |
| Debug tools | CPU profile: which RouterOS process uses the CPU | ROS `/tool/profile` | 3 | ⬜ |
| Debug tools | Host monitors for LAN devices (NAS, cameras, printers): ICMP, TCP, HTTP(S) or DNS checks with up/down history and alerts | ROS `/tool/netwatch` | 3 | ⬜ |
| Control plane / System | Scripts and scheduler: list, run and edit RouterOS scripts and schedules (admin only, High risk; tikontrol's own `tik-*` jobs shown read-only) | ROS `/system/script`, `/system/scheduler` | 4 | ⬜ |
| Control plane / System | Files: browse, upload, download and delete router files (exports, backups, packages, certificates) with free space | ROS `/file` | 3 | ⬜ |
| Control plane / System | Packages: installed and available packages (wifi drivers, zerotier, container, iot, rose-storage), enable or disable, reboot needed (High risk) | ROS `/system/package` | 4 | ⬜ |
| Control plane / System | Device mode: show the router's device-mode and what it allows (container, scheduler, fetch, traffic generator) and how to change it with the button | ROS `/system/device-mode` (read) | 2 | ⬜ |
| Control plane / System | Certificates page: every certificate on the router with issuer, use and expiry, plus an alarm before one expires | ROS `/certificate` | 3 | ⬜ |
| Control plane / System | Let's Encrypt certificate for the router's DDNS name (needs port 80 reachable while it runs; warn first) | ROS `/certificate/enable-ssl-certificate` | 4 | ⬜ |
| Control plane / System | RouterOS change history (who changed what and when, also from WinBox or SSH) next to Safe apply | ROS `/system/history` | 3 | ⬜ |
| Control plane / System | RouterBOARD settings: RouterBOOT auto-upgrade, boot device, CPU frequency, protected bootloader status (changes High risk) | ROS `/system/routerboard/settings` | 4 | ⬜ |
| Control plane / System | Watchdog: reboot when a chosen host stops answering, automatic support output after a crash | ROS `/system/watchdog` | 4 | ⬜ |
| Control plane / System | Logging rules: which topics go to memory, disk or a remote server | ROS `/system/logging` | 3 | ⬜ |
| Control plane / System | RoMON: reach MikroTik devices behind others by MAC | ROS `/tool/romon` | 5 | ⬜ |
| Control plane / System | Reset to default configuration | ✗ it would remove tikontrol's own access; use the reset button or WinBox | – | ➖ |
| Platform | Containers on the router: list, start and stop, logs, memory limit, pull an image (needs device-mode container; High risk; tikontrol's own container cannot be touched) | ROS `/container` | 5 | ⬜ |
| Platform | Storage: USB and NVMe disks, SMB and NFS shares (rose-storage package) 🔌 a router with a disk | ROS `/disk` | 5 | ⬜ |
| Platform | GPS position from routers with a GPS module 🔌 a router with GPS | ROS `/system/gps` | 5 | ⬜ |
| Platform | IoT package: Bluetooth tags, LoRa gateways, MQTT publish 🔌 a router with the iot package and a Bluetooth or LoRa radio | ROS `/iot` | 5 | ⬜ |
| Platform | The Dude (MikroTik's network monitor) | ✗ separate MikroTik product; tikontrol's topology and alerts cover it | – | ➖ |
| Platform | Built-in graphing | ✗ tikontrol keeps its own history | – | ➖ |

## Themes
Not a UniFi feature: this is our own addition. Light or dark, the colour theme and the design theme are three separate choices. Themes are sets of CSS variables, so they need no router support.

| Feature | Backing | Phase | Status |
|---|---|---|---|
| Colour themes: choose a palette, in both light and dark | tik | 2 | ✅ |
| Design themes: corner rounding, spacing and density, borders and shadows, fonts, icon style (presets plus separate fine-tune choices, saved per browser) | tik | 2 | ✅ |
| MikroTik-style colour theme: own palette based on MikroTik's current look, no logos or implied endorsement | tik | 2 | ✅ |
| Theme picker with live preview, saved per user | tik | 2 | ✅ |
| One-click looks: Controller (dark, roomy cards), Router admin (dense tables, the default for new browsers), Minimal — mode, colours and design together | tik | 2 | ✅ |
| Every theme meets WCAG 2.2 AA contrast | tik | 2 | ✅ |

## Opening tikontrol from RouterOS
Not a UniFi feature: this is our own addition. We want a way to reach tikontrol from RouterOS, and the method is still undecided. A real tab inside WinBox looks impossible: no plugin or extension system was found, though this is untested. Findings are in [research/winbox_integration.md](research/winbox_integration.md).

| Feature | Backing | Phase | Status |
|---|---|---|---|
| Decide how users open tikontrol from RouterOS (RouterOS App link + WebFig login link where Apps run, a browser bookmark to `tikontrol.lan` elsewhere; see the research note) | tik | 2 | ✅ |
| Package tikontrol as a custom RouterOS App, with a `ui-url` link 🔌 install `deploy/routeros-app.yaml` on a 7.22+ arm64/x86 router and check the generated `ui-url` opens tikontrol over HTTPS | ROS `/app` (arm64, x86) | 4 | 🟨 |
| Link with our own icon on the WebFig login page (`show-in-webfig`) 🔌 check the link appears; find the `icon` format and embed our icon without an outbound fetch | ROS `/app` | 4 | 🟨 |
| Check on hardware how an App appears in WinBox and what opening it does 🔌 is the App listed in WinBox, is `ui-url` clickable, does it open a browser | ROS | 0 | ⬜ |

## Read-only mode
Not a UniFi feature: this is our own addition. The router enforces it, not tikontrol. tikontrol connects with a RouterOS user that has no `write` policy, so RouterOS refuses edits even if the app has a bug or is compromised.

| Feature | Backing | Phase | Status |
|---|---|---|---|
| Choose read-only or read and write at setup, with read-only as the default 🔌 both choices end to end on a CHR | tik | 1 | 🟨 |
| Router-enforced read-only: connect with a user that has no `write` policy | ROS user groups | 1 | ✅ |
| Guided setup: show the commands to create the read-only group and user 🔌 paste the commands on a real router; tikontrol connects | tik + ROS | 1 | 🟨 |
| One-step setup: sign in with a MikroTik admin, tikontrol creates its read-only group and user | tik + ROS | 1 | ✅ |
| Detect the connected user's real policies and show them, instead of trusting a setting | ROS `/user` | 1 | ✅ |
| Read-only badge, with edit controls disabled and the reason shown | tik | 1 | ✅ |
| Store no write credential in read-only mode | tik | 1 | ✅ |
| Switching to read and write needs a new credential and an explicit confirmation 🔌 switch with a new writer credential on a CHR | tik | 2 | 🟨 |
| MCP follows the same mode: no proposed changes in read-only mode | tik | 2 | ✅ |
| Test on CHR that the router rejects writes from the read-only user | tik | 0 | ✅ |

## AI assistants (MCP)
Not a UniFi feature: this is our own addition. An MCP server lets an AI assistant query tikontrol and propose changes.

| Feature | Backing | Phase | Status |
|---|---|---|---|
| MCP server: off by default, local network only, own access token | tik | 2 | ✅ |
| Read-only tools: clients, Wi-Fi, events, insights, topology | tik + ROS | 2 | ✅ |
| Proposed changes, applied only after approval in Review & apply: the assistant sends a tikontrol intent, compiled read-only when proposed and applied through Safe apply (text-only proposals are never run); changes that grant access or redirect traffic (VPN peers and users, port forwards, services, UPnP, DNS forwarding) are refused for assistants, even inside a batch 🔌 propose a change from a real MCP client (e.g. Claude Desktop) against a CHR, then apply and revert it | tik + Safe apply | 3 | 🟨 |
| Privacy mode: hide or swap names and addresses before data leaves tikontrol | tik | 2 | ✅ |
| Treat device names and SSIDs as untrusted input (prompt injection) 🔌 a real AI client against a crafted SSID that tries to inject instructions | tik | 2 | 🟨 |
| Never expose router credentials through MCP | tik | 2 | ✅ |
