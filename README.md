<a id="readme-top"></a>

<div align="center">
  <a href="https://github.com/MatejMa2ur/tikontrol">
    <img src="src/ui/public/favicon.svg" alt="tikontrol logo" width="80" height="80">
  </a>

  <h3 align="center">tikontrol</h3>

  <p align="center">A personal, non-commercial web UI for MikroTik RouterOS routers</p>

[![CI][ci-shield]][ci-url] [![Image][image-shield]][image-url] [![Last commit][commit-shield]][commit-url]<br>
[![Rust][Rust]][Rust-url] [![Svelte][Svelte]][Svelte-url] [![TypeScript][TypeScript]][TypeScript-url] [![Vite][Vite]][Vite-url]

  <p align="center">
    <a href="docs/INSTALL.md"><strong>Install</strong></a>
    &middot;
    <a href="docs/PLAN.md">Docs</a>
    &middot;
    <a href="https://github.com/MatejMa2ur/tikontrol/issues/new?labels=bug">Report Bug</a>
    &middot;
    <a href="https://github.com/MatejMa2ur/tikontrol/issues/new?labels=enhancement">Request Feature</a>
  </p>
</div>

<hr>

<table width="100%">
  <tr>
    <td nowrap><img src="docs/images/icons/router.svg" width="16" height="16" alt="">&nbsp;<strong>Runs&nbsp;on</strong></td>
    <td>Your MikroTik router, or any Docker host</td>
  </tr>
  <tr>
    <td nowrap><img src="docs/images/icons/shield.svg" width="16" height="16" alt="">&nbsp;<strong>Safe</strong></td>
    <td>Read-only by default; changes undo themselves unless confirmed</td>
  </tr>
  <tr>
    <td nowrap><img src="docs/images/icons/terminal.svg" width="16" height="16" alt="">&nbsp;<strong>Install</strong></td>
    <td><a href="docs/INSTALL.md">One paste</a> in the router terminal</td>
  </tr>
  <tr>
    <td nowrap><img src="docs/images/icons/progress.svg" width="16" height="16" alt="">&nbsp;<strong>Status</strong></td>
    <td>Early development, <a href="docs/FEATURES.md">progress</a><img align="right" src="docs/images/icons/spacer.svg" width="2000" height="1" alt=""></td>
  </tr>
</table>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/dashboard-dark.png">
  <img src="docs/images/dashboard.png" alt="tikontrol dashboard">
</picture>

<!-- TABLE OF CONTENTS -->
<details>
  <summary>Table of Contents</summary>
  <ol>
    <li>
      <a href="#about-the-project">About The Project</a>
      <ul>
        <li><a href="#screenshots">Screenshots</a></li>
      </ul>
    </li>
    <li>
      <a href="#getting-started">Getting Started</a>
      <ul>
        <li><a href="#on-your-router">On your router</a></li>
        <li><a href="#for-development">For development</a></li>
      </ul>
    </li>
    <li><a href="#usage">Usage</a></li>
    <li><a href="#project-structure">Project Structure</a></li>
    <li><a href="#hardware">Hardware</a></li>
    <li><a href="#roadmap">Roadmap</a></li>
    <li><a href="#contributing">Contributing</a></li>
    <li><a href="#license">License</a></li>
    <li><a href="#trademarks">Trademarks</a></li>
    <li><a href="#contact">Contact</a></li>
    <li><a href="#acknowledgments">Acknowledgments</a></li>
  </ol>
</details>

<!-- ABOUT THE PROJECT -->
## About The Project

tikontrol is a clean, opinionated web UI for MikroTik routers: dashboard, client list, networks, Wi-Fi, firewall and port forwarding, VPN, topology and alerts.

**Why it exists.** I like both MikroTik and UniFi. MikroTik for what RouterOS can do, UniFi for how easy its controller makes a home network to run. tikontrol is my attempt to get some of that ease on my own MikroTik router. It is a personal hobby project that I build for my own use and share as is. It is not a product, not a brand and not a business: nothing is sold, there are no paid features, and I don't earn money from it.

- Runs on the router itself as a RouterOS App, or on any home server. No cloud, no account, no outbound calls.
- Talks to RouterOS over the encrypted API (API-SSL) with its own least-privilege user. RouterOS stays the source of truth, and WinBox/WebFig keep working next to it.
- Other MikroTik devices on the LAN (APs, switches) show up as neighbours. Managing them from the same place is planned.

**Non-goals**

- Replacing WinBox for advanced config. Raw access stays one click away.
- Features that RouterOS can't back, such as real DPI or a native mobile app. See [RESEARCH.md](docs/RESEARCH.md).

> [!NOTE]
> tikontrol is in **early development**. It runs on real router data, read-only by default. Most features work but have not had their full test pass yet.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

### Screenshots

tikontrol has a light and a dark theme. These screenshots use fictional sample data, so no real network appears here. To refresh them, run the UI in development mode, add `?theme=light` or `?theme=dark` to the URL and capture each page.

| Light | Dark |
| --- | --- |
| ![Dashboard, light theme](docs/images/dashboard.png) | ![Dashboard, dark theme](docs/images/dashboard-dark.png) |
| ![Clients, light theme](docs/images/clients.png) | ![Clients, dark theme](docs/images/clients-dark.png) |
| ![Topology, light theme](docs/images/topology.png) | ![Topology, dark theme](docs/images/topology-dark.png) |
| ![Settings, light theme](docs/images/settings.png) | ![Settings, dark theme](docs/images/settings-dark.png) |

The hAP be³ Media preview is simulated from MikroTik's spec sheet:

![Simulated hAP be³ Media dashboard](docs/images/dashboard-be3.png)

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- GETTING STARTED -->
## Getting Started

### On your router

One paste in the router terminal installs tikontrol as a RouterOS App. [INSTALL.md](docs/INSTALL.md) lists what you need (RouterOS 7.22+, the `container` package, an ext4 USB stick or microSD card) and every change the script makes.

```
/tool/fetch url="https://raw.githubusercontent.com/MatejMa2ur/tikontrol/v0.1.0/deploy/install.rsc" dst-path=tikontrol-install.rsc; /import tikontrol-install.rsc
```

Then open `https://tikontrol.lan:8443` (or **App → tikontrol** in WebFig) and sign in with your MikroTik admin account. tikontrol creates its own read-only user on the router and never stores your admin password. New releases install automatically, and your settings survive updates.

### On a home server

Any Linux machine, NAS or Raspberry Pi with Docker or Podman. One script sets it up, finds your router and prints the link and setup token; it also updates, backs up and restores ([DEPLOY.md](docs/DEPLOY.md#home-server-in-one-command)):

```sh
curl -fsSLO https://raw.githubusercontent.com/MatejMa2ur/tikontrol/v0.1.0/deploy/selfhost.sh
curl -fsSLO https://github.com/MatejMa2ur/tikontrol/releases/download/v0.1.0/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS   # must say selfhost.sh: OK
less selfhost.sh   # read what it does first
sh selfhost.sh
```

### On your computer (optional)

A small tray app for Windows, macOS and Linux: VPN home in one click (by itself when you're away), this computer's
Wi-Fi and delay, and the MikroTik devices nearby. Download it from the latest release, then in tikontrol use
**Settings → VPN → Connect a device** and click **Use it** in the app. See [COMPANION.md](docs/COMPANION.md).

### For development

You need Node.js 24+ and a current Rust toolchain.

1. Clone the repo
   ```sh
   git clone https://github.com/MatejMa2ur/tikontrol.git
   cd tikontrol
   ```
2. UI only, on fictional sample data, with hot reload at <http://localhost:5173>
   ```sh
   cd src/ui && npm install && npm run dev
   ```
3. The full app: build the UI, then run the server in demo mode (no router needed) at <https://localhost:8443>
   ```sh
   (cd src/ui && npm run build)
   cd src/server && TIK_DEMO=../ui/src/lib/sample.json cargo run
   ```
   The setup token for the first admin account is printed in the terminal. Without `TIK_DEMO`, the setup page connects to a real router.

Optional: `src/scripts/snapshot.py > src/ui/src/lib/snapshot.json` takes a read-only snapshot of your own router over SSH for the dev UI. It is gitignored and never part of a build.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- USAGE -->
## Usage

- **Dashboard, Clients, Devices and topology, Ports, Insights and Events**, plus Settings for Wi-Fi, networks, internet and VPN: live data from the router, refreshed in the background. Polling slows down by itself when the router's CPU is busy.
- **Read-only by default.** To allow changes, go to **Settings → Control plane** and switch tikontrol to read & write. Every change is then shown before it is applied and goes through Safe apply: the router undoes it by itself after 5 minutes unless you confirm from the browser that everything still works.
- **Themes:** Settings → System → Appearance has light, dark and auto, plus one-click looks (Controller, Router admin, Minimal).
- **AI assistants:** an optional MCP endpoint lets an assistant read the network, with its own API keys. Nothing is sent anywhere unless you set it up.
- Make, model and Wi-Fi capabilities are detected from what the router reports, so there is nothing to set up per model. `?device=be3` in the dev UI previews a hAP be³ Media.

Run the tests from the repo root with `node --test tests/*.test.ts` and, in `src/server`, `cargo test`.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- PROJECT STRUCTURE -->
## Project Structure

```
deploy/        Router installer and uninstaller, RouterOS App definition
docs/          Install and deploy guides, plan, research, feature tracker, OpenAPI spec, screenshots
src/server/    Rust server: RouterOS API client, auth, Safe apply, MCP; embeds the built UI
src/ui/        Svelte 5 + Vite web UI
src/companion/ Desktop companion app (Rust + egui): tray, VPN home, this computer's connection
src/scripts/   Router snapshot, anonymiser, OUI table and progress counter
tests/         UI logic and installer tests
Containerfile  Multi-arch image (arm/v7, arm64, amd64), published to ghcr.io
```

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- HARDWARE -->
## Hardware

tikontrol is one small binary (a few MB, with the UI built in) and is capped at 48 MB of RAM on the router.

| | hAP ac² | hAP be³ Media |
| --- | --- | --- |
| Architecture | ARM 32-bit | ARM 64-bit |
| RAM | 128 MiB | 2 GB |
| Storage | 16 MiB flash + USB stick | 512 MB NAND + microSD |
| Wi-Fi | Legacy `wireless` package | WiFi 7, new `wifi` package |
| tikontrol | Runs on the router (container on a USB stick) | Planned; previewed with simulated data |

Any router that can run containers works: see the list in [INSTALL.md](docs/INSTALL.md#what-you-need).

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- ROADMAP -->
## Roadmap

**Progress is tracked in [FEATURES.md](docs/FEATURES.md)**: a checklist of the pages and features a home network controller usually has (UniFi Network's feature list is used as the reference for comparison), what backs each one on RouterOS, and its status. See [PLAN.md](docs/PLAN.md) for the plan and [RESEARCH.md](docs/RESEARCH.md) for prior art and platform limits. [FEASIBILITY.md](docs/FEASIBILITY.md) is the latest study of what is possible, with its source notes in [docs/research](docs/research).

- [x] Phase 0: Dev environment, connect to the router
- [x] Phase 1: Read-only dashboard and clients (built; final test pass pending)
- [ ] Phase 2: Safe writes (in progress)
- [ ] Phase 3: Structural changes through Safe apply
- [ ] Phase 4: Fleet management: several routers and access points from one place

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- CONTRIBUTING -->
## Contributing

Bug reports and ideas are welcome through [issues](https://github.com/MatejMa2ur/tikontrol/issues). Read [CLAUDE.md](CLAUDE.md) first: it holds the security rules every change follows, and no real values from anyone's network may be committed. If a change moves a feature to a new state, update its Status cell in [FEATURES.md](docs/FEATURES.md) and run `src/scripts/progress.py`.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- LICENSE -->
## License

tikontrol is released under the [Zero-Clause BSD license](LICENSE) (0BSD): use, copy, change and share it for any
purpose, with or without a fee, without having to credit anyone.

Third-party code inside the tikontrol binary and web UI is used under its own licenses (MIT, Apache-2.0, ISC, BSD and
CDLA-Permissive); their texts are in [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt), which is also copied into the
container image.

### No warranty

tikontrol is provided **as is, without warranty of any kind**, express or implied. It changes the configuration of a
real router: you use it at your own risk, and the author is not liable for any damage, outage, data loss or lockout
that results. Keep a backup of your router configuration, and read every change before you confirm it.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- TRADEMARKS -->
## Trademarks

Not affiliated with or endorsed by MikroTik. MikroTik, RouterOS and WinBox are trademarks of Mikrotīkls SIA.

tikontrol is also not affiliated with, endorsed by or sponsored by Ubiquiti Inc. UniFi is a trademark of Ubiquiti Inc.

These names are used only to say which routers tikontrol works with and, in the docs, which features it is compared
with. tikontrol is not offered as an alternative product, a replica or a substitute for either company's software. It is
written from public documentation and its own testing, and it contains no MikroTik or Ubiquiti code, logos, icons,
artwork, product images or text. The router drawings in the UI are its own simplified shapes.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- CONTACT -->
## Contact

Matej Mazúr - [github.com/MatejMa2ur](https://github.com/MatejMa2ur)

Project Link: [https://github.com/MatejMa2ur/tikontrol](https://github.com/MatejMa2ur/tikontrol)

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- ACKNOWLEDGMENTS -->
## Acknowledgments

- [nasnet-panel](https://github.com/nasnet-community/nasnet-panel)
- [uPlot](https://github.com/leeoniya/uPlot)
- [Best-README-Template](https://github.com/othneildrew/Best-README-Template)

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- MARKDOWN LINKS & IMAGES -->
[ci-shield]: https://img.shields.io/github/actions/workflow/status/MatejMa2ur/tikontrol/ci.yml?branch=master&style=for-the-badge&label=CI
[ci-url]: https://github.com/MatejMa2ur/tikontrol/actions/workflows/ci.yml
[image-shield]: https://img.shields.io/github/actions/workflow/status/MatejMa2ur/tikontrol/image.yml?branch=master&style=for-the-badge&label=image
[image-url]: https://github.com/MatejMa2ur/tikontrol/pkgs/container/tikontrol
[commit-shield]: https://img.shields.io/github/last-commit/MatejMa2ur/tikontrol?style=for-the-badge
[commit-url]: https://github.com/MatejMa2ur/tikontrol/commits/master
[Svelte]: https://img.shields.io/badge/Svelte-FF3E00?style=for-the-badge&logo=svelte&logoColor=white
[Svelte-url]: https://svelte.dev/
[TypeScript]: https://img.shields.io/badge/TypeScript-3178C6?style=for-the-badge&logo=typescript&logoColor=white
[TypeScript-url]: https://www.typescriptlang.org/
[Vite]: https://img.shields.io/badge/Vite-646CFF?style=for-the-badge&logo=vite&logoColor=white
[Vite-url]: https://vite.dev/
[Rust]: https://img.shields.io/badge/Rust-000000?style=for-the-badge&logo=rust&logoColor=white
[Rust-url]: https://www.rust-lang.org/
