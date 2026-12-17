# Desktop companion

A small app for Windows, macOS and Linux that sits in the tray (menu bar) next to a self-hosted tikontrol. Unofficial
personal project, not by MikroTik.

- **VPN home in one click**, from the tray or the window. It uses the computer's own WireGuard, so tikontrol ships no
  VPN code or driver.
- **Connects by itself when you're away** from home and disconnects when you're back. Turning it on or off yourself
  holds until the computer changes network.
- **This computer**: Wi-Fi name, signal, band and link speed, the router it uses and the delay to it.
- **tikontrol**: whether it can be reached, and a button that opens it in the browser.
- **MikroTik devices nearby**: what announces itself on the LAN (MNDP), with model and address.

About 6 MB, no installer, no account and no telemetry. It talks only to the local network, your router's VPN endpoint
and your tikontrol.

## Set up (about one click)

1. Install WireGuard if the computer doesn't have it: [WireGuard for Windows](https://www.wireguard.com/install/), the
   WireGuard app from the Mac App Store, or on Linux NetworkManager with WireGuard (most desktops have it).
2. Download the app for your computer from the [latest release](https://github.com/MatejMa2ur/tikontrol/releases/latest),
   check it against `SHA256SUMS`, unpack it and start it.
3. In tikontrol, open **Settings → VPN → Connect a device**, name the computer and download its profile.
4. The app notices the download and asks **Use it?**: click it. That's all.

The app then knows the VPN, your tikontrol's address (tikontrol writes it into the profile) and, once it sees your
router announce itself, which network is home. Auto-connect is on. If the router doesn't announce itself, click **This
network is my home** once while at home.

You can also drop a `.conf` file on the window, or paste its path.

## What happens to the key

The profile holds the VPN private key. The app checks it strictly (only the settings tikontrol writes; anything that
could run commands, like `PostUp`, is refused) and hands it to the computer's WireGuard:

| | Where the key ends up | Admin rights |
|---|---|---|
| Linux | NetworkManager's store (`nmcli connection import`). The app's temporary copy is deleted at once. | No (the desktop session may connect) |
| Windows | A tunnel service of WireGuard for Windows, which reads the profile from the app's private folder (`%LOCALAPPDATA%\tikontrol\tunnels`). | Yes: connecting and disconnecting show the admin prompt |
| macOS | The WireGuard app, which keeps it in the keychain. You confirm the import there once; the app's copy is deleted after two minutes. | No |

The downloaded file is deleted from Downloads after **Use it**, so the key isn't left there. The app's own settings
(`companion.json` in the user's config folder) hold no secrets.

## First start on Windows and macOS

The builds aren't signed (that needs paid certificates, and this is a free personal project):

- **Windows** shows SmartScreen: click **More info → Run anyway**.
- **macOS**: right-click the app, choose **Open**, then **Open** again.

## Limits

- Wi-Fi details on Windows are read from `netsh`, which only answers in English on English Windows; other languages
  show no details rather than wrong ones. Newer macOS hides the network name unless the app has location access.
- The delay to the router is a TCP connection attempt (no ping, which needs admin rights).
- Nearby devices need UDP port 5678, which WinBox also uses: with WinBox open the list stays empty.
- On Linux the tray needs an AppIndicator host (GNOME needs the AppIndicator extension). Without a tray, closing the
  window quits the app.

## Planned

Remote desktop between your own computers over this VPN, without a cloud relay; a speed test against your tikontrol;
invite links that expire. See [research/companion_app.md](research/companion_app.md).
