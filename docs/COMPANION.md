# Desktop companion

A small app for Windows, macOS and Linux that lives in the tray (menu bar) next to a self-hosted tikontrol. Unofficial
personal project, not by MikroTik.

**Mostly a tray icon.** On Windows a click on it opens tikontrol in the browser, where everything else is done; on
macOS and Linux a click opens its menu, whose first item does the same. The menu (right click on Windows) shows whether the VPN is on and whether you're at home,
connects or disconnects, turns "connect by itself" and "start with the computer" on or off, and opens Settings. The
icon is green while the VPN is up and gets an amber dot when something waits for you. The small Settings window is
for setting up; once set up, the app starts in the tray without it, and brings it up only for a new VPN profile or to
ask whether this network is home. Started by hand, the window always shows; only the start-up entry starts the app
in the tray alone, so it is never invisible on a desktop without a tray. On Linux the window runs through X11 (also
under Wayland, via XWayland), because Wayland doesn't let an app hide its own window. On macOS the app has no Dock
icon.

- **VPN home in one click**, from the tray menu or Settings. It uses the computer's own WireGuard, so tikontrol ships no
  VPN code or driver.
- **Connects by itself when you're away** from home and disconnects when you're back. Turning it on or off yourself
  holds until the computer changes network.
- **This computer**: Wi-Fi name, signal, band and link speed, the router it uses and the delay to it.
- **tikontrol**: whether it can be reached; the tray icon and a big button open it in the browser.
- **MikroTik devices nearby**: what announces itself on the LAN (MNDP), with model and address.
- **Remote desktop** to your own computers at home, in the computer's own remote desktop app, over the VPN.

About 6 MB, no installer, no account and no telemetry. It talks only to the local network, your router's VPN endpoint,
your tikontrol and the home computers you list for remote desktop.

## Set up (two clicks in the app)

1. Install WireGuard if the computer doesn't have it: [WireGuard for Windows](https://www.wireguard.com/install/), the
   WireGuard app from the Mac App Store, or on Linux NetworkManager with WireGuard (most desktops have it).
2. Download the app for your computer from the [latest release](https://github.com/MatejMa2ur/tikontrol/releases/latest),
   check it against `SHA256SUMS`, unpack it and start it.
3. In tikontrol, open **Settings → VPN → Connect a device**, name the computer and download its profile.
4. The app notices the download and shows where it connects and whether it sends all traffic. Click **Use it**.
5. At home, the app asks **Is this your home network?** once (when your router announces itself as a MikroTik;
   otherwise click **This network is my home**). Click **Yes**.

The app then knows the VPN and your tikontrol's address (tikontrol writes it into the profile), connects by itself
away from home and starts with the computer, unless you untick that box in step 4.

Only profiles that carry tikontrol's address line are offered, and once the app knows your tikontrol, only profiles
from it. A profile for a different home router gets a warning. Home is never decided from the network alone: anyone on
a network can announce a MikroTik, so you confirm it once.

You can also drop a `.conf` file on the window, or paste its path.

## What happens to the key

The profile holds the VPN private key. The app checks it strictly (only the settings tikontrol writes; anything that
could run commands, like `PostUp`, is refused) and hands it to the computer's WireGuard:

| | Where the key ends up | Admin rights |
|---|---|---|
| Linux | NetworkManager's store (`nmcli connection import`). The app's temporary copy is deleted at once. | No (the desktop session may connect) |
| Windows | A tunnel service of WireGuard for Windows, which reads the profile from the app's private folder (`%LOCALAPPDATA%\tikontrol\tunnels`, which only you, SYSTEM and administrators can read). | Once: the first connect shows the admin prompt, which installs the tunnel service (started only when asked) and lets your Windows user start and stop it. After that, connecting and disconnecting need no prompt. If you cancel it, the app doesn't ask again until the computer changes network. |
| macOS | The WireGuard app, which keeps it in the keychain. You confirm the import there once; the app's copy is deleted after two minutes. | No |

The downloaded file is deleted from Downloads after **Use it**, so the key isn't left there. The app's own settings
(`companion.json` in the user's config folder) hold no secrets.

## First start on Windows and macOS

- **Windows**: the build isn't signed, so SmartScreen asks once: click **More info → Run anyway**.
- **macOS**: when the release was built with a Developer ID (see [RELEASING.md](RELEASING.md)), the app is signed and
  notarised by Apple and opens without a warning; macOS shows the signer's name as the developer. A build without
  it is unsigned: on macOS 15 and later, open the app once (it is blocked), then **System Settings → Privacy &
  Security → Open Anyway**, and confirm with your password. On older macOS, right-click the app and choose **Open**.

## Remote desktop

The companion doesn't do screen sharing itself. It keeps a short list of computers at home and opens one in the remote
desktop app your computer already has, over the home VPN. Nothing goes through a cloud or relay, and nothing at home
is opened to the internet.

1. On the computer at home, turn on **Remote Desktop** (Windows Pro: Settings → System → Remote Desktop) or **Screen
   Sharing** (Mac: System Settings → General → Sharing). Give it a fixed address in tikontrol (a DHCP reservation) or
   use its name.
2. In the companion, open **Settings → Remote desktop**, enter a name, the address (an IP address or a name such as
   `office-pc.lan`), the type (RDP for Windows, VNC for a Mac or Linux) and a port if it isn't the usual one (3389 or
   5900). Up to 20 computers.
3. Click **Open** next to it, or pick it from the tray menu's **Remote desktop** submenu.

| Opening from | RDP (a Windows PC) | VNC (a Mac, a Linux desktop) |
|---|---|---|
| Windows | Remote Desktop Connection (`mstsc.exe /v:address:port`, started from the System32 folder by its full path) | the VNC viewer set up for `vnc://` links, through the Windows shell (Windows has none built in, e.g. TigerVNC) |
| macOS | a small `.rdp` file (address only, no user name or password) opened in Windows App or Microsoft Remote Desktop from the App Store | Screen Sharing (`vnc://address:port`), built in |
| Linux | `xdg-open rdp://address:port`, usually Remmina (only when `xdg-mime` names an app for `rdp://` links) | `xdg-open vnc://address:port`, usually Remmina (same check) |

If no app is there, the companion says which one to install. The app asks for the user name and password; the
companion never stores them. A computer's `.rdp` file (macOS) is deleted when you remove the computer. Remove asks
once more before it removes. In `companion.json`, an entry that is edited wrongly by hand is dropped on its own; the
rest of the settings stay.

- **It only works at home or over the VPN.** Away from home with the VPN off, a computer shows **VPN needed**, and
  **Open** connects the VPN first (and waits for it) before it starts the app.
- **Reachable / Not reachable** comes from one TCP connection attempt to each saved computer's port (1 second at most),
  only while the Settings window is open, and only at home or with the VPN up. A name is looked up for 1 second at
  most. Nothing else is tried and the network is never scanned. On a network that isn't home with the VPN off,
  nothing is tried at all (it shows **VPN needed**, or **Unknown network** when home isn't set or recognised), so home
  addresses aren't probed on someone else's network. On an unknown network **Open** also connects the VPN first,
  when there is one.
- Addresses are checked strictly (an IP address or a name of letters, digits, dots and hyphens; no spaces, quotes,
  slashes or `rdp://`), and each app is started with separate arguments, never through a shell.
- **Never forward port 3389 or 5900 to the internet** on your router. Both are attacked constantly; the VPN is the way
  in.

## Limits

- Windows asks for admin rights once, at the first connect. The right it grants is narrow: your Windows user may
  start, stop and query that one tunnel service, nothing else. The service runs as SYSTEM and reads the profile from
  your folder, so a profile you edit can still set routes and DNS for the whole computer. If an administrator has
  turned on WireGuard's `DangerousScriptExecution` (profile scripts), the app refuses to install or start the service,
  because that would let a profile run commands as SYSTEM.
- While the window is hidden, Wi-Fi details and delays are read once a minute instead of every 10 seconds; the VPN
  and home detection stay current.
- **Copy report** (bottom of the window) copies versions and states for an issue, without addresses, network or
  tunnel names, URLs, keys or the text of messages. Read it before you paste it.
- The app's tunnels are always named `tik-…`, so it never replaces one of your own connections.
- Wi-Fi details on Windows are read from `netsh`, which only answers in English on English Windows; other languages
  show no details rather than wrong ones. Newer macOS hides the network name unless the app has location access.
- The delay to the router is a TCP connection attempt (no ping, which needs admin rights).
- Nearby devices need UDP port 5678, which WinBox also uses: with WinBox open the list stays empty.
- On Linux the tray needs an AppIndicator host (GNOME needs the AppIndicator extension). Without a tray, closing the
  window quits the app.

## Planned

A speed test against your tikontrol;
invite links that expire. See [research/companion_app.md](research/companion_app.md).
