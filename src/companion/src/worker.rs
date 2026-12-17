//! The background part: every few seconds it reads the link and the VPN, decides home or away, and runs what the
//! window or the tray asked for. It runs whether the window is open or not.

use crate::config::Config;
use crate::net::{self, Link};
use crate::{profile, remote, vpn};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// When the window last drew (seconds since 1970). While it is hidden the worker skips the slow reads (Wi-Fi,
/// delays) on most ticks and only keeps the VPN and home detection current.
static SHOWN: AtomicU64 = AtomicU64::new(0);

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Called by the window each time it draws. True when it hadn't drawn for 30 s (it was just opened).
pub fn shown() -> bool {
    let t = now();
    t.saturating_sub(SHOWN.swap(t, Ordering::Relaxed)) >= 30
}

pub enum Cmd {
    Vpn(bool),
    /// Import a profile file. `remove` deletes it afterwards (a download, so the key isn't left behind); `auto` turns on
    /// connecting by itself away from home (and starting with the computer), as ticked in the offer.
    ImportFile { path: PathBuf, remove: bool, auto: bool },
    /// Don't offer this download again.
    Dismiss(PathBuf),
    /// The network the computer is on now is home.
    SetHome,
    /// It isn't: stop asking on this network.
    NotHome,
    /// Connect by itself when away, on or off (a change to the worker's own settings, never a stale copy).
    SetAuto(bool),
    /// tikontrol's address ("" clears it).
    SetUrl(String),
    /// Start with the computer, on or off.
    Autostart(bool),
    /// Read everything now (the window or the tray menu was just opened).
    Refresh,
    /// Add a computer to the remote desktop list (checked again here).
    RemoteAdd { name: String, address: String, kind: remote::Kind, port: String },
    /// Remove the computer of this name.
    RemoteRemove(String),
    /// Open the computer of this name in the OS's remote desktop app, bringing the VPN up first when away.
    RemoteOpen(String),
}

#[derive(Debug, Clone, Default)]
pub struct State {
    pub cfg: Config,
    pub link: Link,
    /// None: not known (no home set, or no network).
    pub home: Option<bool>,
    /// No home yet and this network's router announces itself as a MikroTik: ask "is this home?" (never decided alone).
    pub home_hint: bool,
    pub vpn_up: bool,
    pub router_ms: Option<u128>,
    pub tikontrol_ms: Option<u128>,
    /// The last result or error, shown in the window.
    pub note: String,
    /// The note is good news, not an error.
    pub note_ok: bool,
    pub busy: bool,
    /// A VPN profile just downloaded, offered for one-click use.
    pub offer: Option<Offer>,
    /// Starts with the computer (read once at start, then as set here).
    pub autostart: bool,
    /// Whether each saved remote desktop computer answered (same order as `cfg.remote`); empty: not checked yet.
    pub remote: Vec<bool>,
}

impl State {
    /// Away from home with the VPN off: home computers can't be reached, and aren't probed.
    pub fn away_without_vpn(&self) -> bool {
        self.home == Some(false) && !self.vpn_up
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Offer {
    pub name: String,
    pub path: PathBuf,
    /// Where the VPN would connect, and whether all traffic goes there: shown, because anyone can make a browser
    /// download a `.conf`.
    pub endpoint: String,
    pub full: bool,
    /// A different home router than the one already set up.
    pub other_router: bool,
}

/// The tunnel name for a file: always `tik-…`, so it can't collide with the user's own VPN or Wi-Fi connections.
pub fn tunnel_name(stem: &str) -> String {
    let stem = stem.strip_prefix("tik-").unwrap_or(stem);
    profile::name_from_file(&format!("tik-{stem}"))
}

/// A VPN profile downloaded in the last 15 minutes and not offered before. Only small regular `.conf` files that pass
/// `profile::check` and carry tikontrol's address line count; once a tikontrol address is known, it must match.
pub fn find_download(dir: &Path, skip: &[PathBuf], cfg: &Config) -> Option<Offer> {
    let now = std::time::SystemTime::now();
    std::fs::read_dir(dir).ok()?.flatten().find_map(|e| {
        let path = e.path();
        let m = e.metadata().ok()?; // not followed: a symlink is skipped
        let fresh = now.duration_since(m.modified().ok()?).ok()? < Duration::from_secs(900);
        if !m.is_file() || m.len() > 4096 || !fresh || skip.contains(&path) || path.extension()? != "conf" {
            return None;
        }
        let name = tunnel_name(path.file_stem()?.to_str()?);
        let p = profile::check(&name, &profile::read(&path).ok()?).ok()?;
        let url = p.tikontrol.as_deref()?;
        if !cfg.tikontrol_url.is_empty() && url != cfg.tikontrol_url {
            return None;
        }
        let other_router = cfg.peer_key.as_ref().is_some_and(|k| *k != p.peer_key);
        Some(Offer { name, path, endpoint: p.endpoint, full: p.full, other_router })
    })
}

pub type Shared = Arc<Mutex<State>>;

pub fn spawn(shared: Shared, seen: Arc<Mutex<crate::mndp::Seen>>, wake: impl Fn() + Send + 'static) -> Sender<Cmd> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || run(shared, seen, rx, wake));
    tx
}

fn run(shared: Shared, seen: Arc<Mutex<crate::mndp::Seen>>, rx: Receiver<Cmd>, wake: impl Fn()) {
    let dir = vpn::dir();
    if let Some(d) = &dir {
        vpn::clean_up(d);
    }
    let downloads = dirs::download_dir().or_else(|| dirs::home_dir().map(|h| h.join("Downloads")));
    let mut cfg = crate::config::load();
    let (mut last_mac, mut manual) = (None::<String>, false);
    let (mut skip, mut not_home) = (Vec::<PathBuf>::new(), Vec::<String>::new());
    let mut tick: u64 = 0;
    let mut autostart = crate::autostart::is_on();
    loop {
        tick += 1;
        let cmd = match rx.recv_timeout(Duration::from_secs(10)) {
            Ok(c) => Some(c),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        let note = |s: &str| { if let Ok(mut st) = shared.lock() { st.note = s.to_string(); st.note_ok = true; st.busy = true; } wake(); };
        let mut done = None::<Result<String, String>>;
        let cmd_seen = cmd.is_some();
        match cmd {
            Some(Cmd::Vpn(up)) => {
                note(if up { "Connecting…" } else { "Disconnecting…" });
                manual = true;
                done = Some(match (&cfg.tunnel, &dir) {
                    (Some(t), Some(d)) => vpn::set(t, up, d).map(|_| String::new()),
                    _ => Err("Import a profile first.".into()),
                });
            }
            Some(Cmd::Dismiss(p)) => skip.push(p),
            Some(Cmd::ImportFile { path, remove, auto }) => {
                skip.push(path.clone());
                done = Some(import(&mut cfg, &path, remove, auto, dir.as_deref()));
                autostart = crate::autostart::is_on(); // "connect by itself" turns it on
            }
            Some(Cmd::SetHome) => {
                done = Some(match net::read(false).gateway_mac {
                    Some(m) if net::shared_mac(&m) => Err("This network's router uses a shared address, so it can't be recognised as home.".into()),
                    Some(m) => { cfg.home_gateway_mac = Some(m); let _ = cfg.save(); Ok("This network is home now.".into()) }
                    None => Err("Can't see this network's router.".into()),
                });
            }
            Some(Cmd::NotHome) => not_home.extend(last_mac.clone()),
            Some(Cmd::SetAuto(on)) => {
                cfg.auto_connect = on;
                done = Some(cfg.save().map(|_| String::new()));
            }
            Some(Cmd::SetUrl(u)) => {
                done = Some(if u.is_empty() || net::url_parts(&u).is_some() {
                    cfg.tikontrol_url = u;
                    cfg.save().map(|_| String::new())
                } else {
                    Err("That isn't an http(s) address.".into())
                });
            }
            Some(Cmd::Autostart(on)) => {
                done = Some(crate::autostart::set(on).map(|_| String::new()));
                autostart = crate::autostart::is_on();
            }
            Some(Cmd::RemoteAdd { name, address, kind, port }) => {
                done = Some(remote::check_new(&cfg.remote, &name, &address, kind, &port).and_then(|c| {
                    cfg.remote.push(c);
                    cfg.save().map(|_| String::new())
                }));
            }
            Some(Cmd::RemoteRemove(name)) => {
                cfg.remote.retain(|c| c.name != name);
                done = Some(cfg.save().map(|_| String::new()));
            }
            Some(Cmd::RemoteOpen(name)) => {
                let before = shared.lock().map(|s| s.clone()).unwrap_or_default();
                if before.away_without_vpn() {
                    manual = true; // brought up for this: auto-connect doesn't take it down again
                }
                done = Some(open_remote(&cfg, &name, &before, dir.as_deref(), &note));
            }
            Some(Cmd::Refresh) | None => {}
        }
        // everything each tick while the window is open (or something was asked); hidden: Wi-Fi and delays once a minute
        let full = cmd_seen || now().saturating_sub(SHOWN.load(Ordering::Relaxed)) < 30 || tick % 6 == 1;
        let before = shared.lock().map(|s| s.clone()).unwrap_or_default();
        let mut link = net::read(full);
        // same network (same router MAC; two networks can share a gateway address): keep the last Wi-Fi reading
        if !full && link.gateway_mac.is_some() && link.gateway_mac == before.link.gateway_mac {
            link.wifi.clone_from(&before.link.wifi);
        }
        // a new network makes it automatic again; a moment without a gateway (a full tunnel coming up or going down)
        // isn't a new network
        if link.gateway_mac.is_some() && link.gateway_mac != last_mac {
            manual = false;
            last_mac.clone_from(&link.gateway_mac);
        }
        let home = match (&cfg.home_gateway_mac, &link.gateway_mac) {
            (Some(h), Some(g)) => Some(h == g),
            _ => None,
        };
        let home_hint = cfg.home_gateway_mac.is_none() && cfg.tunnel.is_some() && link.gateway_mac.as_ref().is_some_and(|g| {
            !net::shared_mac(g) && !not_home.contains(g) && seen.lock().is_ok_and(|s| s.list().iter().any(|n| &n.mac == g))
        });
        let offer = downloads.as_deref().and_then(|d| find_download(d, &skip, &cfg));
        let mut up = cfg.tunnel.as_deref().is_some_and(vpn::is_up);
        if let (Some(want), Some(t), Some(d)) = (net::auto_vpn(cfg.auto_connect, home, up, manual), &cfg.tunnel, &dir) {
            match vpn::set(t, want, d) {
                Ok(()) => up = want,
                Err(e) => {
                    // no retry every 10 s (on Windows that is an admin prompt each time): wait for the next network
                    manual = true;
                    done = Some(Err(format!("Couldn't {} by itself: {e}", if want { "connect" } else { "disconnect" })));
                }
            }
        }
        let ms = |a: Option<std::net::SocketAddr>, refused_ok| a.and_then(|a| net::latency(a, refused_ok)).map(|d| d.as_millis());
        let (router_ms, tikontrol_ms) = if full {
            (ms(link.gateway.map(|g| (g, 80).into()), true), ms(net::url_addr(&cfg.tikontrol_url), false))
        } else {
            (before.router_ms, before.tikontrol_ms)
        };
        // the saved computers only, and only while the window is open or something was asked; never on someone
        // else's network with the VPN off
        let shown = now().saturating_sub(SHOWN.load(Ordering::Relaxed)) < 30;
        let away_without_vpn = home == Some(false) && !up;
        let remote_reach = if away_without_vpn || cfg.remote.is_empty() {
            Vec::new()
        } else if shown || cmd_seen {
            remote::probe_all(&cfg.remote)
        } else if before.remote.len() == cfg.remote.len() {
            before.remote.clone()
        } else {
            Vec::new()
        };
        if let Ok(mut st) = shared.lock() {
            let (note, note_ok) = match done { Some(Ok(n)) => (n, true), Some(Err(e)) => (e, false), None => (st.note.clone(), st.note_ok) };
            *st = State { cfg: cfg.clone(), link, home, home_hint, vpn_up: up, router_ms, tikontrol_ms, note, note_ok, busy: false, offer, autostart, remote: remote_reach };
        }
        wake();
    }
}

/// Opens a saved computer. Away from home with the VPN off, the VPN comes up first (and must be up within 30 s).
fn open_remote(cfg: &Config, name: &str, before: &State, dir: Option<&Path>, note: &dyn Fn(&str)) -> Result<String, String> {
    let c = cfg.remote.iter().find(|c| c.name == name).ok_or("That computer isn't in the list any more.")?;
    if before.away_without_vpn() {
        let (Some(t), Some(d)) = (&cfg.tunnel, dir) else {
            return Err("You're away from home: set up the VPN first.".into());
        };
        note("Connecting the VPN…");
        vpn::set(t, true, d)?;
        let mut up = false;
        for _ in 0..60 {
            if vpn::is_up(t) {
                up = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        if !up {
            return Err("The VPN didn't come up, so the computer can't be reached.".into());
        }
        // a moment for the tunnel to pass traffic
        for _ in 0..5 {
            if remote::probe(c, Duration::from_secs(1)) {
                break;
            }
        }
    }
    note(&format!("Opening {}…", c.name));
    remote::open(c)?;
    Ok(String::new())
}

fn import(cfg: &mut Config, path: &Path, remove: bool, auto: bool, dir: Option<&Path>) -> Result<String, String> {
    let dir = dir.ok_or("no folder for the profile")?;
    let name = tunnel_name(path.file_stem().and_then(|s| s.to_str()).unwrap_or_default());
    let text = profile::read(path)?;
    let p = profile::check(&name, &text)?;
    vpn::import(&p.name, &text, dir, cfg.tunnel.as_deref() == Some(p.name.as_str()))?;
    if remove {
        let _ = std::fs::remove_file(path);
    }
    cfg.tunnel = Some(p.name.clone());
    cfg.endpoint = Some(p.endpoint);
    cfg.peer_key = Some(p.peer_key);
    if let Some(u) = p.tikontrol.filter(|_| cfg.tikontrol_url.is_empty()) {
        cfg.tikontrol_url = u;
    }
    if auto {
        cfg.auto_connect = true;
        let _ = crate::autostart::set(true);
    }
    cfg.save()?;
    Ok(if cfg!(target_os = "macos") { format!("Confirm {} in the WireGuard app.", p.name) } else { format!("{} is ready.", p.name) })
}

#[cfg(test)]
mod tests {
    use super::*;
    const K: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const K2: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=";

    fn conf(url: &str, key: &str) -> String {
        format!("{url}[Interface]\nPrivateKey = {K}\nAddress = 10.66.0.20/32\n\n[Peer]\nPublicKey = {key}\nEndpoint = home.example.net:13231\nAllowedIPs = 0.0.0.0/0\n")
    }

    #[test]
    fn tunnel_names_always_start_with_tik() {
        assert_eq!(tunnel_name("Home"), "tik-Home");
        assert_eq!(tunnel_name("tik-Laptop"), "tik-Laptop");
        assert_eq!(tunnel_name("eduroam"), "tik-eduroam");
    }

    #[test]
    fn only_tikontrol_profiles_are_offered_and_a_new_router_is_flagged() {
        let d = std::env::temp_dir().join(format!("tik-dl-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let url = "# tikontrol = https://192.168.88.2:8443/\n";
        std::fs::write(d.join("other-vpn.conf"), conf("", K)).unwrap();
        let mut cfg = Config::default();
        assert_eq!(find_download(&d, &[], &cfg), None, "no tikontrol line: not offered");
        std::fs::write(d.join("Laptop.conf"), conf(url, K)).unwrap();
        let o = find_download(&d, &[], &cfg).unwrap();
        assert_eq!((o.name.as_str(), o.endpoint.as_str(), o.full, o.other_router), ("tik-Laptop", "home.example.net", true, false));
        assert_eq!(find_download(&d, std::slice::from_ref(&o.path), &cfg), None, "offered once");
        cfg.peer_key = Some(K2.into());
        assert!(find_download(&d, &[], &cfg).unwrap().other_router);
        cfg.tikontrol_url = "https://192.0.2.9/".into();
        assert_eq!(find_download(&d, &[], &cfg), None, "another tikontrol's profile");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
