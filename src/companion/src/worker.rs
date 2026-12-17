//! The background part: every few seconds it reads the link and the VPN, decides home or away, and runs what the
//! window or the tray asked for. It runs whether the window is open or not.

use crate::config::Config;
use crate::net::{self, Link};
use crate::{profile, vpn};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub enum Cmd {
    Vpn(bool),
    /// Import a profile file; `remove` deletes it afterwards (a download, so the key isn't left behind).
    ImportFile { path: std::path::PathBuf, remove: bool },
    /// Don't offer this download again.
    Dismiss(std::path::PathBuf),
    /// The network the computer is on now is home.
    SetHome,
    Save(Config),
}

#[derive(Debug, Clone, Default)]
pub struct State {
    pub cfg: Config,
    pub link: Link,
    /// None: not known (no home set, or no network).
    pub home: Option<bool>,
    pub vpn_up: bool,
    pub router_ms: Option<u128>,
    pub tikontrol_ms: Option<u128>,
    /// The last result or error, shown in the window.
    pub note: String,
    pub busy: bool,
    /// The note is good news, not an error.
    pub note_ok: bool,
    /// A profile just downloaded from tikontrol, offered for one-click use.
    pub offer: Option<Offer>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Offer {
    pub name: String,
    pub path: std::path::PathBuf,
}

/// A profile from tikontrol downloaded in the last 15 minutes, not offered before. Only small `.conf` files that pass
/// `profile::check` count.
pub fn find_download(dir: &std::path::Path, skip: &[std::path::PathBuf]) -> Option<Offer> {
    let now = std::time::SystemTime::now();
    std::fs::read_dir(dir).ok()?.flatten().find_map(|e| {
        let path = e.path();
        let m = e.metadata().ok()?;
        let fresh = now.duration_since(m.modified().ok()?).ok()? < Duration::from_secs(900);
        if !m.is_file() || m.len() > 4096 || !fresh || skip.contains(&path) || path.extension()? != "conf" {
            return None;
        }
        let name = profile::name_from_file(path.file_stem()?.to_str()?);
        profile::check(&name, &std::fs::read_to_string(&path).ok()?).ok()?;
        Some(Offer { name, path })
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
    let downloads = dirs::download_dir().or_else(|| dirs::home_dir().map(|h| h.join("Downloads")));
    let mut cfg = crate::config::load();
    let (mut last_mac, mut manual, mut skip) = (None::<String>, false, Vec::<std::path::PathBuf>::new());
    loop {
        let cmd = match rx.recv_timeout(Duration::from_secs(10)) {
            Ok(c) => Some(c),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        let note = |s: &str| { if let Ok(mut st) = shared.lock() { st.note = s.to_string(); st.note_ok = true; st.busy = true; } wake(); };
        let mut done = None::<Result<String, String>>;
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
            Some(Cmd::ImportFile { path, remove }) => {
                skip.push(path.clone());
                let name = profile::name_from_file(path.file_stem().and_then(|s| s.to_str()).unwrap_or_default());
                let text = std::fs::metadata(&path).ok().filter(|m| m.len() <= 4096).and_then(|_| std::fs::read_to_string(&path).ok()).unwrap_or_default();
                done = Some(match (profile::check(&name, &text), &dir) {
                    (Ok(p), Some(d)) => match vpn::import(&p.name, &text, d) {
                        Ok(()) => {
                            if remove {
                                let _ = std::fs::remove_file(&path);
                            }
                            cfg.tunnel = Some(p.name.clone());
                            cfg.endpoint = Some(p.endpoint);
                            if let Some(u) = p.tikontrol.filter(|_| cfg.tikontrol_url.is_empty()) {
                                cfg.tikontrol_url = u;
                            }
                            cfg.auto_connect = true; // fewest clicks: away from home it just works
                            let _ = cfg.save();
                            Ok(if cfg!(target_os = "macos") { format!("Confirm {} in the WireGuard app.", p.name) } else { format!("{} is ready.", p.name) })
                        }
                        Err(e) => Err(e),
                    },
                    (Err(e), _) => Err(e),
                    (_, None) => Err("no folder for the profile".into()),
                });
            }
            Some(Cmd::SetHome) => {
                let l = net::read();
                done = Some(match l.gateway_mac {
                    Some(m) => { cfg.home_gateway_mac = Some(m); let _ = cfg.save(); Ok("This network is home now.".into()) }
                    None => Err("Can't see this network's router.".into()),
                });
            }
            Some(Cmd::Save(c)) => {
                cfg = c;
                done = Some(cfg.save().map(|_| String::new()));
            }
            None => {}
        }
        let link = net::read();
        // no home yet and the router in front of us announces itself as a MikroTik: that's home
        if cfg.home_gateway_mac.is_none() {
            let mikrotik = link.gateway_mac.as_ref().is_some_and(|g| seen.lock().is_ok_and(|s| s.list().iter().any(|n| &n.mac == g)));
            if mikrotik {
                cfg.home_gateway_mac.clone_from(&link.gateway_mac);
                let _ = cfg.save();
            }
        }
        let offer = downloads.as_deref().and_then(|d| find_download(d, &skip));
        if link.gateway_mac != last_mac {
            manual = false; // a new network: automatic again
            last_mac.clone_from(&link.gateway_mac);
        }
        let home = match (&cfg.home_gateway_mac, &link.gateway_mac) {
            (Some(h), Some(g)) => Some(h == g),
            _ => None,
        };
        let mut up = cfg.tunnel.as_deref().is_some_and(vpn::is_up);
        if let (Some(want), Some(t), Some(d)) = (net::auto_vpn(cfg.auto_connect, home, up, manual), &cfg.tunnel, &dir) {
            if vpn::set(t, want, d).is_ok() {
                up = want;
            }
        }
        let ms = |a: Option<std::net::SocketAddr>, refused_ok| a.and_then(|a| net::latency(a, refused_ok)).map(|d| d.as_millis());
        let router_ms = ms(link.gateway.map(|g| (g, 80).into()), true);
        let tikontrol_ms = ms(net::url_addr(&cfg.tikontrol_url), false);
        if let Ok(mut st) = shared.lock() {
            let (note, note_ok) = match done { Some(Ok(n)) => (n, true), Some(Err(e)) => (e, false), None => (st.note.clone(), st.note_ok) };
            *st = State { cfg: cfg.clone(), link, home, vpn_up: up, router_ms, tikontrol_ms, note, note_ok, busy: false, offer };
        }
        wake();
    }
}
