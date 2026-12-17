//! Remote desktop to a computer at home, the simple way: the companion starts the OS's own client (Remote Desktop
//! Connection, Windows App, Screen Sharing, Remmina) over the home VPN. No own protocol, relay, cloud or port
//! forwarding. The list holds only what the user typed; nothing else is ever probed, and nothing is scanned.
//!
//! Addresses are checked strictly (`host`) before they are stored, and every command gets separate arguments, never a
//! shell. The pure parts (checks, commands, the .rdp file) are tested on any OS.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv6Addr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How many computers the list holds.
pub const MAX: usize = 20;
/// A label's longest length, in characters.
const NAME_MAX: usize = 40;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// Windows Remote Desktop (RDP).
    #[default]
    Rdp,
    /// VNC, which macOS Screen Sharing and most Linux desktops speak.
    Vnc,
}

impl Kind {
    pub fn default_port(self) -> u16 {
        match self { Kind::Rdp => 3389, Kind::Vnc => 5900 }
    }

    pub fn label(self) -> &'static str {
        match self { Kind::Rdp => "Remote Desktop (RDP)", Kind::Vnc => "Screen Sharing (VNC)" }
    }

    fn scheme(self) -> &'static str {
        match self { Kind::Rdp => "rdp", Kind::Vnc => "vnc" }
    }
}

/// A computer at home, as saved in companion.json (no passwords: the remote desktop app asks for them).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Computer {
    /// The user's label, shown as plain text only.
    pub name: String,
    /// IPv4, IPv6 (no brackets) or a host name, checked by `host`.
    pub address: String,
    pub kind: Kind,
    /// None: the kind's usual port.
    pub port: Option<u16>,
}

impl Computer {
    pub fn port(&self) -> u16 {
        self.port.unwrap_or(self.kind.default_port())
    }

    /// "host:port", with an IPv6 address in brackets.
    pub fn target(&self) -> String {
        if self.address.parse::<Ipv6Addr>().is_ok() {
            format!("[{}]:{}", self.address, self.port())
        } else {
            format!("{}:{}", self.address, self.port())
        }
    }

    fn valid(&self) -> bool {
        valid_name(&self.name) && host(&self.address).as_deref() == Some(self.address.as_str()) && self.port != Some(0)
    }
}

/// A label: 1–40 characters, no control characters, no space at either end.
pub fn valid_name(s: &str) -> bool {
    let n = s.chars().count();
    (1..=NAME_MAX).contains(&n) && s.trim() == s && !s.chars().any(char::is_control)
}

/// The address as it is stored, or None: an IPv4 or IPv6 address (brackets are dropped; no zone such as `%eth0`) or a
/// host name of letters, digits, dots and hyphens. Anything else (spaces, quotes, `;`, `/`, `@`, a scheme, a path, a
/// leading `-` or `/` that a program could read as an option) is refused.
pub fn host(s: &str) -> Option<String> {
    let s = s.trim();
    let s = s.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(s);
    if let Ok(ip) = s.parse::<IpAddr>() {
        // stored as typed (an IPv6 address's own spelling), only when it is plain
        return (!ip.is_unspecified() && !ip.is_multicast()).then(|| s.to_ascii_lowercase());
    }
    if s.is_empty() || s.len() > 253 {
        return None;
    }
    let labels: Vec<&str> = s.split('.').collect();
    let ok = labels.iter().all(|l| {
        (1..=63).contains(&l.len()) && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    // the last part of a name is never all digits ("300.1.1.1" is a mistyped address, not a name)
    let last_ok = labels.last().is_some_and(|l| !l.bytes().all(|b| b.is_ascii_digit()));
    (ok && last_ok).then(|| s.to_string())
}

/// A new entry from the form, checked against the list: a fresh label, a valid address and port, room left.
pub fn check_new(list: &[Computer], name: &str, address: &str, kind: Kind, port: &str) -> Result<Computer, String> {
    let name = name.trim();
    if !valid_name(name) {
        return Err(format!("Give it a name of 1 to {NAME_MAX} characters."));
    }
    if list.iter().any(|c| c.name.to_lowercase() == name.to_lowercase()) {
        return Err("A computer with that name is already in the list.".into());
    }
    let address = host(address).ok_or("That isn't an IP address or a computer name (no spaces, slashes or rdp://).")?;
    let port = match port.trim() {
        "" => None,
        p => Some(p.parse::<u16>().ok().filter(|p| *p > 0).ok_or("The port is a number from 1 to 65535.")?),
    };
    if list.len() >= MAX {
        return Err(format!("The list holds up to {MAX} computers."));
    }
    Ok(Computer { name: name.into(), address, kind, port: port.filter(|p| *p != kind.default_port()) })
}

/// A list read from companion.json: invalid entries and repeated names dropped, at most `MAX`.
pub fn clean(list: Vec<Computer>) -> Vec<Computer> {
    let mut out: Vec<Computer> = Vec::new();
    for c in list {
        if c.valid() && out.len() < MAX && !out.iter().any(|o| o.name.to_lowercase() == c.name.to_lowercase()) {
            out.push(c);
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    Windows,
    Macos,
    Linux,
}

impl Os {
    pub fn this() -> Self {
        if cfg!(windows) { Os::Windows } else if cfg!(target_os = "macos") { Os::Macos } else { Os::Linux }
    }
}

/// The program and its separate arguments that open `c`. `rdp_file` is the .rdp file written for macOS.
pub fn command(os: Os, c: &Computer, rdp_file: Option<&Path>) -> Result<(String, Vec<String>), String> {
    let url = format!("{}://{}", c.kind.scheme(), c.target());
    Ok(match (os, c.kind) {
        (Os::Windows, Kind::Rdp) => ("mstsc.exe".into(), vec![format!("/v:{}", c.target())]),
        // Windows has no VNC viewer of its own: whichever one is set up for vnc:// links
        (Os::Windows, Kind::Vnc) => ("rundll32".into(), vec!["url.dll,FileProtocolHandler".into(), url]),
        (Os::Macos, Kind::Vnc) => ("open".into(), vec![url]),
        // a .rdp file opens in Windows App or Microsoft Remote Desktop, whichever is installed; the rdp:// link
        // format differs between their versions
        (Os::Macos, Kind::Rdp) => ("open".into(), vec![rdp_file.ok_or("no .rdp file")?.to_string_lossy().into_owned()]),
        (Os::Linux, _) => ("xdg-open".into(), vec![url]),
    })
}

/// What to say when the client didn't start.
pub fn failure(os: Os, kind: Kind) -> &'static str {
    match (os, kind) {
        (Os::Windows, Kind::Rdp) => "Couldn't start Remote Desktop Connection (mstsc).",
        (Os::Windows, Kind::Vnc) => "No VNC viewer is set up for vnc:// links. Install one, for example TigerVNC.",
        (Os::Macos, Kind::Rdp) => "No app opens .rdp files. Install Windows App (by Microsoft) from the App Store.",
        (Os::Macos, Kind::Vnc) => "Screen Sharing didn't open.",
        (Os::Linux, Kind::Rdp) => "No app opens rdp:// links. Install Remmina with its RDP plugin.",
        (Os::Linux, Kind::Vnc) => "No app opens vnc:// links. Install Remmina with its VNC plugin.",
    }
}

/// A minimal .rdp file: the address only. No user name or password; the app asks.
pub fn rdp_file(c: &Computer) -> String {
    format!("full address:s:{}\r\nprompt for credentials:i:1\r\nscreen mode id:i:2\r\n", c.target())
}

/// The .rdp file's place: the app's private folder (only this user can read it).
fn rdp_path(c: &Computer) -> Option<PathBuf> {
    let d = dirs::data_local_dir()?.join("tikontrol").join("remote");
    std::fs::create_dir_all(&d).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).ok()?;
    }
    // the address is checked, so it is safe in a file name once ':' (IPv6) is replaced
    Some(d.join(format!("{}-{}.rdp", c.address.replace(':', "-"), c.port())))
}

/// Opens `c` in the OS's remote desktop app.
pub fn open(c: &Computer) -> Result<(), String> {
    let os = Os::this();
    let file = if (os, c.kind) == (Os::Macos, Kind::Rdp) {
        let p = rdp_path(c).ok_or("no folder for the .rdp file")?;
        crate::vpn::write_private(&p, &rdp_file(c))?;
        Some(p)
    } else {
        None
    };
    let (prog, args) = command(os, c, file.as_deref())?;
    start(&prog, &args).map_err(|_| failure(os, c.kind).to_string())
}

/// Starts a program with separate arguments. A quick non-zero exit (`open` or `xdg-open` with no app for the file or
/// link) is an error; a client that keeps running (mstsc) is success, and is reaped in the background.
fn start(prog: &str, args: &[String]) -> Result<(), ()> {
    let mut c = std::process::Command::new(prog);
    c.args(args).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let mut child = c.spawn().map_err(|_| ())?;
    for _ in 0..30 {
        match child.try_wait() {
            Ok(Some(s)) => return if s.success() { Ok(()) } else { Err(()) },
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(_) => return Err(()),
        }
    }
    std::thread::spawn(move || { let _ = child.wait(); });
    Ok(())
}

/// Whether the computer answers on its port: one TCP connection attempt (per address of a name), `timeout` each. A
/// refused port is "not reachable" (Remote Desktop is off).
pub fn probe(c: &Computer, timeout: Duration) -> bool {
    let Ok(addrs) = (c.address.as_str(), c.port()).to_socket_addrs() else { return false };
    addrs.take(2).any(|a| TcpStream::connect_timeout(&a, timeout).is_ok())
}

/// All of them at once (each in its own short thread), so a long list still takes about a second.
pub fn probe_all(list: &[Computer]) -> Vec<bool> {
    std::thread::scope(|s| {
        let hs: Vec<_> = list.iter().map(|c| s.spawn(move || probe(c, Duration::from_secs(1)))).collect();
        hs.into_iter().map(|h| h.join().unwrap_or(false)).collect()
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    Checking,
    Yes,
    No,
    /// Away from home with the VPN off: not probed (home addresses aren't tried on someone else's network).
    VpnNeeded,
}

pub fn reach(probed: Option<bool>, away_without_vpn: bool) -> Reach {
    match (away_without_vpn, probed) {
        (true, _) => Reach::VpnNeeded,
        (false, None) => Reach::Checking,
        (false, Some(true)) => Reach::Yes,
        (false, Some(false)) => Reach::No,
    }
}

impl Reach {
    pub fn text(self) -> &'static str {
        match self { Reach::Checking => "Checking…", Reach::Yes => "Reachable", Reach::No => "Not reachable", Reach::VpnNeeded => "VPN needed" }
    }
}

/// A label for a tray menu item: `&` is a mnemonic marker there, so it is doubled to show as itself.
pub fn menu_text(name: &str) -> String {
    name.replace('&', "&&")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pc(address: &str, kind: Kind, port: Option<u16>) -> Computer {
        Computer { name: "Desk".into(), address: address.into(), kind, port }
    }

    #[test]
    fn addresses_are_checked_strictly() {
        for ok in ["192.0.2.10", "2001:db8::5", "[2001:db8::5]", "desk", "desk.home.example.net", "pc-1.lan", " 192.0.2.10 "] {
            assert!(host(ok).is_some(), "{ok}");
        }
        assert_eq!(host("[2001:DB8::5]").as_deref(), Some("2001:db8::5"));
        for bad in [
            "", " ", "rdp://desk", "desk/x", "desk:3389", "a b", "\"desk\"", "desk;calc", "desk&calc", "$(x)", "`x`", "user@desk",
            "-desk", "/v:desk", "desk-", "a..b", ".desk", "desk.", "300.1.1.1", "1.2.3", "fe80::1%eth0", "0.0.0.0", "::",
            "224.0.0.1", "dësk", &"a".repeat(64), "'x'", "x|y", "x>y", "x\\y",
        ] {
            assert_eq!(host(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn new_entries_are_checked_against_the_list() {
        let mut list = vec![];
        let c = check_new(&list, " Desk ", "192.0.2.10", Kind::Rdp, "").unwrap();
        assert_eq!(c, pc("192.0.2.10", Kind::Rdp, None));
        list.push(c);
        assert!(check_new(&list, "desk", "192.0.2.11", Kind::Rdp, "").unwrap_err().contains("already"));
        assert!(check_new(&list, "", "192.0.2.11", Kind::Rdp, "").is_err());
        assert!(check_new(&list, &"x".repeat(41), "192.0.2.11", Kind::Rdp, "").is_err());
        assert!(check_new(&list, "Tab\there", "192.0.2.11", Kind::Rdp, "").is_err());
        assert!(check_new(&list, "Mac", "192.0.2.11", Kind::Vnc, "0").is_err());
        assert!(check_new(&list, "Mac", "192.0.2.11", Kind::Vnc, "70000").is_err());
        assert!(check_new(&list, "Mac", "rdp://x", Kind::Vnc, "").is_err());
        assert_eq!(check_new(&list, "Mac", "192.0.2.11", Kind::Vnc, "5900").unwrap().port, None, "the usual port isn't stored");
        assert_eq!(check_new(&list, "Mac", "192.0.2.11", Kind::Vnc, "5901").unwrap().port, Some(5901));
        let full: Vec<Computer> = (0..MAX).map(|i| Computer { name: format!("pc{i}"), ..pc("192.0.2.1", Kind::Rdp, None) }).collect();
        assert!(check_new(&full, "one more", "192.0.2.11", Kind::Rdp, "").unwrap_err().contains("up to"));
    }

    #[test]
    fn a_hand_edited_list_is_cleaned() {
        let list = vec![
            pc("192.0.2.10", Kind::Rdp, None),
            pc("192.0.2.11", Kind::Rdp, None), // same name
            Computer { name: "Bad".into(), ..pc("x; rm -rf", Kind::Rdp, None) },
            Computer { name: "Port".into(), ..pc("192.0.2.12", Kind::Vnc, Some(0)) },
            Computer { name: "".into(), ..pc("192.0.2.13", Kind::Vnc, None) },
            Computer { name: "Brackets".into(), ..pc("[2001:db8::5]", Kind::Vnc, None) },
        ];
        assert_eq!(clean(list), vec![pc("192.0.2.10", Kind::Rdp, None)]);
        let many: Vec<Computer> = (0..30).map(|i| Computer { name: format!("pc{i}"), ..pc("192.0.2.1", Kind::Rdp, None) }).collect();
        assert_eq!(clean(many).len(), MAX);
        let c: Computer = serde_json::from_str(r#"{"name":"Mac","address":"mac.example.net","kind":"vnc"}"#).unwrap();
        assert_eq!((c.kind, c.port()), (Kind::Vnc, 5900));
    }

    #[test]
    fn each_os_gets_its_own_client_with_separate_arguments() {
        let rdp = pc("192.0.2.10", Kind::Rdp, None);
        let vnc6 = pc("2001:db8::5", Kind::Vnc, Some(5901));
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(command(Os::Windows, &rdp, None).unwrap(), ("mstsc.exe".into(), s(&["/v:192.0.2.10:3389"])));
        assert_eq!(command(Os::Windows, &vnc6, None).unwrap(), ("rundll32".into(), s(&["url.dll,FileProtocolHandler", "vnc://[2001:db8::5]:5901"])));
        assert_eq!(command(Os::Macos, &vnc6, None).unwrap(), ("open".into(), s(&["vnc://[2001:db8::5]:5901"])));
        let f = Path::new("/tmp/x/192.0.2.10-3389.rdp");
        assert_eq!(command(Os::Macos, &rdp, Some(f)).unwrap(), ("open".into(), s(&["/tmp/x/192.0.2.10-3389.rdp"])));
        assert!(command(Os::Macos, &rdp, None).is_err());
        assert_eq!(command(Os::Linux, &rdp, None).unwrap(), ("xdg-open".into(), s(&["rdp://192.0.2.10:3389"])));
        assert_eq!(command(Os::Linux, &pc("desk.example.net", Kind::Vnc, None), None).unwrap().1, s(&["vnc://desk.example.net:5900"]));
        assert!(failure(Os::Linux, Kind::Rdp).contains("Remmina"));
        assert!(failure(Os::Macos, Kind::Rdp).contains("Windows App"));
    }

    #[test]
    fn the_rdp_file_holds_only_the_address() {
        let f = rdp_file(&pc("2001:db8::5", Kind::Rdp, Some(3390)));
        assert_eq!(f, "full address:s:[2001:db8::5]:3390\r\nprompt for credentials:i:1\r\nscreen mode id:i:2\r\n");
        for secret in ["username", "password", "domain", "gateway"] {
            assert!(!f.to_lowercase().contains(secret), "{secret}");
        }
    }

    #[test]
    fn the_probe_tries_only_the_saved_port() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let c = Computer { port: Some(port), ..pc("127.0.0.1", Kind::Rdp, None) };
        assert!(probe(&c, Duration::from_secs(1)));
        drop(l);
        assert!(!probe(&c, Duration::from_secs(1)), "a closed port isn't reachable");
        assert_eq!(probe_all(&[c.clone(), c]), vec![false, false]);
        assert_eq!(probe_all(&[]), Vec::<bool>::new());
    }

    #[test]
    fn the_status_says_when_the_vpn_is_needed() {
        assert_eq!(reach(Some(true), true), Reach::VpnNeeded);
        assert_eq!(reach(None, false).text(), "Checking…");
        assert_eq!(reach(Some(true), false).text(), "Reachable");
        assert_eq!(reach(Some(false), false).text(), "Not reachable");
        assert_eq!(menu_text("Ann & Bob"), "Ann && Bob");
    }
}
