//! Remote desktop to a computer at home, the simple way: the companion starts the OS's own client (Remote Desktop
//! Connection, Windows App, Screen Sharing, Remmina) over the home VPN. No own protocol, relay, cloud or port
//! forwarding. The list holds only what the user typed; nothing else is ever probed, and nothing is scanned.
//!
//! Addresses are checked strictly (`host`) before they are stored, and every program gets separate arguments, never a
//! shell. The pure parts (checks, commands, the .rdp file) are tested on any OS.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How many computers the list holds.
pub const MAX: usize = 20;
/// A label's longest length, in characters.
const NAME_MAX: usize = 40;
/// The longest wait for a name lookup or a connection.
const WAIT: Duration = Duration::from_secs(1);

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
    /// IPv4, IPv6 (no brackets) or a lower-case host name, checked by `host`.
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

/// Characters that change how text around them is shown or are invisible (bidi controls, zero-width and other format
/// characters), so a label can't pretend to be another one.
fn hidden_char(c: char) -> bool {
    matches!(c as u32,
        0x00AD | 0x034F | 0x061C | 0x115F | 0x1160 | 0x17B4 | 0x17B5 | 0x180B..=0x180F | 0x200B..=0x200F | 0x202A..=0x202E
        | 0x2060..=0x206F | 0x3164 | 0xFE00..=0xFE0F | 0xFEFF | 0xFFA0 | 0xFFF0..=0xFFFB | 0x1D173..=0x1D17A | 0xE0000..=0xE0FFF)
}

/// A label: 1–40 characters, no space at either end, no control, invisible or bidi characters and no whitespace other
/// than a plain space.
pub fn valid_name(s: &str) -> bool {
    let n = s.chars().count();
    (1..=NAME_MAX).contains(&n)
        && s.trim() == s
        && !s.chars().any(|c| c.is_control() || (c.is_whitespace() && c != ' ') || hidden_char(c))
}

/// The address as it is stored, or None: an IPv4 or IPv6 address (brackets are dropped; no zone such as `%eth0`) or a
/// host name of letters, digits, dots and hyphens (stored in lower case). Anything else (spaces, quotes, `;`, `/`,
/// `@`, a scheme, a path, a leading `-` or `/` that a program could read as an option) is refused, and so are the
/// unspecified, broadcast and multicast addresses.
pub fn host(s: &str) -> Option<String> {
    let s = s.trim();
    let s = s.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(s);
    if let Ok(ip) = s.parse::<IpAddr>() {
        let broadcast = matches!(ip, IpAddr::V4(v4) if v4.is_broadcast());
        return (!ip.is_unspecified() && !ip.is_multicast() && !broadcast).then(|| s.to_ascii_lowercase());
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
    (ok && last_ok).then(|| s.to_ascii_lowercase())
}

/// The form field a problem is in, so the window can show it next to that field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Name,
    Address,
    Port,
    List,
}

/// A new entry from the form, checked against the list: a fresh label, a valid address and port, room left.
pub fn check_new(list: &[Computer], name: &str, address: &str, kind: Kind, port: &str) -> Result<Computer, (Field, String)> {
    let name = name.trim();
    if !valid_name(name) {
        return Err((Field::Name, format!("Give it a name of 1 to {NAME_MAX} characters, without special characters.")));
    }
    if list.iter().any(|c| c.name.to_lowercase() == name.to_lowercase()) {
        return Err((Field::Name, "A computer with that name is already in the list.".into()));
    }
    let address = host(address).ok_or((Field::Address, "That isn't an IP address or a computer name (no spaces, slashes or rdp://).".into()))?;
    let port = match port.trim() {
        "" => None,
        p => Some(p.parse::<u16>().ok().filter(|p| *p > 0).ok_or((Field::Port, "The port is a number from 1 to 65535.".to_string()))?),
    };
    if list.len() >= MAX {
        return Err((Field::List, format!("The list holds up to {MAX} computers.")));
    }
    Ok(Computer { name: name.into(), address, kind, port: port.filter(|p| *p != kind.default_port()) })
}

/// A list read from companion.json, entry by entry: entries that don't parse or don't pass the checks are dropped,
/// and so are repeated names; at most `MAX`. One bad entry never costs the rest of the settings.
pub fn clean(raw: serde_json::Value) -> Vec<Computer> {
    let mut out: Vec<Computer> = Vec::new();
    let serde_json::Value::Array(items) = raw else { return out };
    for c in items.into_iter().filter_map(|v| serde_json::from_value::<Computer>(v).ok()) {
        if c.valid() && out.len() < MAX && !out.iter().any(|o| o.name.to_lowercase() == c.name.to_lowercase()) {
            out.push(c);
        }
    }
    out
}

/// serde `deserialize_with` for the list (see `clean`).
pub fn deserialize_list<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Computer>, D::Error> {
    Ok(clean(serde_json::Value::deserialize(d)?))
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

/// How a computer is opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Launch {
    /// A program by its full path, with separate arguments.
    Run(PathBuf, Vec<String>),
    /// A link handed to the Windows shell (ShellExecuteW), which opens the app set up for it.
    Shell(String),
}

/// How to open `c`. `rdp_file` is the .rdp file written for macOS; `system_dir` is Windows' System32 folder.
pub fn command(os: Os, c: &Computer, rdp_file: Option<&Path>, system_dir: Option<&Path>) -> Result<Launch, String> {
    let url = format!("{}://{}", c.kind.scheme(), c.target());
    Ok(match (os, c.kind) {
        // by its full path, so a mstsc.exe in the current folder or on PATH is never started instead
        (Os::Windows, Kind::Rdp) => Launch::Run(system_dir.ok_or("can't find the Windows system folder")?.join("mstsc.exe"), vec![format!("/v:{}", c.target())]),
        // Windows has no VNC viewer of its own: whichever one is set up for vnc:// links
        (Os::Windows, Kind::Vnc) => Launch::Shell(url),
        (Os::Macos, Kind::Vnc) => Launch::Run("/usr/bin/open".into(), vec![url]),
        // a .rdp file opens in Windows App or Microsoft Remote Desktop, whichever is installed; the rdp:// link
        // format differs between their versions
        (Os::Macos, Kind::Rdp) => Launch::Run("/usr/bin/open".into(), vec![rdp_file.ok_or("no .rdp file")?.to_string_lossy().into_owned()]),
        (Os::Linux, _) => Launch::Run("xdg-open".into(), vec![url]),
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

/// The app's private folder for .rdp files (only this user can open it).
fn rdp_dir() -> Option<PathBuf> {
    let d = dirs::data_local_dir()?.join("tikontrol").join("remote");
    std::fs::create_dir_all(&d).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).ok()?;
    }
    Some(d)
}

/// The .rdp file's name: the address is checked, so it is safe in a file name once ':' (IPv6) is replaced.
fn rdp_name(c: &Computer) -> String {
    format!("{}-{}.rdp", c.address.replace(':', "-"), c.port())
}

/// Writes `text` to `dir/name` without following a link planted there: a new file of a fresh name (create_new, only
/// this user may read it), then renamed over the old one (a rename replaces a link, it doesn't write through it).
pub fn write_new(dir: &Path, name: &str, text: &str) -> Result<PathBuf, String> {
    use std::io::Write;
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
    let tmp = dir.join(format!(".{name}.{}.{nanos}.tmp", std::process::id()));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let fail = |e: std::io::Error| format!("can't write the .rdp file: {e}");
    let mut f = o.open(&tmp).map_err(fail)?;
    if let Err(e) = f.write_all(text.as_bytes()) {
        let _ = std::fs::remove_file(&tmp);
        return Err(fail(e));
    }
    drop(f);
    let path = dir.join(name);
    std::fs::rename(&tmp, &path).map_err(|e| { let _ = std::fs::remove_file(&tmp); fail(e) })?;
    Ok(path)
}

/// A computer was removed from the list: its .rdp file goes too (if one was written).
pub fn forget(c: &Computer) {
    if let Some(d) = dirs::data_local_dir().map(|d| d.join("tikontrol").join("remote")) {
        let _ = std::fs::remove_file(d.join(rdp_name(c)));
    }
}

/// Opens `c` in the OS's remote desktop app.
pub fn open(c: &Computer) -> Result<(), String> {
    let os = Os::this();
    let file = if (os, c.kind) == (Os::Macos, Kind::Rdp) {
        Some(write_new(&rdp_dir().ok_or("no folder for the .rdp file")?, &rdp_name(c), &rdp_file(c))?)
    } else {
        None
    };
    // Linux: xdg-open falls back to a browser or does nothing when no app takes the link, so ask first
    if os == Os::Linux {
        let mime = format!("x-scheme-handler/{}", c.kind.scheme());
        if !crate::net::run("xdg-mime", &["query", "default", &mime]).is_some_and(|o| !o.trim().is_empty()) {
            return Err(failure(os, c.kind).into());
        }
    }
    let ok = match command(os, c, file.as_deref(), system_dir().as_deref())? {
        Launch::Run(prog, args) => start(&prog, &args),
        Launch::Shell(url) => shell_open(&url),
    };
    ok.then_some(()).ok_or_else(|| failure(os, c.kind).to_string())
}

/// Windows' System32 folder, from the system itself (not from a variable another program could set).
#[cfg(windows)]
fn system_dir() -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    let mut buf = [0u16; 260];
    // SAFETY: the buffer and its length match; the call writes at most that many characters.
    let n = unsafe { windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    (n > 0 && n < buf.len()).then(|| PathBuf::from(std::ffi::OsString::from_wide(&buf[..n])))
}

#[cfg(not(windows))]
fn system_dir() -> Option<PathBuf> {
    None
}

/// Opens a link with the app Windows has set up for it. False when none is (or it failed).
#[cfg(windows)]
fn shell_open(url: &str) -> bool {
    let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let (verb, file) = (wide("open"), wide(url));
    // SAFETY: both strings are NUL-terminated and outlive the call; the other pointers may be null.
    let h = unsafe {
        windows_sys::Win32::UI::Shell::ShellExecuteW(
            std::ptr::null_mut(), verb.as_ptr(), file.as_ptr(), std::ptr::null(), std::ptr::null(),
            windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL,
        )
    };
    // more than 32: started; SE_ERR_NOASSOC (31) and the other codes: no app or an error
    h as usize > 32
}

#[cfg(not(windows))]
fn shell_open(_: &str) -> bool {
    false
}

/// Starts a program with separate arguments. A quick non-zero exit (`open` with no app for the file) is a failure; a
/// client that keeps running (mstsc) is success, and is reaped in the background.
fn start(prog: &Path, args: &[String]) -> bool {
    let mut c = std::process::Command::new(prog);
    c.args(args).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let Ok(mut child) = c.spawn() else { return false };
    for _ in 0..30 {
        match child.try_wait() {
            Ok(Some(s)) => return s.success(),
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(_) => return false,
        }
    }
    std::thread::spawn(move || { let _ = child.wait(); });
    true
}

/// The computer's addresses: an IP as is; a name looked up on its own thread and given up after `WAIT`, so a slow DNS
/// server never holds up the caller (the lookup finishes, unheard, in the background).
fn addrs(c: &Computer) -> Vec<SocketAddr> {
    if let Ok(ip) = c.address.parse::<IpAddr>() {
        return vec![SocketAddr::new(ip, c.port())];
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let (h, p) = (c.address.clone(), c.port());
    std::thread::spawn(move || {
        let _ = tx.send((h.as_str(), p).to_socket_addrs().map(|a| a.take(2).collect::<Vec<_>>()).unwrap_or_default());
    });
    rx.recv_timeout(WAIT).unwrap_or_default()
}

/// Whether the computer answers on its port: one TCP connection attempt (per address of a name), 1 s each. A refused
/// port is "not reachable" (Remote Desktop is off).
pub fn probe(c: &Computer) -> bool {
    addrs(c).iter().any(|a| TcpStream::connect_timeout(a, WAIT).is_ok())
}

/// All of them at once (each in its own short thread), so a long list still takes about a second or two.
pub fn probe_all(list: &[Computer]) -> Vec<bool> {
    std::thread::scope(|s| {
        let hs: Vec<_> = list.iter().map(|c| s.spawn(move || probe(c))).collect();
        hs.into_iter().map(|h| h.join().unwrap_or(false)).collect()
    })
}

/// Home computers are probed only at home or over the VPN: never on someone else's network, or one not known as home.
pub fn may_probe(home: Option<bool>, vpn_up: bool) -> bool {
    home == Some(true) || vpn_up
}

/// What Open does first: Ok(true) brings the VPN up, Ok(false) opens straight away. Away (or on a network not known
/// as home) the VPN comes up when there is one; without one, away is an error and an unknown network is tried as is.
pub fn needs_vpn(home: Option<bool>, vpn_up: bool, has_tunnel: bool) -> Result<bool, &'static str> {
    match (home, vpn_up, has_tunnel) {
        (Some(true), _, _) | (_, true, _) => Ok(false),
        (_, false, true) => Ok(true),
        (Some(false), false, false) => Err("You're away from home: set up the VPN first."),
        (None, false, false) => Ok(false),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    Checking,
    Yes,
    No,
    /// Away from home with the VPN off: not probed.
    VpnNeeded,
    /// A network not known as home, VPN off: not probed.
    UnknownNetwork,
}

pub fn reach(probed: Option<bool>, home: Option<bool>, vpn_up: bool) -> Reach {
    if !may_probe(home, vpn_up) {
        return if home == Some(false) { Reach::VpnNeeded } else { Reach::UnknownNetwork };
    }
    match probed { None => Reach::Checking, Some(true) => Reach::Yes, Some(false) => Reach::No }
}

impl Reach {
    pub fn text(self) -> &'static str {
        match self {
            Reach::Checking => "Checking…",
            Reach::Yes => "Reachable",
            Reach::No => "Not reachable",
            Reach::VpnNeeded => "VPN needed",
            Reach::UnknownNetwork => "Unknown network",
        }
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
        assert_eq!(host("Desk.Example.NET").as_deref(), Some("desk.example.net"));
        for bad in [
            "", " ", "rdp://desk", "desk/x", "desk:3389", "a b", "\"desk\"", "desk;calc", "desk&calc", "$(x)", "`x`", "user@desk",
            "-desk", "/v:desk", "desk-", "a..b", ".desk", "desk.", "300.1.1.1", "1.2.3", "fe80::1%eth0", "0.0.0.0", "::",
            "224.0.0.1", "255.255.255.255", "ff02::1", "dësk", &"a".repeat(64), "'x'", "x|y", "x>y", "x\\y",
        ] {
            assert_eq!(host(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn labels_have_no_hidden_characters() {
        for ok in ["Desk", "Ann & Bob's PC", "Kancelária", "書斎"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in ["", " Desk", "Desk ", "Tab\there", "a\u{00a0}b", "a\u{2003}b", "a\u{200b}b", "a\u{200d}b", "a\u{202e}b", "a\u{2066}b", "a\u{feff}b", "a\u{00ad}b", "a\u{e0041}b", &"x".repeat(41)] {
            assert!(!valid_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn new_entries_are_checked_against_the_list() {
        let mut list = vec![];
        let c = check_new(&list, " Desk ", "192.0.2.10", Kind::Rdp, "").unwrap();
        assert_eq!(c, pc("192.0.2.10", Kind::Rdp, None));
        list.push(c);
        let field = |r: Result<Computer, (Field, String)>| r.unwrap_err().0;
        assert_eq!(field(check_new(&list, "desk", "192.0.2.11", Kind::Rdp, "")), Field::Name, "the same name");
        assert_eq!(field(check_new(&list, "", "192.0.2.11", Kind::Rdp, "")), Field::Name);
        assert_eq!(field(check_new(&list, "Mac", "192.0.2.11", Kind::Vnc, "0")), Field::Port);
        assert_eq!(field(check_new(&list, "Mac", "192.0.2.11", Kind::Vnc, "70000")), Field::Port);
        assert_eq!(field(check_new(&list, "Mac", "rdp://x", Kind::Vnc, "")), Field::Address);
        assert_eq!(check_new(&list, "Mac", "192.0.2.11", Kind::Vnc, "5900").unwrap().port, None, "the usual port isn't stored");
        assert_eq!(check_new(&list, "Mac", "192.0.2.11", Kind::Vnc, "5901").unwrap().port, Some(5901));
        let full: Vec<Computer> = (0..MAX).map(|i| Computer { name: format!("pc{i}"), ..pc("192.0.2.1", Kind::Rdp, None) }).collect();
        assert_eq!(field(check_new(&full, "one more", "192.0.2.11", Kind::Rdp, "")), Field::List);
    }

    #[test]
    fn a_hand_edited_list_is_cleaned_entry_by_entry() {
        let raw = serde_json::json!([
            {"name": "Desk", "address": "192.0.2.10", "kind": "rdp"},
            {"name": "desk", "address": "192.0.2.11", "kind": "rdp"},
            {"name": "Bad", "address": "x; rm -rf", "kind": "rdp"},
            {"name": "Port", "address": "192.0.2.12", "kind": "vnc", "port": 0},
            {"name": "", "address": "192.0.2.13", "kind": "vnc"},
            {"name": "Brackets", "address": "[2001:db8::5]", "kind": "vnc"},
            {"name": "Kind", "address": "192.0.2.14", "kind": "teamviewer"},
            {"name": "Big", "address": "192.0.2.15", "port": 99999},
            "not an object",
            {"name": "Mac", "address": "mac.example.net", "kind": "vnc"},
        ]);
        let list = clean(raw);
        assert_eq!(list.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(), ["Desk", "Mac"]);
        assert_eq!((list[1].kind, list[1].port()), (Kind::Vnc, 5900));
        assert_eq!(clean(serde_json::json!(5)), vec![]);
        let many: Vec<serde_json::Value> = (0..30).map(|i| serde_json::json!({"name": format!("pc{i}"), "address": "192.0.2.1"})).collect();
        assert_eq!(clean(serde_json::Value::Array(many)).len(), MAX);
    }

    #[test]
    fn each_os_gets_its_own_client_with_separate_arguments() {
        let rdp = pc("192.0.2.10", Kind::Rdp, None);
        let vnc6 = pc("2001:db8::5", Kind::Vnc, Some(5901));
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let sys = Path::new(r"C:\Windows\System32");
        assert_eq!(command(Os::Windows, &rdp, None, Some(sys)).unwrap(), Launch::Run(sys.join("mstsc.exe"), s(&["/v:192.0.2.10:3389"])));
        assert!(command(Os::Windows, &rdp, None, None).is_err(), "never mstsc from PATH");
        assert_eq!(command(Os::Windows, &vnc6, None, Some(sys)).unwrap(), Launch::Shell("vnc://[2001:db8::5]:5901".into()));
        assert_eq!(command(Os::Macos, &vnc6, None, None).unwrap(), Launch::Run("/usr/bin/open".into(), s(&["vnc://[2001:db8::5]:5901"])));
        let f = Path::new("/tmp/x/192.0.2.10-3389.rdp");
        assert_eq!(command(Os::Macos, &rdp, Some(f), None).unwrap(), Launch::Run("/usr/bin/open".into(), s(&["/tmp/x/192.0.2.10-3389.rdp"])));
        assert!(command(Os::Macos, &rdp, None, None).is_err());
        assert_eq!(command(Os::Linux, &rdp, None, None).unwrap(), Launch::Run("xdg-open".into(), s(&["rdp://192.0.2.10:3389"])));
        assert_eq!(command(Os::Linux, &pc("desk.example.net", Kind::Vnc, None), None, None).unwrap(), Launch::Run("xdg-open".into(), s(&["vnc://desk.example.net:5900"])));
        assert!(failure(Os::Linux, Kind::Rdp).contains("Remmina"));
        assert!(failure(Os::Macos, Kind::Rdp).contains("Windows App"));
    }

    #[test]
    fn the_rdp_file_holds_only_the_address_and_is_written_safely() {
        let c = pc("2001:db8::5", Kind::Rdp, Some(3390));
        let f = rdp_file(&c);
        assert_eq!(f, "full address:s:[2001:db8::5]:3390\r\nprompt for credentials:i:1\r\nscreen mode id:i:2\r\n");
        for secret in ["username", "password", "domain", "gateway"] {
            assert!(!f.to_lowercase().contains(secret), "{secret}");
        }
        assert_eq!(rdp_name(&c), "2001-db8--5-3390.rdp");
        let d = std::env::temp_dir().join(format!("tik-rdp-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = write_new(&d, "a.rdp", "one").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "one");
        assert_eq!(std::fs::read_to_string(write_new(&d, "a.rdp", "two").unwrap()).unwrap(), "two", "replaced");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
            // a link planted in its place is replaced, not written through
            let victim = d.join("victim");
            std::fs::write(&victim, "keep").unwrap();
            std::fs::remove_file(&p).unwrap();
            std::os::unix::fs::symlink(&victim, &p).unwrap();
            write_new(&d, "a.rdp", "three").unwrap();
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
            assert!(!std::fs::symlink_metadata(&p).unwrap().file_type().is_symlink());
        }
        assert_eq!(std::fs::read_dir(&d).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().ends_with(".tmp")).count(), 0);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_probe_tries_only_the_saved_port() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let c = Computer { port: Some(port), ..pc("127.0.0.1", Kind::Rdp, None) };
        assert!(probe(&c));
        assert!(probe(&Computer { address: "localhost".into(), ..c.clone() }) || cfg!(windows), "a name is looked up");
        drop(l);
        assert!(!probe(&c), "a closed port isn't reachable");
        assert_eq!(probe_all(&[c.clone(), c]), vec![false, false]);
        assert_eq!(probe_all(&[]), Vec::<bool>::new());
    }

    #[test]
    fn home_computers_are_probed_only_at_home_or_over_the_vpn() {
        assert!(may_probe(Some(true), false));
        assert!(may_probe(Some(false), true));
        assert!(may_probe(None, true));
        assert!(!may_probe(Some(false), false));
        assert!(!may_probe(None, false));
        assert_eq!(reach(Some(true), Some(false), false), Reach::VpnNeeded);
        assert_eq!(reach(Some(true), None, false).text(), "Unknown network");
        assert_eq!(reach(None, Some(true), false).text(), "Checking…");
        assert_eq!(reach(Some(true), None, true).text(), "Reachable");
        assert_eq!(reach(Some(false), Some(true), false).text(), "Not reachable");
        assert_eq!(menu_text("Ann & Bob"), "Ann && Bob");
    }

    #[test]
    fn open_brings_the_vpn_up_only_when_needed() {
        assert_eq!(needs_vpn(Some(true), false, true), Ok(false));
        assert_eq!(needs_vpn(Some(false), true, true), Ok(false));
        assert_eq!(needs_vpn(Some(false), false, true), Ok(true));
        assert_eq!(needs_vpn(None, false, true), Ok(true));
        assert!(needs_vpn(Some(false), false, false).is_err());
        assert_eq!(needs_vpn(None, false, false), Ok(false));
    }
}
