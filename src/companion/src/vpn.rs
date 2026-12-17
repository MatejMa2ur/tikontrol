//! VPN home through the computer's own WireGuard, so tikontrol ships no VPN code and no driver:
//! - Linux: NetworkManager (`nmcli`), which keeps the key in its own store.
//! - Windows: the official WireGuard for Windows (`wireguard.exe /installtunnelservice`), which asks for admin rights.
//! - macOS: the official WireGuard app (imports the profile, keeps the key in the keychain), controlled with `scutil --nc`.
//!
//! Every name passed to a command was checked by `profile::valid_name`, and commands get separate arguments.

use crate::net::run;
use crate::profile::valid_name;
use std::path::{Path, PathBuf};

/// Hands the profile to the OS. `dir` is a private folder the app owns; the profile file is removed again where the
/// OS keeps its own copy. `ours`: a tunnel of this name was imported by this app before and may be replaced; any
/// other connection of that name is left alone.
pub fn import(name: &str, text: &str, dir: &Path, ours: bool) -> Result<(), String> {
    if !valid_name(name) {
        return Err("invalid tunnel name".into());
    }
    let path = dir.join(format!("{name}.conf"));
    write_private(&path, text)?;
    let r = import_os(name, &path, ours);
    if !cfg!(windows) && !cfg!(target_os = "macos") {
        let _ = std::fs::remove_file(&path);
    }
    r
}

/// Writes a file only this user can read (on Unix also when it already existed with wider rights).
pub fn write_private(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path).map_err(|e| format!("can't save {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    }
    f.write_all(text.as_bytes()).map_err(|e| format!("can't save {}: {e}", path.display()))
}

/// At start: profile copies left by an earlier run (macOS deletes its copy two minutes after import, which an app
/// quit can cut short). Windows keeps its copies: the tunnel service reads them.
pub fn clean_up(dir: &Path) {
    if cfg!(windows) {
        return;
    }
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if e.path().extension().is_some_and(|x| x == "conf") {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

#[cfg(target_os = "linux")]
fn import_os(name: &str, path: &Path, ours: bool) -> Result<(), String> {
    let exists = run("nmcli", &["-t", "-f", "NAME", "connection", "show"]).is_some_and(|o| o.lines().any(|l| l == name));
    if exists && !ours {
        return Err(format!("NetworkManager already has a connection called {name}; rename the file and try again"));
    }
    if exists {
        let _ = run("nmcli", &["connection", "delete", "id", name]);
    }
    let p = path.to_str().ok_or("the profile path isn't text")?;
    run("nmcli", &["connection", "import", "type", "wireguard", "file", p]).ok_or("NetworkManager refused the profile (is nmcli installed?)")?;
    // the app decides when it connects, not NetworkManager
    run("nmcli", &["connection", "modify", "id", name, "connection.autoconnect", "no"]).map(|_| ()).ok_or_else(|| "NetworkManager imported the profile but can't change it".into())
}

#[cfg(target_os = "macos")]
fn import_os(_name: &str, path: &Path, _ours: bool) -> Result<(), String> {
    let p = path.to_str().ok_or("the profile path isn't text")?;
    run("open", &["-a", "WireGuard", p]).ok_or("install the WireGuard app from the App Store first")?;
    // the WireGuard app has read it once you confirm; don't leave the key lying around
    let path = path.to_path_buf();
    std::thread::spawn(move || { std::thread::sleep(std::time::Duration::from_secs(120)); let _ = std::fs::remove_file(path); });
    Ok(())
}

#[cfg(windows)]
fn import_os(_name: &str, _path: &Path, _ours: bool) -> Result<(), String> {
    // the tunnel service reads the file when it starts, so it stays in the app's private folder
    wireguard_exe().map(|_| ()).ok_or_else(|| "install WireGuard for Windows first".into())
}

#[cfg(windows)]
fn wireguard_exe() -> Option<PathBuf> {
    // a fixed path, not %ProgramFiles%: an environment variable could point the admin prompt at another program
    let p = PathBuf::from(r"C:\Program Files\WireGuard\wireguard.exe");
    p.is_file().then_some(p)
}

/// Whether the tunnel is up.
pub fn is_up(name: &str) -> bool {
    if !valid_name(name) {
        return false;
    }
    if cfg!(target_os = "linux") {
        run("nmcli", &["-t", "-f", "NAME", "connection", "show", "--active"]).is_some_and(|o| o.lines().any(|l| l == name))
    } else if cfg!(target_os = "macos") {
        run("scutil", &["--nc", "status", name]).is_some_and(|o| o.lines().next() == Some("Connected"))
    } else {
        run("sc", &["query", &format!("WireGuardTunnel${name}")]).is_some_and(|o| o.contains("RUNNING"))
    }
}

/// Connects or disconnects.
pub fn set(name: &str, up: bool, dir: &Path) -> Result<(), String> {
    if !valid_name(name) {
        return Err("invalid tunnel name".into());
    }
    let ok = if cfg!(target_os = "linux") {
        run("nmcli", &["connection", if up { "up" } else { "down" }, "id", name]).is_some()
    } else if cfg!(target_os = "macos") {
        run("scutil", &["--nc", if up { "start" } else { "stop" }, name]).is_some()
    } else {
        windows_service(name, up, dir)?
    };
    ok.then_some(()).ok_or_else(|| format!("couldn't {} {name}", if up { "connect" } else { "disconnect" }))
}

#[cfg(not(windows))]
fn windows_service(_: &str, _: bool, _: &Path) -> Result<bool, String> {
    Ok(false)
}

/// Installing and removing a tunnel service needs admin rights, so it runs through an elevation prompt. The only
/// values put into the PowerShell line are the fixed WireGuard path, the profile path and the tunnel name, each
/// limited to plain ASCII letters, digits and `\ : . _ - ( )` and spaces, so no quote of any kind (PowerShell also
/// treats Unicode quotes as quotes) can end a string. The prompt's answer and WireGuard's exit code are checked.
#[cfg(windows)]
fn windows_service(name: &str, up: bool, dir: &Path) -> Result<bool, String> {
    let exe = wireguard_exe().ok_or("install WireGuard for Windows first")?;
    let conf = dir.join(format!("{name}.conf"));
    let (exe, conf) = (exe.to_str().ok_or("bad path")?, conf.to_str().ok_or("bad path")?);
    if !plain(exe) || !plain(conf) || !plain(name) {
        return Err("the user folder's path has characters tikontrol won't pass to an admin prompt; please report this".into());
    }
    let arg = if up { format!("'/installtunnelservice','\"{conf}\"'") } else { format!("'/uninstalltunnelservice','{name}'") };
    let cmd = format!("$p = Start-Process -FilePath '{exe}' -ArgumentList {arg} -Verb RunAs -Wait -WindowStyle Hidden -PassThru; exit $p.ExitCode");
    Ok(run("powershell", &["-NoProfile", "-NonInteractive", "-Command", &cmd]).is_some())
}

/// Text safe inside a PowerShell single-quoted string.
#[cfg_attr(not(windows), allow(dead_code))]
fn plain(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_alphanumeric() || b" \\:._-()".contains(&b))
}

/// The app's private folder for profiles (Windows keeps them there; elsewhere they pass through).
pub fn dir() -> Option<PathBuf> {
    let d = dirs::data_local_dir()?.join("tikontrol").join("tunnels");
    std::fs::create_dir_all(&d).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).ok()?;
    }
    Some(d)
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_plain_text_reaches_the_admin_prompt() {
        assert!(super::plain(r"C:\Users\Ann Lee\AppData\Local\tikontrol\tunnels\tik-Laptop.conf"));
        for bad in ["O'Brien", "O\u{2019}Brien", "a\"b", "$(x)", "a`b", "\u{201c}x", "Jos\u{e9}"] {
            assert!(!super::plain(bad), "{bad}");
        }
    }
}
