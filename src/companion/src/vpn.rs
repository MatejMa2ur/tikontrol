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

/// Windows: the first connect installs the tunnel service through one admin prompt, set to start only when asked
/// and with start/stop rights for this Windows user alone. After that, connect and disconnect are `sc start` and
/// `sc stop` without a prompt. The service reads the profile from the app's private folder each time it starts, so
/// a new profile from the same router needs no prompt either.
///
/// The only values put into the PowerShell line are the fixed WireGuard path, the profile path, the tunnel name and
/// the user's SID, each limited to plain ASCII letters, digits and `\ : . _ - ( )` and spaces, so no quote of any kind
/// (PowerShell also treats Unicode quotes as quotes) can end a string. The prompt's answer and every exit code are
/// checked.
#[cfg(windows)]
fn windows_service(name: &str, up: bool, dir: &Path) -> Result<bool, String> {
    let svc = format!("WireGuardTunnel${name}");
    if up && scripts_allowed() {
        return Err(SCRIPTS.into());
    }
    let installed = run("sc", &["query", &svc]).is_some();
    if installed {
        // started or stopped as this user, if the earlier prompt gave the rights. sc's exit code is the Windows
        // error: 1056 already running and 1062 not started are fine; only 5 (access denied) needs the prompt.
        match (up, crate::net::code("sc", &[if up { "start" } else { "stop" }, &svc])) {
            (_, Some(0)) | (true, Some(1056)) | (false, Some(1062)) => return Ok(true),
            (_, Some(5)) => {}
            (_, c) => return Err(format!("Windows couldn't {} the tunnel (error {})", if up { "start" } else { "stop" }, c.map_or("unknown".into(), |c| c.to_string()))),
        }
        if !up {
            // stopping without the rights (installed by an older version): one prompt to remove it
            let exe = exe_path()?;
            return elevated(&format!("$p = Start-Process -FilePath '{exe}' -ArgumentList '/uninstalltunnelservice','{name}' -Verb RunAs -Wait -WindowStyle Hidden -PassThru; if (-not $p) {{ exit 1223 }}; exit $p.ExitCode"));
        }
    }
    if !up {
        return Ok(true);
    }
    let exe = exe_path()?;
    let conf = dir.join(format!("{name}.conf"));
    let conf = conf.to_str().ok_or("bad path")?;
    let sid = user_sid().ok_or("couldn't read this Windows user's ID")?;
    if !plain(conf) || !plain(name) {
        return Err("the user folder's path has characters tikontrol won't pass to an admin prompt; please report this".into());
    }
    // wireguard.exe is a GUI program: PowerShell's `&` neither waits for it nor sets $LASTEXITCODE, so it is run
    // with Start-Process -Wait and its ExitCode checked. Steps: refuse when WireGuard runs profile scripts (the
    // profile file is the user's, the service is SYSTEM); (re)install the service; make it manual-start; let this
    // user start, stop and query it (RP start, WP stop, LC query status, RC read its permissions).
    let reinstall = if installed { format!("$q = Start-Process -FilePath '{exe}' -ArgumentList '/uninstalltunnelservice','{name}' -Wait -PassThru -WindowStyle Hidden; if ($q.ExitCode -ne 0) {{ exit 1 }}; ") } else { String::new() };
    let script = format!(
        "if ((Get-ItemProperty -Path 'HKLM:\\Software\\WireGuard' -Name DangerousScriptExecution -ErrorAction SilentlyContinue).DangerousScriptExecution -eq 1) {{ exit 3 }}; \
         {reinstall}$q = Start-Process -FilePath '{exe}' -ArgumentList '/installtunnelservice','\"{conf}\"' -Wait -PassThru -WindowStyle Hidden; if ($q.ExitCode -ne 0) {{ exit 1 }}; \
         $n = 'WireGuardTunnel${name}'; & sc.exe config $n start= demand | Out-Null; if ($LASTEXITCODE -ne 0) {{ exit 4 }}; \
         $s = (& sc.exe sdshow $n | Where-Object {{ $_ -like 'D:*' }}); if (-not $s) {{ exit 2 }}; \
         & sc.exe sdset $n ($s -replace '^D:([A-Z]*)', 'D:$1(A;;RPWPLCRC;;;{sid})') | Out-Null; exit $LASTEXITCODE"
    );
    // the admin PowerShell gets the script base64-encoded: nothing in it is split or re-quoted on the way
    elevated(&format!("$p = Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile','-NonInteractive','-EncodedCommand','{}' -Verb RunAs -Wait -WindowStyle Hidden -PassThru; if (-not $p) {{ exit 1223 }}; exit $p.ExitCode", encoded(&script)))
}

#[cfg(windows)]
const SCRIPTS: &str = "WireGuard is set to run profile scripts (DangerousScriptExecution), so tikontrol won't let this user start the tunnel service; turn that off or use the WireGuard app";

/// Whether an admin set WireGuard to run Pre/PostUp scripts. The tunnel service runs as SYSTEM and reads a profile
/// this user can edit, so with scripts on, starting it would run the user's commands as SYSTEM.
#[cfg(windows)]
fn scripts_allowed() -> bool {
    run("reg", &["query", r"HKLM\Software\WireGuard", "/v", "DangerousScriptExecution"]).is_some_and(|o| o.lines().any(|l| l.split_whitespace().last() == Some("0x1")))
}

#[cfg(windows)]
fn exe_path() -> Result<String, String> {
    let exe = wireguard_exe().ok_or("install WireGuard for Windows first")?;
    let exe = exe.to_str().ok_or("bad path")?.to_string();
    plain(&exe).then_some(exe).ok_or_else(|| "unexpected WireGuard path".into())
}

/// Runs a PowerShell line (that itself asks for admin rights) and reports whether it ended well.
#[cfg(windows)]
fn elevated(cmd: &str) -> Result<bool, String> {
    // a cancelled prompt leaves $p empty, which the caller's line reports as 1223, never as success
    match crate::net::code("powershell", &["-NoProfile", "-NonInteractive", "-Command", cmd]) {
        Some(0) => Ok(true),
        Some(1223) => Err("the admin prompt was cancelled (or couldn't start)".into()),
        Some(1) => Err("WireGuard couldn't install the tunnel service; if the Services window is open, close it and try again".into()),
        Some(2) => Err("couldn't read the tunnel service's permissions".into()),
        Some(3) => Err(SCRIPTS.into()),
        Some(4) => Err("couldn't set the tunnel service to start only when asked".into()),
        _ => Ok(false),
    }
}

/// PowerShell's `-EncodedCommand`: the script as UTF-16LE, base64.
#[cfg_attr(not(windows), allow(dead_code))]
fn encoded(script: &str) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            out.push(if i <= c.len() { B64[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

/// This user's SID from `whoami /user /fo csv /nh`: `"pc\ann","S-1-5-21-…"`.
#[cfg(windows)]
fn user_sid() -> Option<String> {
    sid_of(&run("whoami", &["/user", "/fo", "csv", "/nh"])?)
}

#[cfg_attr(not(windows), allow(dead_code))]
fn sid_of(out: &str) -> Option<String> {
    let sid = out.trim().rsplit(',').next()?.trim().trim_matches('"');
    let ok = sid.starts_with("S-1-") && sid.len() <= 184 && sid[4..].split('-').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    ok.then(|| sid.to_string())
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

    #[test]
    fn the_windows_user_id_is_digits_only() {
        assert_eq!(super::sid_of("\"pc\\ann\",\"S-1-5-21-1004336348-1177238915-682003330-1001\"\r\n").as_deref(), Some("S-1-5-21-1004336348-1177238915-682003330-1001"));
        for bad in ["\"pc\\ann\",\"S-1-5-21-1;x\"", "\"a\",\"S-1-\"", "S-1-5-21-1)(A;;GA;;;WD", ""] {
            assert!(super::sid_of(bad).is_none(), "{bad}");
        }
        // "hi" as UTF-16LE is 68 00 69 00
        assert_eq!(super::encoded("hi"), "aABpAA==");
        assert_eq!(super::encoded("a"), "YQA=");
    }
}
