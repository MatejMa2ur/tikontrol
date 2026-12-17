//! Start with the computer, so "connect by itself when away" still works after a restart. Per user, no admin rights:
//! - Linux: `~/.config/autostart/tikontrol-companion.desktop`
//! - macOS: `~/Library/LaunchAgents/io.github.matejma2ur.tikontrol.companion.plist`
//! - Windows: the `HKCU\…\Run` value "tikontrol companion", set with `reg` (separate arguments, no shell).

use std::path::PathBuf;

/// Started by the start-up entry: begin in the tray, without the window. A launch by hand always shows it.
pub const BACKGROUND: &str = "--background";

#[cfg_attr(windows, allow(dead_code))]
const LABEL: &str = "io.github.matejma2ur.tikontrol.companion";
#[cfg(windows)]
const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";

fn exe() -> Result<String, String> {
    let p = std::env::current_exe().map_err(|e| e.to_string())?;
    let s = p.to_str().ok_or("the app's path isn't text")?.to_string();
    // written into a desktop file, a plist and the registry: keep it to characters none of them treat specially
    if s.contains(['"', '\'', '%', '<', '>', '&', '`', '$', '\n', '\r']) {
        return Err("the app's folder has characters that can't go into a start-up entry; move the app".into());
    }
    Ok(s)
}

#[cfg_attr(windows, allow(dead_code))]
fn file() -> Option<PathBuf> {
    if cfg!(target_os = "macos") {
        Some(dirs::home_dir()?.join("Library/LaunchAgents").join(format!("{LABEL}.plist")))
    } else {
        Some(dirs::config_dir()?.join("autostart/tikontrol-companion.desktop"))
    }
}

/// The start-up entry's text for this OS (Windows uses the registry instead).
#[cfg_attr(windows, allow(dead_code))]
pub fn entry(exe: &str) -> String {
    if cfg!(target_os = "macos") {
        format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n<key>Label</key><string>{LABEL}</string>\n<key>ProgramArguments</key><array><string>{exe}</string><string>{BACKGROUND}</string></array>\n<key>RunAtLoad</key><true/>\n</dict></plist>\n")
    } else {
        format!("[Desktop Entry]\nType=Application\nName=tikontrol companion\nComment=VPN home and this computer's connection\nExec=\"{exe}\" {BACKGROUND}\nX-GNOME-Autostart-enabled=true\n")
    }
}

pub fn is_on() -> bool {
    #[cfg(windows)]
    {
        crate::net::run("reg", &["query", RUN_KEY, "/v", "tikontrol companion"]).is_some()
    }
    #[cfg(not(windows))]
    {
        file().is_some_and(|f| f.is_file())
    }
}

pub fn set(on: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        let ok = if on {
            crate::net::run("reg", &["add", RUN_KEY, "/v", "tikontrol companion", "/t", "REG_SZ", "/d", &format!("\"{}\" {BACKGROUND}", exe()?), "/f"])
        } else {
            crate::net::run("reg", &["delete", RUN_KEY, "/v", "tikontrol companion", "/f"])
        };
        ok.map(|_| ()).ok_or_else(|| "couldn't change the start-up entry".into())
    }
    #[cfg(not(windows))]
    {
        let f = file().ok_or("no folder for start-up entries")?;
        if !on {
            return std::fs::remove_file(&f).or_else(|e| if e.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(e) }).map_err(|e| e.to_string());
        }
        std::fs::create_dir_all(f.parent().ok_or("no folder")?).map_err(|e| e.to_string())?;
        crate::vpn::write_private(&f, &entry(&exe()?))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_entry_starts_this_app() {
        let e = super::entry("/opt/tikontrol companion/tikontrol-companion");
        assert!(e.contains("/opt/tikontrol companion/tikontrol-companion") && e.contains("--background"));
    }
}
