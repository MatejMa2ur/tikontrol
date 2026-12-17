//! Settings, as JSON in the user's config folder. No secrets: the VPN key lives with the OS's WireGuard.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// tikontrol's address, e.g. https://192.168.88.2:8443/
    pub tikontrol_url: String,
    /// The imported tunnel's name.
    pub tunnel: Option<String>,
    /// The home router's address or DDNS name, from the profile.
    pub endpoint: Option<String>,
    /// The MAC of the default gateway at home: on that network the computer is at home.
    pub home_gateway_mac: Option<String>,
    /// Connect away from home and disconnect at home.
    pub auto_connect: bool,
    /// The home router's WireGuard public key, from the first profile: a profile for another router gets a warning.
    pub peer_key: Option<String>,
    /// Computers at home to open with the OS's remote desktop app (labels and addresses only). Read entry by entry:
    /// a bad entry is dropped on its own.
    #[serde(deserialize_with = "crate::remote::deserialize_list")]
    pub remote: Vec<crate::remote::Computer>,
}

fn path() -> Option<PathBuf> {
    Some(dirs::config_dir()?.join("tikontrol").join("companion.json"))
}

pub fn load() -> Config {
    path().and_then(|p| std::fs::read_to_string(p).ok()).and_then(|s| serde_json::from_str(&s).ok()).map(Config::clean).unwrap_or_default()
}

impl Config {
    /// A config file edited by hand is checked like any input.
    fn clean(mut self) -> Self {
        self.tunnel = self.tunnel.filter(|t| crate::profile::valid_name(t));
        self.home_gateway_mac = self.home_gateway_mac.and_then(|m| crate::net::norm_mac(&m));
        if crate::net::url_parts(&self.tikontrol_url).is_none() && !self.tikontrol_url.is_empty() {
            self.tikontrol_url.clear();
        }
        self
    }

    pub fn save(&self) -> Result<(), String> {
        let p = path().ok_or("no config folder")?;
        std::fs::create_dir_all(p.parent().ok_or("no config folder")?).map_err(|e| e.to_string())?;
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        crate::vpn::write_private(&p, &text).map_err(|e| format!("can't save settings: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hand_edited_settings_are_checked() {
        let c: Config = serde_json::from_str(r#"{"tunnel":"a b; rm","home_gateway_mac":"2:0:0:aa:bb:1","tikontrol_url":"javascript:x","auto_connect":true,"unknown":1}"#).unwrap();
        let c = c.clean();
        assert_eq!(c, Config { tikontrol_url: "".into(), tunnel: None, endpoint: None, home_gateway_mac: Some("02:00:00:AA:BB:01".into()), auto_connect: true, peer_key: None, remote: vec![] });
    }

    #[test]
    fn one_bad_remote_desktop_entry_keeps_the_rest() {
        let text = r#"{"tunnel":"tik-Laptop","auto_connect":true,"remote":[{"name":"Desk","address":"192.0.2.10","kind":"rdp"},{"name":"X","address":"192.0.2.11","kind":"nope"},{"name":"Y","port":-1}]}"#;
        let c: Config = serde_json::from_str::<Config>(text).unwrap().clean();
        assert_eq!((c.tunnel.as_deref(), c.auto_connect), (Some("tik-Laptop"), true));
        assert_eq!(c.remote.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), ["Desk"]);
        let c: Config = serde_json::from_str(r#"{"tunnel":"tik-Laptop","remote":"oops"}"#).unwrap();
        assert_eq!((c.tunnel.as_deref(), c.remote.len()), (Some("tik-Laptop"), 0));
    }
}
