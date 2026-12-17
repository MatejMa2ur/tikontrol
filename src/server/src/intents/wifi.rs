//! Wi-Fi settings (docs/FEATURES.md "WiFi settings"). Works on the legacy `/interface/wireless` package
//! (with `security-profiles`) and on the new `/interface/wifi` package, picked per request by `package`.
//!
//! Passphrases: tikontrol never reads them (the reader has no `sensitive` policy), so an inverse can't
//! restore an old one. A passphrase change is still armed, but its inverse restores only the non-secret
//! fields, and the plan says so. Secrets never reach the inverse, the revert script or the CLI text.

use crate::apply::{dns_name, norm_mac, plan, ros_name, yn, Op, Plan, Risk, SECRET_KEYS};
use crate::ros::cmd::{valid_value, Cmd};
use crate::ros::conn::{Router, Row};
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Pkg {
    #[default]
    Wireless,
    Wifi,
}

impl Pkg {
    pub fn path(self) -> &'static str {
        match self {
            Pkg::Wireless => "/interface/wireless",
            Pkg::Wifi => "/interface/wifi",
        }
    }
    pub(crate) fn acl(self) -> &'static str {
        match self {
            Pkg::Wireless => "/interface/wireless/access-list",
            Pkg::Wifi => "/interface/wifi/access-list",
        }
    }
    fn key(self, legacy: &'static str, new: &'static str) -> &'static str {
        if self == Pkg::Wifi { new } else { legacy }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum W {
    /// SSID name, hide, client isolation, security type and passphrase for one SSID on its radios.
    WifiNetwork {
        #[serde(default)]
        package: Pkg,
        interfaces: Vec<String>,
        ssid: Option<String>,
        hidden: Option<bool>,
        isolated: Option<bool>,
        security: Option<String>,
        passphrase: Option<String>,
        /// radios that stop broadcasting this SSID (band selection): they are disabled
        #[serde(default)]
        off: Vec<String>,
        /// bridge port PVID for the SSID's interfaces (1 = default network)
        vlan: Option<u16>,
        /// per-client limits ("50M", "0" = unlimited), legacy wireless only
        limit_down: Option<String>,
        limit_up: Option<String>,
    },
    /// Band, channel (frequency in MHz or "auto"), width and tx power ("default" or dBm) per radio.
    WifiRadio {
        #[serde(default)]
        package: Pkg,
        interface: String,
        band: Option<String>,
        frequency: Option<String>,
        width: Option<String>,
        tx_power: Option<String>,
    },
    WifiRadioEnabled {
        #[serde(default)]
        package: Pkg,
        interface: String,
        enabled: bool,
    },
    /// Virtual AP with its own security, isolated clients. With `vlan` it joins the master's bridge on that VLAN
    /// (an IoT or guest network): a bridge port with that PVID, tagged like the virtual AP.
    WifiGuest {
        #[serde(default)]
        package: Pkg,
        master: String,
        ssid: String,
        passphrase: String,
        #[serde(default)]
        vlan: Option<u16>,
        /// client isolation (clients can't see each other); default on
        #[serde(default)]
        isolated: Option<bool>,
        /// WPA2 only, for devices that can't join a WPA2/WPA3 network (many IoT devices); new wifi package only,
        /// legacy wireless guest networks are WPA2 already
        #[serde(default)]
        wpa2_only: bool,
    },
    RemoveWifiGuest {
        #[serde(default)]
        package: Pkg,
        master: String,
        ssid: String,
    },
    WifiAccessList {
        #[serde(default)]
        package: Pkg,
        mac: String,
        allow: bool,
        interface: Option<String>,
    },
    RemoveWifiAccessList {
        #[serde(default)]
        package: Pkg,
        mac: String,
    },
    /// One interface (any band) only accepts clients heard at `min` dBm or better: an accept rule with signal-range,
    /// then reject the rest.
    WifiSignalRange {
        #[serde(default)]
        package: Pkg,
        interface: String,
        min: i8,
    },
    RemoveWifiSignalRange {
        #[serde(default)]
        package: Pkg,
        interface: String,
    },
    /// Radio off at `off`, on at `on` (HH:MM, router clock), every day.
    WifiSchedule {
        #[serde(default)]
        package: Pkg,
        interface: String,
        on: String,
        off: String,
    },
    RemoveWifiSchedule {
        interface: String,
    },
    /// Put one Wi-Fi client on another VLAN (per-client access-list entry). Package detected on the router.
    WifiClientVlan { mac: String, vlan_id: u16 },
    RemoveWifiClientVlan { mac: String },
    /// Private PSK: this client joins with its own password (access-list entry). Package detected.
    WifiPrivatePsk { mac: String, passphrase: String },
    RemoveWifiPrivatePsk { mac: String },
    /// Fast roaming (802.11r) and steering hints (802.11k neighbour reports + 802.11v), new wifi package only.
    WifiRoaming { interfaces: Vec<String>, ft: Option<bool>, steering: Option<bool> },
    /// Multi-Link Operation on one `/interface/wifi/network` (Wi-Fi 7 radios).
    WifiMlo { network: String, enabled: bool },
    /// Hotspot 2.0 / Passpoint: a tagged interworking profile attached to one interface.
    WifiPasspoint { interface: String, domain: String, realm_method: String, network_type: String, internet: bool },
    RemoveWifiPasspoint { interface: String },
    /// Wi-Fi as WAN: a free radio joins another network as a station and becomes a backup internet uplink.
    WifiWan {
        radio: String,
        ssid: String,
        passphrase: String,
        #[serde(default = "wan_distance")]
        distance: u8,
    },
    RemoveWifiWan {},
    /// Every night at `time`, restart each radio on an automatic channel so it picks the least busy one again.
    WifiNightOptimise { time: String },
    RemoveWifiNightOptimise {},
    /// Fine-tuning per SSID: PMF (802.11w), DTIM period, group rekey interval, multicast to unicast and the
    /// lowest data rate clients may use. Each field is optional; only the given ones change.
    WifiTuning {
        #[serde(default)]
        package: Pkg,
        interfaces: Vec<String>,
        /// "disabled", "allowed" (optional) or "required"
        pmf: Option<String>,
        dtim: Option<u8>,
        /// e.g. "1h"; 30s to 1d
        group_rekey: Option<String>,
        multicast_unicast: Option<bool>,
        /// lowest rate in Mbps: 1 (all rates, the default), 6, 12 or 24. Legacy wireless only.
        min_rate: Option<u8>,
        /// WPS push button on (true) or off (false)
        wps: Option<bool>,
    },
}

fn wan_distance() -> u8 {
    20
}

const KINDS: &[&str] = &["wifi-network", "wifi-radio", "wifi-radio-enabled", "wifi-guest", "remove-wifi-guest", "wifi-access-list", "remove-wifi-access-list", "wifi-signal-range", "remove-wifi-signal-range", "wifi-schedule", "remove-wifi-schedule", "wifi-client-vlan", "remove-wifi-client-vlan", "wifi-private-psk", "remove-wifi-private-psk", "wifi-roaming", "wifi-mlo", "wifi-passpoint", "remove-wifi-passpoint", "wifi-wan", "remove-wifi-wan", "wifi-night-optimise", "remove-wifi-night-optimise", "wifi-tuning"];

/// Which Wi-Fi package this router runs: the one whose menu lists at least one interface. An empty menu
/// isn't enough: RouterOS 7.25 has `/interface/wifi` even on a CHR with no radio at all.
pub(crate) fn detect(r: &mut dyn Router) -> Result<Pkg, String> {
    for p in [Pkg::Wireless, Pkg::Wifi] {
        if r.run(&Cmd::new(&format!("{}/print", p.path())).proplist(&["name"])).is_ok_and(|rows| !rows.is_empty()) {
            return Ok(p);
        }
    }
    Err("this router has no Wi-Fi interfaces".into())
}

pub fn compile(v: &Value, r: &mut dyn Router) -> Option<Result<Plan, String>> {
    let kind = v.get("kind")?.as_str()?;
    if !KINDS.contains(&kind) {
        return None;
    }
    Some(serde_json::from_value::<W>(v.clone()).map_err(|e| format!("invalid {kind} intent: {e}")).and_then(|w| build(w, r)))
}

// ---------- validation ----------

pub(crate) fn ifname(s: &str) -> Result<String, String> {
    let s = ros_name(s)?;
    if s.contains(' ') {
        return Err("invalid interface name".into());
    }
    Ok(s)
}

fn ssid(s: &str) -> Result<String, String> {
    let ok = !s.is_empty() && s.len() <= 32 && valid_value(s) && !s.starts_with(' ') && !s.ends_with(' ');
    ok.then(|| s.to_string()).ok_or_else(|| "SSID must be 1-32 bytes, no control characters or edge spaces".into())
}

fn passphrase(s: &str) -> Result<String, String> {
    let ok = (8..=63).contains(&s.len()) && s.bytes().all(|b| (0x20..0x7f).contains(&b));
    ok.then(|| s.to_string()).ok_or_else(|| "passphrase must be 8-63 printable ASCII characters".into())
}

fn auth_types(sec: &str) -> Result<&'static str, String> {
    match sec {
        "wpa2" => Ok("wpa2-psk"),
        "wpa2-wpa3" => Ok("wpa2-psk,wpa3-psk"),
        "wpa3" => Ok("wpa3-psk"),
        _ => Err("security must be wpa2, wpa2-wpa3, wpa3 or owe (new wifi package)".into()),
    }
}

fn hhmm(s: &str) -> Result<String, String> {
    let (h, m) = s.trim().split_once(':').ok_or("time must be HH:MM")?;
    let (h, m): (u8, u8) = (h.parse().map_err(|_| "time must be HH:MM")?, m.parse().map_err(|_| "time must be HH:MM")?);
    if h > 23 || m > 59 {
        return Err("time must be HH:MM".into());
    }
    Ok(format!("{h:02}:{m:02}:00"))
}

/// "50M", "1.5G", "800k" or plain bits per second -> bps (0 = unlimited).
fn bps(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let bad = || format!("invalid speed {s:?} (e.g. 50M, 0 = unlimited)");
    let (n, mul) = match s.as_bytes().last() {
        Some(b'k' | b'K') => (&s[..s.len() - 1], 1e3),
        Some(b'M') => (&s[..s.len() - 1], 1e6),
        Some(b'G') => (&s[..s.len() - 1], 1e9),
        _ => (s, 1.0),
    };
    let v: f64 = n.parse().map_err(|_| bad())?;
    let v = v * mul;
    (v.is_finite() && (0.0..=4_294_967_295.0).contains(&v)).then_some(v as u64).ok_or_else(bad)
}

/// The interface `wifi-guest` creates for `ssid` on `master`: a virtual AP that is not a bridge port, so it is its own
/// layer-3 interface (`guest-hotspot` with `guest_ssid` puts the guest portal on it).
pub fn guest_iface(master: &str, name: &str) -> Result<String, String> {
    let (m, name) = (ifname(master)?, ssid(name)?);
    ros_name(&format!("tik-guest-{}-{m}", slug(&name)))
}

fn slug(s: &str) -> String {
    let s: String = s.chars().filter(|c| c.is_ascii_alphanumeric()).take(20).collect::<String>().to_ascii_lowercase();
    if s.is_empty() { "guest".into() } else { s }
}

const LEGACY_BANDS: &[&str] = &["2ghz-b", "2ghz-onlyg", "2ghz-b/g", "2ghz-onlyn", "2ghz-b/g/n", "2ghz-g/n", "5ghz-a", "5ghz-onlyn", "5ghz-a/n", "5ghz-onlyac", "5ghz-a/n/ac", "5ghz-n/ac"];
const WIFI_BANDS: &[&str] = &["2ghz-g", "2ghz-n", "2ghz-ax", "2ghz-be", "5ghz-a", "5ghz-n", "5ghz-ac", "5ghz-ax", "5ghz-be", "6ghz-ax", "6ghz-be"];
const LEGACY_WIDTHS: &[&str] = &["5mhz", "10mhz", "20mhz", "20/40mhz-Ce", "20/40mhz-eC", "20/40mhz-XX", "20/40/80mhz-Ceee", "20/40/80mhz-eCee", "20/40/80mhz-eeCe", "20/40/80mhz-eeeC", "20/40/80mhz-XXXX", "20/40/80/160mhz-XXXXXXXX"];
const WIFI_WIDTHS: &[&str] = &["20mhz", "20/40mhz", "20/40mhz-Ce", "20/40mhz-eC", "20/40/80mhz", "20/40/80+80mhz", "20/40/80/160mhz", "20/40/80/160/320mhz"];

// ---------- helpers ----------

fn is_true(v: &str) -> bool {
    v == "true" || v == "yes"
}

/// Booleans come back as true/false over the API; write them back as yes/no.
const BOOL_KEYS: &[&str] = &["hide-ssid", "configuration.hide-ssid", "default-forwarding", "datapath.client-isolation", "disabled", "security.ft", "security.ft-over-ds", "steering.rrm", "steering.wnm", "mlo", "hotspot20", "internet"];

/// `set` (Some) / `unset` (None) for fields of the row named `name`, with the inverse read from the router.
/// Secret fields are written but never read or restored.
pub(crate) fn set_fields(r: &mut dyn Router, path: &'static str, name: &str, fields: Vec<(&'static str, Option<String>)>) -> Result<(Vec<Op>, Vec<Op>), String> {
    let keys: Vec<&str> = fields.iter().map(|(k, _)| *k).filter(|k| !SECRET_KEYS.contains(k)).collect();
    let cur: Row = if keys.is_empty() {
        Row::new()
    } else {
        let rows = r.run(&Cmd::new(&format!("{path}/print")).proplist(&keys).query("name", name))?;
        rows.into_iter().next().ok_or_else(|| format!("no {name} in {path}"))?
    };
    let (mut set, mut ops) = (vec![], vec![]);
    for (k, v) in fields {
        match v {
            Some(v) => set.push((k, v)),
            None => ops.push(Op::on(path, "unset", "name", name, vec![("value-name", k.to_string())])),
        }
    }
    if !set.is_empty() {
        ops.insert(0, Op::on(path, "set", "name", name, set));
    }
    let (mut back, mut undo) = (vec![], vec![]);
    for k in keys {
        match cur.get(k).filter(|v| !v.is_empty()) {
            Some(v) if BOOL_KEYS.contains(&k) => back.push((k, yn(is_true(v)))),
            Some(v) => back.push((k, v.clone())),
            None => undo.push(Op::on(path, "unset", "name", name, vec![("value-name", k.to_string())])),
        }
    }
    if !back.is_empty() {
        undo.insert(0, Op::on(path, "set", "name", name, back));
    }
    Ok((ops, undo))
}

/// Re-adds rows that an op is about to remove (no secrets: they are never read).
pub(crate) fn readd(path: &'static str, keys: &[&'static str], rows: &[Row]) -> Vec<Op> {
    rows.iter().map(|row| Op::add(path, keys.iter().filter_map(|k| row.get(*k).filter(|v| !v.is_empty()).map(|v| (*k, if BOOL_KEYS.contains(k) { yn(is_true(v)) } else { v.clone() }))).collect())).collect()
}

/// The legacy security profiles of `ifs` (each once, validated), with the other interfaces that use the same profile.
fn legacy_profiles(r: &mut dyn Router, ifs: &[String]) -> Result<Vec<(String, Vec<String>)>, String> {
    let all = r.run(&Cmd::new("/interface/wireless/print").proplist(&["name", "security-profile"]))?;
    let mut out: Vec<(String, Vec<String>)> = vec![];
    for i in ifs {
        let p = all.iter().find(|x| x.get("name") == Some(i)).and_then(|x| x.get("security-profile")).cloned().ok_or_else(|| format!("no Wi-Fi interface {i}"))?;
        if out.iter().any(|(q, _)| *q == p) {
            continue;
        }
        let others = all.iter().filter(|x| x.get("security-profile") == Some(&p)).filter_map(|x| x.get("name").cloned()).filter(|n| !ifs.contains(n)).collect();
        out.push((ifname(&p)?, others));
    }
    Ok(out)
}

fn first_id(r: &mut dyn Router, path: &str) -> Result<Option<String>, String> {
    Ok(r.run(&Cmd::new(&format!("{path}/print")).proplist(&[".id"]))?.first().and_then(|x| x.get(".id").cloned()))
}

/// A RouterOS duration such as "30s", "10m", "1h" or "1d", from 30 seconds to a day.
fn rekey(s: &str) -> Result<String, String> {
    let bad = || "group rekey must be like 30s, 10m, 1h or 1d (30 seconds to 1 day)".to_string();
    let (n, unit) = s.split_at(s.len().saturating_sub(1));
    let n: u32 = if n.len() <= 5 && n.bytes().all(|b| b.is_ascii_digit()) { n.parse().map_err(|_| bad())? } else { return Err(bad()) };
    let secs = n.checked_mul(match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => return Err(bad()),
    }).ok_or_else(bad)?;
    if (30..=86400).contains(&secs) { Ok(format!("{n}{unit}")) } else { Err(bad()) }
}

/// 802.11a/g OFDM rates; the 802.11b rates (1, 2, 5.5 and 11 Mbps) go when the minimum is 6 or more.
const AG_RATES: [u8; 8] = [6, 9, 12, 18, 24, 36, 48, 54];
const RATE_KEYS: [&str; 4] = ["basic-rates-b", "supported-rates-b", "basic-rates-a/g", "supported-rates-a/g"];
const B_RATES: &str = "1Mbps,2Mbps,5.5Mbps,11Mbps";
fn ag_from(min: u8) -> String {
    AG_RATES.iter().filter(|r| **r >= min).map(|r| format!("{r}Mbps")).collect::<Vec<_>>().join(",")
}

const PASS_WARNING: &str = "High risk: every client on this network disconnects and must join with the new password, including this browser if it uses this Wi-Fi. The old password can't be restored automatically: tikontrol never reads Wi-Fi passwords, so an automatic revert restores the other settings only and the new password stays.";
const SCHED: &str = "/system/scheduler";

fn build(w: W, r: &mut dyn Router) -> Result<Plan, String> {
    match w {
        W::WifiNetwork { package: pkg, interfaces, ssid: name, hidden, isolated, security, passphrase: pass, off, vlan, limit_down, limit_up } => {
            if interfaces.is_empty() || interfaces.len() > 8 || off.len() > 8 {
                return Err("pick 1-8 Wi-Fi interfaces".into());
            }
            let ifs = interfaces.iter().map(|i| ifname(i)).collect::<Result<Vec<_>, _>>()?;
            let off = off.iter().map(|i| ifname(i)).collect::<Result<Vec<_>, _>>()?;
            if off.iter().any(|o| ifs.contains(o)) {
                return Err("a radio can't both broadcast and stop broadcasting the SSID".into());
            }
            let name = name.as_deref().map(ssid).transpose()?;
            // OWE (Enhanced Open): encrypted without a password, new wifi package only
            let owe = security.as_deref() == Some("owe");
            if owe && pkg != Pkg::Wifi {
                return Err(format!("OWE (Enhanced Open) {NEW_PKG_ONLY}"));
            }
            let auth = if owe { Some("owe") } else { security.as_deref().map(auth_types).transpose()? };
            let pass = pass.as_deref().filter(|p| !p.is_empty()).map(passphrase).transpose()?;
            if owe && pass.is_some() {
                return Err("an OWE (Enhanced Open) network has no password: leave the passphrase empty".into());
            }
            if vlan.is_some_and(|v| !(1..=4094).contains(&v)) {
                return Err("VLAN must be 1-4094".into());
            }
            let limits = match (limit_down.as_deref(), limit_up.as_deref()) {
                (None, None) => None,
                _ if pkg == Pkg::Wifi => return Err("per-client speed limits are only supported on the legacy wireless package".into()),
                (d, u) => Some((bps(d.unwrap_or("0"))?, bps(u.unwrap_or("0"))?)),
            };
            if name.is_none() && hidden.is_none() && isolated.is_none() && auth.is_none() && pass.is_none() && off.is_empty() && vlan.is_none() && limits.is_none() {
                return Err("nothing to change".into());
            }
            let (mut ops, mut undo) = (vec![], vec![]);
            for i in &ifs {
                let mut f: Vec<(&'static str, Option<String>)> = vec![];
                if let Some((d, u)) = &limits {
                    f.push(("default-ap-tx-limit", Some(d.to_string())));
                    f.push(("default-client-tx-limit", Some(u.to_string())));
                }
                if let Some(s) = &name {
                    f.push((pkg.key("ssid", "configuration.ssid"), Some(s.clone())));
                }
                if let Some(h) = hidden {
                    f.push((pkg.key("hide-ssid", "configuration.hide-ssid"), Some(yn(h))));
                }
                if let Some(iso) = isolated {
                    match pkg {
                        Pkg::Wireless => f.push(("default-forwarding", Some(yn(!iso)))),
                        Pkg::Wifi => f.push(("datapath.client-isolation", Some(yn(iso)))),
                    }
                }
                if pkg == Pkg::Wifi {
                    if let Some(a) = auth {
                        f.push(("security.authentication-types", Some(a.into())));
                    }
                    if let Some(p) = &pass {
                        f.push(("security.passphrase", Some(p.clone())));
                    }
                }
                if !f.is_empty() {
                    let (o, u) = set_fields(r, pkg.path(), i, f)?;
                    ops.extend(o);
                    undo.splice(0..0, u);
                }
                if let Some(v) = vlan {
                    let rows = r.run(&Cmd::new("/interface/bridge/port/print").proplist(&["pvid"]).query("interface", i))?;
                    let was = rows.first().and_then(|x| x.get("pvid")).cloned().ok_or_else(|| format!("{i} is not a bridge port"))?;
                    ops.push(Op::on("/interface/bridge/port", "set", "interface", i, vec![("pvid", v.to_string())]));
                    undo.insert(0, Op::on("/interface/bridge/port", "set", "interface", i, vec![("pvid", was)]));
                }
            }
            for i in &off {
                let (o, u) = set_fields(r, pkg.path(), i, vec![("disabled", Some("yes".into()))])?;
                ops.extend(o);
                undo.splice(0..0, u);
            }
            let mut warnings = vec![];
            if !off.is_empty() {
                warnings.push(format!("{} turns off: every client on it disconnects, and any other SSID on that radio goes off too.", off.join(", ")));
            }
            if vlan.is_some() {
                warnings.push("The SSID's clients move to that network and get a new address. The VLAN only takes effect with bridge VLAN filtering on, and the bridge must be tagged in that VLAN (networks made by tikontrol are).".into());
            }
            if limits.is_some() {
                warnings.push("The limit applies to each client on this SSID, not to the SSID as a whole.".into());
            }
            if pkg == Pkg::Wireless && (auth.is_some() || pass.is_some()) {
                // legacy: security lives in the interface's security profile, which other interfaces may share
                for (p, others) in legacy_profiles(r, &ifs)? {
                    if !others.is_empty() {
                        warnings.push(format!("The security profile \"{p}\" is shared: the security type and password also change on {}, and its clients disconnect too.", others.join(", ")));
                    }
                    let mut f: Vec<(&'static str, Option<String>)> = vec![("mode", Some("dynamic-keys".into()))];
                    if let Some(a) = auth {
                        f.push(("authentication-types", Some(a.into())));
                    }
                    if let Some(k) = &pass {
                        f.push(("wpa2-pre-shared-key", Some(k.clone())));
                        f.push(("wpa3-pre-shared-key", Some(k.clone())));
                    }
                    let (o, u) = set_fields(r, "/interface/wireless/security-profiles", &p, f)?;
                    ops.extend(o);
                    undo.splice(0..0, u);
                }
            }
            let risk = if pass.is_some() || auth.is_some() { Risk::High } else if name.is_some() || vlan.is_some() || !off.is_empty() { Risk::Medium } else { Risk::Low };
            if owe {
                warnings.push("High risk: every client disconnects. OWE encrypts traffic without a password, but anyone in range can still join. Older devices (before about 2019, many IoT devices) can't see or join an OWE network at all.".into());
            } else if pass.is_some() {
                warnings.insert(0, PASS_WARNING.into());
            } else if auth.is_some() {
                warnings.push("High risk: changing the security type disconnects every client; older devices may not support WPA3.".into());
            }
            if name.is_some() {
                warnings.push("Clients disconnect; devices that saved the old name must join again.".into());
            }
            if hidden == Some(true) {
                warnings.push("Hiding the SSID is not a security feature: devices must be told the name to join.".into());
            }
            let title = format!("Wi-Fi settings on {}", ifs.join(", "));
            Ok(Plan { warnings, ..plan(title, risk, ops, undo) })
        }
        W::WifiRadio { package: pkg, interface, band, frequency, width, tx_power } => {
            let i = ifname(&interface)?;
            let mut f: Vec<(&'static str, Option<String>)> = vec![];
            if let Some(b) = band {
                let ok = if pkg == Pkg::Wifi { WIFI_BANDS } else { LEGACY_BANDS };
                if !ok.contains(&b.as_str()) {
                    return Err(format!("band must be one of {}", ok.join(", ")));
                }
                f.push((pkg.key("band", "channel.band"), Some(b)));
            }
            if let Some(fr) = frequency {
                let v = if fr == "auto" {
                    None
                } else {
                    let mhz: u16 = fr.parse().map_err(|_| "frequency must be auto or MHz")?;
                    if !(2400..=7125).contains(&mhz) {
                        return Err("frequency must be 2400-7125 MHz".into());
                    }
                    Some(mhz.to_string())
                };
                // legacy takes frequency=auto; the new package unsets it for auto
                f.push((pkg.key("frequency", "channel.frequency"), if pkg == Pkg::Wireless { Some(v.unwrap_or_else(|| "auto".into())) } else { v }));
            }
            if let Some(wd) = width {
                let ok = if pkg == Pkg::Wifi { WIFI_WIDTHS } else { LEGACY_WIDTHS };
                if !ok.contains(&wd.as_str()) {
                    return Err(format!("width must be one of {}", ok.join(", ")));
                }
                f.push((pkg.key("channel-width", "channel.width"), Some(wd)));
            }
            if let Some(p) = tx_power {
                let dbm = if p == "default" {
                    None
                } else {
                    let n: u8 = p.parse().map_err(|_| "tx power must be default or 1-30 dBm")?;
                    if !(1..=30).contains(&n) {
                        return Err("tx power must be default or 1-30 dBm".into());
                    }
                    Some(n.to_string())
                };
                match pkg {
                    Pkg::Wireless => {
                        f.push(("tx-power-mode", Some(if dbm.is_some() { "all-rates-fixed" } else { "default" }.into())));
                        if dbm.is_some() {
                            f.push(("tx-power", dbm));
                        }
                    }
                    Pkg::Wifi => f.push(("configuration.tx-power", dbm)),
                }
            }
            if f.is_empty() {
                return Err("nothing to change".into());
            }
            let low_unii1 = f.iter().any(|(k, v)| k.ends_with("frequency") && v.as_deref().and_then(|v| v.parse::<u16>().ok()).is_some_and(|m| (5150..=5250).contains(&m)));
            let (ops, undo) = set_fields(r, pkg.path(), &i, f)?;
            let mut p = plan(format!("Radio settings for {i}"), Risk::Medium, ops, undo);
            p.warnings.push("Clients on this radio disconnect for a few seconds. A wrong channel or power can break coverage until it reverts. Stay within your country's limits.".into());
            if low_unii1 {
                p.warnings.push(EU_POWER.into());
            }
            Ok(p)
        }
        W::WifiRadioEnabled { package: pkg, interface, enabled } => {
            let i = ifname(&interface)?;
            let (ops, undo) = set_fields(r, pkg.path(), &i, vec![("disabled", Some(yn(!enabled)))])?;
            let mut p = plan(format!("{} {i}", if enabled { "Enable" } else { "Disable" }), if enabled { Risk::Low } else { Risk::Medium }, ops, undo);
            if !enabled {
                p.warnings.push("Every client on this radio disconnects. If this browser uses it, you can't confirm the change and it reverts after 5 minutes.".into());
            }
            Ok(p)
        }
        W::WifiGuest { package: pkg, master, ssid: name, passphrase: pass, vlan, isolated, wpa2_only } => {
            let (m, name, pass) = (ifname(&master)?, ssid(&name)?, passphrase(&pass)?);
            if vlan.is_some_and(|v| !(2..=4094).contains(&v)) {
                return Err("VLAN must be 2-4094 (1 is the default network: leave it out)".into());
            }
            if wpa2_only && pkg == Pkg::Wireless {
                return Err("wpa2_only is for the wifi package: legacy wireless guest networks are WPA2 already".into());
            }
            let iso = isolated.unwrap_or(true);
            let c = format!("tik:guest:{}:{m}", slug(&name));
            let obj = guest_iface(&m, &name)?;
            // the virtual AP joins the bridge its master is on (the master's own row, compared: queries aren't trusted to filter)
            let bridge = match vlan {
                None => None,
                Some(_) => Some(
                    r.run(&Cmd::new("/interface/bridge/port/print").proplist(&["interface", "bridge"]).query("interface", &m))?
                        .into_iter()
                        .find(|x| x.get("interface") == Some(&m))
                        .and_then(|x| x.get("bridge").cloned())
                        .or_else(|| match pkg {
                            // wifi package: the master may join its bridge through datapath.bridge only
                            Pkg::Wifi => r
                                .run(&Cmd::new("/interface/wifi/print").proplist(&["name", "datapath.bridge"]).query("name", &m))
                                .ok()?
                                .into_iter()
                                .find(|x| x.get("name") == Some(&m))
                                .and_then(|x| x.get("datapath.bridge").filter(|b| !b.is_empty()).cloned()),
                            Pkg::Wireless => None,
                        })
                        .ok_or_else(|| format!("{m} is not in a bridge: the Wi-Fi network can't join a VLAN"))?,
                ),
            };
            let mut ops = vec![];
            let mut undo = vec![Op::on(pkg.path(), "remove", "comment", &c, vec![])];
            match pkg {
                Pkg::Wireless => {
                    let prof = "/interface/wireless/security-profiles";
                    ops.push(Op::add(prof, vec![("name", obj.clone()), ("mode", "dynamic-keys".into()), ("authentication-types", "wpa2-psk".into()), ("wpa2-pre-shared-key", pass), ("comment", c.clone())]));
                    ops.push(Op::add(pkg.path(), vec![("master-interface", m.clone()), ("name", obj.clone()), ("ssid", name.clone()), ("security-profile", obj.clone()), ("default-forwarding", yn(!iso)), ("disabled", "no".into()), ("comment", c.clone())]));
                    undo.push(Op::on(prof, "remove", "comment", &c, vec![]));
                }
                Pkg::Wifi => {
                    let auth = if wpa2_only { "wpa2-psk" } else { "wpa2-psk,wpa3-psk" };
                    let mut a = vec![("master-interface", m.clone()), ("name", obj.clone()), ("configuration.ssid", name.clone()), ("security.authentication-types", auth.into()), ("security.passphrase", pass), ("datapath.client-isolation", yn(iso))];
                    // the wifi package bridges an interface through its datapath (a dynamic bridge port with that PVID);
                    // a static bridge port next to it would fight over the same interface
                    if let (Some(v), Some(b)) = (vlan, &bridge) {
                        a.extend([("datapath.bridge", b.clone()), ("datapath.vlan-id", v.to_string())]);
                    }
                    a.extend([("disabled", "no".into()), ("comment", c.clone())]);
                    ops.push(Op::add(pkg.path(), a))
                }
            }
            if let (Some(v), Some(b), Pkg::Wireless) = (vlan, &bridge, pkg) {
                ops.push(Op::add("/interface/bridge/port", vec![("bridge", b.clone()), ("interface", obj.clone()), ("pvid", v.to_string()), ("comment", c.clone())]));
                undo.insert(0, Op::on("/interface/bridge/port", "remove", "comment", &c, vec![]));
            }
            let title = match vlan {
                Some(v) => format!("Add Wi-Fi {name} on {m} (VLAN {v})"),
                None => format!("Add guest network {name} on {m}"),
            };
            let mut p = plan(title, Risk::Medium, ops, undo);
            match vlan {
                Some(v) => p.warnings.push(format!("Clients of {name} land on VLAN {v}. That only works once VLAN {v} has a network (address and DHCP) and bridge VLAN filtering is on; until then they get no address.")),
                None => p.warnings.push("Guest clients can't see each other, but they can still reach your LAN: give the guest network its own VLAN or bridge and firewall it off (Networks).".into()),
            }
            p.warnings.push("The radio restarts briefly; its clients reconnect.".into());
            Ok(p)
        }
        W::RemoveWifiGuest { package: pkg, master, ssid: name } => {
            let (m, name) = (ifname(&master)?, ssid(&name)?);
            let c = format!("tik:guest:{}:{m}", slug(&name));
            if !r.run(&Cmd::new(&format!("{}/print", pkg.path())).proplist(&["name", "comment"]).query("comment", &c))?.iter().any(|x| x.get("comment") == Some(&c)) {
                return Err("only guest networks created by tikontrol can be removed here".into());
            }
            let mut ops = vec![];
            let ports = r.run(&Cmd::new("/interface/bridge/port/print").proplist(&["comment"]).query("comment", &c))?;
            if ports.iter().any(|x| x.get("comment") == Some(&c)) {
                ops.push(Op::on("/interface/bridge/port", "remove", "comment", &c, vec![]));
            }
            ops.push(Op::on(pkg.path(), "remove", "comment", &c, vec![]));
            if pkg == Pkg::Wireless {
                ops.push(Op::on("/interface/wireless/security-profiles", "remove", "comment", &c, vec![]));
            }
            Ok(Plan {
                title: format!("Remove guest network {name} on {m}"),
                risk: Risk::Medium,
                warnings: vec!["This can't be undone automatically: tikontrol never reads the guest password. Create the network again to bring it back.".into()],
                ops,
                undo: vec![],
                revertible: false,
            })
        }
        W::WifiClientVlan { mac, vlan_id } => {
            let mac = norm_mac(&mac)?;
            if !(1..=4094).contains(&vlan_id) {
                return Err("VLAN ID must be 1-4094".into());
            }
            let pkg = detect(r)?;
            not_locked(r, pkg, &mac)?;
            let c = format!("tik:vlan:{mac}");
            let mut keys = acl_keys(pkg);
            keys.extend(["vlan-mode", "vlan-id"]);
            keys.retain(|k| pkg == Pkg::Wireless || *k != "vlan-mode");
            let old = r.run(&Cmd::new(&format!("{}/print", pkg.acl())).proplist(&keys).query("comment", &c))?;
            let mut args = vec![("mac-address", mac.clone())];
            match pkg {
                Pkg::Wireless => args.extend([("authentication", "yes".into()), ("forwarding", "yes".into()), ("vlan-mode", "use-tag".into())]),
                Pkg::Wifi => args.push(("action", "accept".into())),
            }
            args.extend([("vlan-id", vlan_id.to_string()), ("comment", c.clone())]);
            if let Some(id) = first_id(r, pkg.acl())? {
                args.push(("place-before", id));
            }
            let ops = vec![Op::on(pkg.acl(), "remove", "comment", &c, vec![]), Op::add(pkg.acl(), args)];
            let mut undo = vec![Op::on(pkg.acl(), "remove", "comment", &c, vec![])];
            undo.extend(readd(pkg.acl(), &keys, &old));
            let mut p = plan(format!("Put {mac} on VLAN {vlan_id}"), Risk::Medium, ops, undo);
            p.warnings.push(format!("The client reconnects. It only gets a working network if VLAN {vlan_id} exists on the bridge and is tagged on the Wi-Fi interface (bridge VLAN filtering), with its own DHCP server."));
            Ok(p)
        }
        W::RemoveWifiClientVlan { mac } => {
            let mac = norm_mac(&mac)?;
            let pkg = detect(r)?;
            let c = format!("tik:vlan:{mac}");
            let mut keys = acl_keys(pkg);
            keys.extend(["vlan-mode", "vlan-id"]);
            keys.retain(|k| pkg == Pkg::Wireless || *k != "vlan-mode");
            let old = r.run(&Cmd::new(&format!("{}/print", pkg.acl())).proplist(&keys).query("comment", &c))?;
            if old.is_empty() {
                return Err(format!("{mac} has no VLAN override set by tikontrol"));
            }
            Ok(plan(format!("Remove the VLAN override for {mac}"), Risk::Low, vec![Op::on(pkg.acl(), "remove", "comment", &c, vec![])], readd(pkg.acl(), &keys, &old)))
        }
        W::WifiAccessList { package: pkg, mac, allow, interface } => {
            let mac = norm_mac(&mac)?;
            let ifn = interface.as_deref().filter(|i| !i.is_empty()).map(ifname).transpose()?;
            not_locked(r, pkg, &mac)?;
            let c = format!("tik:acl:{mac}");
            let keys = acl_keys(pkg);
            let old = r.run(&Cmd::new(&format!("{}/print", pkg.acl())).proplist(&keys).query("comment", &c))?;
            let mut args = vec![("mac-address", mac.clone())];
            if let Some(i) = ifn {
                args.push(("interface", i));
            }
            match pkg {
                Pkg::Wireless => args.extend([("authentication", yn(allow)), ("forwarding", yn(allow))]),
                Pkg::Wifi => args.push(("action", if allow { "accept" } else { "reject" }.into())),
            }
            args.push(("comment", c.clone()));
            // the list is ordered: first match wins, so put ours on top
            if let Some(id) = first_id(r, pkg.acl())? {
                args.push(("place-before", id));
            }
            let ops = vec![Op::on(pkg.acl(), "remove", "comment", &c, vec![]), Op::add(pkg.acl(), args)];
            let mut undo = vec![Op::on(pkg.acl(), "remove", "comment", &c, vec![])];
            undo.extend(readd(pkg.acl(), &keys, &old));
            let mut p = plan(format!("{} {mac} on Wi-Fi", if allow { "Allow" } else { "Deny" }), Risk::Low, ops, undo);
            if allow {
                p.warnings.push("Allow entries only restrict who can join once the interface stops accepting unknown devices (default-authentication=no, or a reject-all entry at the end).".into());
            }
            Ok(p)
        }
        W::RemoveWifiAccessList { package: pkg, mac } => {
            let mac = norm_mac(&mac)?;
            let c = format!("tik:acl:{mac}");
            let keys = acl_keys(pkg);
            let old = r.run(&Cmd::new(&format!("{}/print", pkg.acl())).proplist(&keys).query("comment", &c))?;
            if old.is_empty() {
                return Err("only access-list entries created by tikontrol can be removed here".into());
            }
            Ok(plan(format!("Remove Wi-Fi access rule for {mac}"), Risk::Low, vec![Op::on(pkg.acl(), "remove", "comment", &c, vec![])], readd(pkg.acl(), &keys, &old)))
        }
        W::WifiSignalRange { package: pkg, interface, min } => {
            let i = ifname(&interface)?;
            if !(-90..=-50).contains(&min) {
                return Err("minimum signal must be -90 to -50 dBm".into());
            }
            let c = format!("tik:sigrange:{i}");
            let keys = range_keys(pkg);
            let old = r.run(&Cmd::new(&format!("{}/print", pkg.acl())).proplist(&keys).query("comment", &c))?;
            let verdict = |ok: bool| match pkg {
                Pkg::Wireless => vec![("authentication", yn(ok)), ("forwarding", yn(ok))],
                Pkg::Wifi => vec![("action", if ok { "accept" } else { "reject" }.into())],
            };
            // appended after the user's own rules, so their MAC allow/deny entries still win
            let mut accept = vec![("interface", i.clone()), ("signal-range", format!("{min}..120"))];
            accept.extend(verdict(true));
            accept.push(("comment", c.clone()));
            let mut reject = vec![("interface", i.clone())];
            reject.extend(verdict(false));
            reject.push(("comment", c.clone()));
            let ops = vec![Op::on(pkg.acl(), "remove", "comment", &c, vec![]), Op::add(pkg.acl(), accept), Op::add(pkg.acl(), reject)];
            let mut undo = vec![Op::on(pkg.acl(), "remove", "comment", &c, vec![])];
            undo.extend(readd(pkg.acl(), &keys, &old));
            let mut p = plan(format!("{i} only accepts clients at {min} dBm or better"), Risk::Medium, ops, undo);
            p.warnings.push(format!("Wi-Fi clients on {i} weaker than {min} dBm are disconnected: they must move closer, or use another access point or band. Clients reconnect when this applies or reverts."));
            p.warnings.push("Pick a threshold a few dB away from where a device usually sits, or it keeps bouncing at the edge. Devices farther away than that can't join this interface at all; on 2.4 GHz, often the only band smart-home devices have, that may leave them with no Wi-Fi.".into());
            Ok(p)
        }
        W::RemoveWifiSignalRange { package: pkg, interface } => {
            let i = ifname(&interface)?;
            let c = format!("tik:sigrange:{i}");
            let keys = range_keys(pkg);
            let old = r.run(&Cmd::new(&format!("{}/print", pkg.acl())).proplist(&keys).query("comment", &c))?;
            if old.is_empty() {
                return Err("only signal limits created by tikontrol can be removed here".into());
            }
            Ok(plan(format!("Remove the signal limit on {i}"), Risk::Low, vec![Op::on(pkg.acl(), "remove", "comment", &c, vec![])], readd(pkg.acl(), &keys, &old)))
        }
        W::WifiSchedule { package: pkg, interface, on, off } => {
            let (i, on, off) = (ifname(&interface)?, hhmm(&on)?, hhmm(&off)?);
            if on == off {
                return Err("on and off times must differ".into());
            }
            // the jobs would fail every night without a word: the interface must exist in this package
            if r.run(&Cmd::new(&format!("{}/print", pkg.path())).proplist(&["name"]).query("name", &i)).map_or(true, |rows| rows.is_empty()) {
                return Err(format!("this router has no Wi-Fi interface {i} ({})", pkg.path()));
            }
            let c = format!("tik:wifisched:{i}");
            let old = r.run(&Cmd::new(&format!("{SCHED}/print")).proplist(&SCHED_KEYS).query("comment", &c))?;
            let ev = |verb: &str| format!("{}/{verb} [find name=\"{i}\"]", pkg.path());
            let add = |n: String, t: &str, e: String| Op::add(SCHED, vec![("name", n), ("start-time", t.to_string()), ("interval", "1d".into()), ("policy", "read,write,test".into()), ("on-event", e), ("comment", c.clone())]);
            let ops = vec![Op::on(SCHED, "remove", "comment", &c, vec![]), add(format!("tik-wifi-off-{i}"), &off, ev("disable")), add(format!("tik-wifi-on-{i}"), &on, ev("enable"))];
            let mut undo = vec![Op::on(SCHED, "remove", "comment", &c, vec![])];
            undo.extend(readd(SCHED, &SCHED_KEYS, &old));
            let mut p = plan(format!("Wi-Fi {i} on {} to {}", &on[..5], &off[..5]), Risk::Low, ops, undo);
            p.warnings.push(format!("The radio turns off at {} by the router clock, and its clients disconnect. Check the router's time zone.", &off[..5]));
            Ok(p)
        }
        W::RemoveWifiSchedule { interface } => {
            let i = ifname(&interface)?;
            let c = format!("tik:wifisched:{i}");
            let old = r.run(&Cmd::new(&format!("{SCHED}/print")).proplist(&SCHED_KEYS).query("comment", &c))?;
            if old.is_empty() {
                return Err("only Wi-Fi schedules created by tikontrol can be removed here".into());
            }
            Ok(plan(format!("Remove the Wi-Fi schedule for {i}"), Risk::Low, vec![Op::on(SCHED, "remove", "comment", &c, vec![])], readd(SCHED, &SCHED_KEYS, &old)))
        }
        W::WifiPrivatePsk { mac, passphrase: pass } => {
            let (mac, pass) = (norm_mac(&mac)?, passphrase(&pass)?);
            let pkg = detect(r)?;
            // first match wins: a second tikontrol entry for the same device would hide this one (or be hidden)
            not_locked(r, pkg, &mac)?;
            for (tag, what) in [("vlan", "a VLAN override"), ("acl", "an allow/deny rule")] {
                if !r.run(&Cmd::new(&format!("{}/print", pkg.acl())).proplist(&["comment"]).query("comment", &format!("tik:{tag}:{mac}")))?.is_empty() {
                    return Err(format!("{mac} already has {what} from tikontrol: remove it first (the router only uses the first matching access-list entry)"));
                }
            }
            let c = format!("tik:ppsk:{mac}");
            let had = !r.run(&Cmd::new(&format!("{}/print", pkg.acl())).proplist(&["comment"]).query("comment", &c))?.is_empty();
            let mut args = vec![("mac-address", mac.clone())];
            match pkg {
                Pkg::Wireless => args.extend([("authentication", "yes".into()), ("forwarding", "yes".into()), ("private-pre-shared-key", pass)]),
                Pkg::Wifi => args.extend([("action", "accept".into()), ("passphrase", pass)]),
            }
            args.push(("comment", c.clone()));
            if let Some(id) = first_id(r, pkg.acl())? {
                args.push(("place-before", id));
            }
            let ops = vec![Op::on(pkg.acl(), "remove", "comment", &c, vec![]), Op::add(pkg.acl(), args)];
            let mut p = plan(format!("Own Wi-Fi password for {mac}"), Risk::Medium, ops, vec![Op::on(pkg.acl(), "remove", "comment", &c, vec![])]);
            p.warnings.push("The device disconnects and must join again with its own password; the network's shared password stops working for it. Other devices are not affected.".into());
            if had {
                p.warnings.push("This device already had its own password. An automatic revert can't bring the old one back (tikontrol never reads passwords): the device falls back to the network's shared password.".into());
            }
            Ok(p)
        }
        W::RemoveWifiPrivatePsk { mac } => {
            let mac = norm_mac(&mac)?;
            let pkg = detect(r)?;
            let c = format!("tik:ppsk:{mac}");
            if r.run(&Cmd::new(&format!("{}/print", pkg.acl())).proplist(&["comment"]).query("comment", &c))?.is_empty() {
                return Err(format!("{mac} has no own password set by tikontrol"));
            }
            Ok(Plan {
                title: format!("Remove the own Wi-Fi password for {mac}"),
                risk: Risk::Medium,
                warnings: vec!["The device must join with the network's shared password. This can't be undone automatically: tikontrol never reads passwords, set it again to bring it back.".into()],
                ops: vec![Op::on(pkg.acl(), "remove", "comment", &c, vec![])],
                undo: vec![],
                revertible: false,
            })
        }
        W::WifiTuning { package: pkg, interfaces, pmf, dtim, group_rekey, multicast_unicast, min_rate, wps } => {
            if interfaces.is_empty() || interfaces.len() > 8 {
                return Err("pick 1-8 Wi-Fi interfaces".into());
            }
            let ifs = interfaces.iter().map(|i| ifname(i)).collect::<Result<Vec<_>, _>>()?;
            if let Some(m) = pmf.as_deref() {
                if !["disabled", "allowed", "required"].contains(&m) {
                    return Err("PMF must be disabled, allowed or required".into());
                }
            }
            if dtim.is_some_and(|d| !(1..=15).contains(&d)) {
                return Err("DTIM period must be 1-15".into());
            }
            let rekey = group_rekey.as_deref().map(rekey).transpose()?;
            if min_rate.is_some_and(|m| ![1, 6, 12, 24].contains(&m)) {
                return Err("minimum rate must be 1, 6, 12 or 24 Mbps".into());
            }
            if pmf.is_none() && dtim.is_none() && rekey.is_none() && multicast_unicast.is_none() && min_rate.is_none() && wps.is_none() {
                return Err("nothing to change".into());
            }
            if pkg == Pkg::Wireless && dtim.is_some() {
                return Err(format!("the DTIM period {NEW_PKG_ONLY}"));
            }
            if pkg == Pkg::Wifi && min_rate.is_some() {
                return Err("a minimum data rate is only supported on the legacy wireless package".into());
            }
            let (mut ops, mut undo) = (vec![], vec![]);
            let mut warnings = vec!["Clients on these interfaces reconnect.".to_string()];
            let mut shared = false;
            for i in &ifs {
                let mut f: Vec<(&'static str, Option<String>)> = vec![];
                if let Some(on) = multicast_unicast {
                    f.push(match pkg {
                        Pkg::Wireless => ("multicast-helper", Some(if on { "full" } else { "default" }.into())),
                        Pkg::Wifi => ("configuration.multicast-enhance", Some(if on { "enabled" } else { "disabled" }.into())),
                    });
                }
                if let Some(on) = wps {
                    // ponytail: legacy `wps-mode` and wifi `security.wps` from the manuals, unverified on hardware
                    f.push(match pkg {
                        Pkg::Wireless => ("wps-mode", Some(if on { "push-button" } else { "disabled" }.into())),
                        Pkg::Wifi => ("security.wps", Some(if on { "push-button" } else { "disable" }.into())),
                    });
                }
                if pkg == Pkg::Wifi {
                    if let Some(d) = dtim {
                        f.push(("configuration.dtim-period", Some(d.to_string())));
                    }
                    if let Some(m) = &pmf {
                        f.push(("security.management-protection", Some(m.clone())));
                    }
                    if let Some(k) = &rekey {
                        f.push(("security.group-key-update", Some(k.clone())));
                    }
                }
                if let Some(m) = min_rate {
                    // the rates only count with rate-set=configured; "all rates" puts RouterOS's defaults back
                    let mut keys = vec!["rate-set", "band"];
                    keys.extend(RATE_KEYS);
                    let rows = r.run(&Cmd::new("/interface/wireless/print").proplist(&keys).query("name", i))?;
                    let cur = rows.first().ok_or_else(|| format!("no Wi-Fi interface {i}"))?;
                    if m > 1 && cur.get("band").is_some_and(|b| b == "2ghz-b") {
                        return Err(format!("{i} runs 802.11b only: a minimum rate of {m} Mbps would leave it no rate"));
                    }
                    let want: Vec<(&'static str, String)> = if m == 1 {
                        vec![("rate-set", "default".into()), ("basic-rates-b", "1Mbps".into()), ("supported-rates-b", B_RATES.into()), ("basic-rates-a/g", "6Mbps".into()), ("supported-rates-a/g", ag_from(6))]
                    } else {
                        vec![("rate-set", "configured".into()), ("basic-rates-b", String::new()), ("supported-rates-b", String::new()), ("basic-rates-a/g", format!("{m}Mbps")), ("supported-rates-a/g", ag_from(m))]
                    };
                    // an empty rate list is a value here, not "unset": the undo writes it back as ""
                    let back: Vec<(&'static str, String)> = want.iter().map(|(k, _)| (*k, cur.get(*k).cloned().unwrap_or_else(|| if *k == "rate-set" { "default".into() } else { String::new() }))).collect();
                    ops.push(Op::on(pkg.path(), "set", "name", i, want));
                    undo.insert(0, Op::on(pkg.path(), "set", "name", i, back));
                }
                if !f.is_empty() {
                    let (o, u) = set_fields(r, pkg.path(), i, f)?;
                    ops.extend(o);
                    undo.splice(0..0, u);
                }
            }
            if pkg == Pkg::Wireless && (pmf.is_some() || rekey.is_some()) {
                // legacy: PMF and the group key live in the interface's security profile
                for (p, others) in legacy_profiles(r, &ifs)? {
                    if !others.is_empty() {
                        shared = true;
                        warnings.push(format!("The security profile \"{p}\" is shared: PMF and the rekey interval also change on {}, and its clients reconnect too.", others.join(", ")));
                    }
                    let mut f: Vec<(&'static str, Option<String>)> = vec![];
                    if let Some(m) = &pmf {
                        f.push(("management-protection", Some(m.clone())));
                    }
                    if let Some(k) = &rekey {
                        f.push(("group-key-update", Some(k.clone())));
                    }
                    let (o, u) = set_fields(r, "/interface/wireless/security-profiles", &p, f)?;
                    ops.extend(o);
                    undo.splice(0..0, u);
                }
            }
            match pmf.as_deref() {
                Some("required") => warnings.push("With PMF required, older devices that don't support 802.11w can't join. \"Allowed\" protects the devices that can and lets the rest in.".into()),
                Some("disabled") => warnings.push("WPA3 needs PMF: with PMF off, WPA3 clients can't join. Use \"allowed\" for a WPA2/WPA3 network.".into()),
                _ => {}
            }
            if dtim.is_some_and(|d| d > 3) {
                warnings.push("A long DTIM period saves phone battery but delays broadcast and multicast traffic (casting, discovery, some calls).".into());
            }
            if multicast_unicast == Some(true) {
                warnings.push("Each client gets its own copy of multicast traffic (IPTV, casting): more reliable, but it uses more airtime when many clients watch the same stream.".into());
            }
            if wps == Some(true) {
                warnings.push("With WPS on, anyone who can press the router's button (or a device that fakes it) joins without the password. WPS PIN attacks are well known; tikontrol only turns on the push button.".into());
            }
            if min_rate.is_some_and(|m| m > 1) {
                warnings.push("Old 802.11b-only devices can no longer join, and devices at the edge of coverage drop sooner and roam to a closer access point.".into());
            }
            let title = format!("Wi-Fi tuning on {}", ifs.join(", "));
            // PMF required or off can lock devices out, this browser included
            let risk = if shared || matches!(pmf.as_deref(), Some("required" | "disabled")) { Risk::High } else { Risk::Medium };
            let mut p = plan(title, risk, ops, undo);
            p.warnings.extend(warnings);
            Ok(p)
        }
        W::WifiRoaming { interfaces, ft, steering } => {
            if interfaces.is_empty() || interfaces.len() > 8 {
                return Err("pick 1-8 Wi-Fi interfaces".into());
            }
            let ifs = interfaces.iter().map(|i| ifname(i)).collect::<Result<Vec<_>, _>>()?;
            if ft.is_none() && steering.is_none() {
                return Err("nothing to change".into());
            }
            if detect(r)? != Pkg::Wifi {
                return Err(format!("802.11r/k/v {NEW_PKG_ONLY}"));
            }
            let (mut ops, mut undo) = (vec![], vec![]);
            for i in &ifs {
                let mut f: Vec<(&'static str, Option<String>)> = vec![];
                if let Some(v) = ft {
                    f.extend([("security.ft", Some(yn(v))), ("security.ft-over-ds", Some(yn(v)))]);
                }
                if let Some(v) = steering {
                    f.extend([("steering.rrm", Some(yn(v))), ("steering.wnm", Some(yn(v)))]);
                }
                let (o, u) = set_fields(r, Pkg::Wifi.path(), i, f)?;
                ops.extend(o);
                undo.splice(0..0, u);
            }
            let mut p = plan(format!("Roaming settings on {}", ifs.join(", ")), Risk::Medium, ops, undo);
            p.warnings.push("Clients on these interfaces reconnect.".into());
            if ft == Some(true) {
                p.warnings.push("A few older devices can't join a network with fast roaming (802.11r) on; turn it off again if one stops connecting. It needs the same SSID and security on every interface, and doesn't work with OWE.".into());
            }
            if steering == Some(true) {
                p.warnings.push("Steering only suggests: the client still decides. Interfaces only point clients at each other when they share the SSID and security (same neighbour group).".into());
            }
            Ok(p)
        }
        W::WifiMlo { network, enabled } => {
            let n = ros_name(&network)?;
            if detect(r)? != Pkg::Wifi {
                return Err(format!("MLO {NEW_PKG_ONLY}, on Wi-Fi 7 hardware"));
            }
            let radios = r.run(&Cmd::new("/interface/wifi/radio/print").proplist(&["ml-group"])).map_err(|_| "this RouterOS can't list Wi-Fi radios (/interface/wifi/radio): MLO needs a newer RouterOS")?;
            if !radios.iter().any(|x| x.get("ml-group").is_some_and(|v| !v.is_empty())) {
                return Err("no radio on this router can do multi-link (none reports an ml-group): MLO needs Wi-Fi 7 radios (wifi-qcom-be or wifi-mediatek driver)".into());
            }
            r.run(&Cmd::new(&format!("{WNET}/print")).proplist(&["name"])).map_err(|_| "this RouterOS has no /interface/wifi/network menu: MLO needs a newer RouterOS")?;
            let (ops, undo) = set_fields(r, WNET, &n, vec![("mlo", Some(yn(enabled)))])?;
            let mut p = plan(format!("{} MLO on {n}", if enabled { "Enable" } else { "Disable" }), Risk::Medium, ops, undo);
            p.warnings.push("Every client of this network reconnects.".into());
            if enabled {
                p.warnings.push("Some devices without Wi-Fi 7 have been reported to drop and reconnect repeatedly with MLO on; turn it off again if older devices misbehave.".into());
            }
            Ok(p)
        }
        W::WifiPasspoint { interface, domain, realm_method, network_type, internet } => {
            let (i, d) = (ifname(&interface)?, dns_name(&domain)?);
            if !EAP_METHODS.contains(&realm_method.as_str()) {
                return Err(format!("realm method must be one of {}", EAP_METHODS.join(", ")));
            }
            if !NET_TYPES.contains(&network_type.as_str()) {
                return Err(format!("network type must be one of {}", NET_TYPES.join(", ")));
            }
            if detect(r)? != Pkg::Wifi {
                return Err(format!("Hotspot 2.0 / Passpoint {NEW_PKG_ONLY}"));
            }
            let c = format!("tik:passpoint:{i}");
            let had = r.run(&Cmd::new(&format!("{IW}/print")).proplist(&["name"]).query("comment", &c)).map_err(|_| "this RouterOS has no /interface/wifi/interworking menu")?;
            if !had.is_empty() {
                return Err(format!("{i} already has Passpoint from tikontrol: remove it first"));
            }
            let name = format!("tik-passpoint-{i}");
            let add = Op::add(IW, vec![("name", name.clone()), ("hotspot20", "yes".into()), ("domain-names", d.clone()), ("realms", format!("{d}:{realm_method}")), ("network-type", network_type), ("internet", yn(internet)), ("comment", c.clone())]);
            let (set, back) = set_fields(r, Pkg::Wifi.path(), &i, vec![("interworking", Some(name))])?;
            let mut ops = vec![add];
            ops.extend(set);
            let mut undo = back;
            undo.push(Op::on(IW, "remove", "comment", &c, vec![]));
            let mut p = plan(format!("Passpoint on {i} for {d}"), Risk::Medium, ops, undo);
            p.warnings.push("Passpoint only works on a WPA2/WPA3-Enterprise interface (802.1X with a RADIUS server, usually over RadSec), and phones need a Passpoint profile for this domain. tikontrol doesn't set those up.".into());
            p.warnings.push("Clients on this interface reconnect.".into());
            Ok(p)
        }
        W::RemoveWifiPasspoint { interface } => {
            let i = ifname(&interface)?;
            let c = format!("tik:passpoint:{i}");
            let old = r.run(&Cmd::new(&format!("{IW}/print")).proplist(&IW_KEYS).query("comment", &c)).map_err(|_| "this router has no Wi-Fi interworking menu")?;
            if old.is_empty() {
                return Err("only Passpoint set up by tikontrol can be removed here".into());
            }
            let (mut ops, back) = set_fields(r, Pkg::Wifi.path(), &i, vec![("interworking", None)])?;
            ops.push(Op::on(IW, "remove", "comment", &c, vec![]));
            let mut undo = readd(IW, &IW_KEYS, &old);
            undo.extend(back);
            Ok(plan(format!("Remove Passpoint on {i}"), Risk::Low, ops, undo))
        }
        W::WifiWan { radio, ssid: name, passphrase: pass, distance } => {
            let (radio, name, pass) = (ifname(&radio)?, ssid(&name)?, passphrase(&pass)?);
            if distance == 0 {
                return Err("distance must be 1-255".into());
            }
            if detect(r)? != Pkg::Wifi {
                return Err(format!("Wi-Fi as WAN {NEW_PKG_ONLY}"));
            }
            let w = Pkg::Wifi.path();
            if !r.run(&Cmd::new(&format!("{w}/print")).proplist(&["name"]).query("comment", WAN_TAG))?.is_empty() {
                return Err("a Wi-Fi uplink from tikontrol already exists: remove it first".into());
            }
            let rows = r.run(&Cmd::new(&format!("{w}/print")).proplist(&["name", "master-interface", "disabled"]).query("name", &radio))?;
            let row = rows.first().ok_or_else(|| format!("this router has no Wi-Fi interface {radio}"))?;
            if row.get("master-interface").is_some_and(|m| !m.is_empty()) {
                return Err(format!("{radio} is a virtual interface: pick a radio (a master interface)"));
            }
            // tikontrol never reads Wi-Fi passwords, so it can't put back an access point it took over: only a free radio
            let slaves = r.run(&Cmd::new(&format!("{w}/print")).proplist(&["name", "disabled"]).query("master-interface", &radio))?;
            if !row.get("disabled").is_some_and(|v| is_true(v)) || slaves.iter().any(|x| !x.get("disabled").is_some_and(|v| is_true(v))) {
                return Err(format!("{radio} serves Wi-Fi now: pick a free radio, or turn off its Wi-Fi networks (the radio and every virtual network on it) first"));
            }
            if !r.run(&Cmd::new("/interface/bridge/port/print").proplist(&["bridge"]).query("interface", &radio))?.is_empty() {
                return Err(format!("{radio} is a bridge port: an uplink in the LAN bridge would join the other network to yours. Remove it from the bridge first"));
            }
            if !r.run(&Cmd::new("/ip/dhcp-client/print").proplist(&["interface"]).query("interface", &radio))?.is_empty() {
                return Err(format!("{radio} already has a DHCP client"));
            }
            if r.run(&Cmd::new("/interface/list/print").proplist(&["name"]).query("name", "WAN"))?.is_empty() {
                return Err("this router has no WAN interface list: the default firewall protects the internet side through it, so the uplink can't be added safely".into());
            }
            // the main WAN must stay preferred: the backup's default route gets a higher distance
            let routes = r.run(&Cmd::new("/ip/route/print").proplist(&["distance", "routing-table", "disabled"]).query("dst-address", "0.0.0.0/0"))?;
            let main = routes.iter().filter(|x| !x.get("disabled").is_some_and(|v| is_true(v)) && x.get("routing-table").is_none_or(|t| t.is_empty() || t == "main")).filter_map(|x| x.get("distance")?.parse::<u8>().ok()).min();
            if let Some(m) = main {
                if distance <= m {
                    return Err(format!("distance must be higher than the main internet route's ({m}), or the Wi-Fi uplink would take over all traffic"));
                }
            }
            let (set, mut undo) = set_fields(
                r,
                w,
                &radio,
                vec![
                    ("configuration.mode", Some("station".into())),
                    ("configuration.ssid", Some(name.clone())),
                    ("security.authentication-types", Some("wpa2-psk,wpa3-psk".into())),
                    ("security.passphrase", Some(pass)),
                    ("disabled", Some("no".into())),
                    ("comment", Some(WAN_TAG.into())),
                ],
            )?;
            // the uplink's password must not stay behind on the radio after a revert
            undo.push(Op::on(w, "unset", "name", &radio, vec![("value-name", "security.passphrase".into())]));
            let mut ops = set;
            // use-peer-dns=no: the other network's DNS server doesn't replace yours
            ops.push(Op::add("/ip/dhcp-client", vec![("interface", radio.clone()), ("add-default-route", "yes".into()), ("default-route-distance", distance.to_string()), ("use-peer-dns", "no".into()), ("use-peer-ntp", "no".into()), ("comment", WAN_TAG.into())]));
            ops.push(Op::add("/interface/list/member", vec![("list", "WAN".into()), ("interface", radio.clone()), ("comment", WAN_TAG.into())]));
            let mut all_undo = vec![Op::on("/interface/list/member", "remove", "comment", WAN_TAG, vec![]), Op::on("/ip/dhcp-client", "remove", "comment", WAN_TAG, vec![])];
            all_undo.extend(undo);
            let mut p = plan(format!("Use {radio} as a backup internet uplink through {name}"), Risk::High, ops, all_undo);
            p.warnings.push(format!("High risk: the router joins another Wi-Fi network ({name}) and gets a second way to the internet. Its owner can see your internet traffic, and the radio joins the WAN list so the firewall treats it as internet side: check your input and forward rules use the WAN list."));
            match main {
                Some(m) => p.warnings.push(format!("The uplink's default route has distance {distance}, the main one {m}: it only carries traffic while the main route is inactive. With check-gateway off on the main route, that is only when its link goes down, not when the provider fails behind it.")),
                None => p.warnings.push("This router has no other default route: the Wi-Fi uplink becomes its only way to the internet.".into()),
            }
            p.warnings.push(format!("{radio} can't serve your own Wi-Fi while it is the uplink. If it had a Wi-Fi password saved, an automatic revert leaves it unset: enter it again."));
            p.warnings.push(format!("If {name} hands out addresses from the same range as one of your own networks (often 192.168.88.0/24 or 192.168.1.0/24), routing breaks for that network: tikontrol can't know the other network's range in advance. Check the address {radio} gets, and change your LAN range if they overlap."));
            Ok(p)
        }
        W::RemoveWifiWan {} => {
            let w = Pkg::Wifi.path();
            let radio = r.run(&Cmd::new(&format!("{w}/print")).proplist(&["name"]).query("comment", WAN_TAG)).ok().and_then(|x| x.into_iter().next()).and_then(|x| x.get("name").cloned());
            let clients = r.run(&Cmd::new("/ip/dhcp-client/print").proplist(&["interface"]).query("comment", WAN_TAG))?;
            let Some(radio) = radio.or_else(|| clients.first().and_then(|x| x.get("interface").cloned())) else { return Err("only a Wi-Fi uplink set up by tikontrol can be removed here".into()) };
            let radio = ifname(&radio)?;
            let ops = vec![
                Op::on("/interface/list/member", "remove", "comment", WAN_TAG, vec![]),
                Op::on("/ip/dhcp-client", "remove", "comment", WAN_TAG, vec![]),
                // left off and clean for reuse as an access point: AP mode, no uplink SSID or password
                Op::on(w, "set", "name", &radio, vec![("disabled", "yes".into()), ("configuration.mode", "ap".into()), ("comment", String::new())]),
                Op::on(w, "unset", "name", &radio, vec![("value-name", "configuration.ssid".into())]),
                Op::on(w, "unset", "name", &radio, vec![("value-name", "security.passphrase".into())]),
            ];
            Ok(Plan {
                title: format!("Stop using {radio} as an internet uplink"),
                risk: Risk::Medium,
                warnings: vec![
                    format!("{radio} is turned off and set back to access point mode, without the uplink's network name and password. If the main internet connection is down, the router loses internet now."),
                    "This can't be undone automatically: tikontrol never reads Wi-Fi passwords. Set the uplink up again to bring it back.".into(),
                ],
                ops,
                undo: vec![],
                revertible: false,
            })
        }
        W::WifiNightOptimise { time } => {
            let at = hhmm(&time)?;
            if detect(r)? != Pkg::Wifi {
                return Err(format!("nightly channel optimisation {NEW_PKG_ONLY}"));
            }
            let old = r.run(&Cmd::new(&format!("{SCHED}/print")).proplist(&SCHED_KEYS).query("comment", CHANOPT_TAG))?;
            let job = Op::add(SCHED, vec![("name", CHANOPT_JOB.into()), ("start-time", at.clone()), ("interval", "1d".into()), ("policy", "read,write,test".into()), ("on-event", CHANOPT_SCRIPT.into()), ("comment", CHANOPT_TAG.into())]);
            let ops = vec![Op::on(SCHED, "remove", "comment", CHANOPT_TAG, vec![]), job];
            let mut undo = vec![Op::on(SCHED, "remove", "comment", CHANOPT_TAG, vec![])];
            undo.extend(readd(SCHED, &SCHED_KEYS, &old));
            let mut p = plan(format!("Pick the least busy Wi-Fi channel every night at {}", &at[..5]), Risk::Medium, ops, undo);
            p.warnings.push(format!("Every night at {} (router clock) each radio on an automatic channel restarts: its clients drop for a few seconds and reconnect. Radios with a fixed channel are left alone. Check the router's time zone.", &at[..5]));
            Ok(p)
        }
        W::RemoveWifiNightOptimise {} => {
            let old = r.run(&Cmd::new(&format!("{SCHED}/print")).proplist(&SCHED_KEYS).query("comment", CHANOPT_TAG))?;
            if old.is_empty() {
                return Err("nightly channel optimisation is not set up by tikontrol".into());
            }
            Ok(plan("Stop the nightly channel optimisation".into(), Risk::Low, vec![Op::on(SCHED, "remove", "comment", CHANOPT_TAG, vec![])], readd(SCHED, &SCHED_KEYS, &old)))
        }
    }
}

/// Tag on everything Wi-Fi as WAN creates or takes over (the radio, its DHCP client, its WAN list entry).
const WAN_TAG: &str = "tik:wifiwan";
const CHANOPT_TAG: &str = "tik:chanopt";
const CHANOPT_JOB: &str = "tik-chanopt";
/// Fixed script, no user text: restarts every enabled radio (master interface) that has no fixed frequency, so it
/// scans again and starts on the least busy channel. Virtual networks follow their radio. Radios in station mode
/// and the Wi-Fi uplink (comment tik:wifiwan) are left alone: restarting them would drop the uplink every night.
/// ponytail: unverified on hardware (HARDWARE_TESTS.md): `get` of an unset value is caught and read as empty.
pub const CHANOPT_SCRIPT: &str = ":foreach i in=[/interface/wifi/find where !disabled and !master-interface] do={ :local f \"\"; :local m \"\"; :local c \"\"; :do { :set f [/interface/wifi/get $i channel.frequency] } on-error={}; :do { :set m [/interface/wifi/get $i configuration.mode] } on-error={}; :do { :set c [/interface/wifi/get $i comment] } on-error={}; :if ([:len $f] = 0 && !($m ~ \"^station\") && [:pick $c 0 11] != \"tik:wifiwan\") do={ /interface/wifi/disable $i; :delay 3s; /interface/wifi/enable $i } }";

const NEW_PKG_ONLY: &str = "needs the new wifi package (hAP ax and newer); the legacy wireless package doesn't have it";
const WNET: &str = "/interface/wifi/network";
const IW: &str = "/interface/wifi/interworking";
const IW_KEYS: [&str; 7] = ["name", "hotspot20", "domain-names", "realms", "network-type", "internet", "comment"];
const EAP_METHODS: &[&str] = &["eap-tls", "eap-sim", "eap-aka", "not-specified"];
const NET_TYPES: &[&str] = &["private", "private-with-guest", "public-free", "public-chargeable", "personal-device", "emergency-only", "test", "wildcard"];

const EU_POWER: &str = "Range trade-off (EU): channels 36-48 allow 200 mW EIRP, channels 100-140 (DFS) allow 1 W, so leaving DFS can shorten 5 GHz range. Check your country's rules.";

fn range_keys(pkg: Pkg) -> Vec<&'static str> {
    match pkg {
        Pkg::Wireless => vec!["interface", "signal-range", "authentication", "forwarding", "comment"],
        Pkg::Wifi => vec!["interface", "signal-range", "action", "comment"],
    }
}

const SCHED_KEYS: [&str; 6] = ["name", "start-time", "interval", "policy", "on-event", "comment"];

/// Refuses while the device is locked to an access point (`wifi-ap-lock`): first match wins, so another
/// access-list entry for it would hide the lock or be hidden by it. Rows are compared in code.
fn not_locked(r: &mut dyn Router, pkg: Pkg, mac: &str) -> Result<(), String> {
    let tag = crate::intents::wifisec::lock_tag(mac);
    if r.run(&Cmd::new(&format!("{}/print", pkg.acl())).proplist(&["comment"]).query("comment", &tag))?.iter().any(|x| x.get("comment") == Some(&tag)) {
        return Err(format!("{mac} is locked to an access point by tikontrol: unlock it first (the router only uses the first matching access-list entry)"));
    }
    Ok(())
}

pub(crate) fn acl_keys(pkg: Pkg) -> Vec<&'static str> {
    match pkg {
        Pkg::Wireless => vec!["mac-address", "interface", "authentication", "forwarding", "comment"],
        Pkg::Wifi => vec!["mac-address", "interface", "action", "comment"],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apply::{compile_value, revert_script};
    use crate::ros::queries::tests::{row, Fake};
    use serde_json::json;

    fn go(v: Value, f: &mut Fake) -> Result<Plan, String> {
        compile_value(&v, f)
    }

    /// An AP on the legacy wireless package (hAP ac²).
    fn legacy() -> Fake {
        let mut f = Fake::default();
        f.answers.insert("/interface/wireless/print".into(), Ok(vec![row(&[("name", "wlan1")])]));
        f
    }

    /// An AP that only has the new wifi package.
    fn new_pkg() -> Fake {
        let mut f = Fake::default();
        f.answers.insert("/interface/wireless/print".into(), Err("no such command prefix".into()));
        f.answers.insert("/interface/wifi/print".into(), Ok(vec![row(&[("name", "wifi1")])]));
        f
    }

    /// CHR 7.25 as seen on a real VM: no wireless menu, an empty wifi menu.
    fn no_wifi() -> Fake {
        let mut f = Fake::default();
        f.answers.insert("/interface/wireless/print".into(), Err("no such command prefix".into()));
        f
    }

    #[test]
    fn per_client_entries_refuse_a_device_locked_to_an_ap() {
        let mut f = new_pkg();
        f.answers.insert("/interface/wifi/access-list/print".into(), Ok(vec![row(&[("mac-address", "02:00:00:AA:BB:01"), ("comment", "tik:aplock:02:00:00:AA:BB:01")])]));
        for v in [
            json!({"kind": "wifi-private-psk", "mac": "02:00:00:aa:bb:01", "passphrase": "own secret 123"}),
            json!({"kind": "wifi-client-vlan", "mac": "02:00:00:aa:bb:01", "vlan_id": 30}),
            json!({"kind": "wifi-access-list", "package": "wifi", "mac": "02:00:00:aa:bb:01", "allow": false}),
        ] {
            assert!(go(v.clone(), &mut f).unwrap_err().contains("locked to an access point"), "{v}");
        }
        // another device's lock doesn't matter
        assert!(go(json!({"kind": "wifi-client-vlan", "mac": "02:00:00:aa:bb:02", "vlan_id": 30}), &mut f).is_ok());
    }

    #[test]
    fn client_vlan_on_both_packages() {
        let v = json!({"kind": "wifi-client-vlan", "mac": "aa:bb:cc:dd:ee:ff", "vlan_id": 30});
        let p = go(v.clone(), &mut legacy()).unwrap();
        assert!(p.cli()[1].starts_with("/interface/wireless/access-list/add mac-address=AA:BB:CC:DD:EE:FF authentication=yes forwarding=yes vlan-mode=use-tag vlan-id=30"), "{:?}", p.cli());
        let p = go(v.clone(), &mut new_pkg()).unwrap();
        assert!(p.cli()[1].starts_with("/interface/wifi/access-list/add mac-address=AA:BB:CC:DD:EE:FF action=accept vlan-id=30"), "{:?}", p.cli());
        assert!(go(v, &mut no_wifi()).unwrap_err().contains("no Wi-Fi"));
        assert!(go(json!({"kind": "wifi-client-vlan", "mac": "aa:bb:cc:dd:ee:ff", "vlan_id": 0}), &mut legacy()).is_err());
        assert!(go(json!({"kind": "remove-wifi-client-vlan", "mac": "aa:bb:cc:dd:ee:ff"}), &mut legacy()).unwrap_err().contains("no VLAN override"));
    }

    #[test]
    fn private_psk_on_both_packages_never_leaks_the_password() {
        let v = json!({"kind": "wifi-private-psk", "mac": "02:00:00:aa:bb:01", "passphrase": "own secret 123"});
        let p = go(v.clone(), &mut legacy()).unwrap();
        assert_eq!(p.cli()[1], r#"/interface/wireless/access-list/add mac-address=02:00:00:AA:BB:01 authentication=yes forwarding=yes private-pre-shared-key="********" comment=tik:ppsk:02:00:00:AA:BB:01"#);
        assert_eq!(p.undo_cli(), [r#"/interface/wireless/access-list/remove [find comment="tik:ppsk:02:00:00:AA:BB:01"]"#]);
        assert!(!revert_script("p", &p).unwrap().contains("own secret"));
        let p = go(v.clone(), &mut new_pkg()).unwrap();
        assert!(p.cli()[1].starts_with(r#"/interface/wifi/access-list/add mac-address=02:00:00:AA:BB:01 action=accept passphrase="********""#), "{:?}", p.cli());
        assert!(p.ops[1].args.iter().any(|(_, v)| v == "own secret 123"));
        // an existing tikontrol entry for the device (Fake answers every comment query) blocks it
        let mut f = legacy();
        f.answers.insert("/interface/wireless/access-list/print".into(), Ok(vec![row(&[("comment", "tik:vlan:02:00:00:AA:BB:01")])]));
        assert!(go(v.clone(), &mut f).unwrap_err().contains("remove it first"));
        assert!(go(json!({"kind": "wifi-private-psk", "mac": "02:00:00:aa:bb:01", "passphrase": "short"}), &mut legacy()).is_err());
        assert!(go(v, &mut no_wifi()).unwrap_err().contains("no Wi-Fi"));
        assert!(go(json!({"kind": "remove-wifi-private-psk", "mac": "02:00:00:aa:bb:01"}), &mut legacy()).is_err());
        let p = go(json!({"kind": "remove-wifi-private-psk", "mac": "02:00:00:aa:bb:01"}), &mut f).unwrap();
        assert!(!p.revertible);
    }

    #[test]
    fn roaming_sets_ft_and_steering_with_undo_only_on_new_package() {
        let mut f = new_pkg();
        f.answers.insert("/interface/wifi/print".into(), Ok(vec![row(&[("name", "wifi1"), ("security.ft", "false"), ("steering.rrm", "true")])]));
        let p = go(json!({"kind": "wifi-roaming", "interfaces": ["wifi1"], "ft": true, "steering": true}), &mut f).unwrap();
        assert_eq!(p.cli(), [r#"/interface/wifi/set [find name="wifi1"] security.ft=yes security.ft-over-ds=yes steering.rrm=yes steering.wnm=yes"#]);
        assert_eq!(p.undo_cli(), [
            r#"/interface/wifi/set [find name="wifi1"] security.ft=no steering.rrm=yes"#,
            r#"/interface/wifi/unset [find name="wifi1"] value-name=security.ft-over-ds"#,
            r#"/interface/wifi/unset [find name="wifi1"] value-name=steering.wnm"#,
        ]);
        assert!(go(json!({"kind": "wifi-roaming", "interfaces": ["wlan1"], "ft": true}), &mut legacy()).unwrap_err().contains("new wifi package"));
        assert!(go(json!({"kind": "wifi-roaming", "interfaces": ["wifi1"]}), &mut f).is_err());
        assert!(go(json!({"kind": "wifi-roaming", "interfaces": ["wifi1"], "ft": true}), &mut no_wifi()).unwrap_err().contains("no Wi-Fi"));
    }

    #[test]
    fn tuning_on_the_new_package_sets_pmf_dtim_rekey_and_multicast() {
        let mut f = new_pkg();
        f.answers.insert("/interface/wifi/print".into(), Ok(vec![row(&[("name", "wifi1"), ("security.management-protection", "allowed"), ("configuration.dtim-period", "1")])]));
        let p = go(json!({"kind": "wifi-tuning", "package": "wifi", "interfaces": ["wifi1"], "pmf": "required", "dtim": 3, "group_rekey": "1h", "multicast_unicast": true}), &mut f).unwrap();
        assert_eq!(p.cli(), [r#"/interface/wifi/set [find name="wifi1"] configuration.multicast-enhance=enabled configuration.dtim-period=3 security.management-protection=required security.group-key-update=1h"#]);
        assert_eq!(p.undo_cli(), [
            r#"/interface/wifi/set [find name="wifi1"] configuration.dtim-period=1 security.management-protection=allowed"#,
            r#"/interface/wifi/unset [find name="wifi1"] value-name=configuration.multicast-enhance"#,
            r#"/interface/wifi/unset [find name="wifi1"] value-name=security.group-key-update"#,
        ]);
        assert!(p.warnings.iter().any(|w| w.contains("802.11w")));
        assert_eq!(p.risk, Risk::High);
        let bad = |v: Value, f: &mut Fake| go(v, f).unwrap_err();
        assert!(bad(json!({"kind": "wifi-tuning", "package": "wifi", "interfaces": ["wifi1"], "min_rate": 6}), &mut f).contains("legacy"));
        assert!(bad(json!({"kind": "wifi-tuning", "package": "wifi", "interfaces": ["wifi1"], "pmf": "maybe"}), &mut f).contains("PMF"));
        assert!(bad(json!({"kind": "wifi-tuning", "package": "wifi", "interfaces": ["wifi1"], "dtim": 0}), &mut f).contains("DTIM"));
        assert!(bad(json!({"kind": "wifi-tuning", "package": "wifi", "interfaces": ["wifi1"]}), &mut f).contains("nothing"));
        for k in ["10s", "2d", "1w", "h", "", "99999999s", "1h;x"] {
            assert!(bad(json!({"kind": "wifi-tuning", "package": "wifi", "interfaces": ["wifi1"], "group_rekey": k}), &mut f).contains("rekey"), "{k}");
        }
    }

    #[test]
    fn tuning_on_legacy_uses_the_security_profile_and_rates() {
        let mut f = legacy();
        f.answers.insert("/interface/wireless/print".into(), Ok(vec![
            row(&[("name", "wlan1"), ("band", "2ghz-b/g/n"), ("security-profile", "home"), ("multicast-helper", "default"), ("rate-set", "default"), ("basic-rates-a/g", "6Mbps"), ("supported-rates-a/g", "6Mbps,9Mbps,12Mbps,18Mbps,24Mbps,36Mbps,48Mbps,54Mbps"), ("basic-rates-b", "1Mbps"), ("supported-rates-b", "1Mbps,2Mbps,5.5Mbps,11Mbps")]),
            row(&[("name", "wlan-guest"), ("security-profile", "home")]),
        ]));
        f.answers.insert("/interface/wireless/security-profiles/print".into(), Ok(vec![row(&[("name", "home"), ("management-protection", "disabled"), ("group-key-update", "5m")])]));
        let p = go(json!({"kind": "wifi-tuning", "interfaces": ["wlan1"], "pmf": "allowed", "group_rekey": "1h", "multicast_unicast": true, "min_rate": 12}), &mut f).unwrap();
        assert_eq!(p.cli(), [
            r#"/interface/wireless/set [find name="wlan1"] rate-set=configured basic-rates-b="" supported-rates-b="" basic-rates-a/g=12Mbps supported-rates-a/g=12Mbps,18Mbps,24Mbps,36Mbps,48Mbps,54Mbps"#,
            r#"/interface/wireless/set [find name="wlan1"] multicast-helper=full"#,
            r#"/interface/wireless/security-profiles/set [find name="home"] management-protection=allowed group-key-update=1h"#,
        ]);
        assert_eq!(p.undo_cli(), [
            r#"/interface/wireless/security-profiles/set [find name="home"] management-protection=disabled group-key-update=5m"#,
            r#"/interface/wireless/set [find name="wlan1"] multicast-helper=default"#,
            r#"/interface/wireless/set [find name="wlan1"] rate-set=default basic-rates-b=1Mbps supported-rates-b=1Mbps,2Mbps,5.5Mbps,11Mbps basic-rates-a/g=6Mbps supported-rates-a/g=6Mbps,9Mbps,12Mbps,18Mbps,24Mbps,36Mbps,48Mbps,54Mbps"#,
        ]);
        // the guest SSID shares the profile: it is named, and the plan is high risk
        assert!(p.warnings.iter().any(|w| w.contains("wlan-guest")));
        assert_eq!(p.risk, Risk::High);
        // back to all rates, from a radio whose b rates are empty: the undo writes the empty lists back
        f.answers.insert("/interface/wireless/print".into(), Ok(vec![row(&[("name", "wlan1"), ("band", "2ghz-g/n"), ("rate-set", "configured"), ("basic-rates-a/g", "12Mbps"), ("supported-rates-a/g", "12Mbps,54Mbps"), ("basic-rates-b", ""), ("supported-rates-b", "")])]));
        let p = go(json!({"kind": "wifi-tuning", "interfaces": ["wlan1"], "min_rate": 1}), &mut f).unwrap();
        assert_eq!(p.cli(), [r#"/interface/wireless/set [find name="wlan1"] rate-set=default basic-rates-b=1Mbps supported-rates-b=1Mbps,2Mbps,5.5Mbps,11Mbps basic-rates-a/g=6Mbps supported-rates-a/g=6Mbps,9Mbps,12Mbps,18Mbps,24Mbps,36Mbps,48Mbps,54Mbps"#]);
        assert_eq!(p.undo_cli(), [r#"/interface/wireless/set [find name="wlan1"] rate-set=configured basic-rates-b="" supported-rates-b="" basic-rates-a/g=12Mbps supported-rates-a/g=12Mbps,54Mbps"#]);
        assert_eq!(p.risk, Risk::Medium);
        f.answers.insert("/interface/wireless/print".into(), Ok(vec![row(&[("name", "wlan1"), ("band", "2ghz-b")])]));
        assert!(go(json!({"kind": "wifi-tuning", "interfaces": ["wlan1"], "min_rate": 6}), &mut f).unwrap_err().contains("802.11b only"));
        assert!(go(json!({"kind": "wifi-tuning", "interfaces": ["wlan1"], "dtim": 2}), &mut f).unwrap_err().contains("new wifi package"));
        assert!(go(json!({"kind": "wifi-tuning", "interfaces": ["wlan1"], "min_rate": 5}), &mut f).unwrap_err().contains("minimum rate"));
    }

    #[test]
    fn tuning_turns_wps_off_on_both_packages_with_exact_undo() {
        let mut f = legacy();
        f.answers.insert("/interface/wireless/print".into(), Ok(vec![row(&[("name", "wlan1"), ("wps-mode", "push-button")])]));
        let p = go(json!({"kind": "wifi-tuning", "interfaces": ["wlan1"], "wps": false}), &mut f).unwrap();
        assert_eq!(p.cli(), [r#"/interface/wireless/set [find name="wlan1"] wps-mode=disabled"#]);
        assert_eq!(p.undo_cli(), [r#"/interface/wireless/set [find name="wlan1"] wps-mode=push-button"#]);
        assert_eq!(p.risk, Risk::Medium);
        let mut f = new_pkg();
        // wifi package: no value read back means it was unset, so the undo unsets it again
        f.answers.insert("/interface/wifi/print".into(), Ok(vec![row(&[("name", "wifi1")])]));
        let p = go(json!({"kind": "wifi-tuning", "package": "wifi", "interfaces": ["wifi1"], "wps": false}), &mut f).unwrap();
        assert_eq!(p.cli(), [r#"/interface/wifi/set [find name="wifi1"] security.wps=disable"#]);
        assert_eq!(p.undo_cli(), [r#"/interface/wifi/unset [find name="wifi1"] value-name=security.wps"#]);
        let on = go(json!({"kind": "wifi-tuning", "package": "wifi", "interfaces": ["wifi1"], "wps": true}), &mut f).unwrap();
        assert!(on.cli()[0].ends_with("security.wps=push-button") && on.warnings.iter().any(|w| w.contains("WPS")));
    }

    #[test]
    fn mlo_needs_wifi7_radios_and_the_network_menu() {
        let v = json!({"kind": "wifi-mlo", "network": "home", "enabled": true});
        let mut f = new_pkg();
        assert!(go(v.clone(), &mut f).unwrap_err().contains("ml-group"));
        f.answers.insert("/interface/wifi/radio/print".into(), Ok(vec![row(&[("ml-group", "02:00:00:AA:BB:10")])]));
        f.answers.insert("/interface/wifi/network/print".into(), Ok(vec![row(&[("name", "home"), ("mlo", "false")])]));
        let p = go(v.clone(), &mut f).unwrap();
        assert_eq!(p.cli(), [r#"/interface/wifi/network/set [find name="home"] mlo=yes"#]);
        assert_eq!(p.undo_cli(), [r#"/interface/wifi/network/set [find name="home"] mlo=no"#]);
        f.answers.insert("/interface/wifi/network/print".into(), Err("no such command prefix".into()));
        assert!(go(v.clone(), &mut f).unwrap_err().contains("/interface/wifi/network"));
        assert!(go(v, &mut legacy()).unwrap_err().contains("new wifi package"));
    }

    #[test]
    fn passpoint_adds_a_tagged_profile_and_undo_detaches_it() {
        let v = json!({"kind": "wifi-passpoint", "interface": "wifi1", "domain": "example.com", "realm_method": "eap-tls", "network_type": "private", "internet": true});
        let mut f = new_pkg();
        f.answers.insert("/interface/wifi/print".into(), Ok(vec![row(&[("name", "wifi1")])]));
        let p = go(v.clone(), &mut f).unwrap();
        assert_eq!(p.cli(), [
            "/interface/wifi/interworking/add name=tik-passpoint-wifi1 hotspot20=yes domain-names=example.com realms=example.com:eap-tls network-type=private internet=yes comment=tik:passpoint:wifi1",
            r#"/interface/wifi/set [find name="wifi1"] interworking=tik-passpoint-wifi1"#,
        ]);
        assert_eq!(p.undo_cli(), [r#"/interface/wifi/unset [find name="wifi1"] value-name=interworking"#, r#"/interface/wifi/interworking/remove [find comment="tik:passpoint:wifi1"]"#]);
        for bad in [json!({"kind": "wifi-passpoint", "interface": "wifi1", "domain": "a b", "realm_method": "eap-tls", "network_type": "private", "internet": true}), json!({"kind": "wifi-passpoint", "interface": "wifi1", "domain": "example.com", "realm_method": "eap-md5", "network_type": "private", "internet": true}), json!({"kind": "wifi-passpoint", "interface": "wifi1", "domain": "example.com", "realm_method": "eap-tls", "network_type": "home", "internet": true})] {
            assert!(go(bad.clone(), &mut f).is_err(), "{bad}");
        }
        assert!(go(v.clone(), &mut legacy()).unwrap_err().contains("new wifi package"));
        assert!(go(v, &mut no_wifi()).unwrap_err().contains("no Wi-Fi"));
        assert!(go(json!({"kind": "remove-wifi-passpoint", "interface": "wifi1"}), &mut f).is_err());
        f.answers.insert("/interface/wifi/interworking/print".into(), Ok(vec![row(&[("name", "tik-passpoint-wifi1"), ("hotspot20", "true"), ("domain-names", "example.com"), ("comment", "tik:passpoint:wifi1")])]));
        f.answers.insert("/interface/wifi/print".into(), Ok(vec![row(&[("interworking", "tik-passpoint-wifi1")])]));
        let p = go(json!({"kind": "remove-wifi-passpoint", "interface": "wifi1"}), &mut f).unwrap();
        assert_eq!(p.undo_cli()[0], "/interface/wifi/interworking/add name=tik-passpoint-wifi1 hotspot20=yes domain-names=example.com comment=tik:passpoint:wifi1");
        assert_eq!(p.undo_cli()[1], r#"/interface/wifi/set [find name="wifi1"] interworking=tik-passpoint-wifi1"#);
    }

    #[test]
    fn owe_is_open_without_a_password_on_the_new_package_only() {
        let mut f = new_pkg();
        f.answers.insert("/interface/wifi/print".into(), Ok(vec![row(&[("name", "wifi1"), ("security.authentication-types", "wpa2-psk,wpa3-psk")])]));
        let p = go(json!({"kind": "wifi-network", "package": "wifi", "interfaces": ["wifi1"], "security": "owe"}), &mut f).unwrap();
        assert_eq!(p.cli(), [r#"/interface/wifi/set [find name="wifi1"] security.authentication-types=owe"#]);
        assert_eq!(p.undo_cli(), [r#"/interface/wifi/set [find name="wifi1"] security.authentication-types=wpa2-psk,wpa3-psk"#]);
        assert!(p.warnings.iter().any(|w| w.contains("Older devices")));
        assert!(p.risk >= Risk::Medium);
        assert!(go(json!({"kind": "wifi-network", "package": "wifi", "interfaces": ["wifi1"], "security": "owe", "passphrase": "correct horse battery"}), &mut f).unwrap_err().contains("no password"));
        assert!(go(json!({"kind": "wifi-network", "interfaces": ["wlan1"], "security": "owe"}), &mut legacy()).unwrap_err().contains("new wifi package"));
        assert!(go(json!({"kind": "wifi-network", "package": "wifi", "interfaces": ["wifi1"], "security": "OWE"}), &mut f).is_err());
    }

    /// A hAP ax with a free (disabled) second radio, a WAN list and a main default route at distance 1.
    fn wan_router() -> Fake {
        let mut f = new_pkg();
        f.answers.insert("/interface/wifi/print".into(), Ok(vec![row(&[("name", "wifi2"), ("disabled", "true"), ("configuration.mode", "ap"), ("configuration.ssid", "Old AP"), ("comment", "spare")])]));
        f.answers.insert("/interface/list/print".into(), Ok(vec![row(&[("name", "WAN")])]));
        f.answers.insert("/ip/route/print".into(), Ok(vec![row(&[("distance", "1"), ("routing-table", "main")]), row(&[("distance", "1"), ("routing-table", "other"), ("disabled", "false")])]));
        f
    }

    /// Fake that answers `/interface/wifi/print` per query word, so the tag lookup and the radio lookup differ.
    struct WanFake {
        inner: Fake,
        radio: Vec<crate::ros::conn::Row>,
        slaves: Vec<crate::ros::conn::Row>,
        tagged: Vec<crate::ros::conn::Row>,
    }
    impl Router for WanFake {
        fn run(&mut self, cmd: &Cmd) -> Result<Vec<crate::ros::conn::Row>, String> {
            let w = cmd.words()?.to_vec();
            if w[0] == "/interface/wifi/print" && w.len() > 2 {
                self.inner.seen.push(w.clone());
                return Ok(if w[2].starts_with("?comment=") { self.tagged.clone() } else if w[2].starts_with("?master-interface=") { self.slaves.clone() } else { self.radio.clone() });
            }
            self.inner.run(cmd)
        }
    }
    fn wan(radio: &[(&str, &str)]) -> WanFake {
        WanFake { inner: wan_router(), radio: vec![row(radio)], slaves: vec![], tagged: vec![] }
    }

    #[test]
    fn wifi_wan_plan_tags_everything_and_never_shows_the_password() {
        let v = json!({"kind": "wifi-wan", "radio": "wifi2", "ssid": "Neighbour", "passphrase": "uplink secret 1"});
        let mut f = wan(&[("name", "wifi2"), ("disabled", "true"), ("configuration.mode", "ap"), ("configuration.ssid", "Old AP"), ("comment", "spare")]);
        let p = compile_value(&v, &mut f).unwrap();
        assert_eq!(p.risk, Risk::High);
        assert_eq!(p.cli(), [
            r#"/interface/wifi/set [find name="wifi2"] configuration.mode=station configuration.ssid=Neighbour security.authentication-types=wpa2-psk,wpa3-psk security.passphrase="********" disabled=no comment=tik:wifiwan"#,
            "/ip/dhcp-client/add interface=wifi2 add-default-route=yes default-route-distance=20 use-peer-dns=no use-peer-ntp=no comment=tik:wifiwan",
            "/interface/list/member/add list=WAN interface=wifi2 comment=tik:wifiwan",
        ]);
        assert_eq!(p.undo_cli(), [
            r#"/interface/list/member/remove [find comment="tik:wifiwan"]"#,
            r#"/ip/dhcp-client/remove [find comment="tik:wifiwan"]"#,
            r#"/interface/wifi/set [find name="wifi2"] configuration.mode=ap configuration.ssid="Old AP" disabled=yes comment=spare"#,
            r#"/interface/wifi/unset [find name="wifi2"] value-name=security.authentication-types"#,
            r#"/interface/wifi/unset [find name="wifi2"] value-name=security.passphrase"#,
        ]);
        let script = revert_script("w", &p).unwrap();
        assert!(!script.contains("uplink secret") && p.cli().iter().all(|c| !c.contains("uplink secret")));
        assert!(f.inner.seen.iter().flatten().all(|w| !w.contains("passphrase")), "the old password is never read");
        assert!(p.ops[0].args.iter().any(|(_, v)| v == "uplink secret 1"));
        assert!(p.warnings[0].contains("High risk") && p.warnings.iter().any(|w| w.contains("distance 20")));
        assert!(p.warnings.iter().any(|w| w.contains("same range as one of your own networks")));

        // the distance must be above the main route's
        let mut f = wan(&[("name", "wifi2"), ("disabled", "true")]);
        f.inner.answers.insert("/ip/route/print".into(), Ok(vec![row(&[("distance", "30")])]));
        assert!(compile_value(&v, &mut f).unwrap_err().contains("higher than the main internet route's (30)"));
        let mut f = wan(&[("name", "wifi2"), ("disabled", "true")]);
        assert!(compile_value(&json!({"kind": "wifi-wan", "radio": "wifi2", "ssid": "N", "passphrase": "uplink secret 1", "distance": 1}), &mut f).is_err());
        // no other default route: allowed, and said so
        let mut f = wan(&[("name", "wifi2"), ("disabled", "true")]);
        f.inner.answers.insert("/ip/route/print".into(), Ok(vec![]));
        assert!(compile_value(&v, &mut f).unwrap().warnings.iter().any(|w| w.contains("only way to the internet")));
    }

    #[test]
    fn wifi_wan_refuses_a_radio_that_serves_wifi_or_is_not_free() {
        let v = json!({"kind": "wifi-wan", "radio": "wifi2", "ssid": "Neighbour", "passphrase": "uplink secret 1"});
        let refuse = |f: &mut WanFake, why: &str| assert!(compile_value(&v, f).unwrap_err().contains(why), "{why}");
        refuse(&mut wan(&[("name", "wifi2"), ("disabled", "false")]), "serves Wi-Fi now");
        let mut f = wan(&[("name", "wifi2"), ("disabled", "true")]);
        f.slaves = vec![row(&[("name", "guest"), ("disabled", "false")])];
        refuse(&mut f, "serves Wi-Fi now");
        refuse(&mut wan(&[("name", "wifi2"), ("disabled", "true"), ("master-interface", "wifi1")]), "virtual interface");
        let mut f = wan(&[("name", "wifi2"), ("disabled", "true")]);
        f.radio = vec![];
        refuse(&mut f, "no Wi-Fi interface wifi2");
        let mut f = wan(&[("name", "wifi2"), ("disabled", "true")]);
        f.tagged = vec![row(&[("name", "wifi3")])];
        refuse(&mut f, "already exists");
        let mut f = wan(&[("name", "wifi2"), ("disabled", "true")]);
        f.inner.answers.insert("/interface/bridge/port/print".into(), Ok(vec![row(&[("bridge", "bridge")])]));
        refuse(&mut f, "bridge port");
        let mut f = wan(&[("name", "wifi2"), ("disabled", "true")]);
        f.inner.answers.insert("/ip/dhcp-client/print".into(), Ok(vec![row(&[("interface", "wifi2")])]));
        refuse(&mut f, "already has a DHCP client");
        let mut f = wan(&[("name", "wifi2"), ("disabled", "true")]);
        f.inner.answers.insert("/interface/list/print".into(), Ok(vec![]));
        refuse(&mut f, "no WAN interface list");
        assert!(go(v.clone(), &mut legacy()).unwrap_err().contains("new wifi package"));
        assert!(go(v, &mut no_wifi()).unwrap_err().contains("no Wi-Fi"));
        for bad in [
            json!({"kind": "wifi-wan", "radio": "wifi2\"]", "ssid": "N", "passphrase": "uplink secret 1"}),
            json!({"kind": "wifi-wan", "radio": "wifi2", "ssid": "", "passphrase": "uplink secret 1"}),
            json!({"kind": "wifi-wan", "radio": "wifi2", "ssid": "N", "passphrase": "short"}),
            json!({"kind": "wifi-wan", "radio": "wifi2", "ssid": "N", "passphrase": "uplink secret 1", "distance": 0}),
            json!({"kind": "wifi-wan", "radio": "wifi2", "ssid": "N", "passphrase": "uplink secret 1", "takeover": true}),
        ] {
            assert!(go(bad.clone(), &mut new_pkg()).is_err(), "{bad}");
        }
    }

    #[test]
    fn remove_wifi_wan_is_one_shot_and_only_ours() {
        let mut f = Fake::default();
        assert!(go(json!({"kind": "remove-wifi-wan"}), &mut f).unwrap_err().contains("only a Wi-Fi uplink set up by tikontrol"));
        f.answers.insert("/interface/wifi/print".into(), Ok(vec![row(&[("name", "wifi2")])]));
        let p = go(json!({"kind": "remove-wifi-wan"}), &mut f).unwrap();
        assert!(!p.revertible && p.undo.is_empty());
        assert_eq!(p.cli(), [
            r#"/interface/list/member/remove [find comment="tik:wifiwan"]"#,
            r#"/ip/dhcp-client/remove [find comment="tik:wifiwan"]"#,
            r#"/interface/wifi/set [find name="wifi2"] disabled=yes configuration.mode=ap comment="""#,
            r#"/interface/wifi/unset [find name="wifi2"] value-name=configuration.ssid"#,
            r#"/interface/wifi/unset [find name="wifi2"] value-name=security.passphrase"#,
        ]);
    }

    #[test]
    fn night_optimise_is_a_fixed_script_with_undo() {
        let p = go(json!({"kind": "wifi-night-optimise", "time": "3:30"}), &mut new_pkg()).unwrap();
        assert_eq!(p.risk, Risk::Medium);
        assert_eq!(p.ops[1].args[0], ("name", "tik-chanopt".to_string()));
        assert_eq!(p.ops[1].args[1], ("start-time", "03:30:00".to_string()));
        assert_eq!(p.ops[1].args[2], ("interval", "1d".to_string()));
        assert_eq!(p.ops[1].args[4], ("on-event", CHANOPT_SCRIPT.to_string()));
        assert!(p.cli()[1].ends_with("comment=tik:chanopt"));
        assert!(CHANOPT_SCRIPT.contains("/interface/wifi/disable $i") && CHANOPT_SCRIPT.contains("!master-interface"));
        assert!(CHANOPT_SCRIPT.contains(r#"!($m ~ "^station")"#) && CHANOPT_SCRIPT.contains(&format!(r#"[:pick $c 0 {}] != "{WAN_TAG}""#, WAN_TAG.len())), "the uplink is never restarted");
        assert_eq!(p.undo_cli(), [r#"/system/scheduler/remove [find comment="tik:chanopt"]"#]);
        assert!(p.warnings[0].contains("03:30"));
        for bad in [json!({"kind": "wifi-night-optimise", "time": "24:00"}), json!({"kind": "wifi-night-optimise", "time": "3:30; /system/reboot"}), json!({"kind": "wifi-night-optimise", "time": "03:30", "script": "x"})] {
            assert!(go(bad.clone(), &mut new_pkg()).is_err(), "{bad}");
        }
        assert!(go(json!({"kind": "wifi-night-optimise", "time": "03:30"}), &mut legacy()).unwrap_err().contains("new wifi package"));
        assert!(go(json!({"kind": "remove-wifi-night-optimise"}), &mut Fake::default()).unwrap_err().contains("not set up"));
        let mut f = Fake::default();
        f.answers.insert("/system/scheduler/print".into(), Ok(vec![row(&[("name", "tik-chanopt"), ("start-time", "03:30:00"), ("interval", "1d"), ("policy", "read,write,test"), ("on-event", CHANOPT_SCRIPT), ("comment", "tik:chanopt")])]));
        let p = go(json!({"kind": "remove-wifi-night-optimise"}), &mut f).unwrap();
        assert_eq!(p.cli(), [r#"/system/scheduler/remove [find comment="tik:chanopt"]"#]);
        assert!(p.undo_cli()[0].starts_with("/system/scheduler/add name=tik-chanopt start-time=03:30:00 interval=1d"));
    }

    #[test]
    fn other_kinds_are_not_ours() {
        assert!(compile(&json!({"kind": "block-client", "mac": "AA:BB:CC:DD:EE:FF"}), &mut Fake::default()).is_none());
    }

    #[test]
    fn ssid_hide_isolation_restore_previous_values() {
        let mut f = Fake::default();
        f.answers.insert("/interface/wireless/print".into(), Ok(vec![row(&[("ssid", "Old"), ("hide-ssid", "false"), ("default-forwarding", "true")])]));
        let p = go(json!({"kind": "wifi-network", "interfaces": ["wlan1"], "ssid": "New net", "hidden": true, "isolated": true}), &mut f).unwrap();
        assert_eq!(p.cli(), [r#"/interface/wireless/set [find name="wlan1"] ssid="New net" hide-ssid=yes default-forwarding=no"#]);
        assert_eq!(p.undo_cli(), [r#"/interface/wireless/set [find name="wlan1"] ssid=Old hide-ssid=no default-forwarding=yes"#]);
        assert_eq!(p.risk, Risk::Medium);
    }

    #[test]
    fn new_package_uses_dotted_keys_and_unsets_missing_values() {
        let mut f = Fake::default();
        f.answers.insert("/interface/wifi/print".into(), Ok(vec![row(&[("channel.band", "5ghz-ax")])]));
        let p = go(json!({"kind": "wifi-radio", "package": "wifi", "interface": "wifi1", "band": "5ghz-ac", "frequency": "5180", "tx_power": "default"}), &mut f).unwrap();
        assert_eq!(p.cli(), [r#"/interface/wifi/set [find name="wifi1"] channel.band=5ghz-ac channel.frequency=5180"#, r#"/interface/wifi/unset [find name="wifi1"] value-name=configuration.tx-power"#]);
        assert!(p.undo_cli().contains(&r#"/interface/wifi/set [find name="wifi1"] channel.band=5ghz-ax"#.to_string()));
        assert!(p.undo_cli().contains(&r#"/interface/wifi/unset [find name="wifi1"] value-name=channel.frequency"#.to_string()));
    }

    #[test]
    fn passphrase_is_never_shown_or_restored() {
        let mut f = Fake::default();
        f.answers.insert("/interface/wireless/print".into(), Ok(vec![row(&[("name", "wlan1"), ("security-profile", "default")]), row(&[("name", "wlan2"), ("security-profile", "default")])]));
        f.answers.insert("/interface/wireless/security-profiles/print".into(), Ok(vec![row(&[("mode", "dynamic-keys"), ("authentication-types", "wpa2-psk")])]));
        let p = go(json!({"kind": "wifi-network", "interfaces": ["wlan1", "wlan2"], "security": "wpa2-wpa3", "passphrase": "correct horse battery"}), &mut f).unwrap();
        assert!(!p.warnings.iter().any(|w| w.contains("is shared")), "only the requested interfaces use it");
        assert_eq!(p.risk, Risk::High);
        assert!(p.warnings[0].contains("can't be restored"));
        assert!(p.revertible);
        // read only non-secret fields
        assert!(f.seen.iter().all(|w| !w.iter().any(|x| x.contains("pre-shared-key"))));
        let s = revert_script("t1", &p).unwrap();
        assert!(!s.contains("correct horse") && !s.contains("pre-shared-key"), "{s}");
        assert!(p.cli().iter().all(|c| !c.contains("correct horse")));
        assert!(s.contains("authentication-types=wpa2-psk"));
        // the op itself still carries the real value for the router
        assert!(p.ops.iter().any(|o| o.args.iter().any(|(_, v)| v == "correct horse battery")));
        // one shared profile is set once
        assert_eq!(p.ops.iter().filter(|o| o.path.ends_with("security-profiles")).count(), 1);
    }

    #[test]
    fn legacy_security_change_names_other_interfaces_on_a_shared_profile() {
        let mut f = Fake::default();
        f.answers.insert("/interface/wireless/print".into(), Ok(vec![row(&[("name", "wlan1"), ("security-profile", "home")]), row(&[("name", "wlan2"), ("security-profile", "home")]), row(&[("name", "wlan3"), ("security-profile", "home")]), row(&[("name", "wlan4"), ("security-profile", "other")])]));
        f.answers.insert("/interface/wireless/security-profiles/print".into(), Ok(vec![row(&[("mode", "dynamic-keys"), ("authentication-types", "wpa-psk,wpa2-psk")])]));
        let p = go(json!({"kind": "wifi-network", "interfaces": ["wlan1"], "security": "wpa2"}), &mut f).unwrap();
        assert_eq!(p.risk, Risk::High);
        let w: Vec<&String> = p.warnings.iter().filter(|w| w.contains("is shared")).collect();
        assert_eq!(w.len(), 1, "{:?}", p.warnings);
        assert!(w[0].contains("\"home\"") && w[0].contains("wlan2, wlan3") && !w[0].contains("wlan4"));
        assert!(go(json!({"kind": "wifi-network", "interfaces": ["wlan9"], "security": "wpa2"}), &mut f).unwrap_err().contains("no Wi-Fi interface wlan9"));
    }

    #[test]
    fn guest_adds_tagged_objects_and_removes_them_on_undo() {
        let p = go(json!({"kind": "wifi-guest", "master": "wlan2", "ssid": "Guests!", "passphrase": "guestpass1"}), &mut Fake::default()).unwrap();
        assert!(p.cli()[1].contains("master-interface=wlan2") && p.cli()[1].contains("default-forwarding=no"));
        assert!(p.cli()[0].contains(r#"wpa2-pre-shared-key="********""#));
        assert_eq!(p.undo_cli(), [r#"/interface/wireless/remove [find comment="tik:guest:guests:wlan2"]"#, r#"/interface/wireless/security-profiles/remove [find comment="tik:guest:guests:wlan2"]"#]);
        assert!(!revert_script("g", &p).unwrap().contains("guestpass1"));
        let w = go(json!({"kind": "wifi-guest", "package": "wifi", "master": "wifi1", "ssid": "G", "passphrase": "guestpass1"}), &mut Fake::default()).unwrap();
        assert!(w.cli()[0].contains("datapath.client-isolation=yes") && w.cli()[0].contains(r#"security.passphrase="********""#));
    }

    #[test]
    fn iot_wifi_joins_the_vlan_through_datapath_or_a_bridge_port() {
        let mut f = Fake::default();
        f.answers.insert("/interface/bridge/port/print".into(), Ok(vec![row(&[("interface", "wifi1"), ("bridge", "bridge")]), row(&[("interface", "wlan2"), ("bridge", "br2")])]));
        f.answers.insert("/interface/wifi/print".into(), Ok(vec![row(&[("name", "wifi1")]), row(&[("name", "wifi2"), ("datapath.bridge", "br2")])]));
        // wifi package: datapath.bridge + datapath.vlan-id on the virtual AP (the master's bridge from its datapath), no static port
        let v = json!({"kind": "wifi-guest", "package": "wifi", "master": "wifi2", "ssid": "Things", "passphrase": "iotpass123", "vlan": 30, "isolated": false, "wpa2_only": true});
        let p = go(v, &mut f).unwrap();
        let cli = p.cli();
        assert_eq!(cli.len(), 1, "{cli:?}");
        assert!(cli[0].contains("security.authentication-types=wpa2-psk ") && cli[0].contains("datapath.client-isolation=no datapath.bridge=br2 datapath.vlan-id=30"), "{cli:?}");
        assert_eq!(p.undo_cli(), [r#"/interface/wifi/remove [find comment="tik:guest:things:wifi2"]"#]);
        assert!(p.title.contains("VLAN 30") && p.warnings[0].contains("VLAN 30"));
        // legacy wireless: a static bridge port with that PVID, removed first on undo
        let p = go(json!({"kind": "wifi-guest", "master": "wlan2", "ssid": "Things", "passphrase": "iotpass123", "vlan": 30}), &mut f).unwrap();
        assert_eq!(p.cli()[2], "/interface/bridge/port/add bridge=br2 interface=tik-guest-things-wlan2 pvid=30 comment=tik:guest:things:wlan2");
        assert_eq!(p.undo_cli()[0], r#"/interface/bridge/port/remove [find comment="tik:guest:things:wlan2"]"#);
        // the master must be in a bridge; VLAN 2-4094; WPA2-only is a wifi-package switch
        assert!(go(json!({"kind": "wifi-guest", "package": "wifi", "master": "wifi3", "ssid": "T", "passphrase": "iotpass123", "vlan": 30}), &mut f).unwrap_err().contains("not in a bridge"));
        for bad in [json!({"kind": "wifi-guest", "package": "wifi", "master": "wifi2", "ssid": "T", "passphrase": "iotpass123", "vlan": 5000}), json!({"kind": "wifi-guest", "package": "wifi", "master": "wifi2", "ssid": "T", "passphrase": "iotpass123", "vlan": 1}), json!({"kind": "wifi-guest", "master": "wlan2", "ssid": "T", "passphrase": "iotpass123", "wpa2_only": true})] {
            assert!(go(bad.clone(), &mut f).is_err(), "{bad}");
        }
        // removing: the bridge port first, only when it is ours; someone else's guest network is refused
        f.answers.insert("/interface/bridge/port/print".into(), Ok(vec![row(&[("comment", "tik:guest:things:wlan2")]), row(&[("comment", "other")])]));
        f.answers.insert("/interface/wireless/print".into(), Ok(vec![row(&[("name", "tik-guest-things-wlan2"), ("comment", "tik:guest:things:wlan2")])]));
        let rm = go(json!({"kind": "remove-wifi-guest", "master": "wlan2", "ssid": "Things"}), &mut f).unwrap();
        assert_eq!(rm.cli()[..2], [r#"/interface/bridge/port/remove [find comment="tik:guest:things:wlan2"]"#, r#"/interface/wireless/remove [find comment="tik:guest:things:wlan2"]"#]);
        assert!(go(json!({"kind": "remove-wifi-guest", "master": "wlan2", "ssid": "Else"}), &mut f).unwrap_err().contains("only guest networks"));
    }

    #[test]
    fn access_list_and_schedule() {
        let mut f = Fake::default();
        f.answers.insert("/interface/wireless/access-list/print".into(), Ok(vec![row(&[(".id", "*1")])]));
        let p = go(json!({"kind": "wifi-access-list", "mac": "aa:bb:cc:dd:ee:01", "allow": false}), &mut f).unwrap();
        assert!(p.cli()[1].contains("authentication=no") && p.cli()[1].ends_with("place-before=*1"));
        // no such interface (a CHR has none): refused, the jobs would fail every night
        assert!(go(json!({"kind": "wifi-schedule", "interface": "wlan1", "on": "7:00", "off": "23:30"}), &mut Fake::default()).unwrap_err().contains("no Wi-Fi interface wlan1"));
        let mut f = Fake::default();
        f.answers.insert("/interface/wireless/print".into(), Ok(vec![row(&[("name", "wlan1")])]));
        let p = go(json!({"kind": "wifi-schedule", "interface": "wlan1", "on": "7:00", "off": "23:30"}), &mut f).unwrap();
        assert_eq!(p.cli()[1], r#"/system/scheduler/add name=tik-wifi-off-wlan1 start-time=23:30:00 interval=1d policy=read,write,test on-event="/interface/wireless/disable [find name=\"wlan1\"]" comment=tik:wifisched:wlan1"#);
        assert_eq!(p.undo_cli(), [r#"/system/scheduler/remove [find comment="tik:wifisched:wlan1"]"#]);
        assert!(go(json!({"kind": "remove-wifi-schedule", "interface": "wlan1"}), &mut Fake::default()).is_err());
    }

    #[test]
    fn signal_range_adds_accept_then_reject_and_undo_removes_them() {
        let p = go(json!({"kind": "wifi-signal-range", "interface": "wlan2", "min": -72}), &mut Fake::default()).unwrap();
        assert_eq!(p.cli()[1], "/interface/wireless/access-list/add interface=wlan2 signal-range=-72..120 authentication=yes forwarding=yes comment=tik:sigrange:wlan2");
        assert_eq!(p.cli()[2], "/interface/wireless/access-list/add interface=wlan2 authentication=no forwarding=no comment=tik:sigrange:wlan2");
        assert_eq!(p.undo_cli(), [r#"/interface/wireless/access-list/remove [find comment="tik:sigrange:wlan2"]"#]);
        assert!(go(json!({"kind": "wifi-signal-range", "interface": "wlan2", "min": -20}), &mut Fake::default()).is_err());
        let mut f = Fake::default();
        f.answers.insert("/interface/wireless/print".into(), Ok(vec![row(&[("frequency", "5640")])]));
        assert!(go(json!({"kind": "wifi-radio", "interface": "wlan2", "frequency": "5180"}), &mut f).unwrap().warnings.iter().any(|w| w.contains("200 mW")));
    }

    #[test]
    fn signal_range_works_on_any_band_and_package_and_restores_the_old_limit() {
        // new package, a 2.4 GHz interface that already has a limit: replaced, and the undo puts the old one back
        let mut f = Fake::default();
        f.answers.insert("/interface/wifi/access-list/print".into(), Ok(vec![row(&[("interface", "wifi2"), ("signal-range", "-80..120"), ("action", "accept"), ("comment", "tik:sigrange:wifi2")])]));
        let p = go(json!({"kind": "wifi-signal-range", "package": "wifi", "interface": "wifi2", "min": -90}), &mut f).unwrap();
        assert_eq!(
            p.cli(),
            [
                r#"/interface/wifi/access-list/remove [find comment="tik:sigrange:wifi2"]"#,
                "/interface/wifi/access-list/add interface=wifi2 signal-range=-90..120 action=accept comment=tik:sigrange:wifi2",
                "/interface/wifi/access-list/add interface=wifi2 action=reject comment=tik:sigrange:wifi2",
            ]
        );
        assert_eq!(p.undo_cli(), [r#"/interface/wifi/access-list/remove [find comment="tik:sigrange:wifi2"]"#, "/interface/wifi/access-list/add interface=wifi2 signal-range=-80..120 action=accept comment=tik:sigrange:wifi2"]);
        // the warnings don't assume 5 GHz
        assert!(p.warnings.iter().all(|w| !w.contains("5 GHz") && !w.contains("must use another band")), "{:?}", p.warnings);
        assert!(go(json!({"kind": "wifi-signal-range", "package": "wifi", "interface": "wifi2", "min": -50}), &mut Fake::default()).is_ok());
        for bad in [json!({"kind": "wifi-signal-range", "interface": "wlan1", "min": -91}), json!({"kind": "wifi-signal-range", "interface": "wlan1", "min": -49}), json!({"kind": "wifi-signal-range", "interface": "wlan1\"]", "min": -70})] {
            assert!(go(bad.clone(), &mut Fake::default()).is_err(), "{bad}");
        }
        // remove: only ours, and the undo re-adds it exactly
        assert!(go(json!({"kind": "remove-wifi-signal-range", "package": "wifi", "interface": "wifi2"}), &mut Fake::default()).unwrap_err().contains("created by tikontrol"));
        let p = go(json!({"kind": "remove-wifi-signal-range", "package": "wifi", "interface": "wifi2"}), &mut f).unwrap();
        assert_eq!(p.cli(), [r#"/interface/wifi/access-list/remove [find comment="tik:sigrange:wifi2"]"#]);
        assert_eq!(p.undo_cli(), ["/interface/wifi/access-list/add interface=wifi2 signal-range=-80..120 action=accept comment=tik:sigrange:wifi2"]);
    }

    #[test]
    fn bands_vlan_and_limit_compile_with_undo() {
        let mut f = Fake::default();
        f.answers.insert("/interface/wireless/print".into(), Ok(vec![row(&[("default-ap-tx-limit", "0"), ("default-client-tx-limit", "0"), ("disabled", "false")])]));
        f.answers.insert("/interface/bridge/port/print".into(), Ok(vec![row(&[("pvid", "1")])]));
        let p = go(json!({"kind": "wifi-network", "interfaces": ["wlan2"], "off": ["wlan1"], "vlan": 30, "limit_down": "50M", "limit_up": "10M"}), &mut f).unwrap();
        assert_eq!(p.cli(), [
            r#"/interface/wireless/set [find name="wlan2"] default-ap-tx-limit=50000000 default-client-tx-limit=10000000"#,
            r#"/interface/bridge/port/set [find interface="wlan2"] pvid=30"#,
            r#"/interface/wireless/set [find name="wlan1"] disabled=yes"#,
        ]);
        assert_eq!(p.undo_cli(), [
            r#"/interface/wireless/set [find name="wlan1"] disabled=no"#,
            r#"/interface/bridge/port/set [find interface="wlan2"] pvid=1"#,
            r#"/interface/wireless/set [find name="wlan2"] default-ap-tx-limit=0 default-client-tx-limit=0"#,
        ]);
        for b in [
            json!({"kind": "wifi-network", "interfaces": ["wlan2"], "off": ["wlan2"]}),
            json!({"kind": "wifi-network", "interfaces": ["wlan2"], "vlan": 5000}),
            json!({"kind": "wifi-network", "interfaces": ["wlan2"], "limit_down": "50M; /system/reboot"}),
            json!({"kind": "wifi-network", "package": "wifi", "interfaces": ["wifi1"], "limit_down": "50M"}),
            json!({"kind": "wifi-network", "interfaces": ["wlan2"], "off": ["wlan1\"]"]}),
        ] {
            assert!(go(b.clone(), &mut f).is_err(), "{b}");
        }
    }

    #[test]
    fn bad_input_is_rejected() {
        let bad = [
            json!({"kind": "wifi-network", "interfaces": ["wlan1"]}),
            json!({"kind": "wifi-network", "interfaces": ["wlan1\"; /system/reboot"], "hidden": true}),
            json!({"kind": "wifi-network", "interfaces": ["wlan1"], "ssid": "x".repeat(33)}),
            json!({"kind": "wifi-network", "interfaces": ["wlan1"], "passphrase": "short"}),
            json!({"kind": "wifi-network", "interfaces": ["wlan1"], "security": "wep"}),
            json!({"kind": "wifi-network", "interfaces": ["wlan1"], "hidden": true, "extra": 1}),
            json!({"kind": "wifi-radio", "interface": "wlan1", "band": "9ghz"}),
            json!({"kind": "wifi-radio", "interface": "wlan1", "frequency": "100"}),
            json!({"kind": "wifi-radio", "interface": "wlan1", "tx_power": "99"}),
            json!({"kind": "wifi-radio", "package": "other", "interface": "wlan1", "band": "2ghz-n"}),
            json!({"kind": "wifi-guest", "master": "wlan1", "ssid": "G", "passphrase": "pässwörd123"}),
            json!({"kind": "wifi-access-list", "mac": "nope", "allow": true}),
            json!({"kind": "wifi-schedule", "interface": "wlan1", "on": "25:00", "off": "01:00"}),
        ];
        let mut f = Fake::default();
        f.answers.insert("/interface/wireless/print".into(), Ok(vec![row(&[("ssid", "x")])]));
        for b in bad {
            assert!(go(b.clone(), &mut f).is_err(), "{b}");
        }
        assert!(go(json!({"kind": "remove-wifi-guest", "master": "wlan1", "ssid": "G"}), &mut Fake::default()).is_err());
    }
}
