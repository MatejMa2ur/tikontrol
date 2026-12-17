//! Wi-Fi watching: the radio Time Machine and the rogue AP check.
//!
//! - Time Machine: every snapshot's radio monitor (`radios` on legacy wireless, `radiosNew` on the wifi package) is
//!   reduced to channel, width, tx power, noise floor and client count per radio, one point per 10 minutes, at most
//!   7 days and 16 radios (kept in `history.json` with the rest of live.rs's history, pruned with it).
//! - Rogue AP: an access point we don't know that broadcasts one of our SSIDs, or one that uses one of our radios'
//!   addresses (BSSID) with another SSID or on another channel. Data comes from scans only, and a scan can disturb
//!   clients, so tikontrol never scans unless the admin turns the periodic background scan on (per router, read-write
//!   mode with a stored writer, like the Wi-Fi scan tool) or runs a scan by hand on the Radios page; both feed the
//!   check. Scanned SSIDs and names come from other devices: plain text only, cleaned before they reach an alert.

use crate::alerts::clean;
use crate::app::{lock, now, App, As};
use crate::auth::Session;
use crate::http::{Req, Resp};
use crate::intents::wifi::Pkg;
use crate::ros::cmd::Cmd;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

// ---------- Time Machine ----------

/// One radio at one time. `None` where the router didn't report the value.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct RadioPoint {
    pub t: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freq: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub noise: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clients: Option<u32>,
}

/// One point per radio per 10 minutes, 7 days of them, for at most 16 radios.
pub const RADIO_STEP: u64 = 600;
pub const RADIO_POINTS: usize = 7 * 24 * 6;
pub const MAX_RADIOS: usize = 16;

fn num(v: &Value) -> Option<f64> {
    v.as_f64().or_else(|| v.as_str().and_then(|s| s.trim().trim_end_matches("dBm").parse().ok())).filter(|x: &f64| x.is_finite())
}

/// A monitor's `channel`, like `5180/20-Ceee/ac(17dBm)` (legacy) or `5180/ax/eCee` (wifi package): frequency in MHz,
/// width in MHz from the extension-channel pattern (one letter per 20 MHz), tx power when the text carries it.
pub fn parse_channel(s: &str) -> (Option<u32>, Option<u32>, Option<f64>) {
    let parts: Vec<&str> = s.split('/').collect();
    let freq = parts.first().and_then(|p| p.trim().parse::<u32>().ok()).filter(|f| (2000..=7200).contains(f));
    let ext = parts.iter().filter_map(|p| {
        let p = p.split('(').next().unwrap_or(p);
        let p = p.rsplit('-').next().unwrap_or(p);
        (!p.is_empty() && p.chars().all(|c| c == 'C' || c == 'e') && p.contains('C')).then_some(p.len() as u32)
    }).next();
    let width = ext.map(|n| n * 20).or_else(|| (freq.is_some() && parts.get(1) == Some(&"20")).then_some(20));
    let tx = s.split_once('(').and_then(|(_, r)| r.split_once("dBm")).and_then(|(n, _)| n.parse::<f64>().ok());
    (freq, width, tx)
}

/// Each physical radio's values in this snapshot (virtual APs share their master's radio and are left out).
/// Monitor rows come in the print order of `wifi` / `wifiNew` (src/server/src/ros/queries.rs).
pub fn radios_of(d: &Value) -> Vec<(String, RadioPoint)> {
    let mut out = vec![];
    for (list, mon, clients) in [("wifi", "radios", "registered-clients"), ("wifiNew", "radiosNew", "registered-peers")] {
        let (Some(w), Some(m)) = (d[list].as_array(), d[mon].as_array()) else { continue };
        for (i, r) in w.iter().enumerate() {
            let Some(name) = r["name"].as_str() else { continue };
            if r["master-interface"].as_str().is_some_and(|m| !m.is_empty()) {
                continue;
            }
            let Some(m) = m.get(i) else { continue };
            let (freq, width, tx) = parse_channel(m["channel"].as_str().unwrap_or_default());
            let p = RadioPoint { t: 0, freq, width, tx: tx.or_else(|| num(&m["tx-power"])), noise: num(&m["noise-floor"]), clients: num(&m[clients]).map(|c| c.max(0.0) as u32) };
            out.push((name.chars().take(64).collect(), p));
        }
    }
    out
}

/// Adds the radios' values at `t`: one point per radio per 10-minute slot (the first sample of a slot wins).
pub fn record(store: &mut BTreeMap<String, VecDeque<RadioPoint>>, t: u64, radios: Vec<(String, RadioPoint)>) {
    for (name, mut p) in radios {
        if !store.contains_key(&name) && store.len() >= MAX_RADIOS {
            continue;
        }
        let q = store.entry(name).or_default();
        if q.back().is_some_and(|l| l.t / RADIO_STEP >= t / RADIO_STEP) {
            continue;
        }
        p.t = t;
        q.push_back(p);
        while q.len() > RADIO_POINTS {
            q.pop_front();
        }
    }
}

/// Data retention: drops points older than `cutoff`, and radios left without any.
pub fn prune(store: &mut BTreeMap<String, VecDeque<RadioPoint>>, cutoff: u64) {
    store.retain(|_, q| {
        q.retain(|p| p.t >= cutoff);
        !q.is_empty()
    });
}

// ---------- rogue AP ----------

/// Per-router setting (the key is the site id, "" for the main router).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct RogueCfg {
    /// periodic background scan on
    pub enabled: bool,
    /// the radio that scans
    pub interface: String,
    pub every_min: u32,
    /// BSSIDs of our own other access points (not managed by this router), never reported
    pub trusted: Vec<String>,
}

impl Default for RogueCfg {
    fn default() -> RogueCfg {
        RogueCfg { enabled: false, interface: String::new(), every_min: 60, trusted: vec![] }
    }
}

pub const MAX_TRUSTED: usize = 32;
/// A scan's results count for a day; after that the rule is not evaluated (its alerts stay as they are).
pub const SCAN_TTL: u64 = 86400;

#[derive(Clone, Debug, Default)]
struct Scan {
    t: u64,
    interface: String,
    rows: Vec<Value>,
    error: Option<String>,
}

static SCANS: Mutex<BTreeMap<String, Scan>> = Mutex::new(BTreeMap::new());

/// Keeps the newest scan of router `site` (rows as the Wi-Fi scan tool returns them), or why it failed.
pub fn remember(site: &str, interface: &str, rows: &Value, error: Option<String>) {
    let mut g = lock(&SCANS);
    let old = g.get(site).cloned().unwrap_or_default();
    let rows = match (&error, rows.as_array()) {
        // a failed scan keeps the last good rows: they still count until they are a day old
        (Some(_), _) => old.rows.clone(),
        (None, Some(a)) => a.iter().take(200).cloned().collect(),
        (None, None) => vec![],
    };
    let t = if error.is_some() && !old.rows.is_empty() { old.t } else { now() };
    g.insert(site.to_string(), Scan { t, interface: interface.chars().take(64).collect(), rows, error: error.map(|e| clean(&e, 200)) });
    // the time of the attempt, so a failing scan waits for its interval too
    LAST_TRY.lock().unwrap_or_else(|e| e.into_inner()).insert(site.to_string(), now());
}

static LAST_TRY: Mutex<BTreeMap<String, u64>> = Mutex::new(BTreeMap::new());

/// Puts the newest scan (if under a day old) and the trusted BSSIDs into the snapshot as `wifiScan`.
pub fn attach(site: &str, cfg: Option<&RogueCfg>, out: &mut serde_json::Map<String, Value>) {
    let Some(s) = lock(&SCANS).get(site).cloned() else { return };
    if s.t + SCAN_TTL < now() || s.rows.is_empty() && s.error.is_some() {
        return;
    }
    out.insert("wifiScan".into(), json!({ "t": s.t, "interface": s.interface, "rows": s.rows, "trusted": cfg.map(|c| c.trusted.clone()).unwrap_or_default() }));
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Rogue {
    pub bssid: String,
    pub ssid: String,
    pub channel: String,
    pub signal: String,
    /// our radio whose address it uses (spoofed BSSID), else empty
    pub spoofs: String,
}

impl Rogue {
    pub fn text(&self) -> String {
        let ch = if self.channel.is_empty() { String::new() } else { format!(" on {}", self.channel) };
        if self.spoofs.is_empty() {
            format!("Unknown access point {} broadcasts your Wi-Fi \"{}\"{ch}", self.bssid, self.ssid)
        } else {
            format!("An access point uses the address of your radio {} ({}){ch}: spoofed BSSID", self.spoofs, self.bssid)
        }
    }
}

fn s(v: &Value) -> String {
    match v {
        Value::String(x) => x.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

fn mac(v: &Value) -> Option<String> {
    crate::apply::norm_mac(&s(v)).ok()
}

/// One of our radios or virtual APs: name, BSSID, SSID, frequency.
type Ours = (String, String, String, Option<u32>);

/// Our SSIDs and radios from the snapshot.
fn ours(d: &Value) -> (BTreeSet<String>, Vec<Ours>) {
    let mut ssids = BTreeSet::new();
    let macs: BTreeMap<String, String> = d["interfaces"].as_array().into_iter().flatten().filter_map(|i| Some((s(&i["name"]), mac(&i["mac-address"])?))).collect();
    let mut radios = vec![];
    for (list, key, mon) in [("wifi", "ssid", "radios"), ("wifiNew", "configuration.ssid", "radiosNew")] {
        for (i, w) in d[list].as_array().into_iter().flatten().enumerate() {
            let ssid = s(&w[key]);
            if !ssid.is_empty() {
                ssids.insert(ssid.clone());
            }
            let name = s(&w["name"]);
            // a virtual AP is on its master's channel
            let master = w["master-interface"].as_str().filter(|m| !m.is_empty());
            let idx = master.and_then(|m| d[list].as_array().and_then(|a| a.iter().position(|x| x["name"].as_str() == Some(m)))).unwrap_or(i);
            let freq = parse_channel(d[mon][idx]["channel"].as_str().unwrap_or_default()).0;
            if let Some(m) = macs.get(&name) {
                radios.push((name, m.clone(), ssid, freq));
            }
        }
    }
    for n in d["wifiNetworks"].as_array().into_iter().flatten() {
        if let Some(x) = n["ssid"].as_str().filter(|x| !x.is_empty()) {
            ssids.insert(x.to_string());
        }
    }
    (ssids, radios)
}

/// Rogue APs in the snapshot's `wifiScan`, at most one per BSSID; None without a scan (the rule is not evaluated).
pub fn rogue_aps(d: &Value) -> Option<Vec<Rogue>> {
    let scan = d["wifiScan"].as_object()?;
    let rows = scan.get("rows")?.as_array()?;
    let (ssids, radios) = ours(d);
    let mut known: BTreeSet<String> = d["interfaces"].as_array().into_iter().flatten().filter_map(|i| mac(&i["mac-address"])).collect();
    known.extend(scan.get("trusted").and_then(Value::as_array).into_iter().flatten().filter_map(mac));
    let mut out: Vec<Rogue> = vec![];
    for r in rows {
        let Some(bssid) = mac(&r["address"]) else { continue };
        if out.iter().any(|x| x.bssid == bssid) {
            continue;
        }
        let ssid = s(&r["ssid"]);
        let channel = clean(&s(&r["channel"]), 40);
        let freq = parse_channel(&channel).0;
        let signal = clean(&s(if r["signal"].is_null() { &r["signal-strength"] } else { &r["signal"] }), 16);
        let spoofs = radios.iter().find(|(_, m, our_ssid, our_freq)| *m == bssid && (ssid != *our_ssid || matches!((freq, our_freq), (Some(a), Some(b)) if a != *b))).map(|x| x.0.clone());
        let rogue = match spoofs {
            Some(name) => Some(clean(&name, 64)),
            None if !ssid.is_empty() && ssids.contains(&ssid) && !known.contains(&bssid) => Some(String::new()),
            None => None,
        };
        if let Some(spoofs) = rogue {
            out.push(Rogue { bssid, ssid: clean(&ssid, 32), channel, signal, spoofs });
        }
        if out.len() >= 50 {
            break;
        }
    }
    Some(out)
}

// ---------- the periodic scan ----------

pub const SCAN_SECS: u8 = 5;

/// The package of the named radio in the snapshot, if it is one of this router's.
fn package_of(d: &Value, i: &str) -> Option<Pkg> {
    let has = |k: &str| d[k].as_array().is_some_and(|a| a.iter().any(|w| w["name"].as_str() == Some(i)));
    if has("wifi") { Some(Pkg::Wireless) } else if has("wifiNew") { Some(Pkg::Wifi) } else { None }
}

/// The background scan command: `background=yes` asks the radio to keep serving its clients while it scans.
pub fn scan_cmd(pkg: Pkg, i: &str) -> Cmd {
    Cmd::new(&format!("{}/scan", pkg.path())).arg(".id", i).arg("duration", &format!("{SCAN_SECS}s")).arg("background", "yes").proplist(crate::tools::SCAN_KEYS)
}

fn scan_now(app: &App, cfg: &RogueCfg) {
    let pkg = app.snap.read().unwrap_or_else(|e| e.into_inner()).data.as_deref().and_then(|d| package_of(d, &cfg.interface));
    let res = match pkg {
        None => Err(format!("this router has no Wi-Fi interface {}", cfg.interface)),
        Some(pkg) => app.open(As::Writer).and_then(|mut r| r.run(&scan_cmd(pkg, &cfg.interface))),
    };
    match res {
        Ok(rows) => remember(&app.site, &cfg.interface, &crate::tools::pick(crate::tools::latest(rows), crate::tools::SCAN_KEYS), None),
        Err(e) => remember(&app.site, &cfg.interface, &Value::Null, Some(e)),
    }
}

/// Checks once a minute whether this router's background scan is due. Never scans while it is off.
pub fn spawn(app: Arc<App>) {
    std::thread::spawn(move || {
        while !app.gone() {
            std::thread::sleep(Duration::from_secs(60));
            if app.demo.is_some() {
                continue;
            }
            let Some(cfg) = lock(&app.store).state.rogue.get(&app.site).filter(|c| c.enabled).cloned() else { continue };
            let last = lock(&LAST_TRY).get(&app.site).copied().unwrap_or(0);
            if now() >= last + u64::from(cfg.every_min) * 60 {
                scan_now(&app, &cfg);
            }
        }
    });
}

// ---------- API ----------

/// Validates a new setting against the snapshot (the radio must be this router's). Trusted BSSIDs are normalised.
pub fn check(mut c: RogueCfg, d: Option<&Value>) -> Result<RogueCfg, String> {
    if !(15..=1440).contains(&c.every_min) {
        return Err("scan every 15 to 1440 minutes".into());
    }
    if c.trusted.len() > MAX_TRUSTED {
        return Err(format!("at most {MAX_TRUSTED} trusted access points"));
    }
    let mut t: Vec<String> = c.trusted.iter().map(|m| crate::apply::norm_mac(m).map_err(|_| format!("invalid BSSID {:?}", clean(m, 20)))).collect::<Result<_, _>>()?;
    t.sort();
    t.dedup();
    c.trusted = t;
    if c.enabled || !c.interface.is_empty() {
        c.interface = crate::intents::wifi::ifname(&c.interface)?;
        if d.and_then(|d| package_of(d, &c.interface)).is_none() {
            return Err(format!("this router has no Wi-Fi interface {}", c.interface));
        }
    }
    Ok(c)
}

pub fn route(app: &Arc<App>, req: &Req, s: &Session) -> Option<Resp> {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/v1/history/radios") => {
            let h = lock(&app.live.history);
            Some(Resp::json(200, &json!({ "step": RADIO_STEP, "radios": h.radios })))
        }
        ("GET", "/api/v1/wifi/rogue") => {
            let cfg = lock(&app.store).state.rogue.get(&app.site).cloned().unwrap_or_default();
            let last = lock(&SCANS).get(&app.site).cloned();
            let found = app.snap.read().unwrap_or_else(|e| e.into_inner()).data.as_deref().and_then(rogue_aps);
            Some(Resp::json(200, &json!({
                "config": cfg,
                "last": last.map(|l| json!({ "t": l.t, "interface": l.interface, "count": l.rows.len(), "error": l.error })),
                "rogues": found,
                "scanSeconds": SCAN_SECS,
            })))
        }
        ("PUT", "/api/v1/wifi/rogue") if s.role != crate::store::Role::Admin => Some(Resp::error(403, "admin role required")),
        ("PUT", "/api/v1/wifi/rogue") => {
            let b: RogueCfg = match crate::api::body(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let c = {
                let snap = app.snap.read().unwrap_or_else(|e| e.into_inner());
                match check(b, snap.data.as_deref()) {
                    Ok(c) => c,
                    Err(e) => return Some(Resp::error(400, &e)),
                }
            };
            if c.enabled {
                // a scan may disturb clients: like the Wi-Fi scan tool it runs as the writer, which read-only mode doesn't have
                if app.demo.is_some() {
                    return Some(Resp::error(403, "demo mode: scanning is disabled"));
                }
                let ok = app.router_cfg().is_some_and(|r| r.mode == crate::store::Mode::ReadWrite && r.writer.is_some());
                if !ok {
                    return Some(Resp::error(403, "the background scan needs read-write mode with a stored writer: tikontrol scans on its own, without your sign-in"));
                }
            }
            let text = if c.enabled { format!("{}: turned the rogue AP scan on ({} every {} min)", s.user, c.interface, c.every_min) } else { format!("{}: turned the rogue AP scan off", s.user) };
            let mut st = lock(&app.store);
            st.state.rogue.insert(app.site.clone(), c);
            let r = st.save();
            drop(st);
            lock(&app.live.history).event(crate::live::Ev { t: now(), cat: "Admin".into(), level: "info".into(), text, mac: None, port: None });
            Some(crate::api::saved(r))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channels_parse_on_both_packages() {
        assert_eq!(parse_channel("5180/20-Ceee/ac(17dBm)"), (Some(5180), Some(80), Some(17.0)));
        assert_eq!(parse_channel("2412/20-Ce/gn"), (Some(2412), Some(40), None));
        assert_eq!(parse_channel("2437/20/gn"), (Some(2437), Some(20), None));
        assert_eq!(parse_channel("5500/ax/eCee"), (Some(5500), Some(80), None));
        assert_eq!(parse_channel("5955/ax/eeeeeeCe"), (Some(5955), Some(160), None));
        assert_eq!(parse_channel(""), (None, None, None));
        assert_eq!(parse_channel("garbage/xx"), (None, None, None));
    }

    fn snap() -> Value {
        json!({
            "interfaces": [{ "name": "wlan1", "mac-address": "02:00:00:00:01:01" }, { "name": "wlan2", "mac-address": "02:00:00:00:01:02" }, { "name": "guest", "mac-address": "02:00:00:00:01:03" }, { "name": "ether1", "mac-address": "02:00:00:00:01:09" }],
            "wifi": [{ "name": "wlan1", "ssid": "Example Home" }, { "name": "wlan2", "ssid": "Example Home" }, { "name": "guest", "ssid": "Example Guest", "master-interface": "wlan1" }],
            "radios": [
                { "channel": "2412/20-Ce/gn(20dBm)", "noise-floor": -105, "registered-clients": 4 },
                { "channel": "5180/20-Ceee/ac(23dBm)", "noise-floor": -110, "registered-clients": 7 },
                { "channel": "2412/20-Ce/gn(20dBm)", "registered-clients": 1 }
            ],
        })
    }

    #[test]
    fn radios_are_sampled_once_per_slot_and_bounded() {
        let r = radios_of(&snap());
        assert_eq!(r.len(), 2, "the virtual AP shares wlan1's radio");
        assert_eq!(r[1], ("wlan2".to_string(), RadioPoint { t: 0, freq: Some(5180), width: Some(80), tx: Some(23.0), noise: Some(-110.0), clients: Some(7) }));
        let n = json!({ "wifiNew": [{ "name": "wifi1" }], "radiosNew": [{ "channel": "5500/ax/eCee", "tx-power": 21, "registered-peers": "3" }] });
        assert_eq!(radios_of(&n), [("wifi1".to_string(), RadioPoint { t: 0, freq: Some(5500), width: Some(80), tx: Some(21.0), noise: None, clients: Some(3) })]);
        assert!(radios_of(&json!({})).is_empty());

        let mut h = BTreeMap::new();
        record(&mut h, 6000, r.clone());
        record(&mut h, 6300, r.clone()); // same 10-minute slot: skipped
        record(&mut h, 6600, r.clone());
        assert_eq!(h["wlan1"].iter().map(|p| p.t).collect::<Vec<_>>(), [6000, 6600]);
        for k in 0..RADIO_POINTS as u64 + 5 {
            record(&mut h, 10_000 + k * RADIO_STEP, r.clone());
        }
        assert_eq!(h["wlan1"].len(), RADIO_POINTS);
        let many: Vec<(String, RadioPoint)> = (0..40).map(|i| (format!("r{i}"), RadioPoint::default())).collect();
        record(&mut h, 99_999_999, many);
        assert_eq!(h.len(), MAX_RADIOS);
        prune(&mut h, u64::MAX);
        assert!(h.is_empty());
    }

    #[test]
    fn rogue_aps_are_unknown_bssids_with_our_ssid_or_our_bssid_elsewhere() {
        let mut d = snap();
        assert_eq!(rogue_aps(&d), None, "no scan: not evaluated");
        d["wifiScan"] = json!({ "t": 1, "rows": [
            // a neighbour's own network: fine
            { "address": "02:00:00:00:99:01", "ssid": "Neighbour", "channel": "2437/20/gn", "signal": "-70" },
            // an unknown AP with our SSID
            { "address": "02:00:00:00:99:02", "ssid": "Example Home", "channel": "2462/20/gn", "signal": "-60" },
            // our 5 GHz radio heard from another radio, on its own channel and SSID: ours
            { "address": "02:00:00:00:01:02", "ssid": "Example Home", "channel": "5180/20-Ceee/ac", "signal": "-40" },
            // our 5 GHz radio's address on another channel: spoofed
            { "address": "02:00:00:00:01:02", "ssid": "Example Home", "channel": "5745/20-Ceee/ac", "signal": "-50" },
            // our 2.4 GHz radio's address with a foreign SSID: spoofed
            { "address": "02:00:00:00:01:01", "ssid": "Free Wi-Fi\u{1b}[31m", "channel": "2412/20/gn", "signal": "-55" },
            // our other AP, trusted by the user
            { "address": "02:00:00:00:77:01", "ssid": "Example Home", "channel": "2437/20/gn", "signal": "-65" },
            { "address": "not a mac", "ssid": "Example Home" }
        ], "trusted": ["02-00-00-00-77-01"] });
        let r = rogue_aps(&d).unwrap();
        assert_eq!(r.iter().map(|x| (x.bssid.as_str(), x.spoofs.as_str())).collect::<Vec<_>>(), [("02:00:00:00:99:02", ""), ("02:00:00:00:01:02", "wlan2"), ("02:00:00:00:01:01", "wlan1")]);
        assert!(r[0].text().contains("broadcasts your Wi-Fi \"Example Home\""));
        assert!(r[1].text().contains("spoofed BSSID"));
        assert!(!r[2].ssid.contains('\u{1b}'), "control characters from other devices are stripped");
        d["wifiScan"]["rows"] = json!([]);
        assert_eq!(rogue_aps(&d), Some(vec![]));
    }

    #[test]
    fn the_alarm_rule_fires_per_bssid_and_is_only_evaluated_with_a_scan() {
        use crate::alerts::{conditions, Inputs, Rules};
        let mut d = snap();
        let (c, ev) = conditions(&Rules::default(), &Inputs { snap: Some(&d), ..Default::default() });
        assert!(!ev.contains("rogueAp") && !c.iter().any(|x| x.rule == "rogueAp"), "no scan: neither fires nor clears");
        d["wifiScan"] = json!({ "t": 1, "rows": [{ "address": "02:00:00:00:99:02", "ssid": "Example Home", "channel": "2462/20/gn" }] });
        let (c, ev) = conditions(&Rules::default(), &Inputs { snap: Some(&d), ..Default::default() });
        assert!(ev.contains("rogueAp"));
        assert_eq!(c.iter().filter(|x| x.rule == "rogueAp").map(|x| x.key.as_str()).collect::<Vec<_>>(), ["rogueAp:02:00:00:00:99:02"]);
        let mut off = Rules::default();
        off.rogue_ap.enabled = false;
        assert!(!conditions(&off, &Inputs { snap: Some(&d), ..Default::default() }).0.iter().any(|x| x.rule == "rogueAp"));
    }

    #[test]
    fn the_setting_is_validated_on_the_server() {
        let d = snap();
        let ok = check(RogueCfg { enabled: true, interface: "wlan2".into(), every_min: 60, trusted: vec!["02-00-00-00-77-01".into(), "02:00:00:00:77:01".into()] }, Some(&d)).unwrap();
        assert_eq!(ok.trusted, ["02:00:00:00:77:01"]);
        assert!(check(RogueCfg { enabled: true, interface: "wlan9".into(), ..Default::default() }, Some(&d)).is_err());
        assert!(check(RogueCfg { enabled: true, interface: "wlan1\"; /system/reset".into(), ..Default::default() }, Some(&d)).is_err());
        assert!(check(RogueCfg { enabled: true, interface: "wlan1".into(), every_min: 5, ..Default::default() }, Some(&d)).is_err());
        assert!(check(RogueCfg { trusted: vec!["x".into()], ..Default::default() }, Some(&d)).is_err());
        assert!(check(RogueCfg { trusted: (0..33).map(|i| format!("02:00:00:00:00:{i:02X}")).collect(), ..Default::default() }, Some(&d)).is_err());
        assert!(check(RogueCfg::default(), None).is_ok(), "turning it off needs no radio");
        assert_eq!(scan_cmd(Pkg::Wifi, "wifi1").to_cli(), "/interface/wifi/scan .id=wifi1 duration=5s background=yes");
    }

    #[test]
    fn a_failed_scan_keeps_the_last_good_rows() {
        let site = "test-wifiwatch-remember";
        remember(site, "wlan1", &json!([{ "address": "02:00:00:00:99:02", "ssid": "x" }]), None);
        remember(site, "wlan1", &Value::Null, Some("timeout".into()));
        let mut o = serde_json::Map::new();
        attach(site, Some(&RogueCfg { trusted: vec!["02:00:00:00:77:01".into()], ..Default::default() }), &mut o);
        assert_eq!(o["wifiScan"]["rows"].as_array().unwrap().len(), 1);
        assert_eq!(o["wifiScan"]["trusted"], json!(["02:00:00:00:77:01"]));
        let mut o = serde_json::Map::new();
        attach("no-such-site", None, &mut o);
        assert!(o.is_empty());
    }
}
