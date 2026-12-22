//! Live numbers and history. A sampler reads WAN throughput, CPU and per-client byte counters every
//! few seconds over its own reader connection, streams them to browsers (Server-Sent Events), keeps
//! minute/hour history and derives events (client joined/left, WAN down/up).
//!
//! History is small on purpose: about 10k minute points + 2k hour points + 7 days of hourly bytes
//! per client, written to `history.json` every few minutes.

use crate::app::{lock, now, App, As};
use crate::ros::cmd::Cmd;
use crate::ros::conn::{Router, Row};
use crate::store::write_private;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

/// One chart line; `None` is a gap where tikontrol has no sample.
type Series = Vec<Option<f64>>;

pub const MINUTES: usize = 7 * 24 * 60;
pub const HOURS: usize = 90 * 24;
pub const CLIENT_HOURS: usize = 7 * 24;
pub const MAX_EVENTS: usize = 1000;
pub const MAX_CLIENTS: usize = 2000;
/// Longest history kept (hour points); the default when no retention is set.
pub const MAX_DAYS: u64 = 90;

/// Stored setting → days kept (0 = default).
pub fn retention_days(d: u64) -> u64 {
    if d == 0 { MAX_DAYS } else { d.min(MAX_DAYS) }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq)]
pub struct Point {
    pub t: u64,
    pub rx: f64,
    pub tx: f64,
    pub cpu: f64,
    pub clients: f64,
    /// worst latency in ms seen in this slot (0 = no sample), and whether the WAN was down
    #[serde(default)]
    pub ms: f64,
    #[serde(default)]
    pub down: bool,
    /// memory use in %, and the board temperature in °C when `/system/health` has a sensor
    #[serde(default)]
    pub mem: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temp: Option<f64>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Ev {
    pub t: u64,
    pub cat: String,
    pub level: String,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    /// the ethernet port an event is about (Ports events), so the UI can filter by it
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<String>,
}

/// One neighbour link as the Topology page draws it (from `/ip/neighbor`). Fields come from other
/// devices: plain text only, the UI escapes them.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[serde(default)]
pub struct Link {
    pub interface: String,
    pub identity: String,
    pub mac: String,
    pub board: String,
    pub address: String,
}

/// The neighbour set at one time; only stored when it differs from the one before.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct TopoSnap {
    pub t: u64,
    pub links: Vec<Link>,
}

/// Topology snapshots kept (only changes are stored, so this is a long time on a quiet network).
pub const MAX_TOPO: usize = 500;
/// Neighbours per snapshot, and over all stored snapshots: other devices decide what they announce, so the
/// history file stays a few MB at most however noisy the network is.
pub const MAX_LINKS: usize = 128;
pub const MAX_TOPO_LINKS: usize = 20_000;
/// Topology events per change; the rest are summed up in one more event.
pub const MAX_TOPO_EVENTS: usize = 8;

/// Last seen link state of one ethernet port: running, and the rate the PHY reports ("1Gbps").
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct PortState {
    pub running: bool,
    pub rate: String,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub struct History {
    pub minutes: VecDeque<Point>,
    pub hours: VecDeque<Point>,
    /// mac -> (hour start, bytes down, bytes up), newest last
    pub clients: BTreeMap<String, VecDeque<(u64, u64, u64)>>,
    pub events: VecDeque<Ev>,
    /// mac -> first seen, last seen, last interface (for "new client" and roaming)
    pub seen: BTreeMap<String, (u64, u64, String)>,
    /// neighbour sets over time, newest last, one entry per change
    pub topo: VecDeque<TopoSnap>,
    /// port name -> last link state (the baseline for port events)
    pub ports: BTreeMap<String, PortState>,
    /// radio name -> channel, width, tx power, noise and clients every 10 minutes (Time Machine, wifiwatch.rs)
    pub radios: BTreeMap<String, VecDeque<crate::wifiwatch::RadioPoint>>,
    #[serde(skip)]
    acc: Vec<Point>,
}

impl History {
    /// Adds one raw sample: averaged into the current minute, minutes rolled up into hours.
    pub fn add(&mut self, p: Point) {
        if let Some(last) = self.acc.last() {
            if last.t / 60 != p.t / 60 {
                let m = avg(&self.acc, last.t / 60 * 60);
                self.acc.clear();
                push(&mut self.minutes, m, MINUTES);
                if self.minutes.len() >= 2 && self.minutes[self.minutes.len() - 2].t / 3600 != m.t / 3600 {
                    let hour = self.minutes[self.minutes.len() - 2].t / 3600 * 3600;
                    let pts: Vec<Point> = self.minutes.iter().filter(|x| x.t / 3600 * 3600 == hour).copied().collect();
                    push(&mut self.hours, avg(&pts, hour), HOURS);
                }
            }
        }
        self.acc.push(p);
    }

    /// Data retention (Settings · System): drops everything older than `cutoff`.
    pub fn prune(&mut self, cutoff: u64) {
        self.minutes.retain(|p| p.t >= cutoff);
        self.hours.retain(|p| p.t >= cutoff);
        self.events.retain(|e| e.t >= cutoff);
        self.clients.retain(|_, q| {
            q.retain(|x| x.0 >= cutoff);
            !q.is_empty()
        });
        self.seen.retain(|_, x| x.1 >= cutoff);
        crate::wifiwatch::prune(&mut self.radios, cutoff);
        // keep the newest snapshot even when it is old: it is the network as it still is, and the baseline for the next diff
        let keep_last = self.topo.len().saturating_sub(1);
        let mut i = 0;
        self.topo.retain(|s| {
            i += 1;
            i > keep_last || s.t >= cutoff
        });
    }

    /// Adds an event. When the ring is full the oldest non-Admin event goes first, so a flood of device
    /// events can't push the admin audit trail out.
    pub fn event(&mut self, e: Ev) {
        crate::siem::emit(&e); // Admin events only, and only when an admin turned it on
        self.push_event(e);
    }

    /// Like `event`, but the syslog / SIEM forwarder (siem.rs) gets `forward` instead of the local text.
    pub fn event_as(&mut self, e: Ev, forward: &str) {
        crate::siem::emit_text(&e, forward);
        self.push_event(e);
    }

    fn push_event(&mut self, e: Ev) {
        self.events.push_back(e);
        while self.events.len() > MAX_EVENTS {
            match self.events.iter().position(|x| x.cat != "Admin") {
                Some(i) => self.events.remove(i),
                None => self.events.pop_front(),
            };
        }
    }

    /// Records the neighbour set when it differs from the last one stored, with an event per link that
    /// appeared or disappeared (none for the very first set: that is the baseline).
    pub fn topology(&mut self, t: u64, mut links: Vec<Link>) {
        links.sort();
        links.dedup();
        let prev: &[Link] = self.topo.back().map_or(&[], |s| &s.links);
        if links.len() > MAX_LINKS {
            // neighbours already known go first, so a burst of spoofed announcements can't push real ones out
            let (mut keep, new): (Vec<Link>, Vec<Link>) = links.into_iter().partition(|l| prev.contains(l));
            keep.truncate(MAX_LINKS);
            keep.extend(new.into_iter().take(MAX_LINKS - keep.len()));
            keep.sort();
            links = keep;
        }
        let Some(last) = self.topo.back() else {
            push(&mut self.topo, TopoSnap { t, links }, MAX_TOPO);
            return;
        };
        if last.links == links {
            return;
        }
        // the MAC only, never the announced name: names are resolved where the event is shown (and MCP privacy
        // mode pseudonymises MACs in text), so a departed device's name doesn't stay in the history
        let who = |l: &Link| if l.mac.is_empty() { "A neighbour".to_string() } else { l.mac.clone() };
        // "ether2,bridge": the port first, then the bridge it belongs to
        let on = |l: &Link| l.interface.split(',').next().unwrap_or_default().to_string();
        let gone: Vec<Link> = last.links.iter().filter(|l| !links.contains(l)).cloned().collect();
        let new: Vec<Link> = links.iter().filter(|l| !last.links.contains(l)).cloned().collect();
        let changes: Vec<(String, &Link)> = new.iter().map(|l| (format!("{} appeared on {}", who(l), on(l)), l)).chain(gone.iter().map(|l| (format!("{} disappeared from {}", who(l), on(l)), l))).collect();
        for (text, l) in changes.iter().take(MAX_TOPO_EVENTS) {
            self.event(Ev { t, cat: "Topology".into(), level: "info".into(), text: text.clone(), mac: (!l.mac.is_empty()).then(|| l.mac.clone()), port: None });
        }
        if changes.len() > MAX_TOPO_EVENTS {
            self.event(Ev { t, cat: "Topology".into(), level: "info".into(), text: format!("and {} more neighbour changes", changes.len() - MAX_TOPO_EVENTS), mac: None, port: None });
        }
        push(&mut self.topo, TopoSnap { t, links }, MAX_TOPO);
        while self.topo.len() > 1 && self.topo.iter().map(|s| s.links.len()).sum::<usize>() > MAX_TOPO_LINKS {
            self.topo.pop_front();
        }
    }

    /// Compares ethernet ports with their last state: one event per port and change (down, up with its
    /// rate, or a rate change). The first reading of a port is its baseline; ports that vanish are forgotten.
    pub fn port_states(&mut self, t: u64, mut now: BTreeMap<String, PortState>) {
        for (name, st) in now.iter_mut() {
            let Some(old) = self.ports.get(name) else { continue };
            // a running port whose rate wasn't reported this time keeps the last known one (no flapping speed events)
            if st.running && st.rate.is_empty() && old.running {
                st.rate = old.rate.clone();
            }
            let ev = match (old.running, st.running) {
                (true, false) => Some(("warning", format!("{name} went down"))),
                (false, true) => Some(("info", if st.rate.is_empty() { format!("{name} is up") } else { format!("{name} is up at {}", st.rate) })),
                // a rate seen for the first time (it was unknown) is just recorded
                (true, true) if old.rate != st.rate && !st.rate.is_empty() && !old.rate.is_empty() => Some(("info", format!("{name} changed speed {} → {}", old.rate, st.rate))),
                _ => None,
            };
            if let Some((level, text)) = ev {
                self.event(Ev { t, cat: "Ports".into(), level: level.into(), text, mac: None, port: Some(name.clone()) });
            }
        }
        self.ports = now;
    }

    pub fn client_bytes(&mut self, mac: &str, t: u64, down: u64, up: u64) {
        if !self.clients.contains_key(mac) && self.clients.len() >= MAX_CLIENTS {
            return;
        }
        let q = self.clients.entry(mac.into()).or_default();
        let hour = t / 3600 * 3600;
        match q.back_mut() {
            Some(last) if last.0 == hour => {
                last.1 += down;
                last.2 += up
            }
            _ => push(q, (hour, down, up), CLIENT_HOURS),
        }
    }

    /// Series for the dashboard's Internet Activity chart: 1H = 60×1 min, 1D = 96×15 min, 1W = 168×1 h.
    pub fn series(&self, range: &str) -> Value {
        let (n, step) = match range {
            "1D" => (96u64, 900u64),
            "1W" => (168, 3600),
            _ => (60, 60),
        };
        let end = now() / step * step;
        let src: Vec<Point> = if step == 3600 { self.hours.iter().chain(self.minutes.iter().filter(|m| m.t >= end)).copied().collect() } else { self.minutes.iter().copied().collect() };
        let mut t: Vec<u64> = vec![];
        let (mut cl, mut rx, mut tx): (Series, Series, Series) = (vec![], vec![], vec![]);
        let (mut cpu, mut mem, mut temp): (Series, Series, Series) = (vec![], vec![], vec![]);
        for i in 0..n {
            let start = end - (n - 1 - i) * step;
            let pts: Vec<Point> = src.iter().filter(|p| p.t >= start && p.t < start + step).copied().collect();
            t.push(start);
            // no samples (before tikontrol ran, or it was down): null, so the chart shows a gap, not a zero
            if pts.is_empty() {
                cl.push(None);
                rx.push(None);
                tx.push(None);
                cpu.push(None);
                mem.push(None);
                temp.push(None);
                continue;
            }
            let a = avg(&pts, start);
            cl.push(Some(a.clients.round()));
            rx.push(Some(a.rx.round()));
            tx.push(Some(a.tx.round()));
            cpu.push(Some(a.cpu.round()));
            mem.push(Some(a.mem.round()));
            temp.push(a.temp.map(|x| x.round()));
        }
        // peak minute average in this range and over all stored history (minutes + hours)
        // ponytail: minute averages, not raw 2 s samples; store a per-minute max in Point if short bursts matter
        let peak = |it: &mut dyn Iterator<Item = &Point>| it.fold((0.0f64, 0.0f64), |(r, x), p| (r.max(p.rx), x.max(p.tx)));
        let start = end - (n - 1) * step;
        let (prx, ptx) = peak(&mut src.iter().filter(|p| p.t >= start));
        let (arx, atx) = peak(&mut self.hours.iter().chain(self.minutes.iter()));
        json!({ "t": t, "clients": cl, "rx": rx, "tx": tx, "cpu": cpu, "mem": mem, "temp": temp, "samples": src.len(), "peak": { "rx": prx.round(), "tx": ptx.round() }, "peakAll": { "rx": arx.round(), "tx": atx.round() } })
    }

    /// Internet health bar: the last 12 h in 48 slots of 15 min. ok / warn (slow) / bad (down) / none.
    pub fn health(&self) -> Vec<&'static str> {
        let end = now() / 900 * 900;
        (0..48u64)
            .map(|i| {
                let start = end - (47 - i) * 900;
                let pts: Vec<&Point> = self.minutes.iter().filter(|p| p.t >= start && p.t < start + 900).collect();
                if pts.is_empty() {
                    "none"
                } else if pts.iter().any(|p| p.down) {
                    "bad"
                } else if pts.iter().any(|p| p.ms > 100.0) {
                    "warn"
                } else {
                    "ok"
                }
            })
            .collect()
    }
}

/// A snapshot value as text (numbers too: a device may call itself "1234"), at most 64 characters.
fn text_of(v: &Value) -> String {
    let s = match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    };
    s.chars().take(64).collect()
}

/// The Topology page's neighbour list (`neighbors`, from `/ip/neighbor`) reduced to what the history keeps.
pub fn links_of(d: &Value) -> Vec<Link> {
    d["neighbors"]
        .as_array()
        .map(|a| a.iter().map(|n| Link { interface: text_of(&n["interface"]), identity: text_of(&n["identity"]), mac: text_of(&n["mac-address"]).to_ascii_uppercase(), board: text_of(&n["board"]), address: text_of(&n["address"]) }).collect())
        .unwrap_or_default()
}

/// Ethernet ports' link state from the snapshot: `running` from `ethernet`, the rate from `etherMon`.
/// Disabled ports are left out (switching one off is the admin's own doing, not a link event).
pub fn ports_of(d: &Value) -> Option<BTreeMap<String, PortState>> {
    let eth = d["ethernet"].as_array()?;
    let on = |v: &Value| *v == true || *v == "true";
    let rates: BTreeMap<String, String> = d["etherMon"].as_array().map(|a| a.iter().filter_map(|m| Some((m["name"].as_str()?.to_string(), m["rate"].as_str().unwrap_or("").to_string()))).collect()).unwrap_or_default();
    Some(
        eth.iter()
            .filter(|e| !on(&e["disabled"]))
            .filter_map(|e| {
                let name = e["name"].as_str()?.to_string();
                let running = on(&e["running"]);
                let rate = if running { rates.get(&name).cloned().unwrap_or_default() } else { String::new() };
                Some((name, PortState { running, rate }))
            })
            .collect(),
    )
}

/// Most clients one `/history/clients` call returns; the rest are summed into `other`.
pub const MAX_TOP: usize = 20;
/// One stored client hour: (hour start, bytes down, bytes up).
type Hourly = (u64, u64, u64);

/// `window` query value -> hours covered (the client store keeps 7 days).
pub fn client_window(w: &str) -> Option<u64> {
    match w {
        "24h" => Some(24),
        "7d" => Some(CLIENT_HOURS as u64),
        _ => None,
    }
}

/// Traffic by client over time: the `top` clients by bytes (down + up) in the `hours` hours ending
/// with the hour that holds `end`, each with its hourly buckets (only hours with bytes, oldest first),
/// and everyone else summed into `other`. Ties go to the lower MAC so the order is stable.
pub fn top_clients(clients: &BTreeMap<String, VecDeque<Hourly>>, end: u64, hours: u64, top: usize) -> Value {
    let end = end / 3600 * 3600 + 3600;
    let start = end.saturating_sub(hours * 3600);
    let bucket = |t: u64, d: u64, u: u64| json!({ "t": t, "down": d, "up": u });
    let mut rows: Vec<(&String, u64, u64, Vec<Hourly>)> = clients
        .iter()
        .filter_map(|(mac, q)| {
            let b: Vec<Hourly> = q.iter().filter(|x| x.0 >= start && x.0 < end && x.1 + x.2 > 0).copied().collect();
            let (d, u) = b.iter().fold((0u64, 0u64), |(d, u), x| (d + x.1, u + x.2));
            (d + u > 0).then_some((mac, d, u, b))
        })
        .collect();
    rows.sort_by(|a, b| (b.1 + b.2).cmp(&(a.1 + a.2)).then(a.0.cmp(b.0)));
    let rest = rows.split_off(top.clamp(1, MAX_TOP).min(rows.len()));
    let mut other: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
    for (_, _, _, b) in &rest {
        for &(t, d, u) in b {
            let e = other.entry(t).or_default();
            e.0 += d;
            e.1 += u;
        }
    }
    let (od, ou) = rest.iter().fold((0u64, 0u64), |(d, u), r| (d + r.1, u + r.2));
    json!({
        "start": start, "end": end, "step": 3600,
        "clients": rows.iter().map(|(mac, d, u, b)| json!({ "mac": mac, "down": d, "up": u, "buckets": b.iter().map(|&(t, d, u)| bucket(t, d, u)).collect::<Vec<_>>() })).collect::<Vec<_>>(),
        "other": { "count": rest.len(), "down": od, "up": ou, "buckets": other.iter().map(|(&t, &(d, u))| bucket(t, d, u)).collect::<Vec<_>>() },
    })
}

/// ISP status: WAN uptime and outages over the stored minute history (up to 7 days).
/// Only minutes tikontrol sampled count: a gap (tikontrol not running) is unknown, neither up nor down,
/// and it ends an outage. An outage is a run of consecutive minutes in which the WAN link was down.
/// `points` must be in time order (as `History::minutes` is); `end` is now, for an outage still going on.
pub fn isp_status(points: &[Point], end: u64) -> Value {
    let down = points.iter().filter(|p| p.down).count();
    // (first down minute, end of the last down minute)
    let mut outages: Vec<(u64, u64)> = vec![];
    for p in points.iter().filter(|p| p.down) {
        match outages.last_mut() {
            Some(o) if p.t == o.1 => o.1 = p.t + 60,
            _ => outages.push((p.t, p.t + 60)),
        }
    }
    let last = points.last().map(|p| p.t);
    let list: Vec<Value> = outages
        .iter()
        .rev()
        .take(20)
        .map(|&(start, stop)| {
            // still down: it reaches the last sampled minute and the sampler is current (within 2 min)
            let ongoing = last == Some(stop - 60) && end.saturating_sub(stop) < 120;
            json!({ "start": start, "secs": if ongoing { end.max(stop) - start } else { stop - start }, "ongoing": ongoing })
        })
        .collect();
    let uptime = (!points.is_empty()).then(|| ((points.len() - down) as f64 / points.len() as f64 * 10000.0).round() / 100.0);
    json!({ "since": points.first().map(|p| p.t), "minutes": points.len(), "downMinutes": down, "uptime": uptime, "count": outages.len(), "outages": list })
}

fn push<T>(q: &mut VecDeque<T>, v: T, cap: usize) {
    q.push_back(v);
    while q.len() > cap {
        q.pop_front();
    }
}

fn avg(pts: &[Point], t: u64) -> Point {
    if pts.is_empty() {
        return Point { t, ..Default::default() };
    }
    let n = pts.len() as f64;
    Point {
        t,
        rx: pts.iter().map(|p| p.rx).sum::<f64>() / n,
        tx: pts.iter().map(|p| p.tx).sum::<f64>() / n,
        cpu: pts.iter().map(|p| p.cpu).sum::<f64>() / n,
        clients: pts.iter().map(|p| p.clients).fold(0.0, f64::max),
        ms: pts.iter().map(|p| p.ms).fold(0.0, f64::max),
        down: pts.iter().any(|p| p.down),
        mem: pts.iter().map(|p| p.mem).sum::<f64>() / n,
        temp: {
            let ts: Vec<f64> = pts.iter().filter_map(|p| p.temp).collect();
            (!ts.is_empty()).then(|| ts.iter().sum::<f64>() / ts.len() as f64)
        },
    }
}

/// Board temperature from `/system/health/print` rows (name, value). Boards differ: prefer the CPU
/// sensor, then any "temperature" row. None when the board has no sensor (or no health menu).
pub fn temperature(rows: &[Row]) -> Option<f64> {
    let val = |want: &dyn Fn(&str) -> bool| rows.iter().find(|r| r.get("name").is_some_and(|n| want(n))).and_then(|r| r.get("value")?.parse::<f64>().ok());
    val(&|n| n == "cpu-temperature").or_else(|| val(&|n| n == "temperature")).or_else(|| val(&|n| n.contains("temperature")))
}

/// Parses the registration table's "rx,tx" byte counter.
pub fn pair(v: Option<&String>) -> (u64, u64) {
    let mut it = v.map(|s| s.as_str()).unwrap_or("").split(',').map(|x| x.trim().parse::<u64>().unwrap_or(0));
    (it.next().unwrap_or(0), it.next().unwrap_or(0))
}

/// mac -> (interface, bytes down, bytes up)
pub type Stations = BTreeMap<String, (String, u64, u64)>;

/// What one sample reads from the router.
pub struct Reading {
    pub rx: f64,
    pub tx: f64,
    pub cpu: f64,
    pub mem: f64,
    pub temp: Option<f64>,
    pub wan_running: bool,
    /// mac -> (interface, bytes counter as seen by the AP: rx = client upload, tx = client download)
    pub stations: Stations,
    /// mac -> (bytes down, bytes up) from kid-control's device table, for clients that are not
    /// Wi-Fi stations (wired). Empty when kid-control tracks no devices.
    pub wired: Counters,
}

/// mac -> (bytes down, bytes up)
pub type Counters = BTreeMap<String, (u64, u64)>;

/// Kid-control device rows → per-MAC counters, leaving out Wi-Fi stations (counted from the AP).
pub fn wired_counters(rows: &[Row], stations: &Stations) -> Counters {
    let n = |r: &Row, k: &str| r.get(k).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    rows.iter()
        .filter_map(|r| Some((r.get("mac-address")?.to_ascii_uppercase(), (n(r, "bytes-down"), n(r, "bytes-up")))))
        .filter(|(m, _)| !stations.contains_key(m) && !stations.keys().any(|s| s.eq_ignore_ascii_case(m)))
        .take(MAX_CLIENTS * 2)
        .collect()
}

pub fn read(r: &mut dyn Router, wan_if: &str) -> Result<Reading, String> {
    let m = r.run(&Cmd::new("/interface/monitor-traffic").arg("interface", wan_if).arg("once", "").proplist(&["rx-bits-per-second", "tx-bits-per-second"]))?;
    let m = m.first().cloned().unwrap_or_default();
    let num = |row: &Row, k: &str| row.get(k).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
    let res = r.run(&Cmd::new("/system/resource/print").proplist(&["cpu-load", "free-memory", "total-memory"]))?;
    // feature-detect: not every board has /system/health or a temperature sensor
    let temp = r.run(&Cmd::new("/system/health/print").proplist(&["name", "value"])).ok().and_then(|rows| temperature(&rows));
    let running = r.run(&Cmd::new("/interface/print").proplist(&["running"]).query("name", wan_if))?;
    let mut stations = BTreeMap::new();
    for path in ["/interface/wireless/registration-table/print", "/interface/wifi/registration-table/print"] {
        // a router has one of the two wifi packages; the other path errors and is skipped
        if let Ok(rows) = r.run(&Cmd::new(path).proplist(&["mac-address", "interface", "bytes"])) {
            for row in rows {
                let (up, down) = pair(row.get("bytes"));
                if let Some(mac) = row.get("mac-address") {
                    stations.insert(mac.clone(), (row.get("interface").cloned().unwrap_or_default(), down, up));
                }
            }
        }
    }
    // a lost answer is not "everyone left the Wi-Fi": drop this reading
    if r.broken() {
        return Err("the router stopped answering".into());
    }
    // optional: kid-control's device table counts per-device bytes for wired clients too
    let wired = r.run(&Cmd::new("/ip/kid-control/device/print").proplist(&["mac-address", "bytes-down", "bytes-up"])).map(|rows| wired_counters(&rows, &stations)).unwrap_or_default();
    Ok(Reading {
        rx: num(&m, "rx-bits-per-second"),
        tx: num(&m, "tx-bits-per-second"),
        cpu: res.first().map_or(0.0, |r| num(r, "cpu-load")),
        mem: res.first().map_or(0.0, |r| {
            let total = num(r, "total-memory");
            if total > 0.0 { (1.0 - num(r, "free-memory") / total) * 100.0 } else { 0.0 }
        }),
        temp,
        wan_running: running.first().and_then(|r| r.get("running")).is_none_or(|v| v == "true"),
        stations,
        wired,
    })
}

#[derive(Default)]
pub struct Live {
    pub history: Mutex<History>,
    /// latest SSE frame and a counter so waiting streams know a new one is there
    frame: Mutex<(u64, String)>,
    cv: Condvar,
    pub subscribers: Mutex<usize>,
    prev: Mutex<Option<(u64, Stations)>>,
    prev_wired: Mutex<Counters>,
    /// last WAN link state the sampler saw (None until the first reading); read by the alert rules
    pub wan_up: Mutex<Option<bool>>,
    pub latency_ms: Mutex<f64>,
}

impl Live {
    /// Folds one reading into the live frame, history and derived events.
    pub fn ingest(&self, t: u64, rd: Reading, names: &BTreeMap<String, String>) {
        let mut rates = serde_json::Map::new();
        let mut h = lock(&self.history);
        {
            let mut prev = lock(&self.prev);
            if let Some((pt, old)) = prev.as_ref() {
                let dt = t.saturating_sub(*pt).max(1) as f64;
                for (mac, (_, down, up)) in &rd.stations {
                    if let Some((_, od, ou)) = old.get(mac) {
                        // counters reset when a client reconnects: ignore negative deltas
                        let (dd, du) = (down.saturating_sub(*od), up.saturating_sub(*ou));
                        rates.insert(mac.clone(), json!({ "rx": dd as f64 * 8.0 / dt, "tx": du as f64 * 8.0 / dt }));
                        h.client_bytes(mac, t, dd, du);
                    }
                }
                let name = |m: &str| names.get(m).cloned().unwrap_or_else(|| m.to_string());
                for (mac, (ifn, ..)) in &rd.stations {
                    match old.get(mac) {
                        None => {
                            let new = !h.seen.contains_key(mac);
                            h.event(Ev { t, cat: "Clients".into(), level: "info".into(), text: format!("{} {} ({ifn})", name(mac), if new { "joined for the first time" } else { "connected" }), mac: Some(mac.clone()), port: None });
                        }
                        Some((oi, ..)) if oi != ifn => h.event(Ev { t, cat: "WiFi".into(), level: "info".into(), text: format!("{} roamed from {oi} to {ifn}", name(mac)), mac: Some(mac.clone()), port: None }),
                        _ => {}
                    }
                }
                for mac in old.keys().filter(|m| !rd.stations.contains_key(*m)) {
                    h.event(Ev { t, cat: "Clients".into(), level: "info".into(), text: format!("{} disconnected", name(mac)), mac: Some(mac.clone()), port: None });
                }
            }
            for (mac, (ifn, ..)) in &rd.stations {
                let e = h.seen.entry(mac.clone()).or_insert((t, t, ifn.clone()));
                e.1 = t;
                e.2 = ifn.clone();
            }
            if h.seen.len() > MAX_CLIENTS * 2 {
                let mut by_age: Vec<(String, u64)> = h.seen.iter().map(|(k, v)| (k.clone(), v.1)).collect();
                by_age.sort_by_key(|x| x.1);
                for (k, _) in by_age.iter().take(h.seen.len() - MAX_CLIENTS * 2) {
                    h.seen.remove(k);
                }
            }
            // wired clients: rates and hourly bytes only (joins/leaves come from DHCP/ARP elsewhere)
            let mut pw = lock(&self.prev_wired);
            if let Some((pt, _)) = prev.as_ref() {
                let dt = t.saturating_sub(*pt).max(1) as f64;
                for (mac, (down, up)) in &rd.wired {
                    if let Some((od, ou)) = pw.get(mac) {
                        let (dd, du) = (down.saturating_sub(*od), up.saturating_sub(*ou));
                        rates.insert(mac.clone(), json!({ "rx": dd as f64 * 8.0 / dt, "tx": du as f64 * 8.0 / dt }));
                        h.client_bytes(mac, t, dd, du);
                    }
                }
            }
            *pw = rd.wired.clone();
            *prev = Some((t, rd.stations.clone()));
        }
        let mut up = lock(&self.wan_up);
        if *up != Some(rd.wan_running) {
            if up.is_some() {
                let (level, text) = if rd.wan_running { ("info", "Internet connection is back") } else { ("error", "Internet connection is down (WAN link lost)") };
                h.event(Ev { t, cat: "System".into(), level: level.into(), text: text.into(), mac: None, port: None });
            }
            *up = Some(rd.wan_running);
        }
        let ms = *lock(&self.latency_ms);
        h.add(Point { t, rx: rd.rx, tx: rd.tx, cpu: rd.cpu, clients: rd.stations.len() as f64, ms, down: !rd.wan_running, mem: rd.mem, temp: rd.temp });
        drop(h);
        let frame = json!({ "t": t, "rx": rd.rx, "tx": rd.tx, "cpu": rd.cpu, "mem": rd.mem, "temp": rd.temp, "wanUp": rd.wan_running, "rate": rates });
        let mut f = lock(&self.frame);
        f.0 += 1;
        f.1 = frame.to_string();
        self.cv.notify_all();
    }

    /// A fresh snapshot: topology and port link history (both diff against what was stored before).
    pub fn observe(&self, t: u64, d: &Value) {
        let mut h = lock(&self.history);
        if d.get("neighbors").is_some() {
            h.topology(t, links_of(d));
        }
        if let Some(p) = ports_of(d) {
            h.port_states(t, p);
        }
        crate::wifiwatch::record(&mut h.radios, t, crate::wifiwatch::radios_of(d));
    }

    /// Blocks until a frame newer than `after` exists (or the timeout passes).
    pub fn next_frame(&self, after: u64, timeout: Duration) -> Option<(u64, String)> {
        let g = lock(&self.frame);
        let (g, _) = self.cv.wait_timeout_while(g, timeout, |f| f.0 <= after).unwrap_or_else(|e| e.into_inner());
        (g.0 > after).then(|| g.clone())
    }

    pub fn load(path: &Path) -> Live {
        let h = std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        Live { history: Mutex::new(h), ..Default::default() }
    }

    pub fn save(&self, path: &Path) {
        let h = lock(&self.history);
        if let Ok(b) = serde_json::to_vec(&*h) {
            let _ = write_private(path, &b);
        }
    }
}

/// Sampler thread: 2 s while someone watches, 15 s otherwise (history only). Own connection, so a
/// slow snapshot never stalls the live chart.
pub fn spawn(app: Arc<App>, path: PathBuf) {
    std::thread::spawn(move || {
        let mut conn: Option<Box<dyn Router + Send>> = None;
        let mut last_save = now();
        let mut last_err: Option<String> = None;
        while !app.gone() {
            let watching = *lock(&app.live.subscribers) > 0;
            if app.router_cfg().is_some() && app.snap.read().map(|s| s.data.is_some()).unwrap_or(false) {
                if conn.is_none() {
                    conn = app.open(As::Reader).ok();
                }
                let (wan_if, names) = {
                    let s = app.snap.read().unwrap_or_else(|e| e.into_inner()).data.clone(); // no lock held: the store is next
                    let d = s.as_deref();
                    let wan = d.and_then(|d| d["wan"].get(0)).and_then(|w| w["interface"].as_str()).unwrap_or("ether1").to_string();
                    let mut names: BTreeMap<String, String> = d
                        .and_then(|d| d["leases"].as_array())
                        .map(|a| a.iter().filter_map(|l| Some((l["mac-address"].as_str()?.to_string(), l["comment"].as_str().filter(|c| !c.is_empty()).or(l["host-name"].as_str())?.to_string()))).collect())
                        .unwrap_or_default();
                    names.extend(lock(&app.store).state.prefs.aliases.clone());
                    (wan, names)
                };
                if let Some(c) = conn.as_mut() {
                    match read(c.as_mut(), &wan_if) {
                        Ok(rd) => app.live.ingest(now(), rd, &names),
                        Err(e) => {
                            // say why once per distinct error, so a reconnect loop is visible without flooding the log
                            if last_err.as_deref() != Some(e.as_str()) {
                                eprintln!("tikontrol: live read failed, reconnecting: {e}");
                                last_err = Some(e);
                            }
                            conn = None
                        }
                    }
                }
            }
            if now() - last_save >= 300 {
                let days = retention_days(lock(&app.store).state.history_days);
                lock(&app.live.history).prune(now().saturating_sub(days * 86400));
                app.live.save(&path);
                last_save = now();
            }
            std::thread::sleep(Duration::from_secs(if watching { 2 } else { 15 }) * app.backoff());
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rd(st: &[(&str, &str, u64, u64)], up: bool) -> Reading {
        Reading { rx: 1000.0, tx: 500.0, cpu: 5.0, mem: 40.0, temp: None, wan_running: up, stations: st.iter().map(|(m, i, d, u)| (m.to_string(), (i.to_string(), *d, *u))).collect(), wired: Counters::new() }
    }

    #[test]
    fn rates_events_and_bytes() {
        let l = Live::default();
        let names: BTreeMap<String, String> = [("AA".to_string(), "Phone".to_string())].into();
        l.ingest(1000, rd(&[("AA", "wlan1", 0, 0)], true), &names);
        l.ingest(1002, rd(&[("AA", "wlan2", 2000, 1000), ("BB", "wlan1", 5, 5)], false), &names);
        l.ingest(1004, rd(&[("BB", "wlan1", 5, 5)], true), &names);
        let h = lock(&l.history);
        let texts: Vec<&str> = h.events.iter().map(|e| e.text.as_str()).collect();
        assert!(texts.contains(&"Phone roamed from wlan1 to wlan2"));
        assert!(texts.contains(&"BB joined for the first time (wlan1)"));
        assert!(texts.contains(&"Phone disconnected"));
        assert!(texts.contains(&"Internet connection is down (WAN link lost)"));
        assert!(texts.contains(&"Internet connection is back"));
        assert_eq!(h.clients["AA"].back().unwrap().1, 2000);
        drop(h);
        let (_, f) = l.next_frame(0, Duration::from_millis(1)).unwrap();
        let v: Value = serde_json::from_str(&f).unwrap();
        assert_eq!(v["rate"]["BB"]["rx"], 0.0);
    }

    #[test]
    fn wired_clients_get_rates_and_bytes_from_kid_control() {
        let r = |m: &str, d: &str, u: &str| -> Row { [("mac-address", m), ("bytes-down", d), ("bytes-up", u)].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect() };
        let st: Stations = [("AA".to_string(), ("wlan1".to_string(), 0, 0))].into();
        let w = wired_counters(&[r("aa", "5", "5"), r("CC", "100", "40"), [("bytes-down".to_string(), "1".to_string())].into()], &st);
        assert_eq!(w.len(), 1, "Wi-Fi stations and rows without a MAC are left out");
        assert_eq!(w["CC"], (100, 40));
        let l = Live::default();
        let mut a = rd(&[], true);
        a.wired = [("CC".to_string(), (100, 40))].into();
        l.ingest(100, a, &BTreeMap::new());
        let mut b = rd(&[], true);
        b.wired = [("CC".to_string(), (2100, 1040))].into();
        l.ingest(102, b, &BTreeMap::new());
        assert_eq!(lock(&l.history).clients["CC"].back().unwrap().1, 2000);
        let (_, f) = l.next_frame(0, Duration::from_millis(1)).unwrap();
        let v: Value = serde_json::from_str(&f).unwrap();
        assert_eq!(v["rate"]["CC"]["rx"], 8000.0);
    }

    #[test]
    fn counter_reset_is_not_negative() {
        let l = Live::default();
        l.ingest(10, rd(&[("AA", "w", 9000, 9000)], true), &BTreeMap::new());
        l.ingest(12, rd(&[("AA", "w", 10, 10)], true), &BTreeMap::new());
        assert_eq!(lock(&l.history).clients["AA"].back().unwrap().1, 0);
    }

    #[test]
    fn minutes_roll_up_and_rings_are_capped() {
        let mut h = History::default();
        for i in 0..(3 * 3600 / 30) {
            h.add(Point { t: 1_000_000 + i * 30, rx: 10.0, clients: 2.0, ..Default::default() });
        }
        assert!(h.minutes.len() >= 179);
        assert!(h.hours.len() >= 2);
        assert_eq!(h.minutes[0].rx, 10.0);
        let mut q = VecDeque::new();
        for i in 0..10 {
            push(&mut q, i, 3);
        }
        assert_eq!(q, [7, 8, 9]);
    }

    #[test]
    fn series_has_the_ui_shape() {
        let h = History::default();
        let s = h.series("1D");
        assert_eq!(s["t"].as_array().unwrap().len(), 96);
        assert!(s["rx"].as_array().unwrap().iter().all(Value::is_null), "no data is a gap, not a zero");
        assert_eq!(h.health().len(), 48);
        assert!(h.health().iter().all(|x| *x == "none"));
    }

    #[test]
    fn isp_status_counts_sampled_minutes_and_outages() {
        let m = |t: u64, down: bool| Point { t, down, ..Default::default() };
        assert_eq!(isp_status(&[], 1000)["uptime"], Value::Null);
        // 10 sampled minutes: a 2-minute outage, a gap (not counted), then a 1-minute outage
        let mut pts: Vec<Point> = (0..6).map(|i| m(6000 + i * 60, i == 2 || i == 3)).collect();
        pts.extend((0..4).map(|i| m(9000 + i * 60, i == 1)));
        let s = isp_status(&pts, 9300);
        assert_eq!(s["minutes"], 10);
        assert_eq!(s["downMinutes"], 3);
        assert_eq!(s["uptime"], 70.0);
        assert_eq!(s["since"], 6000);
        assert_eq!(s["count"], 2);
        assert_eq!(s["outages"][0], json!({ "start": 9060, "secs": 60, "ongoing": false }), "newest first");
        assert_eq!(s["outages"][1], json!({ "start": 6120, "secs": 120, "ongoing": false }));
        // a gap inside a down stretch splits it: tikontrol doesn't know what happened meanwhile
        assert_eq!(isp_status(&[m(0, true), m(600, true)], 700)["count"], 2);
        // still down at the last sample: ongoing, measured up to now
        let s = isp_status(&[m(0, false), m(60, true), m(120, true)], 200);
        assert_eq!(s["outages"][0], json!({ "start": 60, "secs": 140, "ongoing": true }));
        assert_eq!(s["uptime"], 33.33);
        // the sampler stopped long ago: not claimed as ongoing
        assert_eq!(isp_status(&[m(60, true)], 100_000)["outages"][0]["ongoing"], false);
    }

    #[test]
    fn top_clients_ranks_buckets_and_folds_the_rest() {
        let mut h = History::default();
        let t0 = 1_000 * 3600;
        h.client_bytes("AA", t0, 100, 10);
        h.client_bytes("AA", t0 + 3600, 50, 5);
        h.client_bytes("BB", t0 + 3600, 500, 0);
        h.client_bytes("CC", t0, 30, 0);
        h.client_bytes("DD", t0 + 7200, 0, 30);
        h.client_bytes("EE", t0 - 30 * 3600, 9_999, 9_999); // older than 24 h: left out
        h.client_bytes("FF", t0, 0, 0); // no bytes: left out
        let v = top_clients(&h.clients, t0 + 7200 + 59, 24, 2);
        assert_eq!(v["end"], t0 + 3 * 3600);
        assert_eq!(v["start"], t0 + 3 * 3600 - 24 * 3600);
        let macs: Vec<&str> = v["clients"].as_array().unwrap().iter().map(|c| c["mac"].as_str().unwrap()).collect();
        assert_eq!(macs, ["BB", "AA"]);
        assert_eq!(v["clients"][1]["down"], 150);
        assert_eq!(v["clients"][1]["up"], 15);
        assert_eq!(v["clients"][1]["buckets"], json!([{ "t": t0, "down": 100, "up": 10 }, { "t": t0 + 3600, "down": 50, "up": 5 }]));
        // CC and DD tie on 30 bytes; both go to other, bucketed by hour
        assert_eq!(v["other"]["count"], 2);
        assert_eq!(v["other"]["down"], 30);
        assert_eq!(v["other"]["up"], 30);
        assert_eq!(v["other"]["buckets"], json!([{ "t": t0, "down": 30, "up": 0 }, { "t": t0 + 7200, "down": 0, "up": 30 }]));
        // 7 days takes EE in; ties sort by MAC; top is capped
        let v = top_clients(&h.clients, t0 + 7200, client_window("7d").unwrap(), 1000);
        let macs: Vec<&str> = v["clients"].as_array().unwrap().iter().map(|c| c["mac"].as_str().unwrap()).collect();
        assert_eq!(macs, ["EE", "BB", "AA", "CC", "DD"]);
        assert_eq!(v["other"]["count"], 0);
        assert_eq!(top_clients(&h.clients, t0, 24, 0)["clients"].as_array().unwrap().len(), 1, "top 0 means at least one");
        let many: BTreeMap<String, VecDeque<(u64, u64, u64)>> = (0..30).map(|i| (format!("M{i:02}"), [(t0, 1, 1)].into())).collect();
        let v = top_clients(&many, t0, 24, 1000);
        assert_eq!(v["clients"].as_array().unwrap().len(), MAX_TOP);
        assert_eq!(v["other"]["count"], 30 - MAX_TOP);
        assert_eq!(top_clients(&BTreeMap::new(), t0, 24, 8)["clients"], json!([]));
        assert_eq!(client_window("24h"), Some(24));
        assert_eq!(client_window("30d"), None);
    }

    fn link(i: &str, id: &str, mac: &str) -> Link {
        Link { interface: i.into(), identity: id.into(), mac: mac.into(), board: "hAP ax2".into(), address: "192.0.2.2".into() }
    }

    #[test]
    fn topology_stores_changes_only_and_names_them() {
        let mut h = History::default();
        let (a, b) = (link("ether2,bridge", "switch-1", "AA:BB:CC:00:00:01"), link("ether3", "", "AA:BB:CC:00:00:02"));
        h.topology(100, vec![b.clone(), a.clone()]);
        assert_eq!(h.topo.len(), 1);
        assert!(h.events.is_empty(), "the first set is the baseline");
        assert_eq!(h.topo[0].links, [a.clone(), b.clone()], "sorted");
        h.topology(130, vec![a.clone(), b.clone(), a.clone()]);
        assert_eq!(h.topo.len(), 1, "same set (order and duplicates don't count): nothing stored");
        h.topology(160, vec![a.clone()]);
        h.topology(190, vec![a.clone(), link("ether4", "ap-2", "AA:BB:CC:00:00:03")]);
        assert_eq!(h.topo.iter().map(|s| s.t).collect::<Vec<_>>(), [100, 160, 190]);
        let texts: Vec<&str> = h.events.iter().map(|e| e.text.as_str()).collect();
        assert_eq!(texts, ["AA:BB:CC:00:00:02 disappeared from ether3", "AA:BB:CC:00:00:03 appeared on ether4"], "the MAC, never the announced name");
        assert_eq!(h.events[1].mac.as_deref(), Some("AA:BB:CC:00:00:03"));
        assert!(h.events.iter().all(|e| e.cat == "Topology" && e.port.is_none()));
        h.topology(220, vec![]);
        let last: Vec<&str> = h.events.iter().rev().take(2).map(|e| e.text.as_str()).collect();
        assert_eq!(last, ["AA:BB:CC:00:00:03 disappeared from ether4", "AA:BB:CC:00:00:01 disappeared from ether2"], "the port, not the bridge");
        // capped, and retention keeps the newest set however old it is
        for i in 0..(MAX_TOPO as u64 + 10) {
            h.topology(1000 + i, if i % 2 == 0 { vec![a.clone()] } else { vec![] });
        }
        assert_eq!(h.topo.len(), MAX_TOPO);
        let many = |n: u64| (0..MAX_LINKS as u64).map(|i| link(&format!("ether{}", n * 1000 + i), "x", "AA:BB:CC:00:00:09")).collect::<Vec<_>>();
        let mut big = History::default();
        for n in 0..(MAX_TOPO_LINKS / MAX_LINKS + 5) as u64 {
            big.topology(n, many(n));
        }
        assert!(big.topo.iter().map(|s| s.links.len()).sum::<usize>() <= MAX_TOPO_LINKS);
        big.topology(99_999, (0..MAX_LINKS as u64 + 50).map(|i| link(&format!("e{i}"), "", "")).collect());
        assert_eq!(big.topo.back().unwrap().links.len(), MAX_LINKS);
        h.prune(u64::MAX);
        assert_eq!(h.topo.len(), 1);
        h.prune(u64::MAX);
        assert_eq!(h.topo.len(), 1);
        let json = serde_json::to_value(&h.topo).unwrap();
        assert_eq!(json[0]["links"].as_array().unwrap().len(), h.topo[0].links.len());
        if let Some(l) = json[0]["links"].get(0) {
            assert_eq!(l.as_object().unwrap().keys().collect::<Vec<_>>(), ["address", "board", "identity", "interface", "mac"]);
        }
    }

    #[test]
    fn port_changes_become_one_event_each() {
        let st = |r: bool, rate: &str| PortState { running: r, rate: rate.into() };
        let ports = |v: &[(&str, PortState)]| v.iter().map(|(n, s)| (n.to_string(), s.clone())).collect::<BTreeMap<_, _>>();
        let mut h = History::default();
        h.port_states(10, ports(&[("ether2", st(true, "1Gbps")), ("ether3", st(true, "1Gbps"))]));
        assert!(h.events.is_empty(), "first reading is the baseline");
        h.port_states(20, ports(&[("ether2", st(true, "1Gbps")), ("ether3", st(false, ""))]));
        h.port_states(30, ports(&[("ether2", st(true, "")), ("ether3", st(false, ""))]));
        h.port_states(40, ports(&[("ether2", st(true, "100Mbps")), ("ether3", st(true, "1Gbps")), ("ether4", st(false, ""))]));
        h.port_states(50, ports(&[("ether2", st(true, "100Mbps")), ("ether3", st(true, "1Gbps")), ("ether4", st(true, "10Gbps"))]));
        // up without a rate, then the rate shows up: recorded, no "changed speed" from an unknown one
        h.port_states(60, ports(&[("ether5", st(false, ""))]));
        h.port_states(70, ports(&[("ether5", st(true, ""))]));
        h.port_states(80, ports(&[("ether5", st(true, "1Gbps"))]));
        assert_eq!(h.ports["ether5"].rate, "1Gbps");
        assert_eq!(h.events.back().unwrap().text, "ether5 is up");
        h.events.retain(|e| e.port.as_deref() != Some("ether5"));
        let ev: Vec<(&str, &str, Option<&str>)> = h.events.iter().map(|e| (e.level.as_str(), e.text.as_str(), e.port.as_deref())).collect();
        assert_eq!(ev, [
            ("warning", "ether3 went down", Some("ether3")),
            ("info", "ether2 changed speed 1Gbps → 100Mbps", Some("ether2")),
            ("info", "ether3 is up at 1Gbps", Some("ether3")),
            ("info", "ether4 is up at 10Gbps", Some("ether4")),
        ]);
        assert!(h.events.iter().all(|e| e.cat == "Ports" && e.mac.is_none()));
        let e = serde_json::to_value(&h.events[0]).unwrap();
        assert_eq!(e["port"], "ether3");
        assert!(serde_json::to_value(Ev { t: 1, cat: "System".into(), level: "info".into(), text: "x".into(), mac: None, port: None }).unwrap().get("port").is_none());
    }

    #[test]
    fn a_neighbour_flood_is_capped_and_cannot_evict_known_links() {
        let mut h = History::default();
        let real: Vec<Link> = (0..5).map(|i| link(&format!("ether{i}"), "real", &format!("AA:BB:CC:00:01:{i:02X}"))).collect();
        h.topology(1, real.clone());
        // a host spoofing MNDP/LLDP: hundreds of neighbours that sort before the real ones
        let mut flood: Vec<Link> = (0..300).map(|i| link("a-spoof", "", &format!("02:00:00:00:{:02X}:{:02X}", i / 256, i % 256))).collect();
        flood.extend(real.iter().cloned());
        h.topology(2, flood);
        let snap = h.topo.back().unwrap();
        assert_eq!(snap.links.len(), MAX_LINKS);
        assert!(real.iter().all(|l| snap.links.contains(l)), "known neighbours are kept first");
        let topo: Vec<&Ev> = h.events.iter().filter(|e| e.cat == "Topology").collect();
        assert_eq!(topo.len(), MAX_TOPO_EVENTS + 1);
        assert_eq!(topo.last().unwrap().text, format!("and {} more neighbour changes", MAX_LINKS - 5 - MAX_TOPO_EVENTS));
        assert!(topo.last().unwrap().mac.is_none());
        // a link without a MAC is named generically
        let mut g = History::default();
        g.topology(1, vec![]);
        g.topology(2, vec![link("ether9", "printer", "")]);
        assert_eq!(g.events[0].text, "A neighbour appeared on ether9");
    }

    #[test]
    fn admin_events_survive_a_full_ring() {
        let mut h = History::default();
        let ev = |t: u64, cat: &str| Ev { t, cat: cat.into(), level: "info".into(), text: format!("{cat} {t}"), mac: None, port: None };
        h.event(ev(0, "Admin"));
        h.event(ev(1, "Clients"));
        h.event(ev(2, "Admin"));
        for t in 3..(MAX_EVENTS as u64 * 3) {
            h.event(ev(t, "Topology"));
        }
        assert_eq!(h.events.len(), MAX_EVENTS);
        assert_eq!(h.events.iter().filter(|e| e.cat == "Admin").map(|e| e.t).collect::<Vec<_>>(), [0, 2]);
        assert!(h.events.iter().all(|e| e.cat != "Clients"), "the oldest non-Admin events go first");
        let mut a = History::default();
        for t in 0..(MAX_EVENTS as u64 + 5) {
            a.event(ev(t, "Admin"));
        }
        assert_eq!((a.events.len(), a.events[0].t), (MAX_EVENTS, 5), "only Admin events: the oldest goes");
    }

    #[test]
    fn snapshot_feeds_topology_and_ports() {
        let d = json!({
            "neighbors": [{ "interface": "ether2,bridge", "identity": 1234, "mac-address": "aa:bb:cc:00:00:01", "board": "CRS310", "address": "192.0.2.3", "version": "7.20" }],
            "ethernet": [{ "name": "ether1", "running": true, "disabled": false }, { "name": "ether2", "running": false, "disabled": false }, { "name": "ether5", "running": false, "disabled": true }],
            "etherMon": [{ "name": "ether1", "status": "link-ok", "rate": "2.5Gbps" }],
        });
        assert_eq!(links_of(&d), [Link { interface: "ether2,bridge".into(), identity: "1234".into(), mac: "AA:BB:CC:00:00:01".into(), board: "CRS310".into(), address: "192.0.2.3".into() }]);
        let p = ports_of(&d).unwrap();
        assert_eq!(p.keys().collect::<Vec<_>>(), ["ether1", "ether2"], "disabled ports are left out");
        assert_eq!(p["ether1"], PortState { running: true, rate: "2.5Gbps".into() });
        assert_eq!(ports_of(&json!({})), None);
        let l = Live::default();
        l.observe(10, &d);
        l.observe(20, &json!({ "ethernet": [{ "name": "ether1", "running": false }] }));
        let h = lock(&l.history);
        assert_eq!(h.topo.len(), 1, "a snapshot without the neighbour key leaves topology alone");
        assert_eq!(h.events.back().unwrap().text, "ether1 went down");
    }

    #[test]
    fn temperature_prefers_cpu_sensor() {
        use crate::ros::queries::tests::row;
        assert_eq!(temperature(&[row(&[("name", "voltage"), ("value", "24.1")]), row(&[("name", "board-temperature1"), ("value", "41")]), row(&[("name", "cpu-temperature"), ("value", "52")])]), Some(52.0));
        assert_eq!(temperature(&[row(&[("name", "board-temperature1"), ("value", "41")])]), Some(41.0));
        assert_eq!(temperature(&[row(&[("name", "fan1-speed"), ("value", "x")])]), None);
    }

    #[test]
    fn pair_parses_counters() {
        assert_eq!(pair(Some(&"12,34".to_string())), (12, 34));
        assert_eq!(pair(None), (0, 0));
        assert_eq!(pair(Some(&"x".to_string())), (0, 0));
    }
}
