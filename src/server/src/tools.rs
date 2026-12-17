//! Diagnostics that change nothing: ping, traceroute and a DNS cache lookup. They run as the reader
//! (its `test` policy allows ping and traceroute), so they work in read-only mode too.
//!
//! Only typed commands with a validated host are run: there is no way to pass arbitrary RouterOS
//! commands. Each session may start one tool every two seconds. Packet capture (`/tool/sniffer`) is
//! not offered: it needs the `sniff` policy, which the reader must not have. The console is the same:
//! only vetted reads from `queries::console`, never writes, always over the reader connection.

use crate::api::body;
use crate::app::{lock, App, As};
use crate::auth::Session;
use crate::http::{Req, Resp};
use crate::intents::system::host;
use crate::intents::vpn::{site_export, site_name, OVPN_CA_FILE};
use crate::ros::cmd::Cmd;
use crate::ros::conn::Row;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const MIN_GAP: Duration = Duration::from_secs(2);
pub const MAX_COUNT: u8 = 10;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ping {
    host: String,
    #[serde(default = "four")]
    count: u8,
}
fn four() -> u8 {
    4
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Host {
    host: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Name {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    command: String,
}

fn last_run() -> &'static Mutex<HashMap<String, Instant>> {
    static M: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    M.get_or_init(Mutex::default)
}

/// Ok, or the seconds to wait. Keyed by the session's CSRF token, which is unique per session.
fn limit(key: &str, now: Instant) -> Result<(), u64> {
    let mut m = lock(last_run());
    if m.len() > 1000 {
        m.retain(|_, t| now.duration_since(*t) < MIN_GAP);
    }
    if let Some(t) = m.get(key) {
        let gap = now.duration_since(*t);
        if gap < MIN_GAP {
            return Err((MIN_GAP - gap).as_secs().max(1));
        }
    }
    m.insert(key.to_string(), now);
    Ok(())
}

/// Keeps only the named fields, so nothing unexpected reaches the browser.
pub(crate) fn pick(rows: Vec<Row>, keys: &[&str]) -> Value {
    Value::Array(rows.into_iter().map(|r| Value::Object(keys.iter().filter_map(|k| r.get(*k).map(|v| (k.to_string(), json!(v)))).collect::<Map<_, _>>())).collect())
}

const PING_KEYS: &[&str] = &["seq", "host", "size", "ttl", "time", "status", "sent", "received", "packet-loss", "min-rtt", "avg-rtt", "max-rtt"];
const TRACE_KEYS: &[&str] = &["address", "loss", "sent", "last", "avg", "best", "worst", "status"];
const DNS_KEYS: &[&str] = &["name", "type", "data", "ttl"];

pub fn route(app: &Arc<App>, req: &Req, s: &Session) -> Option<Resp> {
    let tool = req.path.strip_prefix("/api/v1/tools/")?;
    if !matches!(tool, "ping" | "traceroute" | "dns" | "console" | "wifi-scan" | "cable-test" | "export" | "ovpn-bundle") {
        return None;
    }
    if tool == "export" {
        return Some(export(app, req, s));
    }
    if tool == "ovpn-bundle" {
        return Some(ovpn_bundle(app, req, s));
    }
    if tool == "console" && req.method == "GET" {
        return Some(Resp::json(200, &json!(crate::ros::queries::console_commands())));
    }
    if req.method != "POST" {
        return Some(Resp::error(405, "use POST"));
    }
    if tool == "wifi-scan" {
        return Some(wifi_scan(app, req, s));
    }
    if tool == "cable-test" {
        return Some(cable_test(app, req, s));
    }
    Some(run(app, req, s, tool))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scan {
    package: crate::intents::wifi::Pkg,
    interface: String,
    #[serde(default = "five")]
    duration: u8,
    /// the browser showed the "clients disconnect" warning and the user agreed
    confirm: bool,
}
fn five() -> u8 {
    5
}

pub const MAX_SCAN_SECS: u8 = 10;
pub(crate) const SCAN_KEYS: &[&str] = &["address", "ssid", "channel", "signal", "signal-strength", "noise-floor", "snr", "security", "radio-name"];

/// Neighbour scan: takes the radio off-channel, so every client on it disconnects for the duration.
/// Not a config change (nothing to revert), but disruptive: admin only, the writer connection (so
/// read-only mode can't run it), an explicit confirm, at most 10 s (under the API read timeout).
fn wifi_scan(app: &Arc<App>, req: &Req, s: &Session) -> Resp {
    let b: Scan = match body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    if !b.confirm {
        return Resp::error(400, "a scan disconnects every client on the radio: confirm it first");
    }
    if !(1..=MAX_SCAN_SECS).contains(&b.duration) {
        return Resp::error(400, &format!("duration must be 1-{MAX_SCAN_SECS} seconds"));
    }
    let i = match crate::apply::ros_name(&b.interface) {
        Ok(i) if !i.contains(' ') => i,
        _ => return Resp::error(400, "invalid interface name"),
    };
    if let Err(e) = crate::features::can_write(app, s) {
        return Resp::error(403, e);
    }
    if let Err(wait) = limit(&s.csrf, Instant::now()) {
        return Resp::error(429, "one diagnostic at a time: wait a moment").with("retry-after", wait.to_string());
    }
    let cmd = Cmd::new(&format!("{}/scan", b.package.path())).arg(".id", &i).arg("duration", &format!("{}s", b.duration)).proplist(SCAN_KEYS);
    let rows = crate::features::writer(app, s).and_then(|mut r| r.run(&cmd));
    match rows {
        Ok(rows) => {
            let rows = pick(latest(rows), SCAN_KEYS);
            // a scan the user ran anyway also feeds the rogue AP check (wifiwatch.rs): no extra scan for that
            crate::wifiwatch::remember(&app.site, &i, &rows, None);
            Resp::json(200, &json!({ "tool": "wifi-scan", "command": cmd.to_cli(), "rows": rows, "note": "SSIDs and names come from other devices: shown as text only." }))
        }
        Err(e) => Resp::error(502, &e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CableTest {
    interface: String,
    /// the browser showed the "link goes down" warning and the user agreed
    confirm: bool,
}

const CABLE_KEYS: &[&str] = &["name", "status", "cable-pairs"];

/// Cable test on one copper port: the PHY sends test pulses, so the link drops for a few seconds and everything on
/// the port loses the network. Same guard as the Wi-Fi scan: admin, read-write mode, the writer connection (which
/// RouterOS policy it needs is unverified: write and test cover it), an explicit confirm, one run with `once`.
fn cable_test(app: &Arc<App>, req: &Req, s: &Session) -> Resp {
    let b: CableTest = match body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    if !b.confirm {
        return Resp::error(400, "a cable test takes the port's link down for a few seconds: confirm it first");
    }
    let Ok(i) = crate::intents::networks::ifname(&b.interface) else {
        return Resp::error(400, "invalid interface name");
    };
    if let Err(e) = crate::features::can_write(app, s) {
        return Resp::error(403, e);
    }
    // the port must be in the router's own ethernet list, and copper by its default name (a renamed cage is still a cage)
    let ports = app.open(As::Reader).and_then(|mut r| r.run(&Cmd::new("/interface/ethernet/print").proplist(&["name", "default-name"]).query("name", &i)));
    let port = match ports {
        Ok(rows) => rows.into_iter().find(|x| x.get("name") == Some(&i)),
        Err(e) => return Resp::error(502, &e),
    };
    let Some(port) = port else {
        return Resp::error(404, "no ethernet port by that name on this router");
    };
    let dn = port.get("default-name").filter(|d| !d.is_empty()).unwrap_or(&i).clone();
    if crate::ros::queries::is_cage(&dn) {
        return Resp::error(400, "cable tests are for copper ports: an SFP cage reports its module under transceiver details");
    }
    let combo = crate::ros::queries::is_sfp(&dn);
    // per admin, not per session: a second tab or sign-in can't run tests back to back
    if let Err(wait) = limit(&format!("cable-test:{}", s.user), Instant::now()) {
        return Resp::error(429, "one cable test at a time: wait a moment").with("retry-after", wait.to_string());
    }
    let cmd = Cmd::new("/interface/ethernet/cable-test").arg("numbers", &i).arg("once", "").proplist(CABLE_KEYS);
    match crate::features::writer(app, s).and_then(|mut r| r.run(&cmd)) {
        Ok(rows) => Resp::json(200, &json!({ "tool": "cable-test", "command": cmd.to_cli(), "rows": pick(rows, CABLE_KEYS), "note": if combo { "Combo port: the test only means something while the copper jack is in use, not a module." } else { "Pair results depend on the port's PHY: some ports only report link-ok or no-link." } })),
        Err(e) => Resp::error(502, &e),
    }
}

pub const EXPORT_CHUNK: usize = 32 * 1024;
pub const EXPORT_MAX: usize = 4 * 1024 * 1024;

/// Only tikontrol's own text exports: `[disk/]tik-<name>.rsc`, and exactly the public certificate of
/// tikontrol's OpenVPN CA (`cert_export_tik-ovpn-ca.crt`). Full `.backup` files, `.key` and `.p12` files
/// hold passwords and keys, so they never leave the router through tikontrol.
pub fn export_name(n: &str) -> Result<&str, String> {
    if n == OVPN_CA_FILE {
        return Ok(n);
    }
    let (dir, file) = n.rsplit_once('/').map_or(("", n), |(d, f)| (d, f));
    let dir_ok = dir.is_empty() || (dir.len() <= 32 && dir.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    let stem = file.strip_prefix("tik-").and_then(|f| f.strip_suffix(".rsc"));
    match stem {
        Some(st) if dir_ok && !st.is_empty() && st.len() <= 40 && st.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') => Ok(n),
        _ => Err(format!("only tikontrol's own exports (tik-*.rsc) and {OVPN_CA_FILE} can be downloaded")),
    }
}

/// Reads a router file in chunks with `/file/read` (RouterOS 7.13+), capped at EXPORT_MAX.
pub fn read_file(r: &mut dyn crate::ros::conn::Router, name: &str) -> Result<Vec<u8>, String> {
    let mut out: Vec<u8> = Vec::new();
    loop {
        let cmd = Cmd::new("/file/read").arg("file", name).arg("offset", &out.len().to_string()).arg("chunk-size", &EXPORT_CHUNK.to_string());
        let rows = r.run(&cmd)?;
        let data = rows.iter().find_map(|row| row.get("data")).map(|d| d.as_bytes().to_vec()).unwrap_or_default();
        let n = data.len();
        out.extend_from_slice(&data);
        if out.len() > EXPORT_MAX {
            return Err("the file is larger than 4 MB".into());
        }
        if n < EXPORT_CHUNK {
            return Ok(out);
        }
    }
}

/// A certificate download must be exactly PEM certificates: anything else (a private key, an encrypted
/// key, a file someone replaced) is refused, so a key can't leave the router even by mistake.
pub fn public_pem(b: &[u8]) -> bool {
    let Ok(t) = std::str::from_utf8(b) else { return false };
    let t = t.trim();
    let armour = |l: &str| l == "-----BEGIN CERTIFICATE-----" || l == "-----END CERTIFICATE-----";
    t.starts_with("-----BEGIN CERTIFICATE-----") && t.ends_with("-----END CERTIFICATE-----") && t.lines().map(str::trim).all(|l| armour(l) || l.bytes().all(|c| c.is_ascii_alphanumeric() || b"+/=".contains(&c)))
}

/// GET /api/v1/tools/export?name=tik-auto.rsc: downloads one of tikontrol's configuration exports, or
/// the public certificate of its OpenVPN CA. Admin only. RouterOS leaves secrets out of `/export` unless
/// `show-sensitive` is given, which tikontrol never does. `/file/read` needs the `ftp` policy, which also lets a
/// user write and delete files (checked on CHR), so it is read over the writer, never the reader: read-only
/// mode can't download.
fn export(app: &Arc<App>, req: &Req, s: &Session) -> Resp {
    if req.method != "GET" {
        return Resp::error(405, "use GET");
    }
    if s.role != crate::store::Role::Admin {
        return Resp::error(403, "admin role required");
    }
    let name = req.param("name").unwrap_or_default();
    let name = match export_name(&name) {
        Ok(n) => n.to_string(),
        Err(e) => return Resp::error(400, &e),
    };
    if app.demo.is_some() {
        return Resp::error(409, "demo mode: downloads need a real router");
    }
    if let Err(wait) = limit(&s.csrf, Instant::now()) {
        return Resp::error(429, "one download at a time: wait a moment").with("retry-after", wait.to_string());
    }
    if crate::features::can_write(app, s).is_err() {
        return Resp::error(403, "downloading a file needs the write user: RouterOS only lets users with the ftp policy read files, and the read-only user must not have it");
    }
    match crate::features::writer(app, s).and_then(|mut r| read_file(&mut *r, &name)) {
        Ok(b) if b.is_empty() => Resp::error(404, "the file is empty"),
        Err(e) if e.contains("not enough permissions") => Resp::error(502, "the write user may not read files: add the ftp policy to its group (/user/group set tikontrol-write policy=read,write,api,test,ftp)"),
        Ok(b) if name == OVPN_CA_FILE && !public_pem(&b) => Resp::error(502, "the file is not a plain PEM certificate, so it was not downloaded"),
        Ok(b) if name == OVPN_CA_FILE => Resp::new(200, "application/x-pem-file", b).with("content-disposition", format!("attachment; filename=\"{OVPN_CA_FILE}\"")).with("cache-control", "no-store".into()).with("x-content-type-options", "nosniff".into()),
        Ok(b) => {
            let file = name.rsplit('/').next().unwrap_or("tik-export.rsc").to_string();
            Resp::new(200, "text/plain; charset=utf-8", b).with("content-disposition", format!("attachment; filename=\"{file}\"")).with("cache-control", "no-store".into()).with("x-content-type-options", "nosniff".into())
        }
        Err(e) => Resp::error(502, &e),
    }
}

/// A private key that is encrypted: PKCS#8 (`ENCRYPTED PRIVATE KEY`) or the traditional PEM form with
/// `Proc-Type: 4,ENCRYPTED`. Anything else (a plain key, other text) is refused.
pub fn encrypted_key(b: &[u8]) -> bool {
    let Ok(t) = std::str::from_utf8(b) else { return false };
    let t = t.trim();
    let b64 = |l: &str| l.bytes().all(|c| c.is_ascii_alphanumeric() || b"+/=".contains(&c));
    if let Some(body) = t.strip_prefix("-----BEGIN ENCRYPTED PRIVATE KEY-----").and_then(|r| r.strip_suffix("-----END ENCRYPTED PRIVATE KEY-----")) {
        return body.lines().map(str::trim).all(b64);
    }
    let traditional = ["RSA", "EC"].iter().find_map(|k| t.strip_prefix(&format!("-----BEGIN {k} PRIVATE KEY-----")).and_then(|r| r.strip_suffix(&format!("-----END {k} PRIVATE KEY-----"))));
    traditional.is_some_and(|body| {
        let lines: Vec<&str> = body.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        lines.first() == Some(&"Proc-Type: 4,ENCRYPTED") && lines.get(1).is_some_and(|l| l.starts_with("DEK-Info: ") && l[10..].bytes().all(|c| c.is_ascii_alphanumeric() || b"-,".contains(&c))) && lines[2..].iter().all(|l| b64(l))
    })
}

/// GET /api/v1/tools/ovpn-bundle?name=<name>: one PEM file for the other site of an OpenVPN site-to-site link: the
/// CA's public certificate, the site's certificate and its private key, which RouterOS encrypted with the
/// passphrase given when it was exported (`ovpn-client-certificate`). A key that isn't encrypted is never sent.
/// Admin only, read over the writer like `export` (files need the ftp policy).
fn ovpn_bundle(app: &Arc<App>, req: &Req, s: &Session) -> Resp {
    if req.method != "GET" {
        return Resp::error(405, "use GET");
    }
    if s.role != crate::store::Role::Admin {
        return Resp::error(403, "admin role required");
    }
    let Ok(site) = site_name(&req.param("name").unwrap_or_default()) else { return Resp::error(400, "invalid site name") };
    if app.demo.is_some() {
        return Resp::error(409, "demo mode: downloads need a real router");
    }
    if let Err(wait) = limit(&s.csrf, Instant::now()) {
        return Resp::error(429, "one download at a time: wait a moment").with("retry-after", wait.to_string());
    }
    if crate::features::can_write(app, s).is_err() {
        return Resp::error(403, "downloading a file needs the write user: RouterOS only lets users with the ftp policy read files, and the read-only user must not have it");
    }
    let file = site_export(&site);
    type Three = (Vec<u8>, Vec<u8>, Vec<u8>);
    let read = |r: &mut dyn crate::ros::conn::Router| -> Result<Three, String> { Ok((read_file(r, OVPN_CA_FILE)?, read_file(r, &format!("{file}.crt"))?, read_file(r, &format!("{file}.key"))?)) };
    match crate::features::writer(app, s).and_then(|mut r| read(&mut *r)) {
        Err(e) if e.contains("not enough permissions") => Resp::error(502, "the write user may not read files: add the ftp policy to its group"),
        Err(e) => Resp::error(502, &e),
        Ok((ca, crt, key)) if ca.is_empty() || crt.is_empty() || key.is_empty() => Resp::error(404, "the exported files are missing: create the client certificate again"),
        Ok((ca, crt, _)) if !public_pem(&ca) || !public_pem(&crt) => Resp::error(502, "a certificate file is not a plain PEM certificate, so nothing was downloaded"),
        Ok((_, _, key)) if !encrypted_key(&key) => Resp::error(502, "the key file is not encrypted with a passphrase, so it was not downloaded"),
        Ok((ca, crt, key)) => {
            let mut b = Vec::new();
            for part in [ca, crt, key] {
                b.extend_from_slice(String::from_utf8_lossy(&part).trim().as_bytes());
                b.push(b'\n');
            }
            Resp::new(200, "application/x-pem-file", b).with("content-disposition", format!("attachment; filename=\"tik-ovpn-site-{site}.pem\"")).with("cache-control", "no-store".into()).with("x-content-type-options", "nosniff".into())
        }
    }
}

/// A scan streams updates per access point: keep the last row for each address, in first-seen order.
pub(crate) fn latest(rows: Vec<Row>) -> Vec<Row> {
    let mut out: Vec<Row> = vec![];
    for r in rows.into_iter().take(2000) {
        match out.iter().position(|o| o.get("address").is_some() && o.get("address") == r.get("address")) {
            Some(n) => out[n] = r,
            None if out.len() < 200 => out.push(r),
            None => {}
        }
    }
    out
}

fn run(app: &Arc<App>, req: &Req, s: &Session, tool: &str) -> Resp {
    let (cmd, keys, note) = match tool {
        "ping" => {
            let b: Ping = match body(req) {
                Ok(b) => b,
                Err(r) => return r,
            };
            if b.count == 0 || b.count > MAX_COUNT {
                return Resp::error(400, &format!("count must be 1-{MAX_COUNT}"));
            }
            let h = match host(&b.host) {
                Ok(h) => h,
                Err(e) => return Resp::error(400, &e),
            };
            (Cmd::new("/ping").arg("address", &h).arg("count", &b.count.to_string()), PING_KEYS, None)
        }
        "traceroute" => {
            let b: Host = match body(req) {
                Ok(b) => b,
                Err(r) => return r,
            };
            let h = match host(&b.host) {
                Ok(h) => h,
                Err(e) => return Resp::error(400, &e),
            };
            (Cmd::new("/tool/traceroute").arg("address", &h).arg("count", "1").arg("max-hops", "20"), TRACE_KEYS, None)
        }
        "console" => {
            let b: Command = match body(req) {
                Ok(b) => b,
                Err(r) => return r,
            };
            match crate::ros::queries::console(&b.command) {
                Ok((c, keys)) => (c, keys, Some("Read-only console: runs as the reader with a fixed field list.")),
                Err(e) => return Resp::error(400, &e),
            }
        }
        _ => {
            let b: Name = match body(req) {
                Ok(b) => b,
                Err(r) => return r,
            };
            let n = match crate::apply::dns_name(&b.name) {
                Ok(n) => n,
                Err(e) => return Resp::error(400, &e),
            };
            // `:resolve` is script-only and needs more than the reader may have: look in the cache instead
            (Cmd::new("/ip/dns/cache/print").proplist(DNS_KEYS).query("name", &n), DNS_KEYS, Some("From the router's DNS cache: empty means nobody looked this name up recently."))
        }
    };
    if app.demo.is_some() {
        return Resp::error(409, "demo mode: diagnostics need a real router");
    }
    if let Err(wait) = limit(&s.csrf, Instant::now()) {
        return Resp::error(429, "one diagnostic at a time: wait a moment").with("retry-after", wait.to_string());
    }
    // own connection, so a 10-second ping doesn't hold up the poller
    let rows = app.open(As::Reader).and_then(|mut r| r.run(&cmd));
    match rows {
        Ok(rows) => Resp::json(200, &json!({ "tool": tool, "command": cmd.to_cli(), "rows": pick(rows, keys), "note": note })),
        Err(e) => Resp::error(502, &e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::handle;
    use crate::api::tests::{admin_session, req, with_session};
    use crate::app::tests::app_with_router;
    use crate::store::Mode;

    #[test]
    fn rate_limit_is_per_session() {
        let now = Instant::now();
        assert!(limit("rl-a", now).is_ok());
        assert!(limit("rl-a", now + Duration::from_millis(500)).is_err());
        assert!(limit("rl-b", now).is_ok());
        assert!(limit("rl-a", now + MIN_GAP).is_ok());
    }

    #[test]
    fn tools_validate_and_run_as_the_reader() {
        let app = Arc::new(app_with_router("read,api,test", Mode::ReadOnly));
        let (c, csrf) = admin_session(&app);
        let call = |p: &str, b: &str| handle(&app, with_session(req("POST", p, b), &c, &csrf)).status;
        assert_eq!(call("/api/v1/tools/ping", r#"{"host":"192.0.2.1; /system/reboot"}"#), 400);
        assert_eq!(call("/api/v1/tools/ping", r#"{"host":"192.0.2.1","count":50}"#), 400);
        assert_eq!(call("/api/v1/tools/ping", r#"{"host":"x","extra":1}"#), 400);
        assert_eq!(call("/api/v1/tools/dns", r#"{"name":"a b"}"#), 400);
        assert_eq!(call("/api/v1/tools/ping", r#"{"host":"192.0.2.1","count":2}"#), 200);
        assert_eq!(call("/api/v1/tools/traceroute", r#"{"host":"example.com"}"#), 429);
        assert_eq!(handle(&app, with_session(req("GET", "/api/v1/tools/ping", ""), &c, &csrf)).status, 405);
        assert_eq!(handle(&app, req("POST", "/api/v1/tools/ping", r#"{"host":"192.0.2.1"}"#)).status, 401);
    }

    #[test]
    fn wifi_scan_needs_confirm_a_short_duration_and_write_access() {
        let app = Arc::new(app_with_router("read,api,test", Mode::ReadOnly));
        let (c, csrf) = admin_session(&app);
        let call = |b: &str| handle(&app, with_session(req("POST", "/api/v1/tools/wifi-scan", b), &c, &csrf)).status;
        assert_eq!(call(r#"{"package":"wireless","interface":"wlan1","confirm":false}"#), 400);
        assert_eq!(call(r#"{"package":"wireless","interface":"wlan1","duration":60,"confirm":true}"#), 400);
        assert_eq!(call(r#"{"package":"wireless","interface":"wlan1\"; /system/reboot","confirm":true}"#), 400);
        assert_eq!(call(r#"{"package":"other","interface":"wlan1","confirm":true}"#), 400);
        // read-only mode: refused before anything reaches the router
        assert_eq!(call(r#"{"package":"wireless","interface":"wlan1","confirm":true}"#), 403);
    }

    #[test]
    fn cable_test_needs_confirm_a_copper_port_and_write_access() {
        let app = Arc::new(app_with_router("read,api,test", Mode::ReadOnly));
        let (c, csrf) = admin_session(&app);
        let call = |b: &str| handle(&app, with_session(req("POST", "/api/v1/tools/cable-test", b), &c, &csrf)).status;
        assert_eq!(call(r#"{"interface":"ether2","confirm":false}"#), 400);
        assert_eq!(call(r#"{"interface":"ether2"}"#), 400);
        assert_eq!(call(r#"{"interface":"ether2\"; /system/reboot","confirm":true}"#), 400);
        assert_eq!(call(r#"{"interface":"ether2 once","confirm":true}"#), 400);
        assert_eq!(call(r#"{"interface":"ether2","confirm":true,"extra":1}"#), 400);
        // read-only mode: refused before anything reaches the router
        assert_eq!(call(r#"{"interface":"ether2","confirm":true}"#), 403);
        assert_eq!(handle(&app, with_session(req("GET", "/api/v1/tools/cable-test", ""), &c, &csrf)).status, 405);
        assert_eq!(handle(&app, req("POST", "/api/v1/tools/cable-test", r#"{"interface":"ether2","confirm":true}"#)).status, 401);
        // SFP cages by default-name (also renamed), unknown ports: refused after the router's own list is read
        assert!(crate::ros::queries::is_cage("sfp-sfpplus1") && !crate::ros::queries::is_cage("combo1") && !crate::ros::queries::is_cage("ether2"));
    }

    #[test]
    fn cable_test_checks_the_routers_own_port_list() {
        use crate::ros::queries::tests::row;
        use crate::store::{tests::tmpdir, Cred, RouterCfg, Store};
        let conn: crate::app::Connector = Arc::new(|_, user, _| {
            let mut f = crate::app::tests::fake_router(user, "read,write,api,test");
            f.answers.insert("/interface/ethernet/print".into(), Ok(vec![row(&[("name", "uplink"), ("default-name", "sfp-sfpplus1")]), row(&[("name", "ether2"), ("default-name", "ether2")]), row(&[("name", "combo1"), ("default-name", "combo1")])]));
            f.answers.insert("/interface/ethernet/cable-test".into(), Ok(vec![row(&[("name", "combo1"), ("status", "no-link"), ("cable-pairs", "open:4,open:4"), ("other", "x")])]));
            Ok(Box::new(f) as Box<dyn crate::ros::conn::Router + Send>)
        });
        let mut store = Store::open(&tmpdir("cable")).unwrap();
        let rd = store.sealer.seal("router-password:reader", "p");
        let wr = store.sealer.seal("router-password:writer", "p");
        store.state.router = Some(RouterCfg { host: "192.0.2.1".into(), port: 8729, pin: "00".into(), mode: Mode::ReadWrite, reader: Cred { user: "tik-read".into(), password: rd }, writer: Some(Cred { user: "tik-write".into(), password: wr }) });
        let app = Arc::new(crate::app::App::new(store, conn, true));
        let (c, csrf) = admin_session(&app);
        let call = |b: &str| handle(&app, with_session(req("POST", "/api/v1/tools/cable-test", b), &c, &csrf));
        // a renamed SFP cage is still a cage; a port the router doesn't list is refused
        assert_eq!(call(r#"{"interface":"uplink","confirm":true}"#).status, 400);
        assert_eq!(call(r#"{"interface":"ether7","confirm":true}"#).status, 404);
        let r = call(r#"{"interface":"combo1","confirm":true}"#);
        assert_eq!(r.status, 200);
        let body = match &r.body {
            crate::http::Body::Bytes(b) => String::from_utf8_lossy(b).to_string(),
            _ => String::new(),
        };
        assert!(body.contains("Combo port") && body.contains("open:4") && !body.contains("other"), "{body}");
        assert_eq!(call(r#"{"interface":"ether2","confirm":true}"#).status, 429);
    }

    #[test]
    fn exports_only_tik_rsc_files_and_read_in_chunks() {
        assert!(export_name("tik-auto.rsc").is_ok());
        assert!(export_name("usb1/tik-2026-11-10.rsc").is_ok());
        assert!(export_name("cert_export_tik-ovpn-ca.crt").is_ok());
        for bad in ["tik-auto.backup", "user.rsc", "../tik-a.rsc", "a/b/tik-a.rsc", "tik-.rsc", "tik-a b.rsc", "tik-a\".rsc", "cert_export_tik-ovpn-ca.key", "cert_export_tik-ovpn-ca.p12", "cert_export_tik-ovpn-server.crt", "cert_export_other.crt", "usb1/cert_export_tik-ovpn-ca.crt", "cert_export_tik-ovpn-ca.crt.key", "Cert_export_tik-ovpn-ca.crt", "cert_export_tik-ovpn-ca.crt ", "../cert_export_tik-ovpn-ca.crt"] {
            assert!(export_name(bad).is_err(), "{bad}");
        }
        struct Files(Vec<String>);
        impl crate::ros::conn::Router for Files {
            fn run(&mut self, cmd: &Cmd) -> Result<Vec<Row>, String> {
                self.0.push(cmd.to_cli());
                let off: usize = cmd.to_cli().split("offset=").nth(1).and_then(|s| s.split(' ').next()).and_then(|s| s.parse().ok()).unwrap();
                let total = EXPORT_CHUNK + 10;
                let n = total.saturating_sub(off).min(EXPORT_CHUNK);
                Ok(vec![[("data".to_string(), "x".repeat(n))].into_iter().collect()])
            }
        }
        let mut f = Files(vec![]);
        assert_eq!(read_file(&mut f, "tik-auto.rsc").unwrap().len(), EXPORT_CHUNK + 10);
        assert_eq!(f.0.len(), 2);
        assert!(f.0[1].starts_with("/file/read file=tik-auto.rsc offset=32768"), "{}", f.0[1]);
        // viewers and bad names are refused before anything reaches the router
        let app = Arc::new(app_with_router("read,api,test", Mode::ReadOnly));
        let (c, csrf) = admin_session(&app);
        assert_eq!(handle(&app, with_session(req("GET", "/api/v1/tools/export?name=tik-auto.backup", ""), &c, &csrf)).status, 400);
        assert_eq!(handle(&app, with_session(req("POST", "/api/v1/tools/export?name=tik-auto.rsc", ""), &c, &csrf)).status, 405);
        // reading a file takes the ftp policy, which the reader must not have: read-only mode can't download
        let r = handle(&app, with_session(req("GET", "/api/v1/tools/export?name=tik-auto.rsc", ""), &c, &csrf));
        assert_eq!(r.status, 403);
        assert!(matches!(&r.body, crate::http::Body::Bytes(b) if String::from_utf8_lossy(b).contains("ftp policy")));
    }

    #[test]
    fn only_a_public_pem_certificate_is_handed_out() {
        let cert = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUZm9vYmFy\nZm9vYmFyYmF6+/==\n-----END CERTIFICATE-----\n";
        assert!(public_pem(cert.as_bytes()));
        assert!(public_pem(format!("{cert}{cert}").as_bytes()), "a chain is fine");
        assert!(public_pem(cert.replace('\n', "\r\n").as_bytes()), "CRLF line ends");
        let key = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n";
        let bad: [String; 7] = [key.into(), format!("{cert}{key}"), format!("{key}{cert}"), "-----BEGIN ENCRYPTED PRIVATE KEY-----\nx\n-----END ENCRYPTED PRIVATE KEY-----".into(), "-----BEGIN CERTIFICATE-----\n<script>\n-----END CERTIFICATE-----".into(), "hello".into(), String::new()];
        for b in bad {
            assert!(!public_pem(b.as_bytes()), "{b}");
        }
        assert!(!public_pem(&[0xff, 0xfe]));
        // .key and .p12 names are refused before anything reaches the router; signed-out callers too
        let app = Arc::new(app_with_router("read,api,test", Mode::ReadOnly));
        let (c, csrf) = admin_session(&app);
        assert_eq!(handle(&app, with_session(req("GET", "/api/v1/tools/export?name=cert_export_tik-ovpn-ca.key", ""), &c, &csrf)).status, 400);
        assert_eq!(handle(&app, with_session(req("GET", "/api/v1/tools/export?name=cert_export_tik-ovpn-ca.p12", ""), &c, &csrf)).status, 400);
        assert_eq!(handle(&app, req("GET", "/api/v1/tools/export?name=cert_export_tik-ovpn-ca.crt", "")).status, 401);
    }

    #[test]
    fn a_site_bundle_needs_an_encrypted_key() {
        let pkcs8 = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIFHDBOBgkqhkiG9w0BBQ0w\nQTApBgkqhkiG9w0BBQww+/==\n-----END ENCRYPTED PRIVATE KEY-----\n";
        let legacy = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,0011AABB\n\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n";
        assert!(encrypted_key(pkcs8.as_bytes()));
        assert!(encrypted_key(legacy.as_bytes()));
        for bad in [
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n",
            "-----BEGIN PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END PRIVATE KEY-----\n",
            "-----BEGIN RSA PRIVATE KEY-----\nDEK-Info: AES-256-CBC,00\nProc-Type: 4,ENCRYPTED\nMIIE\n-----END RSA PRIVATE KEY-----",
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\n<x>\n-----END ENCRYPTED PRIVATE KEY-----",
            "hello",
        ] {
            assert!(!encrypted_key(bad.as_bytes()), "{bad}");
        }
        // admin only, a valid site name, and the writer (read-only mode can't read files)
        let app = Arc::new(app_with_router("read,api,test", Mode::ReadOnly));
        let (c, csrf) = admin_session(&app);
        assert_eq!(handle(&app, req("GET", "/api/v1/tools/ovpn-bundle?name=branch", "")).status, 401);
        let r = handle(&app, with_session(req("GET", "/api/v1/tools/ovpn-bundle?name=../x", ""), &c, &csrf));
        assert_eq!(r.status, 400, "{:?}", match &r.body { crate::http::Body::Bytes(b) => String::from_utf8_lossy(b).to_string(), _ => String::new() });
        assert_eq!(handle(&app, with_session(req("GET", "/api/v1/tools/ovpn-bundle?name=branch", ""), &c, &csrf)).status, 403);
    }

    #[test]
    fn scan_rows_keep_the_latest_per_access_point() {
        let r = |a: &str, s: &str| -> Row { [("address".to_string(), a.to_string()), ("signal".to_string(), s.to_string())].into_iter().collect() };
        let out = latest(vec![r("02:00:00:AA:BB:01", "-70"), r("02:00:00:AA:BB:02", "-60"), r("02:00:00:AA:BB:01", "-65")]);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].get("signal").unwrap(), "-65");
    }
}
