//! tikontrol's own admin activity log, sent to a syslog server or SIEM (docs/FEATURES.md, System Log / Events).
//! The router's remote syslog (Settings → System) covers RouterOS; this covers tikontrol: sign-ins, failed
//! sign-ins and every Safe apply change, i.e. the `Admin` events (live.rs `History::event`).
//!
//! - Off by default. Turning it on is an outbound call the admin chooses: one host, UDP, TCP or TLS.
//! - RFC 5424 messages; TCP and TLS use octet counting (RFC 6587 / 5425), so a line break can't start a new
//!   message, and control characters are replaced in every field anyway (event texts carry user names and
//!   router-supplied names).
//! - The text sent is the local Admin log's event text, never passwords, keys or tokens, with one exception that
//!   sends less: a failed sign-in names the account only when it exists (a tikontrol account or a RouterOS user
//!   on the router), else "unknown user", so a password typed into the name field doesn't leave tikontrol
//!   (live.rs `History::event_as`). Every change to these settings is itself an Admin event.
//! - Plain UDP and TCP go only to a local, private or CGNAT address (never the cloud metadata address); they are
//!   unencrypted. TLS verifies the certificate against the bundled public roots (outbound.rs).
//! - Rate-limited (a burst of BURST, then one message per REFILL_SECS); what doesn't fit is counted and dropped,
//!   and a "N messages dropped" line goes out once there is room again. Messages are at most MAX_BYTES bytes.
//!   Sending runs on its own thread behind a bounded queue, so a slow or dead collector never holds up a sign-in.
//!   Errors shown in the status are coarse ("cannot connect", "TLS failed"), never the collector's own words.

use crate::api::body;
use crate::app::{lock, now, App};
use crate::auth::Session;
use crate::http::{Req, Resp};
use crate::outbound::{is_local, tls_config, TIMEOUT};
use crate::store::Role;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::io::Write;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::Instant;

const BURST: f64 = 30.0;
const REFILL_SECS: f64 = 1.0;
const QUEUE: usize = 256;
/// whole message, header included: fits a UDP datagram everywhere (RFC 5426 asks receivers for 2048)
const MAX_BYTES: usize = 2048;
/// syslog facility 13: log audit
const FACILITY: u8 = 13;
const TRANSPORTS: &[&str] = &["udp", "tcp", "tls"];

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct SiemCfg {
    pub enabled: bool,
    /// IP address or DNS name of the collector
    pub host: String,
    pub port: u16,
    /// udp | tcp | tls
    pub transport: String,
}

impl Default for SiemCfg {
    fn default() -> SiemCfg {
        SiemCfg { enabled: false, host: String::new(), port: 6514, transport: "tls".into() }
    }
}

impl SiemCfg {
    /// Validated at the trust boundary; the host is normalised (trimmed, lower case).
    pub fn validate(mut self) -> Result<SiemCfg, String> {
        self.host = self.host.trim().to_ascii_lowercase();
        if !TRANSPORTS.contains(&self.transport.as_str()) {
            return Err("transport must be udp, tcp or tls".into());
        }
        if self.port == 0 {
            return Err("port must be 1-65535".into());
        }
        if self.host.is_empty() {
            return if self.enabled { Err("give the syslog server's address".into()) } else { Ok(self) };
        }
        match self.host.parse::<IpAddr>() {
            Ok(ip) => {
                if self.transport != "tls" && !plain_ok(ip) {
                    return Err("UDP and TCP are unencrypted: use them only for a collector on a local or private address, or choose TLS".into());
                }
            }
            Err(_) => {
                crate::apply::dns_name(&self.host).map_err(|_| "invalid host name".to_string())?;
            }
        }
        Ok(self)
    }
}

/// Where unencrypted syslog may go: loopback, private, link-local (but not the cloud metadata address
/// 169.254.169.254), IPv6 unique-local, and CGNAT 100.64.0.0/10 (Tailscale and similar overlays).
pub fn plain_ok(ip: IpAddr) -> bool {
    let v4 = match ip {
        IpAddr::V4(v) => Some(v),
        IpAddr::V6(v) => v.to_ipv4_mapped(),
    };
    if let Some(v) = v4 {
        if v.octets() == [169, 254, 169, 254] {
            return false;
        }
        if v.octets()[0] == 100 && v.octets()[1] & 0xc0 == 64 {
            return true;
        }
    }
    is_local(ip)
}

/// RFC 3339 UTC time for unix seconds (civil-from-days, no time zone database needed).
pub fn rfc3339(t: u64) -> String {
    let (days, s) = ((t / 86400) as i64, t % 86400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", s / 3600, s % 3600 / 60, s % 60)
}

/// Message text with every control character (line breaks included) and Unicode line separator replaced
/// by a space, cut to at most `max` bytes on a character boundary.
pub fn clean_msg(s: &str, max: usize) -> String {
    let mut out = String::new();
    for c in s.chars().map(|c| if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') { ' ' } else { c }) {
        if out.len() + c.len_utf8() > max {
            break;
        }
        out.push(c);
    }
    out
}

/// One RFC 5424 message: `<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG`.
pub fn message(t: u64, level: &str, text: &str) -> String {
    let severity = match level {
        "error" => 3,
        "warning" => 4,
        _ => 6,
    };
    let pri = u16::from(FACILITY) * 8 + severity;
    let head = format!("<{pri}>1 {} tikontrol tikontrol - audit - ", rfc3339(t));
    let room = MAX_BYTES - head.len();
    head + &clean_msg(text, room)
}

/// TCP and TLS framing (octet counting): `<length> <message>`.
pub fn frame(msg: &str) -> Vec<u8> {
    format!("{} {msg}", msg.len()).into_bytes()
}

/// Token bucket: BURST messages at once, then one per REFILL_SECS.
#[derive(Debug)]
pub struct Bucket {
    tokens: f64,
    at: f64,
}

impl Bucket {
    pub fn new(at: f64) -> Bucket {
        Bucket { tokens: BURST, at }
    }
    pub fn take(&mut self, at: f64) -> bool {
        self.tokens = (self.tokens + (at - self.at).max(0.0) / REFILL_SECS).min(BURST);
        self.at = at;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Default)]
pub struct Stats {
    pub sent: AtomicU64,
    pub dropped: AtomicU64,
    pub last_error: Mutex<String>,
}

/// A running sender: the queue into its thread. Dropping it closes the queue and the thread ends.
pub struct Outbox {
    tx: SyncSender<String>,
    bucket: Bucket,
    /// dropped since the last message that went out: reported in a line of its own once there is room
    pending: u64,
    start: Instant,
    pub stats: Arc<Stats>,
}

impl Outbox {
    pub fn start(cfg: SiemCfg) -> Outbox {
        let (tx, rx) = sync_channel(QUEUE);
        let stats = Arc::new(Stats::default());
        let s = stats.clone();
        std::thread::spawn(move || run(cfg, rx, &s));
        Outbox { tx, bucket: Bucket::new(0.0), pending: 0, start: Instant::now(), stats }
    }

    /// Queues one message, or counts it as dropped (rate limit, or the queue is full).
    pub fn push(&mut self, msg: String) -> bool {
        let at = self.start.elapsed().as_secs_f64();
        if self.pending > 0 && self.bucket.take(at) {
            let n = self.pending;
            let note = message(now(), "warning", &format!("{n} tikontrol admin log message{} dropped (rate limit or collector unreachable)", if n == 1 { "" } else { "s" }));
            if self.tx.try_send(note).is_ok() {
                self.pending = 0;
            }
        }
        // a full queue (collector down or slow) drops too: sign-ins never wait for the collector
        let ok = self.bucket.take(at) && self.tx.try_send(msg).is_ok();
        if !ok {
            self.pending += 1;
            self.stats.dropped.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }
}

enum Conn {
    Udp(UdpSocket, SocketAddr),
    Tcp(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

// coarse on purpose: shown in the UI, and the collector's or resolver's own words stay out of it
const E_RESOLVE: &str = "cannot resolve the host name";
const E_PLAIN: &str = "not a local address: unencrypted syslog refused";
const E_CONNECT: &str = "cannot connect";
const E_TLS: &str = "TLS failed";
const E_SEND: &str = "send failed";

fn connect(cfg: &SiemCfg) -> Result<Conn, &'static str> {
    let addr = (cfg.host.as_str(), cfg.port).to_socket_addrs().map_err(|_| E_RESOLVE)?.next().ok_or(E_RESOLVE)?;
    // checked on the resolved address too: a name could point anywhere
    if cfg.transport != "tls" && !plain_ok(addr.ip()) {
        return Err(E_PLAIN);
    }
    if cfg.transport == "udp" {
        let sock = UdpSocket::bind(if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).map_err(|_| E_SEND)?;
        return Ok(Conn::Udp(sock, addr));
    }
    let tcp = TcpStream::connect_timeout(&addr, TIMEOUT).map_err(|_| E_CONNECT)?;
    tcp.set_write_timeout(Some(TIMEOUT)).ok();
    tcp.set_read_timeout(Some(TIMEOUT)).ok();
    if cfg.transport == "tcp" {
        return Ok(Conn::Tcp(tcp));
    }
    let name = ServerName::try_from(cfg.host.clone()).map_err(|_| E_TLS)?;
    let conn = ClientConnection::new(tls_config(), name).map_err(|_| E_TLS)?;
    Ok(Conn::Tls(Box::new(StreamOwned::new(conn, tcp))))
}

fn send(c: &mut Conn, msg: &str) -> Result<(), &'static str> {
    match c {
        Conn::Udp(s, a) => s.send_to(msg.as_bytes(), *a).map(|_| ()).map_err(|_| E_SEND),
        Conn::Tcp(s) => s.write_all(&frame(msg)).and_then(|_| s.flush()).map_err(|_| E_SEND),
        Conn::Tls(s) => s.write_all(&frame(msg)).and_then(|_| s.flush()).map_err(|e| if e.get_ref().is_some_and(|i| i.is::<rustls::Error>()) { E_TLS } else { E_SEND }),
    }
}

fn run(cfg: SiemCfg, rx: Receiver<String>, stats: &Stats) {
    let mut conn: Option<Conn> = None;
    for msg in rx {
        // one reconnect per message: a collector that restarted gets the message on the second try
        let mut res = Err(E_SEND);
        for _ in 0..2 {
            if conn.is_none() {
                match connect(&cfg) {
                    Ok(c) => conn = Some(c),
                    Err(e) => {
                        res = Err(e);
                        continue;
                    }
                }
            }
            res = send(conn.as_mut().expect("connected above"), &msg);
            if res.is_ok() {
                break;
            }
            conn = None;
        }
        match res {
            Ok(()) => {
                stats.sent.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
                stats.dropped.fetch_add(1, Ordering::Relaxed);
                *lock(&stats.last_error) = e.to_string();
            }
        }
    }
}

static OUT: Mutex<Option<(SiemCfg, Outbox)>> = Mutex::new(None);

/// (Re)starts or stops forwarding for this configuration. Called at startup and when an admin saves it.
pub fn configure(cfg: &SiemCfg) {
    let mut g = lock(&OUT);
    if g.as_ref().is_some_and(|(c, _)| c == cfg) {
        return;
    }
    *g = (cfg.enabled && !cfg.host.is_empty()).then(|| (cfg.clone(), Outbox::start(cfg.clone())));
}

/// Forwards an event if it is admin activity and forwarding is on (live.rs `History::event`).
pub fn emit(e: &crate::live::Ev) {
    emit_text(e, &e.text)
}

/// Like `emit`, with another text for the collector than the local log keeps (live.rs `History::event_as`).
pub fn emit_text(e: &crate::live::Ev, text: &str) {
    if e.cat != "Admin" {
        return;
    }
    if let Some((_, o)) = lock(&OUT).as_mut() {
        o.push(message(e.t, &e.level, text));
    }
}

fn status() -> serde_json::Value {
    match lock(&OUT).as_ref() {
        Some((_, o)) => json!({ "running": true, "sent": o.stats.sent.load(Ordering::Relaxed), "dropped": o.stats.dropped.load(Ordering::Relaxed), "lastError": lock(&o.stats.last_error).clone() }),
        None => json!({ "running": false, "sent": 0, "dropped": 0, "lastError": "" }),
    }
}

/// When the settings were last saved and the last test was sent. Held by the App (not a global), so tests that each
/// build their own App don't share it; sites share their main App's, as they share its settings.
#[derive(Default)]
pub struct Rate {
    put: AtomicU64,
    test: AtomicU64,
}

pub fn route(app: &Arc<App>, req: &Req, s: &Session) -> Option<Resp> {
    if !req.path.starts_with("/api/v1/siem") {
        return None;
    }
    if s.role != Role::Admin {
        return Some(Resp::error(403, "admin role required"));
    }
    let view = |c: &SiemCfg| json!({ "config": c, "status": status() });
    Some(match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/v1/siem") => Resp::json(200, &view(&lock(&app.store).state.siem)),
        ("PUT", "/api/v1/siem") => {
            let b: SiemCfg = match body(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let cfg = match b.validate() {
                Ok(c) => c,
                Err(e) => return Some(Resp::error(400, &e)),
            };
            // each save restarts the sender and is audited: one every few seconds, like the test
            let t = now();
            if app.siem_rate.put.swap(t, Ordering::SeqCst) + 3 > t {
                return Some(Resp::error(429, "wait a few seconds between changes"));
            }
            let was = {
                let mut st = lock(&app.store);
                let was = std::mem::replace(&mut st.state.siem, cfg.clone());
                if st.save().is_err() {
                    st.state.siem = was;
                    return Some(Resp::error(500, "could not save state"));
                }
                was
            };
            let dest = |c: &SiemCfg| format!("{}:{} over {}", c.host, c.port, c.transport);
            let moved = was.enabled && cfg.enabled && (was.host != cfg.host || was.port != cfg.port || was.transport != cfg.transport);
            // the old collector's last messages say who turned it off or where it went
            if was.enabled && !cfg.enabled {
                audit(app, s, format!("turned off sending tikontrol's admin log to {}", dest(&was)));
            } else if moved {
                audit(app, s, format!("redirecting tikontrol's admin log from {} to {}", dest(&was), dest(&cfg)));
            }
            configure(&cfg);
            if moved {
                audit(app, s, format!("redirected tikontrol's admin log here from {}", dest(&was)));
            } else if cfg.enabled && !was.enabled {
                audit(app, s, format!("turned on sending tikontrol's admin log to {}", dest(&cfg)));
            } else if !(was.enabled && !cfg.enabled) {
                // every save is recorded locally, also while sending is off
                audit(app, s, format!("saved admin log forwarding settings ({}, {})", if cfg.enabled { "on" } else { "off" }, if cfg.host.is_empty() { "no server".to_string() } else { dest(&cfg) }));
            }
            Resp::json(200, &view(&cfg))
        }
        ("POST", "/api/v1/siem/test") => {
            let t = now();
            if app.siem_rate.test.swap(t, Ordering::SeqCst) + 3 > t {
                return Some(Resp::error(429, "wait a few seconds between tests"));
            }
            match lock(&OUT).as_mut() {
                Some((_, o)) => {
                    let queued = o.push(message(t, "info", &format!("test message from tikontrol, sent by {}", s.user)));
                    Resp::json(200, &json!({ "queued": queued }))
                }
                None => Resp::error(409, "sending the admin log is off"),
            }
        }
        _ => Resp::error(404, "not found"),
    })
}

fn audit(app: &App, s: &Session, text: String) {
    lock(&app.live.history).event(crate::live::Ev { t: now(), cat: "Admin".into(), level: "warning".into(), text: format!("{}: {text}", s.user), mac: None, port: None });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;
    use std::time::Duration;

    #[test]
    fn formats_rfc5424_without_injection() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_798_761_599), "2026-12-31T23:59:59Z");
        let m = message(1_798_761_599, "warning", "admin: applied \"Block x\"\n<14>1 2026-01-01T00:00:00Z evil - - - forged\r\u{2028}x\u{0}");
        assert_eq!(m, "<108>1 2026-12-31T23:59:59Z tikontrol tikontrol - audit - admin: applied \"Block x\" <14>1 2026-01-01T00:00:00Z evil - - - forged  x ");
        assert!(!m.contains(['\n', '\r']));
        assert!(message(0, "info", "x").starts_with("<110>1 "));
        assert!(message(0, "error", "x").starts_with("<107>1 "));
        let long = message(0, "info", &"é".repeat(5000));
        assert!(long.len() <= MAX_BYTES && long.len() > MAX_BYTES - 2, "capped in bytes on a character boundary");
        // octet counting counts bytes, not characters
        assert_eq!(frame("é"), "2 é".as_bytes());
    }

    #[test]
    fn validates_the_collector() {
        let c = |host: &str, transport: &str| SiemCfg { enabled: true, host: host.into(), port: 514, transport: transport.into() }.validate();
        assert_eq!(c(" SIEM.Example.NET ", "tls").unwrap().host, "siem.example.net");
        assert!(c("192.0.2.10", "tls").is_ok());
        assert!(c("10.0.0.5", "udp").is_ok());
        assert!(c("192.0.2.10", "udp").is_err(), "plain syslog to a public address");
        assert!(c("169.254.169.254", "udp").is_err(), "cloud metadata address");
        assert!(c("169.254.10.1", "udp").is_ok());
        assert!(c("100.100.1.2", "tcp").is_ok(), "CGNAT overlay");
        assert!(c("100.128.0.1", "tcp").is_err());
        assert!(c("siem.example.net\nx", "tls").is_err());
        assert!(c("a b", "tcp").is_err());
        assert!(c("", "tls").is_err());
        assert!(c("10.0.0.5", "http").is_err());
        assert!(SiemCfg { port: 0, ..SiemCfg::default() }.validate().is_err());
        assert!(SiemCfg::default().validate().is_ok(), "off and empty is fine");
        assert!(serde_json::from_str::<SiemCfg>(r#"{"enabled":true,"host":"10.0.0.5","password":"x"}"#).is_err(), "unknown fields refused");
    }

    #[test]
    fn api_is_admin_only_validated_and_off_by_default() {
        use crate::api::handle;
        use crate::api::tests::{admin_session, new_app, req, with_session};
        let app = new_app();
        assert_eq!(handle(&app, req("GET", "/api/v1/siem", "")).status, 401);
        let (c, csrf) = admin_session(&app);
        let r = handle(&app, with_session(req("GET", "/api/v1/siem", ""), &c, &csrf));
        assert_eq!(r.status, 200);
        assert!(!lock(&app.store).state.siem.enabled);
        for bad in [r#"{"enabled":true,"host":"192.0.2.10","port":514,"transport":"udp"}"#, r#"{"enabled":true,"host":"","port":6514,"transport":"tls"}"#, r#"{"enabled":true,"host":"x","port":6514,"transport":"tls","token":"x"}"#] {
            assert_eq!(handle(&app, with_session(req("PUT", "/api/v1/siem", bad), &c, &csrf)).status, 400, "{bad}");
        }
        // saved while off: nothing is sent, the test endpoint says so
        let r = handle(&app, with_session(req("PUT", "/api/v1/siem", r#"{"enabled":false,"host":"siem.example.net","port":6514,"transport":"tls"}"#), &c, &csrf));
        assert_eq!(r.status, 200);
        assert_eq!(lock(&app.store).state.siem.host, "siem.example.net");
        assert_eq!(handle(&app, with_session(req("PUT", "/api/v1/siem", r#"{"enabled":false,"host":"siem.example.net","port":6514,"transport":"tls"}"#), &c, &csrf)).status, 429);
        assert!(lock(&app.live.history).events.iter().any(|e| e.cat == "Admin" && e.text.contains("saved admin log forwarding settings (off")), "audited locally while off");
        assert_eq!(handle(&app, with_session(req("POST", "/api/v1/siem/test", "{}"), &c, &csrf)).status, 409);
    }

    #[test]
    fn bucket_limits_bursts_and_refills() {
        let mut b = Bucket::new(0.0);
        assert_eq!((0..40).filter(|_| b.take(0.0)).count(), BURST as usize);
        assert!(!b.take(0.5));
        assert!(b.take(1.6));
        assert!(!b.take(1.7));
        assert_eq!((0..100).filter(|_| b.take(1000.0)).count(), BURST as usize, "refills to the burst size, no more");
    }

    #[test]
    fn sends_over_udp_and_tcp() {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut o = Outbox::start(SiemCfg { enabled: true, host: "127.0.0.1".into(), port: udp.local_addr().unwrap().port(), transport: "udp".into() });
        assert!(o.push(message(0, "info", "admin signed in")));
        let mut buf = [0u8; 2048];
        let n = udp.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], message(0, "info", "admin signed in").as_bytes());
        // past the burst: dropped, then reported once there is room again
        let ok = (0..40).filter(|_| o.push(message(0, "info", "x"))).count();
        assert_eq!(ok, BURST as usize - 1);
        for _ in 0..ok {
            udp.recv(&mut buf).unwrap();
        }
        std::thread::sleep(Duration::from_millis(1200));
        o.push(message(0, "info", "after"));
        let n = udp.recv(&mut buf).unwrap();
        assert!(std::str::from_utf8(&buf[..n]).unwrap().ends_with("11 tikontrol admin log messages dropped (rate limit or collector unreachable)"));

        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut o = Outbox::start(SiemCfg { enabled: true, host: "127.0.0.1".into(), port: tcp.local_addr().unwrap().port(), transport: "tcp".into() });
        assert!(o.push("one".into()));
        assert!(o.push("two\nlines".into()));
        let (mut s, _) = tcp.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut got = Vec::new();
        while got.len() < b"3 one9 two\nlines".len() {
            let n = s.read(&mut buf).unwrap();
            assert!(n > 0);
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, b"3 one9 two\nlines");
        // a flood is cut at the burst
        let sent = (0..100).filter(|_| o.push("x".into())).count();
        assert!(sent <= BURST as usize);
        assert!(o.stats.dropped.load(Ordering::Relaxed) >= 100 - BURST as u64);
    }
}
