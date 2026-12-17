//! tikontrol's own admin activity log, sent to a syslog server or SIEM (docs/FEATURES.md, System Log / Events).
//! The router's remote syslog (Settings → System) covers RouterOS; this covers tikontrol: sign-ins, failed
//! sign-ins and every Safe apply change, i.e. the `Admin` events (live.rs `History::event`).
//!
//! - Off by default. Turning it on is an outbound call the admin chooses: one host, UDP, TCP or TLS.
//! - RFC 5424 messages; TCP and TLS use octet counting (RFC 6587 / 5425), so a line break can't start a new
//!   message, and control characters are replaced in every field anyway (event texts carry user names and
//!   router-supplied names).
//! - Only the event text that the local Admin log already shows is sent: never passwords, keys or tokens.
//! - Plain UDP and TCP go only to a local or private address (they are unencrypted); TLS verifies the
//!   certificate against the bundled public roots (outbound.rs).
//! - Rate-limited (a burst of BURST, then one message per REFILL_SECS); what doesn't fit is counted and dropped.
//!   Sending runs on its own thread behind a bounded queue, so a slow or dead collector never holds up a sign-in.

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
const MAX_MSG: usize = 1024;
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
                if self.transport != "tls" && !is_local(ip) {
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
/// by a space, cut to MAX_MSG characters.
pub fn clean_msg(s: &str) -> String {
    s.chars().map(|c| if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') { ' ' } else { c }).take(MAX_MSG).collect()
}

/// One RFC 5424 message: `<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG`.
pub fn message(t: u64, level: &str, text: &str) -> String {
    let severity = match level {
        "error" => 3,
        "warning" => 4,
        _ => 6,
    };
    let pri = u16::from(FACILITY) * 8 + severity;
    format!("<{pri}>1 {} tikontrol tikontrol - audit - {}", rfc3339(t), clean_msg(text))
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
    start: Instant,
    pub stats: Arc<Stats>,
}

impl Outbox {
    pub fn start(cfg: SiemCfg) -> Outbox {
        let (tx, rx) = sync_channel(QUEUE);
        let stats = Arc::new(Stats::default());
        let s = stats.clone();
        std::thread::spawn(move || run(cfg, rx, &s));
        Outbox { tx, bucket: Bucket::new(0.0), start: Instant::now(), stats }
    }

    /// Queues one message, or counts it as dropped (rate limit, or the queue is full).
    pub fn push(&mut self, msg: String) -> bool {
        // a full queue (collector down or slow) drops too: sign-ins never wait for the collector
        let ok = self.bucket.take(self.start.elapsed().as_secs_f64()) && self.tx.try_send(msg).is_ok();
        if !ok {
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

fn connect(cfg: &SiemCfg) -> Result<Conn, String> {
    let addr = (cfg.host.as_str(), cfg.port).to_socket_addrs().map_err(|_| format!("cannot resolve {}", cfg.host))?.next().ok_or_else(|| format!("cannot resolve {}", cfg.host))?;
    // checked on the resolved address too: a name could point anywhere
    if cfg.transport != "tls" && !is_local(addr.ip()) {
        return Err(format!("{} is not a local address; unencrypted syslog refused", cfg.host));
    }
    if cfg.transport == "udp" {
        let sock = UdpSocket::bind(if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).map_err(|e| format!("udp: {}", e.kind()))?;
        return Ok(Conn::Udp(sock, addr));
    }
    let tcp = TcpStream::connect_timeout(&addr, TIMEOUT).map_err(|e| format!("cannot connect to {}: {}", cfg.host, e.kind()))?;
    tcp.set_write_timeout(Some(TIMEOUT)).ok();
    tcp.set_read_timeout(Some(TIMEOUT)).ok();
    if cfg.transport == "tcp" {
        return Ok(Conn::Tcp(tcp));
    }
    let name = ServerName::try_from(cfg.host.clone()).map_err(|_| "invalid host".to_string())?;
    let conn = ClientConnection::new(tls_config(), name).map_err(|e| e.to_string())?;
    Ok(Conn::Tls(Box::new(StreamOwned::new(conn, tcp))))
}

fn send(c: &mut Conn, msg: &str) -> Result<(), String> {
    match c {
        Conn::Udp(s, a) => s.send_to(msg.as_bytes(), *a).map(|_| ()).map_err(|e| e.kind().to_string()),
        Conn::Tcp(s) => s.write_all(&frame(msg)).and_then(|_| s.flush()).map_err(|e| e.kind().to_string()),
        Conn::Tls(s) => s.write_all(&frame(msg)).and_then(|_| s.flush()).map_err(|e| match e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) {
            Some(t) => format!("TLS error: {t}"),
            None => e.kind().to_string(),
        }),
    }
}

fn run(cfg: SiemCfg, rx: Receiver<String>, stats: &Stats) {
    let mut conn: Option<Conn> = None;
    for msg in rx {
        // one reconnect per message: a collector that restarted gets the message on the second try
        let mut res = Err(String::new());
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
                *lock(&stats.last_error) = clean_msg(&e).chars().take(200).collect();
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
    if e.cat != "Admin" {
        return;
    }
    if let Some((_, o)) = lock(&OUT).as_mut() {
        o.push(message(e.t, &e.level, &e.text));
    }
}

fn status() -> serde_json::Value {
    match lock(&OUT).as_ref() {
        Some((_, o)) => json!({ "running": true, "sent": o.stats.sent.load(Ordering::Relaxed), "dropped": o.stats.dropped.load(Ordering::Relaxed), "lastError": lock(&o.stats.last_error).clone() }),
        None => json!({ "running": false, "sent": 0, "dropped": 0, "lastError": "" }),
    }
}

static LAST_TEST: AtomicU64 = AtomicU64::new(0);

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
            let was = {
                let mut st = lock(&app.store);
                let was = std::mem::replace(&mut st.state.siem, cfg.clone());
                if st.save().is_err() {
                    st.state.siem = was;
                    return Some(Resp::error(500, "could not save state"));
                }
                was
            };
            if was.enabled && !cfg.enabled {
                // the last message the collector gets says who turned it off
                audit(app, s, format!("turned off sending tikontrol's admin log to {}", was.host));
            }
            configure(&cfg);
            if cfg.enabled && cfg != was {
                audit(app, s, format!("sends tikontrol's admin log to {}:{} over {}", cfg.host, cfg.port, cfg.transport));
            }
            Resp::json(200, &view(&cfg))
        }
        ("POST", "/api/v1/siem/test") => {
            let t = now();
            if LAST_TEST.swap(t, Ordering::SeqCst) + 3 > t {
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
        assert_eq!(message(0, "info", &"é".repeat(5000)).chars().count(), "<110>1 1970-01-01T00:00:00Z tikontrol tikontrol - audit - ".len() + MAX_MSG);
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
