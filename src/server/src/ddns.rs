//! Third-party Dynamic DNS (docs/FEATURES.md "Internet (WAN)"): keeps a name at Cloudflare, DuckDNS or any dyndns2
//! service (No-IP, Dynu, ...) pointing at the router's public IPv4 address. RouterOS's own `/ip/cloud` only gives a
//! `*.sn.mynetname.net` name, and doing this with a router script would put the token on the router.
//!
//! - Off by default. It is an outbound call from the tikontrol server to the provider, so it only runs once an admin
//!   turns it on, and Settings says what is sent where: the public address and the token, to that provider only.
//! - The API token is sealed like router passwords (label "ddns-token") and never returned: the API only says
//!   whether one is stored. Errors never carry the URL's path or query (DuckDNS takes the token there).
//! - HTTPS with certificate verification against the bundled Mozilla roots (outbound.rs), 5 s timeouts.
//! - The address comes from the router snapshot (the reader): `/ip/cloud` public-address, else a public address on a
//!   DHCP or PPPoE WAN. A private or CGNAT address is never sent. The update runs when it changes, and weekly.
//! - Failures back off: 1, 2, 4 ... minutes, at most 6 hours; a refused token or name waits the full 6 hours.

use crate::api::body;
use crate::app::{lock, now, App};
use crate::auth::Session;
use crate::http::{Req, Resp};
use crate::live::Ev;
use crate::outbound::{self, Url};
use crate::store::Role;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

const LABEL: &str = "ddns-token";
const MAX_BACKOFF: u64 = 6 * 3600;
const REFRESH: u64 = 7 * 86400;

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct DdnsCfg {
    pub enabled: bool,
    /// "cloudflare", "duckdns" or "dyndns2"
    pub provider: String,
    /// the full name to update
    pub hostname: String,
    /// Cloudflare only
    pub zone_id: String,
    pub record_id: String,
    /// dyndns2 only: the update server's host name (HTTPS), and the account
    pub server: String,
    pub username: String,
    /// the API token or password, sealed with label "ddns-token"
    pub token: String,
    pub last_ip: String,
    pub last_ok: u64,
    /// when an update was last sent, whatever the answer (rate-limits "Update now")
    pub last_try: u64,
    pub last_error: String,
    pub fails: u32,
    pub next_try: u64,
}

/// One update request, built from the settings: nothing in it comes from the network.
#[derive(Debug)]
pub struct Request {
    pub method: &'static str,
    pub url: Url,
    pub content_type: Option<&'static str>,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

fn printable(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len()) && s.bytes().all(|b| (0x21..0x7f).contains(&b))
}

fn hex32(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Query values: our own validated host names and digits only, but escaped anyway.
fn q(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

fn b64(s: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::new();
    for c in s.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            o.push(if i <= c.len() { A[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    o
}

/// Checks the settings at the trust boundary. `token` is the new token, or None to keep the stored one.
pub fn validate(c: &DdnsCfg, token: Option<&str>) -> Result<(), String> {
    let host = crate::apply::dns_name(&c.hostname).map_err(|_| "host name: a DNS name such as home.example.net".to_string())?;
    if host != c.hostname || !host.contains('.') {
        return Err("host name: a full DNS name such as home.example.net, in lower case".into());
    }
    match c.provider.as_str() {
        "cloudflare" => {
            if !hex32(&c.zone_id) || !hex32(&c.record_id) {
                return Err("Cloudflare needs the zone ID and the DNS record ID (32 hexadecimal characters each)".into());
            }
            if token.is_some_and(|t| !printable(t, 20, 200)) {
                return Err("the Cloudflare API token is 20-200 characters without spaces".into());
            }
        }
        "duckdns" => {
            let sub = host.strip_suffix(".duckdns.org").unwrap_or("");
            if sub.is_empty() || sub.contains('.') {
                return Err("DuckDNS names look like home.duckdns.org".into());
            }
            if token.is_some_and(|t| t.len() != 36 || !t.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')) {
                return Err("the DuckDNS token is 36 characters (a UUID)".into());
            }
        }
        "dyndns2" => {
            let u = outbound::parse_url(&format!("https://{}/", c.server)).map_err(|_| "update server: a host name such as dynupdate.example.net".to_string())?;
            if u.host != c.server || u.host.parse::<std::net::IpAddr>().is_ok() || u.port != 443 {
                return Err("update server: a host name such as dynupdate.example.net (HTTPS, no port or path)".into());
            }
            if !printable(&c.username, 1, 64) || c.username.contains(':') {
                return Err("user name: 1-64 characters, no spaces or colon".into());
            }
            if token.is_some_and(|t| !printable(t, 1, 128)) {
                return Err("the password or key is 1-128 characters without spaces".into());
            }
        }
        _ => return Err("provider must be cloudflare, duckdns or dyndns2".into()),
    }
    if c.enabled && token.is_none() && c.token.is_empty() {
        return Err("give the API token or password".into());
    }
    Ok(())
}

pub fn build(c: &DdnsCfg, token: &str, ip: Ipv4Addr) -> Result<Request, String> {
    let url = |s: String| outbound::parse_url(&s);
    Ok(match c.provider.as_str() {
        "cloudflare" => Request {
            method: "PATCH",
            url: url(format!("https://api.cloudflare.com/client/v4/zones/{}/dns_records/{}", c.zone_id, c.record_id))?,
            content_type: Some("application/json"),
            headers: vec![("authorization", format!("Bearer {token}"))],
            body: json!({ "type": "A", "name": c.hostname, "content": ip.to_string() }).to_string().into_bytes(),
        },
        "duckdns" => {
            let sub = c.hostname.strip_suffix(".duckdns.org").unwrap_or(&c.hostname);
            Request { method: "GET", url: url(format!("https://www.duckdns.org/update?domains={}&token={}&ip={ip}", q(sub), q(token)))?, content_type: None, headers: vec![], body: vec![] }
        }
        "dyndns2" => Request {
            method: "GET",
            url: url(format!("https://{}/nic/update?hostname={}&myip={ip}", c.server, q(&c.hostname)))?,
            content_type: None,
            headers: vec![("authorization", format!("Basic {}", b64(format!("{}:{token}", c.username).as_bytes())))],
            body: vec![],
        },
        _ => return Err("unknown provider".into()),
    })
}

/// What the provider's answer means: Ok, or why not, and whether trying again soon can help.
pub fn outcome(provider: &str, status: u16, body: &str) -> Result<(), (String, bool)> {
    let b = body.trim();
    match provider {
        "cloudflare" => {
            let v: Value = serde_json::from_str(b).unwrap_or(Value::Null);
            if (200..300).contains(&status) && v["success"] == true {
                return Ok(());
            }
            let code = v["errors"][0]["code"].as_u64().map(|c| format!(" (error {c})")).unwrap_or_default();
            Err((format!("Cloudflare answered HTTP {status}{code}"), !matches!(status, 400 | 401 | 403 | 404)))
        }
        "duckdns" if (200..300).contains(&status) && b == "OK" => Ok(()),
        "duckdns" => Err((format!("DuckDNS refused the update (HTTP {status}): check the name and the token"), status >= 500)),
        _ => {
            let word = b.split_whitespace().next().unwrap_or("");
            match word {
                "good" | "nochg" if (200..300).contains(&status) => Ok(()),
                "badauth" | "nohost" | "notfqdn" | "!donator" | "abuse" | "badagent" | "numhost" => Err((format!("the update server refused: {word}"), false)),
                "911" | "dnserr" => Err(("the update server has a problem (911)".into(), true)),
                _ => Err((format!("unexpected answer from the update server (HTTP {status})"), status >= 500 || status == 0)),
            }
        }
    }
}

fn public(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private() || ip.is_link_local() || ip.is_loopback() || ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() || (o[0] == 100 && (64..128).contains(&o[1])) || o[0] == 0 || o[0] >= 240)
}

/// The router's public IPv4 address from a snapshot: `/ip/cloud` first, else a public address on a DHCP-client or
/// PPPoE WAN. None when the router only has private or CGNAT addresses (nothing to publish).
pub fn wan_ip(snap: &Value) -> Option<Ipv4Addr> {
    let addr = |v: &Value| v.as_str().and_then(|s| s.split('/').next()).and_then(|s| s.parse::<Ipv4Addr>().ok()).filter(|a| public(*a));
    if let Some(a) = addr(&snap["cloud"]["public-address"]) {
        return Some(a);
    }
    let list = |k: &str| snap[k].as_array().cloned().unwrap_or_default();
    if let Some(a) = list("wan").iter().find_map(|w| addr(&w["address"])) {
        return Some(a);
    }
    let ppp: Vec<String> = list("pppoe").iter().filter_map(|p| p["name"].as_str().map(String::from)).collect();
    list("addresses").iter().filter(|a| a["interface"].as_str().is_some_and(|i| ppp.iter().any(|p| p == i))).find_map(|a| addr(&a["address"]))
}


fn real_send(r: &Request) -> Answer {
    let h: Vec<(&str, &str)> = r.headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
    outbound::request(&r.url, r.method, r.content_type, &h, &r.body)
}

/// One check: updates the provider when the address changed (or weekly), unless backing off. `force` ignores the
/// "no change" and backoff checks (the Update now button). Returns whether it sent anything.
/// The provider's answer: HTTP status and body.
pub type Answer = Result<(u16, String), String>;

pub fn tick(app: &App, t: u64, force: bool, send: &dyn Fn(&Request) -> Answer) -> bool {
    let snap = app.snap.read().unwrap_or_else(|e| e.into_inner()).data.clone();
    let (cfg, token) = {
        let st = lock(&app.store);
        let c = st.state.ddns.clone();
        if !c.enabled {
            return false;
        }
        let tok = st.sealer.open_str(LABEL, &c.token);
        (c, tok)
    };
    let set = |f: &dyn Fn(&mut DdnsCfg)| {
        let mut st = lock(&app.store);
        // the settings may have changed meanwhile: only the status of these settings is written
        if st.state.ddns.provider == cfg.provider && st.state.ddns.hostname == cfg.hostname && st.state.ddns.token == cfg.token {
            f(&mut st.state.ddns);
            let _ = st.save();
        }
    };
    let Some(ip) = snap.as_deref().and_then(wan_ip) else {
        set(&|d| d.last_error = "the router has no public IPv4 address (private, CGNAT or not read yet): nothing to publish".into());
        return false;
    };
    let due = force || ip.to_string() != cfg.last_ip || !cfg.last_error.is_empty() || cfg.last_ok + REFRESH <= t;
    if !due || (!force && t < cfg.next_try) {
        return false;
    }
    let Some(token) = token else {
        set(&|d| d.last_error = "the stored token cannot be decrypted (wrong key file?): enter it again".into());
        return false;
    };
    set(&|d| d.last_try = t);
    let res = build(&cfg, &token, ip).and_then(|r| send(&r)).map_err(|e| (e, true)).and_then(|(s, b)| outcome(&cfg.provider, s, &b));
    match res {
        Ok(()) => {
            set(&|d| {
                d.last_ip = ip.to_string();
                d.last_ok = t;
                d.last_error.clear();
                d.fails = 0;
                d.next_try = 0;
            });
            lock(&app.live.history).event(Ev { t, cat: "System".into(), level: "info".into(), text: format!("Dynamic DNS: {} now points at the router's public address", cfg.hostname), mac: None, port: None });
        }
        Err((e, again)) => {
            let fails = cfg.fails.saturating_add(1);
            let wait = if again { (60u64 << fails.min(20)).min(MAX_BACKOFF) } else { MAX_BACKOFF };
            set(&|d| {
                d.last_error = e.clone();
                d.fails = fails;
                d.next_try = t + wait;
            });
            if fails == 1 {
                lock(&app.live.history).event(Ev { t, cat: "System".into(), level: "warning".into(), text: format!("Dynamic DNS update for {} failed: {e}", cfg.hostname), mac: None, port: None });
            }
        }
    }
    true
}

/// The updater thread (main router only): idle while Dynamic DNS is off.
pub fn spawn(app: Arc<App>) {
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(60));
        tick(&app, now(), false, &real_send);
    });
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Put {
    enabled: bool,
    provider: String,
    hostname: String,
    #[serde(default)]
    zone_id: String,
    #[serde(default)]
    record_id: String,
    #[serde(default)]
    server: String,
    #[serde(default)]
    username: String,
    /// empty: keep the stored token
    #[serde(default)]
    token: String,
}

fn view(c: &DdnsCfg) -> Value {
    json!({
        "enabled": c.enabled, "provider": c.provider, "hostname": c.hostname, "zoneId": c.zone_id, "recordId": c.record_id,
        "server": c.server, "username": c.username, "hasToken": !c.token.is_empty(),
        "lastIp": c.last_ip, "lastOk": (c.last_ok > 0).then_some(c.last_ok), "lastError": c.last_error, "nextTry": (c.next_try > 0).then_some(c.next_try),
    })
}

/// GET/PUT/DELETE /api/v1/ddns and POST /api/v1/ddns/update. Admin only; the token is write-only.
pub fn route(app: &Arc<App>, req: &Req, s: &Session) -> Option<Resp> {
    if req.path != "/api/v1/ddns" && req.path != "/api/v1/ddns/update" {
        return None;
    }
    if s.role != Role::Admin {
        return Some(Resp::error(403, "admin role required"));
    }
    if !app.site.is_empty() {
        return Some(Resp::error(400, "Dynamic DNS follows the main router only"));
    }
    let audit = |text: String| lock(&app.live.history).event(Ev { t: now(), cat: "Admin".into(), level: "warning".into(), text: format!("{}: {text}", s.user), mac: None, port: None });
    Some(match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/v1/ddns") => Resp::json(200, &view(&lock(&app.store).state.ddns)),
        ("PUT", "/api/v1/ddns") => {
            let b: Put = match body(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let mut c = DdnsCfg { enabled: b.enabled, provider: b.provider, hostname: b.hostname.trim().to_ascii_lowercase(), zone_id: b.zone_id.trim().to_ascii_lowercase(), record_id: b.record_id.trim().to_ascii_lowercase(), server: b.server.trim().to_ascii_lowercase(), username: b.username.trim().to_string(), ..Default::default() };
            let new_token = (!b.token.is_empty()).then_some(b.token.as_str());
            let mut st = lock(&app.store);
            let old = st.state.ddns.clone();
            // a stored token only goes with the same provider and account it was given for
            let same = old.provider == c.provider && old.server == c.server && old.username == c.username && old.zone_id == c.zone_id;
            c.token = if same { old.token.clone() } else { String::new() };
            if let Err(e) = validate(&c, new_token) {
                return Some(Resp::error(400, &e));
            }
            if let Some(t) = new_token {
                c.token = st.sealer.seal(LABEL, t);
            }
            let on = c.enabled;
            st.state.ddns = c;
            if st.save().is_err() {
                return Some(Resp::error(500, "could not save state"));
            }
            let v = view(&st.state.ddns);
            drop(st);
            audit(format!("Dynamic DNS {} ({})", if on { "turned on" } else { "saved, off" }, v["provider"].as_str().unwrap_or("")));
            Resp::json(200, &v)
        }
        ("DELETE", "/api/v1/ddns") => {
            let mut st = lock(&app.store);
            st.state.ddns = DdnsCfg::default();
            let r = st.save();
            drop(st);
            audit("Dynamic DNS removed, token deleted".into());
            crate::api::saved(r)
        }
        ("POST", "/api/v1/ddns/update") => {
            if !lock(&app.store).state.ddns.enabled {
                return Some(Resp::error(409, "Dynamic DNS is off"));
            }
            if lock(&app.store).state.ddns.last_try + 30 > now() {
                return Some(Resp::error(429, "tried a moment ago: wait 30 seconds"));
            }
            tick(app, now(), true, &real_send);
            Resp::json(200, &view(&lock(&app.store).state.ddns))
        }
        _ => Resp::error(405, "use GET, PUT or DELETE"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::handle;
    use crate::api::tests::{admin_session, new_app, req, with_session};
    use crate::app::Snap;
    use crate::http::Body;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;

    const TOK: &str = "cf-token-0123456789abcdefXYZ";
    const ZONE: &str = "0123456789abcdef0123456789abcdef";

    fn json_of(r: &Resp) -> Value {
        match &r.body {
            Body::Bytes(b) => serde_json::from_slice(b).unwrap_or(Value::Null),
            _ => Value::Null,
        }
    }

    fn cf() -> DdnsCfg {
        DdnsCfg { enabled: true, provider: "cloudflare".into(), hostname: "home.example.net".into(), zone_id: ZONE.into(), record_id: ZONE.into(), ..Default::default() }
    }

    #[test]
    fn requests_per_provider() {
        let ip: Ipv4Addr = "203.0.113.7".parse().unwrap();
        let r = build(&cf(), TOK, ip).unwrap();
        assert_eq!((r.method, r.url.https, r.url.host.as_str()), ("PATCH", true, "api.cloudflare.com"));
        assert_eq!(r.url.path, format!("/client/v4/zones/{ZONE}/dns_records/{ZONE}"));
        assert_eq!(r.headers, [("authorization", format!("Bearer {TOK}"))]);
        assert_eq!(String::from_utf8(r.body).unwrap(), r#"{"content":"203.0.113.7","name":"home.example.net","type":"A"}"#);
        let duck = DdnsCfg { provider: "duckdns".into(), hostname: "home.duckdns.org".into(), ..Default::default() };
        let r = build(&duck, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", ip).unwrap();
        assert_eq!((r.method, r.url.host.as_str()), ("GET", "www.duckdns.org"));
        assert_eq!(r.url.path, "/update?domains=home&token=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee&ip=203.0.113.7");
        let dyn2 = DdnsCfg { provider: "dyndns2".into(), hostname: "home.example.net".into(), server: "dynupdate.example.net".into(), username: "me".into(), ..Default::default() };
        let r = build(&dyn2, "pass word", ip).unwrap();
        assert_eq!(r.url.path, "/nic/update?hostname=home.example.net&myip=203.0.113.7");
        assert_eq!(r.headers, [("authorization", "Basic bWU6cGFzcyB3b3Jk".to_string())], "base64 of me:pass word");
        assert_eq!(b64(b"a"), "YQ==");
        assert_eq!(b64(b"ab"), "YWI=");
    }

    #[test]
    fn answers_are_read_per_provider() {
        assert!(outcome("cloudflare", 200, r#"{"success":true,"errors":[]}"#).is_ok());
        assert_eq!(outcome("cloudflare", 403, r#"{"success":false,"errors":[{"code":10000}]}"#), Err(("Cloudflare answered HTTP 403 (error 10000)".into(), false)));
        assert!(outcome("cloudflare", 200, "not json").unwrap_err().1, "an odd answer is tried again");
        assert!(outcome("duckdns", 200, "OK\n").is_ok());
        assert!(!outcome("duckdns", 200, "KO").unwrap_err().1);
        assert!(outcome("dyndns2", 200, "good 203.0.113.7").is_ok());
        assert!(outcome("dyndns2", 200, "nochg 203.0.113.7").is_ok());
        assert_eq!(outcome("dyndns2", 200, "badauth"), Err(("the update server refused: badauth".into(), false)));
        assert!(outcome("dyndns2", 200, "911").unwrap_err().1);
    }

    #[test]
    fn settings_are_checked() {
        assert!(validate(&cf(), Some(TOK)).is_ok());
        assert!(validate(&cf(), None).unwrap_err().contains("token"), "on without a token");
        assert!(validate(&DdnsCfg { zone_id: "xyz".into(), ..cf() }, Some(TOK)).is_err());
        assert!(validate(&DdnsCfg { hostname: "Home.Example.net".into(), ..cf() }, Some(TOK)).is_err());
        assert!(validate(&DdnsCfg { hostname: "com".into(), ..cf() }, Some(TOK)).is_err());
        assert!(validate(&cf(), Some("short")).is_err());
        assert!(validate(&cf(), Some("has a space in the token here")).is_err());
        let duck = DdnsCfg { enabled: true, provider: "duckdns".into(), hostname: "home.duckdns.org".into(), ..Default::default() };
        assert!(validate(&duck, Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")).is_ok());
        assert!(validate(&DdnsCfg { hostname: "home.example.net".into(), ..duck.clone() }, Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")).is_err());
        let d2 = DdnsCfg { enabled: true, provider: "dyndns2".into(), hostname: "home.example.net".into(), server: "dynupdate.example.net".into(), username: "me".into(), ..Default::default() };
        assert!(validate(&d2, Some("pw")).is_ok());
        for bad in ["127.0.0.1", "dynupdate.example.net:8443", "dynupdate.example.net/x", "http://x.example.net", ""] {
            assert!(validate(&DdnsCfg { server: bad.into(), ..d2.clone() }, Some("pw")).is_err(), "{bad}");
        }
        assert!(validate(&DdnsCfg { username: "a:b".into(), ..d2.clone() }, Some("pw")).is_err());
        assert!(validate(&DdnsCfg { provider: "noip-script".into(), ..d2 }, Some("pw")).is_err());
    }

    #[test]
    fn only_a_public_address_is_published() {
        assert_eq!(wan_ip(&json!({"cloud": {"public-address": "203.0.113.7"}})), Some("203.0.113.7".parse().unwrap()));
        assert_eq!(wan_ip(&json!({"cloud": {"public-address": "100.64.1.2"}, "wan": [{"address": "192.168.1.20/24"}]})), None, "CGNAT and double NAT");
        assert_eq!(wan_ip(&json!({"wan": [{"address": "10.0.0.2/24"}, {"address": "198.51.100.9/24"}]})), Some("198.51.100.9".parse().unwrap()));
        assert_eq!(wan_ip(&json!({"pppoe": [{"name": "pppoe-out1"}], "addresses": [{"address": "192.168.88.1/24", "interface": "bridge"}, {"address": "198.51.100.33/32", "interface": "pppoe-out1"}]})), Some("198.51.100.33".parse().unwrap()));
        assert_eq!(wan_ip(&json!({"addresses": [{"address": "198.51.100.33/32", "interface": "ether5"}]})), None, "only WAN-side addresses");
    }

    /// A local HTTP server standing in for a provider: answers each request with `reply` and records them.
    fn mock(reply: &'static str, n: usize) -> (u16, std::thread::JoinHandle<Vec<String>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            (0..n)
                .map(|_| {
                    let (mut s, _) = l.accept().unwrap();
                    s.set_read_timeout(Some(Duration::from_secs(2))).ok();
                    let mut got = Vec::new();
                    let mut buf = [0u8; 2048];
                    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(k) => got.extend_from_slice(&buf[..k]),
                        }
                    }
                    let _ = s.write_all(reply.as_bytes());
                    String::from_utf8_lossy(&got).into_owned()
                })
                .collect()
        });
        (port, h)
    }

    /// Sends to the mock instead of the provider: same request, plain HTTP to 127.0.0.1.
    fn to_mock(port: u16) -> impl Fn(&Request) -> Answer {
        move |r: &Request| {
            let u = outbound::parse_url(&format!("http://127.0.0.1:{port}{}", r.url.path)).unwrap();
            let h: Vec<(&str, &str)> = r.headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
            outbound::request(&u, r.method, r.content_type, &h, &r.body)
        }
    }

    fn app_with(cfg: DdnsCfg, token: &str, public: &str) -> Arc<App> {
        let a = new_app();
        {
            let mut st = lock(&a.store);
            let sealed = st.sealer.seal(LABEL, token);
            st.state.ddns = DdnsCfg { token: sealed, ..cfg };
        }
        *a.snap.write().unwrap() = Snap { data: Some(Arc::new(json!({"cloud": {"public-address": public}}))), ..Default::default() };
        a
    }

    #[test]
    fn updates_through_a_mock_server_when_the_address_changes() {
        let d2 = DdnsCfg { enabled: true, provider: "dyndns2".into(), hostname: "home.example.net".into(), server: "dynupdate.example.net".into(), username: "me".into(), ..Default::default() };
        let a = app_with(d2, "s3cret-pw", "203.0.113.7");
        let (port, h) = mock("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\ngood \r\nb\r\n203.0.113.7\r\n0\r\n\r\n", 1);
        let send = to_mock(port);
        assert!(tick(&a, 1000, false, &send));
        let got = h.join().unwrap();
        assert!(got[0].starts_with("GET /nic/update?hostname=home.example.net&myip=203.0.113.7 HTTP/1.1\r\n"), "{}", got[0]);
        assert!(got[0].contains("authorization: Basic bWU6czNjcmV0LXB3\r\n"));
        let c = lock(&a.store).state.ddns.clone();
        assert_eq!((c.last_ip.as_str(), c.last_ok, c.last_error.as_str(), c.fails), ("203.0.113.7", 1000, "", 0));
        // same address: nothing is sent (the mock is gone; a request would fail the test through last_error)
        assert!(!tick(&a, 2000, false, &send));
        assert!(lock(&a.store).state.ddns.last_error.is_empty());
    }

    #[test]
    fn failures_back_off_and_never_leak_the_token() {
        let duck = DdnsCfg { enabled: true, provider: "duckdns".into(), hostname: "home.duckdns.org".into(), ..Default::default() };
        let token = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let a = app_with(duck, token, "203.0.113.7");
        let (port, h) = mock("HTTP/1.1 500 Oops\r\ncontent-length: 2\r\n\r\nKO", 2);
        let send = to_mock(port);
        assert!(tick(&a, 1000, false, &send));
        let c = lock(&a.store).state.ddns.clone();
        assert_eq!((c.fails, c.next_try), (1, 1000 + 120));
        assert!(!c.last_error.contains(token) && !c.last_error.contains("update?"), "{}", c.last_error);
        assert!(!tick(&a, 1100, false, &send), "still backing off");
        assert!(tick(&a, 1120, false, &send));
        assert_eq!(lock(&a.store).state.ddns.next_try, 1120 + 240);
        h.join().unwrap();
        // a refused token waits the full 6 hours
        let calls = Mutex::new(0);
        let refuse = |_: &Request| { *calls.lock().unwrap() += 1; Ok((200, "KO".to_string())) };
        assert!(tick(&a, 9000, true, &refuse));
        assert_eq!(lock(&a.store).state.ddns.next_try, 9000 + MAX_BACKOFF);
        assert_eq!(lock(&a.store).state.ddns.last_try, 9000, "a failed try counts too");
        // a private address is never sent
        *a.snap.write().unwrap() = Snap { data: Some(Arc::new(json!({"cloud": {"public-address": "100.64.0.9"}}))), ..Default::default() };
        assert!(!tick(&a, 99_999, true, &refuse));
        assert_eq!(*calls.lock().unwrap(), 1);
    }

    #[test]
    fn the_real_sender_reports_errors_without_the_path() {
        // certificate verification itself is tested in outbound.rs; here: a failed send names the host only
        let r = Request { method: "GET", url: outbound::parse_url("https://127.0.0.1:1/update?token=secret-value").unwrap(), content_type: None, headers: vec![], body: vec![] };
        let e = real_send(&r).unwrap_err();
        assert!(!e.contains("secret-value") && !e.contains("update"), "{e}");
    }

    #[test]
    fn the_api_never_returns_the_token_and_is_off_by_default() {
        let a = new_app();
        let (c, csrf) = admin_session(&a);
        let get = || json_of(&handle(&a, with_session(req("GET", "/api/v1/ddns", ""), &c, &csrf)));
        assert_eq!(get()["enabled"], false, "opt-in");
        let put = |b: Value| handle(&a, with_session(req("PUT", "/api/v1/ddns", &b.to_string()), &c, &csrf));
        let body = json!({ "enabled": true, "provider": "cloudflare", "hostname": "home.example.net", "zone_id": ZONE, "record_id": ZONE, "token": TOK });
        let r = put(body.clone());
        assert_eq!(r.status, 200);
        let shown = get();
        assert_eq!(shown["hasToken"], true);
        assert!(!shown.to_string().contains(TOK));
        let raw = std::fs::read_to_string(lock(&a.store).dir().join("state.json")).unwrap();
        assert!(!raw.contains(TOK), "sealed at rest");
        // an empty token keeps the stored one; another provider drops it
        let mut keep = body.clone();
        keep["token"] = json!("");
        assert_eq!(put(keep).status, 200);
        assert_eq!(get()["hasToken"], true);
        assert_eq!(put(json!({ "enabled": true, "provider": "duckdns", "hostname": "home.duckdns.org" })).status, 400, "the Cloudflare token isn't reused");
        assert_eq!(put(json!({ "enabled": true, "provider": "cloudflare", "hostname": "home.example.net", "zone_id": ZONE, "record_id": ZONE, "extra": 1 })).status, 400);
        assert_eq!(handle(&a, req("GET", "/api/v1/ddns", "")).status, 401);
        // Update now waits 30 s after the last try, failed or not
        lock(&a.store).state.ddns.last_try = now();
        assert_eq!(handle(&a, with_session(req("POST", "/api/v1/ddns/update", ""), &c, &csrf)).status, 429);
        assert_eq!(handle(&a, with_session(req("DELETE", "/api/v1/ddns", ""), &c, &csrf)).status, 200);
        assert_eq!(get()["hasToken"], false);
    }
}
