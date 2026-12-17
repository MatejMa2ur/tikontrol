//! VPN invites (docs/FEATURES.md "VPN"): a one-time link that gives one new device its WireGuard profile.
//!
//! - An admin makes the device in "Connect a device" as before: the keys are generated in their browser and the peer
//!   is added through Safe apply (`wireguard-peer`, confirmed and revertible). Instead of scanning the QR code there,
//!   the browser hands the finished profile to tikontrol, which seals it (like router passwords, label
//!   `invite:<id>`) and returns a link once: `https://<tikontrol>/invite#<token>`. The token is in the fragment, so it
//!   never reaches a log, a proxy or a Referer header.
//! - The token is 256 random bits; only its SHA-256 is stored. A link works once, for 1-168 hours (24 by default).
//! - Redeeming needs no session: the page posts the token, and tikontrol answers with the profile only if the token
//!   matches an unused, unexpired invite whose peer is on the router (read with the reader: nothing is written). The
//!   sealed profile and the hash are then erased, so the link can't be used again. Every failure looks the same
//!   (invalid, used and expired are one answer) and has a rate limiter of its own (same limits as sign-in,
//!   separate counts, so guessing links can't lock anyone out of signing in).
//! - Expired invites lose their sealed profile at the next sweep. Revoking deletes the invite; the browser then
//!   offers to remove its pending peer through Safe apply (`remove-wireguard-peer`), which is a router change like any
//!   other.

use crate::api::{body, token_hash};
use crate::app::{lock, now, App};
use crate::auth::Session;
use crate::http::{Req, Resp};
use crate::live::Ev;
use crate::ros::cmd::Cmd;
use crate::store::{ct_eq, hex, random_bytes, Role, State};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;

pub const PREFIX: &str = "tikinv_";
pub const MAX_OPEN: usize = 20;
pub const MAX_PROFILE: usize = 2048;
pub const DEFAULT_HOURS: u64 = 24;
pub const MAX_HOURS: u64 = 168;
/// How long a used or expired invite stays listed (without its profile) before it is dropped.
const KEEP_LISTED: u64 = 7 * 86400;
const INVALID: &str = "This invite link is invalid, already used or expired. Ask for a new one.";

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Invite {
    /// random, for listing and revoking; not the token
    pub id: String,
    /// SHA-256 of the token; empty once used or expired
    pub hash: String,
    pub name: String,
    /// the WireGuard peer this profile belongs to
    pub public_key: String,
    pub created: u64,
    pub expires: u64,
    pub by: String,
    /// the profile, sealed with label "invite:<id>"; empty once used or expired
    pub profile: String,
    /// when it was used; 0 = not yet
    pub redeemed: u64,
}

impl Invite {
    fn open(&self, t: u64) -> bool {
        self.redeemed == 0 && t < self.expires && !self.hash.is_empty() && !self.profile.is_empty()
    }
    fn status(&self, t: u64) -> &'static str {
        if self.redeemed > 0 {
            "used"
        } else if t >= self.expires {
            "expired"
        } else {
            "waiting"
        }
    }
}

/// Erases what an expired invite still holds and drops invites that ended more than a week ago.
pub fn sweep(s: &mut State, t: u64) -> bool {
    let before = s.invites.len();
    let mut changed = false;
    for i in s.invites.iter_mut().filter(|i| i.redeemed == 0 && t >= i.expires && !(i.hash.is_empty() && i.profile.is_empty())) {
        i.hash.clear();
        i.profile.clear();
        changed = true;
    }
    s.invites.retain(|i| i.redeemed.max(i.expires) + KEEP_LISTED > t);
    changed || s.invites.len() != before
}

/// A WireGuard profile as "Connect a device" writes it: printable ASCII lines, an [Interface] with a private key and
/// a [Peer] with an endpoint, at most 2 KB. The text itself is never logged or echoed.
pub fn profile_ok(p: &str) -> bool {
    p.len() <= MAX_PROFILE
        && p.bytes().all(|b| b == b'\n' || b == b'\r' || (0x20..0x7f).contains(&b))
        // the companion's "# tikontrol = <address>" line may come first (lib/wgpeer.ts)
        && p.lines().find(|l| !l.starts_with("# tikontrol = ")).is_some_and(|l| l.trim() == "[Interface]")
        && ["PrivateKey", "Address", "[Peer]", "PublicKey", "Endpoint"].iter().all(|k| p.lines().any(|l| l.trim_start().starts_with(k)))
}

fn valid_token(t: &str) -> bool {
    t.strip_prefix(PREFIX).is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
}

fn audit(app: &App, level: &str, text: String) {
    lock(&app.live.history).event(Ev { t: now(), cat: "Admin".into(), level: level.into(), text, mac: None, port: None });
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewInvite {
    name: String,
    public_key: String,
    profile: String,
    #[serde(default)]
    hours: Option<u64>,
}

/// Admin routes: GET/POST/DELETE /api/v1/invites. The token and the profile are never in a response but the one
/// that creates the invite (the token only).
pub fn route(app: &Arc<App>, req: &Req, s: &Session) -> Option<Resp> {
    if req.path != "/api/v1/invites" {
        return None;
    }
    if s.role != Role::Admin {
        return Some(Resp::error(403, "admin role required"));
    }
    if !app.site.is_empty() {
        return Some(Resp::error(400, "invites are for the main router only"));
    }
    let t = now();
    Some(match req.method.as_str() {
        "GET" => {
            let mut st = lock(&app.store);
            if sweep(&mut st.state, t) {
                let _ = st.save();
            }
            let list: Vec<_> = st.state.invites.iter().map(|i| json!({ "id": i.id, "name": i.name, "publicKey": i.public_key, "created": i.created, "expires": i.expires, "redeemed": (i.redeemed > 0).then_some(i.redeemed), "by": i.by, "status": i.status(t) })).collect();
            Resp::json(200, &json!(list)).with("cache-control", "no-store".into())
        }
        "POST" => {
            let b: NewInvite = match body(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let name = match crate::apply::ros_name(&b.name) {
                Ok(n) if n.len() <= 40 => n,
                _ => return Some(Resp::error(400, "name: 1-40 letters, digits, spaces and - _ .")),
            };
            let Ok(key) = crate::apply::wg_key(&b.public_key) else { return Some(Resp::error(400, "invalid WireGuard public key")) };
            if !profile_ok(&b.profile) {
                return Some(Resp::error(400, "the profile is not a WireGuard profile from Connect a device (at most 2 KB)"));
            }
            let hours = b.hours.unwrap_or(DEFAULT_HOURS);
            if !(1..=MAX_HOURS).contains(&hours) {
                return Some(Resp::error(400, "an invite lasts 1-168 hours"));
            }
            let token = format!("{PREFIX}{}", hex(&random_bytes::<32>()));
            let id = hex(&random_bytes::<8>());
            let mut st = lock(&app.store);
            sweep(&mut st.state, t);
            if st.state.invites.iter().filter(|i| i.open(t)).count() >= MAX_OPEN {
                return Some(Resp::error(409, "20 invites are waiting already: revoke some first"));
            }
            if st.state.invites.iter().any(|i| i.open(t) && i.public_key == key) {
                return Some(Resp::error(409, "this device has a waiting invite already"));
            }
            let profile = st.sealer.seal(&format!("invite:{id}"), &b.profile);
            let expires = t + hours * 3600;
            st.state.invites.push(Invite { id: id.clone(), hash: token_hash(&token), name: name.clone(), public_key: key, created: t, expires, by: s.user.clone(), profile, redeemed: 0 });
            if st.save().is_err() {
                return Some(Resp::error(500, "could not save state"));
            }
            drop(st);
            audit(app, "warning", format!("{}: VPN invite for {name} created, valid {hours} h", s.user));
            Resp::json(200, &json!({ "id": id, "token": token, "expires": expires })).with("cache-control", "no-store".into())
        }
        "DELETE" => {
            let id = req.param("id").unwrap_or_default();
            let mut st = lock(&app.store);
            let Some(n) = st.state.invites.iter().position(|i| i.id == id) else { return Some(Resp::error(404, "no such invite")) };
            let gone = st.state.invites.remove(n);
            if st.save().is_err() {
                return Some(Resp::error(500, "could not save state"));
            }
            drop(st);
            audit(app, "info", format!("{}: VPN invite for {} revoked", s.user, gone.name));
            // the browser offers to remove the peer (a router change, through Safe apply)
            Resp::json(200, &json!({ "ok": true, "publicKey": gone.public_key, "used": gone.redeemed > 0 }))
        }
        _ => Resp::error(405, "use GET, POST or DELETE"),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Redeem {
    token: String,
}

/// Whether the router has this enabled peer (read with the reader).
fn peer_ready(app: &App, key: &str) -> bool {
    if let Some(d) = &app.demo {
        return d["wgPeers"].as_array().is_some_and(|p| p.iter().any(|x| x["public-key"] == key));
    }
    app.with_reader(|r| r.run(&Cmd::new("/interface/wireguard/peers/print").proplist(&["public-key", "disabled"]).query("public-key", key)))
        .is_ok_and(|rows| rows.iter().any(|x| x.get("public-key").is_some_and(|k| k == key) && !x.get("disabled").is_some_and(|d| d == "true" || d == "yes")))
}

/// POST /api/v1/invites/redeem (public): the profile, once.
pub fn redeem(app: &App, req: &Req) -> Resp {
    let b: Redeem = match body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let ip = req.peer.unwrap_or(std::net::IpAddr::from([0, 0, 0, 0]));
    // counted before the lookup, so parallel guesses can't all pass; given back when the token is right
    if let Err(wait) = lock(&app.redeem).take(ip) {
        return Resp::error(429, "too many attempts, try again later").with("retry-after", wait.to_string());
    }
    let invalid = || Resp::error(404, INVALID).with("cache-control", "no-store".into());
    if !valid_token(b.token.trim()) {
        return invalid();
    }
    let h = token_hash(b.token.trim());
    let t = now();
    let find = |st: &State| st.invites.iter().position(|i| i.open(t) && ct_eq(i.hash.as_bytes(), h.as_bytes()));
    let key = {
        let mut st = lock(&app.store);
        if sweep(&mut st.state, t) {
            let _ = st.save();
        }
        match find(&st.state) {
            Some(n) => st.state.invites[n].public_key.clone(),
            None => return invalid(),
        }
    };
    lock(&app.redeem).refund(ip);
    // the router is read without holding the store
    if !peer_ready(app, &key) {
        return Resp::error(409, "This device's VPN access isn't on the router yet (or it was paused). Try again later, or ask whoever sent the link.").with("cache-control", "no-store".into());
    }
    let mut st = lock(&app.store);
    let Some(n) = find(&st.state) else { return invalid() }; // used in the meantime
    let i = st.state.invites[n].clone();
    let profile = st.sealer.open_str(&format!("invite:{}", i.id), &i.profile);
    // erased whether or not it opens: a link works once
    let x = &mut st.state.invites[n];
    x.hash.clear();
    x.profile.clear();
    x.redeemed = t;
    let saved = st.save();
    drop(st);
    let Some(profile) = profile.filter(|_| saved.is_ok()) else { return Resp::error(500, "the invite could not be opened: ask for a new one") };
    audit(app, "warning", format!("VPN invite for {} used from {ip}", i.name));
    Resp::json(200, &json!({ "name": i.name, "profile": profile })).with("cache-control", "no-store".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::handle;
    use crate::api::tests::{admin_session, req, with_session};
    use crate::app::{tests::fake_router, Connector};
    use crate::http::Body;
    use crate::ros::conn::Router;
    use crate::ros::queries::tests::row;
    use crate::store::{tests::tmpdir, Cred, Mode, RouterCfg, Store};
    use serde_json::Value;

    const K: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const PRIV: &str = "PRIVPRIVPRIVPRIVPRIVPRIVPRIVPRIVPRIVPRIVPRI=";

    fn profile() -> String {
        format!("[Interface]\nPrivateKey = {PRIV}\nAddress = 10.66.0.9/32\nDNS = 192.168.88.1\n\n[Peer]\nPublicKey = {K}\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.net:13231\n")
    }

    /// A router whose reader sees one WireGuard peer with key K (disabled when `paused`).
    fn app(paused: bool) -> Arc<App> {
        let mut store = Store::open(&tmpdir("invites")).unwrap();
        let pw = store.sealer.seal("router-password:reader", "router-pass");
        store.state.router = Some(RouterCfg { host: "192.0.2.1".into(), port: 8729, pin: "00".into(), mode: Mode::ReadOnly, reader: Cred { user: "tik-read".into(), password: pw }, writer: None });
        let conn: Connector = Arc::new(move |_, user, _| {
            let mut f = fake_router(user, "read,api,test");
            f.answers.insert("/interface/wireguard/peers/print".into(), Ok(vec![row(&[("public-key", K), ("disabled", if paused { "true" } else { "false" })])]));
            Ok(Box::new(f) as Box<dyn Router + Send>)
        });
        Arc::new(App::new(store, conn, true))
    }

    fn json_of(r: &Resp) -> Value {
        match &r.body {
            Body::Bytes(b) => serde_json::from_slice(b).unwrap_or(Value::Null),
            _ => Value::Null,
        }
    }

    fn create(a: &Arc<App>, c: &str, csrf: &str, hours: u64) -> (String, String) {
        let b = json!({ "name": "Guest phone", "public_key": K, "profile": profile(), "hours": hours }).to_string();
        let r = handle(a, with_session(req("POST", "/api/v1/invites", &b), c, csrf));
        assert_eq!(r.status, 200, "{:?}", json_of(&r));
        let v = json_of(&r);
        (v["id"].as_str().unwrap().into(), v["token"].as_str().unwrap().into())
    }

    fn redeem_as(a: &Arc<App>, token: &str, ip: &str) -> Resp {
        let mut q = req("POST", "/api/v1/invites/redeem", &json!({ "token": token }).to_string());
        q.peer = Some(ip.parse().unwrap());
        handle(a, q)
    }

    #[test]
    fn a_link_gives_the_profile_once_without_a_session() {
        let a = app(false);
        let (c, csrf) = admin_session(&a);
        let (id, token) = create(&a, &c, &csrf, 24);
        assert!(token.starts_with(PREFIX) && token.len() == PREFIX.len() + 64, "256 random bits");
        // stored: only the hash and a sealed profile, never the token or the key in clear
        let raw = std::fs::read_to_string(lock(&a.store).dir().join("state.json")).unwrap_or_default();
        assert!(!raw.contains(&token) && !raw.contains(PRIV) && raw.contains(&token_hash(&token)));
        let listed = json_of(&handle(&a, with_session(req("GET", "/api/v1/invites", ""), &c, &csrf)));
        assert_eq!(listed[0]["status"], "waiting");
        assert!(!listed.to_string().contains(&token_hash(&token)) && !listed.to_string().contains(PRIV), "the list holds no hash and no profile");

        let r = redeem_as(&a, &token, "198.51.100.7");
        assert_eq!(r.status, 200);
        assert_eq!(json_of(&r)["profile"], profile());
        assert_eq!(json_of(&r)["name"], "Guest phone");
        // single use: the same answer as a wrong token, and nothing left to open
        let again = redeem_as(&a, &token, "198.51.100.7");
        assert_eq!((again.status, json_of(&again)["error"].clone()), (404, json!(INVALID)));
        let st = lock(&a.store);
        let i = st.state.invites.iter().find(|i| i.id == id).unwrap();
        assert!(i.hash.is_empty() && i.profile.is_empty() && i.redeemed > 0);
    }

    #[test]
    fn expired_links_are_refused_and_erased() {
        let a = app(false);
        let (c, csrf) = admin_session(&a);
        let (id, token) = create(&a, &c, &csrf, 1);
        lock(&a.store).state.invites[0].expires = now() - 1;
        let r = redeem_as(&a, &token, "198.51.100.8");
        assert_eq!((r.status, json_of(&r)["error"].clone()), (404, json!(INVALID)), "expired looks like invalid");
        let st = lock(&a.store);
        let i = st.state.invites.iter().find(|i| i.id == id).unwrap();
        assert!(i.hash.is_empty() && i.profile.is_empty(), "the sweep erased the sealed profile");
        drop(st);
        // listed as expired, dropped a week later
        assert_eq!(json_of(&handle(&a, with_session(req("GET", "/api/v1/invites", ""), &c, &csrf)))[0]["status"], "expired");
        let mut st = lock(&a.store);
        st.state.invites[0].expires = now() - KEEP_LISTED - 1;
        assert!(sweep(&mut st.state, now()) && st.state.invites.is_empty());
    }

    #[test]
    fn guessing_is_rate_limited_and_reveals_nothing() {
        let a = app(false);
        let (c, csrf) = admin_session(&a);
        let (_, token) = create(&a, &c, &csrf, 24);
        let wrong = format!("{PREFIX}{}", "0".repeat(64));
        let shapes = [wrong.as_str(), "", "tikinv_", "x", &token[..token.len() - 1], &token.to_uppercase()];
        let mut bodies = vec![];
        for (n, t) in shapes.iter().enumerate().take(5) {
            let r = redeem_as(&a, t, "203.0.113.9");
            assert_eq!(r.status, 404, "attempt {n}");
            bodies.push(json_of(&r));
        }
        assert!(bodies.windows(2).all(|w| w[0] == w[1]), "one answer for every wrong token");
        // the sixth try from that address is refused before the token is even looked at, the right one too
        assert_eq!(redeem_as(&a, &token, "203.0.113.9").status, 429);
        // guessing links doesn't use up sign-in's limits: that address can still try to sign in
        assert!(lock(&a.limiter).check("203.0.113.9".parse().unwrap()).is_ok(), "a limiter of its own");
        // another address still works, and a correct token doesn't count as a failure
        assert_eq!(redeem_as(&a, &token, "203.0.113.10").status, 200);
        // a session isn't needed, but same-origin still is (CSRF on public POSTs)
        let mut cross = req("POST", "/api/v1/invites/redeem", &json!({ "token": token }).to_string());
        cross.headers.retain(|(k, _)| k != "origin");
        cross.headers.push(("origin".into(), "https://evil.example".into()));
        assert_eq!(handle(&a, cross).status, 403);
    }

    #[test]
    fn not_ready_until_the_peer_is_on_the_router_and_revoking_ends_it() {
        let a = app(true);
        let (c, csrf) = admin_session(&a);
        let (id, token) = create(&a, &c, &csrf, 24);
        let r = redeem_as(&a, &token, "198.51.100.20");
        assert_eq!(r.status, 409, "a paused or missing peer: the invite stays unused");
        assert!(lock(&a.store).state.invites[0].redeemed == 0);
        let del = handle(&a, with_session(req("DELETE", &format!("/api/v1/invites?id={id}"), ""), &c, &csrf));
        assert_eq!((del.status, json_of(&del)["publicKey"].clone()), (200, json!(K)), "the browser then removes the peer through Safe apply");
        assert_eq!(redeem_as(&a, &token, "198.51.100.20").status, 404);
    }

    #[test]
    fn only_admins_create_and_input_is_checked() {
        let a = app(false);
        let (c, csrf) = admin_session(&a);
        assert_eq!(handle(&a, req("GET", "/api/v1/invites", "")).status, 401);
        let post = |b: Value| handle(&a, with_session(req("POST", "/api/v1/invites", &b.to_string()), &c, &csrf)).status;
        assert_eq!(post(json!({ "name": "x", "public_key": "nope", "profile": profile() })), 400);
        assert_eq!(post(json!({ "name": "x;y", "public_key": K, "profile": profile() })), 400);
        assert_eq!(post(json!({ "name": "x", "public_key": K, "profile": "hello" })), 400);
        assert_eq!(post(json!({ "name": "x", "public_key": K, "profile": format!("{}{}", profile(), "#".repeat(MAX_PROFILE)) })), 400);
        assert_eq!(post(json!({ "name": "x", "public_key": K, "profile": profile(), "hours": 0 })), 400);
        assert_eq!(post(json!({ "name": "x", "public_key": K, "profile": profile(), "hours": 169 })), 400);
        assert_eq!(post(json!({ "name": "x", "public_key": K, "profile": profile(), "extra": 1 })), 400);
        assert_eq!(post(json!({ "name": "x", "public_key": K, "profile": profile() })), 200);
        assert_eq!(post(json!({ "name": "y", "public_key": K, "profile": profile() })), 409, "one waiting invite per device");
    }

    #[test]
    fn profile_shape() {
        assert!(profile_ok(&profile()));
        assert!(!profile_ok(&profile().replace("[Peer]", "")));
        assert!(!profile_ok(&format!("# x\n{}", profile())));
        assert!(profile_ok(&format!("# tikontrol = https://tik.example.net/\n{}", profile())));
        assert!(!profile_ok(&profile().replace("vpn.example.net", "vpn.example.net\u{7}")));
        assert!(valid_token(&format!("{PREFIX}{}", "a1".repeat(32))));
        assert!(!valid_token(&format!("{PREFIX}{}", "A1".repeat(32))));
    }
}
