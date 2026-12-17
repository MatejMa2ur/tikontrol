//! Optional second factor for tikontrol's own accounts: TOTP (RFC 6238 with HMAC-SHA1, 6 digits,
//! 30 s steps, one step either side) plus one-time recovery codes. MikroTik-account sign-ins are
//! checked by the router and are not covered.
//!
//! - Enrolment needs the account's password, shows the key once (otpauth:// URI) and only turns MFA
//!   on after a valid code. The key is sealed at rest (label "mfa:<name>") and never returned again.
//! - With MFA on, the password step opens no session: it sets a short-lived, HttpOnly pending cookie
//!   that only `/api/v1/login/mfa` accepts. Failed codes count against the login rate limiter, per
//!   pending sign-in and per account. A time step is never accepted twice.
//! - Recovery codes are stored as SHA-256 (they are 80 random bits, so a slow hash adds nothing) and
//!   each works once.

use crate::api::{body, saved};
use crate::app::{lock, App};
use crate::auth::{self, sha256_hex, Session};
use crate::http::{Req, Resp};
use crate::store::{ct_eq, hex, random_bytes, unhex, Mfa, Role, Sealer};
use ring::hmac;
use serde::Deserialize;
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const STEP: u64 = 30;
pub const ISSUER: &str = "tikontrol";
pub const RECOVERY_CODES: usize = 8;
/// the pending sign-in cookie: only sent to /api/v1/login and /api/v1/login/mfa
pub const COOKIE: &str = "tik_m";
const PENDING_TTL: Duration = Duration::from_secs(5 * 60);
const ENROL_TTL: Duration = Duration::from_secs(10 * 60);
/// wrong codes before a pending sign-in is dropped (the password must be entered again)
const MAX_TRIES: u32 = 3;
/// wrong codes per account in `USER_WINDOW`, from any address, before codes for it are refused
const PER_USER_FAILS: usize = 10;
const USER_WINDOW: Duration = Duration::from_secs(15 * 60);
const MAX_PENDING: usize = 1000;

/// HOTP (RFC 4226) with HMAC-SHA1. SHA-1 is what every authenticator app uses for TOTP; as an HMAC it is not broken.
pub fn hotp(key: &[u8], counter: u64, digits: u32) -> u32 {
    let k = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    let mac = hmac::sign(&k, &counter.to_be_bytes());
    let h = mac.as_ref();
    let o = (h[h.len() - 1] & 0x0f) as usize;
    let bin = u32::from_be_bytes([h[o] & 0x7f, h[o + 1], h[o + 2], h[o + 3]]);
    bin % 10u32.pow(digits)
}

fn code_at(key: &[u8], step: u64) -> String {
    format!("{:06}", hotp(key, step, 6))
}

/// Checks a 6-digit code against the steps around `now`, accepting only steps after `last`.
/// All three candidates are computed and compared in constant time. Returns the matched step.
pub fn check_totp(key: &[u8], code: &str, now: u64, last: u64) -> Option<u64> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let t = now / STEP;
    let mut hit = None;
    for s in [t.saturating_sub(1), t, t + 1] {
        let ok = ct_eq(code_at(key, s).as_bytes(), code.as_bytes());
        if ok && s > last && hit.is_none() {
            hit = Some(s);
        }
    }
    hit
}

/// RFC 4648 base32 without padding (authenticator apps want the key this way).
pub fn base32(b: &[u8]) -> String {
    const A: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for &x in b {
        buf = (buf << 8) | x as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(A[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(A[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Account names are limited to `[A-Za-z0-9._-]` (auth::valid_username), so nothing needs escaping.
pub fn otpauth_uri(name: &str, key: &[u8]) -> String {
    format!("otpauth://totp/{ISSUER}:{name}?secret={}&issuer={ISSUER}&algorithm=SHA1&digits=6&period={STEP}", base32(key))
}

fn label(name: &str) -> String {
    format!("mfa:{name}")
}

/// Recovery codes as shown: 16 base32 characters in groups of four. Spaces, dashes and case are ignored when typed.
fn new_recovery() -> (Vec<String>, Vec<String>) {
    (0..RECOVERY_CODES)
        .map(|_| {
            let c = base32(&random_bytes::<10>());
            let shown = c.as_bytes().chunks(4).map(|g| std::str::from_utf8(g).unwrap_or_default()).collect::<Vec<_>>().join("-");
            (shown, sha256_hex(&c))
        })
        .unzip()
}

fn normalize_recovery(code: &str) -> Option<String> {
    let c: String = code.chars().filter(|c| !matches!(c, '-' | ' ')).collect::<String>().to_ascii_uppercase();
    (c.len() == 16 && c.bytes().all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b))).then_some(c)
}

/// What a correct code was.
#[derive(Debug, PartialEq)]
pub enum Used {
    Totp,
    Recovery,
}

/// Checks a TOTP or recovery code for `name` and records it as used (the caller saves the state).
pub fn verify_code(sealer: &Sealer, name: &str, m: &mut Mfa, code: &str, now: u64) -> Option<Used> {
    let code = code.trim();
    if code.len() > 64 {
        return None;
    }
    if code.len() == 6 {
        let key = sealer.open_str(&label(name), &m.secret).and_then(|h| unhex(&h))?;
        let step = check_totp(&key, code, now, m.last_step)?;
        m.last_step = step;
        return Some(Used::Totp);
    }
    let h = sha256_hex(&normalize_recovery(code)?);
    let mut hit = None;
    for (i, r) in m.recovery.iter().enumerate() {
        if ct_eq(r.as_bytes(), h.as_bytes()) && hit.is_none() {
            hit = Some(i);
        }
    }
    m.recovery.remove(hit?);
    Some(Used::Recovery)
}

struct PendingLogin {
    user: String,
    remember: bool,
    created: Instant,
    tries: u32,
}

/// In-memory only: a restart drops every pending sign-in and enrolment.
#[derive(Default)]
pub struct Pending {
    /// keyed by SHA-256 of the pending cookie
    logins: HashMap<String, PendingLogin>,
    /// account name -> (key, started): the key is only stored (sealed) once a code confirms it
    enrol: HashMap<String, (Vec<u8>, Instant)>,
    fails: HashMap<String, VecDeque<Instant>>,
}

impl Pending {
    fn sweep(&mut self) {
        let now = Instant::now();
        self.logins.retain(|_, p| now.duration_since(p.created) < PENDING_TTL);
        self.enrol.retain(|_, (_, t)| now.duration_since(*t) < ENROL_TTL);
        self.fails.retain(|_, q| {
            q.retain(|t| now.duration_since(*t) < USER_WINDOW);
            !q.is_empty()
        });
    }

    /// Starts a sign-in that waits for its second factor; returns the cookie value.
    fn start(&mut self, user: &str, remember: bool) -> Option<String> {
        self.sweep();
        if self.logins.len() >= MAX_PENDING {
            return None;
        }
        let token = hex(&random_bytes::<32>());
        self.logins.insert(sha256_hex(&token), PendingLogin { user: user.into(), remember, created: Instant::now(), tries: 0 });
        Some(token)
    }

    fn user_blocked(&self, user: &str) -> bool {
        self.fails.get(user).is_some_and(|q| q.len() >= PER_USER_FAILS)
    }

    fn fail_user(&mut self, user: &str) {
        self.fails.entry(user.into()).or_default().push_back(Instant::now());
    }

    /// Ends every pending sign-in of an account (MFA turned off, account removed).
    pub fn drop_user(&mut self, user: &str) {
        self.logins.retain(|_, p| p.user != user);
        self.enrol.remove(user);
    }
}

fn pending_cookie(token: &str, tls: bool) -> String {
    let age = if token.is_empty() { 0 } else { PENDING_TTL.as_secs() };
    format!("{COOKIE}={token}; Path=/api/v1/login; HttpOnly; SameSite=Strict; Max-Age={age}{}", if tls { "; Secure" } else { "" })
}

fn peer(req: &Req) -> IpAddr {
    req.peer.unwrap_or(IpAddr::from([0, 0, 0, 0]))
}

fn event(app: &App, level: &str, text: String) {
    lock(&app.live.history).event(crate::live::Ev { t: crate::app::now(), cat: "Admin".into(), level: level.into(), text, mac: None, port: None });
}

/// The password was right and the account has MFA on: no session yet, only a pending cookie.
pub fn password_ok(app: &App, user: &str, remember: bool) -> Resp {
    let Some(token) = lock(&app.mfa).start(user, remember) else { return Resp::error(429, "too many sign-ins in progress, try again later") };
    Resp::json(200, &json!({ "mfa": true })).with("set-cookie", pending_cookie(&token, app.tls))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CodeIn {
    code: String,
}

/// `POST /api/v1/login/mfa`: the second sign-in step.
pub fn login_step(app: &App, req: &Req) -> Resp {
    let b: CodeIn = match body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let ip = peer(req);
    if let Err(wait) = lock(&app.limiter).check(ip) {
        return Resp::error(429, "too many failed sign-ins, try again later").with("retry-after", wait.to_string());
    }
    let expired = || Resp::error(401, "sign-in expired: enter your password again").with("set-cookie", pending_cookie("", app.tls));
    let Some(key) = req.cookie(COOKIE).map(sha256_hex) else { return expired() };
    let (user, remember) = {
        let mut p = lock(&app.mfa);
        p.sweep();
        let Some(pl) = p.logins.get(&key) else { return expired() };
        let (user, remember) = (pl.user.clone(), pl.remember);
        if p.user_blocked(&user) {
            return Resp::error(429, "too many wrong codes for this account, try again later").with("retry-after", USER_WINDOW.as_secs().to_string());
        }
        (user, remember)
    };
    // check and record the code under one store lock, so two requests can't both use it
    let now = crate::app::now();
    let mut guard = lock(&app.store);
    let st = &mut *guard;
    let (sealer, admins) = (&st.sealer, &mut st.state.admins);
    let found = admins.iter_mut().find(|a| a.name == user).and_then(|a| {
        let role = a.role.clone();
        let m = a.mfa.as_mut()?;
        Some((verify_code(sealer, &user, m, &b.code, now), role, m.recovery.len()))
    });
    let Some((used, role, left)) = found else {
        drop(guard);
        lock(&app.mfa).logins.remove(&key);
        return expired(); // account removed or MFA turned off meanwhile
    };
    let Some(used) = used else {
        drop(guard);
        let locked = {
            let mut l = lock(&app.limiter);
            l.fail(ip);
            l.check(ip).err()
        };
        let mut p = lock(&app.mfa);
        p.fail_user(&user);
        let gone = p.logins.get_mut(&key).is_none_or(|pl| {
            pl.tries += 1;
            pl.tries >= MAX_TRIES
        });
        if gone {
            p.logins.remove(&key);
        }
        drop(p);
        event(app, "warning", format!("Wrong sign-in code for {user} from {ip}"));
        if let Some(wait) = locked {
            event(app, "error", format!("Sign-ins from {ip} are blocked for {wait} s after repeated failures"));
        }
        let r = Resp::error(401, if gone { "wrong code: enter your password again" } else { "wrong code" });
        return if gone { r.with("set-cookie", pending_cookie("", app.tls)) } else { r };
    };
    if guard.save().is_err() {
        return Resp::error(500, "could not save state");
    }
    drop(guard);
    lock(&app.mfa).logins.remove(&key);
    lock(&app.limiter).success(ip);
    if used == Used::Recovery {
        event(app, "warning", format!("{user} signed in with a recovery code from {ip} ({left} left)"));
    } else {
        event(app, "info", format!("{user} signed in (tikontrol account, MFA) from {ip}"));
    }
    if role == Role::Admin && app.claim().is_err() {
        return Resp::error(500, "could not save state");
    }
    let (token, s) = lock(&app.sessions).create(&user, role.clone());
    let mut resp = Resp::json(200, &json!({ "user": s.user, "role": s.role, "csrf": s.csrf, "recoveryLeft": (used == Used::Recovery).then_some(left) }))
        .with("set-cookie", auth::session_cookie(&token, app.tls))
        .with("set-cookie", pending_cookie("", app.tls));
    if remember {
        resp = crate::api::remember(app, resp, &user, role, None);
    }
    resp
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordIn {
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DisableIn {
    password: String,
    code: String,
}

/// Re-authentication for MFA changes: the local account's password, under the login rate limit.
fn reauth(app: &App, req: &Req, user: &str, pw: &str) -> Result<(), Resp> {
    let ip = peer(req);
    if let Err(wait) = lock(&app.limiter).check(ip) {
        return Err(Resp::error(429, "too many failed attempts, try again later").with("retry-after", wait.to_string()));
    }
    let admins = lock(&app.store).state.admins.clone();
    if auth::verify(&admins, user, pw).is_none() {
        lock(&app.limiter).fail(ip);
        return Err(Resp::error(403, "password is wrong"));
    }
    Ok(())
}

/// `/api/v1/admins/mfa*`: the signed-in account's own second factor. Only tikontrol accounts have one.
pub fn route(app: &Arc<App>, req: &Req, s: &Session) -> Option<Resp> {
    if !req.path.starts_with("/api/v1/admins/mfa") {
        return None;
    }
    let local = lock(&app.store).state.admins.iter().find(|a| a.name == s.user).map(|a| a.mfa.as_ref().map(|m| m.recovery.len()));
    let not_local = || Resp::error(409, "only tikontrol accounts have MFA here: protect a MikroTik account on the router");
    Some(match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/v1/admins/mfa") => Resp::json(200, &json!({ "local": local.is_some() && s.ros.is_none(), "enabled": local.flatten().is_some(), "recoveryLeft": local.flatten() })),
        _ if local.is_none() || s.ros.is_some() => not_local(),
        ("POST", "/api/v1/admins/mfa/start") => {
            let b: PasswordIn = match body(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            if let Err(r) = reauth(app, req, &s.user, &b.password) {
                return Some(r);
            }
            if local.flatten().is_some() {
                return Some(Resp::error(409, "MFA is already on: turn it off first to set up a new authenticator"));
            }
            let key = random_bytes::<20>().to_vec();
            let uri = otpauth_uri(&s.user, &key);
            let secret = base32(&key);
            let mut p = lock(&app.mfa);
            p.sweep();
            p.enrol.insert(s.user.clone(), (key, Instant::now()));
            Resp::json(200, &json!({ "uri": uri, "secret": secret }))
        }
        ("POST", "/api/v1/admins/mfa/confirm") => confirm(app, req, s),
        ("POST", "/api/v1/admins/mfa/disable") => {
            let b: DisableIn = match body(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            if let Err(r) = reauth(app, req, &s.user, &b.password) {
                return Some(r);
            }
            let mut guard = lock(&app.store);
            let st = &mut *guard;
            let (sealer, admins) = (&st.sealer, &mut st.state.admins);
            let Some(a) = admins.iter_mut().find(|a| a.name == s.user) else { return Some(not_local()) };
            let Some(m) = a.mfa.as_mut() else { return Some(Resp::error(409, "MFA is already off")) };
            if verify_code(sealer, &s.user, m, &b.code, crate::app::now()).is_none() {
                drop(guard);
                lock(&app.limiter).fail(peer(req));
                return Some(Resp::error(403, "that code is wrong"));
            }
            let old = a.mfa.take();
            let r = guard.save();
            if r.is_err() {
                if let Some(a) = guard.state.admins.iter_mut().find(|a| a.name == s.user) {
                    a.mfa = old;
                }
                return Some(saved(r));
            }
            drop(guard);
            lock(&app.mfa).drop_user(&s.user);
            lock(&app.limiter).success(peer(req));
            event(app, "warning", format!("{}: turned off MFA", s.user));
            saved(r)
        }
        _ => Resp::error(404, "not found"),
    })
}

/// Turns MFA on once a code from the new authenticator matches. Like a password change, every other
/// session and "keep me signed in" browser of the account ends; this browser gets a new session.
fn confirm(app: &App, req: &Req, s: &Session) -> Resp {
    let b: CodeIn = match body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let ip = peer(req);
    if let Err(wait) = lock(&app.limiter).check(ip) {
        return Resp::error(429, "too many failed attempts, try again later").with("retry-after", wait.to_string());
    }
    let key = {
        let mut p = lock(&app.mfa);
        p.sweep();
        match p.enrol.get(&s.user) {
            Some((k, _)) => k.clone(),
            None => return Resp::error(409, "set-up expired: start again"),
        }
    };
    let Some(step) = check_totp(&key, b.code.trim(), crate::app::now(), 0) else {
        lock(&app.limiter).fail(ip);
        return Resp::error(403, "that code is wrong: check the time on your phone and try the next code");
    };
    let (shown, hashes) = new_recovery();
    let mut st = lock(&app.store);
    let sealed = st.sealer.seal(&label(&s.user), &hex(&key));
    let Some(a) = st.state.admins.iter_mut().find(|a| a.name == s.user) else { return Resp::error(404, "no such user") };
    if a.mfa.is_some() {
        return Resp::error(409, "MFA is already on");
    }
    a.mfa = Some(Mfa { secret: sealed, last_step: step, recovery: hashes });
    let before = std::mem::take(&mut st.state.remembered);
    let (gone, kept): (Vec<_>, Vec<_>) = before.into_iter().partition(|r| r.user == s.user);
    st.state.remembered = kept;
    if st.save().is_err() {
        st.state.remembered.extend(gone);
        if let Some(a) = st.state.admins.iter_mut().find(|a| a.name == s.user) {
            a.mfa = None;
        }
        return Resp::error(500, "could not save state");
    }
    drop(st);
    lock(&app.mfa).enrol.remove(&s.user);
    lock(&app.limiter).success(ip);
    let mut sessions = lock(&app.sessions);
    sessions.remove_user(&s.user);
    let (token, ns) = sessions.create(&s.user, s.role.clone());
    drop(sessions);
    event(app, "info", format!("{}: turned on MFA", s.user));
    Resp::json(200, &json!({ "recovery": shown, "user": ns.user, "role": ns.role, "csrf": ns.csrf }))
        .with("set-cookie", auth::session_cookie(&token, app.tls))
        .with("set-cookie", auth::remember_cookie("", app.tls))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::handle;
    use crate::api::tests::{admin_session, new_app, req, with_session};
    use crate::http::Body;
    use serde_json::Value;

    const RFC_KEY: &[u8] = b"12345678901234567890";

    #[test]
    fn rfc6238_sha1_vectors() {
        // RFC 6238 appendix B (SHA-1, 8 digits); the 6-digit code is the same value mod 10^6
        for (t, want) in [(59u64, 94287082u32), (1111111109, 7081804), (1111111111, 14050471), (1234567890, 89005924), (2000000000, 69279037), (20000000000, 65353130)] {
            assert_eq!(hotp(RFC_KEY, t / STEP, 8), want, "t={t}");
            assert_eq!(code_at(RFC_KEY, t / STEP), format!("{:06}", want % 1_000_000));
        }
        // RFC 4226 appendix D
        assert_eq!(hotp(RFC_KEY, 0, 6), 755224);
        assert_eq!(hotp(RFC_KEY, 9, 6), 520489);
    }

    #[test]
    fn window_replay_and_format() {
        let t = 1111111111;
        let now = code_at(RFC_KEY, t / STEP);
        assert_eq!(check_totp(RFC_KEY, &now, t, 0), Some(t / STEP));
        assert_eq!(check_totp(RFC_KEY, &code_at(RFC_KEY, t / STEP - 1), t, 0), Some(t / STEP - 1));
        assert_eq!(check_totp(RFC_KEY, &code_at(RFC_KEY, t / STEP + 1), t, 0), Some(t / STEP + 1));
        assert_eq!(check_totp(RFC_KEY, &code_at(RFC_KEY, t / STEP - 2), t, 0), None, "outside ±1 step");
        assert_eq!(check_totp(RFC_KEY, &now, t, t / STEP), None, "same step twice");
        assert_eq!(check_totp(RFC_KEY, &code_at(RFC_KEY, t / STEP - 1), t, t / STEP), None, "older than the last one");
        assert_eq!(check_totp(RFC_KEY, "12345", t, 0), None);
        assert_eq!(check_totp(RFC_KEY, "12345a", t, 0), None);
        assert_eq!(check_totp(RFC_KEY, "１２３４５６", t, 0), None);
    }

    #[test]
    fn base32_and_uri() {
        assert_eq!(base32(b""), "");
        assert_eq!(base32(b"f"), "MY");
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32(RFC_KEY), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(otpauth_uri("admin", RFC_KEY), "otpauth://totp/tikontrol:admin?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=tikontrol&algorithm=SHA1&digits=6&period=30");
    }

    #[test]
    fn recovery_codes_work_once() {
        let s = Sealer::from_key(&[3u8; 32]);
        let (shown, hashes) = new_recovery();
        assert_eq!(shown.len(), RECOVERY_CODES);
        assert!(hashes.iter().all(|h| !shown.iter().any(|c| h.contains(&c.replace('-', "")))));
        let mut m = Mfa { secret: s.seal("mfa:admin", &hex(RFC_KEY)), last_step: 0, recovery: hashes };
        let typed = shown[2].to_lowercase().replace('-', " ");
        assert_eq!(verify_code(&s, "admin", &mut m, &typed, 0), Some(Used::Recovery));
        assert_eq!(verify_code(&s, "admin", &mut m, &shown[2], 0), None, "used once");
        assert_eq!(m.recovery.len(), RECOVERY_CODES - 1);
        assert_eq!(verify_code(&s, "admin", &mut m, "AAAA-AAAA-AAAA-AAAA", 0), None);
        // the key is bound to the account name
        assert_eq!(verify_code(&s, "other", &mut m, &code_at(RFC_KEY, 1000), 1000 * STEP), None);
        assert_eq!(verify_code(&s, "admin", &mut m, &code_at(RFC_KEY, 1000), 1000 * STEP), Some(Used::Totp));
        assert_eq!(m.last_step, 1000);
    }

    fn json_of(r: &Resp) -> Value {
        match &r.body {
            Body::Bytes(b) => serde_json::from_slice(b).unwrap_or(Value::Null),
            _ => Value::Null,
        }
    }

    fn cookie(r: &Resp, name: &str) -> Option<String> {
        r.headers.iter().filter(|(k, _)| *k == "set-cookie").filter_map(|(_, v)| v.split(';').next()?.split_once('=')).find(|(k, _)| *k == name).map(|(_, v)| v.to_string())
    }

    fn with_pending(mut r: Req, token: &str) -> Req {
        r.headers.push(("cookie".into(), format!("{COOKIE}={token}")));
        r
    }

    fn key_of(uri: &str) -> Vec<u8> {
        // decode the base32 key from the URI, like an authenticator app would
        let s = uri.split("secret=").nth(1).unwrap().split('&').next().unwrap();
        let (mut buf, mut bits, mut out) = (0u32, 0u32, vec![]);
        for c in s.bytes() {
            let v = if c.is_ascii_uppercase() { c - b'A' } else { c - b'2' + 26 } as u32;
            buf = (buf << 5) | v;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                out.push((buf >> bits) as u8);
            }
        }
        out
    }

    /// Enrols "admin" and returns (cookie, csrf, key, recovery codes).
    fn enrol(app: &Arc<App>) -> (String, String, Vec<u8>, Vec<String>) {
        let (c, csrf) = admin_session(app);
        let call = |p: &str, b: &str| handle(app, with_session(req("POST", p, b), &c, &csrf));
        assert_eq!(call("/api/v1/admins/mfa/start", r#"{"password":"wrong password!!"}"#).status, 403);
        let r = call("/api/v1/admins/mfa/start", r#"{"password":"a long admin password"}"#);
        assert_eq!(r.status, 200);
        let key = key_of(json_of(&r)["uri"].as_str().unwrap());
        assert_eq!(key.len(), 20);
        let state = std::fs::read_to_string(lock(&app.store).dir().join("state.json")).unwrap_or_default();
        assert!(!state.contains("mfa"), "nothing stored before a code confirms it");
        assert_eq!(call("/api/v1/admins/mfa/confirm", r#"{"code":"000000x"}"#).status, 403);
        let code = code_at(&key, crate::app::now() / STEP);
        let r = call("/api/v1/admins/mfa/confirm", &format!(r#"{{"code":"{code}"}}"#));
        assert_eq!(r.status, 200);
        let j = json_of(&r);
        let rec: Vec<String> = j["recovery"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
        assert_eq!(rec.len(), RECOVERY_CODES);
        assert_eq!(handle(app, with_session(req("GET", "/api/v1/me", ""), &c, &csrf)).status, 401, "old session ended");
        (cookie(&r, auth::COOKIE).unwrap(), j["csrf"].as_str().unwrap().to_string(), key, rec)
    }

    #[test]
    fn enrolment_stores_the_key_sealed_and_never_returns_it() {
        let app = new_app();
        let (c, csrf, key, rec) = enrol(&app);
        let raw = std::fs::read_to_string(lock(&app.store).dir().join("state.json")).unwrap();
        assert!(!raw.contains(&base32(&key)) && !raw.contains(&hex(&key)), "key sealed at rest");
        assert!(!raw.contains(&rec[0]) && !raw.contains(&rec[0].replace('-', "")), "recovery codes hashed");
        let st = handle(&app, with_session(req("GET", "/api/v1/admins/mfa", ""), &c, &csrf));
        let body = String::from_utf8(match st.body { Body::Bytes(b) => b, _ => vec![] }).unwrap();
        assert!(body.contains(r#""enabled":true"#) && !body.contains(&base32(&key)));
        assert!(!serde_json::to_string(&json_of(&handle(&app, with_session(req("GET", "/api/v1/admins", ""), &c, &csrf)))).unwrap().contains("mfa"));
        let again = handle(&app, with_session(req("POST", "/api/v1/admins/mfa/start", r#"{"password":"a long admin password"}"#), &c, &csrf));
        assert_eq!(again.status, 409, "a second key can't replace the first one");
        // a password change keeps MFA
        let r = handle(&app, with_session(req("POST", "/api/v1/admins/password", r#"{"current":"a long admin password","new":"a brand new password"}"#), &c, &csrf));
        assert_eq!(r.status, 200);
        assert!(lock(&app.store).state.admins[0].mfa.is_some());
    }

    #[test]
    fn sign_in_needs_the_second_step() {
        let app = new_app();
        let (_, _, key, rec) = enrol(&app);
        let r = handle(&app, req("POST", "/api/v1/login", r#"{"name":"admin","password":"a long admin password","remember":true}"#));
        assert_eq!(r.status, 200);
        assert_eq!(json_of(&r)["mfa"], true);
        assert!(cookie(&r, auth::COOKIE).is_none() && cookie(&r, auth::REMEMBER_COOKIE).is_none(), "the password alone opens no session");
        assert!(json_of(&r).get("csrf").is_none());
        let pending = cookie(&r, COOKIE).unwrap();
        assert!(r.headers.iter().any(|(k, v)| *k == "set-cookie" && v.starts_with(COOKIE) && v.contains("HttpOnly") && v.contains("Path=/api/v1/login")));
        // the pending cookie is no session
        let mut me = req("GET", "/api/v1/me", "");
        me.headers.push(("cookie".into(), format!("{}={pending}", auth::COOKIE)));
        assert_eq!(handle(&app, me).status, 401);
        // no or unknown pending cookie
        assert_eq!(handle(&app, req("POST", "/api/v1/login/mfa", r#"{"code":"123456"}"#)).status, 401);
        assert_eq!(handle(&app, with_pending(req("POST", "/api/v1/login/mfa", r#"{"code":"123456"}"#), "nope")).status, 401);
        let wrong = if code_at(&key, crate::app::now() / STEP) == "000000" { "111111" } else { "000000" };
        assert_eq!(handle(&app, with_pending(req("POST", "/api/v1/login/mfa", &format!(r#"{{"code":"{wrong}"}}"#)), &pending)).status, 401);
        // a recovery code works once
        let ok = handle(&app, with_pending(req("POST", "/api/v1/login/mfa", &format!(r#"{{"code":"{}"}}"#, rec[0])), &pending));
        assert_eq!(ok.status, 200);
        assert_eq!(json_of(&ok)["recoveryLeft"], RECOVERY_CODES - 1);
        assert!(cookie(&ok, auth::COOKIE).is_some() && cookie(&ok, auth::REMEMBER_COOKIE).is_some());
        assert_eq!(cookie(&ok, COOKIE).as_deref(), Some(""), "pending cookie cleared");
        assert_eq!(handle(&app, with_pending(req("POST", "/api/v1/login/mfa", &format!(r#"{{"code":"{}"}}"#, rec[1])), &pending)).status, 401, "pending sign-in used up");
        let r = handle(&app, req("POST", "/api/v1/login", r#"{"name":"admin","password":"a long admin password"}"#));
        let pending = cookie(&r, COOKIE).unwrap();
        assert_eq!(handle(&app, with_pending(req("POST", "/api/v1/login/mfa", &format!(r#"{{"code":"{}"}}"#, rec[0])), &pending)).status, 401, "recovery code used");
    }

    #[test]
    fn totp_codes_are_not_accepted_twice() {
        let app = new_app();
        let (_, _, key, _) = enrol(&app);
        // the enrolment code used the current step, so the next one is needed
        let t = crate::app::now() / STEP;
        let step = |s: u64| {
            let r = handle(&app, req("POST", "/api/v1/login", r#"{"name":"admin","password":"a long admin password"}"#));
            let p = cookie(&r, COOKIE).unwrap();
            handle(&app, with_pending(req("POST", "/api/v1/login/mfa", &format!(r#"{{"code":"{}"}}"#, code_at(&key, s))), &p)).status
        };
        let used = lock(&app.store).state.admins[0].mfa.as_ref().unwrap().last_step;
        assert_eq!(step(used), 401, "the enrolment code can't sign in");
        assert_eq!(step(t + 1), 200);
        assert_eq!(step(t + 1), 401, "replayed");
    }

    #[test]
    fn wrong_codes_hit_the_rate_limiter() {
        let app = new_app();
        let (_, _, key, _) = enrol(&app);
        let wrong = if code_at(&key, crate::app::now() / STEP) == "000000" { "111111" } else { "000000" };
        let mut statuses = vec![];
        for _ in 0..3 {
            let r = handle(&app, req("POST", "/api/v1/login", r#"{"name":"admin","password":"a long admin password"}"#));
            let Some(p) = cookie(&r, COOKIE) else {
                statuses.push(r.status);
                continue;
            };
            for _ in 0..MAX_TRIES {
                statuses.push(handle(&app, with_pending(req("POST", "/api/v1/login/mfa", &format!(r#"{{"code":"{wrong}"}}"#)), &p)).status);
            }
        }
        assert!(statuses.contains(&429), "{statuses:?}");
        // the password step must not reset the limiter for an MFA account
        assert_eq!(handle(&app, req("POST", "/api/v1/login", r#"{"name":"admin","password":"a long admin password"}"#)).status, 429);
    }

    #[test]
    fn disable_needs_password_and_code() {
        let app = new_app();
        let (c, csrf, _, rec) = enrol(&app);
        let call = |b: &str| handle(&app, with_session(req("POST", "/api/v1/admins/mfa/disable", b), &c, &csrf)).status;
        assert_eq!(call(&format!(r#"{{"password":"wrong password!!","code":"{}"}}"#, rec[0])), 403);
        assert_eq!(call(r#"{"password":"a long admin password","code":"AAAA-AAAA-AAAA-AAAA"}"#), 403);
        assert!(lock(&app.store).state.admins[0].mfa.is_some());
        assert_eq!(call(&format!(r#"{{"password":"a long admin password","code":"{}"}}"#, rec[0])), 200);
        assert!(lock(&app.store).state.admins[0].mfa.is_none());
        let r = handle(&app, req("POST", "/api/v1/login", r#"{"name":"admin","password":"a long admin password"}"#));
        assert!(cookie(&r, auth::COOKIE).is_some(), "plain sign-in again");
    }

    #[test]
    fn only_local_accounts_and_csrf() {
        let app = new_app();
        let (c, _) = admin_session(&app);
        assert_eq!(handle(&app, with_session(req("POST", "/api/v1/admins/mfa/start", r#"{"password":"a long admin password"}"#), &c, "bad")).status, 403);
        let (t, ns) = lock(&app.sessions).create_with("router-user", Role::Admin, Some(auth::Secret("x".into())));
        assert_eq!(handle(&app, with_session(req("POST", "/api/v1/admins/mfa/start", r#"{"password":"a long admin password"}"#), &t, &ns.csrf)).status, 409);
        assert_eq!(json_of(&handle(&app, with_session(req("GET", "/api/v1/admins/mfa", ""), &t, &ns.csrf)))["local"], false);
    }
}
