//! Safe apply routes (see apply.rs). Preview is open to every signed-in user so "Show in RouterOS"
//! works in read-only mode; applying needs a role that may apply the change's intent kinds (roles.rs:
//! site admin and admin anything, a hotspot operator voucher batches), read-write mode and the writer user.

use crate::api::body;
use crate::app::{lock, now, App, As};
use crate::apply::{self, Failed, Plan, WINDOW_SECS};
use crate::auth::Session;
use crate::http::{Req, Resp};
use crate::live::Ev;
use crate::roles::Cap;
use crate::store::{hex, random_bytes, Mode};
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};

#[derive(Clone, PartialEq, Debug)]
enum State {
    Previewed,
    Armed { deadline: u64 },
    Kept,
    Reverted,
    Failed(String),
    /// the connection broke while applying: the router may hold part of the change until its revert job runs
    Undoing { error: String, until: u64 },
}

struct Change {
    plan: Plan,
    user: String,
    created: u64,
    state: State,
    /// the router it was previewed for (App::site): it can only be applied, kept or reverted there
    site: String,
    /// runs on the CMR server (cmr.rs), which may be a separate controller
    cmr: bool,
    /// the intent kinds it holds, checked against the role of whoever applies, keeps or reverts it
    kinds: Vec<String>,
}

fn changes() -> &'static Mutex<BTreeMap<String, Change>> {
    static C: OnceLock<Mutex<BTreeMap<String, Change>>> = OnceLock::new();
    C.get_or_init(Mutex::default)
}

/// Previews a user may have waiting; a new one past this drops their oldest (it can be previewed again).
const PREVIEWS_PER_USER: usize = 50;

/// Housekeeping before a new preview is stored. Armed changes always stay; previews stay an hour, finished
/// changes (kept, reverted, failed) ten minutes. Only waiting previews count against the per-user limit, so a
/// long session of applying and keeping is never refused. False only when the map is still full (many users).
fn make_room(c: &mut BTreeMap<String, Change>, user: &str, now: u64) -> bool {
    c.retain(|_, x| match x.state {
        State::Armed { .. } => true,
        State::Undoing { until, .. } if now < until => true,
        State::Previewed => now - x.created < 3600,
        _ => now - x.created < 600,
    });
    let mut mine: Vec<(u64, String)> = c.iter().filter(|(_, x)| x.user == user && matches!(x.state, State::Previewed)).map(|(id, x)| (x.created, id.clone())).collect();
    mine.sort();
    while mine.len() >= PREVIEWS_PER_USER {
        c.remove(&mine.remove(0).1);
    }
    c.len() < 1000
}

/// Seconds before the router's own revert at which "keep" is refused, so the two can't race.
const MARGIN: u64 = 15;

/// How long a revert job left on the router can still run: the window, plus the minute until its next interval.
const UNDO_WAIT: u64 = WINDOW_SECS + 60;

fn undoing(c: &BTreeMap<String, Change>, site: &str, now: u64) -> bool {
    c.values().any(|x| x.site == site && matches!(x.state, State::Undoing { until, .. } if now < until))
}

fn state_json(c: &Change) -> serde_json::Value {
    let (state, deadline) = match &c.state {
        State::Previewed => ("previewed", None),
        State::Armed { deadline } if now() >= *deadline => ("reverted-by-router", Some(*deadline)),
        State::Armed { deadline } => ("armed", Some(*deadline)),
        State::Kept => ("kept", None),
        State::Reverted => ("reverted", None),
        State::Failed(_) | State::Undoing { .. } => ("failed", None),
    };
    let error = if let State::Failed(e) | State::Undoing { error: e, .. } = &c.state { Some(e.clone()) } else { None };
    json!({ "title": c.plan.title, "risk": c.plan.risk, "state": state, "deadline": deadline, "user": c.user, "created": c.created, "error": error })
}

/// The logged-in MikroTik account if there is one, otherwise the stored writer.
pub(crate) fn writer(app: &App, s: &Session) -> Result<Box<dyn crate::ros::conn::Router + Send>, String> {
    writer_for(app, s, false)
}

/// Same, and CMR changes with a separate controller use the controller's stored writer.
fn writer_for(app: &App, s: &Session, cmr: bool) -> Result<Box<dyn crate::ros::conn::Router + Send>, String> {
    if let Some(c) = crate::cmr::controller(app).filter(|_| cmr) {
        return app.open_cfg(&c, crate::cmr::LABEL, As::Writer);
    }
    match app.ros(s) {
        Some(pw) => app.open_as(&s.user, &pw.0),
        None => app.open(As::Writer),
    }
}

pub(crate) fn can_write(app: &App, s: &Session) -> Result<(), &'static str> {
    can_write_for(app, s, false)
}

fn can_write_for(app: &App, s: &Session, cmr: bool) -> Result<(), &'static str> {
    if !s.role.can(Cap::Apply) {
        return Err("only site admins and admins can change the router");
    }
    writable(app, s, cmr)
}

/// Whether this role may apply a change of these kinds here, and the router can be written.
fn can_apply(app: &App, s: &Session, cmr: bool, kinds: &[String]) -> Result<(), &'static str> {
    if !crate::roles::may_apply(s.role, kinds) {
        return Err(if s.role.can(Cap::Hotspot) { "a hotspot operator can only add and remove voucher batches" } else { "view-only: your role can't change the router" });
    }
    writable(app, s, cmr)
}

/// Everything but the role: demo mode, the access mode and a writer to change the router with.
fn writable(app: &App, s: &Session, cmr: bool) -> Result<(), &'static str> {
    if app.demo.is_some() {
        return Err("demo mode: applying is disabled (this is sample data, not a router)");
    }
    if app.parent().is_some() {
        return Err(crate::sites::ADOPTED_READ_ONLY);
    }
    if let Some(c) = crate::cmr::controller(app).filter(|_| cmr) {
        return c.writer.map(|_| ()).ok_or("read-only: the CMR controller has no write credential stored in tikontrol");
    }
    match app.router_cfg() {
        Some(r) if r.mode == Mode::ReadWrite && (r.writer.is_some() || app.ros(s).is_some()) => Ok(()),
        Some(r) if r.mode == Mode::ReadWrite && !app.site.is_empty() => Err("this router has no stored writer: your MikroTik sign-in only works on the main router"),
        Some(r) if r.mode == Mode::ReadWrite => Err("log in with your MikroTik account to make changes: tikontrol stores no write password"),
        _ => Err("read-only mode: tikontrol has no write access to this router (by design: the router user has no write policy)"),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Preview {
    intent: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Id {
    id: String,
}

fn audit(app: &App, s: &Session, text: String, level: &str) {
    lock(&app.live.history).event(Ev { t: now(), cat: "Admin".into(), level: level.into(), text: format!("{}: {text}", s.user), mac: None, port: None });
}

pub fn route(app: &Arc<App>, req: &Req, s: &Session) -> Option<Resp> {
    Some(match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/v1/apply") => {
            let c = lock(changes());
            // ids are random, so order by time: newest first
            let mut v: Vec<_> = c.iter().filter(|(_, c)| c.state != State::Previewed && c.site == app.site).collect();
            v.sort_by_key(|(_, c)| std::cmp::Reverse(c.created));
            let list: Vec<_> = v.into_iter().take(20).map(|(id, c)| json!({ "id": id, "change": state_json(c) })).collect();
            Resp::json(200, &json!(list))
        }
        ("POST", "/api/v1/apply/preview") => {
            let b: Preview = match body(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let cmr = match crate::cmr::is_cmr(&b.intent) {
                Ok(c) => c,
                Err(e) => return Some(Resp::error(400, &e)),
            };
            // the inverse of some intents needs current values: read them with the reader
            // demo mode: the sample snapshot answers the reads; it refuses anything else (ros/demo.rs)
            let compiled = if let Some(d) = &app.demo {
                apply::compile_value(&b.intent, &mut crate::ros::demo::Demo::new(d.clone()))
            } else if cmr { crate::cmr::open(app, As::Reader).and_then(|mut r| apply::compile_value(&b.intent, r.as_mut())) } else { app.with_reader_now(|r| apply::compile_value(&b.intent, r)) };
            let plan = match compiled {
                Ok(p) => p,
                Err(e) => return Some(Resp::error(400, &e)),
            };
            let id = hex(&random_bytes::<6>());
            let kinds = crate::roles::kinds(&b.intent);
            let can = can_apply(app, s, cmr, &kinds);
            let resp = json!({
                "id": id, "title": plan.title, "risk": plan.risk, "warnings": plan.warnings,
                "commands": plan.cli(), "undo": plan.undo_cli(), "revertible": plan.revertible,
                "window": WINDOW_SECS, "canApply": can.is_ok(), "reason": can.err(),
            });
            let mut c = lock(changes());
            if !make_room(&mut c, &s.user, now()) {
                return Some(Resp::error(429, "too many pending changes"));
            }
            c.insert(id, Change { plan, user: s.user.clone(), created: now(), state: State::Previewed, site: app.site.clone(), cmr, kinds });
            Resp::json(200, &resp)
        }
        ("POST", "/api/v1/apply/start") => {
            // refused at once when neither the router nor the controller can be written
            if let Err(e) = writable(app, s, false).or_else(|_| writable(app, s, true)) {
                return Some(Resp::error(403, e));
            }
            let b: Id = match body(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let (plan, cmr, kinds) = {
                let c = lock(changes());
                // the waiting revert job would also undo a new change to the same thing
                if undoing(&c, &app.site, now()) {
                    return Some(Resp::error(409, "the router is still undoing a change that failed: try again in a few minutes"));
                }
                match c.get(&b.id).filter(|x| x.site == app.site) {
                    Some(x) if x.state == State::Previewed && x.user == s.user => (x.plan.clone(), x.cmr, x.kinds.clone()),
                    Some(_) => return Some(Resp::error(409, "this change was already applied or belongs to someone else")),
                    None => return Some(Resp::error(404, "no such change: preview it again")),
                }
            };
            if let Err(e) = can_apply(app, s, cmr, &kinds) {
                return Some(Resp::error(403, e));
            }
            let mut w = match writer_for(app, s, cmr) {
                Ok(w) => w,
                Err(e) => return Some(Resp::error(502, &format!("writer: {e}"))),
            };
            let result = apply::start(w.as_mut(), &b.id, &plan);
            let mut c = lock(changes());
            let Some(ch) = c.get_mut(&b.id) else { return Some(Resp::error(404, "no such change")) };
            match result {
                Ok(()) => {
                    ch.state = if plan.revertible { State::Armed { deadline: now() + WINDOW_SECS } } else { State::Kept };
                    let r = state_json(ch);
                    drop(c);
                    audit(app, s, format!("applied \"{}\"", plan.title), "warning");
                    refresh(app);
                    Resp::json(200, &r)
                }
                Err(e) => {
                    let Failed { msg: e, pending } = e;
                    ch.state = if pending { State::Undoing { error: e.clone(), until: now() + UNDO_WAIT } } else { State::Failed(e.clone()) };
                    drop(c);
                    audit(app, s, format!("change \"{}\" failed{}", plan.title, if pending { "; the router undoes it by itself within 6 minutes" } else if plan.revertible { " and was undone" } else { "; it has no undo, so what ran before the failure stays" }), "error");
                    Resp::error(502, &e)
                }
            }
        }
        ("POST", "/api/v1/apply/keep") | ("POST", "/api/v1/apply/revert") => {
            // refused at once when neither the router nor the controller can be written
            if let Err(e) = writable(app, s, false).or_else(|_| writable(app, s, true)) {
                return Some(Resp::error(403, e));
            }
            let keep = req.path.ends_with("/keep");
            let b: Id = match body(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let (plan, cmr, kinds) = {
                let c = lock(changes());
                // below site admin (a hotspot operator), only your own change
                match c.get(&b.id).filter(|x| x.site == app.site && (s.role.can(Cap::Apply) || x.user == s.user)).map(|x| (x.state.clone(), x.plan.clone(), x.cmr, x.kinds.clone())) {
                    Some((State::Armed { deadline }, p, cmr, k)) if now() + MARGIN < deadline => (p, cmr, k),
                    Some((State::Armed { .. }, _, _, _)) => return Some(Resp::error(409, "too late: the router is reverting this change by itself")),
                    Some(_) => return Some(Resp::error(409, "this change is not waiting for confirmation")),
                    None => return Some(Resp::error(404, "no such change")),
                }
            };
            if let Err(e) = can_apply(app, s, cmr, &kinds) {
                return Some(Resp::error(403, e));
            }
            let mut w = match writer_for(app, s, cmr) {
                Ok(w) => w,
                Err(e) => return Some(Resp::error(502, &format!("writer: {e} (the router will still revert by itself)"))),
            };
            let left = if keep { vec![] } else { apply::undo_now(w.as_mut(), &plan) };
            if let Err(e) = apply::disarm(w.as_mut(), &b.id) {
                return Some(Resp::error(502, &format!("could not remove the revert job: {e}")));
            }
            let mut c = lock(changes());
            if let Some(ch) = c.get_mut(&b.id) {
                ch.state = if keep { State::Kept } else { State::Reverted };
            }
            drop(c);
            audit(app, s, format!("{} \"{}\"", if keep { "kept" } else { "reverted" }, plan.title), "info");
            refresh(app);
            Resp::json(200, &json!({ "ok": left.is_empty(), "errors": left }))
        }
        _ => return None,
    })
}

/// Re-reads the router soon after a change so the UI shows the result.
fn refresh(app: &Arc<App>) {
    let a = app.clone();
    std::thread::spawn(move || a.poll(false));
}

#[cfg(test)]
mod room_tests {
    use super::*;
    use crate::apply::{Plan, Risk};

    fn ch(user: &str, created: u64, state: State) -> Change {
        Change { plan: Plan { title: String::new(), risk: Risk::Low, warnings: vec![], ops: vec![], undo: vec![], revertible: true }, user: user.into(), created, state, site: String::new(), cmr: false, kinds: vec![] }
    }

    #[test]
    fn a_change_the_router_is_still_undoing_blocks_new_ones_on_that_router_only() {
        let mut c = BTreeMap::new();
        c.insert("x".into(), ch("a", 1000, State::Undoing { error: "timed out".into(), until: 1000 + UNDO_WAIT }));
        c.get_mut("x").unwrap().created = 0; // previewed long before it was applied
        assert!(undoing(&c, "", 1000 + WINDOW_SECS) && !undoing(&c, "", 1000 + UNDO_WAIT));
        assert!(!undoing(&c, "other-router", 1001));
        assert!(make_room(&mut c, "a", 1000 + WINDOW_SECS) && c.contains_key("x"), "housekeeping keeps it that long");
    }

    #[test]
    fn finished_changes_never_block_a_preview_and_old_previews_make_way() {
        let mut c = BTreeMap::new();
        // a long session: 300 changes applied and kept or reverted within the last ten minutes
        for i in 0..300u64 {
            c.insert(format!("k{i}"), ch("a", 10_000 - i, if i % 2 == 0 { State::Kept } else { State::Reverted }));
        }
        assert!(make_room(&mut c, "a", 10_000));
        // finished changes go after ten minutes, armed ones never, previews after an hour
        c.insert("armed".into(), ch("a", 1, State::Armed { deadline: 0 }));
        c.insert("old-preview".into(), ch("b", 10_000, State::Previewed));
        assert!(make_room(&mut c, "a", 10_000 + 3600));
        assert_eq!(c.keys().collect::<Vec<_>>(), ["armed"]);
        // the 51st waiting preview of one user drops their oldest; another user's are untouched
        for i in 0..PREVIEWS_PER_USER as u64 {
            c.insert(format!("p{i:02}"), ch("a", 20_000 + i, State::Previewed));
        }
        c.insert("other".into(), ch("b", 20_000, State::Previewed));
        assert!(make_room(&mut c, "a", 20_100));
        assert!(!c.contains_key("p00") && c.contains_key("p01") && c.contains_key("other"));
        // still full after housekeeping: refused
        for i in 0..1000 {
            c.insert(format!("z{i}"), ch(&format!("u{i}"), 20_100, State::Previewed));
        }
        assert!(!make_room(&mut c, "a", 20_100));
    }
}

#[cfg(test)]
mod tests {
    use crate::api::handle;
    use crate::api::tests::{admin_session, new_app, req, with_session};
    use crate::app::{lock, tests::app_with_router};
    use crate::store::{Cred, Mode};
    use std::sync::Arc;

    fn id_of(r: &crate::http::Resp) -> serde_json::Value {
        match &r.body {
            crate::http::Body::Bytes(b) => serde_json::from_slice(b).unwrap(),
            _ => serde_json::Value::Null,
        }
    }

    fn login(app: &Arc<crate::app::App>, name: &str, pw: &str) -> (u16, serde_json::Value, String) {
        let r = handle(app, req("POST", "/api/v1/login", &format!(r#"{{"name":"{name}","password":"{pw}"}}"#)));
        let cookie = r.headers.iter().find(|(k, _)| *k == "set-cookie").map(|(_, v)| v.split(';').next().unwrap().split_once('=').unwrap().1.to_string()).unwrap_or_default();
        (r.status, id_of(&r), cookie)
    }

    const DNS: &str = r#"{"intent":{"kind":"dns-record","name":"nas.lan","address":"192.168.88.4"}}"#;

    #[test]
    fn mikrotik_account_with_write_logs_in_as_admin_and_changes_run_as_them() {
        // read-write mode with no stored writer: only a MikroTik-account login can change anything
        let app = Arc::new(app_with_router("read,write,api,test", Mode::ReadWrite));
        let (local, local_csrf) = admin_session(&app);
        let r = handle(&app, with_session(req("POST", "/api/v1/apply/preview", DNS), &local, &local_csrf));
        assert_eq!(id_of(&r)["canApply"], false, "the local account has no router password");
        assert!(id_of(&r)["reason"].as_str().unwrap().contains("MikroTik account"));

        let (st, v, cookie) = login(&app, "alice", "router-pass");
        assert_eq!(st, 200);
        assert_eq!(v["role"], "admin");
        assert_eq!(v["mikrotik"], true);
        let csrf = v["csrf"].as_str().unwrap().to_string();
        let r = handle(&app, with_session(req("POST", "/api/v1/apply/preview", DNS), &cookie, &csrf));
        assert_eq!(id_of(&r)["canApply"], true);
        let id = id_of(&r)["id"].as_str().unwrap().to_string();
        let r = handle(&app, with_session(req("POST", "/api/v1/apply/start", &format!(r#"{{"id":"{id}"}}"#)), &cookie, &csrf));
        assert_eq!(r.status, 200, "{:?}", id_of(&r));

        // the password lives only in memory, never in the state file or a debug print
        let raw = std::fs::read_to_string(lock(&app.store).dir().join("state.json")).unwrap_or_default();
        assert!(!raw.contains("router-pass"));
        let sess = format!("{:?}", lock(&app.sessions).get(&cookie).unwrap());
        assert!(!sess.contains("router-pass") && sess.contains("***"));
    }

    #[test]
    fn site_admins_apply_and_hotspot_operators_only_vouchers() {
        use crate::store::Role;
        let app = Arc::new(app_with_router("read,write,api,test", Mode::ReadWrite));
        {
            let mut st = lock(&app.store);
            let pw = st.sealer.seal("router-password:writer", "router-pass");
            st.state.router.as_mut().unwrap().writer = Some(Cred { user: "tik-write".into(), password: pw });
            st.state.admins.push(crate::auth::new_admin("ops", "a long ops password!", Role::SiteAdmin).unwrap());
            st.state.admins.push(crate::auth::new_admin("desk", "a long desk password!", Role::Hotspot).unwrap());
        }
        let session = |name: &str, pw: &str| {
            let (st, v, cookie) = login(&app, name, pw);
            assert_eq!(st, 200);
            (cookie, v["csrf"].as_str().unwrap().to_string())
        };
        let (oc, ocsrf) = session("ops", "a long ops password!");
        let r = handle(&app, with_session(req("POST", "/api/v1/apply/preview", DNS), &oc, &ocsrf));
        assert_eq!(id_of(&r)["canApply"], true, "{:?}", id_of(&r));
        let id = id_of(&r)["id"].as_str().unwrap().to_string();
        assert_eq!(handle(&app, with_session(req("POST", "/api/v1/apply/start", &format!(r#"{{"id":"{id}"}}"#)), &oc, &ocsrf)).status, 200);

        let (hc, hcsrf) = session("desk", "a long desk password!");
        let r = handle(&app, with_session(req("POST", "/api/v1/apply/preview", DNS), &hc, &hcsrf));
        assert_eq!(id_of(&r)["canApply"], false);
        assert!(id_of(&r)["reason"].as_str().unwrap().contains("voucher"));
        let id = id_of(&r)["id"].as_str().unwrap().to_string();
        let r = handle(&app, with_session(req("POST", "/api/v1/apply/start", &format!(r#"{{"id":"{id}"}}"#)), &hc, &hcsrf));
        assert_eq!(r.status, 403);
        // the site admin's armed change can't be kept or reverted by the hotspot operator either
        let armed = lock(super::changes()).iter().find(|(_, c)| c.user == "ops").map(|(k, _)| k.clone()).unwrap();
        assert_eq!(handle(&app, with_session(req("POST", "/api/v1/apply/keep", &format!(r#"{{"id":"{armed}"}}"#)), &hc, &hcsrf)).status, 404, "not theirs");
    }

    #[test]
    fn setup_token_opens_a_temporary_session_that_ends_when_a_mikrotik_admin_signs_in() {
        use crate::store::Store;
        // a fresh install: no admins, no router
        let dir = crate::store::tests::tmpdir("claim");
        let app = Arc::new(crate::app::App::new(Store::open(&dir).unwrap(), crate::app::tests::fake_connector("read,write,api,test"), true));
        let tok = lock(&app.setup_token).clone().unwrap();
        let health = |app: &Arc<crate::app::App>| id_of(&handle(app, req("GET", "/api/v1/health", "")))["needsSetup"].clone();
        assert_eq!(health(&app), true);
        assert_eq!(handle(&app, req("POST", "/api/v1/setup/start", r#"{"token":"wrong"}"#)).status, 403);
        let r = handle(&app, req("POST", "/api/v1/setup/start", &format!(r#"{{"token":"{tok}"}}"#)));
        assert_eq!(r.status, 200);
        let setup_cookie = r.headers.iter().find(|(k, _)| *k == "set-cookie").unwrap().1.split(';').next().unwrap().split_once('=').unwrap().1.to_string();
        let setup_csrf = id_of(&r)["csrf"].as_str().unwrap().to_string();
        // the setup session may prepare the router
        assert_eq!(handle(&app, with_session(req("GET", "/api/v1/router/setup-commands", ""), &setup_cookie, &setup_csrf)).status, 200);
        // simulate the router being connected
        {
            let mut st = lock(&app.store);
            let pw = st.sealer.seal("router-password:reader", "router-pass");
            st.state.router = Some(crate::store::RouterCfg { host: "192.0.2.1".into(), port: 8729, pin: "00".into(), mode: Mode::ReadOnly, reader: Cred { user: "tik-read".into(), password: pw }, writer: None });
        }
        assert_eq!(health(&app), false, "router connected: next step is signing in");
        // the first MikroTik admin finishes setup: token and setup session are gone, also after a restart
        assert_eq!(login(&app, "alice", "router-pass").1["role"], "admin");
        assert_eq!(handle(&app, with_session(req("GET", "/api/v1/me", ""), &setup_cookie, &setup_csrf)).status, 401);
        assert_eq!(handle(&app, req("POST", "/api/v1/setup/start", &format!(r#"{{"token":"{tok}"}}"#))).status, 403);
        drop(app);
        let again = crate::app::App::new(Store::open(&dir).unwrap(), crate::app::tests::fake_connector("read,api,test"), true);
        assert!(lock(&again.setup_token).is_none());
    }

    #[test]
    fn a_viewer_signing_in_does_not_finish_setup() {
        let app = Arc::new(app_with_router("read,api,test", Mode::ReadOnly));
        assert!(lock(&app.setup_token).is_some());
        assert_eq!(login(&app, "guest", "router-pass").1["role"], "viewer");
        assert!(lock(&app.setup_token).is_some(), "only an admin claims the install");
    }

    #[test]
    fn mikrotik_account_without_write_is_a_viewer_and_keeps_no_password() {
        let app = Arc::new(app_with_router("read,api,test", Mode::ReadWrite));
        admin_session(&app);
        let (st, v, cookie) = login(&app, "viewer", "router-pass");
        assert_eq!(st, 200);
        assert_eq!(v["role"], "viewer");
        assert!(lock(&app.sessions).get(&cookie).unwrap().ros.is_none());
    }

    #[test]
    fn mikrotik_login_is_refused_for_wrong_passwords_local_names_and_read_only_mode_writes() {
        let app = Arc::new(app_with_router("read,write,api,test", Mode::ReadOnly));
        admin_session(&app);
        assert_eq!(login(&app, "alice", "wrong").0, 401);
        // the router accepts "router-pass" for any name, but a local name never falls through to the router
        assert_eq!(login(&app, "admin", "router-pass").0, 401);
        // read-only mode stays read-only even for a full MikroTik admin
        let (st, v, cookie) = login(&app, "alice", "router-pass");
        assert_eq!(st, 200);
        let r = handle(&app, with_session(req("POST", "/api/v1/apply/preview", DNS), &cookie, v["csrf"].as_str().unwrap()));
        assert_eq!(id_of(&r)["canApply"], false);
    }

    #[test]
    fn full_flow_in_read_write_mode() {
        let app = Arc::new(app_with_router("read,write,api,test", Mode::ReadWrite));
        {
            let mut st = lock(&app.store);
            let pw = st.sealer.seal("router-password:writer", "router-pass");
            st.state.router.as_mut().unwrap().writer = Some(Cred { user: "tik-write".into(), password: pw });
        }
        let (c, csrf) = admin_session(&app);
        let r = handle(&app, with_session(req("POST", "/api/v1/apply/preview", r#"{"intent":{"kind":"dns-record","name":"nas.lan","address":"192.168.88.4"}}"#), &c, &csrf));
        assert_eq!(r.status, 200);
        let v = id_of(&r);
        assert_eq!(v["canApply"], true);
        assert_eq!(v["commands"][0], "/ip/dns/static/add name=nas.lan address=192.168.88.4 comment=tik:dns:nas.lan");
        let id = v["id"].as_str().unwrap().to_string();
        let r = handle(&app, with_session(req("POST", "/api/v1/apply/start", &format!(r#"{{"id":"{id}"}}"#)), &c, &csrf));
        assert_eq!(r.status, 200, "{:?}", id_of(&r));
        assert_eq!(id_of(&r)["state"], "armed");
        let r = handle(&app, with_session(req("POST", "/api/v1/apply/start", &format!(r#"{{"id":"{id}"}}"#)), &c, &csrf));
        assert_eq!(r.status, 409, "no double apply");
        let r = handle(&app, with_session(req("POST", "/api/v1/apply/keep", &format!(r#"{{"id":"{id}"}}"#)), &c, &csrf));
        assert_eq!(r.status, 200);
        let r = handle(&app, with_session(req("POST", "/api/v1/apply/keep", &format!(r#"{{"id":"{id}"}}"#)), &c, &csrf));
        assert_eq!(r.status, 409);
        assert!(lock(&app.live.history).events.iter().any(|e| e.text.contains("kept")));
    }

    #[test]
    fn cmr_changes_use_the_controller_and_its_own_writer() {
        // the router is read-only; the CMR controller has a stored writer
        let app = Arc::new(app_with_router("read,api,test", Mode::ReadOnly));
        {
            let mut st = lock(&app.store);
            let (r, w) = (st.sealer.seal("controller-password:reader", "router-pass"), st.sealer.seal("controller-password:writer", "router-pass"));
            st.state.controller = Some(crate::store::RouterCfg { host: "192.0.2.9".into(), port: 8729, pin: "00".into(), mode: Mode::ReadWrite, reader: Cred { user: "cmr-read".into(), password: r }, writer: Some(Cred { user: "cmr-write".into(), password: w }) });
        }
        let (c, csrf) = admin_session(&app);
        let r = handle(&app, with_session(req("POST", "/api/v1/apply/preview", r#"{"intent":{"kind":"cmr-alert","name":"cpu busy","metric":"cpu","threshold":90}}"#), &c, &csrf));
        let v = id_of(&r);
        assert_eq!((r.status, v["canApply"].as_bool()), (200, Some(true)), "{v}");
        let r = handle(&app, with_session(req("POST", "/api/v1/apply/start", &format!(r#"{{"id":"{}"}}"#, v["id"].as_str().unwrap())), &c, &csrf));
        assert_eq!((r.status, id_of(&r)["state"].as_str()), (200, Some("armed")));
        let r = handle(&app, with_session(req("POST", "/api/v1/apply/preview", DNS), &c, &csrf));
        assert_eq!(id_of(&r)["canApply"], false, "router changes still need the router writer");
        let mixed = r#"{"intent":{"kind":"batch","title":"x","intents":[{"kind":"cmr-alert","name":"a","metric":"cpu","threshold":9},{"kind":"dns-record","name":"a.lan","address":"10.0.0.1"}]}}"#;
        assert_eq!(handle(&app, with_session(req("POST", "/api/v1/apply/preview", mixed), &c, &csrf)).status, 400);
    }

    #[test]
    fn demo_mode_previews_from_the_sample_but_never_applies() {
        use crate::store::Store;
        let sample: serde_json::Value = serde_json::from_str(include_str!("../../ui/src/lib/sample.json")).unwrap();
        let mut a = crate::app::App::new(Store::open(&crate::store::tests::tmpdir("demo")).unwrap(), crate::app::tests::fake_connector("read,write,api,test"), true);
        a.demo = Some(Arc::new(sample.clone()));
        let app = Arc::new(a);
        let (c, csrf) = admin_session(&app);
        let preview = |intent: &str| {
            let r = handle(&app, with_session(req("POST", "/api/v1/apply/preview", &format!(r#"{{"intent":{intent}}}"#)), &c, &csrf));
            let v = id_of(&r);
            assert_eq!(r.status, 200, "{intent}: {v}");
            assert_eq!(v["canApply"], false);
            assert!(v["reason"].as_str().unwrap().starts_with("demo mode"), "{v}");
            v
        };
        let v = preview(r#"{"kind":"dns-record","name":"nas.lan","address":"192.168.88.4"}"#);
        assert_eq!(v["commands"][0], "/ip/dns/static/add name=nas.lan address=192.168.88.4 comment=tik:dns:nas.lan");
        // placed before the sample's first forward rule, read from the snapshot
        let first = sample["filter"].as_array().unwrap().iter().find(|r| r["chain"] == "forward").unwrap()[".id"].as_str().unwrap();
        let v = preview(r#"{"kind":"block-client","mac":"AA:BB:CC:DD:EE:FF"}"#);
        assert!(v["commands"][0].as_str().unwrap().ends_with(&format!("place-before={first}")), "{v}");
        // the undo restores the sample's current UPnP state
        let was = if sample["upnp"]["enabled"] == true { "yes" } else { "no" };
        let v = preview(r#"{"kind":"set-upnp","enabled":true}"#);
        assert_eq!(v["commands"][0], "/ip/upnp/set enabled=yes");
        assert_eq!(v["undo"][0], format!("/ip/upnp/set enabled={was}"));
        let id = v["id"].as_str().unwrap();
        let r = handle(&app, with_session(req("POST", "/api/v1/apply/start", &format!(r#"{{"id":"{id}"}}"#)), &c, &csrf));
        assert_eq!(r.status, 403);
        assert!(id_of(&r)["error"].as_str().unwrap().contains("demo mode"), "{:?}", id_of(&r));
    }

    #[test]
    fn preview_works_read_only_but_apply_is_refused() {
        let app = new_app();
        let (c, csrf) = admin_session(&app);
        // no router configured: the preview needs no reader for this intent? it does (reader opens), so expect 400
        let r = handle(&app, with_session(req("POST", "/api/v1/apply/preview", r#"{"intent":{"kind":"block-client","mac":"AA:BB:CC:DD:EE:FF"}}"#), &c, &csrf));
        assert_eq!(r.status, 400);
        let r = handle(&app, with_session(req("POST", "/api/v1/apply/start", r#"{"id":"x"}"#), &c, &csrf));
        assert_eq!(r.status, 403);
        let r = handle(&app, with_session(req("POST", "/api/v1/apply/preview", r#"{"intent":{"kind":"run-script","source":"/system/reboot"}}"#), &c, &csrf));
        assert_eq!(r.status, 400);
    }
}
