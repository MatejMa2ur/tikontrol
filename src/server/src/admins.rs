//! tikontrol's own users (not RouterOS users). Listing shows names and roles only, never hashes.
//! Adding, removing and changing the role of users needs the admin role; the last admin and your own
//! account can't be removed or demoted, and a changed role ends that user's sessions. Changing your password needs the current one, ends all your sessions and starts a new one.

use crate::api::{body, saved};
use crate::app::{lock, App};
use crate::auth::{self, Session};
use crate::http::{Req, Resp};
use crate::live::Ev;
use crate::store::Role;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

pub const MAX_ADMINS: usize = 50;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewAdmin {
    name: String,
    password: String,
    role: Role,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetRole {
    name: String,
    role: Role,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewPassword {
    current: String,
    new: String,
}

fn audit(app: &App, s: &Session, text: String) {
    lock(&app.live.history).event(Ev { t: crate::app::now(), cat: "Admin".into(), level: "warning".into(), text: format!("{}: {text}", s.user), mac: None, port: None });
}

pub fn route(app: &Arc<App>, req: &Req, s: &Session) -> Option<Resp> {
    if let Some(r) = crate::mfa::route(app, req, s) {
        return Some(r);
    }
    let admin = s.role == Role::Admin;
    Some(match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/v1/admins") => {
            let st = lock(&app.store);
            // roles are shown to admins, and everyone sees their own
            let list: Vec<_> = st.state.admins.iter().map(|a| if admin || a.name == s.user { json!({ "name": a.name, "role": a.role, "you": a.name == s.user }) } else { json!({ "name": a.name, "you": false }) }).collect();
            Resp::json(200, &json!(list))
        }
        ("POST" | "PUT" | "DELETE", "/api/v1/admins") if !admin => Resp::error(403, "admin role required"),
        ("PUT", "/api/v1/admins") => set_role(app, req, s),
        ("POST", "/api/v1/admins") => {
            let b: NewAdmin = match body(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let a = match auth::new_admin(&b.name, &b.password, b.role) {
                Ok(a) => a,
                Err(e) => return Some(Resp::error(400, &e)),
            };
            let mut st = lock(&app.store);
            if st.state.admins.iter().any(|x| x.name == a.name) {
                return Some(Resp::error(409, "that username is taken"));
            }
            if st.state.admins.len() >= MAX_ADMINS {
                return Some(Resp::error(409, "too many users"));
            }
            let text = format!("added user {} ({:?})", a.name, a.role).to_lowercase();
            st.state.admins.push(a);
            let r = st.save();
            if r.is_err() {
                st.state.admins.pop();
            }
            drop(st);
            audit(app, s, text);
            saved(r)
        }
        ("DELETE", "/api/v1/admins") => {
            let name = req.param("name").unwrap_or_default();
            if name == s.user {
                return Some(Resp::error(409, "you can't remove yourself"));
            }
            let mut st = lock(&app.store);
            let Some(pos) = st.state.admins.iter().position(|a| a.name == name) else { return Some(Resp::error(404, "no such user")) };
            let admins = st.state.admins.iter().filter(|a| a.role == Role::Admin).count();
            if st.state.admins[pos].role == Role::Admin && admins <= 1 {
                return Some(Resp::error(409, "can't remove the last admin"));
            }
            let gone = st.state.admins.remove(pos);
            st.state.remembered.retain(|r| r.user != name);
            let r = st.save();
            if r.is_err() {
                st.state.admins.insert(pos, gone);
                return Some(saved(r));
            }
            drop(st);
            lock(&app.sessions).remove_user(&name);
            lock(&app.mfa).drop_user(&name);
            audit(app, s, format!("removed user {name}"));
            saved(r)
        }
        ("POST", "/api/v1/admins/password") => change_password(app, req, s),
        _ => return None,
    })
}

/// Changes another user's role. Their sessions and remembered browsers end, so the new role applies at once.
fn set_role(app: &App, req: &Req, s: &Session) -> Resp {
    let b: SetRole = match body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    if b.name == s.user {
        return Resp::error(409, "you can't change your own role");
    }
    let mut st = lock(&app.store);
    let Some(pos) = st.state.admins.iter().position(|a| a.name == b.name) else { return Resp::error(404, "no such user") };
    let old = st.state.admins[pos].role;
    if old == b.role {
        return Resp::json(200, &json!({ "ok": true }));
    }
    let admins = st.state.admins.iter().filter(|a| a.role == Role::Admin).count();
    if old == Role::Admin && admins <= 1 {
        return Resp::error(409, "can't demote the last admin");
    }
    st.state.admins[pos].role = b.role;
    let remembered = st.state.remembered.clone();
    st.state.remembered.retain(|r| r.user != b.name);
    let r = st.save();
    if r.is_err() {
        st.state.admins[pos].role = old;
        st.state.remembered = remembered;
        return saved(r);
    }
    drop(st);
    lock(&app.sessions).remove_user(&b.name);
    lock(&app.mfa).drop_user(&b.name);
    audit(app, s, format!("changed the role of {} from {} to {}", b.name, crate::roles::label(old), crate::roles::label(b.role)));
    saved(r)
}

fn change_password(app: &App, req: &Req, s: &Session) -> Resp {
    let b: NewPassword = match body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    // the current password is a login: same brute-force limit
    let ip = req.peer.unwrap_or(std::net::IpAddr::from([0, 0, 0, 0]));
    if let Err(wait) = lock(&app.limiter).check(ip) {
        return Resp::error(429, "too many failed attempts, try again later").with("retry-after", wait.to_string());
    }
    let admins = lock(&app.store).state.admins.clone();
    let Some(me) = auth::verify(&admins, &s.user, &b.current) else {
        lock(&app.limiter).fail(ip);
        return Resp::error(403, "current password is wrong");
    };
    if b.new == b.current {
        return Resp::error(400, "the new password must be different");
    }
    let mut fresh = match auth::new_admin(&me.name, &b.new, me.role) {
        Ok(a) => a,
        Err(e) => return Resp::error(400, &e),
    };
    let mut st = lock(&app.store);
    let Some(a) = st.state.admins.iter_mut().find(|a| a.name == s.user) else { return Resp::error(404, "no such user") };
    fresh.mfa = a.mfa.clone(); // a new password keeps the second factor
    let old = std::mem::replace(a, fresh);
    if st.save().is_err() {
        if let Some(a) = st.state.admins.iter_mut().find(|a| a.name == s.user) {
            *a = old;
        }
        return Resp::error(500, "could not save state");
    }
    drop(st);
    lock(&app.limiter).success(ip);
    // every session of this user ends (a stolen cookie stops working); this browser gets a new one
    lock(&app.mfa).drop_user(&s.user); // sign-ins started with the old password end too
    let mut sessions = lock(&app.sessions);
    sessions.remove_user(&s.user);
    let (token, ns) = sessions.create(&s.user, s.role);
    drop(sessions);
    lock(&app.live.history).event(Ev { t: crate::app::now(), cat: "Admin".into(), level: "info".into(), text: format!("{}: changed their password", s.user), mac: None, port: None });
    Resp::json(200, &json!({ "user": ns.user, "role": ns.role, "csrf": ns.csrf })).with("set-cookie", auth::session_cookie(&token, app.tls))
}

#[cfg(test)]
mod tests {
    use crate::api::handle;
    use crate::api::tests::{admin_session, new_app, req, with_session};
    use crate::http::{Body, Resp};
    use serde_json::Value;

    fn json_of(r: &Resp) -> Value {
        match &r.body {
            Body::Bytes(b) => serde_json::from_slice(b).unwrap_or(Value::Null),
            _ => Value::Null,
        }
    }

    fn login(app: &std::sync::Arc<crate::app::App>, name: &str, pw: &str) -> (String, String) {
        let r = handle(app, req("POST", "/api/v1/login", &format!(r#"{{"name":"{name}","password":"{pw}"}}"#)));
        assert_eq!(r.status, 200);
        let c = r.headers.iter().find(|(k, _)| *k == "set-cookie").unwrap().1.split(';').next().unwrap().split_once('=').unwrap().1.to_string();
        (c, json_of(&r)["csrf"].as_str().unwrap().to_string())
    }

    #[test]
    fn admins_list_add_remove() {
        let app = new_app();
        let (c, csrf) = admin_session(&app);
        let call = |m: &str, p: &str, b: &str| handle(&app, with_session(req(m, p, b), &c, &csrf));
        let list = json_of(&call("GET", "/api/v1/admins", ""));
        assert_eq!(list[0]["name"], "admin");
        assert!(!serde_json::to_string(&list).unwrap().contains("hash"));
        assert_eq!(call("POST", "/api/v1/admins", r#"{"name":"viewer","password":"short","role":"viewer"}"#).status, 400);
        assert_eq!(call("POST", "/api/v1/admins", r#"{"name":"viewer","password":"a long viewer password","role":"root"}"#).status, 400);
        assert_eq!(call("POST", "/api/v1/admins", r#"{"name":"viewer","password":"a long viewer password","role":"viewer"}"#).status, 200);
        assert_eq!(call("POST", "/api/v1/admins", r#"{"name":"viewer","password":"a long viewer password","role":"viewer"}"#).status, 409);
        assert_eq!(call("DELETE", "/api/v1/admins?name=admin", "").status, 409, "not yourself");

        // viewers can't manage users, and the last admin stays
        let (vc, vcsrf) = login(&app, "viewer", "a long viewer password");
        let v = |m: &str, p: &str, b: &str| handle(&app, with_session(req(m, p, b), &vc, &vcsrf)).status;
        assert_eq!(v("POST", "/api/v1/admins", r#"{"name":"evil","password":"a long evil password","role":"admin"}"#), 403);
        assert_eq!(v("DELETE", "/api/v1/admins?name=admin", ""), 403);
        assert_eq!(v("GET", "/api/v1/admins", ""), 200);
        let seen = json_of(&handle(&app, with_session(req("GET", "/api/v1/admins", ""), &vc, &vcsrf)));
        assert!(seen[0].get("role").is_none() && seen[1]["role"] == "viewer", "only your own role: {seen}");

        assert_eq!(call("POST", "/api/v1/admins", r#"{"name":"second","password":"a long second password","role":"admin"}"#).status, 200);
        let (sc, scsrf) = login(&app, "second", "a long second password");
        assert_eq!(handle(&app, with_session(req("DELETE", "/api/v1/admins?name=admin", ""), &sc, &scsrf)).status, 200);
        assert_eq!(call("GET", "/api/v1/admins", "").status, 401, "removed user's sessions end");
        assert_eq!(handle(&app, with_session(req("DELETE", "/api/v1/admins?name=viewer", ""), &sc, &scsrf)).status, 200);
        assert_eq!(handle(&app, with_session(req("DELETE", "/api/v1/admins?name=nobody", ""), &sc, &scsrf)).status, 404);
    }

    #[test]
    fn roles_can_be_changed_by_admins_and_end_sessions() {
        let app = new_app();
        let (c, csrf) = admin_session(&app);
        let call = |m: &str, p: &str, b: &str| handle(&app, with_session(req(m, p, b), &c, &csrf));
        for (name, role) in [("ops", "site-admin"), ("desk", "hotspot")] {
            assert_eq!(call("POST", "/api/v1/admins", &format!(r#"{{"name":"{name}","password":"a long {name} password!","role":"{role}"}}"#)).status, 200);
        }
        let list = json_of(&call("GET", "/api/v1/admins", ""));
        assert_eq!(list[1]["role"], "site-admin");
        assert_eq!(list[2]["role"], "hotspot");
        let (oc, ocsrf) = login(&app, "ops", "a long ops password!");
        assert_eq!(json_of(&handle(&app, with_session(req("GET", "/api/v1/me", ""), &oc, &ocsrf)))["role"], "site-admin");
        // a site admin manages no users
        assert_eq!(handle(&app, with_session(req("PUT", "/api/v1/admins", r#"{"name":"desk","role":"admin"}"#), &oc, &ocsrf)).status, 403);
        assert_eq!(call("PUT", "/api/v1/admins", r#"{"name":"ops","role":"root"}"#).status, 400);
        assert_eq!(call("PUT", "/api/v1/admins", r#"{"name":"nobody","role":"viewer"}"#).status, 404);
        assert_eq!(call("PUT", "/api/v1/admins", r#"{"name":"admin","role":"viewer"}"#).status, 409, "not yourself");
        assert_eq!(call("PUT", "/api/v1/admins", r#"{"name":"ops","role":"viewer"}"#).status, 200);
        assert_eq!(handle(&app, with_session(req("GET", "/api/v1/me", ""), &oc, &ocsrf)).status, 401, "their session ended");
        let (oc, ocsrf) = login(&app, "ops", "a long ops password!");
        assert_eq!(json_of(&handle(&app, with_session(req("GET", "/api/v1/me", ""), &oc, &ocsrf)))["role"], "viewer");
        // the last admin can't be demoted by another admin either
        assert_eq!(call("PUT", "/api/v1/admins", r#"{"name":"desk","role":"admin"}"#).status, 200);
        let (dc, dcsrf) = login(&app, "desk", "a long desk password!");
        assert_eq!(handle(&app, with_session(req("PUT", "/api/v1/admins", r#"{"name":"admin","role":"viewer"}"#), &dc, &dcsrf)).status, 200);
        assert_eq!(handle(&app, with_session(req("PUT", "/api/v1/admins", r#"{"name":"admin","role":"admin"}"#), &dc, &dcsrf)).status, 200);
        crate::app::lock(&app.store).state.admins.retain(|a| a.name != "admin");
        let me = crate::app::lock(&app.store).state.admins.iter().filter(|a| a.role == crate::store::Role::Admin).count();
        assert_eq!(me, 1);
    }

    #[test]
    fn every_request_uses_the_stored_role_of_a_local_account() {
        use crate::app::lock;
        use crate::store::Role;
        let app = new_app();
        admin_session(&app);
        lock(&app.store).state.admins.push(crate::auth::new_admin("ops", "a long ops password!", Role::SiteAdmin).unwrap());
        let r = handle(&app, req("POST", "/api/v1/login", r#"{"name":"ops","password":"a long ops password!","remember":true}"#));
        assert_eq!(r.status, 200);
        let cookie = |name: &str| r.headers.iter().filter(|(k, _)| *k == "set-cookie").find_map(|(_, v)| v.strip_prefix(&format!("{name}="))).unwrap().split(';').next().unwrap().to_string();
        let (c, rem, csrf) = (cookie(crate::auth::COOKIE), cookie(crate::auth::REMEMBER_COOKIE), json_of(&r)["csrf"].as_str().unwrap().to_string());
        let drift = || handle(&app, with_session(req("POST", "/api/v1/drift/baseline", "{}"), &c, &csrf)).status;
        assert_eq!(drift(), 503, "a site admin may (no router data yet)");
        // changed in the store while the session is open (another tikontrol process, an edited state file)
        lock(&app.store).state.admins.iter_mut().find(|a| a.name == "ops").unwrap().role = Role::Viewer;
        assert_eq!(drift(), 403);
        assert_eq!(json_of(&handle(&app, with_session(req("GET", "/api/v1/me", ""), &c, &csrf)))["role"], "viewer");
        // a remembered browser gets the role as it is now, not the one it was remembered with
        let restore = || {
            let mut q = req("GET", "/api/v1/me", "");
            q.headers.push(("cookie".into(), format!("{}={rem}", crate::auth::REMEMBER_COOKIE)));
            handle(&app, q)
        };
        assert_eq!(json_of(&restore())["role"], "viewer");
        // gone: the open session and the remembered browser both stop working
        lock(&app.store).state.admins.retain(|a| a.name != "ops");
        assert_eq!(drift(), 401);
        assert_eq!(restore().status, 401);
    }

    #[test]
    fn last_admin_cannot_be_removed() {
        use crate::app::lock;
        use crate::store::Role;
        let app = new_app();
        admin_session(&app);
        lock(&app.store).state.admins.push(crate::auth::new_admin("second", "a long second password", Role::Admin).unwrap());
        let (sc, scsrf) = login(&app, "second", "a long second password");
        // "second" is demoted while its session is still open: "admin" is now the only admin
        lock(&app.store).state.admins.iter_mut().find(|a| a.name == "second").unwrap().role = Role::Viewer;
        // the gate reads the current role: the demoted session can't even ask
        assert_eq!(handle(&app, with_session(req("DELETE", "/api/v1/admins?name=admin", ""), &sc, &scsrf)).status, 403);
        assert_eq!(lock(&app.store).state.admins.len(), 2);
    }

    #[test]
    fn password_change_needs_the_current_one_and_ends_sessions() {
        let app = new_app();
        let (c, csrf) = admin_session(&app);
        let (c2, csrf2) = login(&app, "admin", "a long admin password");
        let r = handle(&app, with_session(req("POST", "/api/v1/admins/password", r#"{"current":"wrong password!!","new":"a brand new password"}"#), &c, &csrf));
        assert_eq!(r.status, 403);
        let r = handle(&app, with_session(req("POST", "/api/v1/admins/password", r#"{"current":"a long admin password","new":"short"}"#), &c, &csrf));
        assert_eq!(r.status, 400);
        let r = handle(&app, with_session(req("POST", "/api/v1/admins/password", r#"{"current":"a long admin password","new":"a brand new password"}"#), &c, &csrf));
        assert_eq!(r.status, 200);
        assert_eq!(handle(&app, with_session(req("GET", "/api/v1/me", ""), &c2, &csrf2)).status, 401);
        assert_eq!(handle(&app, with_session(req("GET", "/api/v1/me", ""), &c, &csrf)).status, 401);
        login(&app, "admin", "a brand new password");
    }
}
