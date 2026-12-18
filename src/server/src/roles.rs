//! What each tikontrol role may do, enforced in one place for every signed-in route.
//!
//! The roles are ordered: each one may do everything the one before it may.
//! - **Viewer** (View only): sees everything, previews changes, changes only its own names, icons and notes.
//! - **Hotspot** operator: also applies hotspot voucher batches (add and remove), nothing else.
//! - **SiteAdmin**: also changes the router through Safe apply and tikontrol's own settings (schedules,
//!   discovery, drift, alert rules), but manages no users, credentials, tokens, alert channels or backups.
//! - **Admin**: everything.
//!
//! `ROUTES` lists every signed-in route with the least capability it needs. A route that is not in the
//! table is refused (404) before any handler runs, so a new handler is unreachable until it is listed:
//! deny by default. Handlers keep their own finer checks (the intent kinds a hotspot operator may
//! apply, prefs fields), and `tests::every_route_for_every_role` checks the whole table.

use crate::http::Resp;
use crate::store::Role;
use serde_json::Value;

/// The least role a capability needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cap {
    Read,
    Hotspot,
    Apply,
    Admin,
}

impl Cap {
    pub fn role(self) -> Role {
        match self {
            Cap::Read => Role::Viewer,
            Cap::Hotspot => Role::Hotspot,
            Cap::Apply => Role::SiteAdmin,
            Cap::Admin => Role::Admin,
        }
    }
}

impl Role {
    pub fn can(self, c: Cap) -> bool {
        self >= c.role()
    }
}

use Cap::*;

/// (method, path, least capability). Paths are exact; the query string is not part of them.
pub const ROUTES: &[(&str, &str, Cap)] = &[
    // session and core
    ("GET", "/api/v1/me", Read),
    ("POST", "/api/v1/logout", Read),
    ("GET", "/api/v1/snapshot", Read),
    ("GET", "/api/v1/prefs", Read),
    // names, icons and notes: everyone; control-plane fields need Apply (api.rs put_prefs)
    ("PUT", "/api/v1/prefs", Read),
    ("GET", "/api/v1/router", Read),
    ("GET", "/api/v1/router/setup-commands", Read),
    ("POST", "/api/v1/router/probe", Admin),
    ("POST", "/api/v1/router", Admin),
    ("POST", "/api/v1/router/connect", Admin),
    ("DELETE", "/api/v1/router", Admin),
    ("PUT", "/api/v1/router/mode", Admin),
    // live data and history
    ("GET", "/api/v1/live", Read),
    ("GET", "/api/v1/history", Read),
    ("GET", "/api/v1/history/client", Read),
    ("GET", "/api/v1/history/clients", Read),
    ("GET", "/api/v1/history/radios", Read),
    ("GET", "/api/v1/topology/history", Read),
    ("GET", "/api/v1/health/internet", Read),
    ("GET", "/api/v1/health/isp", Read),
    ("GET", "/api/v1/clients/offline", Read),
    ("GET", "/api/v1/events", Read),
    ("GET", "/api/v1/flows", Read),
    ("GET", "/api/v1/floorplan", Read),
    ("PUT", "/api/v1/floorplan", Apply),
    ("DELETE", "/api/v1/floorplan", Apply),
    // a guest-portal image check (hotspot.rs): only for the branded page, which a hotspot operator can't change
    ("POST", "/api/v1/hotspot/portal-image", Apply),
    ("GET", "/api/v1/retention", Read),
    ("PUT", "/api/v1/retention", Apply),
    ("GET", "/api/v1/drift", Read),
    ("POST", "/api/v1/drift/baseline", Apply),
    // Safe apply: preview for everyone; applying checks the intent kinds against the role (features.rs)
    ("GET", "/api/v1/apply", Read),
    ("POST", "/api/v1/apply/preview", Read),
    ("POST", "/api/v1/apply/start", Hotspot),
    ("POST", "/api/v1/apply/keep", Hotspot),
    ("POST", "/api/v1/apply/revert", Hotspot),
    // CMR
    ("GET", "/api/v1/cmr", Read),
    ("POST", "/api/v1/controller", Admin),
    ("DELETE", "/api/v1/controller", Admin),
    // tools
    ("POST", "/api/v1/tools/ping", Read),
    ("POST", "/api/v1/tools/traceroute", Read),
    ("POST", "/api/v1/tools/dns", Read),
    ("GET", "/api/v1/tools/console", Read),
    ("POST", "/api/v1/tools/console", Read),
    ("POST", "/api/v1/tools/wifi-scan", Apply),
    // rogue AP watch (wifiwatch.rs): scheduled scans make the radio's clients disconnect briefly, so admin only
    ("GET", "/api/v1/wifi/rogue", Read),
    ("PUT", "/api/v1/wifi/rogue", Admin),
    ("POST", "/api/v1/tools/cable-test", Apply),
    ("GET", "/api/v1/tools/export", Admin),
    // an OpenVPN site's certificate and encrypted private key
    ("GET", "/api/v1/tools/ovpn-bundle", Admin),
    // speed test and discovery
    ("GET", "/api/v1/speedtest", Read),
    ("PUT", "/api/v1/speedtest", Apply),
    ("POST", "/api/v1/speedtest", Apply),
    ("GET", "/api/v1/discovery", Read),
    ("PUT", "/api/v1/discovery", Apply),
    ("POST", "/api/v1/discovery/run", Apply),
    ("POST", "/api/v1/discovery/forget", Apply),
    // alerts: channels hold secrets
    ("GET", "/api/v1/alerts", Read),
    ("POST", "/api/v1/alerts/ack", Read),
    ("PUT", "/api/v1/alerts/rules", Apply),
    ("PUT", "/api/v1/alerts/channels", Admin),
    ("POST", "/api/v1/alerts/test", Admin),
    // users, your own password and second factor, API keys
    ("GET", "/api/v1/admins", Read),
    ("POST", "/api/v1/admins", Admin),
    ("PUT", "/api/v1/admins", Admin),
    ("DELETE", "/api/v1/admins", Admin),
    ("POST", "/api/v1/admins/password", Read),
    ("GET", "/api/v1/admins/mfa", Read),
    ("POST", "/api/v1/admins/mfa/start", Read),
    ("POST", "/api/v1/admins/mfa/confirm", Read),
    ("POST", "/api/v1/admins/mfa/disable", Read),
    ("GET", "/api/v1/apikeys", Admin),
    ("POST", "/api/v1/apikeys", Admin),
    ("DELETE", "/api/v1/apikeys", Admin),
    // admin log forwarding (siem.rs): where sign-ins and changes are sent
    ("GET", "/api/v1/siem", Admin),
    ("PUT", "/api/v1/siem", Admin),
    ("POST", "/api/v1/siem/test", Admin),
    // one-time VPN invite links (invites.rs): each hands out a VPN profile. Opening one (POST
    // /api/v1/invites/redeem) is public like sign-in (api.rs PUBLIC), so it isn't listed here
    ("GET", "/api/v1/invites", Admin),
    ("POST", "/api/v1/invites", Admin),
    ("DELETE", "/api/v1/invites", Admin),
    // third-party Dynamic DNS (ddns.rs): an outbound call with a stored token
    ("GET", "/api/v1/ddns", Admin),
    ("PUT", "/api/v1/ddns", Admin),
    ("DELETE", "/api/v1/ddns", Admin),
    ("POST", "/api/v1/ddns/update", Admin),
    // MCP: the token is a secret; proposals are changes to review
    ("GET", "/api/v1/mcp", Read),
    ("POST", "/api/v1/mcp/enable", Admin),
    ("POST", "/api/v1/mcp/disable", Admin),
    ("POST", "/api/v1/mcp/privacy", Admin),
    ("GET", "/api/v1/mcp/proposals", Apply),
    ("DELETE", "/api/v1/mcp/proposals", Apply),
    // routers (sites)
    ("GET", "/api/v1/sites", Read),
    ("POST", "/api/v1/sites", Admin),
    ("DELETE", "/api/v1/sites", Admin),
    ("GET", "/api/v1/sites/subnets", Read),
    ("GET", "/api/v1/sites/policy", Read),
    // adopted devices of the shown site, merged with its clients (adopted.rs); read only
    ("GET", "/api/v1/sites/adopted", Read),
    // the Site Magic plan (sitemagic.rs): public keys, endpoints and subnets, no secrets; applying is Safe apply per site
    ("GET", "/api/v1/sites/magic", Read),
    // off-router backup copies (backups.rs): configuration, so admins only
    ("GET", "/api/v1/backups", Admin),
    ("PUT", "/api/v1/backups", Admin),
    ("POST", "/api/v1/backups/run", Admin),
    ("GET", "/api/v1/backups/file", Admin),
    ("DELETE", "/api/v1/backups", Admin),
];

/// The capability a route needs, Err(405) when only its method is unknown, Err(404) when it is not listed.
pub fn needs(method: &str, path: &str) -> Result<Cap, u16> {
    match ROUTES.iter().find(|(m, p, _)| *m == method && *p == path) {
        Some((_, _, c)) => Ok(*c),
        None if ROUTES.iter().any(|(_, p, _)| *p == path) => Err(405),
        None => Err(404),
    }
}

/// Checked before any signed-in handler runs.
pub fn gate(role: Role, method: &str, path: &str) -> Result<(), Resp> {
    match needs(method, path) {
        Ok(c) if role.can(c) => Ok(()),
        Ok(c) => Err(Resp::error(403, &format!("{} role required", label(c.role())))),
        Err(405) => Err(Resp::error(405, "method not allowed")),
        Err(_) => Err(Resp::error(404, "not found")),
    }
}

pub fn label(r: Role) -> &'static str {
    match r {
        Role::Viewer => "view-only",
        Role::Hotspot => "hotspot operator",
        Role::SiteAdmin => "site admin",
        Role::Admin => "admin",
    }
}

/// Intent kinds a hotspot operator may apply: voucher batches, added and removed. Nothing that changes
/// the hotspot itself, the network or the Wi-Fi: not the login page, RADIUS, an external portal or HTTPS, which
/// decide who gets online, where guests are sent and what a third party learns about them (site admin and up).
pub const HOTSPOT_KINDS: &[&str] = &["hotspot-vouchers", "remove-hotspot-vouchers"];

/// The kinds an intent holds: its own, or each part of a batch. Unknown shapes give no kinds.
pub fn kinds(v: &Value) -> Vec<String> {
    let k = v.get("kind").and_then(Value::as_str).unwrap_or_default();
    if k == "batch" {
        return v.get("intents").and_then(Value::as_array).map(|a| a.iter().map(|i| i.get("kind").and_then(Value::as_str).unwrap_or_default().to_string()).collect()).unwrap_or_default();
    }
    vec![k.to_string()]
}

/// May this role apply a change made of these intent kinds?
pub fn may_apply(role: Role, kinds: &[String]) -> bool {
    role.can(Apply) || (role.can(Hotspot) && !kinds.is_empty() && kinds.iter().all(|k| HOTSPOT_KINDS.contains(&k.as_str())))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::api::handle;
    use crate::api::tests::{admin_session, new_app, req, with_session};
    use crate::app::lock;
    use crate::http::Body;
    use serde_json::json;

    #[test]
    fn roles_are_ordered_and_old_names_load() {
        assert!(Role::Viewer < Role::Hotspot && Role::Hotspot < Role::SiteAdmin && Role::SiteAdmin < Role::Admin);
        for (s, r) in [("\"admin\"", Role::Admin), ("\"viewer\"", Role::Viewer), ("\"site-admin\"", Role::SiteAdmin), ("\"hotspot\"", Role::Hotspot)] {
            assert_eq!(serde_json::from_str::<Role>(s).unwrap(), r);
            assert_eq!(serde_json::to_string(&r).unwrap(), s);
        }
        assert!(serde_json::from_str::<Role>("\"root\"").is_err());
    }

    #[test]
    fn unlisted_routes_are_refused() {
        assert_eq!(needs("GET", "/api/v1/anything"), Err(404));
        assert_eq!(needs("PATCH", "/api/v1/admins"), Err(405));
        assert_eq!(needs("GET", "/api/v1/me/"), Err(404), "exact paths only");
        assert!(gate(Role::Admin, "GET", "/api/v1/nope").is_err());
        // every entry is listed once
        for (i, (m, p, _)) in ROUTES.iter().enumerate() {
            assert!(!ROUTES[..i].iter().any(|(m2, p2, _)| m2 == m && p2 == p), "{m} {p} twice");
        }
    }

    #[test]
    fn hotspot_operators_apply_vouchers_only() {
        let v = |x: serde_json::Value| kinds(&x);
        assert!(may_apply(Role::Hotspot, &v(json!({"kind": "hotspot-vouchers"}))));
        assert!(may_apply(Role::Hotspot, &v(json!({"kind": "remove-hotspot-vouchers", "batch": "a"}))));
        assert!(may_apply(Role::Hotspot, &v(json!({"kind": "batch", "intents": [{"kind": "hotspot-vouchers"}, {"kind": "remove-hotspot-vouchers"}]}))));
        for bad in [json!({"kind": "guest-hotspot"}), json!({"kind": "dns-record"}), json!({"kind": "batch", "intents": [{"kind": "hotspot-vouchers"}, {"kind": "wifi-guest"}]}), json!({"kind": "batch", "intents": []}), json!({}), json!({"kind": "batch"})] {
            assert!(!may_apply(Role::Hotspot, &v(bad.clone())), "{bad}");
        }
        assert!(!may_apply(Role::Viewer, &v(json!({"kind": "hotspot-vouchers"}))));
        for k in ["hotspot-radius", "remove-hotspot-radius", "hotspot-external-portal", "hotspot-https", "remove-hotspot-https", "hotspot-page", "remove-hotspot-page"] {
            assert!(!may_apply(Role::Hotspot, &v(json!({"kind": k}))), "{k}");
            assert!(may_apply(Role::SiteAdmin, &v(json!({"kind": k}))), "{k}");
        }
        assert!(may_apply(Role::SiteAdmin, &v(json!({"kind": "dns-record"}))));
    }

    fn status(r: &Resp) -> u16 {
        r.status
    }

    fn body_of(r: &Resp) -> String {
        match &r.body {
            Body::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
            _ => String::new(),
        }
    }

    /// One session per role. Users are added straight to the store, then sign in like anyone else.
    pub fn sessions(app: &std::sync::Arc<crate::app::App>) -> Vec<(Role, String, String)> {
        let (c, csrf) = admin_session(app);
        let mut out = vec![(Role::Admin, c, csrf)];
        for (name, r) in [("viewer", Role::Viewer), ("hotspot", Role::Hotspot), ("siteadmin", Role::SiteAdmin)] {
            lock(&app.store).state.admins.push(crate::auth::new_admin(name, "a long test password", r).unwrap());
            let resp = handle(app, req("POST", "/api/v1/login", &format!(r#"{{"name":"{name}","password":"a long test password"}}"#)));
            assert_eq!(resp.status, 200);
            let cookie = resp.headers.iter().find(|(k, _)| *k == "set-cookie").unwrap().1.split(';').next().unwrap().split_once('=').unwrap().1.to_string();
            let v: serde_json::Value = serde_json::from_str(&body_of(&resp)).unwrap();
            assert_eq!(v["role"], serde_json::to_value(r).unwrap());
            out.push((r, cookie, v["csrf"].as_str().unwrap().to_string()));
        }
        out
    }

    /// Routes whose allowed calls would reach outside the test: an endless stream, ending the session, a speed
    /// test against an outside server, LAN multicast. Only refused roles call them here (refused before any handler).
    const NOT_CALLED: &[(&str, &str)] = &[("POST", "/api/v1/logout"), ("GET", "/api/v1/live"), ("POST", "/api/v1/speedtest"), ("POST", "/api/v1/discovery/run"), ("POST", "/api/v1/siem/test")];

    /// Every route in the table, for every role: a role below the route's capability gets 403 from the gate
    /// (with "role required"), a role at or above it never does. Bodies are empty, so allowed calls stop at
    /// validation (400/415) or a missing router, and nothing on a router is changed.
    #[test]
    fn every_route_for_every_role() {
        let app = new_app();
        let ss = sessions(&app);
        for (m, p, cap) in ROUTES {
            for (role, c, csrf) in &ss {
                if role.can(*cap) && NOT_CALLED.contains(&(*m, *p)) {
                    assert!(gate(*role, m, p).is_ok());
                    continue;
                }
                let r = handle(&app, with_session(req(m, p, "{}"), c, csrf));
                let denied = status(&r) == 403 && body_of(&r).contains("role required");
                assert_eq!(denied, !role.can(*cap), "{m} {p} as {role:?}: {} {}", r.status, body_of(&r));
            }
        }
        for (role, c, csrf) in &ss {
            assert_eq!(handle(&app, with_session(req("GET", "/api/v1/nope", ""), c, csrf)).status, 404, "{role:?}");
            assert_eq!(handle(&app, with_session(req("PATCH", "/api/v1/admins", ""), c, csrf)).status, 405, "{role:?}");
        }
    }
}
