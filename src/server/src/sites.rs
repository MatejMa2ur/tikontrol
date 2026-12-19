//! Several routers ("sites") in one tikontrol. The first router stays in `state.router` (so a
//! single-router state file needs no migration) and gets id ""; extra routers live in `state.sites`
//! with random ids. Each runs in its own App (app.rs): own snapshot, live data, history and pending
//! changes. Requests pick one with the `x-tik-site` header; the router itself is then connected with
//! the usual `POST /api/v1/router` (reader/writer credentials sealed with per-site labels).
//! Listing shows no secrets; adding and removing sites needs the admin role.
//!
//! A site with a `parent` is an adopted device (switch, AP, cap) inside that site (adopted.rs): it has its own
//! sealed reader credentials and pinned certificate like any router, but tikontrol never stores a writer for it
//! and Safe apply refuses it. It is left out of the cross-site views (Supernets, Blueprints, Site Magic): its
//! address sits inside its gateway's network.

use crate::api::body;
use crate::app::{lock, now, App};
use crate::auth::Session;
use crate::http::{Req, Resp};
use crate::live::Ev;
use crate::store::{hex, random_bytes, Role, Site};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

pub const MAX_SITES: usize = 20;

pub const ADOPTED_READ_ONLY: &str = "adopted devices (switches, APs) are read only in tikontrol: change them in WebFig or WinBox";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewSite {
    name: String,
    /// adopt the new router into this site ("" = the main router) as a switch, AP or cap
    #[serde(default)]
    parent: Option<String>,
}

fn valid_name(n: &str) -> bool {
    let n = n.trim();
    !n.is_empty() && n.chars().count() <= 40 && !n.chars().any(char::is_control)
}

fn entry(a: &App, name: &str, parent: Option<&str>) -> Value {
    let cfg = a.router_cfg();
    let snap = a.snap.read().unwrap_or_else(|e| e.into_inner());
    let d = snap.data.as_deref();
    // the Devices list shows these for each router tikontrol reads; nothing else of the snapshot leaves here
    let stats = d.map(|d| {
        let r = &d["resource"];
        json!({ "cpu": r["cpu-load"], "memFree": r["free-memory"], "memTotal": r["total-memory"], "uptime": r["uptime"], "version": r["version"], "board": r["board-name"], "clients": client_count(d) })
    });
    json!({
        "id": a.site, "name": name, "parent": parent,
        "identity": d.and_then(|d| d["identity"].as_str().map(str::to_string)),
        "host": cfg.as_ref().map(|r| r.host.clone()), "mode": cfg.as_ref().map(|r| r.mode.clone()),
        "error": snap.error, "stats": stats,
    })
}

/// Clients of a site for the Devices list. A router counts its bound leases; a switch or AP (no DHCP
/// server, default route to another box) hands out none, so it counts the MACs learned on its bridge
/// ports, minus the uplink port where its gateway sits (that port carries the rest of the network).
fn client_count(d: &Value) -> usize {
    let arr = |k: &str| d[k].as_array().cloned().unwrap_or_default();
    let on = |x: &Value| x["disabled"] != true && x["disabled"] != "true";
    if arr("dhcpServers").iter().any(on) {
        return arr("leases").iter().filter(|x| x["status"] == "bound").count();
    }
    let up = crate::adopted::uplink(d);
    let mut macs: Vec<&str> = d["bridgeHosts"].as_array().into_iter().flatten()
        .filter(|h| h["local"] != true && h["local"] != "true")
        .filter(|h| up.is_none() || h["on-interface"].as_str() != up.as_deref())
        .filter_map(|h| h["mac-address"].as_str()).collect();
    macs.sort_unstable();
    macs.dedup();
    macs.len()
}

/// IPv4 networks of a snapshot's `/ip/address` rows, as network CIDRs ("192.0.2.1/24" -> "192.0.2.0/24"), sorted, once each.
fn subnets(d: &Value) -> Vec<String> {
    let mut v: Vec<String> = d["addresses"].as_array().into_iter().flatten().filter_map(|a| network(a["address"].as_str()?)).collect();
    v.sort_by_key(|n| net_key(n));
    v.dedup();
    v
}

/// "192.0.2.1/24" -> "192.0.2.0/24"; None for anything that isn't an IPv4 CIDR.
pub fn network(cidr: &str) -> Option<String> {
    let (a, n) = cidr.split_once('/')?;
    let (ip, n) = (a.parse::<std::net::Ipv4Addr>().ok()?, n.parse::<u32>().ok().filter(|n| *n <= 32)?);
    let mask = if n == 0 { 0 } else { u32::MAX << (32 - n) };
    Some(format!("{}/{n}", std::net::Ipv4Addr::from(u32::from(ip) & mask)))
}

fn net_key(n: &str) -> (u32, u32) {
    let (a, p) = n.split_once('/').unwrap_or((n, "0"));
    (a.parse::<std::net::Ipv4Addr>().map(u32::from).unwrap_or(0), p.parse().unwrap_or(0))
}

/// Wi-Fi security as the Blueprints view names it, from RouterOS authentication types. None: not known
/// from what the reader sees (the new wifi package can inherit it from a security profile).
fn security(types: &[&str]) -> Option<&'static str> {
    let has = |t: &str| types.contains(&t);
    if has("owe") {
        return Some("owe");
    }
    match (has("wpa2-psk") || has("wpa-psk"), has("wpa3-psk")) {
        (true, true) => Some("wpa2-wpa3"),
        (false, true) => Some("wpa3"),
        (true, false) => Some("wpa2"),
        _ => None,
    }
}

fn strs(v: &Value) -> Vec<&str> {
    v.as_array().map(|a| a.iter().filter_map(Value::as_str).collect()).unwrap_or_default()
}

/// One site's settings for the Blueprints comparison: DNS servers, VLANs with their subnet, SSIDs with their
/// security type (never a passphrase: the snapshot doesn't hold any) and ad-block lists.
fn policy_of(d: &Value) -> Value {
    let arr = |k: &str| d[k].as_array().cloned().unwrap_or_default();
    let dns: Vec<&str> = strs(&d["dnsCfg"]["servers"]);
    let addrs = arr("addresses");
    let vlans: Vec<Value> = arr("vlans")
        .iter()
        .map(|v| {
            let name = v["name"].as_str().unwrap_or_default();
            let subnet = addrs.iter().filter(|a| a["interface"].as_str() == Some(name)).find_map(|a| network(a["address"].as_str()?));
            json!({ "vlanId": v["vlan-id"].as_u64().or_else(|| v["vlan-id"].as_str().and_then(|s| s.parse().ok())), "name": name, "subnet": subnet })
        })
        .collect();
    let mut ssids: Vec<(String, Option<&str>)> = vec![];
    let profiles = arr("secProfiles");
    for w in arr("wifi") {
        let (Some(ssid), mode) = (w["ssid"].as_str(), w["mode"].as_str().unwrap_or("ap-bridge")) else { continue };
        if mode.starts_with("station") {
            continue;
        }
        let prof = profiles.iter().find(|p| p["name"] == w["security-profile"]);
        let sec = prof.and_then(|p| if p["mode"] == "none" { Some("open") } else { security(&strs(&p["authentication-types"])) });
        ssids.push((ssid.to_string(), sec));
    }
    for w in arr("wifiNew") {
        let Some(ssid) = w["configuration.ssid"].as_str() else { continue };
        ssids.push((ssid.to_string(), security(&strs(&w["security.authentication-types"]))));
    }
    ssids.sort();
    ssids.dedup();
    // query and fragment can carry an access token: only scheme, host and path leave here
    let adlists: Vec<String> = arr("adlist").iter().filter_map(|a| a["url"].as_str().map(|u| u.split(['?', '#']).next().unwrap_or_default().to_string())).collect();
    json!({ "dns": dns, "vlans": vlans, "ssids": ssids.iter().map(|(s, sec)| json!({ "ssid": s, "security": sec })).collect::<Vec<_>>(), "adlists": adlists })
}

/// Every site with its name and parent: the main router first, then the extra ones in the order they were added.
fn each_site(app: &Arc<App>) -> Vec<(Arc<App>, String, Option<String>)> {
    let names: Vec<(String, String, Option<String>)> = lock(&app.store).state.sites.iter().map(|x| (x.id.clone(), x.name.clone(), x.parent.clone())).collect();
    let apps = lock(&app.sites).clone();
    let mut v = vec![(app.clone(), "Main".to_string(), None)];
    v.extend(names.into_iter().filter_map(|(id, n, p)| apps.get(&id).map(|a| (a.clone(), n, p))));
    v
}

/// The sites that are networks of their own (no adopted devices).
fn networks(app: &Arc<App>) -> Vec<(Arc<App>, String)> {
    each_site(app).into_iter().filter(|(_, _, p)| p.is_none()).map(|(a, n, _)| (a, n)).collect()
}

/// GET /api/v1/sites/adopted: the shown site's adopted devices and the clients on them, named from its gateway.
fn adopted(app: &Arc<App>, req: &Req) -> Resp {
    let site = req.header("x-tik-site").map(str::to_string).or_else(|| req.param("site")).unwrap_or_default();
    let all = each_site(app);
    let Some((g, _, gp)) = all.iter().find(|(a, _, _)| a.site == site) else { return Resp::error(404, "no such site") };
    if gp.is_some() {
        return Resp::json(200, &json!({ "devices": [], "clients": [], "parent": gp }));
    }
    let kids: Vec<_> = all.iter().filter(|(_, _, p)| p.as_deref() == Some(site.as_str())).map(|(a, n, _)| (a.snap.read().unwrap_or_else(|e| e.into_inner()), n.clone(), a.site.clone())).collect();
    let children: Vec<crate::adopted::Child> = kids.iter().map(|(s, n, id)| crate::adopted::Child { id, name: n, data: s.data.as_deref(), error: s.error.as_deref() }).collect();
    let gs = g.snap.read().unwrap_or_else(|e| e.into_inner());
    let empty = json!({});
    Resp::json(200, &crate::adopted::merge(gs.data.as_deref().unwrap_or(&empty), &children))
}

/// GET /api/v1/sites/magic?topology=mesh|hub&hub=<site id>&range=<cidr>&port=<n>: the Site Magic plan.
fn magic(app: &Arc<App>, req: &Req) -> Resp {
    let sites: Vec<crate::sitemagic::MagicSite> = networks(app)
        .iter()
        .map(|(a, n)| {
            let snap = a.snap.read().unwrap_or_else(|e| e.into_inner());
            crate::sitemagic::site_of(&a.site, n, snap.data.as_deref().unwrap_or(&json!({})))
        })
        .collect();
    let topo = match req.param("topology").as_deref().unwrap_or("mesh") {
        "mesh" => crate::sitemagic::Topo::Mesh,
        "hub" => match sites.iter().position(|s| Some(s.id.as_str()) == req.param("hub").as_deref()) {
            Some(h) => crate::sitemagic::Topo::Hub(h),
            None => return Resp::error(400, "hub: pick one of the sites"),
        },
        _ => return Resp::error(400, "topology: mesh or hub"),
    };
    let port = match req.param("port").map(|p| p.parse::<u16>()) {
        None => crate::sitemagic::DEFAULT_PORT,
        Some(Ok(p)) if p >= 1024 => p,
        _ => return Resp::error(400, "port: 1024-65535"),
    };
    let range = req.param("range").unwrap_or_else(|| crate::sitemagic::DEFAULT_RANGE.to_string());
    Resp::json(200, &crate::sitemagic::plan(&sites, topo, &range, port))
}

/// Read-only views across sites (any signed-in role): subnets (Supernets) and settings (Blueprints).
fn across(app: &Arc<App>, path: &str) -> Resp {
    let rows: Vec<Value> = networks(app)
        .iter()
        .map(|(a, name)| {
            let snap = a.snap.read().unwrap_or_else(|e| e.into_inner());
            let d = snap.data.as_deref();
            if path.ends_with("/subnets") {
                json!({ "id": a.site, "name": name, "subnets": d.map(subnets).unwrap_or_default() })
            } else {
                let mut p = d.map(policy_of).unwrap_or_else(|| json!({ "dns": [], "vlans": [], "ssids": [], "adlists": [] }));
                p["id"] = json!(a.site);
                p["name"] = json!(name);
                p["error"] = json!(snap.error.clone().or_else(|| d.is_none().then(|| "no router data yet".to_string())));
                p
            }
        })
        .collect();
    Resp::json(200, &json!({ "sites": rows }))
}

pub fn route(app: &Arc<App>, req: &Req, s: &Session) -> Resp {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", p @ ("/api/v1/sites/subnets" | "/api/v1/sites/policy")) => return across(app, p),
        ("GET", "/api/v1/sites/adopted") => return adopted(app, req),
        ("GET", "/api/v1/sites/magic") => return magic(app, req),
        (_, "/api/v1/sites/subnets" | "/api/v1/sites/policy" | "/api/v1/sites/adopted" | "/api/v1/sites/magic") => return Resp::error(405, "use GET"),
        (_, "/api/v1/sites") => {}
        _ => return Resp::error(404, "not found"),
    }
    let audit = |text: String| lock(&app.live.history).event(Ev { t: now(), cat: "Admin".into(), level: "warning".into(), text: format!("{}: {text}", s.user), mac: None, port: None });
    match req.method.as_str() {
        "GET" => {
            let list: Vec<Value> = each_site(app).iter().map(|(a, n, p)| entry(a, n, p.as_deref())).collect();
            Resp::json(200, &json!(list))
        }
        _ if s.role != Role::Admin => Resp::error(403, "admin role required"),
        "POST" => {
            let b: NewSite = match body(req) {
                Ok(b) => b,
                Err(r) => return r,
            };
            if !valid_name(&b.name) {
                return Resp::error(400, "name: 1-40 characters");
            }
            let id = hex(&random_bytes::<6>());
            let mut st = lock(&app.store);
            if st.state.sites.len() >= MAX_SITES {
                return Resp::error(409, "too many sites");
            }
            // a device is adopted into a network: the main router or a site that is not itself adopted
            if let Some(p) = &b.parent {
                if !p.is_empty() && !st.state.sites.iter().any(|x| &x.id == p && x.parent.is_none()) {
                    return Resp::error(400, "parent: the main router or another site that is not an adopted device");
                }
            }
            st.state.sites.push(Site { id: id.clone(), name: b.name.trim().into(), router: None, parent: b.parent.clone() });
            if st.save().is_err() {
                st.state.sites.pop();
                return Resp::error(500, "could not save state");
            }
            drop(st);
            let a = Arc::new(app.for_site(&id));
            a.spawn_workers();
            lock(&app.sites).insert(id.clone(), a);
            audit(format!("{} {}", if b.parent.is_some() { "adopted device" } else { "added site" }, b.name.trim()));
            Resp::json(200, &json!({ "id": id }))
        }
        "DELETE" => {
            let id = req.param("id").unwrap_or_default();
            let mut st = lock(&app.store);
            let Some(pos) = st.state.sites.iter().position(|x| x.id == id) else { return Resp::error(404, "no such site (the main router can't be removed here)") };
            if st.state.sites.iter().any(|x| x.parent.as_deref() == Some(id.as_str())) {
                return Resp::error(409, "remove this site's adopted devices first");
            }
            let gone = st.state.sites.remove(pos);
            if st.save().is_err() {
                st.state.sites.insert(pos, gone);
                return Resp::error(500, "could not save state");
            }
            drop(st);
            app.drop_site_app(&id);
            audit(format!("removed site {} and its stored credentials", gone.name));
            Resp::json(200, &json!({ "ok": true }))
        }
        _ => Resp::error(405, "use GET, POST or DELETE"),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn switch_counts_bridge_hosts_off_its_uplink() {
        let d = serde_json::json!({
            "routes": [{ "dst-address": "0.0.0.0/0", "gateway": "10.0.0.1", "active": true }],
            "neighbors": [{ "address": "10.0.0.1", "interface": "ether1,bridge" }],
            "bridgeHosts": [
                { "mac-address": "02:00:00:00:00:01", "on-interface": "ether1", "local": false },
                { "mac-address": "02:00:00:00:00:02", "on-interface": "ether2", "local": false },
                { "mac-address": "02:00:00:00:00:03", "on-interface": "ether3", "local": false },
                { "mac-address": "02:00:00:00:00:03", "on-interface": "ether3", "local": false },
                { "mac-address": "02:00:00:00:00:04", "on-interface": "bridge", "local": true }
            ]
        });
        assert_eq!(super::client_count(&d), 2);
        let router = serde_json::json!({ "dhcpServers": [{ "disabled": false }], "leases": [{ "status": "bound" }, { "status": "waiting" }] });
        assert_eq!(super::client_count(&router), 1);
    }

    use crate::api::handle;
    use crate::api::tests::{admin_session, new_app, req, with_session};
    use crate::app::lock;
    use crate::http::Body;
    use crate::store::{Cred, Mode, Store};
    use serde_json::Value;

    fn json_of(r: &crate::http::Resp) -> Value {
        match &r.body {
            Body::Bytes(b) => serde_json::from_slice(b).unwrap_or(Value::Null),
            _ => Value::Null,
        }
    }

    fn on(mut r: crate::http::Req, site: &str) -> crate::http::Req {
        r.headers.push(("x-tik-site".into(), site.into()));
        r
    }

    #[test]
    fn single_router_state_files_load_unchanged() {
        // a state.json from before sites existed: no "sites" key
        let d = crate::store::tests::tmpdir("migrate");
        let old = r#"{"claimed":true,"admins":[],"router":{"host":"192.0.2.1","port":8729,"pin":"00","mode":"read-only","reader":{"user":"tik-read","password":"x"},"writer":null}}"#;
        std::fs::write(d.join("state.json"), old).unwrap();
        let st = Store::open(&d).unwrap();
        assert!(st.state.sites.is_empty());
        assert_eq!(st.state.router.as_ref().unwrap().host, "192.0.2.1");
        st.save().unwrap();
        let again = Store::open(&d).unwrap();
        assert_eq!(again.state.router.unwrap().reader.user, "tik-read");
        std::fs::remove_dir_all(d).ok();
    }

    /// Stop, the site list and other sites must answer while one site's slow router is being read.
    #[test]
    fn a_waiting_site_does_not_hold_up_the_others() {
        let app = new_app();
        let (c, csrf) = admin_session(&app);
        let id = json_of(&handle(&app, with_session(req("POST", "/api/v1/sites", r#"{"name":"Office"}"#), &c, &csrf)))["id"].as_str().unwrap().to_string();
        let site = crate::app::lock(&app.sites).get(&id).cloned().unwrap();
        let busy = site.snap.write().unwrap(); // the request below waits for this
        let h = {
            let (app, r) = (app.clone(), on(with_session(req("GET", "/api/v1/snapshot", ""), &c, &csrf), &id));
            std::thread::spawn(move || handle(&app, r).status)
        };
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!h.is_finished(), "the request is still waiting");
        assert!(app.sites.try_lock().is_ok(), "a waiting request holds the list of sites");
        drop(busy);
        h.join().unwrap();
    }

    #[test]
    fn sites_are_scoped_sealed_and_admin_only() {
        let app = new_app();
        let (c, csrf) = admin_session(&app);
        let call = |r| handle(&app, with_session(r, &c, &csrf));
        assert_eq!(call(req("POST", "/api/v1/sites", r#"{"name":""}"#)).status, 400);
        let r = call(req("POST", "/api/v1/sites", r#"{"name":"Office"}"#));
        assert_eq!(r.status, 200);
        let id = json_of(&r)["id"].as_str().unwrap().to_string();
        let list = json_of(&call(req("GET", "/api/v1/sites", "")));
        assert_eq!(list.as_array().unwrap().len(), 2);
        assert_eq!(list[1]["name"], "Office");

        // unknown site: 404; without a session: 401 (sites resolve only after auth)
        assert_eq!(call(on(req("GET", "/api/v1/me", ""), "nope")).status, 404);
        assert_eq!(handle(&app, on(req("GET", "/api/v1/me", ""), &id)).status, 401);

        // connect the site's router: credentials are sealed with the site's own label
        let pin = "a".repeat(64);
        let body = format!(r#"{{"host":"192.0.2.2","pin":"{pin}","reader":{{"user":"tik-read","password":"router-pass"}}}}"#);
        assert_eq!(call(on(req("POST", "/api/v1/router", &body), &id)).status, 200);
        {
            let st = lock(&app.store);
            assert!(st.state.router.is_none(), "the main router is untouched");
            let cfg = st.state.sites[0].router.as_ref().unwrap();
            assert_eq!(cfg.host, "192.0.2.2");
            assert!(!serde_json::to_string(&st.state).unwrap().contains("router-pass"));
            assert_eq!(st.sealer.open_str(&format!("router-password:{id}:reader"), &cfg.reader.password).as_deref(), Some("router-pass"));
            assert_eq!(st.sealer.open_str("router-password:reader", &cfg.reader.password), None, "can't be moved to the main router");
        }
        let me = json_of(&call(on(req("GET", "/api/v1/me", ""), &id)));
        assert_eq!(me["site"], id.as_str());
        assert_eq!(me["router"]["host"], "192.0.2.2");
        assert_eq!(json_of(&call(req("GET", "/api/v1/me", "")))["router"], Value::Null);

        // live data and history are per site
        let site = lock(&app.sites).get(&id).cloned().unwrap();
        site.poll(false);
        assert_eq!(site.snap.read().unwrap().data.as_ref().unwrap()["identity"], "TestRouter");
        assert!(app.snap.read().unwrap().data.is_none());
        assert_eq!(call(on(req("GET", "/api/v1/snapshot", ""), &id)).status, 200);
        assert_eq!(call(req("GET", "/api/v1/snapshot", "")).status, 503);
        assert!(site.history_path().ends_with(format!("history-{id}.json")));

        // a change previewed on one router can't be applied on another
        let dns = r#"{"intent":{"kind":"dns-record","name":"nas.lan","address":"192.168.88.4"}}"#;
        lock(&app.store).state.sites[0].router.as_mut().unwrap().mode = Mode::ReadWrite;
        assert_eq!(json_of(&call(on(req("POST", "/api/v1/apply/preview", dns), &id)))["canApply"], false, "no stored writer on this site");
        {
            let mut st = lock(&app.store);
            let w = Cred { user: "tik-write".into(), password: st.sealer.seal(&format!("router-password:{id}:writer"), "router-pass") };
            st.state.sites[0].router.as_mut().unwrap().writer = Some(w.clone());
            let mut main = st.state.sites[0].router.clone().unwrap();
            main.writer = Some(Cred { password: st.sealer.seal("router-password:writer", "router-pass"), ..w });
            main.reader.password = st.sealer.seal("router-password:reader", "router-pass");
            st.state.router = Some(main);
        }
        let p = call(on(req("POST", "/api/v1/apply/preview", dns), &id));
        assert_eq!(json_of(&p)["canApply"], true);
        let start = format!(r#"{{"id":"{}"}}"#, json_of(&p)["id"].as_str().unwrap());
        assert_eq!(call(req("POST", "/api/v1/apply/start", &start)).status, 404, "not on the main router");
        assert_ne!(call(on(req("POST", "/api/v1/apply/start", &start), &id)).status, 404);

        // removing the site drops its credentials and its App
        assert_eq!(call(req("DELETE", &format!("/api/v1/sites?id={id}"), "")).status, 200);
        assert!(lock(&app.store).state.sites.is_empty());
        assert!(site.gone());
        assert_eq!(call(on(req("GET", "/api/v1/me", ""), &id)).status, 404);
        assert_eq!(call(req("DELETE", "/api/v1/sites?id=", "")).status, 404);
    }

    #[test]
    fn subnets_and_policy_are_read_from_each_snapshot() {
        let d = serde_json::json!({
            "addresses": [{ "address": "192.0.2.1/24", "interface": "bridge" }, { "address": "198.51.100.7/29", "interface": "vlan-iot" }, { "address": "192.0.2.9/24", "interface": "bridge" }, { "address": "2001:db8::1/64" }, { "address": "10.9.0.1/30", "interface": "wg" }],
            "dnsCfg": { "servers": ["192.0.2.53", "9.9.9.9"], "use-doh-server": "" },
            "vlans": [{ "name": "vlan-iot", "vlan-id": 30, "interface": "bridge" }, { "name": "vlan-cam", "vlan-id": 40, "interface": "bridge" }],
            "wifi": [{ "name": "wlan1", "ssid": "Home", "security-profile": "default", "mode": "ap-bridge" }, { "name": "wlan2", "ssid": "Upstream", "security-profile": "up", "mode": "station-bridge" }, { "name": "wlan3", "ssid": "Cafe", "security-profile": "open" }],
            "secProfiles": [{ "name": "default", "mode": "dynamic-keys", "authentication-types": ["wpa2-psk"] }, { "name": "open", "mode": "none", "authentication-types": [] }],
            "wifiNew": [{ "name": "wifi1", "configuration.ssid": "Home", "security.authentication-types": ["wpa2-psk", "wpa3-psk"] }, { "name": "wifi2", "configuration.ssid": "Lobby", "security.authentication-types": ["owe"] }, { "name": "wifi3", "configuration.ssid": "Inherited" }],
            "adlist": [{ "url": "https://example.com/hosts.txt", "disabled": false }, { "url": "https://example.net/list?token=not-a-real-token#x" }, { "url": "https://example.org/a#frag" }],
        });
        assert_eq!(super::subnets(&d), ["10.9.0.0/30", "192.0.2.0/24", "198.51.100.0/29"]);
        assert_eq!(super::network("10.1.2.3/0").as_deref(), Some("0.0.0.0/0"));
        assert_eq!(super::network("10.1.2.3/33"), None);
        let p = super::policy_of(&d);
        assert_eq!(p["dns"], serde_json::json!(["192.0.2.53", "9.9.9.9"]));
        assert_eq!(p["vlans"], serde_json::json!([{ "vlanId": 30, "name": "vlan-iot", "subnet": "198.51.100.0/29" }, { "vlanId": 40, "name": "vlan-cam", "subnet": null }]));
        assert_eq!(p["ssids"], serde_json::json!([
            { "ssid": "Cafe", "security": "open" }, { "ssid": "Home", "security": "wpa2" }, { "ssid": "Home", "security": "wpa2-wpa3" },
            { "ssid": "Inherited", "security": null }, { "ssid": "Lobby", "security": "owe" },
        ]), "station links are not this site's SSIDs");
        assert_eq!(p["adlists"], serde_json::json!(["https://example.com/hosts.txt", "https://example.net/list", "https://example.org/a"]), "no query or fragment: they can hold tokens");
        assert!(!p.to_string().contains("passphrase") && !p.to_string().contains("pre-shared"));
    }

    #[test]
    fn cross_site_views_cover_every_site_for_any_role() {
        let app = new_app();
        let (c, csrf) = admin_session(&app);
        let call = |r| handle(&app, with_session(r, &c, &csrf));
        let id = json_of(&call(req("POST", "/api/v1/sites", r#"{"name":"Office"}"#)))["id"].as_str().unwrap().to_string();
        app.snap.write().unwrap().data = Some(std::sync::Arc::new(serde_json::json!({ "addresses": [{ "address": "192.0.2.1/24", "interface": "bridge" }], "dnsCfg": { "servers": ["192.0.2.1"] } })));
        let v = json_of(&call(req("GET", "/api/v1/sites/subnets", "")));
        assert_eq!(v, serde_json::json!({ "sites": [{ "id": "", "name": "Main", "subnets": ["192.0.2.0/24"] }, { "id": id, "name": "Office", "subnets": [] }] }));
        // the same answer whichever site the request names: the list is always across all of them
        assert_eq!(json_of(&call(on(req("GET", "/api/v1/sites/subnets", ""), &id))), v);
        let v = json_of(&call(req("GET", "/api/v1/sites/policy", "")));
        assert_eq!(v["sites"][0], serde_json::json!({ "id": "", "name": "Main", "error": null, "dns": ["192.0.2.1"], "vlans": [], "ssids": [], "adlists": [] }));
        assert_eq!(v["sites"][1]["error"], "no router data yet");
        assert_eq!(v["sites"][1]["dns"], serde_json::json!([]));
        assert_eq!(call(req("POST", "/api/v1/sites/policy", "{}")).status, 405);
        assert_eq!(call(req("GET", "/api/v1/sites/other", "")).status, 404);
        assert_eq!(handle(&app, req("GET", "/api/v1/sites/subnets", "")).status, 401);
    }

    #[test]
    fn topology_history_and_supernet_pref_over_the_api() {
        let app = new_app();
        let (c, csrf) = admin_session(&app);
        let call = |r| handle(&app, with_session(r, &c, &csrf));
        assert_eq!(json_of(&call(req("GET", "/api/v1/topology/history", ""))), serde_json::json!({ "snaps": [] }));
        app.live.observe(100, &serde_json::json!({ "neighbors": [{ "interface": "ether2", "identity": "sw", "mac-address": "AA:BB:CC:00:00:01", "board": "CRS", "address": "192.0.2.2" }] }));
        let v = json_of(&call(req("GET", "/api/v1/topology/history", "")));
        assert_eq!(v, serde_json::json!({ "snaps": [{ "t": 100, "links": [{ "interface": "ether2", "identity": "sw", "mac": "AA:BB:CC:00:00:01", "board": "CRS", "address": "192.0.2.2" }] }] }));
        assert_eq!(handle(&app, req("GET", "/api/v1/topology/history", "")).status, 401);
        // supernet: normalised on save, refused outside private space
        assert_eq!(call(req("PUT", "/api/v1/prefs", r#"{"supernet":"10.20.3.4/16","provision":[{"board":"CRS326-24G-2S+","uplink":"sfp-sfpplus1","pvid":1,"tagged":[30]}]}"#)).status, 200);
        let p = json_of(&call(req("GET", "/api/v1/prefs", "")));
        assert_eq!(p["supernet"], "10.20.0.0/16");
        assert_eq!(p["provision"], serde_json::json!([{ "board": "CRS326-24G-2S+", "uplink": "sfp-sfpplus1", "pvid": 1, "tagged": [30] }]));
        let r = call(req("PUT", "/api/v1/prefs", r#"{"supernet":"203.0.113.0/24"}"#));
        assert_eq!(r.status, 400);
        assert!(json_of(&r)["error"].as_str().unwrap().starts_with("supernet:"));
        assert_eq!(call(req("PUT", "/api/v1/prefs", r#"{"provision":[{"board":"x","uplink":"a;b","pvid":1,"tagged":[]}]}"#)).status, 400);
    }

    #[test]
    fn adopted_devices_are_read_only_merged_and_kept_out_of_cross_site_views() {
        let app = new_app();
        let (c, csrf) = admin_session(&app);
        let call = |r| handle(&app, with_session(r, &c, &csrf));
        let office = json_of(&call(req("POST", "/api/v1/sites", r#"{"name":"Office"}"#)))["id"].as_str().unwrap().to_string();
        let r = call(req("POST", "/api/v1/sites", r#"{"name":"Switch","parent":""}"#));
        assert_eq!(r.status, 200);
        let sw = json_of(&r)["id"].as_str().unwrap().to_string();
        assert_eq!(call(req("POST", "/api/v1/sites", &format!(r#"{{"name":"AP","parent":"{sw}"}}"#))).status, 400, "no device adopted into a device");
        assert_eq!(call(req("POST", "/api/v1/sites", r#"{"name":"AP","parent":"nope"}"#)).status, 400);
        let list = json_of(&call(req("GET", "/api/v1/sites", "")));
        assert_eq!((list[1]["parent"].clone(), list[2]["parent"].as_str()), (Value::Null, Some("")));

        // its reader is sealed per device like any router; a writer or read-write mode is refused
        let pin = "a".repeat(64);
        let ro = format!(r#"{{"host":"192.0.2.2","pin":"{pin}","reader":{{"user":"tik-read","password":"router-pass"}}}}"#);
        assert_eq!(call(on(req("POST", "/api/v1/router", &ro), &sw)).status, 200);
        {
            let st = lock(&app.store);
            assert!(st.sealer.open_str(&format!("router-password:{sw}:reader"), &st.state.sites[1].router.as_ref().unwrap().reader.password).is_some());
        }
        let rw = format!(r#"{{"host":"192.0.2.2","pin":"{pin}","mode":"read-write","confirm_write":true,"reader":{{"user":"tik-read","password":"router-pass"}},"writer":{{"user":"tik-write","password":"router-pass"}}}}"#);
        let r = call(on(req("POST", "/api/v1/router", &rw), &sw));
        assert_eq!(r.status, 400);
        assert!(json_of(&r)["error"].as_str().unwrap().contains("read only"));
        assert_eq!(call(on(req("PUT", "/api/v1/router/mode", r#"{"mode":"read-write","confirm_write":true}"#), &sw)).status, 400);
        assert_eq!(call(on(req("POST", "/api/v1/router/connect", &format!(r#"{{"host":"192.0.2.2","pin":"{pin}","user":"admin","password":"x","write":true,"store_writer":true,"confirm_write":true}}"#)), &sw)).status, 400);
        // even with a writer slipped into the state file, Safe apply refuses the device
        {
            let mut st = lock(&app.store);
            let w = Cred { user: "tik-write".into(), password: st.sealer.seal(&format!("router-password:{sw}:writer"), "router-pass") };
            let cfg = st.state.sites[1].router.as_mut().unwrap();
            cfg.mode = Mode::ReadWrite;
            cfg.writer = Some(w);
        }
        let p = json_of(&call(on(req("POST", "/api/v1/apply/preview", r#"{"intent":{"kind":"dns-record","name":"nas.lan","address":"192.168.88.4"}}"#), &sw)));
        assert_eq!((p["canApply"].as_bool(), p["reason"].as_str()), (Some(false), Some(super::ADOPTED_READ_ONLY)));
        let start = format!(r#"{{"id":"{}"}}"#, p["id"].as_str().unwrap());
        assert_eq!(call(on(req("POST", "/api/v1/apply/start", &start), &sw)).status, 403);
        // and no other writer use either: off-router backups and the rogue AP scan
        let child = lock(&app.sites).get(&sw).cloned().unwrap();
        assert_eq!(crate::backups::stored_writer_for_test(&child).err().as_deref(), Some(super::ADOPTED_READ_ONLY));
        assert!(!crate::wifiwatch::can_scan_for_test(&child));

        // merged view on the gateway: the switch's client, named from the gateway's lease
        app.snap.write().unwrap().data = Some(std::sync::Arc::new(serde_json::json!({
            "addresses": [{ "address": "192.0.2.1/24", "interface": "bridge" }],
            "neighbors": [{ "interface": "ether3", "mac-address": "02:00:00:00:0a:01" }],
            "leases": [{ "mac-address": "02:00:00:00:00:01", "address": "192.0.2.50", "host-name": "laptop" }]
        })));
        lock(&app.sites).get(&sw).unwrap().snap.write().unwrap().data = Some(std::sync::Arc::new(serde_json::json!({
            "identity": "Switch", "addresses": [{ "address": "192.0.2.2/24", "interface": "bridge" }],
            "interfaces": [{ "name": "bridge", "mac-address": "02:00:00:00:0a:01" }],
            "routes": [{ "dst-address": "0.0.0.0/0", "gateway": "192.0.2.1", "active": true }],
            "neighbors": [{ "address": "192.0.2.1", "interface": "ether1" }],
            "bridgeHosts": [{ "mac-address": "02:00:00:00:00:aa", "on-interface": "ether1" }, { "mac-address": "02:00:00:00:00:01", "on-interface": "ether2" }]
        })));
        let v = json_of(&call(req("GET", "/api/v1/sites/adopted", "")));
        assert_eq!(v["devices"][0]["gatewayPort"], "ether3");
        assert_eq!(v["clients"], serde_json::json!([{ "mac": "02:00:00:00:00:01", "device": sw, "deviceName": "Switch", "port": "ether2", "ip": "192.0.2.50", "name": "laptop" }]));
        assert_eq!(json_of(&call(on(req("GET", "/api/v1/sites/adopted", ""), &office)))["devices"], serde_json::json!([]));
        assert_eq!(call(on(req("GET", "/api/v1/sites/adopted", ""), "nope")).status, 404);
        // the switch's address is inside the gateway's LAN: Supernets and Site Magic don't count it as a network
        let subnets = json_of(&call(req("GET", "/api/v1/sites/subnets", "")));
        assert_eq!(subnets["sites"].as_array().unwrap().len(), 2);
        let m = json_of(&call(req("GET", "/api/v1/sites/magic", "")));
        assert_eq!(m["sites"].as_array().unwrap().len(), 2);
        assert!(m["problems"].to_string().contains("Office: no LAN subnet"));
        assert_eq!(call(req("GET", "/api/v1/sites/magic?topology=hub&hub=nope", "")).status, 400);
        assert_eq!(call(req("GET", "/api/v1/sites/magic?port=80", "")).status, 400);
        assert!(json_of(&call(req("GET", "/api/v1/sites/magic?range=8.8.8.0/24", "")))["problems"][0].as_str().unwrap().starts_with("range:"));

        // a gateway with adopted devices can't be removed first
        assert_eq!(call(req("DELETE", &format!("/api/v1/sites?id={sw}"), "")).status, 200);
        assert_eq!(call(req("POST", "/api/v1/sites", &format!(r#"{{"name":"Cam switch","parent":"{office}"}}"#))).status, 200);
        assert_eq!(call(req("DELETE", &format!("/api/v1/sites?id={office}"), "")).status, 409);
    }

    #[test]
    fn viewers_can_list_but_not_change_sites() {
        let app = new_app();
        let (c, csrf) = admin_session(&app);
        handle(&app, with_session(req("POST", "/api/v1/admins", r#"{"name":"viewer","password":"a long viewer password","role":"viewer"}"#), &c, &csrf));
        let r = handle(&app, req("POST", "/api/v1/login", r#"{"name":"viewer","password":"a long viewer password"}"#));
        let vc = r.headers.iter().find(|(k, _)| *k == "set-cookie").unwrap().1.split(';').next().unwrap().split_once('=').unwrap().1.to_string();
        let vcsrf = json_of(&r)["csrf"].as_str().unwrap().to_string();
        assert_eq!(handle(&app, with_session(req("GET", "/api/v1/sites", ""), &vc, &vcsrf)).status, 200);
        assert_eq!(handle(&app, with_session(req("POST", "/api/v1/sites", r#"{"name":"x"}"#), &vc, &vcsrf)).status, 403);

        // prefs: viewers keep names and tags, but the fields that steer router changes are the admin's
        let put = |cookie: &str, csrf: &str, body: &str| handle(&app, with_session(req("PUT", "/api/v1/prefs", body), cookie, csrf));
        let control = r#"{"supernet":"10.20.0.0/16","provision":[{"board":"CRS","uplink":"ether1","pvid":1,"tagged":[]}],"portProfiles":[{"name":"trunk"}]}"#;
        assert_eq!(put(&c, &csrf, control).status, 200);
        assert_eq!(put(&vc, &vcsrf, &control.replacen('{', r#"{"aliases":{"AA:BB:CC:00:00:01":"Phone"},"#, 1)).status, 200, "viewer: same control fields, new name");
        for (body, what) in [
            (control.replace("10.20.0.0/16", "10.30.0.0/16"), "supernet"),
            (control.replace(r#""pvid":1"#, r#""pvid":2"#), "provision"),
            (control.replace("trunk", "access"), "port profiles"),
            (r#"{"aliases":{}}"#.to_string(), "supernet"),
        ] {
            let r = put(&vc, &vcsrf, &body);
            assert_eq!(r.status, 403, "{body}");
            assert!(json_of(&r)["error"].as_str().unwrap().contains(&format!("admin role required to change {what}")), "{body}");
        }
        let p = json_of(&handle(&app, with_session(req("GET", "/api/v1/prefs", ""), &c, &csrf)));
        assert_eq!((p["supernet"].as_str(), p["aliases"]["AA:BB:CC:00:00:01"].as_str()), (Some("10.20.0.0/16"), Some("Phone")));
    }
}
