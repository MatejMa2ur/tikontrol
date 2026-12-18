//! Site Magic intents (planner: sitemagic.rs). Each runs on one site through that site's own Safe apply, so a
//! mesh of N sites is N separate changes, each with its own revert job and exact undo.
//!
//! - `site-magic-key { listen_port }`: the `tik-magic` WireGuard interface (the router generates its key pair, the
//!   private key never leaves it) and a UDP accept on input for its port, both tagged `tik:magic:if`.
//! - `site-magic { addresses, peers, routes }`: replaces this router's Site Magic transfer addresses, peers and
//!   routes (tagged `tik:magic`). The undo removes the new rows and re-adds the old ones as read from the router.
//! - `remove-site-magic {}`: removes those rows and disables the interface and its firewall rule (the key stays,
//!   so the undo restores everything exactly).

use crate::apply::{cidr, dns_name, ipv4, plan, wg_key, Op, Plan, Risk};
use crate::ros::cmd::Cmd;
use crate::ros::conn::{Router, Row};
use crate::sitemagic::{overlaps, IFACE};
use crate::sites::network;
use serde::Deserialize;
use serde_json::Value;

const WG: &str = "/interface/wireguard";
const PEERS: &str = "/interface/wireguard/peers";
const ADDR: &str = "/ip/address";
const ROUTE: &str = "/ip/route";
const FILTER: &str = "/ip/firewall/filter";
const TAG_IF: &str = "tik:magic:if";
const TAG: &str = "tik:magic";
/// one site meets at most every other site (sites.rs MAX_SITES = 20)
const MAX_PEERS: usize = 19;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Peer {
    /// the other site's name, for the preview only; never sent to the router
    #[serde(default)]
    site: String,
    public_key: String,
    #[serde(default)]
    endpoint: String,
    #[serde(default)]
    endpoint_port: u16,
    allowed: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    dst: String,
    gateway: String,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum V {
    SiteMagicKey { listen_port: u16 },
    SiteMagic { addresses: Vec<String>, peers: Vec<Peer>, routes: Vec<Route> },
    RemoveSiteMagic {},
}

const KINDS: &[&str] = &["site-magic-key", "site-magic", "remove-site-magic"];

pub fn compile(v: &Value, r: &mut dyn Router) -> Option<Result<Plan, String>> {
    let kind = v.get("kind")?.as_str()?;
    if !KINDS.contains(&kind) {
        return None;
    }
    Some(serde_json::from_value::<V>(v.clone()).map_err(|e| format!("invalid {kind} intent: {e}")).and_then(|x| build(x, r)))
}

fn net(c: &str, what: &str) -> Result<String, String> {
    let c = cidr(c)?;
    if c.ends_with("/0") {
        return Err(format!("{what}: 0.0.0.0/0 is not allowed, Site Magic routes only the sites' subnets"));
    }
    Ok(network(&c).unwrap_or(c))
}

/// Rows of a menu carrying exactly this comment (the test router doesn't filter queries, RouterOS does).
fn tagged(r: &mut dyn Router, path: &str, props: &[&str], tag: &str) -> Result<Vec<Row>, String> {
    let mut p = props.to_vec();
    p.push("comment");
    Ok(r.run(&Cmd::new(&format!("{path}/print")).proplist(&p).query("comment", tag))?.into_iter().filter(|x| x.get("comment").map(String::as_str) == Some(tag)).collect())
}

/// Re-adds a row as it was read: the non-empty fields named, in that order.
fn readd(path: &'static str, row: &Row, keys: &[&'static str]) -> Op {
    Op::add(path, keys.iter().filter_map(|k| row.get(*k).filter(|v| !v.is_empty()).map(|v| (*k, v.clone()))).collect())
}

const ADDR_KEYS: [&str; 3] = ["address", "interface", "comment"];
const PEER_KEYS: [&str; 7] = ["interface", "public-key", "allowed-address", "endpoint-address", "endpoint-port", "persistent-keepalive", "comment"];
const ROUTE_KEYS: [&str; 4] = ["dst-address", "gateway", "distance", "comment"];

/// This router's current Site Magic rows, and the ops that put them back after the new ones are removed.
fn current(r: &mut dyn Router) -> Result<(usize, Vec<Op>), String> {
    let a = tagged(r, ADDR, &ADDR_KEYS, TAG)?;
    let p = tagged(r, PEERS, &PEER_KEYS, TAG)?;
    let rt = tagged(r, ROUTE, &ROUTE_KEYS, TAG)?;
    let mut back: Vec<Op> = a.iter().map(|x| readd(ADDR, x, &ADDR_KEYS)).collect();
    back.extend(p.iter().map(|x| readd(PEERS, x, &PEER_KEYS)));
    back.extend(rt.iter().map(|x| readd(ROUTE, x, &ROUTE_KEYS)));
    Ok((a.len() + p.len() + rt.len(), back))
}

fn rm(path: &'static str, tag: &str) -> Op {
    Op::on(path, "remove", "comment", tag, vec![])
}

fn clear() -> Vec<Op> {
    vec![rm(ROUTE, TAG), rm(PEERS, TAG), rm(ADDR, TAG)]
}

fn toggle(path: &'static str, disabled: bool) -> Op {
    Op::on(path, "set", "comment", TAG_IF, vec![("disabled", crate::apply::yn(disabled))])
}

/// The `tik-magic` interface: (public key, disabled), or an error when round 1 hasn't been applied here.
fn iface(r: &mut dyn Router) -> Result<(String, bool), String> {
    let rows = tagged(r, WG, &["name", "public-key", "disabled"], TAG_IF)?;
    let w = rows.into_iter().find(|x| x.get("name").map(String::as_str) == Some(IFACE)).ok_or("this router has no Site Magic interface yet: apply step 1 (keys) here first")?;
    Ok((w.get("public-key").cloned().unwrap_or_default(), w.get("disabled").is_some_and(|d| d == "true" || d == "yes")))
}

fn build(x: V, r: &mut dyn Router) -> Result<Plan, String> {
    match x {
        V::SiteMagicKey { listen_port } => {
            if listen_port < 1024 {
                return Err("listen_port: 1024-65535".into());
            }
            let wgs = r.run(&Cmd::new(&format!("{WG}/print")).proplist(&["name", "listen-port"]))?;
            if wgs.iter().any(|w| w.get("name").map(String::as_str) == Some(IFACE)) {
                return Err(format!("{IFACE} already exists on this router"));
            }
            let lp = listen_port.to_string();
            if wgs.iter().any(|w| w.get("listen-port") == Some(&lp)) {
                return Err(format!("another WireGuard interface already listens on UDP {lp}"));
            }
            let first = r.run(&Cmd::new(&format!("{FILTER}/print")).proplist(&[".id", "chain"]).query("chain", "input"))?;
            let mut fw = vec![("chain", "input".to_string()), ("protocol", "udp".into()), ("dst-port", lp.clone()), ("action", "accept".into()), ("comment", TAG_IF.into())];
            if let Some(id) = first.iter().find(|x| x.get("chain").map(String::as_str) == Some("input")).and_then(|x| x.get(".id")) {
                fw.push(("place-before", id.clone()));
            }
            let ops = vec![Op::add(WG, vec![("name", IFACE.into()), ("listen-port", lp.clone()), ("comment", TAG_IF.into())]), Op::add(FILTER, fw)];
            let mut p = plan(format!("Site Magic step 1: WireGuard keys on this router (UDP {lp})"), Risk::High, ops, vec![rm(FILTER, TAG_IF), rm(WG, TAG_IF)]);
            p.warnings.push(format!("High risk: opens UDP {lp} on the input firewall. WireGuard answers only peers with a known key, and there are none until step 2."));
            p.warnings.push("The router generates the key pair itself: the private key never leaves it, tikontrol reads only the public key.".into());
            p.warnings.push("Part of a multi-router change: apply this on every site, then step 2 on every site, one site at a time.".into());
            Ok(p)
        }
        V::SiteMagic { addresses, peers, routes } => {
            if addresses.is_empty() || addresses.len() > MAX_PEERS || peers.len() != addresses.len() {
                return Err(format!("site-magic needs 1-{MAX_PEERS} transfer addresses and one peer per address"));
            }
            if routes.len() > 256 {
                return Err("at most 256 routes".into());
            }
            let addrs = addresses.iter().map(|a| cidr(a).and_then(|c| if c.ends_with("/30") { Ok(c) } else { Err("transfer addresses are /30".into()) })).collect::<Result<Vec<_>, _>>()?;
            let nets: Vec<String> = addrs.iter().filter_map(|a| network(a)).collect();
            let (own, disabled) = iface(r)?;
            let mut keys = vec![];
            let mut peer_ops = vec![];
            let mut allowed_all = vec![];
            for p in &peers {
                let key = wg_key(&p.public_key)?;
                if key == own || keys.contains(&key) {
                    return Err("each peer needs its own public key, not this router's".into());
                }
                keys.push(key.clone());
                if p.allowed.is_empty() || p.allowed.len() > 64 {
                    return Err("each peer allows 1-64 subnets".into());
                }
                let allowed = p.allowed.iter().map(|a| net(a, "allowed")).collect::<Result<Vec<_>, _>>()?;
                if !nets.contains(&allowed[0]) {
                    return Err("a peer's first allowed subnet is its transfer network".into());
                }
                allowed_all.extend(allowed.iter().cloned());
                let mut a = vec![("interface", IFACE.to_string()), ("public-key", key), ("allowed-address", allowed.join(","))];
                if !p.endpoint.is_empty() {
                    let host = ipv4(&p.endpoint).map(|a| a.to_string()).or_else(|_| dns_name(&p.endpoint)).map_err(|_| "endpoint must be an IPv4 address or a host name")?;
                    if p.endpoint_port == 0 {
                        return Err("endpoint_port: 1-65535".into());
                    }
                    a.extend([("endpoint-address", host), ("endpoint-port", p.endpoint_port.to_string()), ("persistent-keepalive", "25s".into())]);
                }
                a.push(("comment", TAG.into()));
                peer_ops.push(Op::add(PEERS, a));
            }
            let mut route_ops = vec![];
            for rt in &routes {
                let dst = net(&rt.dst, "route")?;
                let gw = ipv4(&rt.gateway)?.to_string();
                if !nets.iter().any(|n| overlaps(n, &format!("{gw}/32"))) || addrs.iter().any(|a| a.starts_with(&format!("{gw}/"))) {
                    return Err("a route's gateway is the other end of one of the transfer networks".into());
                }
                if !allowed_all.iter().any(|a| overlaps(a, &dst)) {
                    return Err(format!("route {dst} goes to no peer"));
                }
                route_ops.push(Op::add(ROUTE, vec![("dst-address", dst), ("gateway", gw), ("comment", TAG.into())]));
            }
            // the trust boundary: nothing routed or addressed into the tunnel may overlap this router's own networks
            let local: Vec<String> = r.run(&Cmd::new(&format!("{ADDR}/print")).proplist(&["address", "comment"]))?.into_iter()
                .filter(|x| x.get("comment").map(String::as_str) != Some(TAG))
                .filter_map(|x| x.get("address").and_then(|a| network(a))).collect();
            for n in nets.iter().chain(routes.iter().filter_map(|r| network(&r.dst)).collect::<Vec<_>>().iter()) {
                if let Some(l) = local.iter().find(|l| overlaps(l, n)) {
                    return Err(format!("{n} overlaps this router's own network {l}"));
                }
            }
            let (old, back) = current(r)?;
            let mut ops = clear();
            if disabled {
                ops.push(toggle(WG, false));
                ops.push(toggle(FILTER, false));
            }
            ops.extend(addrs.iter().map(|a| Op::add(ADDR, vec![("address", a.clone()), ("interface", IFACE.into()), ("comment", TAG.into())])));
            ops.extend(peer_ops);
            ops.extend(route_ops);
            let mut undo = clear();
            undo.extend(back);
            if disabled {
                undo.push(toggle(FILTER, true));
                undo.push(toggle(WG, true));
            }
            let names: Vec<&str> = peers.iter().map(|p| p.site.trim()).filter(|s| !s.is_empty()).collect();
            let to = if names.is_empty() { format!("{} sites", peers.len()) } else { names.join(", ").chars().take(80).collect() };
            let mut p = plan(format!("Site Magic step 2: tunnels to {to}"), Risk::High, ops, undo);
            p.warnings.push(format!("High risk: routes {} subnet(s) of other sites into the tunnel. A subnet that overlaps a network behind this router would become unreachable until the change reverts.", routes.len()));
            p.warnings.push("Multi-router change: this is one site. Keep it, then apply the next site; the tunnel to a site works once both ends are kept.".into());
            if old > 0 {
                p.warnings.push(format!("Replaces this router's current Site Magic setup ({old} rows); the undo restores it exactly."));
            }
            Ok(p)
        }
        V::RemoveSiteMagic {} => {
            iface(r)?;
            let (old, back) = current(r)?;
            let mut ops = clear();
            ops.extend([toggle(WG, true), toggle(FILTER, true)]);
            let mut undo = vec![toggle(FILTER, false), toggle(WG, false)];
            undo.extend(back);
            let mut p = plan("Remove Site Magic from this router".into(), Risk::Medium, ops, undo);
            p.warnings.push(format!("Removes {old} Site Magic row(s) and turns the tunnel interface off; the other sites lose their routes to this one. The key stays on the router, so the undo restores everything."));
            Ok(p)
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::apply::{compile_value, Risk};
    use crate::ros::queries::tests::{row, Fake};
    use serde_json::json;

    const KA: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const KB: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
    const KC: &str = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=";

    fn router(disabled: &str) -> Fake {
        let mut f = Fake::default();
        f.answers.insert("/interface/wireguard/print".into(), Ok(vec![row(&[("name", "tik-magic"), ("public-key", KA), ("disabled", disabled), ("comment", "tik:magic:if")])]));
        f.answers.insert("/ip/address/print".into(), Ok(vec![row(&[("address", "192.168.1.1/24"), ("interface", "bridge"), ("comment", "")]), row(&[("address", "10.255.252.9/30"), ("interface", "tik-magic"), ("comment", "tik:magic")])]));
        f.answers.insert("/interface/wireguard/peers/print".into(), Ok(vec![row(&[("interface", "tik-magic"), ("public-key", KC), ("allowed-address", "10.255.252.8/30,192.168.9.0/24"), ("endpoint-address", "c.example.net"), ("endpoint-port", "13233"), ("persistent-keepalive", "25s"), ("comment", "tik:magic")]), row(&[("interface", "wg1"), ("public-key", KB), ("comment", "")])]));
        f.answers.insert("/ip/route/print".into(), Ok(vec![row(&[("dst-address", "192.168.9.0/24"), ("gateway", "10.255.252.10"), ("distance", "1"), ("comment", "tik:magic")])]));
        f
    }

    fn intent() -> serde_json::Value {
        json!({ "kind": "site-magic", "addresses": ["10.255.252.1/30"], "peers": [{ "site": "Cabin", "public_key": KB, "endpoint": "b.example.net", "endpoint_port": 13233, "allowed": ["10.255.252.0/30", "192.168.2.0/24"] }], "routes": [{ "dst": "192.168.2.0/24", "gateway": "10.255.252.2" }] })
    }

    #[test]
    fn key_step_lets_the_router_make_its_key_and_undoes_by_tag() {
        let mut f = Fake::default();
        f.answers.insert("/ip/firewall/filter/print".into(), Ok(vec![row(&[(".id", "*5"), ("chain", "input")])]));
        let p = compile_value(&json!({ "kind": "site-magic-key", "listen_port": 13233 }), &mut f).unwrap();
        assert_eq!(p.risk, Risk::High);
        assert_eq!(p.cli(), [
            "/interface/wireguard/add name=tik-magic listen-port=13233 comment=tik:magic:if",
            "/ip/firewall/filter/add chain=input protocol=udp dst-port=13233 action=accept comment=tik:magic:if place-before=*5",
        ]);
        assert!(!p.cli().iter().any(|c| c.contains("private-key")), "no private key is ever sent");
        assert_eq!(p.undo_cli(), [r#"/ip/firewall/filter/remove [find comment="tik:magic:if"]"#, r#"/interface/wireguard/remove [find comment="tik:magic:if"]"#]);
        assert!(compile_value(&json!({ "kind": "site-magic-key", "listen_port": 13233 }), &mut router("false")).unwrap_err().contains("already exists"));
        assert!(compile_value(&json!({ "kind": "site-magic-key", "listen_port": 80 }), &mut Fake::default()).is_err());
    }

    #[test]
    fn tunnels_replace_the_old_rows_and_the_undo_restores_them_exactly() {
        let p = compile_value(&intent(), &mut router("false")).unwrap();
        assert_eq!(p.risk, Risk::High);
        assert_eq!(p.cli(), [
            r#"/ip/route/remove [find comment="tik:magic"]"#,
            r#"/interface/wireguard/peers/remove [find comment="tik:magic"]"#,
            r#"/ip/address/remove [find comment="tik:magic"]"#,
            "/ip/address/add address=10.255.252.1/30 interface=tik-magic comment=tik:magic",
            "/interface/wireguard/peers/add interface=tik-magic public-key=\"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\" allowed-address=10.255.252.0/30,192.168.2.0/24 endpoint-address=b.example.net endpoint-port=13233 persistent-keepalive=25s comment=tik:magic",
            "/ip/route/add dst-address=192.168.2.0/24 gateway=10.255.252.2 comment=tik:magic",
        ]);
        assert_eq!(p.undo_cli()[3..], [
            "/ip/address/add address=10.255.252.9/30 interface=tik-magic comment=tik:magic",
            "/interface/wireguard/peers/add interface=tik-magic public-key=\"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=\" allowed-address=10.255.252.8/30,192.168.9.0/24 endpoint-address=c.example.net endpoint-port=13233 persistent-keepalive=25s comment=tik:magic",
            "/ip/route/add dst-address=192.168.9.0/24 gateway=10.255.252.10 distance=1 comment=tik:magic",
        ], "only our rows come back, never wg1's peer");
        assert!(p.title.contains("Cabin"));
        // a disabled interface (after remove-site-magic) is turned back on, and off again by the undo
        let q = compile_value(&intent(), &mut router("true")).unwrap();
        assert!(q.cli().contains(&r#"/interface/wireguard/set [find comment="tik:magic:if"] disabled=no"#.to_string()));
        assert_eq!(q.undo_cli().last().unwrap(), r#"/interface/wireguard/set [find comment="tik:magic:if"] disabled=yes"#);
    }

    #[test]
    fn tunnels_are_checked_at_the_trust_boundary() {
        let bad = |f: &dyn Fn(&mut serde_json::Value)| {
            let mut v = intent();
            f(&mut v);
            compile_value(&v, &mut router("false")).unwrap_err()
        };
        assert!(bad(&|v| v["peers"][0]["public_key"] = json!(KA)).contains("not this router's"));
        assert!(bad(&|v| v["peers"][0]["allowed"] = json!(["0.0.0.0/0"])).contains("0.0.0.0/0"));
        assert!(bad(&|v| v["peers"][0]["allowed"] = json!(["192.168.2.0/24"])).contains("transfer network"));
        assert!(bad(&|v| v["routes"][0]["dst"] = json!("192.168.1.0/24")).contains("goes to no peer"));
        assert!(bad(&|v| { v["peers"][0]["allowed"] = json!(["10.255.252.0/30", "192.168.1.0/25"]); v["routes"][0]["dst"] = json!("192.168.1.0/25") }).contains("overlaps this router's own network 192.168.1.0/24"));
        assert!(bad(&|v| v["routes"][0]["gateway"] = json!("10.255.252.1")).contains("other end"));
        assert!(bad(&|v| v["routes"][0]["gateway"] = json!("10.9.9.9")).contains("other end"));
        assert!(bad(&|v| v["addresses"] = json!(["10.255.252.1/24"])).contains("/30"));
        assert!(bad(&|v| v["peers"][0]["endpoint"] = json!("b.example.net; /system/reboot")).contains("endpoint"));
        assert!(bad(&|v| v["peers"][0]["endpoint_port"] = json!(0)).contains("endpoint_port"));
        assert!(bad(&|v| v["extra"] = json!(1)).contains("unknown field"));
        assert!(compile_value(&intent(), &mut Fake::default()).unwrap_err().contains("step 1"));
    }

    #[test]
    fn removing_disables_the_interface_and_the_undo_restores_everything() {
        let p = compile_value(&json!({ "kind": "remove-site-magic" }), &mut router("false")).unwrap();
        assert_eq!(p.cli()[3..], [r#"/interface/wireguard/set [find comment="tik:magic:if"] disabled=yes"#, r#"/ip/firewall/filter/set [find comment="tik:magic:if"] disabled=yes"#]);
        assert_eq!(p.undo_cli().len(), 5);
        assert!(p.undo_cli()[2].starts_with("/ip/address/add address=10.255.252.9/30"));
        assert!(p.revertible);
    }
}
