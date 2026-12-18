//! Site Magic intents (planner: sitemagic.rs). Each runs on one site through that site's own Safe apply, so a
//! mesh of N sites is N separate changes, each with its own revert job and exact undo.
//!
//! - `site-magic-key { listen_port }`: the `tik-magic` WireGuard interface (the router generates its key pair, the
//!   private key never leaves it) and a UDP accept on input for its port, both tagged `tik:magic:if`.
//! - `site-magic { addresses, peers, routes }`: replaces this router's Site Magic transfer addresses, peers and
//!   routes (tagged `tik:magic`). The undo removes the new rows and re-adds the old ones as read from the router.
//! - `remove-site-magic {}`: removes those rows and disables the interface and its firewall rule (the key stays,
//!   so the undo restores everything exactly, the previous on/off state included).
//!
//! Every subnet in an intent must be private (RFC 1918); a route must sit inside the subnets its peer may send from;
//! peers' subnets never overlap; and nothing may overlap what the router already addresses, routes or pools.
//! Devices routed through a tikontrol VPN client (its own routing table, kill switch or not) don't use the main
//! table, so they don't reach the other sites.

use crate::apply::{cidr, dns_name, ipv4, plan, wg_key, Op, Plan, Risk};
use crate::ros::cmd::Cmd;
use crate::ros::conn::{Router, Row};
use crate::sitemagic::{contains, foreign_route, overlaps, private_net, public, spans_overlap, IFACE};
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

/// A subnet a peer may send from or a route may point at: private (RFC 1918), never wider than /8, as its network.
fn net(c: &str, what: &str) -> Result<String, String> {
    let c = cidr(c)?;
    let n = network(&c).unwrap_or(c);
    if !private_net(&n) {
        return Err(format!("{what}: {n} is not a private network (10/8, 172.16/12, 192.168/16); Site Magic routes only the sites' own subnets"));
    }
    Ok(n)
}

/// Rows of a menu carrying exactly this comment (the test router doesn't filter queries, RouterOS does).
fn tagged(r: &mut dyn Router, path: &str, props: &[&str], tag: &str) -> Result<Vec<Row>, String> {
    let mut p = props.to_vec();
    p.push("comment");
    Ok(r.run(&Cmd::new(&format!("{path}/print")).proplist(&p).query("comment", tag))?.into_iter().filter(|x| x.get("comment").map(String::as_str) == Some(tag)).collect())
}

fn is_yes(v: Option<&String>) -> bool {
    v.is_some_and(|d| d == "true" || d == "yes")
}

/// Re-adds a row as it was read: the non-empty fields named, in that order (`disabled` as yes/no).
fn readd(path: &'static str, row: &Row, keys: &[&'static str]) -> Op {
    Op::add(path, keys.iter().filter_map(|k| row.get(*k).filter(|v| !v.is_empty()).map(|v| (*k, if *k == "disabled" { crate::apply::yn(is_yes(Some(v))) } else { v.clone() }))).collect())
}

const ADDR_KEYS: [&str; 4] = ["address", "interface", "disabled", "comment"];
const PEER_KEYS: [&str; 8] = ["interface", "public-key", "allowed-address", "endpoint-address", "endpoint-port", "persistent-keepalive", "disabled", "comment"];
const ROUTE_KEYS: [&str; 5] = ["dst-address", "gateway", "distance", "disabled", "comment"];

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

/// The `tik-magic` interface and its input rule: (public key, interface disabled, rule disabled), or an error when
/// step 1 hasn't been applied here.
fn iface(r: &mut dyn Router) -> Result<(String, bool, bool), String> {
    let rows = tagged(r, WG, &["name", "public-key", "disabled"], TAG_IF)?;
    let w = rows.into_iter().find(|x| x.get("name").map(String::as_str) == Some(IFACE)).ok_or("this router has no Site Magic interface yet: apply step 1 (keys) here first")?;
    let fw = tagged(r, FILTER, &["disabled"], TAG_IF)?;
    Ok((w.get("public-key").cloned().unwrap_or_default(), is_yes(w.get("disabled")), fw.iter().any(|x| is_yes(x.get("disabled")))))
}

/// Where the UDP accept goes: before the first input drop or reject that is the chain's own policy, so after
/// accept-established, drop-invalid and tikontrol's own guard and blocklist drops (tagged `tik:`), but before the
/// final "drop everything not from LAN". None: append (no drop rule at all).
fn input_anchor(r: &mut dyn Router) -> Result<Option<String>, String> {
    let rows = r.run(&Cmd::new(&format!("{FILTER}/print")).proplist(&[".id", "chain", "action", "connection-state", "comment"]).query("chain", "input"))?;
    Ok(rows.into_iter().filter(|x| x.get("chain").map(String::as_str) == Some("input")).find(|x| {
        let drop = matches!(x.get("action").map(String::as_str), Some("drop" | "reject"));
        let invalid = x.get("connection-state").is_some_and(|c| c.split(',').any(|s| s.trim() == "invalid"));
        let ours = x.get("comment").is_some_and(|c| c.starts_with("tik:"));
        drop && !invalid && !ours
    }).and_then(|x| x.get(".id").cloned()))
}

/// What this router already addresses, routes or hands out (besides Site Magic itself), as CIDRs and `a-b` ranges.
fn in_use(r: &mut dyn Router) -> Result<Vec<String>, String> {
    let mut v: Vec<String> = r.run(&Cmd::new(&format!("{ADDR}/print")).proplist(&["address", "comment"]))?.into_iter()
        .filter(|x| x.get("comment").map(String::as_str) != Some(TAG))
        .filter_map(|x| x.get("address").and_then(|a| network(a))).collect();
    v.extend(r.run(&Cmd::new(&format!("{ROUTE}/print")).proplist(&["dst-address", "gateway", "comment"]))?.into_iter().filter_map(|x| {
        let get = |k: &str| x.get(k).cloned().unwrap_or_default();
        let d = get("dst-address");
        foreign_route(&d, &get("gateway"), &get("comment")).then_some(d)
    }));
    v.extend(r.run(&Cmd::new("/ip/pool/print").proplist(&["ranges"]))?.into_iter().filter_map(|x| x.get("ranges").cloned()).flat_map(|s| s.split(',').map(str::to_string).collect::<Vec<_>>()));
    Ok(v)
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
            let mut fw = vec![("chain", "input".to_string()), ("protocol", "udp".into()), ("dst-port", lp.clone()), ("action", "accept".into()), ("comment", TAG_IF.into())];
            if let Some(id) = input_anchor(r)? {
                fw.push(("place-before", id));
            }
            let ops = vec![Op::add(WG, vec![("name", IFACE.into()), ("listen-port", lp.clone()), ("comment", TAG_IF.into())]), Op::add(FILTER, fw)];
            let mut p = plan(format!("Site Magic step 1: WireGuard keys on this router (UDP {lp})"), Risk::High, ops, vec![rm(FILTER, TAG_IF), rm(WG, TAG_IF)]);
            p.warnings.push(format!("High risk: opens UDP {lp} on the input firewall, after the drop of invalid packets and tikontrol's own blocks, before the final drop. WireGuard answers only peers with a known key, and there are none until step 2."));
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
            if nets.iter().any(|n| !private_net(n)) {
                return Err("transfer addresses: a private network (10/8, 172.16/12, 192.168/16)".into());
            }
            let (own, if_off, fw_off) = iface(r)?;
            let mut keys = vec![];
            let mut peer_ops = vec![];
            // each peer's allowed subnets: a packet from one subnet must belong to exactly one peer
            let mut allowed_of: Vec<Vec<String>> = vec![];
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
                if let Some((x, y)) = allowed_of.iter().flatten().find_map(|x| allowed.iter().find(|y| overlaps(x, y)).map(|y| (x, y))) {
                    return Err(format!("allowed {y} overlaps {x} of another peer"));
                }
                if let Some(i) = (1..allowed.len()).find(|i| allowed[..*i].iter().any(|x| overlaps(x, &allowed[*i]))) {
                    return Err(format!("allowed {} is listed twice", allowed[i]));
                }
                let mut a = vec![("interface", IFACE.to_string()), ("public-key", key), ("allowed-address", allowed.join(","))];
                if !p.endpoint.is_empty() {
                    let host = match ipv4(&p.endpoint) {
                        Ok(ip) if public(ip) => ip.to_string(),
                        Ok(_) => return Err("endpoint: a public address (not private, loopback, reserved or documentation) or a host name".into()),
                        Err(_) => dns_name(&p.endpoint).map_err(|_| "endpoint must be an IPv4 address or a host name")?,
                    };
                    if p.endpoint_port == 0 {
                        return Err("endpoint_port: 1-65535".into());
                    }
                    a.extend([("endpoint-address", host), ("endpoint-port", p.endpoint_port.to_string()), ("persistent-keepalive", "25s".into())]);
                }
                a.push(("comment", TAG.into()));
                peer_ops.push(Op::add(PEERS, a));
                allowed_of.push(allowed);
            }
            let mut route_ops = vec![];
            let mut dsts = vec![];
            for rt in &routes {
                let dst = net(&rt.dst, "route")?;
                let gw = ipv4(&rt.gateway)?.to_string();
                // the gateway names the peer: the other end of that peer's transfer /30
                let peer = allowed_of.iter().position(|a| overlaps(&a[0], &format!("{gw}/32")));
                let Some(peer) = peer.filter(|_| !addrs.iter().any(|a| a.starts_with(&format!("{gw}/")))) else {
                    return Err("a route's gateway is the other end of one of the transfer networks".into());
                };
                if !allowed_of[peer][1..].iter().any(|a| contains(a, &dst)) {
                    return Err(format!("route {dst} is not inside the subnets its peer may send from"));
                }
                if dsts.iter().any(|d: &String| overlaps(d, &dst)) {
                    return Err(format!("route {dst} is listed twice"));
                }
                dsts.push(dst.clone());
                route_ops.push(Op::add(ROUTE, vec![("dst-address", dst), ("gateway", gw), ("comment", TAG.into())]));
            }
            // the trust boundary: nothing routed or addressed into the tunnel may overlap what this router already
            // addresses, routes (another VPN, a static route) or hands out (DHCP pools)
            let used = in_use(r)?;
            for n in nets.iter().chain(&dsts) {
                if let Some(l) = used.iter().find(|l| spans_overlap(l, n)) {
                    return Err(format!("{n} overlaps {l}, which this router already uses"));
                }
            }
            let (old, back) = current(r)?;
            let mut ops = clear();
            if if_off {
                ops.push(toggle(WG, false));
            }
            if fw_off {
                ops.push(toggle(FILTER, false));
            }
            ops.extend(addrs.iter().map(|a| Op::add(ADDR, vec![("address", a.clone()), ("interface", IFACE.into()), ("comment", TAG.into())])));
            ops.extend(peer_ops);
            ops.extend(route_ops);
            let mut undo = clear();
            undo.extend(back);
            if fw_off {
                undo.push(toggle(FILTER, true));
            }
            if if_off {
                undo.push(toggle(WG, true));
            }
            let names: Vec<&str> = peers.iter().map(|p| p.site.trim()).filter(|s| !s.is_empty()).collect();
            let to = if names.is_empty() { format!("{} sites", peers.len()) } else { names.join(", ").chars().take(80).collect() };
            let mut p = plan(format!("Site Magic step 2: tunnels to {to}"), Risk::High, ops, undo);
            p.warnings.push(format!("High risk: routes {} subnet(s) of other sites into the tunnel. A subnet that overlaps a network behind this router would become unreachable until the change reverts.", routes.len()));
            p.warnings.push("Multi-router change: this is one site. Keep it, then apply the next site; the tunnel to a site works once both ends are kept.".into());
            p.warnings.push("Devices this router sends through a VPN client (a tikontrol VPN client's routing table, with or without its kill switch) don't reach the other sites: that table has no Site Magic routes.".into());
            if old > 0 {
                p.warnings.push(format!("Replaces this router's current Site Magic setup ({old} rows); the undo restores it exactly."));
            }
            Ok(p)
        }
        V::RemoveSiteMagic {} => {
            let (_, if_off, fw_off) = iface(r)?;
            let (old, back) = current(r)?;
            let mut ops = clear();
            ops.extend([toggle(WG, true), toggle(FILTER, true)]);
            // the undo puts back the interface's and the rule's state as they were, not just "on"
            let mut undo = vec![toggle(FILTER, fw_off), toggle(WG, if_off)];
            undo.extend(back);
            let mut p = plan("Remove Site Magic from this router".into(), Risk::High, ops, undo);
            p.warnings.push(format!("High risk: removes {old} Site Magic row(s) and turns the tunnel interface off; the other sites lose their routes to this one. The key stays on the router, so the undo restores everything."));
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

    // made-up router: a LAN, an old Site Magic link to another site, a pool, the default route
    fn router(disabled: &str) -> Fake {
        let mut f = Fake::default();
        f.answers.insert("/interface/wireguard/print".into(), Ok(vec![row(&[("name", "tik-magic"), ("public-key", KA), ("disabled", disabled), ("comment", "tik:magic:if")])]));
        f.answers.insert("/ip/firewall/filter/print".into(), Ok(vec![row(&[(".id", "*9"), ("chain", "input"), ("action", "accept"), ("disabled", "false"), ("comment", "tik:magic:if")])]));
        f.answers.insert("/ip/address/print".into(), Ok(vec![row(&[("address", "192.168.1.1/24"), ("interface", "bridge"), ("comment", "")]), row(&[("address", "10.255.252.9/30"), ("interface", "tik-magic"), ("comment", "tik:magic")])]));
        f.answers.insert("/interface/wireguard/peers/print".into(), Ok(vec![row(&[("interface", "tik-magic"), ("public-key", KC), ("allowed-address", "10.255.252.8/30,192.168.9.0/24"), ("endpoint-address", "c.example.net"), ("endpoint-port", "13233"), ("persistent-keepalive", "25s"), ("disabled", "false"), ("comment", "tik:magic")]), row(&[("interface", "wg1"), ("public-key", KB), ("comment", "")])]));
        f.answers.insert("/ip/route/print".into(), Ok(vec![
            row(&[("dst-address", "192.168.9.0/24"), ("gateway", "10.255.252.10"), ("distance", "1"), ("disabled", "true"), ("comment", "tik:magic")]),
            row(&[("dst-address", "0.0.0.0/0"), ("gateway", "198.51.100.1"), ("comment", "")]),
            row(&[("dst-address", "10.255.252.8/30"), ("gateway", "tik-magic"), ("comment", "")]),
        ]));
        f.answers.insert("/ip/pool/print".into(), Ok(vec![row(&[("ranges", "192.168.1.100-192.168.1.200")])]));
        f
    }

    fn intent() -> serde_json::Value {
        json!({ "kind": "site-magic", "addresses": ["10.255.252.1/30"], "peers": [{ "site": "Cabin", "public_key": KB, "endpoint": "b.example.net", "endpoint_port": 13233, "allowed": ["10.255.252.0/30", "192.168.2.0/24"] }], "routes": [{ "dst": "192.168.2.0/24", "gateway": "10.255.252.2" }] })
    }

    #[test]
    fn key_step_lets_the_router_make_its_key_and_undoes_by_tag() {
        let mut f = Fake::default();
        // defconf-like input chain with a tikontrol block: the accept goes before the final drop only
        f.answers.insert("/ip/firewall/filter/print".into(), Ok(vec![
            row(&[(".id", "*1"), ("chain", "input"), ("action", "accept"), ("connection-state", "established,related,untracked")]),
            row(&[(".id", "*2"), ("chain", "input"), ("action", "drop"), ("connection-state", "invalid")]),
            row(&[(".id", "*3"), ("chain", "input"), ("action", "drop"), ("comment", "tik:block:x")]),
            row(&[(".id", "*4"), ("chain", "forward"), ("action", "drop")]),
            row(&[(".id", "*5"), ("chain", "input"), ("action", "accept"), ("comment", "defconf: accept ICMP")]),
            row(&[(".id", "*6"), ("chain", "input"), ("action", "drop"), ("comment", "defconf: drop all not coming from LAN")]),
        ]));
        let p = compile_value(&json!({ "kind": "site-magic-key", "listen_port": 13233 }), &mut f).unwrap();
        assert_eq!(p.risk, Risk::High);
        assert_eq!(p.cli(), [
            "/interface/wireguard/add name=tik-magic listen-port=13233 comment=tik:magic:if",
            "/ip/firewall/filter/add chain=input protocol=udp dst-port=13233 action=accept comment=tik:magic:if place-before=*6",
        ]);
        assert!(!p.cli().iter().any(|c| c.contains("private-key")), "no private key is ever sent");
        assert_eq!(p.undo_cli(), [r#"/ip/firewall/filter/remove [find comment="tik:magic:if"]"#, r#"/interface/wireguard/remove [find comment="tik:magic:if"]"#]);
        // no drop rule at all: appended
        assert!(compile_value(&json!({ "kind": "site-magic-key", "listen_port": 13233 }), &mut Fake::default()).unwrap().cli()[1].ends_with("comment=tik:magic:if"));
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
            "/interface/wireguard/peers/add interface=tik-magic public-key=\"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=\" allowed-address=10.255.252.8/30,192.168.9.0/24 endpoint-address=c.example.net endpoint-port=13233 persistent-keepalive=25s disabled=no comment=tik:magic",
            "/ip/route/add dst-address=192.168.9.0/24 gateway=10.255.252.10 distance=1 disabled=yes comment=tik:magic",
        ], "only our rows come back, as they were (a disabled route stays disabled), never wg1's peer");
        assert!(p.title.contains("Cabin"));
        assert!(p.warnings.iter().any(|w| w.contains("VPN client")));
        // a disabled interface (after remove-site-magic) is turned back on, and off again by the undo
        let q = compile_value(&intent(), &mut router("true")).unwrap();
        assert!(q.cli().contains(&r#"/interface/wireguard/set [find comment="tik:magic:if"] disabled=no"#.to_string()));
        assert!(!q.cli().iter().any(|c| c.starts_with("/ip/firewall/filter/set")), "the rule was on");
        assert_eq!(q.undo_cli().last().unwrap(), r#"/interface/wireguard/set [find comment="tik:magic:if"] disabled=yes"#);
    }

    fn bad(f: &dyn Fn(&mut serde_json::Value)) -> String {
        let mut v = intent();
        f(&mut v);
        compile_value(&v, &mut router("false")).unwrap_err()
    }

    #[test]
    fn tunnels_are_checked_at_the_trust_boundary() {
        assert!(bad(&|v| v["peers"][0]["public_key"] = json!(KA)).contains("not this router's"));
        assert!(bad(&|v| v["peers"][0]["allowed"] = json!(["0.0.0.0/0"])).contains("not a private network"));
        assert!(bad(&|v| v["peers"][0]["allowed"] = json!(["192.168.2.0/24"])).contains("transfer network"));
        assert!(bad(&|v| v["routes"][0]["gateway"] = json!("10.255.252.1")).contains("other end"));
        assert!(bad(&|v| v["routes"][0]["gateway"] = json!("10.9.9.9")).contains("other end"));
        assert!(bad(&|v| v["addresses"] = json!(["10.255.252.1/24"])).contains("/30"));
        assert!(bad(&|v| v["addresses"] = json!(["100.64.0.1/30"])).contains("private"));
        assert!(bad(&|v| v["peers"][0]["endpoint"] = json!("b.example.net; /system/reboot")).contains("endpoint"));
        assert!(bad(&|v| v["peers"][0]["endpoint_port"] = json!(0)).contains("endpoint_port"));
        assert!(bad(&|v| v["extra"] = json!(1)).contains("unknown field"));
        assert!(compile_value(&intent(), &mut Fake::default()).unwrap_err().contains("step 1"));
    }

    #[test]
    fn public_values_are_refused() {
        // a peer that may send from, or a route towards, public space would carry internet traffic
        assert!(bad(&|v| { v["peers"][0]["allowed"] = json!(["10.255.252.0/30", "8.8.8.0/24"]); v["routes"][0]["dst"] = json!("8.8.8.0/24") }).contains("8.8.8.0/24 is not a private network"));
        assert!(bad(&|v| v["routes"][0]["dst"] = json!("203.0.113.0/24")).contains("not a private network"));
        assert!(bad(&|v| v["peers"][0]["allowed"] = json!(["10.255.252.0/30", "10.0.0.0/7"])).contains("not a private network"));
        // endpoints that can't be another site on the internet
        for ep in ["192.168.5.5", "203.0.113.7", "127.0.0.1", "240.1.2.3"] {
            assert!(bad(&|v| v["peers"][0]["endpoint"] = json!(ep)).contains("public address"), "{ep}");
        }
        let mut v = intent();
        v["peers"][0]["endpoint"] = json!("9.9.9.9");
        assert!(compile_value(&v, &mut router("false")).is_ok(), "a public address is fine");
    }

    #[test]
    fn routes_stay_inside_their_peer_and_nothing_is_listed_twice() {
        assert!(bad(&|v| v["routes"][0]["dst"] = json!("192.168.3.0/24")).contains("not inside the subnets its peer may send from"));
        assert!(bad(&|v| { v["peers"][0]["allowed"] = json!(["10.255.252.0/30", "192.168.2.0/25"]) }).contains("not inside"), "overlapping is not enough");
        assert!(bad(&|v| v["peers"][0]["allowed"] = json!(["10.255.252.0/30", "192.168.2.0/24", "192.168.2.0/25"])).contains("listed twice"));
        assert!(bad(&|v| v["routes"] = json!([{ "dst": "192.168.2.0/24", "gateway": "10.255.252.2" }, { "dst": "192.168.2.0/25", "gateway": "10.255.252.2" }])).contains("listed twice"));
        let two = |v: &mut serde_json::Value| {
            v["addresses"] = json!(["10.255.252.1/30", "10.255.252.5/30"]);
            v["peers"] = json!([v["peers"][0].clone(), { "public_key": KC, "allowed": ["10.255.252.4/30", "192.168.2.128/25"] }]);
        };
        assert!(bad(&two).contains("overlaps 192.168.2.0/24 of another peer"));
    }

    #[test]
    fn nothing_overlaps_what_the_router_already_uses() {
        assert!(bad(&|v| { v["peers"][0]["allowed"] = json!(["10.255.252.0/30", "192.168.1.0/25"]); v["routes"][0]["dst"] = json!("192.168.1.0/25") }).contains("overlaps 192.168.1.0/24, which this router already uses"));
        let mut f = router("false");
        f.answers.insert("/ip/route/print".into(), Ok(vec![row(&[("dst-address", "192.168.2.0/24"), ("gateway", "wg1"), ("comment", "tik:s2s:old")])]));
        assert!(compile_value(&intent(), &mut f).unwrap_err().contains("overlaps 192.168.2.0/24, which this router already uses"), "another VPN's route");
        let mut f = router("false");
        f.answers.insert("/ip/pool/print".into(), Ok(vec![row(&[("ranges", "192.168.0.10-192.168.0.20,192.168.2.50-192.168.2.60")])]));
        assert!(compile_value(&intent(), &mut f).unwrap_err().contains("192.168.2.50-192.168.2.60"), "a DHCP pool");
        let mut f = router("false");
        f.answers.insert("/ip/address/print".into(), Ok(vec![row(&[("address", "10.255.252.2/24"), ("interface", "ether1"), ("comment", "")])]));
        assert!(compile_value(&intent(), &mut f).unwrap_err().contains("10.255.252.0/30 overlaps 10.255.252.0/24"), "the transfer net on the WAN");
    }

    #[test]
    fn removing_disables_the_interface_and_the_undo_restores_everything() {
        let p = compile_value(&json!({ "kind": "remove-site-magic" }), &mut router("false")).unwrap();
        assert_eq!(p.risk, Risk::High);
        assert_eq!(p.cli()[3..], [r#"/interface/wireguard/set [find comment="tik:magic:if"] disabled=yes"#, r#"/ip/firewall/filter/set [find comment="tik:magic:if"] disabled=yes"#]);
        assert_eq!(p.undo_cli()[..2], [r#"/ip/firewall/filter/set [find comment="tik:magic:if"] disabled=no"#, r#"/interface/wireguard/set [find comment="tik:magic:if"] disabled=no"#]);
        assert_eq!(p.undo_cli().len(), 5);
        assert!(p.undo_cli()[2].starts_with("/ip/address/add address=10.255.252.9/30"));
        assert!(p.revertible);
        // already off: the undo leaves it off
        let q = compile_value(&json!({ "kind": "remove-site-magic" }), &mut router("true")).unwrap();
        assert_eq!(q.undo_cli()[1], r#"/interface/wireguard/set [find comment="tik:magic:if"] disabled=yes"#);
    }
}
