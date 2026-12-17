//! Custom NAT rules (docs/FEATURES.md "Routing"): source NAT per network, 1:1 NAT and hairpin NAT (NAT
//! loopback) for tikontrol's own port forwards. Everything created is tagged and goes before the first rule of
//! its chain, so the default masquerade or a dst-nat that comes later can't shadow it:
//!
//! - `source-nat`: `tik:snat:<src>` masquerade (or src-nat to one of the router's addresses) out of an interface list;
//! - `one-to-one-nat`: a netmap pair, `tik:nat1:<external>:in` (dstnat) and `tik:nat1:<external>:out` (srcnat);
//! - `hairpin-nat`: for port forward `tik:pf:<proto>:<port>`, `tik:hairpin:<proto>:<port>:in` (LAN to the router's
//!   own address → the device) and `:out` (masquerade within the device's subnet, so replies come back through us).
//!
//! `remove-nat` takes any of those comments (a pair is removed together) and puts every rule back where it was.
//! The NAT table is read once with an explicit proplist and filtered here, never by joining strings into commands.

use super::networks::{ifname, print};
use crate::apply::{cidr, ipv4, plan, Op, Plan, Risk, PLACE_BEFORE_TAG};
use crate::intents::vpn::network;
use crate::ros::conn::{Router, Row};
use serde::Deserialize;
use serde_json::Value;
use std::net::Ipv4Addr;

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum N {
    /// `to_address` empty: masquerade (the address of the outgoing interface).
    #[serde(rename = "source-nat")]
    Source {
        src: String,
        #[serde(default = "wan")]
        out_list: String,
        #[serde(default)]
        to_address: String,
    },
    #[serde(rename = "one-to-one-nat")]
    OneToOne {
        external: String,
        internal: String,
        #[serde(default = "wan")]
        out_list: String,
    },
    #[serde(rename = "hairpin-nat")]
    Hairpin { protocol: String, port: u16 },
    #[serde(rename = "remove-nat")]
    Remove { comment: String },
}

fn wan() -> String {
    "WAN".into()
}

const KINDS: &[&str] = &["source-nat", "one-to-one-nat", "hairpin-nat", "remove-nat"];
pub(crate) const NAT: &str = "/ip/firewall/nat";
/// What an inverse restores (plus `comment`): every matcher a tik rule could carry, also ones changed by hand in
/// RouterOS, so a removed rule comes back exactly. `disabled` and `log` are written back as yes/no.
const FIELDS: &[&str] = &[
    "chain", "action", "protocol", "src-address", "dst-address", "src-address-list", "dst-address-list", "src-address-type", "dst-address-type", "src-port", "dst-port", "in-interface", "in-interface-list",
    "out-interface", "out-interface-list", "ipsec-policy", "connection-mark", "routing-mark", "packet-mark", "to-addresses", "to-ports", "log", "log-prefix", "disabled",
];
const FLAGS: &[&str] = &["disabled", "log"];
/// Ports the router itself answers on the LAN, whatever is configured: DNS, DHCP, NTP.
const ROUTER_PORTS: &[(&str, u16, &str)] = &[("udp", 53, "DNS"), ("tcp", 53, "DNS"), ("udp", 67, "DHCP"), ("udp", 123, "NTP")];

pub fn compile(v: &Value, r: &mut dyn Router) -> Option<Result<Plan, String>> {
    let kind = v.get("kind")?.as_str()?;
    if !KINDS.contains(&kind) {
        return None;
    }
    Some(serde_json::from_value::<N>(v.clone()).map_err(|e| format!("invalid {kind} intent: {e}")).and_then(|x| build(x, r)))
}

fn get<'a>(x: &'a Row, k: &str) -> &'a str {
    x.get(k).map(String::as_str).unwrap_or("")
}

/// The whole NAT table, in order, with only the fields we use.
fn table(r: &mut dyn Router) -> Result<Vec<Row>, String> {
    let mut props = vec![".id", "comment"];
    props.extend_from_slice(FIELDS);
    print(r, NAT, &props, None)
}

/// `place-before` the first rule of `chain`, so ours is matched before it.
fn first_of(rows: &[Row], chain: &str) -> Option<(&'static str, String)> {
    rows.iter().find(|x| get(x, "chain") == chain).and_then(|x| x.get(".id")).map(|id| ("place-before", id.clone()))
}

/// Where a new srcnat rule goes: after the leading `accept` rules (an IPsec bypass must stay first) and, unless it
/// is one itself, after the 1:1 NAT rules (a device with its own public address keeps it); before everything else.
fn srcnat_slot(rows: &[Row], after_nat1: bool) -> Option<(&'static str, String)> {
    rows.iter()
        .filter(|x| get(x, "chain") == "srcnat")
        .find(|x| !(get(x, "action") == "accept" || (after_nat1 && get(x, "comment").starts_with("tik:nat1:"))))
        .and_then(|x| x.get(".id"))
        .map(|id| ("place-before", id.clone()))
}

/// An address or network as RouterOS may print it ("192.0.2.9" or "10.0.30.7/24") → "a.b.c.d/n" network form.
fn norm(s: &str) -> String {
    cidr(s).map(|c| network(&c)).unwrap_or_else(|_| s.to_string())
}

/// Not reachable from the internet: private, CGNAT, loopback, link-local, multicast, broadcast, "this network".
fn not_public(a: Ipv4Addr) -> bool {
    let cgnat = (u32::from(a) & 0xffc0_0000) == 0x6440_0000;
    a.is_private() || cgnat || a.is_loopback() || a.is_link_local() || a.is_multicast() || a.is_broadcast() || a.octets()[0] == 0 || a.octets()[0] >= 240
}

fn add(mut args: Vec<(&'static str, String)>, before: Option<(&'static str, String)>, c: &str) -> Op {
    args.extend(before);
    args.push(("comment", c.to_string()));
    Op::add(NAT, args)
}

fn rm(c: &str) -> Op {
    Op::on(NAT, "remove", "comment", c, vec![])
}

fn refuse_existing(rows: &[Row], c: &str) -> Result<(), String> {
    if rows.iter().any(|x| get(x, "comment") == c) {
        return Err(format!("tikontrol already has this NAT rule ({c}): remove it first"));
    }
    Ok(())
}

fn list_exists(r: &mut dyn Router, name: &str) -> Result<(), String> {
    let lists = print(r, "/interface/list", &["name"], Some(("name", name)))?;
    if lists.iter().any(|x| get(x, "name") == name) {
        Ok(())
    } else {
        Err(format!("no interface list {name}"))
    }
}

/// The router's own IPv4 addresses (with their prefix and interface).
fn router_addresses(r: &mut dyn Router) -> Result<Vec<(Ipv4Addr, u32, String)>, String> {
    Ok(print(r, "/ip/address", &["address", "interface", "disabled"], None)?
        .iter()
        .filter(|x| get(x, "disabled") != "true")
        .filter_map(|x| {
            let (a, n) = get(x, "address").split_once('/')?;
            Some((a.parse().ok()?, n.parse().ok()?, get(x, "interface").to_string()))
        })
        .collect())
}

/// Ports (protocol, port, what) the router answers on, which a NAT loopback on its own addresses would take over.
/// Menus a router doesn't have (no package, older RouterOS) read as nothing.
fn router_ports(r: &mut dyn Router) -> Result<Vec<(String, u16, String)>, String> {
    let mut out: Vec<(String, u16, String)> = ROUTER_PORTS.iter().map(|(p, n, w)| (p.to_string(), *n, w.to_string())).collect();
    let on = |x: &Row| get(x, "disabled") != "true" && get(x, "enabled") != "false" && get(x, "enabled") != "no";
    let num = |x: &Row, k: &str| get(x, k).parse::<u16>().ok();
    let mut opt = |path: &str, props: &[&str]| print(r, path, props, None).unwrap_or_default();
    for x in opt("/ip/service", &["name", "port", "disabled"]).iter().filter(|x| on(x)) {
        out.extend(num(x, "port").map(|n| ("tcp".into(), n, format!("{} service", get(x, "name")))));
    }
    for x in opt("/interface/wireguard", &["name", "listen-port", "disabled"]).iter().filter(|x| on(x)) {
        out.extend(num(x, "listen-port").map(|n| ("udp".into(), n, format!("WireGuard {}", get(x, "name")))));
    }
    for (path, what) in [("/ip/proxy", "web proxy"), ("/ip/socks", "SOCKS proxy"), ("/interface/sstp-server/server", "SSTP server")] {
        for x in opt(path, &["enabled", "port"]).iter().filter(|x| get(x, "enabled") == "true" || get(x, "enabled") == "yes") {
            out.extend(num(x, "port").map(|n| ("tcp".into(), n, what.into())));
        }
    }
    for x in opt("/interface/ovpn-server/server", &["name", "enabled", "disabled", "port", "protocol"]).iter().filter(|x| matches!(get(x, "enabled"), "true" | "yes") || (get(x, "enabled").is_empty() && get(x, "disabled") == "false")) {
        let p = if get(x, "protocol") == "udp" { "udp" } else { "tcp" };
        out.extend(num(x, "port").map(|n| (p.into(), n, "OpenVPN server".into())));
    }
    if opt("/interface/l2tp-server/server", &["enabled"]).iter().any(|x| get(x, "enabled") == "true" || get(x, "enabled") == "yes") {
        out.extend([1701, 500, 4500].map(|n| ("udp".to_string(), n, "L2TP/IPsec server".to_string())));
    }
    if opt("/tool/bandwidth-server", &["enabled"]).iter().any(|x| get(x, "enabled") == "true" || get(x, "enabled") == "yes") {
        out.extend(["tcp", "udp"].map(|p| (p.to_string(), 2000, "bandwidth test server".to_string())));
    }
    if opt("/ip/upnp", &["enabled"]).iter().any(|x| get(x, "enabled") == "true" || get(x, "enabled") == "yes") {
        out.extend([("udp", 1900), ("tcp", 2828)].map(|(p, n)| (p.to_string(), n, "UPnP".to_string())));
    }
    Ok(out)
}

/// Ops removing port forward `tik:pf:<proto>:<port>`'s NAT loopback pair, and their exact inverse (for remove-port-forward).
pub(crate) fn loopback_removal(r: &mut dyn Router, protocol: &str, port: u16) -> Result<(Vec<Op>, Vec<Op>), String> {
    let rows = table(r)?;
    let tags = [format!("tik:hairpin:{protocol}:{port}:out"), format!("tik:hairpin:{protocol}:{port}:in")];
    let present: Vec<&String> = tags.iter().filter(|t| rows.iter().any(|x| get(x, "comment") == t.as_str())).collect();
    Ok((present.iter().map(|t| rm(t)).collect(), present.iter().rev().flat_map(|t| restore(&rows, t)).collect()))
}

fn contains(net: &str, ip: Ipv4Addr) -> bool {
    let (a, n) = net.split_once('/').unwrap_or((net, "32"));
    let (a, n): (Ipv4Addr, u32) = (a.parse().unwrap_or(Ipv4Addr::UNSPECIFIED), n.parse().unwrap_or(32));
    let mask = if n == 0 { 0 } else { u32::MAX << (32 - n) };
    u32::from(a) & mask == u32::from(ip) & mask
}

/// Re-adds the rows tagged `c` where they were: before the next rule of the same chain that isn't ours
/// (a tikontrol rule by its tag, looked up when the undo runs; any other by its `.id`).
fn restore(rows: &[Row], c: &str) -> Vec<Op> {
    let ours = |x: &Row| get(x, "comment") == c;
    let Some(last) = rows.iter().rposition(ours) else { return vec![] };
    let chain = get(&rows[last], "chain");
    let anchor = rows[last + 1..].iter().find(|x| get(x, "chain") == chain && !ours(x)).and_then(|x| match x.get("comment") {
        Some(t) if t.starts_with("tik:") => Some((PLACE_BEFORE_TAG, t.clone())),
        _ => x.get(".id").map(|id| ("place-before", id.clone())),
    });
    rows.iter()
        .filter(|x| ours(x))
        .map(|x| {
            let args = FIELDS.iter().filter(|k| !get(x, k).is_empty()).map(|k| (*k, if FLAGS.contains(k) { crate::apply::yn(get(x, k) == "true" || get(x, k) == "yes") } else { get(x, k).to_string() })).collect();
            add(args, anchor.clone(), c)
        })
        .collect()
}

fn build(x: N, r: &mut dyn Router) -> Result<Plan, String> {
    match x {
        N::Source { src, out_list, to_address } => {
            let s = network(&cidr(&src)?);
            let out = ifname(&out_list)?;
            if s == "0.0.0.0/0" {
                return Err("name a network: masquerading every source is the default rule's job".into());
            }
            list_exists(r, &out)?;
            let to = if to_address.trim().is_empty() {
                None
            } else {
                let a = ipv4(&to_address)?;
                let Some((_, _, iface)) = router_addresses(r)?.into_iter().find(|(x, _, _)| *x == a) else {
                    return Err(format!("{a} is not an address of this router: source NAT can only use the router's own addresses"));
                };
                let members = print(r, "/interface/list/member", &["list", "interface"], Some(("list", &out)))?;
                if !members.iter().any(|m| get(m, "list") == out && get(m, "interface") == iface) {
                    return Err(format!("{a} is on {iface}, which is not in the {out} list: traffic leaving through {out} can't use it"));
                }
                Some(a.to_string())
            };
            let rows = table(r)?;
            let c = format!("tik:snat:{s}");
            refuse_existing(&rows, &c)?;
            if let Some(o) = rows.iter().find(|x| get(x, "chain") == "srcnat" && norm(get(x, "src-address")) == s && get(x, "out-interface-list") == out && !get(x, "comment").starts_with("tik:")) {
                return Err(format!("a source NAT rule for {s} out of {out} already exists ({}): change it in RouterOS", if get(o, "comment").is_empty() { "no comment" } else { "has a comment" }));
            }
            let mut args = vec![("chain", "srcnat".into()), ("src-address", s.clone()), ("out-interface-list", out.clone())];
            match &to {
                Some(a) => args.extend([("action", "src-nat".into()), ("to-addresses", a.clone())]),
                None => args.push(("action", "masquerade".into())),
            }
            let op = add(args, srcnat_slot(&rows, true), &c);
            let what = to.as_ref().map_or("the outgoing interface's address".to_string(), |a| a.clone());
            let risk = if out == "WAN" { Risk::Medium } else { Risk::High };
            let mut p = plan(format!("Source NAT {s} out of {out} as {what}"), risk, vec![op], vec![rm(&c)]);
            p.warnings.push(format!("Traffic from {s} leaving through the {out} list is sent as {what}. It goes before your other source NAT rules, after IPsec bypass rules and 1:1 NAT."));
            if out != "WAN" {
                p.warnings.push(format!("High risk: {out} is not the WAN list. NAT on a LAN or VPN list hides devices' real addresses from each other and can break access to them; it reverts by itself unless you keep it."));
            }
            Ok(p)
        }
        N::OneToOne { external, internal, out_list } => {
            let (e, i) = (cidr(&external)?, cidr(&internal)?);
            let (en, inn) = (network(&e), network(&i));
            let out = ifname(&out_list)?;
            let (ea, ia): (Ipv4Addr, Ipv4Addr) = (ipv4(en.split('/').next().unwrap_or(""))?, ipv4(inn.split('/').next().unwrap_or(""))?);
            let (ep, ip) = (en.split('/').nth(1).unwrap_or(""), inn.split('/').nth(1).unwrap_or(""));
            if ep != ip {
                return Err("the external and internal ranges must be the same size".into());
            }
            if ep.parse::<u8>().unwrap_or(0) < 24 {
                return Err("1:1 NAT maps a single address or a range up to /24".into());
            }
            if !ia.is_private() {
                return Err("the internal side must be a private LAN address".into());
            }
            if not_public(ea) || contains(&en, ia) || contains(&inn, ea) {
                return Err("the external side must be a public address, separate from the internal one".into());
            }
            list_exists(r, &out)?;
            let own = router_addresses(r)?;
            let ipn: u32 = ip.parse().unwrap_or(32);
            if !own.iter().any(|(a, n, _)| *n <= ipn && contains(&network(&format!("{a}/{n}")), ia)) {
                return Err(format!("{inn} is in none of the router's networks"));
            }
            if own.iter().any(|(a, _, _)| contains(&en, *a)) {
                return Err(format!("{en} includes an address of this router: every port on it (VPN, management) would go to {inn} and cut access. Use a spare address from your ISP"));
            }
            let rows = table(r)?;
            let (cin, cout) = (format!("tik:nat1:{en}:in"), format!("tik:nat1:{en}:out"));
            refuse_existing(&rows, &cin)?;
            refuse_existing(&rows, &cout)?;
            if rows.iter().any(|x| get(x, "chain") == "dstnat" && norm(get(x, "dst-address")) == en) || rows.iter().any(|x| get(x, "chain") == "srcnat" && norm(get(x, "src-address")) == inn && get(x, "action") != "masquerade") {
                return Err(format!("another NAT rule already uses {en} or {inn}: change it in RouterOS"));
            }
            let ops = vec![
                add(vec![("chain", "dstnat".into()), ("dst-address", en.clone()), ("action", "netmap".into()), ("to-addresses", inn.clone())], first_of(&rows, "dstnat"), &cin),
                add(vec![("chain", "srcnat".into()), ("src-address", inn.clone()), ("out-interface-list", out.clone()), ("action", "netmap".into()), ("to-addresses", en.clone())], srcnat_slot(&rows, false), &cout),
            ];
            let mut p = plan(format!("1:1 NAT {en} ↔ {inn}"), Risk::High, ops, vec![rm(&cout), rm(&cin)]);
            p.warnings.push(format!("High risk: every port of {en} reaches {inn} from the internet, unless the forward firewall blocks it. Only map devices that are kept up to date."));
            p.warnings.push(format!("{en} must reach this router: your ISP routes it to you, or add it as an address on the WAN interface."));
            Ok(p)
        }
        N::Hairpin { protocol, port } => {
            if !matches!(protocol.as_str(), "tcp" | "udp") || port == 0 {
                return Err("name a port forward: tcp or udp and a port".into());
            }
            let rows = table(r)?;
            let pf = format!("tik:pf:{protocol}:{port}");
            let fwd = rows.iter().find(|x| get(x, "comment") == pf).ok_or("only port forwards created by tikontrol get NAT loopback here")?;
            let host = ipv4(get(fwd, "to-addresses")).map_err(|_| "the port forward has no single device address")?;
            let to_port = match get(fwd, "to-ports") {
                "" => port.to_string(),
                p if p.parse::<u16>().is_ok() => p.to_string(),
                _ => return Err("the port forward has no single device port".into()),
            };
            if let Some((_, _, what)) = router_ports(r)?.into_iter().find(|(p, n, _)| *p == protocol && *n == port) {
                return Err(format!("{protocol} port {port} is the router's {what}: NAT loopback on it would cut that from the LAN"));
            }
            list_exists(r, "LAN")?;
            let subnet = router_addresses(r)?.into_iter().map(|(a, n, _)| network(&format!("{a}/{n}"))).find(|n| contains(n, host)).ok_or(format!("{host} is in none of the router's networks"))?;
            let (cin, cout) = (format!("tik:hairpin:{protocol}:{port}:in"), format!("tik:hairpin:{protocol}:{port}:out"));
            if rows.iter().any(|x| get(x, "comment") == cin || get(x, "comment") == cout) {
                return Err(format!("an older NAT loopback for {protocol} {port} is still there: remove it first"));
            }
            let ops = vec![
                add(vec![("chain", "dstnat".into()), ("in-interface-list", "LAN".into()), ("dst-address-type", "local".into()), ("protocol", protocol.clone()), ("dst-port", port.to_string()), ("action", "dst-nat".into()), ("to-addresses", host.to_string()), ("to-ports", to_port.clone())], first_of(&rows, "dstnat"), &cin),
                add(vec![("chain", "srcnat".into()), ("src-address", subnet.clone()), ("dst-address", host.to_string()), ("protocol", protocol.clone()), ("dst-port", to_port.clone()), ("action", "masquerade".into())], srcnat_slot(&rows, true), &cout),
            ];
            let mut p = plan(format!("NAT loopback for {protocol} {port} → {host}:{to_port}"), Risk::High, ops, vec![rm(&cout), rm(&cin)]);
            p.warnings.push(format!("High risk: from the LAN, {protocol} port {port} on any of the router's own addresses now goes to {host}. Anything the router itself serves on that port is no longer reachable from the LAN."));
            p.warnings.push(format!("{host} sees these LAN connections as coming from the router. Remove the loopback before the port forward."));
            Ok(p)
        }
        N::Remove { comment } => {
            let base = comment.strip_suffix(":in").or_else(|| comment.strip_suffix(":out"));
            let tags = match base {
                Some(b) if b.starts_with("tik:nat1:") || b.starts_with("tik:hairpin:") => vec![format!("{b}:out"), format!("{b}:in")],
                _ if comment.starts_with("tik:snat:") => vec![comment.clone()],
                _ => return Err("only NAT rules created on this page can be removed here".into()),
            };
            let rows = table(r)?;
            if !tags.iter().any(|t| rows.iter().any(|x| get(x, "comment") == t)) {
                return Err("no such NAT rule".into());
            }
            let ops = tags.iter().map(|t| rm(t)).collect();
            let undo = tags.iter().rev().flat_map(|t| restore(&rows, t)).collect();
            let what = base.unwrap_or(&comment).trim_start_matches("tik:");
            Ok(plan(format!("Remove NAT rule {what}"), Risk::Medium, ops, undo))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apply::compile_value;
    use crate::ros::cmd::Cmd;
    use crate::ros::queries::tests::row;
    use serde_json::json;
    use std::collections::HashMap;

    /// A router whose prints honour `?k=v` queries and `.proplist`, which `Fake` doesn't do for queries.
    #[derive(Default)]
    struct R(HashMap<String, Vec<Row>>);
    impl Router for R {
        fn run(&mut self, cmd: &Cmd) -> Result<Vec<Row>, String> {
            let w = cmd.words()?;
            let q: Vec<(&str, &str)> = w.iter().filter_map(|x| x.strip_prefix('?')).filter_map(|x| x.split_once('=')).collect();
            let keep: Option<Vec<&str>> = w.iter().find_map(|x| x.strip_prefix("=.proplist=")).map(|l| l.split(',').collect());
            let rows = self.0.get(cmd.path()).cloned().unwrap_or_default();
            Ok(rows.into_iter().filter(|r| q.iter().all(|(k, v)| r.get(*k).map(String::as_str) == Some(*v))).map(|r| match &keep {
                Some(k) => r.into_iter().filter(|(f, _)| k.contains(&f.as_str())).collect(),
                None => r,
            }).collect())
        }
    }

    fn router(nat: Vec<Row>) -> R {
        let mut r = R::default();
        r.0.insert("/interface/list/print".into(), vec![row(&[("name", "WAN")]), row(&[("name", "LAN")])]);
        r.0.insert("/ip/address/print".into(), vec![row(&[("address", "192.168.88.1/24"), ("interface", "bridge")]), row(&[("address", "198.51.100.2/24"), ("interface", "ether1")])]);
        r.0.insert("/interface/list/member/print".into(), vec![row(&[("list", "WAN"), ("interface", "ether1")]), row(&[("list", "LAN"), ("interface", "bridge")])]);
        r.0.insert("/interface/wireguard/print".into(), vec![row(&[("name", "wg-tik"), ("listen-port", "13231"), ("disabled", "false")])]);
        r.0.insert("/ip/service/print".into(), vec![row(&[("name", "www"), ("port", "80")]), row(&[("name", "www-ssl"), ("port", "443"), ("disabled", "true")])]);
        r.0.insert("/ip/firewall/nat/print".into(), nat);
        r
    }
    fn defconf() -> Vec<Row> {
        vec![
            row(&[(".id", "*1"), ("chain", "srcnat"), ("action", "masquerade"), ("out-interface-list", "WAN"), ("comment", "defconf: masquerade")]),
            row(&[(".id", "*2"), ("chain", "dstnat"), ("action", "dst-nat"), ("protocol", "tcp"), ("dst-port", "8443"), ("in-interface-list", "WAN"), ("to-addresses", "192.168.88.20"), ("to-ports", "443"), ("comment", "tik:pf:tcp:8443")]),
        ]
    }

    #[test]
    fn source_nat_goes_first_and_is_undone() {
        let mut r = router(defconf());
        let p = compile_value(&json!({"kind": "source-nat", "src": "10.0.30.7/24"}), &mut r).unwrap();
        assert_eq!(p.cli(), ["/ip/firewall/nat/add chain=srcnat src-address=10.0.30.0/24 out-interface-list=WAN action=masquerade place-before=*1 comment=tik:snat:10.0.30.0/24"]);
        assert_eq!(p.undo_cli(), [r#"/ip/firewall/nat/remove [find comment="tik:snat:10.0.30.0/24"]"#]);
        assert_eq!(p.risk, Risk::Medium);
        let p = compile_value(&json!({"kind": "source-nat", "src": "10.0.30.0/24", "to_address": "198.51.100.2"}), &mut r).unwrap();
        assert!(p.cli()[0].contains("action=src-nat to-addresses=198.51.100.2"), "{:?}", p.cli());
        let p = compile_value(&json!({"kind": "source-nat", "src": "10.0.30.0/24", "out_list": "LAN"}), &mut r).unwrap();
        assert_eq!(p.risk, Risk::High, "masquerade on a non-WAN list can cut access");
    }

    #[test]
    fn source_nat_is_validated() {
        let mut r = router(defconf());
        for bad in [
            json!({"kind": "source-nat", "src": "0.0.0.0/0"}),
            json!({"kind": "source-nat", "src": "10.0.30.0/33"}),
            json!({"kind": "source-nat", "src": "10.0.30.0/24", "out_list": "GUEST"}),
            json!({"kind": "source-nat", "src": "10.0.30.0/24", "out_list": "WAN;x"}),
            json!({"kind": "source-nat", "src": "10.0.30.0/24", "to_address": "203.0.113.9"}),
            json!({"kind": "source-nat", "src": "10.0.30.0/24", "extra": 1}),
        ] {
            assert!(compile_value(&bad, &mut r).is_err(), "{bad}");
        }
        // a duplicate of ours, or a rule of someone else's for the same network, is refused
        let mut nat = defconf();
        nat.push(row(&[(".id", "*3"), ("chain", "srcnat"), ("src-address", "10.0.30.0/24"), ("out-interface-list", "WAN"), ("action", "masquerade"), ("comment", "tik:snat:10.0.30.0/24")]));
        assert!(compile_value(&json!({"kind": "source-nat", "src": "10.0.30.0/24"}), &mut router(nat)).unwrap_err().contains("already"));
        let mut nat = defconf();
        nat.push(row(&[(".id", "*3"), ("chain", "srcnat"), ("src-address", "10.0.30.0/24"), ("out-interface-list", "WAN"), ("action", "masquerade")]));
        assert!(compile_value(&json!({"kind": "source-nat", "src": "10.0.30.0/24"}), &mut router(nat)).unwrap_err().contains("already exists"));
    }

    #[test]
    fn one_to_one_is_a_pair_placed_first_and_refuses_the_router_address() {
        let mut r = router(defconf());
        let p = compile_value(&json!({"kind": "one-to-one-nat", "external": "203.0.113.10", "internal": "192.168.88.30"}), &mut r).unwrap();
        assert_eq!(p.cli(), [
            "/ip/firewall/nat/add chain=dstnat dst-address=203.0.113.10/32 action=netmap to-addresses=192.168.88.30/32 place-before=*2 comment=tik:nat1:203.0.113.10/32:in",
            "/ip/firewall/nat/add chain=srcnat src-address=192.168.88.30/32 out-interface-list=WAN action=netmap to-addresses=203.0.113.10/32 place-before=*1 comment=tik:nat1:203.0.113.10/32:out",
        ]);
        assert_eq!(p.undo_cli(), [r#"/ip/firewall/nat/remove [find comment="tik:nat1:203.0.113.10/32:out"]"#, r#"/ip/firewall/nat/remove [find comment="tik:nat1:203.0.113.10/32:in"]"#]);
        assert_eq!(p.risk, Risk::High);
        for bad in [
            json!({"kind": "one-to-one-nat", "external": "198.51.100.2", "internal": "192.168.88.30"}),
            json!({"kind": "one-to-one-nat", "external": "203.0.113.0/28", "internal": "192.168.88.0/29"}),
            json!({"kind": "one-to-one-nat", "external": "203.0.113.10", "internal": "203.0.113.11"}),
            json!({"kind": "one-to-one-nat", "external": "10.1.1.1", "internal": "192.168.88.30"}),
            json!({"kind": "one-to-one-nat", "external": "203.0.112.0/16", "internal": "10.0.0.0/16"}),
        ] {
            assert!(compile_value(&bad, &mut r).is_err(), "{bad}");
        }
        let mut nat = defconf();
        nat.push(row(&[(".id", "*3"), ("chain", "dstnat"), ("dst-address", "203.0.113.10/32"), ("action", "dst-nat"), ("to-addresses", "192.168.88.5")]));
        assert!(compile_value(&json!({"kind": "one-to-one-nat", "external": "203.0.113.10", "internal": "192.168.88.30"}), &mut router(nat)).is_err(), "conflicts with a non-tik rule");
    }

    #[test]
    fn hairpin_needs_our_forward_and_spares_router_services() {
        let mut r = router(defconf());
        let p = compile_value(&json!({"kind": "hairpin-nat", "protocol": "tcp", "port": 8443}), &mut r).unwrap();
        assert_eq!(p.cli(), [
            "/ip/firewall/nat/add chain=dstnat in-interface-list=LAN dst-address-type=local protocol=tcp dst-port=8443 action=dst-nat to-addresses=192.168.88.20 to-ports=443 place-before=*2 comment=tik:hairpin:tcp:8443:in",
            "/ip/firewall/nat/add chain=srcnat src-address=192.168.88.0/24 dst-address=192.168.88.20 protocol=tcp dst-port=443 action=masquerade place-before=*1 comment=tik:hairpin:tcp:8443:out",
        ]);
        assert_eq!(p.risk, Risk::High);
        assert!(compile_value(&json!({"kind": "hairpin-nat", "protocol": "udp", "port": 8443}), &mut r).is_err(), "no such forward");
        let mut nat = defconf();
        nat.push(row(&[(".id", "*4"), ("chain", "dstnat"), ("action", "dst-nat"), ("protocol", "tcp"), ("dst-port", "80"), ("to-addresses", "192.168.88.20"), ("comment", "tik:pf:tcp:80")]));
        assert!(compile_value(&json!({"kind": "hairpin-nat", "protocol": "tcp", "port": 80}), &mut router(nat)).unwrap_err().contains("www"));
    }

    #[test]
    fn removing_puts_rules_back_in_place_with_their_state() {
        let nat = vec![
            row(&[(".id", "*1"), ("chain", "srcnat"), ("src-address", "192.168.88.30/32"), ("out-interface-list", "WAN"), ("action", "netmap"), ("to-addresses", "203.0.113.10/32"), ("disabled", "true"), ("comment", "tik:nat1:203.0.113.10/32:out")]),
            row(&[(".id", "*2"), ("chain", "dstnat"), ("dst-address", "203.0.113.10/32"), ("action", "netmap"), ("to-addresses", "192.168.88.30/32"), ("disabled", "false"), ("comment", "tik:nat1:203.0.113.10/32:in")]),
            row(&[(".id", "*3"), ("chain", "srcnat"), ("action", "masquerade"), ("out-interface-list", "WAN"), ("comment", "defconf: masquerade")]),
            row(&[(".id", "*4"), ("chain", "dstnat"), ("action", "dst-nat"), ("comment", "tik:pf:tcp:8443")]),
        ];
        let mut r = router(nat);
        let p = compile_value(&json!({"kind": "remove-nat", "comment": "tik:nat1:203.0.113.10/32:in"}), &mut r).unwrap();
        assert_eq!(p.cli().len(), 2);
        assert_eq!(p.undo_cli(), [
            r#"/ip/firewall/nat/add chain=dstnat action=netmap dst-address=203.0.113.10/32 to-addresses=192.168.88.30/32 disabled=no place-before=[:pick [/ip/firewall/nat/find comment="tik:pf:tcp:8443"] 0] comment=tik:nat1:203.0.113.10/32:in"#,
            "/ip/firewall/nat/add chain=srcnat action=netmap src-address=192.168.88.30/32 out-interface-list=WAN to-addresses=203.0.113.10/32 disabled=yes place-before=*3 comment=tik:nat1:203.0.113.10/32:out",
        ]);
        for bad in ["defconf: masquerade", "tik:pf:tcp:8443", "tik:snat:10.9.9.0/24"] {
            assert!(compile_value(&json!({"kind": "remove-nat", "comment": bad}), &mut r).is_err(), "{bad}");
        }
    }

    #[test]
    fn srcnat_rules_go_after_ipsec_bypass_and_one_to_one() {
        let nat = vec![
            row(&[(".id", "*1"), ("chain", "srcnat"), ("action", "accept"), ("ipsec-policy", "out,ipsec"), ("comment", "defconf: accept ipsec")]),
            row(&[(".id", "*2"), ("chain", "srcnat"), ("action", "netmap"), ("src-address", "192.168.88.30"), ("to-addresses", "203.0.113.10/32"), ("comment", "tik:nat1:203.0.113.10/32:out")]),
            row(&[(".id", "*3"), ("chain", "srcnat"), ("action", "masquerade"), ("out-interface-list", "WAN"), ("comment", "defconf: masquerade")]),
            row(&[(".id", "*4"), ("chain", "dstnat"), ("action", "dst-nat"), ("protocol", "tcp"), ("dst-port", "8443"), ("to-addresses", "192.168.88.20"), ("to-ports", "443"), ("comment", "tik:pf:tcp:8443")]),
        ];
        let mut r = router(nat);
        let p = compile_value(&json!({"kind": "source-nat", "src": "10.0.30.0/24"}), &mut r).unwrap();
        assert!(p.cli()[0].contains("place-before=*3"), "{:?}", p.cli());
        let p = compile_value(&json!({"kind": "hairpin-nat", "protocol": "tcp", "port": 8443}), &mut r).unwrap();
        assert!(p.cli()[1].contains("place-before=*3"), "{:?}", p.cli());
        let p = compile_value(&json!({"kind": "one-to-one-nat", "external": "203.0.113.11", "internal": "192.168.88.31"}), &mut r).unwrap();
        assert!(p.cli()[1].contains("place-before=*2"), "1:1 goes after the bypass, before other 1:1 rules: {:?}", p.cli());
        // "192.168.88.30" printed without a prefix still conflicts with 192.168.88.30/32
        assert!(compile_value(&json!({"kind": "one-to-one-nat", "external": "203.0.113.12", "internal": "192.168.88.30"}), &mut r).is_err());
    }

    #[test]
    fn source_nat_address_must_be_on_the_out_list() {
        let mut r = router(defconf());
        let e = compile_value(&json!({"kind": "source-nat", "src": "10.0.30.0/24", "to_address": "192.168.88.1"}), &mut r).unwrap_err();
        assert!(e.contains("not in the WAN list"), "{e}");
    }

    #[test]
    fn one_to_one_needs_a_public_outside_and_a_router_subnet_inside() {
        let mut r = router(defconf());
        for ext in ["100.64.1.1", "127.0.0.2", "224.0.0.9", "0.1.2.3", "169.254.0.9", "255.255.255.255"] {
            assert!(compile_value(&json!({"kind": "one-to-one-nat", "external": ext, "internal": "192.168.88.30"}), &mut r).is_err(), "{ext}");
        }
        assert!(compile_value(&json!({"kind": "one-to-one-nat", "external": "203.0.113.10", "internal": "10.9.9.9"}), &mut r).unwrap_err().contains("none of the router's networks"));
    }

    #[test]
    fn hairpin_spares_every_router_port_of_the_same_protocol() {
        let mut nat = defconf();
        nat.push(row(&[(".id", "*5"), ("chain", "dstnat"), ("action", "dst-nat"), ("protocol", "udp"), ("dst-port", "13231"), ("to-addresses", "192.168.88.20"), ("comment", "tik:pf:udp:13231")]));
        nat.push(row(&[(".id", "*6"), ("chain", "dstnat"), ("action", "dst-nat"), ("protocol", "udp"), ("dst-port", "80"), ("to-addresses", "192.168.88.20"), ("comment", "tik:pf:udp:80")]));
        let mut r = router(nat);
        assert!(compile_value(&json!({"kind": "hairpin-nat", "protocol": "udp", "port": 13231}), &mut r).unwrap_err().contains("WireGuard"));
        assert!(compile_value(&json!({"kind": "hairpin-nat", "protocol": "udp", "port": 80}), &mut r).is_ok(), "www is TCP only");
        r.0.insert("/ip/upnp/print".into(), vec![row(&[("enabled", "true")])]);
        r.0.insert("/ip/proxy/print".into(), vec![row(&[("enabled", "true"), ("port", "8443")])]);
        assert!(compile_value(&json!({"kind": "hairpin-nat", "protocol": "tcp", "port": 8443}), &mut r).unwrap_err().contains("web proxy"));
    }

    #[test]
    fn removing_a_port_forward_takes_its_loopback_along_and_back() {
        let mut nat = defconf();
        nat.push(row(&[(".id", "*7"), ("chain", "dstnat"), ("action", "dst-nat"), ("in-interface-list", "LAN"), ("dst-address-type", "local"), ("protocol", "tcp"), ("dst-port", "8443"), ("to-addresses", "192.168.88.20"), ("to-ports", "443"), ("comment", "tik:hairpin:tcp:8443:in")]));
        nat.push(row(&[(".id", "*8"), ("chain", "srcnat"), ("action", "masquerade"), ("src-address", "192.168.88.0/24"), ("dst-address", "192.168.88.20"), ("protocol", "tcp"), ("dst-port", "443"), ("log", "true"), ("comment", "tik:hairpin:tcp:8443:out")]));
        let mut r = router(nat);
        let p = compile_value(&json!({"kind": "remove-port-forward", "protocol": "tcp", "port": 8443}), &mut r).unwrap();
        assert_eq!(p.cli(), [r#"/ip/firewall/nat/remove [find comment="tik:hairpin:tcp:8443:out"]"#, r#"/ip/firewall/nat/remove [find comment="tik:hairpin:tcp:8443:in"]"#, r#"/ip/firewall/nat/remove [find comment="tik:pf:tcp:8443"]"#]);
        let u = p.undo_cli();
        assert_eq!(u.len(), 3);
        assert!(u[0].contains("comment=tik:pf:tcp:8443"), "{u:?}");
        assert!(u[1].contains("dst-address-type=local") && u[1].ends_with("comment=tik:hairpin:tcp:8443:in"), "{u:?}");
        assert!(u[2].contains("log=yes") && u[2].ends_with("comment=tik:hairpin:tcp:8443:out"), "extra fields come back: {u:?}");
        // a stale half pair blocks a new loopback until removed
        let mut nat = defconf();
        nat.push(row(&[(".id", "*7"), ("chain", "dstnat"), ("action", "dst-nat"), ("comment", "tik:hairpin:tcp:8443:in")]));
        assert!(compile_value(&json!({"kind": "hairpin-nat", "protocol": "tcp", "port": 8443}), &mut router(nat)).unwrap_err().contains("older"));
    }

    #[test]
    fn every_kind_is_routed_here() {
        for k in KINDS {
            assert!(compile(&json!({"kind": k}), &mut R::default()).unwrap().is_err());
        }
    }
}
