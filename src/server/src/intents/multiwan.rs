//! Multi-WAN intents: SLA probes (tik-tagged `/tool/netwatch` checks per WAN, with loss/latency thresholds) and
//! weighted load balancing (PCC: per-connection-classifier mangle rules, connection and routing marks, one routing
//! table per WAN). Failover and plain ECMP live in internet.rs.
//!
//! Neither builds scripts: netwatch here only measures (its status shows on the Internet page), and switching
//! stays with check-gateway on the routes, as for failover.

use super::internet::{duration, parse, rm, rows, with};
use crate::apply::{ipv4, plan, ros_name, yn, Op, Plan, Risk};
use crate::ros::cmd::Cmd;
use crate::ros::conn::{Router, Row};
use serde::Deserialize;
use serde_json::Value;
use std::net::Ipv4Addr;

const NETWATCH: &str = "/tool/netwatch";
const ROUTE: &str = "/ip/route";
const MANGLE: &str = "/ip/firewall/mangle";
const FILTER: &str = "/ip/firewall/filter";
const ADDR_LIST: &str = "/ip/firewall/address-list";
const TABLE: &str = "/routing/table";
const MEMBER: &str = "/interface/list/member";
const ADDRESS: &str = "/ip/address";
/// Everything weighted load balancing adds carries this one tag.
pub const PCC: &str = "tik:pcc";
/// Destinations that never go through the WAN tables: LANs, VPNs and the ISP's CGNAT range.
const LOCAL_LIST: &str = "tik-pcc-local";
const LOCAL: [&str; 4] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"];
const HIGH_WAN: &str = "High risk: this changes how the router reaches the internet. If you reach tikontrol or the router over the internet you can lose access until the change reverts by itself (5 minutes).";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wan {
    interface: String,
    /// IPv4 gateway, or the interface itself for a point-to-point WAN (PPPoE, LTE)
    gateway: String,
    weight: u8,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum I {
    /// SLA probe: a netwatch check toward `host`, pinned to one WAN by a /32 route via `gateway` when given.
    WanProbe {
        interface: String,
        host: String,
        #[serde(default)]
        gateway: String,
        #[serde(rename = "type", default = "icmp")]
        probe: String,
        #[serde(default)]
        port: u16,
        #[serde(default = "ten_s")]
        interval: String,
        /// icmp: the check fails above this packet loss (%)
        #[serde(default)]
        loss_pct: Option<u8>,
        /// icmp: above this average round trip; tcp-conn: above this connect time (ms)
        #[serde(default)]
        latency_ms: Option<u16>,
    },
    RemoveWanProbe { interface: String, host: String },
    /// Weighted load balancing over 2-4 WANs, per connection, with every connection kept on one WAN.
    WanWeights { wans: Vec<Wan> },
    RemoveWanWeights {},
}

fn icmp() -> String {
    "icmp".into()
}
fn ten_s() -> String {
    "10s".into()
}

const KINDS: &[&str] = &["wan-probe", "remove-wan-probe", "wan-weights", "remove-wan-weights"];

pub fn compile(v: &Value, r: &mut dyn Router) -> Option<Result<Plan, String>> {
    parse::<I>(v, KINDS).map(|i| i.and_then(|i| build(i, r)))
}

pub fn probe_tag(ifn: &str, host: &str) -> String {
    format!("tik:probe:{ifn}:{host}")
}

/// Seconds in a RouterOS duration we accept (s, m, h).
fn secs(d: &str) -> Option<u32> {
    let (n, u) = d.split_at(d.len().saturating_sub(1));
    let n: u32 = n.parse().ok()?;
    Some(n * match u {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        _ => return None,
    })
}

/// The rows of `path` tagged exactly `c` (the API query is not trusted to filter), as `add` ops with `keys`.
/// Booleans come back as true/false and are written as yes/no.
pub(super) fn back(r: &mut dyn Router, path: &'static str, keys: &[&'static str], c: &str) -> Result<Vec<Op>, String> {
    let mut props = keys.to_vec();
    props.push("comment");
    let found = rows(r, path, &props, "comment", c)?;
    Ok(found
        .iter()
        .filter(|x| x.get("comment").is_some_and(|v| v == c))
        .map(|row| {
            let mut a: Vec<(&'static str, String)> = keys
                .iter()
                .filter_map(|k| {
                    // a set flag is printed empty, one that isn't set is left out
                    if *k == "blackhole" {
                        return row.get(*k).filter(|x| *x != "false" && *x != "no").map(|_| (*k, "yes".to_string()));
                    }
                    let x = row.get(*k).filter(|x| !x.is_empty())?;
                    // the default, which an export would otherwise show as a change
                    if path == ROUTE && *k == "distance" && x == "1" {
                        return None;
                    }
                    // the router prints the loss threshold as "20%" (or "20.0%"); it is written without the sign
                    Some((*k, if x == "true" || x == "false" { yn(x == "true") } else if *k == "thr-loss-percent" { x.trim_end_matches('%').to_string() } else { x.clone() }))
                })
                .collect();
            a.push(("comment", c.to_string()));
            Op::add(path, a)
        })
        .collect())
}

pub(super) fn tagged(r: &mut dyn Router, path: &str, c: &str) -> Result<bool, String> {
    Ok(rows(r, path, &["comment"], "comment", c)?.iter().any(|x| x.get("comment").is_some_and(|v| v == c)))
}

pub(super) fn off(x: &Row) -> bool {
    x.get("disabled").is_some_and(|v| v == "true" || v == "yes")
}

/// A WAN interface name for these intents: a RouterOS name without spaces (it goes into tags and table names).
pub(super) fn wan_name(s: &str) -> Result<String, String> {
    let n = ros_name(s)?;
    if n.contains(' ') {
        return Err(format!("{n:?}: WAN names with spaces aren't supported here"));
    }
    Ok(n)
}

/// The router's IPv4 addresses: (network, prefix length, interface), enabled ones only.
/// Destinations that must never be marked out a WAN: private and CGNAT ranges, plus the networks of every address not
/// on a WAN (a LAN with public addresses), unless a range already covers them.
pub(super) fn local_nets(addrs: &[(Ipv4Addr, u8, String)], members: &[String]) -> Vec<String> {
    let ranges: Vec<(Ipv4Addr, u8)> = LOCAL.iter().filter_map(|d| d.split_once('/')).filter_map(|(a, l)| Some((a.parse().ok()?, l.parse().ok()?))).collect();
    let mut local: Vec<String> = LOCAL.iter().map(|d| d.to_string()).collect();
    for (n, len, i) in addrs {
        let d = format!("{n}/{len}");
        if !members.contains(i) && !ranges.iter().any(|(rn, rl)| len >= rl && inside(*n, *rn, *rl)) && !local.contains(&d) {
            local.push(d);
        }
    }
    local
}

pub(super) fn addresses(r: &mut dyn Router) -> Result<Vec<(Ipv4Addr, u8, String)>, String> {
    Ok(r.run(&Cmd::new(&format!("{ADDRESS}/print")).proplist(&["address", "interface", "disabled"]))?
        .iter()
        .filter(|x| !off(x))
        .filter_map(|x| {
            let (a, len) = x.get("address")?.split_once('/')?;
            let (a, len) = (a.parse::<Ipv4Addr>().ok()?, len.parse::<u8>().ok().filter(|l| *l <= 32)?);
            Some((net(a, len), len, x.get("interface")?.clone()))
        })
        .collect())
}

fn net(a: Ipv4Addr, len: u8) -> Ipv4Addr {
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - u32::from(len)) };
    Ipv4Addr::from(u32::from(a) & mask)
}

fn inside(a: Ipv4Addr, n: Ipv4Addr, len: u8) -> bool {
    net(a, len) == n
}

/// The enabled members of the WAN interface list.
pub(super) fn wan_members(r: &mut dyn Router) -> Result<Vec<String>, String> {
    Ok(r.run(&Cmd::new(&format!("{MEMBER}/print")).proplist(&["list", "interface", "disabled"]))?
        .iter()
        .filter(|m| m.get("list").is_some_and(|l| l == "WAN") && !off(m))
        .filter_map(|m| m.get("interface").cloned())
        .collect())
}

/// A WAN's gateway as a route takes it, bound to that WAN: `<ip>%<interface>` for an IPv4 gateway, which must be
/// inside an address network on that interface; the interface itself for a point-to-point WAN (PPPoE, LTE).
/// Also whether it is an address (check-gateway=ping only works there).
pub(super) fn gateway(g: &str, ifn: &str, addrs: &[(Ipv4Addr, u8, String)]) -> Result<(String, Option<Ipv4Addr>), String> {
    let g = g.trim();
    if let Ok(ip) = ipv4(g) {
        if !addrs.iter().any(|(n, len, i)| i == ifn && inside(ip, *n, *len)) {
            return Err(format!("gateway {ip} isn't in a network {ifn} has an address in"));
        }
        return Ok((format!("{ip}%{ifn}"), Some(ip)));
    }
    if g == ifn {
        return Ok((ifn.to_string(), None));
    }
    Err(format!("invalid gateway {g:?} for {ifn}: an IPv4 address in its network, or {ifn} itself for a PPPoE/LTE WAN"))
}

/// Not a target a probe pinned to one WAN may take: it would send local or shared-address traffic out that WAN.
fn public(h: Ipv4Addr) -> bool {
    let o = h.octets();
    !(h.is_private() || h.is_link_local() || h.is_loopback() || h.is_unspecified() || h.is_broadcast() || h.is_multicast() || (o[0] == 100 && (64..128).contains(&o[1])) || o[0] == 0 || o[0] >= 240)
}

fn build(i: I, r: &mut dyn Router) -> Result<Plan, String> {
    use I::*;
    Ok(match i {
        WanProbe { interface, host, gateway: gw, probe, port, interval, loss_pct, latency_ms } => {
            let ifn = wan_name(&interface)?;
            let host = ipv4(&host)?;
            if host.is_unspecified() || host.is_broadcast() || host.is_multicast() || host.is_loopback() {
                return Err("the probe target must be a unicast address".into());
            }
            let interval = duration(&interval)?;
            if !secs(&interval).is_some_and(|s| (5..=3600).contains(&s)) {
                return Err("interval must be 5s to 1h".into());
            }
            if !wan_members(r)?.contains(&ifn) {
                return Err(format!("{ifn} is not in the WAN interface list"));
            }
            let c = probe_tag(&ifn, &host.to_string());
            if tagged(r, NETWATCH, &c)? {
                return Err(format!("a probe to {host} on {ifn} exists already: remove it first"));
            }
            let mut a = vec![("host", host.to_string()), ("type", probe.clone()), ("interval", interval.clone())];
            let mut what = vec![];
            match probe.as_str() {
                "icmp" => {
                    if port != 0 {
                        return Err("a port is only for tcp-conn probes".into());
                    }
                    if let Some(l) = loss_pct {
                        if !(1..=100).contains(&l) {
                            return Err("loss threshold must be 1-100%".into());
                        }
                        a.push(("thr-loss-percent", l.to_string()));
                        what.push(format!("loss > {l}%"));
                    }
                    if let Some(ms) = latency_ms {
                        if !(1..=5000).contains(&ms) {
                            return Err("latency threshold must be 1-5000 ms".into());
                        }
                        a.push(("thr-avg", format!("{ms}ms")));
                        what.push(format!("average > {ms} ms"));
                    }
                }
                "tcp-conn" => {
                    if port == 0 {
                        return Err("a tcp-conn probe needs a port (1-65535)".into());
                    }
                    if loss_pct.is_some() {
                        return Err("a loss threshold is only for icmp probes".into());
                    }
                    a.push(("port", port.to_string()));
                    if let Some(ms) = latency_ms {
                        if !(1..=5000).contains(&ms) {
                            return Err("connect time threshold must be 1-5000 ms".into());
                        }
                        a.push(("thr-tcp-conn-time", format!("{ms}ms")));
                        what.push(format!("connect > {ms} ms"));
                    }
                }
                _ => return Err("type must be icmp or tcp-conn".into()),
            }
            a.push(("comment", c.clone()));
            let mut ops = vec![];
            let mut undo = vec![rm(NETWATCH, "comment", &c)];
            let pinned = !gw.trim().is_empty();
            if pinned {
                let addrs = addresses(r)?;
                let (g, gip) = gateway(&gw, &ifn, &addrs)?;
                if !public(host) || addrs.iter().any(|(n, len, _)| inside(host, *n, *len)) {
                    return Err(format!("{host} is a local, private or shared (CGNAT) address: a pinned probe needs a public target"));
                }
                if gip == Some(host) {
                    return Err("the target can't be the gateway itself: probe something beyond it".into());
                }
                let dst = format!("{host}/32");
                // a second /32 next to someone's own would make the two share the traffic (ECMP)
                if rows(r, ROUTE, &["dst-address", "routing-table"], "dst-address", &dst)?.iter().any(|x| x.get("dst-address") == Some(&dst) && x.get("routing-table").is_none_or(|t| t.is_empty() || t == "main")) {
                    return Err(format!("a route to {dst} exists already: pick another probe target"));
                }
                ops.push(Op::add(ROUTE, vec![("dst-address", dst.clone()), ("gateway", g), ("comment", c.clone())]));
                // when the WAN is down the probe must fail, not find its way out of another WAN
                ops.push(Op::add(ROUTE, vec![("dst-address", dst), ("blackhole", "yes".into()), ("distance", "254".into()), ("comment", c.clone())]));
                undo.push(rm(ROUTE, "comment", &c));
            }
            ops.push(Op::add(NETWATCH, a));
            let title = format!("SLA probe on {ifn}: {probe} {host}{}{}", if port != 0 { format!(":{port}") } else { String::new() }, if what.is_empty() { String::new() } else { format!(" ({})", what.join(", ")) });
            let mut p = plan(title, Risk::Low, ops, undo);
            p.warnings.push("The probe measures only: its status shows on the Internet page. Switching over still comes from check-gateway on the WAN routes (failover).".into());
            if pinned {
                p.warnings.push(format!("All traffic to {host} goes through {ifn} from now on, from every device: use a target nobody depends on (not your DNS server)."));
            } else {
                p.warnings.push("Without a gateway the probe follows the main routing table, so it measures whichever WAN is active, not this one.".into());
            }
            p
        }
        RemoveWanProbe { interface, host } => {
            let (ifn, host) = (wan_name(&interface)?, ipv4(&host)?);
            let c = probe_tag(&ifn, &host.to_string());
            let kind = rows(r, NETWATCH, &["type", "comment"], "comment", &c)?.into_iter().find(|x| x.get("comment") == Some(&c)).ok_or("only probes set up by tikontrol can be removed here")?;
            // only the fields of its own type: RouterOS refuses a tcp-conn field on an icmp check
            let keys: &[&'static str] = match kind.get("type").map(String::as_str) {
                Some("tcp-conn") => &["host", "type", "interval", "port", "thr-tcp-conn-time", "disabled"],
                _ => &["host", "type", "interval", "thr-loss-percent", "thr-avg", "disabled"],
            };
            let mut undo = back(r, ROUTE, &["dst-address", "gateway", "blackhole", "distance", "disabled"], &c)?;
            undo.extend(back(r, NETWATCH, keys, &c)?);
            plan(format!("Remove SLA probe {host} on {ifn}"), Risk::Low, vec![rm(NETWATCH, "comment", &c), rm(ROUTE, "comment", &c)], undo)
        }
        WanWeights { wans } => weights(wans, r)?,
        RemoveWanWeights {} => {
            let tables: Vec<Op> = rows(r, TABLE, &["name", "comment"], "comment", PCC)?
                .iter()
                .filter(|x| x.get("comment").is_some_and(|v| v == PCC))
                .filter_map(|x| x.get("name").map(|n| Op::add(TABLE, vec![("name", n.clone()), ("fib", String::new()), ("comment", PCC.into())])))
                .collect();
            if tables.is_empty() {
                return Err("weighted load balancing isn't set up by tikontrol".into());
            }
            let mut undo = tables;
            undo.extend(back(r, ROUTE, &["dst-address", "gateway", "distance", "routing-table", "check-gateway", "disabled"], PCC)?);
            undo.extend(back(r, ADDR_LIST, &["list", "address"], PCC)?);
            // the FastTrack exemptions go back right before the rule that followed them (FastTrack)
            let mut fw = back(r, FILTER, &["chain", "connection-state", "connection-mark", "action", "disabled"], PCC)?;
            let all = r.run(&Cmd::new(&format!("{FILTER}/print")).proplist(&[".id", "comment"]))?;
            let ours = |x: &Row| x.get("comment").is_some_and(|v| v == PCC);
            if let Some(next) = all.iter().rposition(ours).and_then(|i| all[i + 1..].iter().find(|x| !ours(x))).and_then(|x| x.get(".id")) {
                for op in &mut fw {
                    let at = op.args.len() - 1;
                    op.args.insert(at, ("place-before", next.clone()));
                }
            }
            undo.extend(fw);
            undo.extend(back(r, MANGLE, MANGLE_KEYS, PCC)?);
            with(plan("Turn off weighted load balancing".into(), Risk::High, removal(), undo), &[HIGH_WAN])
        }
    })
}

pub(super) const MANGLE_KEYS: &[&str] = &["chain", "in-interface", "in-interface-list", "connection-state", "connection-mark", "dst-address-type", "dst-address-list", "per-connection-classifier", "action", "new-connection-mark", "new-routing-mark", "passthrough", "disabled"];

/// Marking stops first; a routing table goes last, once nothing points at it.
fn removal() -> Vec<Op> {
    vec![rm(MANGLE, "comment", PCC), rm(FILTER, "comment", PCC), rm(ADDR_LIST, "comment", PCC), rm(ROUTE, "comment", PCC), rm(TABLE, "comment", PCC)]
}

/// Which WAN each of the `sum(weights)` PCC buckets goes to: the first WAN takes the first `w0` buckets, and so on.
pub fn buckets(weights: &[u8]) -> Vec<usize> {
    weights.iter().enumerate().flat_map(|(i, w)| std::iter::repeat_n(i, usize::from(*w))).collect()
}

fn weights(wans: Vec<Wan>, r: &mut dyn Router) -> Result<Plan, String> {
    if !(2..=4).contains(&wans.len()) {
        return Err("give 2 to 4 WANs".into());
    }
    let mut w = vec![];
    for x in &wans {
        let ifn = wan_name(&x.interface)?;
        if !(1..=10).contains(&x.weight) {
            return Err(format!("weight of {ifn} must be 1-10"));
        }
        if w.iter().any(|(n, _, _, _): &(String, String, bool, u8)| *n == ifn) {
            return Err(format!("{ifn} is listed twice"));
        }
        w.push((ifn, x.gateway.clone(), false, x.weight));
    }
    let addrs = addresses(r)?;
    for x in &mut w {
        let (g, ip) = gateway(&x.1, &x.0, &addrs)?;
        (x.1, x.2) = (g, ip.is_some());
    }
    // what is there already
    for path in [MANGLE, ROUTE, TABLE, FILTER, ADDR_LIST] {
        if tagged(r, path, PCC)? {
            return Err("weighted load balancing is already set up by tikontrol: turn it off first".into());
        }
    }
    let mangle = r.run(&Cmd::new(&format!("{MANGLE}/print")).proplist(&["chain", "action", "passthrough", "per-connection-classifier", "disabled", "dynamic", "comment"]))?;
    // ours go at the end of mangle: a rule that marks too, or ends prerouting before them (accept, passthrough=no), fights them
    let clash = mangle
        .iter()
        .filter(|x| !off(x) && x.get("dynamic").is_none_or(|d| d != "true") && x.get("comment").is_none_or(|c| c != PCC))
        .filter(|x| {
            let act = x.get("action").map(String::as_str);
            let stops = x.get("chain").is_some_and(|c| c == "prerouting") && (act == Some("accept") || x.get("passthrough").is_some_and(|p| p == "false" || p == "no"));
            stops || matches!(act, Some("mark-connection" | "mark-routing")) || x.get("per-connection-classifier").is_some_and(|v| !v.is_empty())
        })
        .count();
    if clash > 0 {
        return Err(format!("{clash} mangle rule{} already mark{} connections or routing, or end prerouting before tikontrol's rules would run: two sets of marks would fight. Remove or disable {} first", if clash == 1 { "" } else { "s" }, if clash == 1 { "s" } else { "" }, if clash == 1 { "it" } else { "them" }));
    }
    let members = wan_members(r)?;
    for (ifn, ..) in &w {
        if !members.contains(ifn) {
            return Err(format!("{ifn} is not in the WAN interface list: without it its traffic isn't masqueraded or firewalled as WAN. Add it first (Second WAN)"));
        }
    }
    let tables = r.run(&Cmd::new(&format!("{TABLE}/print")).proplist(&["name"]))?;
    for (ifn, ..) in &w {
        let t = format!("tik-pcc-{ifn}");
        if tables.iter().any(|x| x.get("name") == Some(&t)) {
            return Err(format!("a routing table {t} exists already: remove it first"));
        }
    }
    let names: Vec<String> = w.iter().map(|(ifn, ..)| format!("tik-pcc-{ifn}")).collect();
    let tag = || ("comment", PCC.to_string());
    let mut ops = vec![];
    for t in &names {
        ops.push(Op::add(TABLE, vec![("name", t.clone()), ("fib", String::new()), tag()]));
    }
    // each WAN's table: its own gateway first, the others as backup so a dead WAN doesn't strand its connections
    for (i, t) in names.iter().enumerate() {
        for (j, (_, g, ip, _)) in w.iter().enumerate() {
            // an IPv4 gateway is resolved in the main table, where the WAN's connected route is (RouterOS 7 `@main`)
            let mut a = vec![("dst-address", "0.0.0.0/0".to_string()), ("gateway", g.clone()), ("distance", if i == j { 1 } else { 2 + j }.to_string()), ("routing-table", t.clone())];
            if *ip {
                a.push(("check-gateway", "ping".into()));
            }
            a.push(tag());
            ops.push(Op::add(ROUTE, a));
        }
    }
    for d in local_nets(&addrs, &members) {
        ops.push(Op::add(ADDR_LIST, vec![("list", LOCAL_LIST.into()), ("address", d), tag()]));
    }
    // FastTracked packets skip mangle and would leave by the main table: keep marked connections out of FastTrack
    let filter = r.run(&Cmd::new(&format!("{FILTER}/print")).proplist(&[".id", "chain", "action", "disabled"]))?;
    let fasttrack = filter.iter().find(|x| x.get("action").is_some_and(|a| a == "fasttrack-connection") && !off(x)).and_then(|x| x.get(".id")).cloned();
    if let Some(id) = &fasttrack {
        for t in &names {
            ops.push(Op::add(FILTER, vec![("chain", "forward".into()), ("connection-state", "established,related".into()), ("connection-mark", t.clone()), ("action", "accept".into()), ("place-before", id.clone()), tag()]));
        }
    }
    let total = w.iter().map(|x| u32::from(x.3)).sum::<u32>();
    // connections that come in on a WAN answer through it
    for ((ifn, ..), t) in w.iter().zip(&names) {
        ops.push(Op::add(MANGLE, vec![("chain", "prerouting".into()), ("in-interface", ifn.clone()), ("connection-state", "new".into()), ("connection-mark", "no-mark".into()), ("action", "mark-connection".into()), ("new-connection-mark", t.clone()), ("passthrough", "yes".into()), tag()]));
    }
    // new connections from the LAN to the internet, spread by weight; both-addresses keeps a device and a server on one WAN
    for (k, i) in buckets(&w.iter().map(|x| x.3).collect::<Vec<_>>()).into_iter().enumerate() {
        ops.push(Op::add(MANGLE, vec![
            ("chain", "prerouting".into()), ("in-interface-list", "!WAN".into()), ("connection-state", "new".into()), ("connection-mark", "no-mark".into()), ("dst-address-type", "!local".into()), ("dst-address-list", format!("!{LOCAL_LIST}")),
            ("per-connection-classifier", format!("both-addresses:{total}/{k}")), ("action", "mark-connection".into()), ("new-connection-mark", names[i].clone()), ("passthrough", "yes".into()), tag(),
        ]));
    }
    for t in &names {
        ops.push(Op::add(MANGLE, vec![("chain", "prerouting".into()), ("in-interface-list", "!WAN".into()), ("connection-mark", t.clone()), ("action", "mark-routing".into()), ("new-routing-mark", t.clone()), ("passthrough", "no".into()), tag()]));
        ops.push(Op::add(MANGLE, vec![("chain", "output".into()), ("connection-mark", t.clone()), ("action", "mark-routing".into()), ("new-routing-mark", t.clone()), ("passthrough", "no".into()), tag()]));
    }
    let split = w.iter().map(|(ifn, _, _, wt)| format!("{ifn} {wt}")).collect::<Vec<_>>().join(" : ");
    let mut p = with(plan(format!("Weighted load balancing {split}"), Risk::High, ops, removal()), &[
        HIGH_WAN,
        "Per connection: every connection between a device and a server stays on one WAN, so logins and downloads don't jump between public IPs. One download still uses one WAN.",
        "If a WAN's gateway changes (DHCP from the ISP), its routes keep the old one: turn this off and on again with the new gateway.",
        "IPv4 only: IPv6 connections keep using the main routing table.",
    ]);
    if fasttrack.is_some() {
        p.warnings.push("Balanced connections are kept out of FastTrack (the rules go right before it), which costs CPU on fast lines.".into());
    }
    if r.run(&Cmd::new(&format!("{ROUTE}/print")).proplist(&["comment"]))?.iter().any(|x| x.get("comment").is_some_and(|c| c.starts_with("tik:failover:"))) {
        p.warnings.push("A second WAN (failover or load balancing) from tikontrol is still set: it keeps deciding for the router's own traffic and for LAN traffic that isn't balanced.".into());
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ros::queries::tests::{row, Fake};
    use serde_json::json;

    fn ok(v: Value, f: &mut Fake) -> Plan {
        compile(&v, f).expect("own kind").expect("compiles")
    }
    fn err(v: Value, f: &mut Fake) -> String {
        compile(&v, f).expect("own kind").expect_err("refused")
    }

    /// Two WANs (ether1 198.51.100.0/24, ether2 203.0.113.0/24, pppoe-out1), a LAN bridge, FastTrack on.
    fn wans() -> Fake {
        let mut f = Fake::default();
        f.answers.insert("/interface/list/member/print".into(), Ok(vec![
            row(&[("list", "WAN"), ("interface", "ether1")]), row(&[("list", "WAN"), ("interface", "ether2")]), row(&[("list", "WAN"), ("interface", "pppoe-out1")]),
            row(&[("list", "WAN"), ("interface", "ether9"), ("disabled", "true")]), row(&[("list", "LAN"), ("interface", "bridge")]),
        ]));
        f.answers.insert("/ip/address/print".into(), Ok(vec![
            row(&[("address", "198.51.100.10/24"), ("interface", "ether1")]), row(&[("address", "203.0.113.20/24"), ("interface", "ether2")]),
            row(&[("address", "192.168.88.1/24"), ("interface", "bridge")]), row(&[("address", "192.0.2.1/28"), ("interface", "vlan30")]),
            row(&[("address", "192.0.2.129/25"), ("interface", "vlan40"), ("disabled", "true")]),
        ]));
        f.answers.insert("/ip/firewall/filter/print".into(), Ok(vec![row(&[(".id", "*3"), ("chain", "forward"), ("action", "accept")]), row(&[(".id", "*4"), ("chain", "forward"), ("action", "fasttrack-connection")])]));
        f.answers.insert("/ip/firewall/mangle/print".into(), Ok(vec![
            row(&[("chain", "forward"), ("action", "change-mss"), ("passthrough", "true"), ("comment", "tik:mss:ether1")]),
            row(&[("chain", "prerouting"), ("action", "mark-routing"), ("disabled", "true"), ("comment", "old")]),
        ]));
        f
    }

    #[test]
    fn probe_icmp_pinned_and_removed_exactly() {
        let mut f = wans();
        let p = ok(json!({"kind":"wan-probe","interface":"ether2","host":"192.0.2.200","gateway":"203.0.113.1","loss_pct":20,"latency_ms":150}), &mut f);
        assert_eq!(p.cli(), [
            "/ip/route/add dst-address=192.0.2.200/32 gateway=\"203.0.113.1%ether2\" comment=tik:probe:ether2:192.0.2.200",
            "/ip/route/add dst-address=192.0.2.200/32 blackhole distance=254 comment=tik:probe:ether2:192.0.2.200",
            "/tool/netwatch/add host=192.0.2.200 type=icmp interval=10s thr-loss-percent=20 thr-avg=150ms comment=tik:probe:ether2:192.0.2.200",
        ]);
        assert_eq!(p.undo_cli(), [r#"/tool/netwatch/remove [find comment="tik:probe:ether2:192.0.2.200"]"#, r#"/ip/route/remove [find comment="tik:probe:ether2:192.0.2.200"]"#]);
        assert_eq!(p.risk, Risk::Low);
        assert!(p.warnings.iter().any(|w| w.contains("All traffic to 192.0.2.200")));
        // unpinned: no route, any target, and the warning says what it measures
        let u = ok(json!({"kind":"wan-probe","interface":"ether1","host":"192.0.2.1","interval":"30s"}), &mut f);
        assert_eq!(u.cli(), ["/tool/netwatch/add host=192.0.2.1 type=icmp interval=30s comment=tik:probe:ether1:192.0.2.1"]);
        assert!(u.warnings.iter().any(|w| w.contains("main routing table")));
        // remove: both routes and the check come back with their own fields only, the loss threshold without its %
        f.answers.insert("/tool/netwatch/print".into(), Ok(vec![
            row(&[("host", "192.0.2.200"), ("type", "icmp"), ("interval", "10s"), ("thr-loss-percent", "20%"), ("thr-avg", "150ms"), ("thr-tcp-conn-time", "10s"), ("disabled", "false"), ("comment", "tik:probe:ether2:192.0.2.200")]),
            row(&[("host", "192.0.2.9"), ("type", "icmp"), ("comment", "user's own")]),
        ]));
        f.answers.insert("/ip/route/print".into(), Ok(vec![
            row(&[("dst-address", "192.0.2.200/32"), ("gateway", "203.0.113.1%ether2"), ("distance", "1"), ("disabled", "false"), ("comment", "tik:probe:ether2:192.0.2.200")]),
            row(&[("dst-address", "192.0.2.200/32"), ("blackhole", ""), ("distance", "254"), ("disabled", "false"), ("comment", "tik:probe:ether2:192.0.2.200")]),
        ]));
        let rmv = ok(json!({"kind":"remove-wan-probe","interface":"ether2","host":"192.0.2.200"}), &mut f);
        assert_eq!(rmv.cli(), [r#"/tool/netwatch/remove [find comment="tik:probe:ether2:192.0.2.200"]"#, r#"/ip/route/remove [find comment="tik:probe:ether2:192.0.2.200"]"#]);
        assert_eq!(rmv.undo_cli(), [
            "/ip/route/add dst-address=192.0.2.200/32 gateway=\"203.0.113.1%ether2\" disabled=no comment=tik:probe:ether2:192.0.2.200",
            "/ip/route/add dst-address=192.0.2.200/32 blackhole distance=254 disabled=no comment=tik:probe:ether2:192.0.2.200",
            "/tool/netwatch/add host=192.0.2.200 type=icmp interval=10s thr-loss-percent=20 thr-avg=150ms disabled=no comment=tik:probe:ether2:192.0.2.200",
        ]);
        // the same probe twice, and a /32 someone else routes
        assert!(err(json!({"kind":"wan-probe","interface":"ether2","host":"192.0.2.200"}), &mut f).contains("exists already"));
        assert!(err(json!({"kind":"wan-probe","interface":"ether1","host":"192.0.2.200","gateway":"198.51.100.1"}), &mut f).contains("route to 192.0.2.200/32"));
        assert!(err(json!({"kind":"remove-wan-probe","interface":"ether2","host":"192.0.2.9"}), &mut f).contains("only probes"));
    }

    #[test]
    fn pinned_probe_targets_and_gateways_are_checked() {
        let mut f = wans();
        let probe = |host: &str, gw: &str| json!({"kind":"wan-probe","interface":"ether2","host":host,"gateway":gw});
        for host in ["10.1.2.3", "172.16.0.1", "192.168.1.1", "100.64.1.1", "169.254.1.1", "192.0.2.5"] {
            assert!(err(probe(host, "203.0.113.1"), &mut f).contains("public target"), "{host}");
        }
        assert!(err(probe("203.0.113.1", "203.0.113.1"), &mut f).contains("public target"), "inside its own network");
        assert!(err(probe("192.0.2.201", "198.51.100.1"), &mut f).contains("isn't in a network ether2"));
        assert!(err(probe("192.0.2.201", "ether1"), &mut f).contains("invalid gateway"));
        assert!(err(json!({"kind":"wan-probe","interface":"bridge","host":"192.0.2.201"}), &mut f).contains("not in the WAN interface list"));
        assert!(err(json!({"kind":"wan-probe","interface":"ether9","host":"192.0.2.201"}), &mut f).contains("not in the WAN interface list"), "a disabled member");
        // a point-to-point WAN by its own name, with a tcp-conn check
        let p = ok(json!({"kind":"wan-probe","interface":"pppoe-out1","host":"192.0.2.201","gateway":"pppoe-out1","type":"tcp-conn","port":443,"interval":"1m","latency_ms":300}), &mut f);
        assert_eq!(p.cli()[0], "/ip/route/add dst-address=192.0.2.201/32 gateway=pppoe-out1 comment=tik:probe:pppoe-out1:192.0.2.201");
        assert_eq!(p.cli()[2], "/tool/netwatch/add host=192.0.2.201 type=tcp-conn interval=1m port=443 thr-tcp-conn-time=300ms comment=tik:probe:pppoe-out1:192.0.2.201");
    }

    #[test]
    fn probe_tcp_and_validation() {
        let mut f = wans();
        f.answers.insert("/tool/netwatch/print".into(), Ok(vec![row(&[("host", "203.0.113.7"), ("type", "tcp-conn"), ("interval", "1m"), ("port", "443"), ("thr-avg", "100ms"), ("thr-tcp-conn-time", "300ms"), ("comment", "tik:probe:ether1:203.0.113.7")])]));
        let rmv = ok(json!({"kind":"remove-wan-probe","interface":"ether1","host":"203.0.113.7"}), &mut f);
        assert_eq!(rmv.undo_cli(), ["/tool/netwatch/add host=203.0.113.7 type=tcp-conn interval=1m port=443 thr-tcp-conn-time=300ms comment=tik:probe:ether1:203.0.113.7"], "no icmp field on a tcp-conn check");
        let g = &mut wans();
        for bad in [
            json!({"kind":"wan-probe","interface":"ether1","host":"203.0.113.7","type":"tcp-conn"}),
            json!({"kind":"wan-probe","interface":"ether1","host":"203.0.113.7","type":"tcp-conn","port":443,"loss_pct":10}),
            json!({"kind":"wan-probe","interface":"ether1","host":"203.0.113.7","port":443}),
            json!({"kind":"wan-probe","interface":"ether1","host":"203.0.113.7","type":"http-get"}),
            json!({"kind":"wan-probe","interface":"ether1","host":"203.0.113.7","interval":"1s"}),
            json!({"kind":"wan-probe","interface":"ether1","host":"203.0.113.7","interval":"2d"}),
            json!({"kind":"wan-probe","interface":"ether1","host":"203.0.113.7","loss_pct":0}),
            json!({"kind":"wan-probe","interface":"ether1","host":"203.0.113.7","latency_ms":9000}),
            json!({"kind":"wan-probe","interface":"ether1","host":"224.0.0.1"}),
            json!({"kind":"wan-probe","interface":"ether1","host":"example.net"}),
            json!({"kind":"wan-probe","interface":"ether1","host":"203.0.113.7","gateway":"a;b"}),
            json!({"kind":"wan-probe","interface":"ether/1","host":"203.0.113.7"}),
            json!({"kind":"wan-probe","interface":"ether 1","host":"203.0.113.7"}),
            json!({"kind":"wan-probe","interface":"ether1","host":"203.0.113.7","up_script":"x"}),
        ] {
            assert!(compile(&bad, g).unwrap().is_err(), "{bad}");
        }
    }

    #[test]
    fn weights_mark_by_bucket_and_undo_everything() {
        assert_eq!(buckets(&[2, 1]), [0, 0, 1]);
        assert_eq!(buckets(&[1, 3, 1]), [0, 1, 1, 1, 2]);
        let mut f = wans();
        let p = ok(json!({"kind":"wan-weights","wans":[{"interface":"ether1","gateway":"198.51.100.1","weight":2},{"interface":"ether2","gateway":"203.0.113.1","weight":1}]}), &mut f);
        assert_eq!(p.risk, Risk::High);
        let cli = p.cli();
        let has = |c: &str| cli.iter().any(|x| x == c);
        assert_eq!(cli[0], "/routing/table/add name=tik-pcc-ether1 fib comment=tik:pcc");
        assert!(has("/ip/route/add dst-address=0.0.0.0/0 gateway=\"198.51.100.1%ether1\" distance=1 routing-table=tik-pcc-ether1 check-gateway=ping comment=tik:pcc"));
        assert!(has("/ip/route/add dst-address=0.0.0.0/0 gateway=\"203.0.113.1%ether2\" distance=3 routing-table=tik-pcc-ether1 check-gateway=ping comment=tik:pcc"), "a backup in each table, 2 + its index");
        assert!(has("/ip/route/add dst-address=0.0.0.0/0 gateway=\"198.51.100.1%ether1\" distance=2 routing-table=tik-pcc-ether2 check-gateway=ping comment=tik:pcc"));
        assert!(has("/ip/firewall/filter/add chain=forward connection-state=established,related connection-mark=tik-pcc-ether2 action=accept place-before=*4 comment=tik:pcc"), "before FastTrack");
        let pcc: Vec<&String> = cli.iter().filter(|c| c.contains("per-connection-classifier")).collect();
        assert_eq!(pcc.len(), 3);
        assert!(pcc[0].contains("per-connection-classifier=both-addresses:3/0") && pcc[0].ends_with("new-connection-mark=tik-pcc-ether1 passthrough=yes comment=tik:pcc"));
        assert!(pcc[1].contains("both-addresses:3/1") && pcc[1].contains("new-connection-mark=tik-pcc-ether1"));
        assert!(pcc[2].contains("both-addresses:3/2") && pcc[2].contains("new-connection-mark=tik-pcc-ether2"));
        assert!(pcc[0].contains("in-interface-list=\"!WAN\" connection-state=new connection-mark=no-mark dst-address-type=\"!local\" dst-address-list=\"!tik-pcc-local\""));
        assert!(has("/ip/firewall/mangle/add chain=prerouting in-interface=ether2 connection-state=new connection-mark=no-mark action=mark-connection new-connection-mark=tik-pcc-ether2 passthrough=yes comment=tik:pcc"), "inbound stays on its WAN");
        assert!(has("/ip/firewall/mangle/add chain=output connection-mark=tik-pcc-ether1 action=mark-routing new-routing-mark=tik-pcc-ether1 passthrough=no comment=tik:pcc"));
        // private ranges, plus the public LAN 192.0.2.0/28 (not WAN, enabled); the WAN networks and a disabled address are not
        let list: Vec<&str> = cli.iter().filter_map(|c| c.strip_prefix("/ip/firewall/address-list/add list=tik-pcc-local address=")).map(|c| c.trim_end_matches(" comment=tik:pcc")).collect();
        assert_eq!(list, ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "192.0.2.0/28"]);
        // tables come first and go last
        assert_eq!(p.undo_cli(), [
            r#"/ip/firewall/mangle/remove [find comment="tik:pcc"]"#, r#"/ip/firewall/filter/remove [find comment="tik:pcc"]"#, r#"/ip/firewall/address-list/remove [find comment="tik:pcc"]"#,
            r#"/ip/route/remove [find comment="tik:pcc"]"#, r#"/routing/table/remove [find comment="tik:pcc"]"#,
        ]);
        assert!(p.warnings.iter().any(|w| w.contains("FastTrack")));
        assert!(p.warnings.iter().any(|w| w.contains("IPv6")));
        // a PPPoE WAN by its interface: no check-gateway
        let q = ok(json!({"kind":"wan-weights","wans":[{"interface":"ether1","gateway":"198.51.100.1","weight":1},{"interface":"pppoe-out1","gateway":"pppoe-out1","weight":1}]}), &mut wans());
        assert!(q.cli().contains(&"/ip/route/add dst-address=0.0.0.0/0 gateway=pppoe-out1 distance=1 routing-table=tik-pcc-pppoe-out1 comment=tik:pcc".to_string()));
    }

    #[test]
    fn weights_refuse_conflicts_and_bad_input() {
        let two = |a: &str, b: &str| json!({"kind":"wan-weights","wans":[{"interface":a,"gateway":"198.51.100.1","weight":1},{"interface":b,"gateway":"203.0.113.1","weight":1}]});
        let with_mangle = |r: Vec<crate::ros::conn::Row>| {
            let mut f = wans();
            f.answers.insert("/ip/firewall/mangle/print".into(), Ok(r));
            f
        };
        assert!(err(two("ether1", "ether2"), &mut with_mangle(vec![row(&[("chain", "prerouting"), ("action", "mark-connection"), ("comment", "my vpn split")])])).contains("1 mangle rule already marks"));
        assert!(err(two("ether1", "ether2"), &mut with_mangle(vec![row(&[("chain", "prerouting"), ("action", "accept"), ("per-connection-classifier", "src-address:2/0")])])).contains("mangle rule"));
        assert!(err(two("ether1", "ether2"), &mut with_mangle(vec![row(&[("chain", "prerouting"), ("action", "accept"), ("comment", "skip lan")])])).contains("end prerouting"));
        assert!(err(two("ether1", "ether2"), &mut with_mangle(vec![row(&[("chain", "prerouting"), ("action", "mark-packet"), ("passthrough", "false")])])).contains("end prerouting"));
        assert!(err(two("ether1", "ether2"), &mut with_mangle(vec![row(&[("chain", "prerouting"), ("action", "mark-routing"), ("comment", "tik:pbr:x")])])).contains("mangle rule"), "only tik:pcc is exempt");
        assert!(ok(two("ether1", "ether2"), &mut with_mangle(vec![row(&[("chain", "forward"), ("action", "accept"), ("passthrough", "false")])])).risk == Risk::High, "forward rules don't stop prerouting");
        let mut f = wans();
        f.answers.insert("/interface/list/member/print".into(), Ok(vec![row(&[("list", "WAN"), ("interface", "ether1")])]));
        assert!(err(two("ether1", "ether2"), &mut f).contains("ether2 is not in the WAN interface list"));
        assert!(err(two("ether1", "ether1"), &mut wans()).contains("twice"));
        assert!(err(two("ether2", "ether1"), &mut wans()).contains("isn't in a network ether2"), "gateways checked against their own WAN");
        let mut f = wans();
        f.answers.insert("/routing/table/print".into(), Ok(vec![row(&[("name", "tik-pcc-ether2")])]));
        assert!(err(two("ether1", "ether2"), &mut f).contains("routing table tik-pcc-ether2"));
        let mut f = wans();
        f.answers.insert("/ip/route/print".into(), Ok(vec![row(&[("comment", "tik:pcc")])]));
        assert!(err(two("ether1", "ether2"), &mut f).contains("already set up"));
        let g = &mut wans();
        for bad in [
            json!({"kind":"wan-weights","wans":[{"interface":"ether1","gateway":"198.51.100.1","weight":1}]}),
            json!({"kind":"wan-weights","wans":[{"interface":"ether1","gateway":"198.51.100.1","weight":0},{"interface":"ether2","gateway":"203.0.113.1","weight":1}]}),
            json!({"kind":"wan-weights","wans":[{"interface":"ether1","gateway":"198.51.100.1","weight":11},{"interface":"ether2","gateway":"203.0.113.1","weight":1}]}),
            json!({"kind":"wan-weights","wans":[{"interface":"ether1","gateway":"a\"b","weight":1},{"interface":"ether2","gateway":"203.0.113.1","weight":1}]}),
            json!({"kind":"wan-weights","wans":[{"interface":"ether1","gateway":"198.51.100.1","weight":1,"x":1},{"interface":"ether2","gateway":"203.0.113.1","weight":1}]}),
            json!({"kind":"wan-weights","wans":[{"interface":"ether 1","gateway":"198.51.100.1","weight":1},{"interface":"ether2","gateway":"203.0.113.1","weight":1}]}),
        ] {
            assert!(compile(&bad, g).unwrap().is_err(), "{bad}");
        }
        // an earlier tikontrol second WAN still decides for unbalanced traffic; the route query isn't trusted to filter
        let mut f = wans();
        f.answers.insert("/ip/route/print".into(), Ok(vec![row(&[("comment", "defconf")])]));
        assert!(!ok(two("ether1", "ether2"), &mut f).warnings.iter().any(|w| w.contains("second WAN")), "a non-matching row");
        f.answers.insert("/ip/route/print".into(), Ok(vec![row(&[("comment", "defconf")]), row(&[("comment", "tik:failover:ether2")])]));
        assert!(ok(two("ether1", "ether2"), &mut f).warnings.iter().any(|w| w.contains("second WAN")));
    }

    #[test]
    fn weights_removed_with_exact_undo() {
        let mut f = Fake::default();
        f.answers.insert("/routing/table/print".into(), Ok(vec![row(&[("name", "main")]), row(&[("name", "tik-pcc-ether1"), ("comment", "tik:pcc")])]));
        f.answers.insert("/ip/route/print".into(), Ok(vec![row(&[("dst-address", "0.0.0.0/0"), ("gateway", "198.51.100.1%ether1"), ("distance", "1"), ("routing-table", "tik-pcc-ether1"), ("check-gateway", "ping"), ("disabled", "false"), ("comment", "tik:pcc")]), row(&[("dst-address", "0.0.0.0/0"), ("comment", "defconf")])]));
        f.answers.insert("/ip/firewall/address-list/print".into(), Ok(vec![row(&[("list", "tik-pcc-local"), ("address", "10.0.0.0/8"), ("comment", "tik:pcc")])]));
        f.answers.insert("/ip/firewall/filter/print".into(), Ok(vec![
            row(&[(".id", "*1"), ("chain", "forward"), ("action", "accept"), ("comment", "defconf")]),
            row(&[(".id", "*9"), ("chain", "forward"), ("connection-state", "established,related"), ("connection-mark", "tik-pcc-ether1"), ("action", "accept"), ("disabled", "false"), ("comment", "tik:pcc")]),
            row(&[(".id", "*4"), ("chain", "forward"), ("action", "fasttrack-connection"), ("comment", "defconf")]),
        ]));
        f.answers.insert("/ip/firewall/mangle/print".into(), Ok(vec![row(&[("chain", "prerouting"), ("in-interface-list", "!WAN"), ("connection-state", "new"), ("connection-mark", "no-mark"), ("per-connection-classifier", "both-addresses:2/0"), ("action", "mark-connection"), ("new-connection-mark", "tik-pcc-ether1"), ("passthrough", "true"), ("comment", "tik:pcc")])]));
        let p = ok(json!({"kind":"remove-wan-weights"}), &mut f);
        assert_eq!(p.cli()[0], r#"/ip/firewall/mangle/remove [find comment="tik:pcc"]"#);
        assert_eq!(p.undo_cli(), [
            "/routing/table/add name=tik-pcc-ether1 fib comment=tik:pcc",
            "/ip/route/add dst-address=0.0.0.0/0 gateway=\"198.51.100.1%ether1\" routing-table=tik-pcc-ether1 check-gateway=ping disabled=no comment=tik:pcc",
            "/ip/firewall/address-list/add list=tik-pcc-local address=10.0.0.0/8 comment=tik:pcc",
            "/ip/firewall/filter/add chain=forward connection-state=established,related connection-mark=tik-pcc-ether1 action=accept disabled=no place-before=*4 comment=tik:pcc",
            "/ip/firewall/mangle/add chain=prerouting in-interface-list=\"!WAN\" connection-state=new connection-mark=no-mark per-connection-classifier=both-addresses:2/0 action=mark-connection new-connection-mark=tik-pcc-ether1 passthrough=yes comment=tik:pcc",
        ]);
        assert!(err(json!({"kind":"remove-wan-weights"}), &mut Fake::default()).contains("isn't set up"));
    }

    #[test]
    fn plans_pass_the_final_checks() {
        let p = crate::apply::compile_value(&json!({"kind":"wan-weights","wans":[{"interface":"ether1","gateway":"198.51.100.1","weight":3},{"interface":"ether2","gateway":"203.0.113.1","weight":2}]}), &mut wans()).unwrap();
        assert!(crate::apply::revert_script("t1", &p).is_ok());
        let p = crate::apply::compile_value(&json!({"kind":"wan-probe","interface":"ether2","host":"192.0.2.200","gateway":"203.0.113.1"}), &mut wans()).unwrap();
        assert!(crate::apply::revert_script("t2", &p).is_ok());
        assert!(compile(&json!({"kind":"wan-failover"}), &mut Fake::default()).is_none());
    }
}
