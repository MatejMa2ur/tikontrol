//! Networks and ports (docs/FEATURES.md "Networks", "Ports", "Profiles: Port profiles").
//!
//! `create-network` is PLAN §0.6 rule 1: one form (name, VLAN, subnet, DHCP, isolation) becomes the
//! VLAN interface, bridge VLAN entry, address, pool, DHCP server and network, interface-list member and
//! isolation rules, all tagged `tik:net:<name>` so the inverse removes exactly them, in reverse order.
//! Bridge VLAN filtering is never switched on as a side effect (docs/FEASIBILITY.md: lockout); it is its
//! own high-risk intent, `set-vlan-filtering`. `dhcpv6-server` adds stateful DHCPv6 on a network that
//! already has an IPv6 prefix from a pool (tagged `tik:dhcpv6:<interface>`).

use crate::apply::{cidr, ipv4, plan, ros_name, yn, Op, Plan, Risk};
use crate::ros::cmd::Cmd;
use crate::ros::conn::{Router, Row};
use serde::Deserialize;
use std::net::Ipv4Addr;

const VLAN_IF: &str = "/interface/vlan";
const BVLAN: &str = "/interface/bridge/vlan";
const BRIDGE: &str = "/interface/bridge";
const BPORT: &str = "/interface/bridge/port";
const ADDR: &str = "/ip/address";
const LIST: &str = "/interface/list";
const MEMBER: &str = "/interface/list/member";
const POOL: &str = "/ip/pool";
const DHCPS: &str = "/ip/dhcp-server";
const DHCPN: &str = "/ip/dhcp-server/network";
const DHCPO: &str = "/ip/dhcp-server/option";
const V6ADDR: &str = "/ipv6/address";
const V6DHCPS: &str = "/ipv6/dhcp-server";
pub(crate) const FILTER: &str = "/ip/firewall/filter";

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum N {
    CreateNetwork {
        name: String,
        vlan: u16,
        #[serde(default)]
        subnet: String,
        /// a VLAN that only crosses the switch: no router address, no DHCP (the gateway is another device or none)
        #[serde(default)]
        l2_only: bool,
        #[serde(default = "yes")]
        dhcp: bool,
        /// "10.0.30.10-10.0.30.200"; empty = .10 to the last host
        #[serde(default)]
        range: String,
        #[serde(default)]
        lease_time: String,
        #[serde(default)]
        dns: Vec<String>,
        #[serde(default)]
        domain: String,
        /// same as `isolation: "both"` (kept for older clients)
        #[serde(default)]
        isolated: bool,
        /// "none", "both" or "one-way" (others reach it, it can't reach them); default from `isolated` / `guest`
        #[serde(default)]
        isolation: Option<String>,
        #[serde(default)]
        guest: bool,
        #[serde(default = "yes")]
        internet: bool,
        /// interface list for the new VLAN; empty = LAN
        #[serde(default)]
        list: String,
        #[serde(default)]
        bridge: String,
        /// IPv6 pool (from prefix delegation) to hand out on the VLAN with SLAAC; empty = no IPv6
        #[serde(default)]
        ipv6_pool: String,
    },
    RemoveNetwork { name: String },
    /// Change the isolation of a network tikontrol created: "none", "both" or "one-way".
    SetNetworkIsolation { name: String, isolation: String },
    SetVlanFiltering { bridge: String, enabled: bool },
    SetDhcpLease { server: String, lease_time: String },
    SetDhcpRange { pool: String, range: String },
    SetDhcpNetwork {
        address: String,
        #[serde(default)]
        gateway: String,
        #[serde(default)]
        dns: Vec<String>,
        /// DNS search domain for the network; Some("") clears it
        domain: Option<String>,
    },
    /// SLAAC on a LAN interface from a delegated IPv6 pool; empty pool removes ours.
    Ipv6Lan { interface: String, pool: String },
    DhcpOption {
        name: String,
        code: u8,
        /// text | ip | hex
        value_type: String,
        value: String,
        /// optional DHCP network (cidr) to attach the option to
        #[serde(default)]
        network: String,
    },
    RemoveDhcpOption { name: String },
    /// Stateful DHCPv6 on a LAN interface from the IPv6 pool its address already comes from.
    Dhcpv6Server { interface: String },
    RemoveDhcpv6Server { interface: String },
    SetMdnsRepeat { interfaces: Vec<String> },
    SetIgmpSnooping { bridge: String, enabled: bool },
    SetPortEnabled { interface: String, enabled: bool },
    SetPortSpeed { interface: String, speed: String },
    SetBridgePort { interface: String, pvid: u16, frame_types: String },
    PortProfile {
        interface: String,
        #[serde(default = "pvid1")]
        pvid: u16,
        #[serde(default)]
        tagged: Vec<u16>,
    },
    SetPoe { interface: String, mode: String },
    /// Cuts PoE power on a port for a few seconds to restart the device behind it.
    PoePowerCycle { interface: String, #[serde(default = "poe_secs")] seconds: u8 },
    /// Internet (anything out of the WAN list) on or off for the devices behind one router interface.
    SetInternetAccess { interface: String, enabled: bool },
    /// The router's NTP server on; `dhcp` also hands each DHCP network its gateway as NTP server (option 42)
    /// where none is set. Off turns the server off and clears DHCP NTP servers that point at the network's own gateway.
    NtpServer {
        enabled: bool,
        #[serde(default)]
        dhcp: bool,
    },
    /// Ping an address before leasing it, and skip it when something answers.
    SetDhcpConflictDetection { server: String, enabled: bool },
    /// Forward DHCP on `interface` to a DHCP server elsewhere (`server`), with this router as relay agent.
    DhcpRelay { interface: String, server: String },
    RemoveDhcpRelay { interface: String },
    /// Rogue DHCP server detection on a network this router serves: `/ip/dhcp-server/alert` with the
    /// router's own MAC on that interface as the valid server. Off removes only ours.
    DhcpAlert { interface: String, enabled: bool },
}

fn yes() -> bool {
    true
}
fn pvid1() -> u16 {
    1
}

const KINDS: &[&str] = &[
    "create-network",
    "remove-network",
    "set-network-isolation",
    "set-vlan-filtering",
    "set-dhcp-lease",
    "set-dhcp-range",
    "set-dhcp-network",
    "ipv6-lan",
    "dhcp-option",
    "remove-dhcp-option",
    "dhcpv6-server",
    "remove-dhcpv6-server",
    "set-mdns-repeat",
    "set-igmp-snooping",
    "set-port-enabled",
    "set-port-speed",
    "set-bridge-port",
    "port-profile",
    "set-poe",
    "poe-power-cycle",
    "set-internet-access",
    "ntp-server",
    "set-dhcp-conflict-detection",
    "dhcp-relay",
    "remove-dhcp-relay",
    "dhcp-alert",
];

const NTPS: &str = "/system/ntp/server";
const RELAY: &str = "/ip/dhcp-relay";
const ALERT: &str = "/ip/dhcp-server/alert";

pub fn compile(v: &serde_json::Value, r: &mut dyn Router) -> Option<Result<Plan, String>> {
    let kind = v.get("kind")?.as_str()?;
    if !KINDS.contains(&kind) {
        return None;
    }
    Some(serde_json::from_value::<N>(v.clone()).map_err(|e| format!("invalid {kind} intent: {e}")).and_then(|i| build(&i, r)))
}

// ---- shared helpers (also used by `security`) ----

pub(crate) fn truthy(v: Option<&String>) -> bool {
    v.is_some_and(|s| s == "true" || s == "yes")
}

/// Short identifier used inside RouterOS names: letters, digits, - and _.
pub(crate) fn slug(s: &str) -> Result<String, String> {
    let s = s.trim();
    let ok = !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    ok.then(|| s.to_string()).ok_or_else(|| format!("invalid name {s:?} (letters, digits, - and _, at most 32)"))
}

/// Interface / list / bridge names as RouterOS shows them.
pub(crate) fn ifname(s: &str) -> Result<String, String> {
    let s = s.trim();
    let ok = !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
    ok.then(|| s.to_string()).ok_or_else(|| format!("invalid interface name {s:?}"))
}

/// RouterOS duration: `30m`, `1d`, `1d2h`, `00:10:00`.
pub(crate) fn duration(s: &str) -> Result<String, String> {
    let s = s.trim();
    let ok = !s.is_empty() && s.len() <= 16 && s.as_bytes()[0].is_ascii_digit() && s.bytes().all(|b| b.is_ascii_digit() || b"wdhms:".contains(&b));
    ok.then(|| s.to_string()).ok_or_else(|| format!("invalid duration {s:?} (e.g. 1d, 30m)"))
}

pub(crate) fn print(r: &mut dyn Router, path: &str, props: &[&str], q: Option<(&str, &str)>) -> Result<Vec<Row>, String> {
    let mut c = Cmd::new(&format!("{path}/print")).proplist(props);
    if let Some((k, v)) = q {
        c = c.query(k, v);
    }
    r.run(&c)
}

/// `.id` of the first rule of a chain, to place ours before FastTrack and "accept established". Dynamic rules
/// (the counters RouterOS shows for FastTrack) can't be an anchor and are skipped.
pub(crate) fn first_rule(r: &mut dyn Router, path: &str, chain: &str) -> Result<Option<String>, String> {
    Ok(print(r, path, &[".id", "chain", "dynamic"], Some(("chain", chain)))?
        .iter()
        .find(|x| x.get("chain").is_none_or(|c| c == chain) && !truthy(x.get("dynamic")))
        .and_then(|x| x.get(".id"))
        .cloned())
}

pub(crate) fn remove(path: &'static str, comment: &str) -> Op {
    Op::on(path, "remove", "comment", comment, vec![])
}

/// Re-creates the rows tagged `comment` on `path` (the inverse of removing them).
pub(crate) fn rebuild(r: &mut dyn Router, path: &'static str, fields: &[&'static str], comment: &str) -> Result<Vec<Op>, String> {
    let mut props = fields.to_vec();
    props.push("comment");
    // compared here too: a query that a router (or a test double) ignores must never pull in other rows
    let rows = print(r, path, &props, Some(("comment", comment)))?;
    Ok(rows
        .iter()
        .filter(|row| row.get("comment").is_some_and(|c| c == comment))
        .map(|row| Op::add(path, fields.iter().filter_map(|k| row.get(*k).filter(|v| !v.is_empty()).map(|v| (*k, v.clone()))).chain([("comment", comment.to_string())]).collect()))
        .collect())
}

/// Undo for a list of adds: remove each tagged path once, in reverse order.
pub(crate) fn undo_adds(ops: &[Op], comment: &str) -> Vec<Op> {
    let mut seen: Vec<&'static str> = vec![];
    for op in ops.iter().rev() {
        if op.verb == "add" && !seen.contains(&op.path) {
            seen.push(op.path);
        }
    }
    seen.into_iter().map(|p| remove(p, comment)).collect()
}

fn ip(a: u32) -> String {
    Ipv4Addr::from(a).to_string()
}

/// Private network address with prefix /16../29 → (network, prefix).
fn subnet(s: &str) -> Result<(u32, u8), String> {
    let c = cidr(s)?;
    let (a, n) = c.split_once('/').ok_or("invalid subnet")?;
    let n: u8 = n.parse().map_err(|_| "invalid subnet")?;
    if !(16..=29).contains(&n) {
        return Err("subnet prefix must be /16 to /29".into());
    }
    let a = u32::from(ipv4(a)?);
    let mask = u32::MAX << (32 - n);
    if a & !mask != 0 {
        return Err(format!("use the network address, e.g. {}/{n}", ip(a & mask)));
    }
    if !Ipv4Addr::from(a).is_private() {
        return Err("networks must use a private range (10/8, 172.16/12, 192.168/16)".into());
    }
    Ok((a, n))
}

fn hosts(net: u32, n: u8) -> (u32, u32) {
    let bcast = net | !(u32::MAX << (32 - n));
    (net + 1, bcast - 1)
}

fn range_in(s: &str, net: u32, n: u8, gw: u32) -> Result<String, String> {
    let (lo, hi) = hosts(net, n);
    let (a, b) = s.split_once('-').ok_or("range must look like 10.0.30.10-10.0.30.200")?;
    let (a, b) = (u32::from(ipv4(a)?), u32::from(ipv4(b)?));
    if a > b || a < lo || b > hi || (a..=b).contains(&gw) {
        return Err("range must be inside the subnet and must not include the gateway".into());
    }
    Ok(format!("{}-{}", ip(a), ip(b)))
}

fn dns_list(v: &[String]) -> Result<String, String> {
    if v.len() > 3 {
        return Err("at most 3 DNS servers".into());
    }
    Ok(v.iter().map(|s| ipv4(s).map(|a| a.to_string())).collect::<Result<Vec<_>, _>>()?.join(","))
}

fn overlaps(a: (u32, u8), b: (u32, u8)) -> bool {
    let n = a.1.min(b.1);
    let m = if n == 0 { 0 } else { u32::MAX << (32 - n) };
    a.0 & m == b.0 & m
}

const NET_PARTS: &[(&str, &[&str])] = &[
    (VLAN_IF, &["name", "interface", "vlan-id"]),
    (BVLAN, &["bridge", "vlan-ids", "tagged"]),
    (ADDR, &["address", "interface"]),
    (LIST, &["name"]),
    (POOL, &["name", "ranges"]),
    (DHCPS, &["name", "interface", "address-pool", "lease-time"]),
    (DHCPN, &["address", "gateway", "dns-server", "domain"]),
    (MEMBER, &["list", "interface"]),
    (FILTER, ISO_FIELDS),
    (V6ADDR, &["interface", "from-pool", "advertise"]),
];

/// An existing IPv6 pool (made by a DHCPv6 client with prefix delegation).
fn v6_pool(r: &mut dyn Router, pool: &str) -> Result<String, String> {
    let p = slug(pool)?;
    if print(r, "/ipv6/pool", &["name"], Some(("name", &p)))?.is_empty() {
        return Err(format!("no IPv6 pool {p}: turn on IPv6 on the WAN first (Internet)"));
    }
    Ok(p)
}

/// How a network is fenced off from the other (non-WAN) networks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Iso {
    None,
    Both,
    /// others reach it and get replies; it can't open new connections to them (IoT)
    OneWay,
}

fn iso(s: &str) -> Result<Iso, String> {
    match s {
        "none" => Ok(Iso::None),
        "both" => Ok(Iso::Both),
        "one-way" => Ok(Iso::OneWay),
        _ => Err("isolation must be none, both or one-way".into()),
    }
}

fn iso_label(m: Iso) -> &'static str {
    match m {
        Iso::None => "can reach other networks",
        Iso::Both => "isolated both ways",
        Iso::OneWay => "others can reach it, it can't reach them",
    }
}

const ISO_FIELDS: &[&str] = &["chain", "in-interface", "out-interface", "in-interface-list", "out-interface-list", "connection-state", "action", "disabled", "log", "log-prefix"];
const V6FILTER: &str = "/ipv6/firewall/filter";

/// Whether `ifn` has a non-link-local IPv6 address. No IPv6 package: no.
fn has_v6(r: &mut dyn Router, ifn: &str) -> bool {
    print(r, V6ADDR, &["interface", "address"], Some(("interface", ifn))).unwrap_or_default().iter().any(|a| a.get("interface").is_some_and(|i| i == ifn) && !a.get("address").is_some_and(|x| x.starts_with("fe80")))
}

/// Whether `path` holds a row tagged `tag` (compared here, not trusted to the query). A missing menu: no.
fn has_tag(r: &mut dyn Router, path: &str, tag: &str) -> bool {
    print(r, path, &["comment"], Some(("comment", tag))).unwrap_or_default().iter().any(|x| x.get("comment").is_some_and(|t| t == tag))
}

/// Each add with its tag, and notes for the plan.
type Fences = (Vec<(Op, String)>, Vec<String>);

/// IPv6 copies of the IPv4 fences on `ifn` that have none yet: its tikontrol isolation (tagged `tik:netiso:<name>`,
/// so `set-network-isolation` and `remove-network` handle them) and tikontrol's "no internet" rule (same tag as the
/// IPv4 one). Returns each add with its tag, and notes for the plan.
fn v6_fences(r: &mut dyn Router, ifn: &str) -> Result<Fences, String> {
    let mut out = vec![];
    let mut notes = vec![];
    let net = print(r, VLAN_IF, &["name", "comment"], Some(("name", ifn)))?
        .into_iter()
        .find(|v| v.get("name").is_some_and(|n| n == ifn))
        .and_then(|v| v.get("comment").and_then(|t| t.strip_prefix("tik:net:")).map(String::from));
    let mut fields = vec!["comment", "dynamic"];
    fields.extend_from_slice(ISO_FIELDS);
    let v4: Vec<Row> = print(r, FILTER, &fields, Some(("chain", "forward")))?.into_iter().filter(|x| x.get("chain").is_none_or(|c| c == "forward") && !truthy(x.get("dynamic")) && !truthy(x.get("disabled"))).collect();
    let v6: Vec<Row> = print(r, V6FILTER, &["comment"], None).unwrap_or_default();
    let v6_has = |t: &str| v6.iter().any(|x| x.get("comment").is_some_and(|c| c == t));
    let first6 = if v4.is_empty() { None } else { first_rule(r, V6FILTER, "forward")? };
    let at = |mut a: Vec<(&'static str, String)>, tag: &str| {
        if let Some(id) = &first6 {
            a.push(("place-before", id.clone()));
        }
        a.push(("comment", tag.to_string()));
        a
    };
    if let Some(name) = &net {
        let (c, ci) = (format!("tik:net:{name}"), format!("tik:netiso:{name}"));
        let ours: Vec<&Row> = v4.iter().filter(|x| x.get("comment").is_some_and(|t| *t == c || *t == ci) && is_iso_rule(x, ifn)).collect();
        let mode = current_iso(&ours, ifn);
        if mode != Iso::None && !v6_has(&c) && !v6_has(&ci) {
            for rule in iso_rules(ifn, mode) {
                out.push((Op::add(V6FILTER, at(rule, &ci)), ci.clone()));
            }
            notes.push(format!("The network is {}: the same rules go into the IPv6 firewall.", iso_label(mode)));
        }
    }
    let nowan = format!("tik:nowan:{ifn}");
    if v4.iter().any(|x| x.get("comment") == Some(&nowan)) && !v6_has(&nowan) {
        let rule = vec![("chain", "forward".to_string()), ("in-interface", ifn.to_string()), ("out-interface-list", "WAN".into()), ("connection-state", "new".into()), ("action", "drop".into())];
        out.push((Op::add(V6FILTER, at(rule, &nowan)), nowan.clone()));
        notes.push("Internet is off on this network: IPv6 gets the same block.".into());
    }
    Ok((out, notes))
}

/// Replaces the isolation rules of `ifn` on one filter table (IPv4 or IPv6) with those of `mode`, tagged `ci`.
/// Returns the ops, their exact inverse and the mode found (enabled rules only). Nothing to do: empty ops.
fn iso_swap(r: &mut dyn Router, path: &'static str, ifn: &str, c: &str, ci: &str, mode: Iso) -> Result<(Vec<Op>, Vec<Op>, Iso), String> {
    let mut fields = vec![".id", "comment", "dynamic"];
    fields.extend_from_slice(ISO_FIELDS);
    let rows: Vec<Row> = print(r, path, &fields, Some(("chain", "forward")))?.into_iter().filter(|x| x.get("chain").is_none_or(|c| c == "forward") && !truthy(x.get("dynamic"))).collect();
    let is_old = |x: &Row| x.get("comment").is_some_and(|t| t == c || t == ci) && is_iso_rule(x, ifn);
    let olds: Vec<&Row> = rows.iter().filter(|x| is_old(x)).collect();
    let was = current_iso(&olds.iter().copied().filter(|x| !truthy(x.get("disabled"))).collect::<Vec<_>>(), ifn);
    if was == mode && olds.iter().all(|x| !truthy(x.get("disabled"))) {
        return Ok((vec![], vec![], was));
    }
    // the rule after our last isolation rule, which stays: new rules go before it, and old ones come back there.
    // Another tikontrol rule may be removed and re-added (new .id) before the undo runs: anchor on its tag then.
    let next = rows.iter().rposition(is_old).map_or_else(|| rows.iter().find(|x| !is_old(x)), |i| rows[i + 1..].iter().find(|x| !is_old(x)));
    let anchor = next.and_then(|x| match x.get("comment") {
        Some(t) if t.starts_with("tik:") && t != c && t != ci => Some((crate::apply::PLACE_BEFORE_TAG, t.clone())),
        _ => x.get(".id").map(|id| ("place-before", id.clone())),
    });
    let at = |mut a: Vec<(&'static str, String)>, tag: &str| {
        if let Some((k, v)) = &anchor {
            a.push((*k, v.clone()));
        }
        a.push(("comment", tag.to_string()));
        a
    };
    let (mut ops, mut undo) = (vec![], vec![]);
    if olds.iter().any(|x| x.get("comment").is_some_and(|t| t == ci)) {
        ops.push(remove(path, ci));
    }
    for x in olds.iter().filter(|x| x.get("comment").is_some_and(|t| t == c)) {
        ops.push(Op::on(path, "remove", ".id", x.get(".id").ok_or("firewall rule without id")?, vec![]));
    }
    let new = iso_rules(ifn, mode);
    if !new.is_empty() {
        undo.push(remove(path, ci));
    }
    for rule in new {
        ops.push(Op::add(path, at(rule, ci)));
    }
    for x in &olds {
        let mut back: Vec<(&'static str, String)> = ISO_FIELDS[..7].iter().filter_map(|k| x.get(*k).filter(|v| !v.is_empty()).map(|v| (*k, v.clone()))).collect();
        for k in ["disabled", "log"] {
            if truthy(x.get(k)) {
                back.push((k, "yes".into()));
            }
        }
        if let Some(lp) = x.get("log-prefix").filter(|v| !v.is_empty()) {
            back.push(("log-prefix", lp.clone()));
        }
        undo.push(Op::add(path, at(back, x.get("comment").map_or("", |s| s))));
    }
    Ok((ops, undo, was))
}

/// Forward drop rules (without placement or tag). Both ways: nothing in or out to non-WAN interfaces. One way: only
/// new connections from the network are dropped, so replies to connections the other networks open still go back.
fn iso_rules(ifn: &str, m: Iso) -> Vec<Vec<(&'static str, String)>> {
    let fwd = || ("chain", "forward".to_string());
    let drop = || ("action", "drop".to_string());
    match m {
        Iso::None => vec![],
        Iso::Both => vec![
            vec![fwd(), ("in-interface", ifn.into()), ("out-interface-list", "!WAN".into()), drop()],
            vec![fwd(), ("out-interface", ifn.into()), ("in-interface-list", "!WAN".into()), drop()],
        ],
        Iso::OneWay => vec![vec![fwd(), ("in-interface", ifn.into()), ("out-interface-list", "!WAN".into()), ("connection-state", "new".into()), drop()]],
    }
}

fn iso_warning(m: Iso) -> Option<String> {
    match m {
        Iso::None => None,
        Iso::Both => Some("Isolation blocks traffic between this network and your other networks. Devices on it still reach the internet and the router (DNS, DHCP).".into()),
        Iso::OneWay => Some("One-way isolation: devices on this network can't start connections to your other networks, but your other networks can reach them (apps, casting, Home Assistant) and the replies come back. They still reach the internet and the router (DNS, DHCP, and its admin services unless the input firewall limits them).".into()),
    }
}

/// One of the isolation rules for `ifn` (the internet-off rule has out-interface-list=WAN and is not one).
fn is_iso_rule(x: &Row, ifn: &str) -> bool {
    let is = |k: &str, v: &str| x.get(k).is_some_and(|s| s == v);
    is("action", "drop") && ((is("in-interface", ifn) && is("out-interface-list", "!WAN")) || (is("out-interface", ifn) && is("in-interface-list", "!WAN")))
}

fn current_iso(rules: &[&Row], ifn: &str) -> Iso {
    let new_only = |x: &Row| x.get("connection-state").is_some_and(|s| s.split(',').all(|t| t.trim() == "new"));
    if rules.iter().any(|x| x.get("out-interface").is_some_and(|s| s == ifn)) || rules.iter().any(|x| x.get("in-interface").is_some_and(|s| s == ifn) && !new_only(x)) {
        Iso::Both
    } else if rules.is_empty() {
        Iso::None
    } else {
        Iso::OneWay
    }
}

fn set1(path: &'static str, args: Vec<(&'static str, String)>) -> Op {
    Op { path, verb: "set", find: None, args }
}

fn build(i: &N, r: &mut dyn Router) -> Result<Plan, String> {
    use N::*;
    Ok(match i {
        CreateNetwork { name, vlan, l2_only: true, subnet: sn, isolated, isolation, guest, internet, ipv6_pool, bridge, range, dns, domain, list, lease_time, .. } => {
            let name = slug(name)?;
            if !(2..=4094).contains(vlan) {
                return Err("VLAN ID must be 2-4094".into());
            }
            if !sn.is_empty() || *isolated || isolation.as_deref().is_some_and(|m| m != "none") || *guest || !*internet || !ipv6_pool.is_empty() || !range.is_empty() || !dns.is_empty() || !domain.is_empty() || !list.is_empty() || !lease_time.is_empty() {
                return Err("a VLAN-only network has no router address: subnet, isolation, guest, internet blocking and IPv6 need the router on that VLAN".into());
            }
            let c = format!("tik:net:{name}");
            let bridges = print(r, BRIDGE, &["name", "vlan-filtering"], None)?;
            let br = if bridge.is_empty() { bridges.first() } else { bridges.iter().find(|b| b.get("name") == Some(bridge)) };
            let br = br.ok_or("no such bridge: networks are VLANs on a bridge")?;
            let bname = ifname(br.get("name").map_or("", |s| s))?;
            for v in print(r, VLAN_IF, &["name", "vlan-id", "comment"], None)? {
                if v.get("vlan-id").and_then(|x| x.parse::<u16>().ok()) == Some(*vlan) {
                    return Err(format!("VLAN {vlan} is already used by {}", v.get("name").map_or("an interface", |s| s)));
                }
            }
            for v in print(r, BVLAN, &["bridge", "vlan-ids", "comment"], None)? {
                if v.get("comment") == Some(&c) {
                    return Err(format!("a network named {name} already exists"));
                }
                if v.get("bridge") == Some(&bname) && v.get("vlan-ids").is_some_and(|ids| vlan_ids_contain(ids, *vlan)) {
                    return Err(format!("bridge {bname} already carries VLAN {vlan}: set its ports under Ports"));
                }
            }
            let ops = vec![Op::add(BVLAN, vec![("bridge", bname.clone()), ("vlan-ids", vlan.to_string()), ("comment", c.clone())])];
            let mut p = plan(format!("Create VLAN-only network {name} (VLAN {vlan})"), Risk::Low, ops, vec![remove(BVLAN, &c)]);
            p.warnings.push(format!("The router has no address on VLAN {vlan}: it only carries it between ports. Add the VLAN to ports under Ports; the gateway and DHCP are another device's job."));
            if !truthy(br.get("vlan-filtering")) {
                p.warnings.push(format!("Bridge {bname} has VLAN filtering off, so ports don't separate VLANs yet; see \"VLAN filtering\"."));
            }
            p
        }
        CreateNetwork { name, vlan, subnet: sn, dhcp, range, lease_time, dns, domain, isolated, isolation, guest, internet, list, bridge, ipv6_pool, .. } => {
            let mode = match isolation {
                Some(m) => iso(m)?,
                None if *isolated || *guest => Iso::Both,
                None => Iso::None,
            };
            if (*isolated || *guest) && mode != Iso::Both {
                return Err("isolated and guest networks are isolated both ways: leave isolation out or set it to \"both\"".into());
            }
            let v6 = if ipv6_pool.is_empty() { None } else { Some(v6_pool(r, ipv6_pool)?) };
            let name = slug(name)?;
            if !(2..=4094).contains(vlan) {
                return Err("VLAN ID must be 2-4094".into());
            }
            let (net, n) = subnet(sn)?;
            let gw = net + 1;
            let range = if range.trim().is_empty() {
                let (_, hi) = hosts(net, n);
                if hi < net + 10 {
                    format!("{}-{}", ip(net + 2), ip(hi))
                } else {
                    format!("{}-{}", ip(net + 10), ip(hi))
                }
            } else {
                range_in(range.trim(), net, n, gw)?
            };
            let lease = if lease_time.is_empty() { None } else { Some(duration(lease_time)?) };
            let dns = if dns.is_empty() { ip(gw) } else { dns_list(dns)? };
            let domain = if domain.is_empty() { None } else { Some(crate::apply::dns_name(domain)?) };
            let list = if list.is_empty() { "LAN".to_string() } else { ifname(list)? };
            let c = format!("tik:net:{name}");

            let bridges = print(r, BRIDGE, &["name", "vlan-filtering"], None)?;
            let br = if bridge.is_empty() { bridges.first() } else { bridges.iter().find(|b| b.get("name") == Some(bridge)) };
            let br = br.ok_or("no such bridge: networks are VLANs on a bridge")?;
            let bname = ifname(br.get("name").map_or("", |s| s))?;
            let filtering = truthy(br.get("vlan-filtering"));

            for v in print(r, VLAN_IF, &["name", "vlan-id", "comment"], None)? {
                if v.get("vlan-id").and_then(|x| x.parse::<u16>().ok()) == Some(*vlan) {
                    return Err(format!("VLAN {vlan} is already used by {}", v.get("name").map_or("an interface", |s| s)));
                }
                if v.get("comment") == Some(&c) {
                    return Err(format!("a network named {name} already exists"));
                }
            }
            for a in print(r, ADDR, &["address"], None)? {
                if let Some(Ok(other)) = a.get("address").map(|s| cidr(s)) {
                    let (oa, on) = other.split_once('/').map(|(x, y)| (u32::from(x.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::UNSPECIFIED)), y.parse::<u8>().unwrap_or(32))).unwrap_or((0, 32));
                    if overlaps((net, n), (oa, on)) {
                        return Err(format!("{sn} overlaps an existing address ({other})"));
                    }
                }
            }
            let list_exists = list == "LAN" || !print(r, LIST, &["name"], Some(("name", &list)))?.is_empty();

            let ifn = format!("vlan{vlan}");
            let pool = format!("tik-net-{name}");
            let tag = |mut a: Vec<(&'static str, String)>| {
                a.push(("comment", c.clone()));
                a
            };
            let mut ops = vec![
                Op::add(VLAN_IF, tag(vec![("name", ifn.clone()), ("interface", bname.clone()), ("vlan-id", vlan.to_string())])),
                Op::add(BVLAN, tag(vec![("bridge", bname.clone()), ("vlan-ids", vlan.to_string()), ("tagged", bname.clone())])),
                Op::add(ADDR, tag(vec![("address", format!("{}/{n}", ip(gw))), ("interface", ifn.clone())])),
            ];
            if !list_exists {
                ops.push(Op::add(LIST, tag(vec![("name", list.clone())])));
            }
            if *dhcp {
                ops.push(Op::add(POOL, tag(vec![("name", pool.clone()), ("ranges", range.clone())])));
                let mut s = vec![("name", pool.clone()), ("interface", ifn.clone()), ("address-pool", pool.clone())];
                if let Some(l) = &lease {
                    s.push(("lease-time", l.clone()));
                }
                ops.push(Op::add(DHCPS, tag(s)));
                let mut nw = vec![("address", format!("{}/{n}", ip(net))), ("gateway", ip(gw)), ("dns-server", dns.clone())];
                if let Some(d) = &domain {
                    nw.push(("domain", d.clone()));
                }
                ops.push(Op::add(DHCPN, tag(nw)));
            }
            ops.push(Op::add(MEMBER, tag(vec![("list", list.clone()), ("interface", ifn.clone())])));
            if let Some(pool) = &v6 {
                ops.push(Op::add(V6ADDR, tag(vec![("interface", ifn.clone()), ("from-pool", pool.clone()), ("advertise", "yes".into())])));
            }
            let first = if mode != Iso::None || !*internet { first_rule(r, FILTER, "forward")? } else { None };
            let place = |mut a: Vec<(&'static str, String)>| {
                if let Some(id) = &first {
                    a.push(("place-before", id.clone()));
                }
                tag(a)
            };
            for rule in iso_rules(&ifn, mode) {
                ops.push(Op::add(FILTER, place(rule)));
            }
            // the same fence for IPv6, or devices there would reach the other networks over it
            if v6.is_some() && mode != Iso::None {
                let first6 = first_rule(r, V6FILTER, "forward")?;
                for mut rule in iso_rules(&ifn, mode) {
                    if let Some(id) = &first6 {
                        rule.push(("place-before", id.clone()));
                    }
                    ops.push(Op::add(V6FILTER, tag(rule)));
                }
            }
            if !*internet {
                ops.push(Op::add(FILTER, place(vec![("chain", "forward".into()), ("in-interface", ifn.clone()), ("out-interface-list", "WAN".into()), ("action", "drop".into())])));
                // no internet over IPv6 either
                if v6.is_some() {
                    let first6 = first_rule(r, V6FILTER, "forward")?;
                    let mut a = vec![("chain", "forward".into()), ("in-interface", ifn.clone()), ("out-interface-list", "WAN".into()), ("action", "drop".into())];
                    if let Some(id) = first6 {
                        a.push(("place-before", id));
                    }
                    ops.push(Op::add(V6FILTER, tag(a)));
                }
            }
            let undo = undo_adds(&ops, &c);
            let mut p = plan(format!("Create network {name} (VLAN {vlan}, {}/{n})", ip(net)), Risk::Medium, ops, undo);
            if !filtering {
                p.warnings.push(format!("High risk if changed: bridge {bname} has VLAN filtering off. The router can use VLAN {vlan} now, but switch ports will only carry it tagged once bridge VLAN filtering is on. tikontrol does not switch that on here; use \"VLAN filtering\" (a separate, high-risk change) after checking every port's VLAN."));
            }
            p.warnings.extend(iso_warning(mode));
            if *guest {
                p.warnings.push("Guest networks can still reach the router's own services (WinBox, SSH, WebFig) because the default input rules trust the LAN list. Limit /ip/service addresses or add an input rule if guests must not see them.".into());
            }
            if list != "LAN" {
                p.warnings.push(format!("The VLAN joins list {list}, not LAN: the default input rules may then block DNS from it."));
            }
            p
        }
        RemoveNetwork { name } => {
            let name = slug(name)?;
            let c = format!("tik:net:{name}");
            let mut undo = vec![];
            for (path, fields) in NET_PARTS {
                // firewall rules come back where they were, not at the end of the chain
                undo.extend(if *path == FILTER { super::security::anchored(r, path, Some(("chain", "forward")), fields, &c)? } else { rebuild(r, path, fields, &c)? });
            }
            if undo.is_empty() {
                return Err("only networks created by tikontrol can be removed here".into());
            }
            let mut ops: Vec<Op> = vec![];
            // IPv6 added later from the edit dialog is tagged by interface, not by network: remove it first
            if let Some(ifn) = print(r, VLAN_IF, &["name"], Some(("comment", &c)))?.first().and_then(|v| v.get("name")).cloned() {
                for (path, fields, tag) in [(V6ADDR, &["interface", "from-pool", "advertise"][..], format!("tik:v6lan:{ifn}")), (V6DHCPS, &["name", "interface", "address-pool"][..], format!("tik:dhcpv6:{ifn}"))] {
                    let back = rebuild(r, path, fields, &tag)?;
                    if !back.is_empty() {
                        ops.insert(0, remove(path, &tag));
                        undo.extend(back);
                    }
                }
            }
            // IPv6 isolation (tik:net) and isolation changed after creation (tik:netiso, set-network-isolation), in place
            let ci = format!("tik:netiso:{name}");
            for (path, t) in [(V6FILTER, &c), (FILTER, &ci), (V6FILTER, &ci)] {
                if has_tag(r, path, t) {
                    ops.insert(0, remove(path, t));
                    undo.extend(super::security::anchored(r, path, Some(("chain", "forward")), ISO_FIELDS, t)?);
                }
            }
            ops.extend(NET_PARTS.iter().rev().map(|(path, _)| remove(path, &c)));
            let mut p = plan(format!("Remove network {name}"), Risk::Medium, ops, undo);
            p.warnings.push("Devices on this network lose their address and connection.".into());
            p
        }
        SetNetworkIsolation { name, isolation } => {
            let name = slug(name)?;
            let mode = iso(isolation)?;
            let (c, ci) = (format!("tik:net:{name}"), format!("tik:netiso:{name}"));
            let ifn = print(r, VLAN_IF, &["name", "comment"], Some(("comment", &c)))?
                .into_iter()
                .find(|v| v.get("comment") == Some(&c))
                .and_then(|v| v.get("name").cloned())
                .ok_or("only networks created by tikontrol (with a router address) can change isolation here")?;
            let ifn = ifname(&ifn)?;
            let (ops4, undo4, was4) = iso_swap(r, FILTER, &ifn, &c, &ci, mode)?;
            // IPv6 too when the network has it (or still carries IPv6 isolation rules); no IPv6 package = nothing to do
            let (ops6, undo6) = if has_v6(r, &ifn) || has_tag(r, V6FILTER, &c) || has_tag(r, V6FILTER, &ci) {
                let (o, u, _) = iso_swap(r, V6FILTER, &ifn, &c, &ci, mode)?;
                (o, u)
            } else {
                (vec![], vec![])
            };
            if ops4.is_empty() && ops6.is_empty() {
                return Err(format!("{name} is already {}", iso_label(mode)));
            }
            let mut ops = ops4;
            ops.extend(ops6);
            let mut undo = undo6;
            undo.extend(undo4);
            // anything but both ways opens a path that wasn't open before
            let risk = if mode == Iso::Both { Risk::Low } else { Risk::Medium };
            let mut p = plan(format!("{name}: {}", iso_label(mode)), risk, ops, undo);
            p.warnings.extend(iso_warning(mode));
            if was4 == Iso::Both && mode != Iso::Both {
                p.warnings.push(format!("Devices on {name} were isolated both ways: this lets traffic through that was blocked."));
            }
            if mode == Iso::None {
                p.warnings.push(format!("Devices on {name} can reach every other network again."));
            }
            p
        }
        SetVlanFiltering { bridge, enabled } => {
            let b = ifname(bridge)?;
            let rows = print(r, BRIDGE, &["vlan-filtering"], Some(("name", &b)))?;
            let was = truthy(rows.first().ok_or("no such bridge")?.get("vlan-filtering"));
            let mut p = plan(
                format!("{} VLAN filtering on {b}", if *enabled { "Turn on" } else { "Turn off" }),
                Risk::High,
                vec![Op::on(BRIDGE, "set", "name", &b, vec![("vlan-filtering", yn(*enabled))])],
                vec![Op::on(BRIDGE, "set", "name", &b, vec![("vlan-filtering", yn(was))])],
            );
            p.warnings.push("High risk: VLAN filtering changes what every bridge port carries. A port whose PVID or tagged VLANs are wrong stops passing traffic, and that can cut off this browser and tikontrol.".into());
            if *enabled {
                let ports = print(r, BPORT, &["interface", "pvid", "frame-types"], Some(("bridge", &b)))?;
                let vlans = print(r, BVLAN, &["vlan-ids", "tagged", "untagged"], Some(("bridge", &b)))?;
                p.warnings.push(format!("Check first: {} ports and {} bridge VLAN entries. The port you manage the router from must be untagged in its PVID, and the bridge itself must be tagged in every VLAN the router serves.", ports.len(), vlans.len()));
                let orphans = orphan_pvids(&ports, &vlans);
                if !orphans.is_empty() {
                    p.warnings.push(format!("These ports have a PVID with no bridge VLAN entry, so their untagged traffic will be dropped: {}. Fix them under Ports first.", orphans.join(", ")));
                }
                p.warnings.push("If you are cut off, do nothing: the router turns filtering back off by itself in 5 minutes. Only press Keep after this page loads again.".into());
            }
            p
        }
        SetDhcpLease { server, lease_time } => {
            let (s, l) = (ros_name(server)?, duration(lease_time)?);
            let rows = print(r, DHCPS, &["lease-time"], Some(("name", &s)))?;
            let was = rows.first().ok_or("no such DHCP server")?.get("lease-time").cloned().unwrap_or_else(|| "30m".into());
            plan(format!("DHCP lease time {l} on {s}"), Risk::Low, vec![Op::on(DHCPS, "set", "name", &s, vec![("lease-time", l)])], vec![Op::on(DHCPS, "set", "name", &s, vec![("lease-time", was)])])
        }
        SetDhcpRange { pool, range } => {
            let p_ = ros_name(pool)?;
            let rows = print(r, POOL, &["ranges"], Some(("name", &p_)))?;
            let was = rows.first().ok_or("no such address pool")?.get("ranges").cloned().unwrap_or_default();
            // validate against the old range's /16 at least: both ends must be private and ordered
            let (a, b) = range.trim().split_once('-').ok_or("range must look like 10.0.30.10-10.0.30.200")?;
            let (a, b) = (ipv4(a)?, ipv4(b)?);
            if u32::from(a) > u32::from(b) || !a.is_private() || !b.is_private() || (u32::from(b) - u32::from(a)) > 65535 {
                return Err("range must be private, ordered and at most 65536 addresses".into());
            }
            let mut pl = plan(format!("DHCP range {a}-{b} for {p_}"), Risk::Low, vec![Op::on(POOL, "set", "name", &p_, vec![("ranges", format!("{a}-{b}"))])], vec![Op::on(POOL, "set", "name", &p_, vec![("ranges", was)])]);
            pl.warnings.push("Clients keep their current lease until it expires.".into());
            pl
        }
        SetDhcpNetwork { address, gateway, dns, domain } => {
            let (net, n) = subnet(address)?;
            let a = format!("{}/{n}", ip(net));
            let rows = print(r, DHCPN, &["gateway", "dns-server", "domain"], Some(("address", &a)))?;
            let old = rows.first().ok_or("no DHCP network with that address")?;
            let mut args = vec![];
            let mut back = vec![];
            if !gateway.is_empty() {
                let g = u32::from(ipv4(gateway)?);
                let (lo, hi) = hosts(net, n);
                if g < lo || g > hi {
                    return Err("the gateway must be inside the network".into());
                }
                args.push(("gateway", ip(g)));
                back.push(("gateway", old.get("gateway").cloned().unwrap_or_default()));
            }
            if !dns.is_empty() {
                args.push(("dns-server", dns_list(dns)?));
                back.push(("dns-server", old.get("dns-server").cloned().unwrap_or_default()));
            }
            if let Some(d) = domain {
                args.push(("domain", if d.trim().is_empty() { String::new() } else { crate::apply::dns_name(d)? }));
                back.push(("domain", old.get("domain").cloned().unwrap_or_default()));
            }
            if args.is_empty() {
                return Err("nothing to change".into());
            }
            plan(format!("DHCP settings for {a}"), Risk::Low, vec![Op::on(DHCPN, "set", "address", &a, args)], vec![Op::on(DHCPN, "set", "address", &a, back)])
        }
        Ipv6Lan { interface, pool } => {
            let ifn = ifname(interface)?;
            let c = format!("tik:v6lan:{ifn}");
            if pool.is_empty() {
                let undo = rebuild(r, V6ADDR, &["interface", "from-pool", "advertise"], &c)?;
                if undo.is_empty() {
                    return Err("only IPv6 set up by tikontrol can be removed here".into());
                }
                plan(format!("Turn off IPv6 on {ifn}"), Risk::Low, vec![remove(V6ADDR, &c)], undo)
            } else {
                let pool = v6_pool(r, pool)?;
                if !print(r, V6ADDR, &[".id"], Some(("comment", &c)))?.is_empty() {
                    return Err(format!("{ifn} already has IPv6 from tikontrol: turn it off first"));
                }
                let mut ops = vec![Op::add(V6ADDR, vec![("interface", ifn.clone()), ("from-pool", pool.clone()), ("advertise", "yes".into()), ("comment", c.clone())])];
                let mut undo = vec![remove(V6ADDR, &c)];
                // the network's IPv4 fences (isolation, no internet) apply to IPv6 too, or devices would go around them
                let (fence, notes) = v6_fences(r, &ifn)?;
                for (op, tag) in fence {
                    if !undo.iter().any(|u| u.path == V6FILTER && u.find.as_ref().is_some_and(|(_, v)| *v == tag)) {
                        undo.insert(0, remove(V6FILTER, &tag));
                    }
                    ops.push(op);
                }
                let mut p = plan(format!("IPv6 (SLAAC from {pool}) on {ifn}"), Risk::Low, ops, undo);
                p.warnings.extend(notes);
                p.warnings.push("Devices on this network get public IPv6 addresses. The default IPv6 firewall drops new inbound connections; check it is in place.".into());
                p
            }
        }
        DhcpOption { name, code, value_type, value, network } => {
            let name = slug(name)?;
            if *code == 0 || *code == 255 {
                return Err("option code must be 1-254".into());
            }
            let v = value.trim();
            let val = match value_type.as_str() {
                "text" if !v.is_empty() && v.len() <= 200 && v.bytes().all(|b| (0x20..0x7f).contains(&b) && b != b'\'' && b != b'\\' && b != b'"' && b != b'$') => format!("s'{v}'"),
                "ip" => format!("'{}'", ipv4(v)?),
                "hex" if v.len() >= 2 && v.len() <= 200 && v.len() % 2 == 0 && v.bytes().all(|b| b.is_ascii_hexdigit()) => format!("0x{v}"),
                _ => return Err("value_type must be text, ip or hex (even number of hex digits), with a plain value".into()),
            };
            let c = format!("tik:dhcpopt:{name}");
            if !print(r, DHCPO, &["name"], Some(("name", &name)))?.is_empty() {
                return Err(format!("a DHCP option named {name} already exists"));
            }
            let mut ops = vec![Op::add(DHCPO, vec![("name", name.clone()), ("code", code.to_string()), ("value", val), ("comment", c.clone())])];
            let mut undo = vec![remove(DHCPO, &c)];
            if !network.is_empty() {
                let (net, n) = subnet(network)?;
                let a = format!("{}/{n}", ip(net));
                let rows = print(r, DHCPN, &["dhcp-option"], Some(("address", &a)))?;
                let old = rows.first().ok_or("no DHCP network with that address")?.get("dhcp-option").cloned().unwrap_or_default();
                let new = if old.is_empty() { name.clone() } else { format!("{old},{name}") };
                ops.push(Op::on(DHCPN, "set", "address", &a, vec![("dhcp-option", new)]));
                undo.insert(0, Op::on(DHCPN, "set", "address", &a, vec![("dhcp-option", old)]));
            }
            plan(format!("DHCP option {name} (code {code})"), Risk::Low, ops, undo)
        }
        RemoveDhcpOption { name } => {
            let name = slug(name)?;
            let c = format!("tik:dhcpopt:{name}");
            let mut undo = rebuild(r, DHCPO, &["name", "code", "value"], &c)?;
            if undo.is_empty() {
                return Err("only DHCP options created by tikontrol can be removed here".into());
            }
            // a network that still lists the option would keep a dangling reference (*id) to it, and the undo's
            // new option would not be linked again (seen on CHR): take it off those networks first, put it back after
            let mut ops = vec![];
            for net in print(r, DHCPN, &["address", "dhcp-option"], None)? {
                let (Some(a), Some(old)) = (net.get("address"), net.get("dhcp-option")) else { continue };
                let list: Vec<&str> = old.split(',').filter(|o| !o.is_empty()).collect();
                if list.contains(&name.as_str()) {
                    let new = list.iter().filter(|o| **o != name).copied().collect::<Vec<_>>().join(",");
                    ops.push(Op::on(DHCPN, "set", "address", a, vec![("dhcp-option", new)]));
                    undo.push(Op::on(DHCPN, "set", "address", a, vec![("dhcp-option", old.clone())]));
                }
            }
            ops.push(remove(DHCPO, &c));
            let detached = ops.len() > 1;
            let mut p = plan(format!("Remove DHCP option {name}"), Risk::Low, ops, undo);
            if detached {
                p.warnings.push("The option is also taken off the DHCP networks that hand it out.".into());
            }
            p
        }
        Dhcpv6Server { interface } => {
            let ifn = ifname(interface)?;
            // feature detection: no IPv6 package or IPv6 turned off → refuse in plain words
            let set = print(r, "/ipv6/settings", &["disable-ipv6"], None).map_err(|_| "this router has no IPv6 support (package missing)".to_string())?;
            if truthy(set.first().and_then(|x| x.get("disable-ipv6"))) {
                return Err("IPv6 is turned off on this router: turn it on under Internet → IPv6 first".into());
            }
            let pool = print(r, V6ADDR, &["from-pool"], Some(("interface", &ifn)))?
                .iter()
                .filter_map(|a| a.get("from-pool").filter(|p| !p.is_empty()).cloned())
                .next()
                .ok_or_else(|| format!("{ifn} has no IPv6 prefix from a pool yet: turn on IPv6 (SLAAC) for this network first"))?;
            let pool = v6_pool(r, &pool)?;
            if !print(r, V6DHCPS, &["name"], Some(("interface", &ifn)))?.is_empty() {
                return Err(format!("{ifn} already has a DHCPv6 server"));
            }
            let c = format!("tik:dhcpv6:{ifn}");
            let name = format!("tik-v6-{ifn}");
            let mut p = plan(
                format!("DHCPv6 server on {ifn} (pool {pool})"),
                Risk::Low,
                vec![Op::add(V6DHCPS, vec![("name", name), ("interface", ifn.clone()), ("address-pool", pool), ("comment", c.clone())])],
                vec![remove(V6DHCPS, &c)],
            );
            p.warnings.push("SLAAC keeps working. Devices only ask DHCPv6 for an address when router advertisements set the managed flag (/ipv6/nd), which tikontrol leaves as it is.".into());
            p
        }
        RemoveDhcpv6Server { interface } => {
            let ifn = ifname(interface)?;
            let c = format!("tik:dhcpv6:{ifn}");
            let undo = rebuild(r, V6DHCPS, &["name", "interface", "address-pool"], &c)?;
            if undo.is_empty() {
                return Err("only DHCPv6 servers created by tikontrol can be removed here".into());
            }
            let mut p = plan(format!("Remove DHCPv6 server on {ifn}"), Risk::Low, vec![remove(V6DHCPS, &c)], undo);
            p.warnings.push("Devices keep their DHCPv6 address until the lease ends; SLAAC addresses are not affected.".into());
            p
        }
        SetMdnsRepeat { interfaces } => {
            if interfaces.len() > 16 {
                return Err("at most 16 interfaces".into());
            }
            let list = interfaces.iter().map(|s| ifname(s)).collect::<Result<Vec<_>, _>>()?.join(",");
            let rows = print(r, "/ip/dns", &["mdns-repeat-ifaces"], None)?;
            let was = rows.first().ok_or("cannot read DNS settings")?;
            if !was.contains_key("mdns-repeat-ifaces") {
                return Err("this RouterOS version has no mDNS repeater (needs 7.16 or later)".into());
            }
            let was = was.get("mdns-repeat-ifaces").cloned().unwrap_or_default();
            let title = if list.is_empty() { "Turn off mDNS across networks".to_string() } else { format!("Repeat mDNS between {list}") };
            plan(title, Risk::Low, vec![set1("/ip/dns", vec![("mdns-repeat-ifaces", list)])], vec![set1("/ip/dns", vec![("mdns-repeat-ifaces", was)])])
        }
        SetIgmpSnooping { bridge, enabled } => {
            let b = ifname(bridge)?;
            let rows = print(r, BRIDGE, &["igmp-snooping"], Some(("name", &b)))?;
            let was = truthy(rows.first().ok_or("no such bridge")?.get("igmp-snooping"));
            let mut p = plan(format!("{} IGMP snooping on {b}", if *enabled { "Turn on" } else { "Turn off" }), Risk::Medium, vec![Op::on(BRIDGE, "set", "name", &b, vec![("igmp-snooping", yn(*enabled))])], vec![Op::on(BRIDGE, "set", "name", &b, vec![("igmp-snooping", yn(was))])]);
            p.warnings.push("Changing bridge settings can briefly interrupt traffic on every port.".into());
            p
        }
        SetPortEnabled { interface, enabled } => {
            let ifn = ifname(interface)?;
            let rows = print(r, "/interface/ethernet", &["disabled"], Some(("name", &ifn)))?;
            let was = truthy(rows.first().ok_or("no such ethernet port")?.get("disabled"));
            let mut p = plan(format!("{} port {ifn}", if *enabled { "Enable" } else { "Disable" }), if *enabled { Risk::Low } else { Risk::Medium }, vec![Op::on("/interface/ethernet", "set", "name", &ifn, vec![("disabled", yn(!enabled))])], vec![Op::on("/interface/ethernet", "set", "name", &ifn, vec![("disabled", yn(was))])]);
            if !enabled {
                p.warnings.push(format!("Everything on {ifn} goes offline. If this browser reaches the router through {ifn}, you will be cut off until it reverts in 5 minutes."));
            }
            p
        }
        SetPortSpeed { interface, speed } => {
            const SPEEDS: &[&str] = &["auto", "10M-baseT-full", "100M-baseT-full", "1G-baseT-full", "2.5G-baseT", "10G-baseT"];
            if !SPEEDS.contains(&speed.as_str()) {
                return Err(format!("speed must be one of {}", SPEEDS.join(", ")));
            }
            let ifn = ifname(interface)?;
            let rows = print(r, "/interface/ethernet", &["auto-negotiation", "speed"], Some(("name", &ifn)))?;
            let row = rows.first().ok_or("no such ethernet port")?;
            let auto = truthy(row.get("auto-negotiation"));
            let args = |auto: bool, sp: Option<&String>| {
                let mut a = vec![("auto-negotiation", yn(auto))];
                if let Some(sp) = sp.filter(|_| !auto) {
                    a.push(("speed", sp.clone()));
                }
                a
            };
            let new = if speed == "auto" { args(true, None) } else { args(false, Some(speed)) };
            let mut p = plan(format!("Port {ifn}: {}", if speed == "auto" { "auto speed" } else { speed.as_str() }), Risk::Medium, vec![Op::on("/interface/ethernet", "set", "name", &ifn, new)], vec![Op::on("/interface/ethernet", "set", "name", &ifn, args(auto, row.get("speed")))]);
            p.warnings.push(format!("{ifn} drops its link while it renegotiates. A fixed speed must match the other end, or the link stays down until it reverts."));
            p
        }
        SetBridgePort { interface, pvid, frame_types } => {
            let ifn = ifname(interface)?;
            bridge_port(r, &ifn, *pvid, frame_types, &[])?
        }
        PortProfile { interface, pvid, tagged } => {
            let ifn = ifname(interface)?;
            let ft = if tagged.is_empty() { "admit-only-untagged-and-priority-tagged" } else { "admit-all" };
            bridge_port(r, &ifn, *pvid, ft, tagged)?
        }
        SetPoe { interface, mode } => {
            let ifn = ifname(interface)?;
            if !matches!(mode.as_str(), "auto-on" | "off" | "forced-on") {
                return Err("PoE mode must be auto-on, off or forced-on".into());
            }
            let path = "/interface/ethernet/poe";
            let rows = print(r, path, &["poe-out"], Some(("name", &ifn)))?;
            let was = rows.first().and_then(|x| x.get("poe-out")).cloned().ok_or("this port has no PoE output")?;
            let mut p = plan(format!("PoE {mode} on {ifn}"), Risk::Medium, vec![Op::on(path, "set", "name", &ifn, vec![("poe-out", mode.clone())])], vec![Op::on(path, "set", "name", &ifn, vec![("poe-out", was)])]);
            if mode == "forced-on" {
                p.warnings.push("forced-on powers the port even without a PoE device detected: it can damage equipment that does not expect power.".into());
            }
            if mode == "off" {
                p.warnings.push(format!("A device powered from {ifn} will turn off."));
            }
            p
        }
        SetInternetAccess { interface, enabled } => {
            let ifn = ifname(interface)?;
            let c = format!("tik:nowan:{ifn}");
            let ours = print(r, FILTER, &["comment"], Some(("comment", &c)))?.iter().any(|x| x.get("comment") == Some(&c));
            // a network created with internet off carries that rule in its own tag, with the rest of the network
            let at_create = print(r, FILTER, &["in-interface", "out-interface-list", "action", "comment"], Some(("in-interface", &ifn)))?
                .iter()
                .any(|x| x.get("in-interface") == Some(&ifn) && x.get("out-interface-list").is_some_and(|l| l == "WAN") && x.get("action").is_some_and(|a| a == "drop") && x.get("comment").is_some_and(|t| t.starts_with("tik:net:")));
            if *enabled {
                if !ours {
                    return Err(if at_create { format!("{ifn} was created without internet: remove and create the network again to change that") } else { format!("{ifn} is not blocked by tikontrol") });
                }
                // back where it was: before the rule that followed it (IPv6 too, when it has one)
                let fields = &["chain", "in-interface", "out-interface-list", "connection-state", "action"];
                let mut ops = vec![remove(FILTER, &c)];
                let mut undo = super::security::anchored(r, FILTER, Some(("chain", "forward")), fields, &c)?;
                if has_tag(r, V6FILTER, &c) {
                    ops.push(remove(V6FILTER, &c));
                    undo.splice(0..0, super::security::anchored(r, V6FILTER, Some(("chain", "forward")), fields, &c)?);
                }
                plan(format!("Internet on for {ifn}"), Risk::Low, ops, undo)
            } else {
                if ours || at_create {
                    return Err(format!("{ifn} already has no internet"));
                }
                if print(r, "/interface", &["name"], Some(("name", &ifn)))?.iter().all(|x| x.get("name") != Some(&ifn)) {
                    return Err(format!("no interface {ifn}"));
                }
                if print(r, LIST, &["name"], Some(("name", "WAN")))?.iter().all(|x| x.get("name").is_none_or(|n| n != "WAN")) {
                    return Err("this needs the WAN interface list (RouterOS default setup) to know what the internet is".into());
                }
                // new connections only: replies to connections into this network (a port forward) keep working
                let mut a = vec![("chain", "forward".to_string()), ("in-interface", ifn.clone()), ("out-interface-list", "WAN".into()), ("connection-state", "new".into()), ("action", "drop".into())];
                if let Some(id) = first_rule(r, FILTER, "forward")? {
                    a.push(("place-before", id));
                }
                a.push(("comment", c.clone()));
                let mut ops = vec![Op::add(FILTER, a)];
                let mut undo = vec![remove(FILTER, &c)];
                // and over IPv6, when the network has it
                if has_v6(r, &ifn) {
                    let mut a6 = vec![("chain", "forward".to_string()), ("in-interface", ifn.clone()), ("out-interface-list", "WAN".into()), ("connection-state", "new".into()), ("action", "drop".into())];
                    if let Some(id) = first_rule(r, V6FILTER, "forward")? {
                        a6.push(("place-before", id));
                    }
                    a6.push(("comment", c.clone()));
                    ops.push(Op::add(V6FILTER, a6));
                    undo.insert(0, remove(V6FILTER, &c));
                }
                let mut p = plan(format!("Internet off for {ifn}"), Risk::Medium, ops, undo);
                p.warnings.push("Devices there can't open new connections to the internet; they keep reaching the router (DNS, DHCP) and, unless isolated, your other networks. Connections already open keep going until they close.".into());
                if print(r, BRIDGE, &["name"], Some(("name", &ifn)))?.iter().any(|x| x.get("name") == Some(&ifn)) {
                    p.warnings.push(format!("{ifn} is a whole bridge, usually your main network: every device on it loses the internet, possibly also this computer."));
                }
                p
            }
        }
        NtpServer { enabled, dhcp } => {
            let rows = print(r, NTPS, &["enabled", "broadcast", "manycast", "multicast"], None).map_err(|_| "this RouterOS has no NTP server (/system/ntp/server, RouterOS 7)".to_string())?;
            let was = rows.first().ok_or("this RouterOS has no NTP server (/system/ntp/server, RouterOS 7)")?;
            let mut ops = vec![set1(NTPS, vec![("enabled", yn(*enabled))])];
            let mut undo = vec![set1(NTPS, vec![("enabled", yn(truthy(was.get("enabled"))))])];
            let nets = print(r, DHCPN, &["address", "gateway", "ntp-server", "comment"], None)?;
            let mut handed = 0;
            for n in &nets {
                let (Some(a), Some(g)) = (n.get("address"), n.get("gateway").filter(|g| !g.is_empty())) else { continue };
                let cur = n.get("ntp-server").cloned().unwrap_or_default();
                if *enabled && *dhcp && cur.is_empty() {
                    ops.push(Op::on(DHCPN, "set", "address", a, vec![("ntp-server", g.clone())]));
                    undo.insert(0, Op::on(DHCPN, "set", "address", a, vec![("ntp-server", String::new())]));
                    handed += 1;
                } else if !*enabled && cur == *g {
                    ops.push(Op::on(DHCPN, "set", "address", a, vec![("ntp-server", String::new())]));
                    undo.insert(0, Op::on(DHCPN, "set", "address", a, vec![("ntp-server", g.clone())]));
                    handed += 1;
                }
            }
            if !*enabled && !truthy(was.get("enabled")) && handed == 0 {
                return Err("the NTP server is already off".into());
            }
            if *enabled && truthy(was.get("enabled")) && handed == 0 {
                return Err("the NTP server is already on".into());
            }
            let mut p = plan(if *enabled { format!("NTP server on{}", if handed > 0 { format!(", handed out on {handed} DHCP network{}", if handed == 1 { "" } else { "s" }) } else { String::new() }) } else { "NTP server off".into() }, Risk::Low, ops, undo);
            if *enabled {
                let client = print(r, "/system/ntp/client", &["enabled"], None)?;
                if !client.first().is_some_and(|c| truthy(c.get("enabled"))) {
                    p.warnings.push("The router's own NTP client is off, so its clock may be wrong and devices get a wrong time: turn it on under System.".into());
                }
                p.warnings.push("Devices reach it on UDP 123; the default firewall allows that from the LAN list only.".into());
            } else if handed > 0 {
                p.warnings.push("DHCP networks that handed out this router as NTP server stop doing so; devices keep it until their lease renews.".into());
            }
            p
        }
        SetDhcpConflictDetection { server, enabled } => {
            let s = ros_name(server)?;
            let rows = print(r, DHCPS, &["name", "conflict-detection"], Some(("name", &s)))?;
            let row = rows.iter().find(|x| x.get("name") == Some(&s)).ok_or("no such DHCP server")?;
            let was = truthy(row.get("conflict-detection"));
            if was == *enabled {
                return Err(format!("conflict detection is already {} on {s}", if was { "on" } else { "off" }));
            }
            let mut p = plan(format!("Conflict detection {} on {s}", if *enabled { "on" } else { "off" }), Risk::Low, vec![Op::on(DHCPS, "set", "name", &s, vec![("conflict-detection", yn(*enabled))])], vec![Op::on(DHCPS, "set", "name", &s, vec![("conflict-detection", yn(was))])]);
            if *enabled {
                p.warnings.push("The router pings each address before handing it out and skips it when something answers, so a lease takes a moment longer. Devices that ignore ping aren't found.".into());
            }
            p
        }
        DhcpRelay { interface, server } => {
            let ifn = ifname(interface)?;
            let srv = ipv4(server)?;
            if srv.is_unspecified() || srv.is_broadcast() || srv.is_multicast() || srv.is_loopback() || srv.is_link_local() {
                return Err("give the DHCP server's own address".into());
            }
            if print(r, ADDR, &["address"], None)?.iter().any(|x| x.get("address").and_then(|a| a.split('/').next()) == Some(srv.to_string().as_str())) {
                return Err("that is this router's own address: give the other DHCP server's address".into());
            }
            let c = format!("tik:relay:{ifn}");
            if print(r, DHCPS, &["interface"], Some(("interface", &ifn)))?.iter().any(|x| x.get("interface") == Some(&ifn)) {
                return Err(format!("{ifn} already has a DHCP server on this router: remove or disable it first, two DHCP servers on one network hand out clashing leases"));
            }
            if print(r, RELAY, &["interface"], Some(("interface", &ifn)))?.iter().any(|x| x.get("interface") == Some(&ifn)) {
                return Err(format!("{ifn} already has a DHCP relay"));
            }
            let addrs = print(r, ADDR, &["address", "interface"], Some(("interface", &ifn)))?;
            let local = addrs.iter().filter(|x| x.get("interface") == Some(&ifn)).find_map(|x| x.get("address").and_then(|a| a.split('/').next()).and_then(|a| ipv4(a).ok()));
            let local = local.ok_or(format!("{ifn} has no IPv4 address on this router: the relay needs one as its agent address"))?;
            let name = format!("tik-relay-{ifn}");
            let ops = vec![Op::add(RELAY, vec![("name", name), ("interface", ifn.clone()), ("dhcp-server", srv.to_string()), ("local-address", local.to_string()), ("disabled", "no".into()), ("comment", c.clone())])];
            let mut p = plan(format!("DHCP relay on {ifn} to {srv}"), Risk::Medium, ops, vec![remove(RELAY, &c)]);
            p.warnings.push(format!("Devices on {ifn} get their addresses from {srv}. That server needs a scope for this network and a route back to {local}."));
            p
        }
        RemoveDhcpRelay { interface } => {
            let ifn = ifname(interface)?;
            let c = format!("tik:relay:{ifn}");
            let undo = rebuild(r, RELAY, &["name", "interface", "dhcp-server", "local-address", "disabled"], &c)?;
            if undo.is_empty() {
                return Err("only DHCP relays created by tikontrol can be removed here".into());
            }
            let mut p = plan(format!("Remove DHCP relay on {ifn}"), Risk::Medium, vec![remove(RELAY, &c)], undo);
            p.warnings.push(format!("Devices on {ifn} stop getting new addresses until another DHCP server serves it."));
            p
        }
        DhcpAlert { interface, enabled } => {
            let ifn = ifname(interface)?;
            let c = format!("tik:dhcp-alert:{ifn}");
            if !*enabled {
                // on-alert names a script (never its body): put back as it was
                const F: [&str; 5] = ["interface", "valid-server", "alert-timeout", "on-alert", "disabled"];
                let rows = print(r, ALERT, &[F[0], F[1], F[2], F[3], F[4], "comment"], Some(("comment", &c)))?;
                let undo: Vec<Op> = rows.iter().filter(|x| x.get("comment") == Some(&c)).map(|x| Op::add(ALERT, F.iter().filter_map(|k| x.get(*k).filter(|v| !v.is_empty()).map(|v| (*k, v.clone()))).chain([("comment", c.clone())]).collect())).collect();
                if undo.is_empty() {
                    return Err("only DHCP alerts created by tikontrol can be removed here".into());
                }
                let mut p = plan(format!("Rogue DHCP alert off on {ifn}"), Risk::Medium, vec![remove(ALERT, &c)], undo);
                p.warnings.push(format!("tikontrol no longer hears about unknown DHCP servers on {ifn}."));
                return Ok(p);
            }
            if print(r, ALERT, &["interface"], Some(("interface", &ifn)))?.iter().any(|x| x.get("interface") == Some(&ifn)) {
                return Err(format!("{ifn} already has a DHCP alert"));
            }
            if !print(r, DHCPS, &["interface", "disabled"], Some(("interface", &ifn)))?.iter().any(|x| x.get("interface") == Some(&ifn) && !truthy(x.get("disabled"))) {
                return Err(format!("this router serves no DHCP on {ifn}: the alert would need the other DHCP server's MAC as the valid one"));
            }
            let rows = print(r, "/interface", &["name", "mac-address"], Some(("name", &ifn)))?;
            let mac = rows.iter().find(|x| x.get("name") == Some(&ifn)).and_then(|x| x.get("mac-address")).ok_or(format!("{ifn} has no MAC address"))?;
            let mac = crate::apply::norm_mac(mac)?;
            let ops = vec![Op::add(ALERT, vec![("interface", ifn.clone()), ("valid-server", mac.clone()), ("disabled", "no".into()), ("comment", c.clone())])];
            let mut p = plan(format!("Rogue DHCP alert on {ifn}"), Risk::Medium, ops, vec![remove(ALERT, &c)]);
            p.warnings.push(format!("The router listens for DHCP offers on {ifn} and reports any server other than itself ({mac}). It only detects; offers from a rogue server still reach clients."));
            p
        }
        PoePowerCycle { interface, seconds } => {
            let ifn = ifname(interface)?;
            if !(1..=60).contains(seconds) {
                return Err("power-cycle for 1-60 seconds".into());
            }
            let path = "/interface/ethernet/poe";
            let rows = print(r, path, &["poe-out"], Some(("name", &ifn)))?;
            let mode = rows.first().and_then(|x| x.get("poe-out")).cloned().ok_or("this port has no PoE output")?;
            if mode == "off" {
                return Err("PoE is off on this port: there is nothing to power-cycle".into());
            }
            Plan {
                title: format!("Power-cycle the device on {ifn}"),
                risk: Risk::Medium,
                warnings: vec![format!("The device powered from {ifn} loses power for {seconds} s and restarts. Power comes back by itself; nothing to revert.")],
                ops: vec![Op::on(path, "power-cycle", "name", &ifn, vec![("duration", format!("{seconds}s"))])],
                undo: vec![],
                revertible: false,
            }
        }
    })
}

fn poe_secs() -> u8 {
    5
}

/// `vlan-ids` like "10,20-30" contains `v`.
fn vlan_ids_contain(ids: &str, v: u16) -> bool {
    ids.split(',').any(|x| match x.trim().split_once('-') {
        Some((a, b)) => a.parse::<u16>().is_ok_and(|a| a <= v) && b.parse::<u16>().is_ok_and(|b| v <= b),
        None => x.trim().parse::<u16>() == Ok(v),
    })
}

/// Ports (as "ether2 (PVID 30)") whose PVID is neither 1 (RouterOS adds that one by itself) nor in any bridge VLAN entry.
fn orphan_pvids(ports: &[Row], vlans: &[Row]) -> Vec<String> {
    ports
        .iter()
        .filter_map(|p| {
            let pvid = p.get("pvid")?.parse::<u16>().ok()?;
            let covered = pvid == 1 || vlans.iter().any(|v| v.get("vlan-ids").is_some_and(|ids| vlan_ids_contain(ids, pvid)));
            (!covered).then(|| format!("{} (PVID {pvid})", p.get("interface").map_or("?", |s| s)))
        })
        .collect()
}

/// PVID, frame types and (for trunks) tagged membership in each VLAN's bridge entry.
fn bridge_port(r: &mut dyn Router, ifn: &str, pvid: u16, frame_types: &str, tagged: &[u16]) -> Result<Plan, String> {
    if !(1..=4094).contains(&pvid) || tagged.iter().any(|v| !(1..=4094).contains(v)) || tagged.len() > 32 {
        return Err("VLAN IDs must be 1-4094 (at most 32 tagged)".into());
    }
    if !matches!(frame_types, "admit-all" | "admit-only-untagged-and-priority-tagged" | "admit-only-vlan-tagged") {
        return Err("frame types must be admit-all, admit-only-untagged-and-priority-tagged or admit-only-vlan-tagged".into());
    }
    let rows = print(r, BPORT, &["interface", "bridge", "pvid", "frame-types"], Some(("interface", ifn)))?;
    let old = rows.iter().find(|x| x.get("interface").is_some_and(|i| i == ifn)).ok_or("this interface is not a bridge port")?;
    let bridge = old.get("bridge").cloned().unwrap_or_default();
    let mut ops = vec![Op::on(BPORT, "set", "interface", ifn, vec![("pvid", pvid.to_string()), ("frame-types", frame_types.into())])];
    let mut undo = vec![Op::on(BPORT, "set", "interface", ifn, vec![("pvid", old.get("pvid").cloned().unwrap_or_else(|| "1".into())), ("frame-types", old.get("frame-types").cloned().unwrap_or_else(|| "admit-all".into()))])];
    if !tagged.is_empty() {
        let entries = print(r, BVLAN, &[".id", "vlan-ids", "tagged"], Some(("bridge", &bridge)))?;
        for v in tagged {
            let c = format!("tik:portvlan:{ifn}:{v}");
            match entries.iter().find(|e| e.get("vlan-ids").is_some_and(|ids| ids.split(',').any(|x| x.trim() == v.to_string()))) {
                Some(e) => {
                    let old_t = e.get("tagged").cloned().unwrap_or_default();
                    if old_t.split(',').any(|x| x == ifn) {
                        continue;
                    }
                    let id = e.get(".id").cloned().ok_or("bridge VLAN entry without id")?;
                    let new_t = if old_t.is_empty() { ifn.to_string() } else { format!("{old_t},{ifn}") };
                    ops.push(Op::on(BVLAN, "set", ".id", &id, vec![("tagged", new_t)]));
                    undo.insert(0, Op::on(BVLAN, "set", ".id", &id, vec![("tagged", old_t)]));
                }
                None => {
                    ops.push(Op::add(BVLAN, vec![("bridge", bridge.clone()), ("vlan-ids", v.to_string()), ("tagged", format!("{bridge},{ifn}")), ("comment", c.clone())]));
                    undo.insert(0, remove(BVLAN, &c));
                }
            }
        }
    }
    let mut p = plan(format!("Port {ifn}: native VLAN {pvid}{}", if tagged.is_empty() { String::new() } else { format!(", tagged {}", tagged.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(",")) }), Risk::High, ops, undo);
    p.warnings.push(format!("High risk: changes which VLANs {ifn} carries. If you manage the router through {ifn}, a wrong VLAN cuts you off until it reverts in 5 minutes."));
    p.warnings.push("Only takes effect when VLAN filtering is on for the bridge.".into());
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ros::queries::tests::{row, Fake};
    use serde_json::json;

    fn fake() -> Fake {
        let mut f = Fake::default();
        f.answers.insert("/interface/bridge/print".into(), Ok(vec![row(&[("name", "bridge"), ("vlan-filtering", "false"), ("igmp-snooping", "false")])]));
        f.answers.insert("/ip/firewall/filter/print".into(), Ok(vec![row(&[(".id", "*7")])]));
        f
    }
    #[test]
    fn removing_a_dhcp_option_takes_it_off_its_networks_and_back() {
        let mut f = Fake::default();
        f.answers.insert("/ip/dhcp-server/option/print".into(), Ok(vec![row(&[("name", "tftp"), ("code", "66"), ("value", "'192.0.2.5'"), ("comment", "tik:dhcpopt:tftp")])]));
        f.answers.insert("/ip/dhcp-server/network/print".into(), Ok(vec![row(&[("address", "192.168.88.0/24"), ("dhcp-option", "ntp,tftp")]), row(&[("address", "10.0.0.0/24"), ("dhcp-option", "ntp")]), row(&[("address", "10.1.0.0/24")])]));
        let p = go(json!({"kind": "remove-dhcp-option", "name": "tftp"}), &mut f).unwrap();
        assert_eq!(p.cli(), [r#"/ip/dhcp-server/network/set [find address="192.168.88.0/24"] dhcp-option=ntp"#, r#"/ip/dhcp-server/option/remove [find comment="tik:dhcpopt:tftp"]"#]);
        let undo = p.undo_cli();
        assert!(undo[0].starts_with("/ip/dhcp-server/option/add name=tftp code=66"), "{undo:?}");
        assert_eq!(undo[1], r#"/ip/dhcp-server/network/set [find address="192.168.88.0/24"] dhcp-option=ntp,tftp"#);
        assert!(p.warnings.iter().any(|w| w.contains("taken off")));
    }

    fn go(v: serde_json::Value, f: &mut Fake) -> Result<Plan, String> {
        compile(&v, f).expect("own kind")
    }

    #[test]
    fn vlan_only_networks_are_a_bridge_vlan_entry() {
        let p = go(json!({"kind":"create-network","name":"cams","vlan":50,"l2_only":true}), &mut fake()).unwrap();
        assert_eq!(p.cli(), ["/interface/bridge/vlan/add bridge=bridge vlan-ids=50 comment=tik:net:cams"]);
        assert_eq!(p.undo_cli(), [r#"/interface/bridge/vlan/remove [find comment="tik:net:cams"]"#]);
        for bad in [
            json!({"kind":"create-network","name":"cams","vlan":50,"l2_only":true,"subnet":"10.0.50.0/24"}),
            json!({"kind":"create-network","name":"cams","vlan":50,"l2_only":true,"isolated":true}),
            json!({"kind":"create-network","name":"cams","vlan":50,"l2_only":true,"internet":false}),
            json!({"kind":"create-network","name":"cams","vlan":1,"l2_only":true}),
            json!({"kind":"create-network","name":"cams","vlan":50,"l2_only":true,"dns":["10.0.0.1"]}),
        ] {
            assert!(go(bad.clone(), &mut fake()).is_err(), "{bad}");
        }
        let mut f = fake();
        f.answers.insert("/interface/bridge/vlan/print".into(), Ok(vec![row(&[("bridge", "bridge"), ("vlan-ids", "40-60")])]));
        assert!(go(json!({"kind":"create-network","name":"cams","vlan":50,"l2_only":true}), &mut f).unwrap_err().contains("already carries"));
        // and it is removed like any other network
        let mut f = fake();
        f.answers.insert("/interface/bridge/vlan/print".into(), Ok(vec![row(&[("bridge", "bridge"), ("vlan-ids", "50"), ("comment", "tik:net:cams")])]));
        assert!(go(json!({"kind":"remove-network","name":"cams"}), &mut f).is_ok());
    }

    #[test]
    fn internet_access_per_interface() {
        let mut f = fake();
        f.answers.insert("/interface/print".into(), Ok(vec![row(&[("name", "vlan30")])]));
        f.answers.insert("/interface/list/print".into(), Ok(vec![row(&[("name", "WAN")])]));
        let off = go(json!({"kind":"set-internet-access","interface":"vlan30","enabled":false}), &mut f).unwrap();
        assert_eq!(off.cli(), ["/ip/firewall/filter/add chain=forward in-interface=vlan30 out-interface-list=WAN connection-state=new action=drop place-before=*7 comment=tik:nowan:vlan30"]);
        assert_eq!(off.risk, Risk::Medium);
        assert_eq!(off.undo_cli(), [r#"/ip/firewall/filter/remove [find comment="tik:nowan:vlan30"]"#]);
        assert!(go(json!({"kind":"set-internet-access","interface":"vlan30","enabled":true}), &mut f).unwrap_err().contains("not blocked"));
        // no WAN list: refused
        let mut g = fake();
        g.answers.insert("/interface/print".into(), Ok(vec![row(&[("name", "vlan30")])]));
        assert!(go(json!({"kind":"set-internet-access","interface":"vlan30","enabled":false}), &mut g).unwrap_err().contains("WAN"));
        // on again: the rule goes back at the top on undo
        f.answers.insert("/ip/firewall/filter/print".into(), Ok(vec![
            row(&[(".id", "*9"), ("chain", "forward"), ("in-interface", "vlan30"), ("out-interface-list", "WAN"), ("connection-state", "new"), ("action", "drop"), ("comment", "tik:nowan:vlan30")]),
            row(&[(".id", "*7"), ("chain", "forward"), ("comment", "defconf: accept established")]),
        ]));
        // a router that answers `?k=v` queries like RouterOS does
        struct Q(Fake);
        impl Router for Q {
            fn run(&mut self, cmd: &crate::ros::cmd::Cmd) -> Result<Vec<Row>, String> {
                let w = cmd.words()?.to_vec();
                let q: Vec<(String, String)> = w.iter().filter_map(|x| x.strip_prefix('?')).filter_map(|x| x.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect();
                let keep: Option<Vec<&str>> = w.iter().find_map(|x| x.strip_prefix("=.proplist=")).map(|l| l.split(',').collect());
                let rows = self.0.answers.get(cmd.path()).cloned().unwrap_or(Ok(vec![]))?;
                Ok(rows.into_iter().filter(|r| q.iter().all(|(k, v)| r.get(k) == Some(v))).map(|r| r.into_iter().filter(|(k, _)| keep.as_ref().is_none_or(|p| p.contains(&k.as_str()))).collect()).collect())
            }
        }
        let mut f = Q(f);
        let on = compile(&json!({"kind":"set-internet-access","interface":"vlan30","enabled":true}), &mut f).unwrap().unwrap();
        assert_eq!(on.cli(), [r#"/ip/firewall/filter/remove [find comment="tik:nowan:vlan30"]"#]);
        // the undo puts it back before the rule that followed it, never before itself
        assert_eq!(on.undo_cli(), ["/ip/firewall/filter/add chain=forward in-interface=vlan30 out-interface-list=WAN connection-state=new action=drop place-before=*7 comment=tik:nowan:vlan30"]);
        assert!(compile(&json!({"kind":"set-internet-access","interface":"vlan30","enabled":false}), &mut f).unwrap().unwrap_err().contains("already"));
        assert!(go(json!({"kind":"set-internet-access","interface":"a;b","enabled":false}), &mut fake()).is_err());
    }

    #[test]
    fn dhcp_alert_uses_the_routers_own_mac_and_undoes_exactly() {
        let mut f = Fake::default();
        f.answers.insert("/ip/dhcp-server/print".into(), Ok(vec![row(&[("name", "lan"), ("interface", "bridge"), ("disabled", "false")]), row(&[("name", "old"), ("interface", "vlan9"), ("disabled", "true")])]));
        f.answers.insert("/interface/print".into(), Ok(vec![row(&[("name", "ether1"), ("mac-address", "02:00:00:00:00:10")]), row(&[("name", "bridge"), ("mac-address", "02:00:00:00:00:aa")])]));
        let p = go(json!({"kind":"dhcp-alert","interface":"bridge","enabled":true}), &mut f).unwrap();
        assert_eq!(p.cli(), ["/ip/dhcp-server/alert/add interface=bridge valid-server=02:00:00:00:00:AA disabled=no comment=tik:dhcp-alert:bridge"]);
        assert_eq!(p.undo_cli(), [r#"/ip/dhcp-server/alert/remove [find comment="tik:dhcp-alert:bridge"]"#]);
        assert!(matches!(p.risk, Risk::Medium));
        assert!(p.warnings[0].contains("only detects"));
        // no (enabled) DHCP server of ours there, a bad name, or an alert already there: refused
        assert!(go(json!({"kind":"dhcp-alert","interface":"vlan9","enabled":true}), &mut f).unwrap_err().contains("serves no DHCP"));
        assert!(go(json!({"kind":"dhcp-alert","interface":"bridge; /system/reboot","enabled":true}), &mut f).is_err());
        f.answers.insert("/ip/dhcp-server/alert/print".into(), Ok(vec![row(&[("interface", "bridge"), ("valid-server", "02:00:00:00:00:AA"), ("alert-timeout", "1h"), ("on-alert", "notify-me"), ("disabled", "false"), ("comment", "tik:dhcp-alert:bridge")])]));
        assert!(go(json!({"kind":"dhcp-alert","interface":"bridge","enabled":true}), &mut f).unwrap_err().contains("already"));
        // off: removes ours, undo puts back what was there
        let off = go(json!({"kind":"dhcp-alert","interface":"bridge","enabled":false}), &mut f).unwrap();
        assert_eq!(off.cli(), [r#"/ip/dhcp-server/alert/remove [find comment="tik:dhcp-alert:bridge"]"#]);
        assert_eq!(off.undo_cli(), ["/ip/dhcp-server/alert/add interface=bridge valid-server=02:00:00:00:00:AA alert-timeout=1h on-alert=notify-me disabled=false comment=tik:dhcp-alert:bridge"]);
        f.answers.insert("/ip/dhcp-server/alert/print".into(), Ok(vec![row(&[("interface", "bridge"), ("comment", "someone else's")])]));
        assert!(go(json!({"kind":"dhcp-alert","interface":"bridge","enabled":false}), &mut f).unwrap_err().contains("only DHCP alerts created by tikontrol"));
    }

    #[test]
    fn ntp_server_conflict_detection_and_relay() {
        let mut f = fake();
        f.answers.insert("/system/ntp/server/print".into(), Ok(vec![row(&[("enabled", "false")])]));
        f.answers.insert("/system/ntp/client/print".into(), Ok(vec![row(&[("enabled", "true")])]));
        f.answers.insert("/ip/dhcp-server/network/print".into(), Ok(vec![
            row(&[("address", "10.0.30.0/24"), ("gateway", "10.0.30.1")]),
            row(&[("address", "10.0.40.0/24"), ("gateway", "10.0.40.1"), ("ntp-server", "192.0.2.123")]),
        ]));
        let p = go(json!({"kind":"ntp-server","enabled":true,"dhcp":true}), &mut f).unwrap();
        assert_eq!(p.cli(), ["/system/ntp/server/set enabled=yes", r#"/ip/dhcp-server/network/set [find address="10.0.30.0/24"] ntp-server=10.0.30.1"#]);
        assert_eq!(p.undo_cli(), [r#"/ip/dhcp-server/network/set [find address="10.0.30.0/24"] ntp-server="""#, "/system/ntp/server/set enabled=no"]);
        assert_eq!(go(json!({"kind":"ntp-server","enabled":true}), &mut f).unwrap().cli().len(), 1);
        assert!(go(json!({"kind":"ntp-server","enabled":false}), &mut f).unwrap_err().contains("already off"));
        let mut on = fake();
        on.answers.insert("/system/ntp/server/print".into(), Ok(vec![row(&[("enabled", "true")])]));
        assert!(go(json!({"kind":"ntp-server","enabled":true}), &mut on).unwrap_err().contains("already on"));
        // no NTP server on this RouterOS
        assert!(go(json!({"kind":"ntp-server","enabled":true}), &mut fake()).is_err());

        f.answers.insert("/ip/dhcp-server/print".into(), Ok(vec![row(&[("name", "lan"), ("interface", "bridge"), ("conflict-detection", "false")])]));
        let c = go(json!({"kind":"set-dhcp-conflict-detection","server":"lan","enabled":true}), &mut f).unwrap();
        assert_eq!(c.cli(), [r#"/ip/dhcp-server/set [find name="lan"] conflict-detection=yes"#]);
        assert_eq!(c.undo_cli(), [r#"/ip/dhcp-server/set [find name="lan"] conflict-detection=no"#]);
        assert!(go(json!({"kind":"set-dhcp-conflict-detection","server":"lan","enabled":false}), &mut f).unwrap_err().contains("already"));

        // a relay: refused where this router already serves DHCP
        assert!(go(json!({"kind":"dhcp-relay","interface":"bridge","server":"10.9.0.5"}), &mut f).unwrap_err().contains("already has a DHCP server"));
        f.answers.insert("/ip/address/print".into(), Ok(vec![row(&[("address", "10.0.60.1/24"), ("interface", "vlan60")])]));
        let r = go(json!({"kind":"dhcp-relay","interface":"vlan60","server":"10.9.0.5"}), &mut f).unwrap();
        assert_eq!(r.cli(), ["/ip/dhcp-relay/add name=tik-relay-vlan60 interface=vlan60 dhcp-server=10.9.0.5 local-address=10.0.60.1 disabled=no comment=tik:relay:vlan60"]);
        assert!(go(json!({"kind":"dhcp-relay","interface":"vlan60","server":"10.0.60.1"}), &mut f).unwrap_err().contains("own address"));
        assert!(go(json!({"kind":"dhcp-relay","interface":"vlan70","server":"10.9.0.5"}), &mut f).unwrap_err().contains("no IPv4 address"));
        for bad in ["255.255.255.255", "127.0.0.1", "10.9.0.5; /system/reboot"] {
            assert!(go(json!({"kind":"dhcp-relay","interface":"vlan60","server":bad}), &mut f).is_err(), "{bad}");
        }
        f.answers.insert("/ip/dhcp-relay/print".into(), Ok(vec![row(&[("name", "tik-relay-vlan60"), ("interface", "vlan60"), ("dhcp-server", "10.9.0.5"), ("local-address", "10.0.60.1"), ("disabled", "false"), ("comment", "tik:relay:vlan60")]), row(&[("name", "other"), ("interface", "vlan61"), ("dhcp-server", "10.9.0.6")])]));
        let rm = go(json!({"kind":"remove-dhcp-relay","interface":"vlan60"}), &mut f).unwrap();
        assert_eq!(rm.undo_cli(), ["/ip/dhcp-relay/add name=tik-relay-vlan60 interface=vlan60 dhcp-server=10.9.0.5 local-address=10.0.60.1 disabled=false comment=tik:relay:vlan60"]);
        assert!(go(json!({"kind":"dhcp-relay","interface":"vlan60","server":"10.9.0.5"}), &mut f).unwrap_err().contains("already has a DHCP relay"));
    }

    #[test]
    fn create_network_compiles_all_objects_and_reverses() {
        let p = go(json!({"kind":"create-network","name":"IoT","vlan":30,"subnet":"10.0.30.0/24","isolated":true,"lease_time":"1d"}), &mut fake()).unwrap();
        let cli = p.cli();
        assert_eq!(cli[0], "/interface/vlan/add name=vlan30 interface=bridge vlan-id=30 comment=tik:net:IoT");
        assert!(cli.iter().any(|c| c.starts_with("/ip/address/add address=10.0.30.1/24 interface=vlan30")));
        assert!(cli.iter().any(|c| c.contains("/ip/pool/add name=tik-net-IoT ranges=10.0.30.10-10.0.30.254")));
        assert!(cli.iter().any(|c| c.contains("lease-time=1d")));
        assert!(cli.iter().any(|c| c.starts_with("/ip/dhcp-server/network/add address=10.0.30.0/24 gateway=10.0.30.1 dns-server=10.0.30.1")));
        assert_eq!(cli.iter().filter(|c| c.starts_with("/ip/firewall/filter/add") && c.contains("place-before=*7")).count(), 2);
        let undo = p.undo_cli();
        assert_eq!(undo.first().unwrap(), r#"/ip/firewall/filter/remove [find comment="tik:net:IoT"]"#);
        assert_eq!(undo.last().unwrap(), r#"/interface/vlan/remove [find comment="tik:net:IoT"]"#);
        let paths: Vec<&str> = p.undo.iter().map(|o| o.path).collect();
        assert_eq!(paths, [FILTER, MEMBER, DHCPN, DHCPS, POOL, ADDR, BVLAN, VLAN_IF]);
        assert!(p.warnings[0].contains("VLAN filtering off"));
        assert!(!cli.iter().any(|c| c.contains("vlan-filtering")), "never toggled as a side effect");
    }

    #[test]
    fn create_network_validates() {
        for bad in [
            json!({"kind":"create-network","name":"x","vlan":1,"subnet":"10.0.30.0/24"}),
            json!({"kind":"create-network","name":"x","vlan":30,"subnet":"10.0.30.5/24"}),
            json!({"kind":"create-network","name":"x","vlan":30,"subnet":"8.8.8.0/24"}),
            json!({"kind":"create-network","name":"a b","vlan":30,"subnet":"10.0.30.0/24"}),
            json!({"kind":"create-network","name":"x","vlan":30,"subnet":"10.0.30.0/24","range":"10.0.30.1-10.0.30.9"}),
            json!({"kind":"create-network","name":"x","vlan":30,"subnet":"10.0.30.0/24","extra":1}),
            json!({"kind":"set-poe","interface":"ether2","mode":"max"}),
            json!({"kind":"set-dhcp-lease","server":"s","lease_time":"1d; /system/reboot"}),
            json!({"kind":"dhcp-option","name":"o","code":66,"value_type":"text","value":"a'b"}),
            json!({"kind":"set-bridge-port","interface":"ether2","pvid":5000,"frame_types":"admit-all"}),
        ] {
            assert!(go(bad.clone(), &mut fake()).is_err(), "{bad}");
        }
        let mut f = fake();
        f.answers.insert("/ip/address/print".into(), Ok(vec![row(&[("address", "10.0.0.1/16")])]));
        assert!(go(json!({"kind":"create-network","name":"x","vlan":30,"subnet":"10.0.30.0/24"}), &mut f).unwrap_err().contains("overlaps"));
        assert!(compile(&json!({"kind":"block-client","mac":"x"}), &mut fake()).is_none());
    }

    #[test]
    fn remove_network_rebuilds_in_order() {
        let mut f = fake();
        f.answers.insert("/interface/vlan/print".into(), Ok(vec![row(&[("name", "vlan30"), ("interface", "bridge"), ("vlan-id", "30"), ("comment", "tik:net:IoT")]), row(&[("name", "vlan40"), ("interface", "bridge"), ("vlan-id", "40"), ("comment", "tik:net:Other")])]));
        f.answers.insert("/ip/pool/print".into(), Ok(vec![row(&[("name", "tik-net-IoT"), ("ranges", "10.0.30.10-10.0.30.254"), ("comment", "tik:net:IoT")])]));
        let p = go(json!({"kind":"remove-network","name":"IoT"}), &mut f).unwrap();
        assert_eq!(p.ops.first().unwrap().path, V6ADDR);
        assert_eq!(p.ops.last().unwrap().path, VLAN_IF);
        assert_eq!(p.undo[0].path, VLAN_IF);
        assert!(go(json!({"kind":"remove-network","name":"none"}), &mut Fake::default()).is_err());
        // DHCPv6 added later on vlan30 goes first, and comes back last
        f.answers.insert("/ipv6/dhcp-server/print".into(), Ok(vec![row(&[("name", "tik-v6-vlan30"), ("interface", "vlan30"), ("address-pool", "tik-v6"), ("comment", "tik:dhcpv6:vlan30")])]));
        let p = go(json!({"kind":"remove-network","name":"IoT"}), &mut f).unwrap();
        assert_eq!(p.cli()[0], r#"/ipv6/dhcp-server/remove [find comment="tik:dhcpv6:vlan30"]"#);
        assert_eq!(p.undo.last().unwrap().path, V6DHCPS);
    }

    #[test]
    fn high_risk_changes_are_flagged() {
        let p = go(json!({"kind":"set-vlan-filtering","bridge":"bridge","enabled":true}), &mut fake()).unwrap();
        assert_eq!(p.risk, Risk::High);
        assert!(p.warnings.iter().any(|w| w.contains("cut off")));
        let mut f = fake();
        f.answers.insert("/interface/bridge/port/print".into(), Ok(vec![row(&[("interface", "ether2"), ("pvid", "30")]), row(&[("interface", "ether3"), ("pvid", "40")]), row(&[("interface", "ether4"), ("pvid", "1")])]));
        f.answers.insert("/interface/bridge/vlan/print".into(), Ok(vec![row(&[("vlan-ids", "10,20-30")])]));
        let w = go(json!({"kind":"set-vlan-filtering","bridge":"bridge","enabled":true}), &mut f).unwrap().warnings;
        assert!(w.iter().any(|w| w.contains("ether3 (PVID 40)") && !w.contains("ether2") && !w.contains("ether4")), "{w:?}");
        f.answers.insert("/interface/bridge/vlan/print".into(), Ok(vec![row(&[("vlan-ids", "10")])]));
        let w = go(json!({"kind":"set-vlan-filtering","bridge":"bridge","enabled":true}), &mut f).unwrap().warnings;
        assert!(w.iter().any(|w| w.contains("ether2 (PVID 30), ether3 (PVID 40)")), "{w:?}");
        assert_eq!(p.undo_cli(), [r#"/interface/bridge/set [find name="bridge"] vlan-filtering=no"#]);
        let mut f = fake();
        f.answers.insert("/interface/bridge/port/print".into(), Ok(vec![row(&[("interface", "ether2"), ("bridge", "other"), ("pvid", "9")]), row(&[("interface", "ether3"), ("bridge", "bridge"), ("pvid", "1"), ("frame-types", "admit-all")])]));
        f.answers.insert("/interface/bridge/vlan/print".into(), Ok(vec![row(&[(".id", "*3"), ("vlan-ids", "30"), ("tagged", "bridge")])]));
        let p = go(json!({"kind":"port-profile","interface":"ether3","pvid":1,"tagged":[30,40]}), &mut f).unwrap();
        assert_eq!(p.risk, Risk::High);
        assert!(p.cli().contains(&r#"/interface/bridge/vlan/set [find .id="*3"] tagged=bridge,ether3"#.to_string()));
        assert!(p.cli().iter().any(|c| c.starts_with("/interface/bridge/vlan/add bridge=bridge vlan-ids=40 tagged=bridge,ether3")));
        assert_eq!(p.undo.last().unwrap().path, BPORT, "port settings restored last");
    }

    #[test]
    fn settings_restore_previous_values() {
        let mut f = fake();
        f.answers.insert("/ip/dns/print".into(), Ok(vec![row(&[("mdns-repeat-ifaces", "bridge")])]));
        let p = go(json!({"kind":"set-mdns-repeat","interfaces":["bridge","vlan30"]}), &mut f).unwrap();
        assert_eq!(p.cli(), ["/ip/dns/set mdns-repeat-ifaces=bridge,vlan30"]);
        assert_eq!(p.undo_cli(), ["/ip/dns/set mdns-repeat-ifaces=bridge"]);
        f.answers.insert("/interface/ethernet/print".into(), Ok(vec![row(&[("disabled", "false")])]));
        let p = go(json!({"kind":"set-port-enabled","interface":"ether4","enabled":false}), &mut f).unwrap();
        assert_eq!(p.cli(), [r#"/interface/ethernet/set [find name="ether4"] disabled=yes"#]);
        assert_eq!(p.undo_cli(), [r#"/interface/ethernet/set [find name="ether4"] disabled=no"#]);
        assert!(go(json!({"kind":"set-poe","interface":"ether2","mode":"auto-on"}), &mut f).unwrap_err().contains("no PoE"));
        assert!(go(json!({"kind":"poe-power-cycle","interface":"ether2"}), &mut f).unwrap_err().contains("no PoE"));
        let mut g = Fake::default();
        g.answers.insert("/interface/ethernet/poe/print".into(), Ok(vec![row(&[("poe-out", "auto-on")])]));
        let p = go(json!({"kind":"poe-power-cycle","interface":"ether2","seconds":3}), &mut g).unwrap();
        assert_eq!(p.cli(), [r#"/interface/ethernet/poe/power-cycle [find name="ether2"] duration=3s"#]);
        assert!(!p.revertible);
        assert!(go(json!({"kind":"poe-power-cycle","interface":"ether2","seconds":0}), &mut g).is_err());
        f.answers.insert("/ip/dhcp-server/network/print".into(), Ok(vec![row(&[("gateway", "10.0.30.1"), ("dns-server", "10.0.30.1"), ("dhcp-option", "")])]));
        let p = go(json!({"kind":"set-dhcp-network","address":"10.0.30.0/24","dns":["9.9.9.9"]}), &mut f).unwrap();
        assert_eq!(p.undo_cli(), [r#"/ip/dhcp-server/network/set [find address="10.0.30.0/24"] dns-server=10.0.30.1"#]);
        let p = go(json!({"kind":"dhcp-option","name":"tftp","code":66,"value_type":"text","value":"boot.lan","network":"10.0.30.0/24"}), &mut f).unwrap();
        assert!(p.cli()[0].contains("value=\"s'boot.lan'\""), "{:?}", p.cli());
        assert_eq!(p.undo.last().unwrap().path, DHCPO);
    }

    #[test]
    fn ipv6_lan_and_domain_compile_with_undo() {
        let mut f = fake();
        assert!(go(json!({"kind":"ipv6-lan","interface":"vlan30","pool":"tik-v6"}), &mut f).unwrap_err().contains("no IPv6 pool"));
        f.answers.insert("/ipv6/pool/print".into(), Ok(vec![row(&[("name", "tik-v6")])]));
        let p = go(json!({"kind":"ipv6-lan","interface":"vlan30","pool":"tik-v6"}), &mut f).unwrap();
        assert_eq!(p.cli(), ["/ipv6/address/add interface=vlan30 from-pool=tik-v6 advertise=yes comment=tik:v6lan:vlan30"]);
        assert_eq!(p.undo_cli(), [r#"/ipv6/address/remove [find comment="tik:v6lan:vlan30"]"#]);
        f.answers.insert("/ip/dhcp-server/network/print".into(), Ok(vec![row(&[("domain", "old.lan")])]));
        let p = go(json!({"kind":"set-dhcp-network","address":"10.0.30.0/24","domain":"iot.lan"}), &mut f).unwrap();
        assert_eq!(p.cli(), [r#"/ip/dhcp-server/network/set [find address="10.0.30.0/24"] domain=iot.lan"#]);
        assert_eq!(p.undo_cli(), [r#"/ip/dhcp-server/network/set [find address="10.0.30.0/24"] domain=old.lan"#]);
        for b in [json!({"kind":"ipv6-lan","interface":"vlan30","pool":"x\" ; /system/reboot"}), json!({"kind":"set-dhcp-network","address":"10.0.30.0/24","domain":"a b;c"}), json!({"kind":"ipv6-lan","interface":"vlan30","pool":""})] {
            assert!(go(b.clone(), &mut f).is_err(), "{b}");
        }
    }

    #[test]
    fn dhcpv6_server_needs_ipv6_and_a_pool() {
        let mut f = fake();
        f.answers.insert("/ipv6/settings/print".into(), Ok(vec![row(&[("disable-ipv6", "true")])]));
        assert!(go(json!({"kind":"dhcpv6-server","interface":"vlan30"}), &mut f).unwrap_err().contains("turned off"));
        f.answers.insert("/ipv6/settings/print".into(), Err("no such command".into()));
        assert!(go(json!({"kind":"dhcpv6-server","interface":"vlan30"}), &mut f).unwrap_err().contains("no IPv6 support"));
        f.answers.insert("/ipv6/settings/print".into(), Ok(vec![row(&[("disable-ipv6", "false")])]));
        assert!(go(json!({"kind":"dhcpv6-server","interface":"vlan30"}), &mut f).unwrap_err().contains("no IPv6 prefix"));
        f.answers.insert("/ipv6/address/print".into(), Ok(vec![row(&[("from-pool", "")]), row(&[("from-pool", "tik-v6")])]));
        assert!(go(json!({"kind":"dhcpv6-server","interface":"vlan30"}), &mut f).unwrap_err().contains("no IPv6 pool"));
        f.answers.insert("/ipv6/pool/print".into(), Ok(vec![row(&[("name", "tik-v6")])]));
        let p = go(json!({"kind":"dhcpv6-server","interface":"vlan30"}), &mut f).unwrap();
        assert_eq!(p.cli(), ["/ipv6/dhcp-server/add name=tik-v6-vlan30 interface=vlan30 address-pool=tik-v6 comment=tik:dhcpv6:vlan30"]);
        assert_eq!(p.undo_cli(), [r#"/ipv6/dhcp-server/remove [find comment="tik:dhcpv6:vlan30"]"#]);
        f.answers.insert("/ipv6/dhcp-server/print".into(), Ok(vec![row(&[("name", "other"), ("interface", "vlan30"), ("address-pool", "tik-v6")])]));
        assert!(go(json!({"kind":"dhcpv6-server","interface":"vlan30"}), &mut f).unwrap_err().contains("already has"));
        for b in [json!({"kind":"dhcpv6-server","interface":"vlan30; /system/reboot"}), json!({"kind":"dhcpv6-server","interface":""}), json!({"kind":"dhcpv6-server","interface":"x","pool":"y"})] {
            assert!(go(b.clone(), &mut f).is_err(), "{b}");
        }
    }

    #[test]
    fn remove_dhcpv6_server_rebuilds_ours_only() {
        assert!(go(json!({"kind":"remove-dhcpv6-server","interface":"vlan30"}), &mut fake()).unwrap_err().contains("created by tikontrol"));
        let mut f = fake();
        f.answers.insert("/ipv6/dhcp-server/print".into(), Ok(vec![row(&[("name", "tik-v6-vlan30"), ("interface", "vlan30"), ("address-pool", "tik-v6"), ("comment", "tik:dhcpv6:vlan30")]), row(&[("name", "other"), ("interface", "vlan31"), ("address-pool", "x")])]));
        let p = go(json!({"kind":"remove-dhcpv6-server","interface":"vlan30"}), &mut f).unwrap();
        assert_eq!(p.cli(), [r#"/ipv6/dhcp-server/remove [find comment="tik:dhcpv6:vlan30"]"#]);
        assert_eq!(p.undo_cli(), ["/ipv6/dhcp-server/add name=tik-v6-vlan30 interface=vlan30 address-pool=tik-v6 comment=tik:dhcpv6:vlan30"]);
    }

    #[test]
    fn one_way_isolation_drops_only_new_connections_out_of_the_network() {
        let p = go(json!({"kind":"create-network","name":"IoT","vlan":30,"subnet":"10.0.30.0/24","isolation":"one-way"}), &mut fake()).unwrap();
        let rules: Vec<String> = p.cli().into_iter().filter(|c| c.starts_with("/ip/firewall/filter/add")).collect();
        assert_eq!(rules, ["/ip/firewall/filter/add chain=forward in-interface=vlan30 out-interface-list=\"!WAN\" connection-state=new action=drop place-before=*7 comment=tik:net:IoT"]);
        assert!(p.warnings.iter().any(|w| w.contains("One-way") && w.contains("can reach them")));
        assert_eq!(p.undo_cli()[0], r#"/ip/firewall/filter/remove [find comment="tik:net:IoT"]"#);
        // the old flag still means both ways; guests are always both ways
        let both = go(json!({"kind":"create-network","name":"IoT","vlan":30,"subnet":"10.0.30.0/24","isolation":"both"}), &mut fake()).unwrap();
        assert_eq!(both.cli().iter().filter(|c| c.starts_with("/ip/firewall/filter/add")).count(), 2);
        let none = go(json!({"kind":"create-network","name":"IoT","vlan":30,"subnet":"10.0.30.0/24","isolation":"none"}), &mut fake()).unwrap();
        assert!(!none.cli().iter().any(|c| c.starts_with("/ip/firewall")));
        for bad in [
            json!({"kind":"create-network","name":"x","vlan":30,"subnet":"10.0.30.0/24","isolation":"some"}),
            json!({"kind":"create-network","name":"x","vlan":30,"subnet":"10.0.30.0/24","isolated":true,"isolation":"one-way"}),
            json!({"kind":"create-network","name":"x","vlan":30,"subnet":"10.0.30.0/24","guest":true,"isolation":"none"}),
            json!({"kind":"create-network","name":"x","vlan":30,"l2_only":true,"isolation":"one-way"}),
        ] {
            assert!(go(bad.clone(), &mut fake()).is_err(), "{bad}");
        }
        assert!(go(json!({"kind":"create-network","name":"x","vlan":30,"l2_only":true,"isolation":"none"}), &mut fake()).is_ok());
    }

    fn iso_fake(rules: Vec<Row>) -> Fake {
        let mut f = fake();
        f.answers.insert("/interface/vlan/print".into(), Ok(vec![row(&[("name", "vlan30"), ("comment", "tik:net:IoT")]), row(&[("name", "vlan40"), ("comment", "tik:net:Other")])]));
        f.answers.insert("/ip/firewall/filter/print".into(), Ok(rules));
        f
    }

    #[test]
    fn changing_isolation_swaps_only_the_isolation_rules_and_puts_them_back() {
        let both = vec![
            row(&[(".id", "*1"), ("chain", "forward"), ("in-interface", "vlan30"), ("out-interface-list", "!WAN"), ("action", "drop"), ("comment", "tik:net:IoT")]),
            row(&[(".id", "*2"), ("chain", "forward"), ("out-interface", "vlan30"), ("in-interface-list", "!WAN"), ("action", "drop"), ("comment", "tik:net:IoT")]),
            // internet off: same tag, not an isolation rule
            row(&[(".id", "*3"), ("chain", "forward"), ("in-interface", "vlan30"), ("out-interface-list", "WAN"), ("action", "drop"), ("comment", "tik:net:IoT")]),
            row(&[(".id", "*4"), ("chain", "forward"), ("action", "fasttrack-connection"), ("connection-state", "established,related")]),
            row(&[(".id", "*5"), ("chain", "input"), ("action", "accept")]),
        ];
        let mut f = iso_fake(both.clone());
        let p = go(json!({"kind":"set-network-isolation","name":"IoT","isolation":"one-way"}), &mut f).unwrap();
        assert_eq!(
            p.cli(),
            [
                r#"/ip/firewall/filter/remove [find .id="*1"]"#,
                r#"/ip/firewall/filter/remove [find .id="*2"]"#,
                "/ip/firewall/filter/add chain=forward in-interface=vlan30 out-interface-list=\"!WAN\" connection-state=new action=drop place-before=*3 comment=tik:netiso:IoT",
            ]
        );
        assert_eq!(
            p.undo_cli(),
            [
                r#"/ip/firewall/filter/remove [find comment="tik:netiso:IoT"]"#,
                "/ip/firewall/filter/add chain=forward in-interface=vlan30 out-interface-list=\"!WAN\" action=drop place-before=*3 comment=tik:net:IoT",
                "/ip/firewall/filter/add chain=forward out-interface=vlan30 in-interface-list=\"!WAN\" action=drop place-before=*3 comment=tik:net:IoT",
            ]
        );
        assert!(p.warnings.iter().any(|w| w.contains("One-way")));
        assert!(go(json!({"kind":"set-network-isolation","name":"IoT","isolation":"both"}), &mut f).unwrap_err().contains("already"));

        // one-way (set later) → none: our netiso rule goes, and comes back on undo
        let mut f = iso_fake(vec![
            row(&[(".id", "*9"), ("chain", "forward"), ("in-interface", "vlan30"), ("out-interface-list", "!WAN"), ("connection-state", "new"), ("action", "drop"), ("comment", "tik:netiso:IoT")]),
            row(&[(".id", "*4"), ("chain", "forward"), ("action", "accept")]),
        ]);
        let p = go(json!({"kind":"set-network-isolation","name":"IoT","isolation":"none"}), &mut f).unwrap();
        assert_eq!(p.cli(), [r#"/ip/firewall/filter/remove [find comment="tik:netiso:IoT"]"#]);
        assert_eq!(p.undo_cli(), ["/ip/firewall/filter/add chain=forward in-interface=vlan30 out-interface-list=\"!WAN\" connection-state=new action=drop place-before=*4 comment=tik:netiso:IoT"]);
        assert_eq!(p.risk, Risk::Medium);

        // none → one-way with no forward rules at all: appended, undo removes it
        let mut f = iso_fake(vec![]);
        let p = go(json!({"kind":"set-network-isolation","name":"IoT","isolation":"one-way"}), &mut f).unwrap();
        assert_eq!(p.cli(), ["/ip/firewall/filter/add chain=forward in-interface=vlan30 out-interface-list=\"!WAN\" connection-state=new action=drop comment=tik:netiso:IoT"]);
        assert_eq!(p.undo_cli(), [r#"/ip/firewall/filter/remove [find comment="tik:netiso:IoT"]"#]);

        assert!(go(json!({"kind":"set-network-isolation","name":"Nope","isolation":"one-way"}), &mut iso_fake(vec![])).unwrap_err().contains("only networks created by tikontrol"));
        assert!(go(json!({"kind":"set-network-isolation","name":"IoT","isolation":"half"}), &mut iso_fake(vec![])).is_err());
    }

    #[test]
    fn remove_network_also_removes_isolation_set_later() {
        let mut f = iso_fake(vec![row(&[("chain", "forward"), ("in-interface", "vlan30"), ("out-interface-list", "!WAN"), ("connection-state", "new"), ("action", "drop"), ("comment", "tik:netiso:IoT")])]);
        let p = go(json!({"kind":"remove-network","name":"IoT"}), &mut f).unwrap();
        assert!(p.cli().contains(&r#"/ip/firewall/filter/remove [find comment="tik:netiso:IoT"]"#.to_string()));
        assert!(p.undo_cli().iter().any(|c| c.contains("connection-state=new") && c.contains("comment=tik:netiso:IoT")));
    }

    #[test]
    fn isolation_covers_ipv6_skips_dynamic_and_disabled_rules_and_anchors_on_tags() {
        // create with IPv6: the same rule in the IPv6 filter, before its first non-dynamic rule
        let mut f = fake();
        f.answers.insert("/ip/firewall/filter/print".into(), Ok(vec![row(&[(".id", "*1"), ("chain", "forward"), ("dynamic", "true")]), row(&[(".id", "*7"), ("chain", "forward")])]));
        f.answers.insert("/ipv6/pool/print".into(), Ok(vec![row(&[("name", "pd")])]));
        f.answers.insert("/ipv6/firewall/filter/print".into(), Ok(vec![row(&[(".id", "*20"), ("chain", "input")]), row(&[(".id", "*21"), ("chain", "forward")])]));
        let p = go(json!({"kind":"create-network","name":"IoT","vlan":30,"subnet":"10.0.30.0/24","isolation":"one-way","ipv6_pool":"pd"}), &mut f).unwrap();
        let cli = p.cli();
        assert!(cli.iter().any(|c| c.starts_with("/ip/firewall/filter/add") && c.contains("place-before=*7")), "dynamic *1 skipped: {cli:?}");
        assert!(cli.contains(&"/ipv6/firewall/filter/add chain=forward in-interface=vlan30 out-interface-list=\"!WAN\" connection-state=new action=drop place-before=*21 comment=tik:net:IoT".to_string()), "{cli:?}");
        assert!(p.undo_cli().contains(&r#"/ipv6/firewall/filter/remove [find comment="tik:net:IoT"]"#.to_string()));

        // change: a disabled rule doesn't count, comes back disabled; the next tikontrol rule is an anchor by tag
        let mut f = iso_fake(vec![
            row(&[(".id", "*1"), ("chain", "forward"), ("in-interface", "vlan30"), ("out-interface-list", "!WAN"), ("action", "drop"), ("disabled", "true"), ("log", "true"), ("log-prefix", "iso"), ("comment", "tik:net:IoT")]),
            row(&[(".id", "*2"), ("chain", "forward"), ("action", "drop"), ("comment", "tik:block:02:00:00:00:00:01")]),
        ]);
        f.answers.insert("/ipv6/address/print".into(), Ok(vec![row(&[("interface", "vlan30"), ("address", "fe80::1/64")]), row(&[("interface", "vlan40"), ("address", "2001:db8:1::1/64")])]));
        let p = go(json!({"kind":"set-network-isolation","name":"IoT","isolation":"one-way"}), &mut f).unwrap();
        assert!(p.cli().iter().all(|c| !c.starts_with("/ipv6")), "vlan30 has only a link-local address: {:?}", p.cli());
        assert_eq!(p.cli()[1], r#"/ip/firewall/filter/add chain=forward in-interface=vlan30 out-interface-list="!WAN" connection-state=new action=drop place-before=[:pick [/ip/firewall/filter/find comment="tik:block:02:00:00:00:00:01"] 0] comment=tik:netiso:IoT"#);
        assert!(p.undo_cli()[1].contains("disabled=yes log=yes log-prefix=iso"), "{:?}", p.undo_cli());
        assert_eq!(p.risk, Risk::Medium);
        // a disabled both-way rule doesn't make the network isolated: asking for none is a no-op only without it
        f.answers.insert("/ipv6/address/print".into(), Ok(vec![row(&[("interface", "vlan30"), ("address", "2001:db8:30::1/64")])]));
        f.answers.insert("/ipv6/firewall/filter/print".into(), Ok(vec![]));
        let p = go(json!({"kind":"set-network-isolation","name":"IoT","isolation":"both"}), &mut f).unwrap();
        assert_eq!(p.cli().iter().filter(|c| c.starts_with("/ipv6/firewall/filter/add")).count(), 2);
        assert_eq!(p.risk, Risk::Low);
    }

    #[test]
    fn remove_network_puts_isolation_rules_back_in_place() {
        let mut f = iso_fake(vec![
            row(&[(".id", "*1"), ("chain", "forward"), ("in-interface", "vlan30"), ("out-interface-list", "!WAN"), ("connection-state", "new"), ("action", "drop"), ("comment", "tik:netiso:IoT")]),
            row(&[(".id", "*2"), ("chain", "forward"), ("in-interface", "vlan30"), ("out-interface-list", "WAN"), ("action", "drop"), ("comment", "tik:net:IoT")]),
            row(&[(".id", "*3"), ("chain", "forward"), ("action", "fasttrack-connection")]),
        ]);
        let p = go(json!({"kind":"remove-network","name":"IoT"}), &mut f).unwrap();
        let undo = p.undo_cli();
        assert!(undo.iter().any(|c| c.contains("out-interface-list=WAN") && c.contains("place-before=*3") && c.ends_with("comment=tik:net:IoT")), "{undo:?}");
        let iso = undo.iter().find(|c| c.ends_with("comment=tik:netiso:IoT")).unwrap();
        assert!(iso.contains(r#"place-before=[:pick [/ip/firewall/filter/find comment="tik:net:IoT"] 0]"#), "{iso}");
        let net = undo.iter().position(|c| c.ends_with("comment=tik:net:IoT") && c.starts_with("/ip/firewall")).unwrap();
        assert!(net < undo.iter().position(|c| c == iso).unwrap(), "the anchor comes back first");
    }

    #[test]
    fn ipv6_later_gets_the_networks_isolation_and_no_internet_rules() {
        let mut f = iso_fake(vec![
            row(&[(".id", "*1"), ("chain", "forward"), ("in-interface", "vlan30"), ("out-interface-list", "!WAN"), ("connection-state", "new"), ("action", "drop"), ("comment", "tik:netiso:IoT")]),
            row(&[(".id", "*2"), ("chain", "forward"), ("in-interface", "vlan30"), ("out-interface-list", "WAN"), ("connection-state", "new"), ("action", "drop"), ("comment", "tik:nowan:vlan30")]),
            row(&[(".id", "*3"), ("chain", "forward"), ("in-interface", "vlan40"), ("out-interface-list", "!WAN"), ("action", "drop"), ("comment", "tik:net:Other")]),
        ]);
        f.answers.insert("/ipv6/pool/print".into(), Ok(vec![row(&[("name", "pd")])]));
        f.answers.insert("/ipv6/firewall/filter/print".into(), Ok(vec![row(&[(".id", "*30"), ("chain", "forward"), ("comment", "tik:netiso:Other")])]));
        let p = go(json!({"kind":"ipv6-lan","interface":"vlan30","pool":"pd"}), &mut f).unwrap();
        assert_eq!(
            p.cli()[1..],
            [
                "/ipv6/firewall/filter/add chain=forward in-interface=vlan30 out-interface-list=\"!WAN\" connection-state=new action=drop place-before=*30 comment=tik:netiso:IoT",
                "/ipv6/firewall/filter/add chain=forward in-interface=vlan30 out-interface-list=WAN connection-state=new action=drop place-before=*30 comment=tik:nowan:vlan30",
            ]
        );
        assert_eq!(p.undo_cli(), [r#"/ipv6/firewall/filter/remove [find comment="tik:nowan:vlan30"]"#, r#"/ipv6/firewall/filter/remove [find comment="tik:netiso:IoT"]"#, r#"/ipv6/address/remove [find comment="tik:v6lan:vlan30"]"#]);
        // already fenced over IPv6: nothing added twice; both-way isolation: two rules, one undo
        f.answers.insert("/ipv6/firewall/filter/print".into(), Ok(vec![row(&[("comment", "tik:netiso:IoT")]), row(&[("comment", "tik:nowan:vlan30")])]));
        assert_eq!(go(json!({"kind":"ipv6-lan","interface":"vlan30","pool":"pd"}), &mut f).unwrap().cli().len(), 1);
        let mut f = iso_fake(vec![row(&[("chain", "forward"), ("in-interface", "vlan30"), ("out-interface-list", "!WAN"), ("action", "drop"), ("comment", "tik:net:IoT")]), row(&[("chain", "forward"), ("out-interface", "vlan30"), ("in-interface-list", "!WAN"), ("action", "drop"), ("comment", "tik:net:IoT")])]);
        f.answers.insert("/ipv6/pool/print".into(), Ok(vec![row(&[("name", "pd")])]));
        let p = go(json!({"kind":"ipv6-lan","interface":"vlan30","pool":"pd"}), &mut f).unwrap();
        assert_eq!(p.cli().iter().filter(|c| c.starts_with("/ipv6/firewall/filter/add")).count(), 2);
        assert_eq!(p.undo_cli().len(), 2);
        // a plain interface without tikontrol rules: just the address
        assert_eq!(go(json!({"kind":"ipv6-lan","interface":"vlan50","pool":"pd"}), &mut f).unwrap().cli().len(), 1);
    }

    #[test]
    fn no_internet_blocks_ipv6_too() {
        let mut f = fake();
        f.answers.insert("/ipv6/pool/print".into(), Ok(vec![row(&[("name", "pd")])]));
        let p = go(json!({"kind":"create-network","name":"IoT","vlan":30,"subnet":"10.0.30.0/24","internet":false,"ipv6_pool":"pd"}), &mut f).unwrap();
        assert!(p.cli().iter().any(|c| c.starts_with("/ipv6/firewall/filter/add chain=forward in-interface=vlan30 out-interface-list=WAN action=drop") && c.ends_with("comment=tik:net:IoT")), "{:?}", p.cli());
        assert!(p.undo_cli().contains(&r#"/ipv6/firewall/filter/remove [find comment="tik:net:IoT"]"#.to_string()));

        let mut f = fake();
        f.answers.insert("/interface/print".into(), Ok(vec![row(&[("name", "vlan30")])]));
        f.answers.insert("/interface/list/print".into(), Ok(vec![row(&[("name", "WAN")])]));
        f.answers.insert("/ipv6/address/print".into(), Ok(vec![row(&[("interface", "vlan30"), ("address", "2001:db8:30::1/64")])]));
        f.answers.insert("/ip/firewall/filter/print".into(), Ok(vec![row(&[(".id", "*7"), ("chain", "forward")])]));
        let off = go(json!({"kind":"set-internet-access","interface":"vlan30","enabled":false}), &mut f).unwrap();
        assert_eq!(off.cli()[1], "/ipv6/firewall/filter/add chain=forward in-interface=vlan30 out-interface-list=WAN connection-state=new action=drop comment=tik:nowan:vlan30");
        assert_eq!(off.undo_cli(), [r#"/ipv6/firewall/filter/remove [find comment="tik:nowan:vlan30"]"#, r#"/ip/firewall/filter/remove [find comment="tik:nowan:vlan30"]"#]);
        // on again: both removed, both come back
        let rule = |id: &str| row(&[(".id", id), ("chain", "forward"), ("in-interface", "vlan30"), ("out-interface-list", "WAN"), ("connection-state", "new"), ("action", "drop"), ("comment", "tik:nowan:vlan30")]);
        f.answers.insert("/ip/firewall/filter/print".into(), Ok(vec![rule("*8"), row(&[(".id", "*7"), ("chain", "forward")])]));
        f.answers.insert("/ipv6/firewall/filter/print".into(), Ok(vec![rule("*9"), row(&[(".id", "*10"), ("chain", "forward")])]));
        let on = go(json!({"kind":"set-internet-access","interface":"vlan30","enabled":true}), &mut f).unwrap();
        assert_eq!(on.cli(), [r#"/ip/firewall/filter/remove [find comment="tik:nowan:vlan30"]"#, r#"/ipv6/firewall/filter/remove [find comment="tik:nowan:vlan30"]"#]);
        assert!(on.undo_cli()[0].starts_with("/ipv6/firewall/filter/add") && on.undo_cli()[0].contains("place-before=*10"), "{:?}", on.undo_cli());
        assert!(on.undo_cli()[1].starts_with("/ip/firewall/filter/add") && on.undo_cli()[1].contains("place-before=*7"));
    }

    #[test]
    fn every_kind_is_routed_here() {
        for k in KINDS {
            let e = go(json!({"kind": k}), &mut fake()).unwrap_err();
            assert!(!e.contains("unknown variant"), "{k}: {e}");
        }
    }
}
