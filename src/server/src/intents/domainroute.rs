//! Domain-based policy routes (docs/FEATURES.md "Routing"): "send example.com and its subdomains over the second
//! WAN, or through a VPN client". RouterOS routing rules can't match a domain, so the router learns the addresses:
//!
//! 1. one `/ip/dns/static type=FWD match-subdomain=yes address-list=<list>` entry per domain: every answer the
//!    router's resolver gives for those names lands in the address list (RouterOS 7.x);
//! 2. new LAN connections to that list get a connection mark, and marked connections a routing mark (mangle), so a
//!    connection keeps its path even after the address list entry times out. Private, CGNAT and the router's own
//!    networks (list `tik-droute-<name>-lan`, like multiwan.rs `tik-pcc-local`) and the router's own addresses are
//!    never marked, so a DNS answer with a private address can't send LAN traffic out the WAN or the tunnel;
//! 3. the mark is a routing table of its own with one default route: the chosen WAN's gateway, or the VPN client's
//!    interface; marked connections are kept out of FastTrack (FastTracked packets skip mangle).
//!
//! Everything carries `comment=tik:droute:<name>`; the list, the mark and the table are all `tik-droute-<name>`.
//! The inverse removes exactly that, and removing a route re-adds what was read back. It only works for devices that
//! ask the router for DNS: the plan says so and points at "Stop DNS bypass" (security.rs `force-local-dns`).
//!
//! Clashes are refused, not guessed at: weighted load balancing (multiwan.rs `tik:pcc`) marks every new connection,
//! and other mangle rules that mark or end prerouting would fight these marks. Sending a domain out a WAN is refused
//! while a VPN client has a kill switch, since devices behind it could then reach that domain without the VPN;
//! vpn.rs refuses the kill switch the other way round.

use super::internet::{parse, rm, with};
use super::multiwan::{addresses, back, gateway, local_nets, off, tagged, wan_members, wan_name, MANGLE_KEYS};
use crate::apply::{dns_name, ipv4, plan, Op, Plan, Risk};
use crate::ros::cmd::Cmd;
use crate::ros::conn::{Router, Row};
use serde::Deserialize;
use serde_json::Value;

const STATIC: &str = "/ip/dns/static";
const MANGLE: &str = "/ip/firewall/mangle";
const FILTER: &str = "/ip/firewall/filter";
const ADDR_LIST: &str = "/ip/firewall/address-list";
const ROUTE: &str = "/ip/route";
const TABLE: &str = "/routing/table";
/// Tag prefix of everything a domain route creates.
pub const TAG: &str = "tik:droute:";
const MAX_DOMAINS: usize = 16;

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum I {
    /// `via`: "wan" (an interface of the WAN list plus its gateway) or "vpn" (a WireGuard VPN client made by tikontrol).
    /// `forward_to`: the DNS server the router asks for these names; empty: the router's first upstream server.
    DomainRoute {
        name: String,
        domains: Vec<String>,
        via: String,
        interface: String,
        #[serde(default)]
        gateway: String,
        #[serde(default)]
        forward_to: String,
    },
    RemoveDomainRoute { name: String },
}

const KINDS: &[&str] = &["domain-route", "remove-domain-route"];

pub fn compile(v: &Value, r: &mut dyn Router) -> Option<Result<Plan, String>> {
    parse::<I>(v, KINDS).map(|i| i.and_then(|i| build(i, r)))
}

/// Route names: 1-20 letters, digits, - and _ (they become a tag, an address list and a routing table name).
fn route_name(s: &str) -> Result<String, String> {
    let s = s.trim();
    let ok = (1..=20).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    ok.then(|| s.to_string()).ok_or_else(|| "invalid name (1-20 letters, digits, - and _)".into())
}

/// Public suffixes under which anyone can register a name: capturing one would send strangers' sites too. A short
/// list of common ones, not the whole Public Suffix List.
const SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "ne.jp", "or.jp", "co.kr", "com.br", "com.cn", "com.mx",
    "com.tr", "co.in", "co.za", "com.sg", "com.hk", "com.tw", "github.io", "gitlab.io", "pages.dev", "workers.dev", "netlify.app", "vercel.app",
    "herokuapp.com", "azurewebsites.net", "cloudfront.net", "appspot.com", "blogspot.com", "duckdns.org", "no-ip.org", "ddns.net", "dynu.net",
    "sn.mynetname.net", "eu.org",
];

/// Domains: valid DNS names with at least two labels and not a public suffix, so a whole top-level domain or a shared
/// hosting suffix can't be captured; no duplicates.
pub fn domains(v: &[String]) -> Result<Vec<String>, String> {
    if v.is_empty() || v.len() > MAX_DOMAINS {
        return Err(format!("give 1-{MAX_DOMAINS} domains"));
    }
    let mut out: Vec<String> = vec![];
    for d in v {
        let d = dns_name(d.trim().trim_start_matches("*.")).map_err(|_| "invalid domain (e.g. example.com)".to_string())?;
        if !d.contains('.') {
            return Err(format!("{d}: name a domain such as example.com, not a whole top-level domain"));
        }
        if SUFFIXES.contains(&d.as_str()) {
            return Err(format!("{d}: anyone can have a name under it, so it would send other people's sites too. Name the domain itself (e.g. example.{d})"));
        }
        if !out.contains(&d) {
            out.push(d);
        }
    }
    Ok(out)
}

fn rows(r: &mut dyn Router, path: &str, keys: &[&str]) -> Result<Vec<Row>, String> {
    r.run(&Cmd::new(&format!("{path}/print")).proplist(keys))
}

fn tik_vpn_clients(r: &mut dyn Router) -> Result<Vec<String>, String> {
    Ok(rows(r, "/interface/wireguard", &["name", "comment"])?
        .iter()
        .filter_map(|x| {
            let n = x.get("name")?;
            (x.get("comment") == Some(&format!("tik:vpnc:{n}"))).then(|| n.clone())
        })
        .collect())
}

/// Names of tikontrol domain routes that leave through a WAN (their table's route doesn't go to a VPN client).
pub fn wan_domain_routes(r: &mut dyn Router) -> Result<Vec<String>, String> {
    let vpns = tik_vpn_clients(r)?;
    Ok(rows(r, ROUTE, &["gateway", "comment"])?
        .iter()
        .filter_map(|x| {
            let n = x.get("comment")?.strip_prefix(TAG)?;
            (!x.get("gateway").is_some_and(|g| vpns.contains(g))).then(|| n.to_string())
        })
        .collect())
}

/// A mangle rule outside our own domain routes that marks connections or routing, or ends prerouting first.
fn fights(x: &Row) -> bool {
    if off(x) || x.get("dynamic").is_some_and(|d| d == "true") || x.get("comment").is_some_and(|c| c.starts_with(TAG)) {
        return false;
    }
    let act = x.get("action").map(String::as_str);
    let stops = x.get("chain").is_some_and(|c| c == "prerouting") && (act == Some("accept") || x.get("passthrough").is_some_and(|p| p == "false" || p == "no"));
    stops || matches!(act, Some("mark-connection" | "mark-routing")) || x.get("per-connection-classifier").is_some_and(|v| !v.is_empty())
}

fn removal(c: &str, list: &str) -> Vec<Op> {
    // marking stops first; the table goes last, once nothing points at it
    vec![rm(MANGLE, "comment", c), rm(FILTER, "comment", c), rm(STATIC, "comment", c), rm(ADDR_LIST, "list", list), rm(ADDR_LIST, "comment", c), rm(ROUTE, "comment", c), rm(TABLE, "comment", c)]
}

const LIST_KEYS: &[&str] = &["list", "address", "disabled"];

const STATIC_KEYS: &[&str] = &["name", "type", "forward-to", "match-subdomain", "address-list", "disabled"];
const ROUTE_KEYS: &[&str] = &["dst-address", "gateway", "distance", "routing-table", "check-gateway", "disabled"];
const FILTER_KEYS: &[&str] = &["chain", "connection-state", "connection-mark", "action", "disabled"];

fn fasttrack(r: &mut dyn Router) -> Result<Option<String>, String> {
    Ok(rows(r, FILTER, &[".id", "action", "disabled"])?.iter().find(|x| x.get("action").is_some_and(|a| a == "fasttrack-connection") && !off(x)).and_then(|x| x.get(".id")).cloned())
}

const DNS_ONLY: &str = "Only devices that ask the router for DNS follow this route: a device with its own DNS server or DNS over HTTPS (many browsers) resolves the names itself and keeps the normal path.";

/// RouterOS fills an address list from DNS only where `/ip/dns/static add` knows `address-list`: ask the router's
/// own command tree, so the preview fails rather than the apply. An empty answer (no inspect) can't tell: carry on.
fn dns_address_lists(r: &mut dyn Router) -> Result<(), String> {
    let found = r.run(&Cmd::new("/console/inspect").arg("request", "child").arg("path", "ip,dns,static,add")).unwrap_or_default();
    if !found.is_empty() && !found.iter().any(|x| x.get("name").is_some_and(|n| n == "address-list")) {
        return Err("this RouterOS can't fill an address list from DNS (/ip/dns/static has no address-list): update RouterOS first".into());
    }
    Ok(())
}

fn build(i: I, r: &mut dyn Router) -> Result<Plan, String> {
    match i {
        I::DomainRoute { name, domains: ds, via, interface, gateway: gw, forward_to } => {
            let n = route_name(&name)?;
            let ds = domains(&ds)?;
            let (c, t) = (format!("{TAG}{n}"), format!("tik-droute-{n}"));
            let ifn = wan_name(&interface)?;
            // where the table's default route points
            let (g, ping) = match via.as_str() {
                "wan" => {
                    if !wan_members(r)?.contains(&ifn) {
                        return Err(format!("{ifn} is not in the WAN interface list: without it its traffic isn't masqueraded or firewalled as WAN"));
                    }
                    let (g, ip) = gateway(&gw, &ifn, &addresses(r)?)?;
                    (g, ip.is_some())
                }
                "vpn" => {
                    if !gw.trim().is_empty() {
                        return Err("a VPN client needs no gateway: its interface is the way out".into());
                    }
                    if !tik_vpn_clients(r)?.contains(&ifn) {
                        return Err(format!("{ifn} is not a VPN client made by tikontrol (VPN, VPN client)"));
                    }
                    (ifn.clone(), false)
                }
                _ => return Err("via must be wan or vpn".into()),
            };
            dns_address_lists(r)?;
            // the router has to be the resolver, and know whom to ask
            let dns = rows(r, "/ip/dns", &["allow-remote-requests", "servers", "dynamic-servers"])?.into_iter().next().unwrap_or_default();
            if !dns.get("allow-remote-requests").is_some_and(|v| v == "true" || v == "yes") {
                return Err("devices can't use the router for DNS (/ip/dns allow-remote-requests is off), so it never sees these names: turn that on first".into());
            }
            let fwd = if forward_to.trim().is_empty() {
                ["servers", "dynamic-servers"]
                    .iter()
                    .filter_map(|k| dns.get(*k))
                    .flat_map(|v| v.split(',').map(str::trim).filter_map(|a| a.parse::<std::net::Ipv4Addr>().ok()).collect::<Vec<_>>())
                    .next()
                    .ok_or("the router has no IPv4 DNS server to ask for these names: give one")?
            } else {
                ipv4(&forward_to)?
            };
            if fwd.is_unspecified() || fwd.is_broadcast() || fwd.is_multicast() || fwd.is_loopback() {
                return Err("the DNS server must be a unicast address".into());
            }
            // nothing of ours, or of anyone else, with these names yet: the undo removes by them
            for path in [MANGLE, FILTER, STATIC, ROUTE, TABLE] {
                if tagged(r, path, &c)? {
                    return Err(format!("a domain route {n} exists already: remove it first"));
                }
            }
            if rows(r, TABLE, &["name"])?.iter().any(|x| x.get("name") == Some(&t)) {
                return Err(format!("a routing table {t} exists already: remove it first"));
            }
            let lan = format!("{t}-lan");
            if let Some(l) = rows(r, ADDR_LIST, &["list"])?.iter().filter_map(|x| x.get("list")).find(|l| **l == t || **l == lan) {
                return Err(format!("an address list {l} exists already: remove it first"));
            }
            let have = rows(r, STATIC, &["name", "type", "comment"])?;
            if let Some(d) = ds.iter().find(|d| have.iter().any(|x| x.get("name") == Some(*d) && x.get("comment").is_none_or(|c| !c.starts_with("tik:dnsguard")))) {
                return Err(format!("the router already has a DNS record for {d}: two answers for one name would fight. Remove it first"));
            }
            // clashes with what already marks traffic
            let mangle = rows(r, MANGLE, &["chain", "action", "passthrough", "per-connection-classifier", "disabled", "dynamic", "comment"])?;
            if mangle.iter().any(|x| x.get("comment").is_some_and(|c| c == super::multiwan::PCC)) {
                return Err("weighted load balancing is on: it already picks a WAN for every new connection, and two sets of marks would fight. Turn it off first (Internet, Load balancing)".into());
            }
            let clash = mangle.iter().filter(|x| fights(x)).count();
            if clash > 0 {
                return Err(format!("{clash} mangle rule{} already mark{} connections or routing, or end prerouting before these rules would run. Remove or disable {} first", if clash == 1 { "" } else { "s" }, if clash == 1 { "s" } else { "" }, if clash == 1 { "it" } else { "them" }));
            }
            if via == "wan" {
                let killed: Vec<String> = rows(r, ROUTE, &["comment"])?.iter().filter_map(|x| x.get("comment")?.strip_prefix("tik:killsw:").map(String::from)).collect();
                if !killed.is_empty() {
                    return Err(format!("VPN client {} has a kill switch: a domain route out of a WAN could take its devices past the VPN. Send the domain through the VPN instead, or turn the kill switch off first", killed.join(", ")));
                }
            }
            let mut ops = vec![
                Op::add(TABLE, vec![("name", t.clone()), ("fib", String::new()), ("comment", c.clone())]),
            ];
            let mut route = vec![("dst-address", "0.0.0.0/0".to_string()), ("gateway", g.clone()), ("routing-table", t.clone())];
            if ping {
                route.push(("check-gateway", "ping".into()));
            }
            route.push(("comment", c.clone()));
            ops.push(Op::add(ROUTE, route));
            for d in &ds {
                ops.push(Op::add(STATIC, vec![("name", d.clone()), ("type", "FWD".into()), ("forward-to", fwd.to_string()), ("match-subdomain", "yes".into()), ("address-list", t.clone()), ("comment", c.clone())]));
            }
            // never marked: private, CGNAT and the router's own LAN networks, whatever DNS answers
            for d in local_nets(&addresses(r)?, &wan_members(r)?) {
                ops.push(Op::add(ADDR_LIST, vec![("list", lan.clone()), ("address", d), ("comment", c.clone())]));
            }
            let ft = fasttrack(r)?;
            if let Some(id) = &ft {
                ops.push(Op::add(FILTER, vec![("chain", "forward".into()), ("connection-state", "established,related".into()), ("connection-mark", t.clone()), ("action", "accept".into()), ("place-before", id.clone()), ("comment", c.clone())]));
            }
            // a mark of its own that nothing routes on: later domain-route rules only mark connections without a mark
            ops.push(Op::add(MANGLE, vec![("chain", "prerouting".into()), ("in-interface-list", "!WAN".into()), ("connection-state", "new".into()), ("connection-mark", "no-mark".into()), ("dst-address-list", lan.clone()), ("action", "mark-connection".into()), ("new-connection-mark", lan.clone()), ("passthrough", "yes".into()), ("comment", c.clone())]));
            ops.push(Op::add(MANGLE, vec![("chain", "prerouting".into()), ("in-interface-list", "!WAN".into()), ("connection-state", "new".into()), ("connection-mark", "no-mark".into()), ("dst-address-type", "!local".into()), ("dst-address-list", t.clone()), ("action", "mark-connection".into()), ("new-connection-mark", t.clone()), ("passthrough", "yes".into()), ("comment", c.clone())]));
            ops.push(Op::add(MANGLE, vec![("chain", "prerouting".into()), ("in-interface-list", "!WAN".into()), ("connection-mark", t.clone()), ("action", "mark-routing".into()), ("new-routing-mark", t.clone()), ("passthrough", "no".into()), ("comment", c.clone())]));
            let target = if via == "vpn" { format!("VPN client {ifn}") } else { ifn.clone() };
            let mut p = with(plan(format!("Send {} over {target}", ds.join(", ")), Risk::Medium, ops, removal(&c, &t)), &[
                DNS_ONLY,
                "Subdomains are included. A connection keeps its path until it closes; names looked up before this change follow it once the devices ask again (their DNS cache expires).",
                "IPv4 only: IPv6 connections to these domains keep the normal path.",
            ]);
            p.warnings.push(format!("The router asks {fwd} for these names; that server sees them."));
            let guard = rows(r, "/ip/firewall/nat", &["comment"])?.iter().any(|x| x.get("comment").is_some_and(|c| c == "tik:dnsguard"));
            p.warnings.push(if guard { "Stop DNS bypass is on: devices on the LAN can only use the router for DNS.".into() } else { "Turn on Stop DNS bypass (Settings, Security) so devices can't skip the router's DNS.".into() });
            if ft.is_some() {
                p.warnings.push("These connections are kept out of FastTrack, which costs a little CPU on fast lines.".into());
            }
            if via == "vpn" && !rows(r, ROUTE, &["comment"])?.iter().any(|x| x.get("comment") == Some(&format!("tik:killsw:{ifn}"))) {
                p.warnings.push(format!("If {ifn} stops answering, these connections still try the tunnel; they don't fall back to your normal connection."));
            }
            if via == "wan" {
                p.warnings.push(format!("If {ifn} is down, these connections don't fall back to your other connection: the domains are unreachable until it is back."));
            }
            if via == "wan" && rows(r, "/routing/rule", &["comment"])?.iter().any(|x| x.get("comment").is_some_and(|c| c.starts_with("tik:vpnc:"))) {
                p.warnings.push("Devices that a VPN client routes keep going through it: its routing rules decide before this route.".into());
            }
            Ok(p)
        }
        I::RemoveDomainRoute { name } => {
            let n = route_name(&name)?;
            let (c, t) = (format!("{TAG}{n}"), format!("tik-droute-{n}"));
            // the table first, then what uses it, in the order they were made
            let tables: Vec<Row> = rows(r, TABLE, &["name", "comment"])?.into_iter().filter(|x| x.get("comment") == Some(&c)).collect();
            if tables.is_empty() {
                return Err(format!("no domain route {n} made by tikontrol"));
            }
            let mut undo: Vec<Op> = tables.iter().filter_map(|x| x.get("name")).map(|name| Op::add(TABLE, vec![("name", name.clone()), ("fib", String::new()), ("comment", c.clone())])).collect();
            undo.extend(back(r, ROUTE, ROUTE_KEYS, &c)?);
            undo.extend(back(r, STATIC, STATIC_KEYS, &c)?);
            undo.extend(back(r, ADDR_LIST, LIST_KEYS, &c)?);
            let ft = fasttrack(r)?;
            for mut op in back(r, FILTER, FILTER_KEYS, &c)? {
                if let Some(id) = &ft {
                    let at = op.args.len() - 1; // before the comment, like the original
                    op.args.insert(at, ("place-before", id.clone()));
                }
                undo.push(op);
            }
            undo.extend(back(r, MANGLE, MANGLE_KEYS, &c)?);
            let domains: Vec<String> = rows(r, STATIC, &["name", "comment"])?.iter().filter(|x| x.get("comment") == Some(&c)).filter_map(|x| x.get("name").cloned()).collect();
            let what = if domains.is_empty() { n.clone() } else { domains.join(", ") };
            Ok(with(plan(format!("Stop the domain route for {what}"), Risk::Medium, removal(&c, &t), undo), &["These domains take the normal path again for new connections."]))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apply::{compile_value, revert_script};
    use crate::ros::queries::tests::{row, Fake};
    use serde_json::json;

    /// Two WANs, a LAN bridge, a VPN client vpn1, the router answering DNS with an upstream, FastTrack on.
    fn router() -> Fake {
        let mut f = Fake::default();
        f.answers.insert("/interface/list/member/print".into(), Ok(vec![row(&[("list", "WAN"), ("interface", "ether1")]), row(&[("list", "WAN"), ("interface", "ether2")]), row(&[("list", "LAN"), ("interface", "bridge")])]));
        f.answers.insert("/ip/address/print".into(), Ok(vec![row(&[("address", "198.51.100.10/24"), ("interface", "ether1")]), row(&[("address", "203.0.113.20/24"), ("interface", "ether2")]), row(&[("address", "192.168.88.1/24"), ("interface", "bridge")])]));
        f.answers.insert("/interface/wireguard/print".into(), Ok(vec![row(&[("name", "vpn1"), ("comment", "tik:vpnc:vpn1")]), row(&[("name", "wg-tik"), ("comment", "tik:wgsrv:wg-tik")])]));
        f.answers.insert("/ip/dns/print".into(), Ok(vec![row(&[("allow-remote-requests", "true"), ("servers", ""), ("dynamic-servers", "192.0.2.53,192.0.2.54")])]));
        f.answers.insert("/ip/firewall/filter/print".into(), Ok(vec![row(&[(".id", "*3"), ("chain", "forward"), ("action", "accept")]), row(&[(".id", "*4"), ("chain", "forward"), ("action", "fasttrack-connection")])]));
        f.answers.insert("/ip/firewall/mangle/print".into(), Ok(vec![row(&[("chain", "forward"), ("action", "change-mss"), ("passthrough", "true"), ("comment", "tik:mss:ether1")])]));
        f
    }

    fn wan2() -> Value {
        json!({"kind": "domain-route", "name": "stream", "domains": ["Example.com", "*.example.net", "example.com"], "via": "wan", "interface": "ether2", "gateway": "203.0.113.1"})
    }

    #[test]
    fn a_domain_goes_out_the_second_wan_with_an_exact_undo() {
        let mut f = router();
        let p = compile_value(&wan2(), &mut f).unwrap();
        assert_eq!(p.risk, Risk::Medium);
        assert_eq!(p.cli(), [
            "/routing/table/add name=tik-droute-stream fib=\"\" comment=tik:droute:stream",
            "/ip/route/add dst-address=0.0.0.0/0 gateway=\"203.0.113.1%ether2\" routing-table=tik-droute-stream check-gateway=ping comment=tik:droute:stream",
            "/ip/dns/static/add name=example.com type=FWD forward-to=192.0.2.53 match-subdomain=yes address-list=tik-droute-stream comment=tik:droute:stream",
            "/ip/dns/static/add name=example.net type=FWD forward-to=192.0.2.53 match-subdomain=yes address-list=tik-droute-stream comment=tik:droute:stream",
            "/ip/firewall/address-list/add list=tik-droute-stream-lan address=10.0.0.0/8 comment=tik:droute:stream",
            "/ip/firewall/address-list/add list=tik-droute-stream-lan address=172.16.0.0/12 comment=tik:droute:stream",
            "/ip/firewall/address-list/add list=tik-droute-stream-lan address=192.168.0.0/16 comment=tik:droute:stream",
            "/ip/firewall/address-list/add list=tik-droute-stream-lan address=100.64.0.0/10 comment=tik:droute:stream",
            "/ip/firewall/filter/add chain=forward connection-state=established,related connection-mark=tik-droute-stream action=accept place-before=*4 comment=tik:droute:stream",
            "/ip/firewall/mangle/add chain=prerouting in-interface-list=\"!WAN\" connection-state=new connection-mark=no-mark dst-address-list=tik-droute-stream-lan action=mark-connection new-connection-mark=tik-droute-stream-lan passthrough=yes comment=tik:droute:stream",
            "/ip/firewall/mangle/add chain=prerouting in-interface-list=\"!WAN\" connection-state=new connection-mark=no-mark dst-address-type=\"!local\" dst-address-list=tik-droute-stream action=mark-connection new-connection-mark=tik-droute-stream passthrough=yes comment=tik:droute:stream",
            "/ip/firewall/mangle/add chain=prerouting in-interface-list=\"!WAN\" connection-mark=tik-droute-stream action=mark-routing new-routing-mark=tik-droute-stream passthrough=no comment=tik:droute:stream",
        ]);
        assert_eq!(p.undo_cli(), [
            r#"/ip/firewall/mangle/remove [find comment="tik:droute:stream"]"#,
            r#"/ip/firewall/filter/remove [find comment="tik:droute:stream"]"#,
            r#"/ip/dns/static/remove [find comment="tik:droute:stream"]"#,
            r#"/ip/firewall/address-list/remove [find list="tik-droute-stream"]"#,
            r#"/ip/firewall/address-list/remove [find comment="tik:droute:stream"]"#,
            r#"/ip/route/remove [find comment="tik:droute:stream"]"#,
            r#"/routing/table/remove [find comment="tik:droute:stream"]"#,
        ]);
        assert!(p.warnings.iter().any(|w| w.contains("ask the router for DNS")));
        assert!(p.warnings.iter().any(|w| w.contains("Stop DNS bypass (Settings, Security)")), "points at force-local-dns when it is off");
        assert!(p.warnings.iter().any(|w| w.contains("If ether2 is down")), "no fallback to the other WAN");
        assert!(revert_script("ab12", &p).unwrap().contains("tik:droute:stream"));
    }

    #[test]
    fn lan_and_private_destinations_are_never_marked() {
        // a LAN with public addresses: its network joins the exclusion list; a private one is covered by its range
        let mut f = router();
        f.answers.insert("/ip/address/print".into(), Ok(vec![row(&[("address", "203.0.113.20/24"), ("interface", "ether2")]), row(&[("address", "198.51.100.129/25"), ("interface", "bridge")]), row(&[("address", "10.9.0.1/24"), ("interface", "vlan20")])]));
        let cli = compile_value(&wan2(), &mut f).unwrap().cli();
        let lan: Vec<&str> = cli.iter().filter_map(|c| c.strip_prefix("/ip/firewall/address-list/add list=tik-droute-stream-lan address=")).map(|c| c.trim_end_matches(" comment=tik:droute:stream")).collect();
        assert_eq!(lan, ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "198.51.100.128/25"]);
        let mangle: Vec<&String> = cli.iter().filter(|c| c.starts_with("/ip/firewall/mangle/add")).collect();
        assert!(mangle[0].contains("dst-address-list=tik-droute-stream-lan action=mark-connection new-connection-mark=tik-droute-stream-lan"), "the exclusion comes first");
        assert!(mangle[1].contains("connection-mark=no-mark dst-address-type=\"!local\" dst-address-list=tik-droute-stream "), "never the router's own addresses");
        let mut f = router();
        f.answers.insert("/ip/firewall/address-list/print".into(), Ok(vec![row(&[("list", "tik-droute-stream-lan")])]));
        assert!(compile_value(&wan2(), &mut f).unwrap_err().contains("tik-droute-stream-lan exists already"));
    }

    #[test]
    fn through_a_vpn_client_and_with_the_dns_guard_on() {
        let mut f = router();
        f.answers.insert("/ip/firewall/nat/print".into(), Ok(vec![row(&[("comment", "tik:dnsguard")])]));
        let p = compile_value(&json!({"kind": "domain-route", "name": "news", "domains": ["example.org"], "via": "vpn", "interface": "vpn1", "forward_to": "192.0.2.10"}), &mut f).unwrap();
        assert_eq!(p.cli()[1], "/ip/route/add dst-address=0.0.0.0/0 gateway=vpn1 routing-table=tik-droute-news comment=tik:droute:news");
        assert!(p.cli()[2].contains("forward-to=192.0.2.10"));
        assert!(p.warnings.iter().any(|w| w.starts_with("Stop DNS bypass is on")));
        assert!(p.warnings.iter().any(|w| w.contains("don't fall back")), "no kill switch: says what happens when the tunnel is down");
    }

    #[test]
    fn refuses_bad_input_and_clashes() {
        let bad = [
            json!({"kind": "domain-route", "name": "a b", "domains": ["example.com"], "via": "wan", "interface": "ether2", "gateway": "203.0.113.1"}),
            json!({"kind": "domain-route", "name": "x", "domains": [], "via": "wan", "interface": "ether2", "gateway": "203.0.113.1"}),
            json!({"kind": "domain-route", "name": "x", "domains": ["com"], "via": "wan", "interface": "ether2", "gateway": "203.0.113.1"}),
            json!({"kind": "domain-route", "name": "x", "domains": ["exa mple.com"], "via": "wan", "interface": "ether2", "gateway": "203.0.113.1"}),
            json!({"kind": "domain-route", "name": "x", "domains": ["example.com"], "via": "wan", "interface": "bridge", "gateway": "192.168.88.2"}),
            json!({"kind": "domain-route", "name": "x", "domains": ["example.com"], "via": "wan", "interface": "ether2", "gateway": "198.51.100.1"}),
            json!({"kind": "domain-route", "name": "x", "domains": ["example.com"], "via": "vpn", "interface": "wg-tik"}),
            json!({"kind": "domain-route", "name": "x", "domains": ["example.com"], "via": "vpn", "interface": "vpn1", "gateway": "10.0.0.1"}),
            json!({"kind": "domain-route", "name": "x", "domains": ["example.com"], "via": "lte", "interface": "ether2"}),
            json!({"kind": "domain-route", "name": "x", "domains": ["example.com"], "via": "vpn", "interface": "vpn1", "forward_to": "127.0.0.1"}),
            json!({"kind": "domain-route", "name": "x", "domains": ["example.com"], "via": "vpn", "interface": "vpn1", "extra": 1}),
        ];
        for b in bad {
            assert!(compile_value(&b, &mut router()).is_err(), "{b}");
        }
        for d in ["co.uk", "*.github.io", "DuckDNS.org"] {
            assert!(compile_value(&json!({"kind": "domain-route", "name": "x", "domains": [d], "via": "vpn", "interface": "vpn1"}), &mut router()).unwrap_err().contains("anyone can have a name"), "{d}");
        }
        assert!(compile_value(&json!({"kind": "domain-route", "name": "x", "domains": ["example.co.uk", "me.github.io"], "via": "vpn", "interface": "vpn1"}), &mut router()).is_ok());
        let mut f = router();
        f.answers.insert("/console/inspect".into(), Ok(vec![row(&[("type", "child"), ("name", "name")]), row(&[("type", "child"), ("name", "forward-to")])]));
        assert!(compile_value(&wan2(), &mut f).unwrap_err().contains("no address-list"), "feature-detected in the preview");
        let mut f = router();
        f.answers.insert("/console/inspect".into(), Ok(vec![row(&[("type", "child"), ("name", "address-list")])]));
        assert!(compile_value(&wan2(), &mut f).is_ok());
        let too_many: Vec<String> = (0..17).map(|i| format!("d{i}.example.com")).collect();
        assert!(compile_value(&json!({"kind": "domain-route", "name": "x", "domains": too_many, "via": "vpn", "interface": "vpn1"}), &mut router()).is_err());

        let refused = |f: &mut Fake| compile_value(&wan2(), f).unwrap_err();
        let mut f = router();
        f.answers.insert("/ip/dns/print".into(), Ok(vec![row(&[("allow-remote-requests", "false"), ("servers", "192.0.2.53")])]));
        assert!(refused(&mut f).contains("allow-remote-requests"));
        let mut f = router();
        f.answers.insert("/ip/firewall/mangle/print".into(), Ok(vec![row(&[("chain", "prerouting"), ("action", "mark-connection"), ("comment", "tik:pcc")])]));
        assert!(refused(&mut f).contains("load balancing"), "multiwan PCC");
        let mut f = router();
        f.answers.insert("/ip/firewall/mangle/print".into(), Ok(vec![row(&[("chain", "prerouting"), ("action", "mark-routing"), ("comment", "my own")])]));
        assert!(refused(&mut f).contains("1 mangle rule"));
        let mut f = router();
        f.answers.insert("/ip/route/print".into(), Ok(vec![row(&[("comment", "tik:killsw:vpn1")])]));
        assert!(refused(&mut f).contains("kill switch"), "a WAN route next to a VPN kill switch");
        let mut f = router();
        f.answers.insert("/ip/dns/static/print".into(), Ok(vec![row(&[("name", "example.com"), ("type", "A")])]));
        assert!(refused(&mut f).contains("already has a DNS record"));
        let mut f = router();
        f.answers.insert("/routing/table/print".into(), Ok(vec![row(&[("name", "tik-droute-stream")])]));
        assert!(refused(&mut f).contains("exists already"));
        // our own other domain routes don't count as a clash
        let mut f = router();
        f.answers.insert("/ip/firewall/mangle/print".into(), Ok(vec![row(&[("chain", "prerouting"), ("action", "mark-routing"), ("passthrough", "false"), ("comment", "tik:droute:other")])]));
        assert!(compile_value(&wan2(), &mut f).is_ok());
        // through the VPN is fine with its kill switch on
        let mut f = router();
        f.answers.insert("/ip/route/print".into(), Ok(vec![row(&[("comment", "tik:killsw:vpn1")])]));
        assert!(compile_value(&json!({"kind": "domain-route", "name": "x", "domains": ["example.com"], "via": "vpn", "interface": "vpn1"}), &mut f).is_ok());
    }

    #[test]
    fn removing_puts_back_exactly_what_was_read() {
        let mut f = router();
        let c = "tik:droute:stream";
        f.answers.insert("/routing/table/print".into(), Ok(vec![row(&[("name", "main")]), row(&[("name", "tik-droute-stream"), ("comment", c)])]));
        f.answers.insert("/ip/route/print".into(), Ok(vec![row(&[("dst-address", "0.0.0.0/0"), ("gateway", "203.0.113.1%ether2"), ("routing-table", "tik-droute-stream"), ("check-gateway", "ping"), ("disabled", "false"), ("comment", c)]), row(&[("dst-address", "0.0.0.0/0"), ("comment", "defconf")])]));
        f.answers.insert("/ip/dns/static/print".into(), Ok(vec![row(&[("name", "example.com"), ("type", "FWD"), ("forward-to", "192.0.2.53"), ("match-subdomain", "true"), ("address-list", "tik-droute-stream"), ("disabled", "false"), ("comment", c)])]));
        f.answers.insert("/ip/firewall/filter/print".into(), Ok(vec![
            row(&[(".id", "*4"), ("chain", "forward"), ("action", "fasttrack-connection"), ("disabled", "false")]),
            row(&[(".id", "*9"), ("chain", "forward"), ("connection-state", "established,related"), ("connection-mark", "tik-droute-stream"), ("action", "accept"), ("disabled", "false"), ("comment", c)]),
        ]));
        f.answers.insert("/ip/firewall/mangle/print".into(), Ok(vec![row(&[("chain", "prerouting"), ("in-interface-list", "!WAN"), ("connection-mark", "tik-droute-stream"), ("action", "mark-routing"), ("new-routing-mark", "tik-droute-stream"), ("passthrough", "false"), ("comment", c)])]));
        f.answers.insert("/ip/firewall/address-list/print".into(), Ok(vec![row(&[("list", "tik-droute-stream"), ("address", "192.0.2.80"), ("dynamic", "true")]), row(&[("list", "tik-droute-stream-lan"), ("address", "10.0.0.0/8"), ("disabled", "false"), ("comment", c)])]));
        let p = compile_value(&json!({"kind": "remove-domain-route", "name": "stream"}), &mut f).unwrap();
        assert_eq!(p.title, "Stop the domain route for example.com");
        assert_eq!(p.cli()[0], r#"/ip/firewall/mangle/remove [find comment="tik:droute:stream"]"#);
        assert_eq!(p.undo_cli(), [
            "/routing/table/add name=tik-droute-stream fib=\"\" comment=tik:droute:stream",
            "/ip/route/add dst-address=0.0.0.0/0 gateway=\"203.0.113.1%ether2\" routing-table=tik-droute-stream check-gateway=ping disabled=no comment=tik:droute:stream",
            "/ip/dns/static/add name=example.com type=FWD forward-to=192.0.2.53 match-subdomain=yes address-list=tik-droute-stream disabled=no comment=tik:droute:stream",
            "/ip/firewall/address-list/add list=tik-droute-stream-lan address=10.0.0.0/8 disabled=no comment=tik:droute:stream",
            "/ip/firewall/filter/add chain=forward connection-state=established,related connection-mark=tik-droute-stream action=accept disabled=no place-before=*4 comment=tik:droute:stream",
            "/ip/firewall/mangle/add chain=prerouting in-interface-list=\"!WAN\" connection-mark=tik-droute-stream action=mark-routing new-routing-mark=tik-droute-stream passthrough=no comment=tik:droute:stream",
        ]);
        assert!(compile_value(&json!({"kind": "remove-domain-route", "name": "other"}), &mut f).unwrap_err().contains("no domain route"));
    }

    #[test]
    fn load_balancing_refuses_next_to_a_domain_route() {
        // multiwan.rs counts our marking rules as a clash, so the two never run together
        let mut f = router();
        f.answers.insert("/ip/firewall/mangle/print".into(), Ok(vec![row(&[("chain", "prerouting"), ("action", "mark-connection"), ("comment", "tik:droute:stream")])]));
        let e = compile_value(&json!({"kind": "wan-weights", "wans": [{"interface": "ether1", "gateway": "198.51.100.1", "weight": 1}, {"interface": "ether2", "gateway": "203.0.113.1", "weight": 1}]}), &mut f).unwrap_err();
        assert!(e.contains("mangle rule"), "{e}");
    }
}
