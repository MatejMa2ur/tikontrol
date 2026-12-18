//! Site Magic: a WireGuard mesh (or hub and spokes) between the sites tikontrol manages, with each site's LAN
//! subnets routed to the others. This is the planner: a pure function from what the sites' snapshots show to
//! one Safe-apply intent per site (intents/sitemagic.rs). Nothing here touches a router.
//!
//! The plan runs in two rounds, site by site, each through that site's own Safe apply:
//! 1. `site-magic-key` on every site: the router creates the `tik-magic` WireGuard interface and its own key
//!    pair, so a private key never leaves the router it belongs to; tikontrol reads only the public key back.
//! 2. `site-magic` on every site: one /30 transfer network per link from a reserved range, a peer per linked
//!    site with allowed-address = the link's /30 + that site's LAN subnets, and routes to those subnets.
//!
//! Refused: overlapping LAN subnets between sites (as Supernets shows them), a transfer range that overlaps any
//! site, and a site the others must dial (mesh: every site; hub: the hub) with no public address or DDNS name.

use crate::apply::{dns_name, ipv4};
use crate::sites::network;
use serde_json::{json, Value};
use std::net::Ipv4Addr;

pub const IFACE: &str = "tik-magic";
pub const DEFAULT_PORT: u16 = 13233;
/// Reserved for transfer networks unless the user picks another range: 256 /30 links, enough for a full mesh
/// of 20 sites (190 links).
pub const DEFAULT_RANGE: &str = "10.255.252.0/22";

/// One site as the planner sees it.
#[derive(Debug, Clone, PartialEq)]
pub struct MagicSite {
    pub id: String,
    pub name: String,
    /// private IPv4 LAN networks, as network CIDRs
    pub subnets: Vec<String>,
    /// DDNS name or public IPv4 the other sites dial
    pub endpoint: Option<String>,
    /// public key of this site's `tik-magic` interface, once round 1 is kept
    pub public_key: Option<String>,
    pub listen_port: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Topo {
    Mesh,
    /// index of the hub in the site list
    Hub(usize),
}

fn bits(c: &str) -> Option<(u32, u32)> {
    let (a, n) = c.split_once('/')?;
    let n: u32 = n.parse().ok().filter(|n| *n <= 32)?;
    let a: Ipv4Addr = a.parse().ok()?;
    let mask = if n == 0 { 0 } else { u32::MAX << (32 - n) };
    Some((u32::from(a) & mask, mask))
}

/// Whether two IPv4 networks share an address.
pub fn overlaps(a: &str, b: &str) -> bool {
    match (bits(a), bits(b)) {
        (Some((x, m)), Some((y, n))) => x & (m & n) == y & (m & n),
        _ => false,
    }
}

fn private(a: Ipv4Addr) -> bool {
    a.is_private()
}

/// Public and routable: not private, CGNAT (100.64/10), loopback, link-local, documentation-free checks aside.
fn public(a: Ipv4Addr) -> bool {
    let o = a.octets();
    !(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_unspecified() || a.is_broadcast() || a.is_multicast() || (o[0] == 100 && (64..128).contains(&o[1])) || o[0] == 0)
}

fn yes(v: &Value) -> bool {
    v == true || v == "true" || v == "yes"
}

/// What the planner needs from one site's snapshot. LAN subnets: private IPv4 networks on interfaces that are not
/// a WAN (DHCP client, PPPoE) and not WireGuard. Endpoint: the router's DDNS name when enabled, else its public
/// address when it is really public (not behind CGNAT).
pub fn site_of(id: &str, name: &str, d: &Value) -> MagicSite {
    let rows = |k: &str| d[k].as_array().cloned().unwrap_or_default();
    let mut wan: Vec<String> = rows("wan").iter().filter_map(|w| w["interface"].as_str().map(str::to_string)).collect();
    wan.extend(rows("pppoe").iter().filter_map(|p| p["name"].as_str().map(str::to_string)));
    let wg: Vec<String> = rows("wireguard").iter().filter_map(|w| w["name"].as_str().map(str::to_string)).collect();
    let mut subnets: Vec<String> = rows("addresses").iter()
        .filter(|a| a["interface"].as_str().is_none_or(|i| !wan.iter().any(|w| w == i) && !wg.iter().any(|w| w == i)))
        .filter(|a| !a["comment"].as_str().is_some_and(|c| c.starts_with("tik:magic")))
        .filter_map(|a| network(a["address"].as_str()?))
        .filter(|n| n.split_once('/').is_some_and(|(a, p)| a.parse().is_ok_and(private) && p.parse::<u8>().is_ok_and(|p| p < 32)))
        .collect();
    subnets.sort();
    subnets.dedup();
    let cloud = &d["cloud"];
    let ddns = cloud["dns-name"].as_str().filter(|n| yes(&cloud["ddns-enabled"]) && dns_name(n).is_ok()).map(str::to_string);
    let addr = cloud["public-address"].as_str().and_then(|a| ipv4(a).ok()).filter(|a| public(*a)).map(|a| a.to_string());
    let magic = rows("wireguard").into_iter().find(|w| w["name"] == IFACE && w["comment"] == "tik:magic:if");
    MagicSite {
        id: id.into(),
        name: name.into(),
        subnets,
        endpoint: ddns.or(addr),
        public_key: magic.as_ref().and_then(|w| w["public-key"].as_str().map(str::to_string)).filter(|k| crate::apply::wg_key(k).is_ok()),
        listen_port: magic.as_ref().and_then(|w| w["listen-port"].as_u64().or_else(|| w["listen-port"].as_str()?.parse().ok())).and_then(|p| u16::try_from(p).ok()),
    }
}

/// The transfer range: a private IPv4 network, /16 to /26, given as its network address.
pub fn range(s: &str) -> Result<String, String> {
    let n = network(s.trim()).filter(|n| n == s.trim()).ok_or("range: a network such as 10.255.252.0/22 (its first address)")?;
    let (a, p) = n.split_once('/').unwrap_or_default();
    let ok = a.parse().is_ok_and(private) && p.parse::<u8>().is_ok_and(|p| (16..=26).contains(&p));
    ok.then_some(n).ok_or_else(|| "range: a private IPv4 network from /16 to /26".into())
}

/// Every link as (site a, site b): a mesh links every pair, ordered so a site added later only appends links (the
/// existing ones keep their transfer networks); a hub links itself to each spoke.
fn links(n: usize, t: Topo) -> Vec<(usize, usize)> {
    match t {
        Topo::Mesh => (1..n).flat_map(|j| (0..j).map(move |i| (i, j))).collect(),
        Topo::Hub(h) => (0..n).filter(|s| *s != h).map(|s| (h, s)).collect(),
    }
}

/// The plan: problems that block it, and for each site its endpoint, subnets and the intent to apply next.
pub fn plan(sites: &[MagicSite], t: Topo, range_cidr: &str, port: u16) -> Value {
    let mut problems: Vec<String> = vec![];
    let range_cidr = match range(range_cidr) {
        Ok(r) => r,
        Err(e) => return json!({ "problems": [e], "ready": false, "sites": [] }),
    };
    if sites.len() < 2 {
        problems.push("Site Magic needs at least two sites (Settings → Control plane → Routers).".into());
    }
    if let Topo::Hub(h) = t {
        if h >= sites.len() {
            return json!({ "problems": ["hub: no such site"], "ready": false, "sites": [] });
        }
    }
    for s in sites {
        if s.subnets.is_empty() {
            problems.push(format!("{}: no LAN subnet found (or no data from it yet)", s.name));
        }
        if let Some(n) = s.subnets.iter().find(|n| overlaps(n, &range_cidr)) {
            problems.push(format!("{}: {n} overlaps the transfer range {range_cidr}; pick another range", s.name));
        }
    }
    for (i, a) in sites.iter().enumerate() {
        for b in &sites[i + 1..] {
            for x in &a.subnets {
                if let Some(y) = b.subnets.iter().find(|y| overlaps(x, y)) {
                    problems.push(format!("{} {x} overlaps {} {y}: renumber one of them first (Networks, Supernets)", a.name, b.name));
                }
            }
        }
    }
    let dialled: Vec<usize> = match t {
        Topo::Mesh => (0..sites.len()).collect(),
        Topo::Hub(h) => vec![h],
    };
    for i in dialled {
        if sites[i].endpoint.is_none() {
            problems.push(format!("{}: no public address or DDNS name, so the other sites can't reach it (turn on IP → Cloud DDNS, or make it the hub's spoke)", sites[i].name));
        }
    }
    let links = links(sites.len(), t);
    let (base, mask) = bits(&range_cidr).unwrap_or_default();
    if (links.len() as u64) * 4 > u64::from(!mask) + 1 {
        problems.push(format!("the transfer range {range_cidr} holds {} links, {} are needed", (u64::from(!mask) + 1) / 4, links.len()));
    }
    let ready = problems.is_empty();
    // link k: base + 4k; the first site of the pair gets .1, the second .2
    let addr = |k: usize, second: bool| Ipv4Addr::from(base.wrapping_add(4 * k as u32 + if second { 2 } else { 1 }));
    let all_keys = sites.iter().all(|s| s.public_key.is_some());
    let out: Vec<Value> = sites
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let mine: Vec<(usize, usize, bool)> = links.iter().enumerate().filter_map(|(k, (a, b))| if *a == i { Some((k, *b, false)) } else if *b == i { Some((k, *a, true)) } else { None }).collect();
            let transfer: Vec<String> = mine.iter().map(|(k, _, second)| format!("{}/30", addr(*k, *second))).collect();
            let intent = if !ready {
                Value::Null
            } else if s.public_key.is_none() {
                json!({ "kind": "site-magic-key", "listen_port": port })
            } else if !all_keys {
                Value::Null // waiting for the other sites' keys
            } else {
                let mut peers = vec![];
                let mut routes = vec![];
                for (k, other, second) in &mine {
                    let o = &sites[*other];
                    let net = format!("{}/30", Ipv4Addr::from(base.wrapping_add(4 * *k as u32)));
                    // through the hub, a spoke reaches every other site; everyone else reaches just the peer's LANs
                    let lans: Vec<String> = match t {
                        Topo::Hub(h) if *other == h => sites.iter().enumerate().filter(|(j, _)| *j != i).flat_map(|(_, x)| x.subnets.clone()).collect(),
                        _ => o.subnets.clone(),
                    };
                    let mut allowed = vec![net];
                    allowed.extend(lans.iter().cloned());
                    let gw = addr(*k, !*second).to_string();
                    routes.extend(lans.iter().map(|d| json!({ "dst": d, "gateway": gw })));
                    let mut p = json!({ "site": o.name, "public_key": o.public_key, "allowed": allowed });
                    if let Some(e) = &o.endpoint {
                        p["endpoint"] = json!(e);
                        p["endpoint_port"] = json!(o.listen_port.unwrap_or(port));
                    }
                    peers.push(p);
                }
                json!({ "kind": "site-magic", "addresses": transfer, "peers": peers, "routes": routes })
            };
            json!({
                "id": s.id, "name": s.name, "endpoint": s.endpoint, "subnets": s.subnets, "publicKey": s.public_key,
                "transfer": transfer, "step": if s.public_key.is_none() { "key" } else { "tunnels" }, "intent": intent,
            })
        })
        .collect();
    json!({ "problems": problems, "ready": ready, "range": range_cidr, "links": links.len(), "sites": out })
}

#[cfg(test)]
mod tests {
    use super::*;

    const KA: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const KB: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
    const KC: &str = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=";

    fn s(id: &str, subnets: &[&str], endpoint: Option<&str>, key: Option<&str>) -> MagicSite {
        MagicSite { id: id.into(), name: id.to_uppercase(), subnets: subnets.iter().map(|x| x.to_string()).collect(), endpoint: endpoint.map(str::to_string), public_key: key.map(str::to_string), listen_port: key.map(|_| 13233) }
    }

    #[test]
    fn snapshot_gives_lans_endpoint_and_key() {
        let d = json!({
            "addresses": [
                { "address": "192.168.10.1/24", "interface": "bridge" }, { "address": "198.51.100.7/24", "interface": "ether1" },
                { "address": "10.0.30.1/24", "interface": "vlan30" }, { "address": "10.9.0.1/24", "interface": "wg-home" },
                { "address": "10.255.252.1/30", "interface": "tik-magic", "comment": "tik:magic" }, { "address": "100.64.0.9/10", "interface": "lte1" }
            ],
            "wan": [{ "interface": "ether1" }], "pppoe": [{ "name": "lte1" }],
            "wireguard": [{ "name": "wg-home", "comment": "" }, { "name": "tik-magic", "comment": "tik:magic:if", "public-key": KA, "listen-port": "13240" }],
            "cloud": { "public-address": "203.0.113.9", "dns-name": "abc.example.net", "ddns-enabled": "true" }
        });
        let m = site_of("", "Home", &d);
        assert_eq!(m.subnets, ["10.0.30.0/24", "192.168.10.0/24"], "WAN, WireGuard and Site Magic's own addresses are no LAN");
        assert_eq!(m.endpoint.as_deref(), Some("abc.example.net"));
        assert_eq!((m.public_key.as_deref(), m.listen_port), (Some(KA), Some(13240)));
        let behind = json!({ "cloud": { "public-address": "100.64.1.2", "ddns-enabled": false, "dns-name": "x.example.net" } });
        assert_eq!(site_of("a", "A", &behind).endpoint, None, "CGNAT and a DDNS name that is off are not reachable");
        assert_eq!(site_of("a", "A", &json!({ "cloud": { "public-address": "203.0.113.4" } })).endpoint.as_deref(), Some("203.0.113.4"));
    }

    #[test]
    fn first_round_creates_keys_on_each_router() {
        let v = plan(&[s("a", &["192.168.1.0/24"], Some("203.0.113.1"), None), s("b", &["192.168.2.0/24"], Some("b.example.net"), Some(KB))], Topo::Mesh, DEFAULT_RANGE, DEFAULT_PORT);
        assert_eq!(v["ready"], true);
        assert_eq!(v["sites"][0]["intent"], json!({ "kind": "site-magic-key", "listen_port": 13233 }));
        assert_eq!(v["sites"][1]["intent"], Value::Null, "waits for A's key");
    }

    #[test]
    fn mesh_gives_each_pair_a_transfer_net_and_each_peer_its_lans() {
        let sites = [s("a", &["192.168.1.0/24"], Some("203.0.113.1"), Some(KA)), s("b", &["192.168.2.0/24", "10.2.0.0/16"], Some("b.example.net"), Some(KB)), s("c", &["192.168.3.0/24"], Some("203.0.113.3"), Some(KC))];
        let v = plan(&sites, Topo::Mesh, DEFAULT_RANGE, DEFAULT_PORT);
        assert_eq!(v["problems"], json!([]));
        assert_eq!(v["links"], 3);
        // links: (a,b)=0, (a,c)=1, (b,c)=2
        let a = &v["sites"][0]["intent"];
        assert_eq!(a["addresses"], json!(["10.255.252.1/30", "10.255.252.5/30"]));
        assert_eq!(a["peers"][0], json!({ "site": "B", "public_key": KB, "allowed": ["10.255.252.0/30", "192.168.2.0/24", "10.2.0.0/16"], "endpoint": "b.example.net", "endpoint_port": 13233 }));
        assert_eq!(a["routes"], json!([{ "dst": "192.168.2.0/24", "gateway": "10.255.252.2" }, { "dst": "10.2.0.0/16", "gateway": "10.255.252.2" }, { "dst": "192.168.3.0/24", "gateway": "10.255.252.6" }]));
        let c = &v["sites"][2]["intent"];
        assert_eq!(c["addresses"], json!(["10.255.252.6/30", "10.255.252.10/30"]));
        assert_eq!(c["routes"][0], json!({ "dst": "192.168.1.0/24", "gateway": "10.255.252.5" }));
        // a site added later appends links: the existing transfer networks stay
        let mut four = sites.to_vec();
        four.push(s("d", &["192.168.4.0/24"], Some("203.0.113.4"), Some(KA)));
        let w = plan(&four, Topo::Mesh, DEFAULT_RANGE, DEFAULT_PORT);
        assert_eq!(w["sites"][0]["intent"]["addresses"].as_array().unwrap()[..2], a["addresses"].as_array().unwrap()[..]);
    }

    #[test]
    fn hub_routes_spokes_through_the_hub_and_spokes_need_no_endpoint() {
        let sites = [s("h", &["192.168.1.0/24"], Some("hub.example.net"), Some(KA)), s("x", &["192.168.2.0/24"], None, Some(KB)), s("y", &["192.168.3.0/24"], None, Some(KC))];
        let v = plan(&sites, Topo::Hub(0), DEFAULT_RANGE, DEFAULT_PORT);
        assert_eq!(v["ready"], true, "{}", v["problems"]);
        let x = &v["sites"][1]["intent"];
        assert_eq!(x["peers"].as_array().unwrap().len(), 1);
        assert_eq!(x["peers"][0]["allowed"], json!(["10.255.252.0/30", "192.168.1.0/24", "192.168.3.0/24"]));
        assert_eq!(x["peers"][0]["endpoint"], "hub.example.net");
        assert_eq!(x["routes"], json!([{ "dst": "192.168.1.0/24", "gateway": "10.255.252.1" }, { "dst": "192.168.3.0/24", "gateway": "10.255.252.1" }]));
        let h = &v["sites"][0]["intent"];
        assert_eq!(h["peers"][1], json!({ "site": "Y", "public_key": KC, "allowed": ["10.255.252.4/30", "192.168.3.0/24"] }), "no endpoint: the spoke dials in");
    }

    #[test]
    fn overlaps_unreachable_sites_and_bad_ranges_are_refused() {
        let v = plan(&[s("a", &["192.168.1.0/24"], Some("203.0.113.1"), Some(KA)), s("b", &["192.168.0.0/16"], None, Some(KB))], Topo::Mesh, DEFAULT_RANGE, DEFAULT_PORT);
        assert_eq!(v["ready"], false);
        let p = v["problems"].to_string();
        assert!(p.contains("A 192.168.1.0/24 overlaps B 192.168.0.0/16"), "{p}");
        assert!(p.contains("B: no public address or DDNS name"), "{p}");
        assert!(v["sites"].as_array().unwrap().iter().all(|x| x["intent"].is_null()), "nothing to apply while it's blocked");
        let r = plan(&[s("a", &["10.255.252.0/24"], Some("203.0.113.1"), None), s("b", &["192.168.2.0/24"], Some("203.0.113.2"), None)], Topo::Mesh, DEFAULT_RANGE, DEFAULT_PORT);
        assert!(r["problems"].to_string().contains("overlaps the transfer range"));
        assert!(plan(&[], Topo::Mesh, "8.8.8.0/24", 1)["problems"][0].as_str().unwrap().starts_with("range:"));
        assert!(plan(&[], Topo::Mesh, "10.0.0.1/24", 1)["problems"][0].as_str().unwrap().starts_with("range:"));
        assert!(plan(&[s("a", &[], Some("203.0.113.1"), None)], Topo::Mesh, DEFAULT_RANGE, 1)["problems"].to_string().contains("at least two sites"));
        let many: Vec<MagicSite> = (0..6).map(|i| s(&format!("s{i}"), &[&format!("192.168.{i}.0/24")], Some("203.0.113.1"), None)).collect();
        assert!(!plan(&many, Topo::Mesh, "10.255.255.192/26", 1)["problems"].to_string().contains("links"), "15 links fit in 16");
        assert!(plan(&many, Topo::Mesh, "10.255.255.224/26", 1)["problems"][0].as_str().unwrap().starts_with("range:"));
        let seven: Vec<MagicSite> = (0..7).map(|i| s(&format!("s{i}"), &[&format!("192.168.{i}.0/24")], Some("203.0.113.1"), None)).collect();
        assert!(plan(&seven, Topo::Mesh, "10.255.255.192/26", 1)["problems"].to_string().contains("holds 16 links, 21 are needed"));
        assert!(overlaps("10.0.0.0/8", "10.1.2.0/24") && !overlaps("10.0.0.0/24", "10.0.1.0/24"));
    }
}
