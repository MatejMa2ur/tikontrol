//! Internet (WAN) intents: upstream DNS + DoH, dynamic DNS, WAN connection type, VLAN-tagged WAN,
//! failover to a second WAN, Smart Queues (CAKE), IPv6 prefix delegation. Domain blocking lives in security.rs.
//! Also the small helpers the profiles and hotspot areas share.

use crate::apply::{cidr, ipv4, plan, rate, ros_name, yn, Op, Plan, Risk};
use crate::ros::cmd::{valid_value, Cmd};
use crate::ros::conn::Router;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::Value;
use std::net::IpAddr;

// ---------- shared helpers (pub(super) for the other areas) ----------

/// Parses `v` as `T` when its kind is one of `kinds`; None leaves it to the next area.
pub(super) fn parse<T: DeserializeOwned>(v: &Value, kinds: &[&str]) -> Option<Result<T, String>> {
    let kind = v.get("kind")?.as_str()?;
    kinds.contains(&kind).then(|| serde_json::from_value(v.clone()).map_err(|e| format!("invalid {kind} intent: {e}")))
}

pub(super) fn truthy(v: &str) -> bool {
    v == "true" || v == "yes"
}

pub(super) fn rm(path: &'static str, k: &'static str, v: &str) -> Op {
    Op::on(path, "remove", k, v, vec![])
}

pub(super) fn set(path: &'static str, args: Vec<(&'static str, String)>) -> Op {
    Op { path, verb: "set", find: None, args }
}

pub(super) fn rows(r: &mut dyn Router, path: &str, keys: &[&str], k: &str, v: &str) -> Result<Vec<crate::ros::conn::Row>, String> {
    r.run(&Cmd::new(&format!("{path}/print")).proplist(keys).query(k, v))
}

/// Refuses to create an object that already exists: if the add then failed, the undo (remove by
/// name/comment) would delete the existing one too.
pub(super) fn fresh(r: &mut dyn Router, path: &str, k: &str, v: &str, what: &str) -> Result<(), String> {
    if rows(r, path, &[".id"], k, v)?.is_empty() { Ok(()) } else { Err(format!("{what} already exists: remove it first")) }
}

/// The `add` ops that recreate the rows matching k=v with the given fields (for "remove" intents).
/// Booleans come back from the API as true/false and are written as yes/no.
pub(super) fn readd(r: &mut dyn Router, path: &'static str, k: &'static str, v: &str, keys: &[&'static str]) -> Result<Vec<Op>, String> {
    let found = rows(r, path, keys, k, v)?;
    Ok(found
        .iter()
        .map(|row| {
            let mut args: Vec<(&'static str, String)> = keys
                .iter()
                .filter_map(|key| row.get(*key).filter(|x| !x.is_empty()).map(|x| (*key, if x == "true" || x == "false" { yn(x == "true") } else { x.clone() })))
                .collect();
            if !keys.contains(&k) {
                args.push((k, v.to_string()));
            }
            Op::add(path, args)
        })
        .collect())
}

/// Short identifier for names we build (`tik-<slug>-down`): letters, digits, - and _.
pub(super) fn slug(s: &str) -> Result<String, String> {
    let s = s.trim();
    let ok = !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    ok.then(|| s.to_string()).ok_or_else(|| "invalid name (letters, digits, - and _, at most 32)".into())
}

/// RouterOS duration such as 30m, 8h, 1d, 7d.
pub(super) fn duration(s: &str) -> Result<String, String> {
    let s = s.trim();
    if !s.is_ascii() {
        return Err(format!("invalid duration {s:?} (e.g. 1h, 1d)"));
    }
    let (n, u) = s.split_at(s.len().saturating_sub(1));
    let ok = !n.is_empty() && n.len() <= 4 && n.bytes().all(|b| b.is_ascii_digit()) && n.bytes().any(|b| b != b'0') && matches!(u, "s" | "m" | "h" | "d" | "w");
    ok.then(|| s.to_string()).ok_or_else(|| format!("invalid duration {s:?} (e.g. 1h, 1d)"))
}

pub(super) fn with(mut p: Plan, warnings: &[&str]) -> Plan {
    p.warnings.extend(warnings.iter().map(|w| w.to_string()));
    p
}

pub(super) const FASTTRACK: &str = "Queues don't see FastTracked traffic: with FastTrack on (the default firewall) this only shapes new, non-FastTracked connections. Turning FastTrack off costs CPU.";

// ---------- intents ----------

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum I {
    WanDns { servers: Vec<String>, #[serde(default)] doh: String },
    Ddns { enabled: bool },
    WanType {
        interface: String,
        #[serde(rename = "type")]
        wan_type: String,
        #[serde(default)]
        address: String,
        #[serde(default)]
        gateway: String,
        #[serde(default)]
        user: String,
        #[serde(default)]
        password: String,
    },
    WanVlan { interface: String, vlan_id: u16 },
    RemoveWanVlan { vlan_id: u16 },
    WanFailover { interface: String, gateway: String, #[serde(default = "two")] distance: u8 },
    RemoveWanFailover { interface: String },
    /// ECMP: a second default route at the primary's distance, so new connections spread over both WANs.
    WanBalance { interface: String, gateway: String },
    SmartQueue { interface: String, down: String, up: String },
    RemoveSmartQueue {},
    Ipv6Wan { interface: String, #[serde(default = "bridge")] lan: String, prefix_len: u8 },
    RemoveIpv6Wan {},
    /// Clone a MAC address onto the WAN port (some ISPs bind the line to the old router's MAC); "" = factory MAC.
    WanMac { interface: String, mac: String },
    /// MTU/MRU of a PPPoE client (1280-1500); 1492 is usual, some fibre ISPs (RFC 4638) allow 1500.
    PppoeMtu { interface: String, mtu: u16 },
    /// Clamp TCP MSS to the path MTU for connections leaving `interface` (fixes stalls behind PPPoE or a tunnel).
    MssClamp { interface: String, enabled: bool },
    /// DHCP client options an ISP may require: 60 vendor class, 61 client id, 77 user class. Empty ones are left
    /// out; all empty removes ours.
    WanDhcpOptions {
        interface: String,
        #[serde(default)]
        vendor_class: String,
        #[serde(default)]
        client_id: String,
        #[serde(default)]
        user_class: String,
    },
    /// IGMP proxy for ISP IPTV: multicast from `upstream` (the WAN or IPTV VLAN) to `downstream` (the LAN).
    IgmpProxy { upstream: String, downstream: String },
    RemoveIgmpProxy {},
}

fn two() -> u8 {
    2
}
fn bridge() -> String {
    "bridge".into()
}

const KINDS: &[&str] = &[
    "wan-dns", "ddns", "wan-type", "wan-vlan", "remove-wan-vlan", "wan-failover", "remove-wan-failover", "wan-balance", "smart-queue", "remove-smart-queue", "ipv6-wan", "remove-ipv6-wan",
    "wan-mac", "pppoe-mtu", "mss-clamp", "wan-dhcp-options", "igmp-proxy", "remove-igmp-proxy",
];

const ETHER: &str = "/interface/ethernet";
const PPPOE: &str = "/interface/pppoe-client";
const MANGLE: &str = "/ip/firewall/mangle";
const MANGLE6: &str = "/ipv6/firewall/mangle";
const DHCP_OPT: &str = "/ip/dhcp-client/option";
const IGMP: &str = "/routing/igmp-proxy/interface";
const FILTER: &str = "/ip/firewall/filter";
const IGMP_IN: &str = "tik:igmp:in";
const IGMP_FWD: &str = "tik:igmp:fwd";

/// A DHCP option value as RouterOS writes it: plain text goes between single quotes (printable ASCII without quotes,
/// backslashes or `$`, which RouterOS would expand), raw bytes as `0x` and hex digits (an ISP's client ID often starts
/// with a type byte, e.g. `0x01` and a MAC).
fn opt_value(s: &str, what: &str) -> Result<String, String> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x") {
        let ok = !hex.is_empty() && hex.len() % 2 == 0 && hex.len() <= 128 && hex.bytes().all(|b| b.is_ascii_hexdigit());
        return ok.then(|| format!("0x{}", hex.to_ascii_lowercase())).ok_or_else(|| format!("{what}: 0x and 1-64 bytes of hex"));
    }
    let ok = !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| (0x20..0x7f).contains(&b) && !matches!(b, b'\'' | b'"' | b'\\' | b'$'));
    ok.then(|| format!("'{s}'")).ok_or_else(|| format!("{what}: 1-64 plain characters (no quotes, backslashes or $), or 0x and hex"))
}

pub fn compile(v: &Value, r: &mut dyn Router) -> Option<Result<Plan, String>> {
    parse::<I>(v, KINDS).map(|i| i.and_then(|i| build(i, r)))
}

const DHCP: &str = "/ip/dhcp-client";
const MEMBER: &str = "/interface/list/member";
const ROUTE: &str = "/ip/route";
const SQ: &str = "/queue/simple";
const HIGH_WAN: &str = "High risk: this changes how the router reaches the internet. If you reach tikontrol or the router over the internet you can lose access until the change reverts by itself (5 minutes).";

fn build(i: I, r: &mut dyn Router) -> Result<Plan, String> {
    use I::*;
    Ok(match i {
        WanMac { interface, mac } => {
            let ifn = ros_name(&interface)?;
            let row = rows(r, ETHER, &["name", "mac-address", "orig-mac-address"], "name", &ifn)?.into_iter().find(|x| x.get("name") == Some(&ifn)).ok_or("not an ethernet port: the MAC can only be set on one")?;
            let was = row.get("mac-address").cloned().ok_or("can't read the port's MAC")?;
            let new = if mac.trim().is_empty() {
                row.get("orig-mac-address").cloned().ok_or("can't read the factory MAC")?
            } else {
                let m = crate::apply::norm_mac(&mac)?;
                let first = u8::from_str_radix(&m[..2], 16).map_err(|_| "invalid MAC")?;
                if first & 1 == 1 || m == "00:00:00:00:00:00" {
                    return Err("give a unicast MAC (the first byte must be even)".into());
                }
                m
            };
            if new.eq_ignore_ascii_case(&was) {
                return Err(format!("{ifn} already uses {new}"));
            }
            let p = plan(format!("MAC {new} on {ifn}"), Risk::High, vec![Op::on(ETHER, "set", "name", &ifn, vec![("mac-address", new.clone())])], vec![Op::on(ETHER, "set", "name", &ifn, vec![("mac-address", was)])]);
            with(p, &[HIGH_WAN, "The ISP may hand out a new public IP for the new MAC, and the port goes down for a moment."])
        }
        PppoeMtu { interface, mtu } => {
            let ifn = ros_name(&interface)?;
            if !(1280..=1500).contains(&mtu) {
                return Err("MTU must be 1280-1500 (1492 is usual for PPPoE)".into());
            }
            let row = rows(r, PPPOE, &["name", "interface", "max-mtu", "max-mru"], "name", &ifn).map_err(|_| "no such PPPoE client".to_string())?.into_iter().find(|x| x.get("name") == Some(&ifn)).ok_or("no such PPPoE client")?;
            let get = |k: &str| row.get(k).cloned().filter(|v| !v.is_empty()).unwrap_or_else(|| "auto".into());
            if get("max-mtu") == mtu.to_string() && get("max-mru") == mtu.to_string() {
                return Err(format!("{ifn} already uses MTU {mtu}"));
            }
            if mtu > 1492 {
                // RFC 4638: the port under PPPoE must carry the 8-byte PPPoE header on top
                let parent = row.get("interface").cloned().unwrap_or_default();
                let pmtu = rows(r, "/interface", &["name", "mtu"], "name", &parent)?.into_iter().find(|x| x.get("name") == Some(&parent)).and_then(|x| x.get("mtu").and_then(|m| m.parse::<u32>().ok()));
                if pmtu.is_none_or(|m| m < u32::from(mtu) + 8) {
                    return Err(format!("MTU {mtu} needs an MTU of at least {} on {parent} (the port under PPPoE, and its physical port for a VLAN); raise that first", mtu + 8));
                }
            }
            let p = plan(format!("PPPoE MTU {mtu} on {ifn}"), Risk::High, vec![Op::on(PPPOE, "set", "name", &ifn, vec![("max-mtu", mtu.to_string()), ("max-mru", mtu.to_string())])], vec![Op::on(PPPOE, "set", "name", &ifn, vec![("max-mtu", get("max-mtu")), ("max-mru", get("max-mru"))])]);
            let mut p = with(p, &[HIGH_WAN, "The PPPoE session reconnects with the new size."]);
            if mtu > 1492 {
                p.warnings.push("Above 1492 needs an ISP that supports RFC 4638 (baby jumbo frames).".into());
            }
            p
        }
        MssClamp { interface, enabled } => {
            let ifn = ros_name(&interface)?;
            let c = format!("tik:mss:{ifn}");
            let mut ours = false;
            for path in [MANGLE, MANGLE6] {
                ours |= rows(r, path, &["comment"], "comment", &c)?.iter().any(|x| x.get("comment") == Some(&c));
            }
            let fields = &["chain", "protocol", "tcp-flags", "out-interface", "action", "new-mss", "passthrough", "disabled"];
            if enabled {
                if ours {
                    return Err(format!("MSS clamping is already on for {ifn}"));
                }
                let args = || vec![("chain", "forward".to_string()), ("protocol", "tcp".into()), ("tcp-flags", "syn".into()), ("out-interface", ifn.clone()), ("action", "change-mss".into()), ("new-mss", "clamp-to-pmtu".into()), ("passthrough", "yes".into()), ("comment", c.clone())];
                let p = plan(format!("Clamp TCP MSS on {ifn}"), Risk::Low, vec![Op::add(MANGLE, args()), Op::add(MANGLE6, args())], vec![rm(MANGLE6, "comment", &c), rm(MANGLE, "comment", &c)]);
                with(p, &["For IPv4 and IPv6. A PPPoE client's PPP profile often clamps already (change-tcp-mss=yes); this one also covers tunnels and other paths."])
            } else {
                let mut undo = readd(r, MANGLE, "comment", &c, fields)?;
                undo.extend(readd(r, MANGLE6, "comment", &c, fields)?);
                if undo.is_empty() {
                    return Err(format!("MSS clamping on {ifn} was not set up by tikontrol"));
                }
                plan(format!("Stop clamping TCP MSS on {ifn}"), Risk::Low, vec![rm(MANGLE, "comment", &c), rm(MANGLE6, "comment", &c)], undo)
            }
        }
        WanDhcpOptions { interface, vendor_class, client_id, user_class } => {
            let ifn = ros_name(&interface)?;
            let c = format!("tik:dhcpc:{ifn}");
            let client = rows(r, DHCP, &["interface", "dhcp-options"], "interface", &ifn)?.into_iter().find(|x| x.get("interface") == Some(&ifn)).ok_or("no DHCP client on this interface: set the WAN to DHCP first")?;
            let was = client.get("dhcp-options").cloned().unwrap_or_default();
            // every option the router knows, with its code (built-in ones such as clientid and clientid_duid too)
            let known = r.run(&Cmd::new(&format!("{DHCP_OPT}/print")).proplist(&["name", "code", "value", "comment"]))?;
            let code_of = |name: &str| known.iter().find(|x| x.get("name").map(String::as_str) == Some(name)).and_then(|x| x.get("code").cloned()).or_else(|| match name {
                "clientid" | "clientid_duid" => Some("61".into()),
                "hostname" => Some("12".into()),
                _ => None,
            });
            let mut ops = vec![];
            let (mut names, mut codes) = (vec![], vec![]);
            let mut wanted = vec![];
            for (code, v, what) in [(60u8, &vendor_class, "Vendor class (60)"), (61, &client_id, "Client ID (61)"), (77, &user_class, "User class (77)")] {
                if v.trim().is_empty() {
                    continue;
                }
                let name = format!("tik-{ifn}-{code}");
                if known.iter().any(|x| x.get("name") == Some(&name) && x.get("comment") != Some(&c)) {
                    return Err(format!("a DHCP client option {name} exists that tikontrol didn't make: rename or remove it first"));
                }
                let value = opt_value(v, what)?;
                wanted.push((name.clone(), code.to_string(), value.clone()));
                ops.push(Op::add(DHCP_OPT, vec![("name", name.clone()), ("code", code.to_string()), ("value", value), ("comment", c.clone())]));
                names.push(name);
                codes.push(code.to_string());
            }
            let ours: Vec<&crate::ros::conn::Row> = known.iter().filter(|x| x.get("comment") == Some(&c)).collect();
            if names.is_empty() && ours.is_empty() {
                return Err("give at least one option".into());
            }
            let now: Vec<(String, String, String)> = ours.iter().map(|x| (x.get("name").cloned().unwrap_or_default(), x.get("code").cloned().unwrap_or_default(), x.get("value").cloned().unwrap_or_default())).collect();
            if now.len() == wanted.len() && wanted.iter().all(|w| now.contains(w)) {
                return Err(format!("{ifn} already sends these options"));
            }
            // the user's own options stay; one with a code we now send (a built-in client ID for our 61) steps aside,
            // so the ISP never gets the same option twice. No list is invented: the client's own one is the base.
            let keep: Vec<String> = was.split(',').map(str::trim).filter(|o| !o.is_empty() && !o.starts_with(&format!("tik-{ifn}-"))).map(String::from).collect();
            let plain: Vec<String> = keep.iter().filter(|o| code_of(o).is_none_or(|k| !codes.contains(&k))).cloned().collect();
            let mut list = plain.clone();
            list.extend(names.iter().cloned());
            let base = keep.join(",");
            // the client stops naming our options before they go, and names the old ones only once they are back
            let mut undo = vec![Op::on(DHCP, "set", "interface", &ifn, vec![("dhcp-options", base.clone())]), rm(DHCP_OPT, "comment", &c)];
            undo.extend(readd(r, DHCP_OPT, "comment", &c, &["name", "code", "value"])?);
            undo.push(Op::on(DHCP, "set", "interface", &ifn, vec![("dhcp-options", was.clone())]));
            let mut all = vec![Op::on(DHCP, "set", "interface", &ifn, vec![("dhcp-options", base)]), rm(DHCP_OPT, "comment", &c)];
            all.extend(ops);
            all.push(Op::on(DHCP, "set", "interface", &ifn, vec![("dhcp-options", list.join(","))]));
            let title = if names.is_empty() { format!("Remove ISP DHCP options on {ifn}") } else { format!("ISP DHCP options on {ifn}") };
            let mut p = with(plan(title, Risk::High, all, undo), &[HIGH_WAN, "The DHCP client asks again with the new options; with wrong values the ISP may give no address."]);
            if plain.len() < keep.len() {
                p.warnings.push("The router's own client ID is left out while tikontrol's client ID (61) is sent.".into());
            }
            p
        }
        IgmpProxy { upstream, downstream } => {
            let (up, down) = (ros_name(&upstream)?, ros_name(&downstream)?);
            if up == down {
                return Err("upstream and downstream must differ".into());
            }
            let c = "tik:igmp";
            let present = r.run(&Cmd::new(&format!("{IGMP}/print")).proplist(&["interface", "upstream", "comment"])).map_err(|_| "this RouterOS has no IGMP proxy (/routing/igmp-proxy)".to_string())?;
            if present.iter().any(|x| x.get("comment").is_some_and(|v| v == c)) {
                return Err("the IGMP proxy is already set up by tikontrol: remove it first".into());
            }
            if present.iter().any(|x| x.get("upstream").is_some_and(|v| truthy(v))) {
                return Err("the IGMP proxy already has an upstream interface (it can have only one)".into());
            }
            if present.iter().any(|x| x.get("interface").is_some_and(|i| *i == up || *i == down)) {
                return Err("the IGMP proxy already uses one of these interfaces".into());
            }
            // rules left from an earlier proxy would be removed by this one's undo too
            for tag in [IGMP_IN, IGMP_FWD] {
                if rows(r, FILTER, &["comment"], "comment", tag)?.iter().any(|x| x.get("comment").is_some_and(|v| v == tag)) {
                    return Err(format!("a firewall rule tagged {tag} is left from an earlier IGMP proxy: remove it first"));
                }
            }
            let first_fw = r.run(&Cmd::new(&format!("{FILTER}/print")).proplist(&[".id"]).query("chain", "forward"))?.first().and_then(|x| x.get(".id")).cloned();
            let first_in = r.run(&Cmd::new(&format!("{FILTER}/print")).proplist(&[".id"]).query("chain", "input"))?.first().and_then(|x| x.get(".id")).cloned();
            let place = |mut a: Vec<(&'static str, String)>, id: &Option<String>, tag: &str| {
                if let Some(id) = id {
                    a.push(("place-before", id.clone()));
                }
                a.push(("comment", tag.to_string()));
                a
            };
            let ops = vec![
                Op::add(IGMP, vec![("interface", up.clone()), ("upstream", "yes".into()), ("alternative-subnets", "0.0.0.0/0".into()), ("comment", c.into())]),
                Op::add(IGMP, vec![("interface", down.clone()), ("comment", c.into())]),
                // the router must hear the ISP's IGMP queries, and the default firewall drops new traffic from WAN
                Op::add(FILTER, place(vec![("chain", "input".into()), ("in-interface", up.clone()), ("protocol", "igmp".into()), ("action", "accept".into())], &first_in, IGMP_IN)),
                // only toward the TV side, and never other customers' SSDP (UPnP discovery)
                Op::add(FILTER, place(vec![("chain", "forward".into()), ("in-interface", up.clone()), ("out-interface", down.clone()), ("dst-address", "224.0.0.0/4".into()), ("protocol", "udp".into()), ("dst-port", "!1900".into()), ("action", "accept".into())], &first_fw, IGMP_FWD)),
            ];
            let undo = vec![rm(FILTER, "comment", IGMP_FWD), rm(FILTER, "comment", IGMP_IN), rm(IGMP, "comment", c)];
            let p = plan(format!("IPTV: IGMP proxy {up} → {down}"), Risk::Medium, ops, undo);
            with(p, &["Lets multicast (IPTV) from the ISP through the firewall to the TV side only, and IGMP to the router from that interface only.", "Turn on IGMP snooping on the bridge (Networks) so IPTV doesn't flood every port and Wi-Fi."])
        }
        RemoveIgmpProxy {} => {
            let c = "tik:igmp";
            let mut undo = readd(r, IGMP, "comment", c, &["interface", "upstream", "alternative-subnets"])?;
            if undo.is_empty() {
                return Err("only an IGMP proxy set up by tikontrol can be removed here".into());
            }
            // the firewall rules go back where they were: an accept after the default drop would never match
            let fields = &["chain", "in-interface", "out-interface", "dst-address", "protocol", "dst-port", "action", "disabled"];
            undo.extend(super::security::anchored(r, FILTER, Some(("chain", "input")), fields, IGMP_IN)?);
            undo.extend(super::security::anchored(r, FILTER, Some(("chain", "forward")), fields, IGMP_FWD)?);
            plan("Remove the IGMP proxy".into(), Risk::Medium, vec![rm(FILTER, "comment", IGMP_FWD), rm(FILTER, "comment", IGMP_IN), rm(IGMP, "comment", c)], undo)
        }
        WanDns { servers, doh } => {
            if servers.is_empty() || servers.len() > 4 {
                return Err("give 1 to 4 DNS servers".into());
            }
            let servers = servers.iter().map(|s| s.trim().parse::<IpAddr>().map(|a| a.to_string()).map_err(|_| format!("invalid DNS server {s:?}"))).collect::<Result<Vec<_>, _>>()?;
            let doh = doh.trim().to_string();
            if !doh.is_empty() && !(doh.starts_with("https://") && doh.len() <= 256 && doh.bytes().all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')) {
                return Err("DoH server must be an https:// URL".into());
            }
            let cur = r.run(&Cmd::new("/ip/dns/print").proplist(&["servers", "use-doh-server", "verify-doh-cert"]))?;
            let get = |k: &str| cur.first().and_then(|x| x.get(k)).cloned().unwrap_or_default();
            let ops = vec![set("/ip/dns", vec![("servers", servers.join(",")), ("use-doh-server", doh.clone()), ("verify-doh-cert", yn(!doh.is_empty()))])];
            let undo = vec![set("/ip/dns", vec![("servers", get("servers")), ("use-doh-server", get("use-doh-server")), ("verify-doh-cert", yn(truthy(&get("verify-doh-cert"))))])];
            let mut p = plan(format!("Use DNS {}{}", servers.join(", "), if doh.is_empty() { String::new() } else { " with DoH".into() }), Risk::Medium, ops, undo);
            p.warnings.push("Wrong DNS servers stop name lookups for every device until the change reverts.".into());
            if !doh.is_empty() {
                p.warnings.push("With DoH and verify-doh-cert=yes the router must trust the server's certificate (built-in trust anchors, RouterOS 7.19+, or an imported CA). Otherwise DNS stops resolving: check a lookup before keeping.".into());
            }
            p
        }
        Ddns { enabled } => {
            let cur = r.run(&Cmd::new("/ip/cloud/print").proplist(&["ddns-enabled"]))?;
            let was = cur.first().and_then(|x| x.get("ddns-enabled")).map_or("no".to_string(), |v| if v == "auto" { v.clone() } else { yn(truthy(v)) });
            let p = plan(format!("{} dynamic DNS", if enabled { "Enable" } else { "Disable" }), Risk::Low, vec![set("/ip/cloud", vec![("ddns-enabled", yn(enabled))])], vec![set("/ip/cloud", vec![("ddns-enabled", was)])]);
            if enabled { with(p, &["The router will contact MikroTik's IP Cloud and publish your public IP under a *.sn.mynetname.net name."]) } else { p }
        }
        WanType { interface, wan_type, address, gateway, user, password } => {
            let ifn = ros_name(&interface)?;
            let c = format!("tik:wan:{ifn}");
            let dhcp = rows(r, DHCP, &["disabled"], "interface", &ifn)?;
            let had = dhcp.first().map(|x| x.get("disabled").is_some_and(|v| truthy(v)));
            let (mut ops, mut undo) = (vec![], vec![]);
            let restore_dhcp = |undo: &mut Vec<Op>| {
                if let Some(was) = had {
                    undo.push(Op::on(DHCP, "set", "interface", &ifn, vec![("disabled", yn(was))]));
                }
            };
            let mut warnings = vec![HIGH_WAN.to_string()];
            let title = match wan_type.as_str() {
                "dhcp" => {
                    if had.is_some() {
                        ops.push(Op::on(DHCP, "set", "interface", &ifn, vec![("disabled", "no".into())]));
                        restore_dhcp(&mut undo);
                    } else {
                        ops.push(Op::add(DHCP, vec![("interface", ifn.clone()), ("add-default-route", "yes".into()), ("use-peer-dns", "yes".into()), ("comment", c.clone())]));
                        undo.push(rm(DHCP, "comment", &c));
                    }
                    format!("Use DHCP on {ifn}")
                }
                "static" => {
                    if !address.contains('/') {
                        return Err("static address needs a prefix, e.g. 203.0.113.10/24".into());
                    }
                    let (addr, gw) = (cidr(&address)?, ipv4(&gateway)?);
                    fresh(r, "/ip/address", "comment", &c, "a static WAN address set by tikontrol")?;
                    if had.is_some() {
                        ops.push(Op::on(DHCP, "set", "interface", &ifn, vec![("disabled", "yes".into())]));
                    }
                    ops.push(Op::add("/ip/address", vec![("address", addr.clone()), ("interface", ifn.clone()), ("comment", c.clone())]));
                    ops.push(Op::add(ROUTE, vec![("dst-address", "0.0.0.0/0".into()), ("gateway", gw.to_string()), ("comment", c.clone())]));
                    undo.push(rm(ROUTE, "comment", &c));
                    undo.push(rm("/ip/address", "comment", &c));
                    restore_dhcp(&mut undo);
                    warnings.push("Set DNS servers too (Internet → DNS): a static WAN gets none from the ISP.".into());
                    format!("Use static {addr} via {gw} on {ifn}")
                }
                "pppoe" => {
                    let user = user.trim().to_string();
                    if user.is_empty() || user.len() > 128 || !valid_value(&user) || password.is_empty() || password.len() > 128 || !valid_value(&password) {
                        return Err("PPPoE needs a user name and a password (at most 128 characters)".into());
                    }
                    fresh(r, "/interface/pppoe-client", "name", "pppoe-wan", "a pppoe-wan interface")?;
                    if had.is_some() {
                        ops.push(Op::on(DHCP, "set", "interface", &ifn, vec![("disabled", "yes".into())]));
                    }
                    ops.push(Op::add("/interface/pppoe-client", vec![("name", "pppoe-wan".into()), ("interface", ifn.clone()), ("user", user.clone()), ("password", password), ("add-default-route", "yes".into()), ("use-peer-dns", "yes".into()), ("disabled", "no".into()), ("comment", c.clone())]));
                    ops.push(Op::add(MEMBER, vec![("list", "WAN".into()), ("interface", "pppoe-wan".into()), ("comment", c.clone())]));
                    undo.push(rm(MEMBER, "comment", &c));
                    undo.push(rm("/interface/pppoe-client", "comment", &c));
                    restore_dhcp(&mut undo);
                    warnings.push("The PPPoE password goes to the router only: tikontrol doesn't store it, show it or put it in the revert job. A previous PPPoE password can't be read back (no sensitive policy), so an older PPPoE setup isn't restored by a revert.".into());
                    format!("Use PPPoE ({user}) on {ifn}")
                }
                _ => return Err("type must be dhcp, static or pppoe".into()),
            };
            let mut p = plan(title, Risk::High, ops, undo);
            p.warnings = warnings;
            p
        }
        WanVlan { interface, vlan_id } => {
            let ifn = ros_name(&interface)?;
            if !(1..=4094).contains(&vlan_id) {
                return Err("VLAN ID must be 1-4094".into());
            }
            let (name, c) = (format!("wan-vlan{vlan_id}"), format!("tik:wanvlan:{vlan_id}"));
            fresh(r, "/interface/vlan", "name", &name, &format!("interface {name}"))?;
            let ops = vec![
                Op::add("/interface/vlan", vec![("name", name.clone()), ("interface", ifn.clone()), ("vlan-id", vlan_id.to_string()), ("comment", c.clone())]),
                Op::add(MEMBER, vec![("list", "WAN".into()), ("interface", name.clone()), ("comment", c.clone())]),
            ];
            let p = plan(format!("Tagged WAN: VLAN {vlan_id} on {ifn}"), Risk::High, ops, vec![rm(MEMBER, "comment", &c), rm("/interface/vlan", "comment", &c)]);
            with(p, &[HIGH_WAN, "This creates the VLAN interface and adds it to the WAN list. Then set the connection type (DHCP, static or PPPoE) on it as a second step."])
        }
        RemoveWanVlan { vlan_id } => {
            let c = format!("tik:wanvlan:{vlan_id}");
            let mut undo = readd(r, "/interface/vlan", "comment", &c, &["name", "interface", "vlan-id"])?;
            if undo.is_empty() {
                return Err("only VLAN WANs created by tikontrol can be removed here".into());
            }
            undo.extend(readd(r, MEMBER, "comment", &c, &["list", "interface"])?);
            with(plan(format!("Remove tagged WAN VLAN {vlan_id}"), Risk::High, vec![rm(MEMBER, "comment", &c), rm("/interface/vlan", "comment", &c)], undo), &[HIGH_WAN])
        }
        WanBalance { interface, gateway } => {
            // the primary's distance: the lowest of the active default routes (a DHCP client's is 1)
            let d = r.run(&Cmd::new("/ip/route/print").proplist(&["distance", "active"]).query("dst-address", "0.0.0.0/0"))?
                .iter().filter(|x| x.get("active").is_some_and(|a| truthy(a))).filter_map(|x| x.get("distance")?.parse::<u8>().ok()).min().ok_or("no active default route: set up the primary WAN first")?;
            let mut p = build(WanFailover { interface, gateway, distance: d.max(1) }, r)?;
            p.title = p.title.replace("Failover to", "Load balance with");
            p.warnings.push("Load balancing is per connection (ECMP hash): one download still uses one WAN, and sites that pin a login to your IP may sign you out. Remove it like failover (Remove second WAN).".into());
            p
        }
        WanFailover { interface, gateway, distance } => {
            let (ifn, gw) = (ros_name(&interface)?, ipv4(&gateway)?);
            if !(1..=250).contains(&distance) {
                return Err("distance must be 1-250".into());
            }
            let c = format!("tik:failover:{ifn}");
            fresh(r, ROUTE, "comment", &c, "a failover route for this port")?;
            let ops = vec![
                Op::add(MEMBER, vec![("list", "WAN".into()), ("interface", ifn.clone()), ("comment", c.clone())]),
                Op::add(ROUTE, vec![("dst-address", "0.0.0.0/0".into()), ("gateway", gw.to_string()), ("distance", distance.to_string()), ("check-gateway", "ping".into()), ("comment", c.clone())]),
                Op::add("/tool/netwatch", vec![("host", gw.to_string()), ("type", "icmp".into()), ("interval", "10s".into()), ("comment", c.clone())]),
            ];
            let undo = vec![rm("/tool/netwatch", "comment", &c), rm(ROUTE, "comment", &c), rm(MEMBER, "comment", &c)];
            with(plan(format!("Failover to {gw} on {ifn}"), Risk::High, ops, undo), &[
                HIGH_WAN,
                "The second port must already have an address (DHCP client or static) and must not be a bridge port.",
                "For the switch-over to happen the primary route must notice failures too: set check-gateway=ping on the primary DHCP client or route.",
            ])
        }
        RemoveWanFailover { interface } => {
            let ifn = ros_name(&interface)?;
            let c = format!("tik:failover:{ifn}");
            let mut undo = readd(r, MEMBER, "comment", &c, &["list", "interface"])?;
            let routes = readd(r, ROUTE, "comment", &c, &["dst-address", "gateway", "distance", "check-gateway"])?;
            if routes.is_empty() {
                return Err("only failover set up by tikontrol can be removed here".into());
            }
            undo.extend(routes);
            undo.extend(readd(r, "/tool/netwatch", "comment", &c, &["host", "type", "interval"])?);
            with(plan(format!("Remove failover on {ifn}"), Risk::High, vec![rm("/tool/netwatch", "comment", &c), rm(ROUTE, "comment", &c), rm(MEMBER, "comment", &c)], undo), &[HIGH_WAN])
        }
        SmartQueue { interface, down, up } => {
            let (ifn, down, up) = (ros_name(&interface)?, rate(&down)?, rate(&up)?);
            let c = "tik:smartqueue";
            let cur = rows(r, SQ, &["max-limit"], "comment", c)?;
            let p = if let Some(row) = cur.first() {
                let was = row.get("max-limit").cloned().unwrap_or_default();
                plan(format!("Smart Queues: {down} down / {up} up"), Risk::Medium, vec![Op::on(SQ, "set", "comment", c, vec![("max-limit", format!("{up}/{down}"))])], vec![Op::on(SQ, "set", "comment", c, vec![("max-limit", was)])])
            } else {
                let (mut ops, mut undo) = (vec![], vec![rm(SQ, "comment", c)]);
                if rows(r, "/queue/type", &[".id"], "name", "tik-cake")?.is_empty() {
                    ops.push(Op::add("/queue/type", vec![("name", "tik-cake".into()), ("kind", "cake".into()), ("cake-diffserv", "diffserv4".into()), ("cake-nat", "yes".into())]));
                    undo.push(rm("/queue/type", "name", "tik-cake"));
                }
                // simple queue max-limit is upload/download as seen from the LAN
                ops.push(Op::add(SQ, vec![("name", "tik-smartqueue".into()), ("target", ifn.clone()), ("max-limit", format!("{up}/{down}")), ("queue", "tik-cake/tik-cake".into()), ("comment", c.into())]));
                plan(format!("Smart Queues on {ifn}: {down} down / {up} up"), Risk::Medium, ops, undo)
            };
            with(p, &[FASTTRACK, "Set the limits to about 90% of your measured line speed, or the queue does nothing."])
        }
        RemoveSmartQueue {} => {
            let c = "tik:smartqueue";
            let undo = readd(r, SQ, "comment", c, &["name", "target", "max-limit", "queue"])?;
            if undo.is_empty() {
                return Err("Smart Queues aren't set up by tikontrol".into());
            }
            // the CAKE queue type was created with it: remove it too (undo puts it back first)
            let mut ops = vec![rm(SQ, "comment", c)];
            let mut full = vec![];
            if !rows(r, "/queue/type", &[".id"], "name", "tik-cake")?.is_empty() {
                ops.push(rm("/queue/type", "name", "tik-cake"));
                full.push(Op::add("/queue/type", vec![("name", "tik-cake".into()), ("kind", "cake".into()), ("cake-diffserv", "diffserv4".into()), ("cake-nat", "yes".into())]));
            }
            full.extend(undo);
            plan("Turn off Smart Queues".into(), Risk::Low, ops, full)
        }
        Ipv6Wan { interface, lan, prefix_len } => {
            let (ifn, lan) = (ros_name(&interface)?, ros_name(&lan)?);
            if !(48..=64).contains(&prefix_len) {
                return Err("prefix length must be 48-64".into());
            }
            let c = "tik:v6wan";
            fresh(r, "/ipv6/dhcp-client", "comment", c, "an IPv6 WAN set by tikontrol")?;
            let ops = vec![
                Op::add("/ipv6/dhcp-client", vec![("interface", ifn.clone()), ("request", "prefix".into()), ("pool-name", "tik-v6".into()), ("pool-prefix-length", "64".into()), ("prefix-hint", format!("::/{prefix_len}")), ("add-default-route", "yes".into()), ("use-peer-dns", "yes".into()), ("comment", c.into())]),
                Op::add("/ipv6/address", vec![("interface", lan.clone()), ("from-pool", "tik-v6".into()), ("advertise", "yes".into()), ("comment", c.into())]),
            ];
            with(plan(format!("IPv6 on {ifn} (/{prefix_len} prefix) for {lan}"), Risk::Medium, ops, vec![rm("/ipv6/address", "comment", c), rm("/ipv6/dhcp-client", "comment", c)]), &[
                "Check /ipv6/firewall first: without input and forward drop rules for the WAN, devices on your LAN become reachable from the internet over IPv6.",
                "IPv6 must be enabled (/ipv6/settings disable-ipv6=no).",
            ])
        }
        RemoveIpv6Wan {} => {
            let c = "tik:v6wan";
            let mut undo = readd(r, "/ipv6/dhcp-client", "comment", c, &["interface", "request", "pool-name", "pool-prefix-length", "prefix-hint", "add-default-route", "use-peer-dns"])?;
            if undo.is_empty() {
                return Err("IPv6 WAN isn't set up by tikontrol".into());
            }
            undo.extend(readd(r, "/ipv6/address", "comment", c, &["interface", "from-pool", "advertise"])?);
            plan("Turn off IPv6 WAN".into(), Risk::Medium, vec![rm("/ipv6/address", "comment", c), rm("/ipv6/dhcp-client", "comment", c)], undo)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apply::revert_script;
    use crate::ros::queries::tests::{row, Fake};
    use serde_json::json;

    fn ok(v: Value, f: &mut Fake) -> Plan {
        compile(&v, f).expect("own kind").expect("compiles")
    }

    fn err(v: Value, f: &mut Fake) -> String {
        compile(&v, f).expect("own kind").expect_err("refused")
    }

    #[test]
    fn wan_mac_clone_and_reset() {
        let mut f = Fake::default();
        f.answers.insert("/interface/ethernet/print".into(), Ok(vec![row(&[("name", "ether1"), ("mac-address", "02:00:00:00:00:01"), ("orig-mac-address", "02:00:00:00:00:09")])]));
        let p = ok(json!({"kind":"wan-mac","interface":"ether1","mac":"0a-1b-2c-3d-4e-5f"}), &mut f);
        assert_eq!(p.cli(), [r#"/interface/ethernet/set [find name="ether1"] mac-address=0A:1B:2C:3D:4E:5F"#]);
        assert_eq!(p.undo_cli(), [r#"/interface/ethernet/set [find name="ether1"] mac-address=02:00:00:00:00:01"#]);
        assert_eq!(p.risk, Risk::High);
        assert!(ok(json!({"kind":"wan-mac","interface":"ether1","mac":""}), &mut f).cli()[0].ends_with("mac-address=02:00:00:00:00:09"));
        for bad in ["01:00:5E:00:00:01", "00:00:00:00:00:00", "nope", "02:00:00:00:00:01"] {
            assert!(compile(&json!({"kind":"wan-mac","interface":"ether1","mac":bad}), &mut f).unwrap().is_err(), "{bad}");
        }
        assert!(err(json!({"kind":"wan-mac","interface":"wlan1","mac":"02:00:00:00:00:02"}), &mut f).contains("ethernet"));
    }

    #[test]
    fn pppoe_mtu_and_mss_clamp() {
        let mut f = Fake::default();
        f.answers.insert("/interface/pppoe-client/print".into(), Ok(vec![row(&[("name", "pppoe-wan"), ("interface", "ether1"), ("max-mtu", "auto"), ("max-mru", "auto")])]));
        f.answers.insert("/interface/print".into(), Ok(vec![row(&[("name", "ether1"), ("mtu", "1500")])]));
        assert!(err(json!({"kind":"pppoe-mtu","interface":"pppoe-wan","mtu":1500}), &mut f).contains("at least 1508 on ether1"));
        let p = ok(json!({"kind":"pppoe-mtu","interface":"pppoe-wan","mtu":1480}), &mut f);
        assert_eq!(p.cli(), [r#"/interface/pppoe-client/set [find name="pppoe-wan"] max-mtu=1480 max-mru=1480"#]);
        assert_eq!(p.undo_cli(), [r#"/interface/pppoe-client/set [find name="pppoe-wan"] max-mtu=auto max-mru=auto"#]);
        f.answers.insert("/interface/print".into(), Ok(vec![row(&[("name", "ether1"), ("mtu", "1508")])]));
        assert!(ok(json!({"kind":"pppoe-mtu","interface":"pppoe-wan","mtu":1500}), &mut f).warnings.iter().any(|w| w.contains("RFC 4638")));
        assert!(err(json!({"kind":"pppoe-mtu","interface":"pppoe-wan","mtu":9000}), &mut f).contains("1280-1500"));
        f.answers.insert("/interface/pppoe-client/print".into(), Ok(vec![row(&[("name", "pppoe-wan"), ("interface", "ether1"), ("max-mtu", "1480"), ("max-mru", "1480")])]));
        assert!(err(json!({"kind":"pppoe-mtu","interface":"pppoe-wan","mtu":1480}), &mut f).contains("already"));
        let add = "chain=forward protocol=tcp tcp-flags=syn out-interface=pppoe-wan action=change-mss new-mss=clamp-to-pmtu passthrough=yes comment=tik:mss:pppoe-wan";
        let m = ok(json!({"kind":"mss-clamp","interface":"pppoe-wan","enabled":true}), &mut f);
        assert_eq!(m.cli(), [format!("/ip/firewall/mangle/add {add}"), format!("/ipv6/firewall/mangle/add {add}")]);
        assert_eq!(m.undo_cli().len(), 2);
        assert!(err(json!({"kind":"mss-clamp","interface":"pppoe-wan","enabled":false}), &mut f).contains("not set up"));
        let rule = row(&[("chain", "forward"), ("protocol", "tcp"), ("tcp-flags", "syn"), ("out-interface", "pppoe-wan"), ("action", "change-mss"), ("new-mss", "clamp-to-pmtu"), ("passthrough", "true"), ("disabled", "false"), ("comment", "tik:mss:pppoe-wan")]);
        f.answers.insert("/ip/firewall/mangle/print".into(), Ok(vec![rule]));
        let off = ok(json!({"kind":"mss-clamp","interface":"pppoe-wan","enabled":false}), &mut f);
        assert_eq!(off.undo_cli(), ["/ip/firewall/mangle/add chain=forward protocol=tcp tcp-flags=syn out-interface=pppoe-wan action=change-mss new-mss=clamp-to-pmtu passthrough=yes disabled=no comment=tik:mss:pppoe-wan"]);
        assert!(err(json!({"kind":"mss-clamp","interface":"pppoe-wan","enabled":true}), &mut f).contains("already"));
    }

    #[test]
    fn isp_dhcp_options() {
        let mut f = Fake::default();
        f.answers.insert("/ip/dhcp-client/print".into(), Ok(vec![row(&[("interface", "ether1"), ("dhcp-options", "clientid_duid,hostname")])]));
        f.answers.insert("/ip/dhcp-client/option/print".into(), Ok(vec![row(&[("name", "clientid_duid"), ("code", "61")]), row(&[("name", "hostname"), ("code", "12")])]));
        let p = ok(json!({"kind":"wan-dhcp-options","interface":"ether1","vendor_class":"ISP-Box 1.0","client_id":"0x01020000000001"}), &mut f);
        assert_eq!(p.cli(), [
            r#"/ip/dhcp-client/set [find interface="ether1"] dhcp-options=clientid_duid,hostname"#,
            r#"/ip/dhcp-client/option/remove [find comment="tik:dhcpc:ether1"]"#,
            r#"/ip/dhcp-client/option/add name=tik-ether1-60 code=60 value="'ISP-Box 1.0'" comment=tik:dhcpc:ether1"#,
            r#"/ip/dhcp-client/option/add name=tik-ether1-61 code=61 value=0x01020000000001 comment=tik:dhcpc:ether1"#,
            r#"/ip/dhcp-client/set [find interface="ether1"] dhcp-options=hostname,tik-ether1-60,tik-ether1-61"#,
        ], "the built-in client ID steps aside for ours");
        assert!(p.warnings.iter().any(|w| w.contains("client ID")));
        assert_eq!(p.undo_cli().last().unwrap(), r#"/ip/dhcp-client/set [find interface="ether1"] dhcp-options=clientid_duid,hostname"#);
        for bad in [json!({"kind":"wan-dhcp-options","interface":"ether1","vendor_class":"a'b"}), json!({"kind":"wan-dhcp-options","interface":"ether1","vendor_class":"$(x)"}), json!({"kind":"wan-dhcp-options","interface":"ether1","client_id":"0x0"}), json!({"kind":"wan-dhcp-options","interface":"ether1","client_id":"x".repeat(65)}), json!({"kind":"wan-dhcp-options","interface":"ether1"})] {
            assert!(compile(&bad, &mut f).unwrap().is_err(), "{bad}");
        }
        assert!(err(json!({"kind":"wan-dhcp-options","interface":"ether9","vendor_class":"x"}), &mut f).contains("no DHCP client"));
        // editing what tikontrol set earlier
        f.answers.insert("/ip/dhcp-client/print".into(), Ok(vec![row(&[("interface", "ether1"), ("dhcp-options", "clientid_duid,hostname,tik-ether1-77")])]));
        f.answers.insert("/ip/dhcp-client/option/print".into(), Ok(vec![row(&[("name", "hostname"), ("code", "12")]), row(&[("name", "tik-ether1-77"), ("code", "77"), ("value", "'iptv'"), ("comment", "tik:dhcpc:ether1")])]));
        assert!(err(json!({"kind":"wan-dhcp-options","interface":"ether1","user_class":"iptv"}), &mut f).contains("already"));
        let e = ok(json!({"kind":"wan-dhcp-options","interface":"ether1","user_class":"tv2"}), &mut f);
        assert_eq!(e.cli().last().unwrap(), r#"/ip/dhcp-client/set [find interface="ether1"] dhcp-options=clientid_duid,hostname,tik-ether1-77"#);
        assert!(e.undo_cli().iter().any(|c| c.contains("value=\"'iptv'\"")), "{:?}", e.undo_cli());
        let gone = ok(json!({"kind":"wan-dhcp-options","interface":"ether1"}), &mut f);
        assert_eq!(gone.cli().last().unwrap(), r#"/ip/dhcp-client/set [find interface="ether1"] dhcp-options=clientid_duid,hostname"#);
        // someone else's option with our name is never replaced
        f.answers.insert("/ip/dhcp-client/option/print".into(), Ok(vec![row(&[("name", "tik-ether1-60"), ("code", "60")])]));
        assert!(err(json!({"kind":"wan-dhcp-options","interface":"ether1","vendor_class":"x"}), &mut f).contains("didn't make"));
    }

    #[test]
    fn igmp_proxy_for_iptv() {
        let mut f = Fake::default();
        f.answers.insert("/ip/firewall/filter/print".into(), Ok(vec![row(&[(".id", "*1"), ("chain", "input")])]));
        let p = ok(json!({"kind":"igmp-proxy","upstream":"ether1","downstream":"bridge"}), &mut f);
        assert_eq!(p.cli()[0], "/routing/igmp-proxy/interface/add interface=ether1 upstream=yes alternative-subnets=0.0.0.0/0 comment=tik:igmp");
        assert!(p.cli()[2].contains("chain=input in-interface=ether1 protocol=igmp action=accept place-before=*1"));
        assert!(p.cli()[3].contains("in-interface=ether1 out-interface=bridge dst-address=224.0.0.0/4 protocol=udp dst-port=\"!1900\""), "{}", p.cli()[3]);
        assert_eq!(p.undo_cli().len(), 3);
        assert!(err(json!({"kind":"igmp-proxy","upstream":"bridge","downstream":"bridge"}), &mut f).contains("differ"));
        let mut g = Fake::default();
        g.answers.insert("/routing/igmp-proxy/interface/print".into(), Ok(vec![row(&[("interface", "vlan7"), ("upstream", "true")])]));
        assert!(err(json!({"kind":"igmp-proxy","upstream":"ether1","downstream":"bridge"}), &mut g).contains("only one"));
        let mut h = Fake::default();
        h.answers.insert("/ip/firewall/filter/print".into(), Ok(vec![row(&[(".id", "*4"), ("comment", "tik:igmp:fwd")])]));
        assert!(err(json!({"kind":"igmp-proxy","upstream":"ether1","downstream":"bridge"}), &mut h).contains("left from"));
        f.answers.insert("/routing/igmp-proxy/interface/print".into(), Ok(vec![row(&[("interface", "ether1"), ("upstream", "true"), ("alternative-subnets", "0.0.0.0/0"), ("comment", "tik:igmp")])]));
        assert!(err(json!({"kind":"igmp-proxy","upstream":"ether1","downstream":"bridge"}), &mut f).contains("already"));
        let rmv = ok(json!({"kind":"remove-igmp-proxy"}), &mut f);
        assert_eq!(rmv.cli().len(), 3);
        assert!(rmv.undo_cli()[0].starts_with("/routing/igmp-proxy/interface/add interface=ether1 upstream=yes"), "the proxy comes back before its rules");
        assert!(err(json!({"kind":"remove-igmp-proxy"}), &mut Fake::default()).contains("only"));
    }

    #[test]
    fn other_kinds_are_left_alone() {
        assert!(compile(&json!({"kind": "block-client", "mac": "AA:BB:CC:DD:EE:FF"}), &mut Fake::default()).is_none());
        assert!(compile(&json!({"kind": "wan-dns", "servers": ["1.1.1.1"], "x": 1}), &mut Fake::default()).unwrap().is_err());
    }

    #[test]
    fn every_kind_is_registered() {
        for k in KINDS {
            let e = compile(&json!({"kind": k}), &mut Fake::default()).unwrap();
            if let Err(e) = e {
                assert!(!e.contains("unknown variant"), "{k}: {e}");
            }
        }
    }

    #[test]
    fn dns_restores_previous_servers() {
        let mut f = Fake::default();
        f.answers.insert("/ip/dns/print".into(), Ok(vec![row(&[("servers", "192.0.2.53"), ("use-doh-server", ""), ("verify-doh-cert", "false")])]));
        let p = ok(json!({"kind": "wan-dns", "servers": ["1.1.1.1", "9.9.9.9"], "doh": "https://cloudflare-dns.com/dns-query"}), &mut f);
        assert_eq!(p.cli(), [r#"/ip/dns/set servers=1.1.1.1,9.9.9.9 use-doh-server=https://cloudflare-dns.com/dns-query verify-doh-cert=yes"#]);
        assert_eq!(p.undo_cli(), [r#"/ip/dns/set servers=192.0.2.53 use-doh-server="" verify-doh-cert=no"#]);
        assert!(compile(&json!({"kind": "wan-dns", "servers": ["x"]}), &mut f).unwrap().is_err());
        assert!(compile(&json!({"kind": "wan-dns", "servers": ["1.1.1.1"], "doh": "http://x"}), &mut f).unwrap().is_err());
    }

    #[test]
    fn pppoe_password_never_reaches_preview_or_revert() {
        let mut f = Fake::default();
        f.answers.insert("/ip/dhcp-client/print".into(), Ok(vec![row(&[("disabled", "false")])]));
        let p = ok(json!({"kind": "wan-type", "interface": "ether1", "type": "pppoe", "user": "u@isp", "password": "hunter2-secret"}), &mut f);
        assert_eq!(p.risk, Risk::High);
        assert!(p.ops.iter().any(|o| o.args.iter().any(|(_, v)| v == "hunter2-secret")), "sent to the router");
        assert!(!p.cli().join(" ").contains("hunter2"));
        let s = revert_script("x", &p).unwrap();
        assert!(!s.contains("hunter2"), "{s}");
        assert!(s.contains(r#"/ip/dhcp-client/set [find interface="ether1"] disabled=no"#), "{s}");
        assert!(p.warnings.iter().any(|w| w.contains("can't be read back")));
    }

    #[test]
    fn static_wan_needs_prefix_and_gateway() {
        let mut f = Fake::default();
        assert!(compile(&json!({"kind": "wan-type", "interface": "ether1", "type": "static", "address": "203.0.113.10", "gateway": "203.0.113.1"}), &mut f).unwrap().is_err());
        let p = ok(json!({"kind": "wan-type", "interface": "ether1", "type": "static", "address": "203.0.113.10/24", "gateway": "203.0.113.1"}), &mut f);
        assert_eq!(p.ops.len(), 2, "no DHCP client to disable");
        assert!(compile(&json!({"kind": "wan-type", "interface": "ether1", "type": "lte"}), &mut f).unwrap().is_err());
    }

    #[test]
    fn failover_is_tagged_and_high_risk() {
        let p = ok(json!({"kind": "wan-failover", "interface": "ether5", "gateway": "192.0.2.1"}), &mut Fake::default());
        assert_eq!(p.risk, Risk::High);
        assert!(p.cli()[1].contains("distance=2 check-gateway=ping comment=tik:failover:ether5"));
        assert_eq!(p.undo.len(), 3);
        assert!(compile(&json!({"kind": "wan-failover", "interface": "ether5", "gateway": "192.0.2.1", "distance": 0}), &mut Fake::default()).unwrap().is_err());
    }

    #[test]
    fn balance_matches_the_primary_distance_and_undoes_like_failover() {
        // answers in call order: the default routes, then "no tik:failover route yet"
        struct Seq(Vec<Vec<crate::ros::conn::Row>>);
        impl Router for Seq {
            fn run(&mut self, _: &Cmd) -> Result<Vec<crate::ros::conn::Row>, String> {
                Ok(if self.0.is_empty() { vec![] } else { self.0.remove(0) })
            }
        }
        let mut f = Fake::default();
        assert!(compile(&json!({"kind": "wan-balance", "interface": "ether5", "gateway": "192.0.2.1"}), &mut f).unwrap().is_err(), "no primary route");
        let mut s = Seq(vec![vec![row(&[("distance", "1"), ("active", "true")]), row(&[("distance", "2"), ("active", "false")])]]);
        let p = compile(&json!({"kind": "wan-balance", "interface": "ether5", "gateway": "192.0.2.1"}), &mut s).unwrap().unwrap();
        assert!(p.cli()[1].contains("gateway=192.0.2.1 distance=1 check-gateway=ping comment=tik:failover:ether5"), "{:?}", p.cli());
        assert!(p.title.starts_with("Load balance"));
        assert_eq!(p.undo_cli()[1], r#"/ip/route/remove [find comment="tik:failover:ether5"]"#);
        for b in [json!({"kind": "wan-balance", "interface": "ether5;/system/reboot", "gateway": "192.0.2.1"}), json!({"kind": "wan-balance", "interface": "ether5", "gateway": "x"})] {
            assert!(compile(&b, &mut f).unwrap().is_err(), "{b}");
        }
    }

    #[test]
    fn smart_queue_adds_cake_once_and_warns_about_fasttrack() {
        let p = ok(json!({"kind": "smart-queue", "interface": "ether1", "down": "450M", "up": "45M"}), &mut Fake::default());
        assert!(p.cli()[0].starts_with("/queue/type/add name=tik-cake kind=cake"));
        assert!(p.cli()[1].contains("max-limit=45M/450M"));
        assert!(p.warnings[0].contains("FastTrack"));
        let mut f = Fake::default();
        f.answers.insert("/queue/simple/print".into(), Ok(vec![row(&[("max-limit", "10M/100M")])]));
        let p = ok(json!({"kind": "smart-queue", "interface": "ether1", "down": "450M", "up": "45M"}), &mut f);
        assert_eq!(p.undo_cli(), [r#"/queue/simple/set [find comment="tik:smartqueue"] max-limit=10M/100M"#]);
    }

    #[test]
    fn ipv6_ddns_and_vlan() {
        let p = ok(json!({"kind": "ipv6-wan", "interface": "ether1", "prefix_len": 56}), &mut Fake::default());
        assert!(p.cli()[0].contains("prefix-hint=::/56"));
        assert!(compile(&json!({"kind": "ipv6-wan", "interface": "ether1", "prefix_len": 40}), &mut Fake::default()).unwrap().is_err());
        let mut f = Fake::default();
        f.answers.insert("/ip/cloud/print".into(), Ok(vec![row(&[("ddns-enabled", "auto")])]));
        assert_eq!(ok(json!({"kind": "ddns", "enabled": true}), &mut f).undo_cli(), ["/ip/cloud/set ddns-enabled=auto"]);
        let p = ok(json!({"kind": "wan-vlan", "interface": "ether1", "vlan_id": 7}), &mut Fake::default());
        assert_eq!(p.risk, Risk::High);
        assert!(p.cli()[0].contains("name=wan-vlan7 interface=ether1 vlan-id=7"));
        assert!(compile(&json!({"kind": "wan-vlan", "interface": "ether1", "vlan_id": 0}), &mut Fake::default()).unwrap().is_err());
    }

    #[test]
    fn helpers_validate() {
        assert!(duration("1d").is_ok() && duration("30m").is_ok());
        assert!(duration("0d").is_err() && duration("1y").is_err() && duration("d").is_err() && duration("").is_err());
        assert!(slug("IoT_2").is_ok() && slug("a b").is_err() && slug("").is_err());
    }
}
