//! Pure detectors for the Alarm Manager (alerts.rs) over a read-only router snapshot. No I/O here:
//! each function reads snapshot keys that queries.rs already polls with explicit proplists.
//!
//! Everything a detector returns may contain values from other devices (MACs, peer names), so the
//! caller cleans text before storing it.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

/// A WireGuard peer counts as connected while its last handshake is this recent. WireGuard
/// re-handshakes every 2 minutes while there is traffic.
pub const WG_FRESH_SECS: u64 = 180;
/// ... and disconnected only once its last handshake is this old.
pub const WG_STALE_SECS: u64 = 600;

/// `poe-out-status` values that mean something is wrong with the port or the powered device.
const POE_FAULTS: &[&str] = &["short-circuit", "overload", "voltage-too-low", "voltage-too-high", "current-too-high", "controller-error"];

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

fn truthy(v: &Value) -> bool {
    v.as_bool().unwrap_or_else(|| matches!(v.as_str(), Some("true" | "yes")))
}

/// A list field: an array, or the comma-separated string RouterOS gives when it wasn't split.
fn list(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a.iter().filter_map(|x| x.as_str()).map(str::to_string).collect(),
        Value::String(x) => x.split(',').map(str::trim).filter(|x| !x.is_empty()).map(str::to_string).collect(),
        _ => vec![],
    }
}

fn mac(v: &Value) -> Option<String> {
    let m = s(v).trim().to_ascii_uppercase();
    let ok = m.len() == 17 && m.split(':').count() == 6 && m.split(':').all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()));
    ok.then_some(m)
}

/// RouterOS durations: `1w2d3h4m5s`, `45s`, `00:01:30`, `1d00:00:05`.
pub fn secs(v: &str) -> Option<u64> {
    let v = v.trim();
    if v.is_empty() {
        return None;
    }
    let (days, clock) = match v.rfind(|c: char| c.is_ascii_alphabetic()) {
        Some(i) if v.contains(':') => (&v[..=i], &v[i + 1..]),
        _ if v.contains(':') => ("", v),
        _ => (v, ""),
    };
    let mut total = 0u64;
    let mut n = String::new();
    for c in days.chars() {
        if c.is_ascii_digit() {
            n.push(c);
            continue;
        }
        let k: u64 = n.parse().ok()?;
        n.clear();
        total += k * match c {
            'w' => 604_800,
            'd' => 86_400,
            'h' => 3600,
            'm' => 60,
            's' => 1,
            _ => return None,
        };
    }
    if !n.is_empty() {
        return None;
    }
    if !clock.is_empty() {
        let p: Vec<u64> = clock.split(':').map(|x| x.split('.').next().unwrap_or("").parse().ok()).collect::<Option<_>>()?;
        if p.len() != 3 {
            return None;
        }
        total += p[0] * 3600 + p[1] * 60 + p[2];
    }
    Some(total)
}

/// Rogue DHCP servers per interface: the unknown servers an enabled `/ip/dhcp-server/alert` reports
/// (MACs, sorted). RouterOS keeps them listed until the alert is reset on the router. None when the
/// router gave no alert table (not polled, or the query failed).
pub fn rogue_dhcp(snap: &Value) -> Option<BTreeMap<String, Vec<String>>> {
    let rows = snap["dhcpAlerts"].as_array()?;
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for r in rows.iter().filter(|r| !truthy(&r["disabled"])) {
        let valid: BTreeSet<String> = list(&r["valid-server"]).iter().map(|m| m.to_ascii_uppercase()).collect();
        for m in list(&r["unknown-server"]).iter().filter_map(|m| mac(&Value::String(m.clone()))) {
            if !valid.contains(&m) {
                out.entry(s(&r["interface"]).to_string()).or_default().insert(m);
            }
        }
    }
    Some(out.into_iter().map(|(k, v)| (k, v.into_iter().collect())).collect())
}

/// Interfaces with a DHCP alert, and those with a DHCP server but no alert (so rogue servers there go unseen).
pub fn dhcp_alert_gaps(snap: &Value) -> Vec<String> {
    let alerted: BTreeSet<&str> = snap["dhcpAlerts"].as_array().into_iter().flatten().filter(|r| !truthy(&r["disabled"])).map(|r| s(&r["interface"])).collect();
    snap["dhcpServers"].as_array().into_iter().flatten().filter(|r| !truthy(&r["disabled"])).map(|r| s(&r["interface"])).filter(|i| !i.is_empty() && !alerted.contains(i)).map(str::to_string).collect::<BTreeSet<_>>().into_iter().collect()
}

/// One pool range: `a-b`, a single address, or a CIDR.
fn range(r: &str) -> Option<(u32, u32)> {
    let r = r.trim();
    if let Some((a, b)) = r.split_once('-') {
        let (a, b) = (u32::from(a.trim().parse::<Ipv4Addr>().ok()?), u32::from(b.trim().parse::<Ipv4Addr>().ok()?));
        return (a <= b).then_some((a, b));
    }
    if let Some((a, p)) = r.split_once('/') {
        let (a, p) = (u32::from(a.parse::<Ipv4Addr>().ok()?), p.parse::<u32>().ok().filter(|p| *p <= 32)?);
        let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
        return Some((a & mask, (a & mask) | !mask));
    }
    let a = u32::from(r.parse::<Ipv4Addr>().ok()?);
    Some((a, a))
}

/// Pool ranges per interface, for the enabled DHCP servers.
fn dhcp_ranges(snap: &Value) -> BTreeMap<String, Vec<(u32, u32)>> {
    let pools: BTreeMap<&str, Vec<(u32, u32)>> = snap["pools"].as_array().into_iter().flatten().map(|p| (s(&p["name"]), list(&p["ranges"]).iter().filter_map(|r| range(r)).collect())).collect();
    let mut out: BTreeMap<String, Vec<(u32, u32)>> = BTreeMap::new();
    for d in snap["dhcpServers"].as_array().into_iter().flatten().filter(|d| !truthy(&d["disabled"])) {
        out.entry(s(&d["interface"]).to_string()).or_default().extend(pools.get(s(&d["address-pool"])).into_iter().flatten());
    }
    out
}

/// An ARP entry that shows the device is there now. `stale` entries linger after a device left or its
/// lease moved on, so they would raise false conflicts; a static (non-dynamic) entry always counts.
fn fresh_arp(a: &Value) -> bool {
    !truthy(&a["disabled"]) && (matches!(s(&a["status"]), "reachable" | "delay" | "probe" | "permanent") || a["dynamic"] == Value::Bool(false) || s(&a["dynamic"]) == "false")
}

type Seen = BTreeMap<(String, Ipv4Addr), BTreeSet<String>>;

/// IP conflicts per interface, as descriptions. Per (interface, address):
/// - two or more MACs within one source (current ARP entries, or bound DHCP leases): a conflict;
/// - ARP shows one MAC and the lease another: a *possible* conflict, since a Wi-Fi repeater doing
///   MAC-NAT answers ARP with its own MAC for the devices behind it;
/// - a device on an address inside that interface's DHCP pool with no lease for it (a fixed address
///   set on the device, or a static ARP entry), which the DHCP server can hand to someone else. Only
///   checked when ARP, leases, pools and DHCP servers were all read, so a failed query can't fake it.
///
/// None when neither ARP nor leases were read.
pub fn ip_conflicts(snap: &Value) -> Option<BTreeMap<String, Vec<String>>> {
    let (arp, leases) = (snap["arp"].as_array(), snap["leases"].as_array());
    if arp.is_none() && leases.is_none() {
        return None;
    }
    // a lease names its DHCP server; its interface is where the device is
    let srv_if: BTreeMap<&str, &str> = snap["dhcpServers"].as_array().into_iter().flatten().map(|d| (s(&d["name"]), s(&d["interface"]))).collect();
    let only = (srv_if.len() == 1).then(|| srv_if.values().next().copied()).flatten();
    let lease_if = |l: &Value| srv_if.get(s(&l["server"])).copied().or(only).unwrap_or("").to_string();
    let add = |m: &mut Seen, ifn: String, ip: &Value, mc: &Value| {
        if let (Ok(ip), Some(mc)) = (s(ip).parse::<Ipv4Addr>(), mac(mc)) {
            m.entry((ifn, ip)).or_default().insert(mc);
        }
    };
    let (mut by_arp, mut by_lease) = (Seen::new(), Seen::new());
    let live_arp: Vec<&Value> = arp.into_iter().flatten().filter(|a| fresh_arp(a)).collect();
    for a in &live_arp {
        add(&mut by_arp, s(&a["interface"]).to_string(), &a["address"], &a["mac-address"]);
    }
    for l in leases.into_iter().flatten().filter(|l| s(&l["status"]) == "bound") {
        add(&mut by_lease, lease_if(l), &l["address"], &l["mac-address"]);
    }
    let mut out: BTreeMap<String, BTreeMap<Ipv4Addr, String>> = BTreeMap::new();
    let join = |m: &BTreeSet<String>| m.iter().cloned().collect::<Vec<_>>().join(", ");
    for ((ifn, ip), macs) in by_arp.iter().chain(by_lease.iter()) {
        if macs.len() > 1 {
            out.entry(ifn.clone()).or_default().insert(*ip, format!("{ip} is used by {} devices ({})", macs.len(), join(macs)));
        }
    }
    for (k @ (ifn, ip), am) in &by_arp {
        let Some(lm) = by_lease.get(k) else { continue };
        if am.is_disjoint(lm) && !out.get(ifn).is_some_and(|o| o.contains_key(ip)) {
            out.entry(ifn.clone()).or_default().insert(*ip, format!("{ip}: ARP shows {} but the lease is for {} (possible conflict, or a repeater that rewrites MACs)", join(am), join(lm)));
        }
    }
    if arp.is_some() && leases.is_some() && snap["pools"].is_array() && snap["dhcpServers"].is_array() {
        let leased: BTreeSet<Ipv4Addr> = leases.into_iter().flatten().filter_map(|l| s(&l["address"]).parse().ok()).collect();
        let pools = dhcp_ranges(snap);
        for a in live_arp {
            let ifn = s(&a["interface"]);
            let (Ok(ip), Some(m)) = (s(&a["address"]).parse::<Ipv4Addr>(), mac(&a["mac-address"])) else { continue };
            let n = u32::from(ip);
            if leased.contains(&ip) || out.get(ifn).is_some_and(|o| o.contains_key(&ip)) || !pools.get(ifn).is_some_and(|r| r.iter().any(|(lo, hi)| (*lo..=*hi).contains(&n))) {
                continue;
            }
            let what = if a["dynamic"] == Value::Bool(false) || s(&a["dynamic"]) == "false" { "has a static ARP entry" } else { "uses a fixed address" };
            out.entry(ifn.to_string()).or_default().insert(ip, format!("{m} {what} {ip} inside the DHCP pool; the DHCP server can hand it to another device"));
        }
    }
    Some(out.into_iter().map(|(k, v)| (k, v.into_values().collect())).collect())
}

/// Ethernet ports that loop protection turned off because it saw its own frames come back.
/// None when the ports were not read or this RouterOS has no loop protection.
pub fn loops(snap: &Value) -> Option<Vec<String>> {
    let rows = snap["ethernet"].as_array()?;
    if !rows.iter().any(|r| r.get("loop-protect-status").is_some()) {
        return None;
    }
    Some(rows.iter().filter(|r| matches!(s(&r["loop-protect-status"]), "disable" | "disabled" | "loop-detected")).map(|r| s(&r["name"]).to_string()).collect())
}

/// STP port roles as read this poll, `"<bridge>/<port>"` -> role (`root-port`, `designated-port`, `alternate-port`,
/// `backup-port`, `disabled-port`). None when the router reported no roles (older RouterOS, no bridge, query failed).
pub fn stp_roles(snap: &Value) -> Option<BTreeMap<String, String>> {
    let rows = snap["stp"].as_array()?;
    if !rows.iter().any(|r| r.get("role").is_some()) {
        return None;
    }
    Some(rows.iter().filter(|r| !s(&r["interface"]).is_empty()).map(|r| (format!("{}/{}", s(&r["bridge"]), s(&r["interface"])), s(&r["role"]).to_string())).take(512).collect())
}

/// Bridges whose STP topology changed between two readings: a port that is in both readings took another role
/// (root port moved, an alternate path took over). A link going down or coming up alone is not counted
/// (its role goes to or from `disabled`), nor are ports added or removed: that is configuration, not the topology.
pub fn stp_changes(before: &BTreeMap<String, String>, now: &BTreeMap<String, String>) -> BTreeSet<String> {
    let off = |r: &str| r.is_empty() || r.starts_with("disabled");
    now.iter()
        .filter(|(k, r)| before.get(*k).is_some_and(|b| b != *r && !off(b) && !off(r)))
        .map(|(k, _)| k.rsplit_once('/').map_or(k.as_str(), |(b, _)| b).to_string())
        .collect()
}

/// PoE ports reporting a fault: (port, status). None when there is no PoE monitor data.
pub fn poe_faults(snap: &Value) -> Option<Vec<(String, String)>> {
    let rows = snap["poeMon"].as_array()?;
    Some(rows.iter().filter(|r| POE_FAULTS.contains(&s(&r["poe-out-status"]))).map(|r| (s(&r["name"]).to_string(), s(&r["poe-out-status"]).to_string())).collect())
}

/// VPN sessions as read this tick, per source; a source that wasn't read is None, so it is never
/// compared against an empty set.
#[derive(Debug, Default, PartialEq)]
pub struct VpnRead {
    /// PPP (L2TP, SSTP, OpenVPN, PPTP, PPPoE server) from `/ppp/active`: key -> label
    pub ppp: Option<BTreeMap<String, String>>,
    /// WireGuard peers: (key, label, seconds since the last handshake, if any)
    pub wg: Option<Vec<(String, String, Option<u64>)>>,
}

pub fn vpn_read(snap: &Value) -> VpnRead {
    let ppp = snap["pppActive"].as_array().map(|a| {
        a.iter()
            .filter(|p| !s(&p["name"]).is_empty())
            .map(|p| {
                let (name, svc) = (s(&p["name"]), s(&p["service"]));
                (format!("ppp:{svc}:{name}"), if svc.is_empty() { name.to_string() } else { format!("{name} ({svc})") })
            })
            .collect()
    });
    let wg = snap["wgPeers"].as_array().map(|a| {
        a.iter()
            .filter(|p| !truthy(&p["disabled"]))
            .map(|p| {
                let id = [&p["public-key"], &p["name"], &p[".id"]].into_iter().map(s).find(|x| !x.is_empty()).unwrap_or("");
                let shown = [&p["name"], &p["comment"]].into_iter().map(s).find(|x| !x.is_empty()).unwrap_or("peer");
                (format!("wg:{}:{id}", s(&p["interface"])), format!("{shown} (WireGuard {})", s(&p["interface"])), secs(s(&p["last-handshake"])))
            })
            .collect()
    });
    VpnRead { ppp, wg }
}

/// Connected WireGuard peers: a handshake within WG_FRESH_SECS connects a peer; a connected peer
/// stays connected until its handshake is WG_STALE_SECS old (idle peers don't re-handshake, so a
/// short gap is not a disconnect).
pub fn wg_connected(before: Option<&BTreeMap<String, String>>, peers: &[(String, String, Option<u64>)]) -> BTreeMap<String, String> {
    peers
        .iter()
        .filter(|(k, _, age)| age.is_some_and(|a| a <= WG_FRESH_SECS || (a <= WG_STALE_SECS && before.is_some_and(|b| b.contains_key(k)))))
        .map(|(k, l, _)| (k.clone(), l.clone()))
        .collect()
}

/// What changed between two VPN session sets: (connected, disconnected), as labels.
pub fn vpn_changes(before: &BTreeMap<String, String>, now: &BTreeMap<String, String>) -> (Vec<String>, Vec<String>) {
    let up = now.iter().filter(|(k, _)| !before.contains_key(*k)).map(|(_, v)| v.clone()).collect();
    let down = before.iter().filter(|(k, _)| !now.contains_key(*k)).map(|(_, v)| v.clone()).collect();
    (up, down)
}

/// A RouterOS / RouterBOOT version for ordering: `7.20`, `7.20.1`, `7.21rc2`, `7.21beta3`.
/// beta < rc < release. None for anything else, which never raises an alert.
pub fn version(v: &str) -> Option<(u64, u64, u64, u8, u64)> {
    let v = v.trim();
    let cut = v.find(|c: char| c.is_ascii_alphabetic()).unwrap_or(v.len());
    let (num, tag) = v.split_at(cut);
    let parts: Vec<u64> = num.split('.').map(|p| p.parse().ok()).collect::<Option<_>>()?;
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    let (stage, rest) = if tag.is_empty() {
        (2, "0")
    } else if let Some(r) = tag.strip_prefix("rc") {
        (1, r)
    } else {
        (0, tag.strip_prefix("beta")?)
    };
    let n = if rest.is_empty() { 0 } else { rest.parse().ok()? };
    Some((parts[0], parts.get(1).copied().unwrap_or(0), parts.get(2).copied().unwrap_or(0), stage, n))
}

/// `latest` is newer than `installed`. Unknown formats and downgrades are not updates.
fn newer(installed: &str, latest: &str) -> bool {
    matches!((version(installed), version(latest)), (Some(a), Some(b)) if b > a)
}

/// Updates waiting: (key, text). RouterOS from `/system/package/update` (only what the router
/// already knows: tikontrol never starts a check-for-updates, which would call MikroTik), and the
/// RouterBOOT firmware that the installed RouterOS carries but the board doesn't run yet.
pub fn updates(snap: &Value) -> Vec<(String, String)> {
    let mut out = vec![];
    let u = &snap["update"];
    let (inst, latest) = (s(&u["installed-version"]), s(&u["latest-version"]));
    if newer(inst, latest) {
        out.push((latest.to_string(), format!("RouterOS {latest} is available (installed {inst})")));
    }
    let rb = &snap["routerboard"];
    let (cur, up) = (s(&rb["current-firmware"]), s(&rb["upgrade-firmware"]));
    if newer(cur, up) {
        out.push((format!("firmware:{up}"), format!("RouterBOOT firmware {up} is ready to install (running {cur}; upgrade and reboot to apply)")));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn stp_role_changes_but_not_link_flaps() {
        assert_eq!(stp_roles(&json!({ "stp": [{ "interface": "ether1", "bridge": "bridge" }] })), None, "no roles reported: not evaluated");
        let a = stp_roles(&json!({ "stp": [
            { "interface": "ether1", "bridge": "bridge", "role": "root-port" },
            { "interface": "ether2", "bridge": "bridge", "role": "alternate-port" },
            { "interface": "ether3", "bridge": "bridge", "role": "designated-port" },
            { "interface": "ether5", "bridge": "lab", "role": "designated-port" }
        ] }))
        .unwrap();
        let mut b = a.clone();
        b.insert("bridge/ether3".into(), "disabled-port".into());
        b.insert("bridge/ether4".into(), "designated-port".into());
        assert!(stp_changes(&a, &b).is_empty(), "a link down or a new port is no topology change");
        b.insert("bridge/ether1".into(), "alternate-port".into());
        b.insert("bridge/ether2".into(), "root-port".into());
        assert_eq!(stp_changes(&a, &b), BTreeSet::from(["bridge".to_string()]));
    }

    #[test]
    fn durations() {
        assert_eq!(secs("45s"), Some(45));
        assert_eq!(secs("1m5s"), Some(65));
        assert_eq!(secs("1w2d3h"), Some(604_800 + 2 * 86_400 + 3 * 3600));
        assert_eq!(secs("00:01:30"), Some(90));
        assert_eq!(secs("1d00:00:05"), Some(86_405));
        for bad in ["", "abc", "5", "1x", "1:2"] {
            assert_eq!(secs(bad), None, "{bad}");
        }
    }

    #[test]
    fn rogue_dhcp_lists_unknown_servers_per_interface() {
        assert_eq!(rogue_dhcp(&json!({})), None);
        let s = json!({ "dhcpAlerts": [
            { "interface": "bridge", "valid-server": ["02:00:00:00:00:01"], "unknown-server": ["02:00:00:00:00:99", "02:00:00:00:00:01", "02:00:00:00:00:98"], "disabled": false },
            { "interface": "vlan30", "valid-server": "02:00:00:00:00:02", "unknown-server": "02:00:00:00:00:aa", "disabled": false },
            { "interface": "vlan40", "unknown-server": ["02:00:00:00:00:bb"], "disabled": true },
            { "interface": "vlan50", "unknown-server": ["not a mac; /system/reboot"] },
        ]});
        let r = rogue_dhcp(&s).unwrap();
        assert_eq!(r.keys().collect::<Vec<_>>(), ["bridge", "vlan30"]);
        assert_eq!(r["bridge"], ["02:00:00:00:00:98", "02:00:00:00:00:99"]);
        assert_eq!(r["vlan30"], ["02:00:00:00:00:AA"]);
        let s = json!({ "dhcpServers": [{ "interface": "bridge" }, { "interface": "vlan30" }, { "interface": "vlan9", "disabled": true }], "dhcpAlerts": [{ "interface": "bridge" }] });
        assert_eq!(dhcp_alert_gaps(&s), ["vlan30"]);
    }

    fn net() -> Value {
        json!({
            "pools": [{ "name": "lan", "ranges": ["192.0.2.100-192.0.2.200"] }, { "name": "iot", "ranges": ["198.51.100.0/24"] }],
            "dhcpServers": [{ "name": "lan", "address-pool": "lan", "interface": "bridge" }, { "name": "iot", "address-pool": "iot", "interface": "vlan20", "disabled": true }],
            "arp": [
                { "address": "192.0.2.150", "mac-address": "02:00:00:00:00:01", "interface": "bridge", "status": "reachable", "dynamic": true },
                { "address": "192.0.2.120", "mac-address": "02:00:00:00:00:03", "interface": "bridge", "status": "delay", "dynamic": true },
                { "address": "192.0.2.121", "mac-address": "02:00:00:00:00:0A", "interface": "bridge", "status": "stale", "dynamic": true },
                { "address": "192.0.2.130", "mac-address": "02:00:00:00:00:04", "interface": "bridge", "status": "permanent", "dynamic": false },
                { "address": "192.0.2.140", "mac-address": "02:00:00:00:00:05", "interface": "bridge", "status": "failed", "dynamic": true },
                { "address": "192.0.2.10", "mac-address": "02:00:00:00:00:06", "interface": "bridge", "status": "reachable", "dynamic": true },
                { "address": "198.51.100.7", "mac-address": "02:00:00:00:00:07", "interface": "vlan20", "status": "reachable", "dynamic": true },
                { "address": "192.0.2.111", "mac-address": "02:00:00:00:00:08", "interface": "bridge", "status": "reachable", "dynamic": true },
                { "address": "192.0.2.111", "mac-address": "02:00:00:00:00:0B", "interface": "vlan20", "status": "reachable", "dynamic": true },
            ],
            "leases": [
                { "address": "192.0.2.150", "mac-address": "02:00:00:00:00:02", "status": "bound", "server": "lan" },
                { "address": "192.0.2.111", "mac-address": "02:00:00:00:00:08", "status": "bound", "server": "lan" },
                { "address": "192.0.2.160", "mac-address": "02:00:00:00:00:09", "status": "waiting", "server": "lan" },
                { "address": "192.0.2.170", "mac-address": "02:00:00:00:00:0C", "status": "bound", "server": "lan" },
                { "address": "192.0.2.170", "mac-address": "02:00:00:00:00:0D", "status": "bound", "server": "lan" },
            ],
        })
    }

    #[test]
    fn ip_conflicts_per_interface_and_source() {
        assert_eq!(ip_conflicts(&json!({})), None);
        let c = ip_conflicts(&net()).unwrap();
        assert_eq!(c.keys().collect::<Vec<_>>(), ["bridge"], "the same address on another interface is no conflict: {c:?}");
        let b = &c["bridge"];
        assert_eq!(b.len(), 4, "{b:?}");
        assert!(b[0].starts_with("02:00:00:00:00:03 uses a fixed address 192.0.2.120"));
        assert!(b[1].contains("static ARP entry 192.0.2.130"));
        assert!(b[2].starts_with("192.0.2.150: ARP shows 02:00:00:00:00:01 but the lease is for 02:00:00:00:00:02 (possible conflict"));
        assert!(b[3].starts_with("192.0.2.170 is used by 2 devices (02:00:00:00:00:0C, 02:00:00:00:00:0D)"));
        // a failed pools query: no fixed-address guesses, the rest still works
        let mut no_pools = net();
        no_pools.as_object_mut().unwrap().remove("pools");
        assert_eq!(ip_conflicts(&no_pools).unwrap()["bridge"].len(), 2);
        // a disabled DHCP server's pool doesn't count either
        let mut off = net();
        off["dhcpServers"][0]["disabled"] = json!(true);
        assert_eq!(ip_conflicts(&off).unwrap()["bridge"].len(), 2);
    }

    #[test]
    fn versions_and_updates() {
        assert!(version("7.20") < version("7.20.1"));
        assert!(version("7.21beta3") < version("7.21rc1") && version("7.21rc1") < version("7.21"));
        assert!(version("7.9") < version("7.10"), "numeric, not text");
        assert_eq!(version("7.x"), None);
        assert!(updates(&json!({ "update": { "installed-version": "7.20", "latest-version": "7.20" } })).is_empty());
        assert!(updates(&json!({ "update": { "installed-version": "7.21", "latest-version": "7.20.3" } })).is_empty(), "never a lower version");
        assert!(updates(&json!({ "update": { "installed-version": "7.20", "latest-version": "garbage" } })).is_empty());
        let u = updates(&json!({ "update": { "installed-version": "7.9", "latest-version": "7.10" }, "routerboard": { "current-firmware": "7.19", "upgrade-firmware": "7.20" } }));
        assert_eq!(u.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(), ["7.10", "firmware:7.20"]);
        assert!(updates(&json!({ "update": { "installed-version": "7.20" } })).is_empty(), "no latest version known: nothing");
    }

    #[test]
    fn loops_and_poe() {
        assert_eq!(loops(&json!({ "ethernet": [{ "name": "ether1" }] })), None, "no loop protection on this RouterOS");
        let e = json!({ "ethernet": [{ "name": "ether1", "loop-protect-status": "on" }, { "name": "ether2", "loop-protect-status": "disable" }, { "name": "ether3", "loop-protect-status": "off" }] });
        assert_eq!(loops(&e).unwrap(), ["ether2"]);
        assert_eq!(poe_faults(&json!({})), None);
        let p = json!({ "poeMon": [{ "name": "ether2", "poe-out-status": "powered-on" }, { "name": "ether3", "poe-out-status": "short-circuit" }, { "name": "ether4", "poe-out-status": "overload" }, { "name": "ether5", "poe-out-status": "waiting-for-load" }] });
        assert_eq!(poe_faults(&p).unwrap(), [("ether3".into(), "short-circuit".into()), ("ether4".into(), "overload".into())]);
    }

    #[test]
    fn vpn_reads_and_wireguard_hysteresis() {
        assert_eq!(vpn_read(&json!({})), VpnRead::default());
        let s = json!({
            "pppActive": [{ "name": "alice", "service": "l2tp", "caller-id": "203.0.113.25" }],
            "wgPeers": [
                { "interface": "wg0", "name": "phone", "public-key": "AAAA", "last-handshake": "1m10s" },
                { "interface": "wg0", "name": "laptop", "public-key": "BBBB", "last-handshake": "5m" },
                { "interface": "wg0", "name": "tablet", "public-key": "EEEE", "last-handshake": "11m" },
                { "interface": "wg0", "name": "never", "public-key": "CCCC" },
                { "interface": "wg0", "name": "off", "public-key": "DDDD", "last-handshake": "5s", "disabled": true },
            ],
        });
        let r = vpn_read(&s);
        assert_eq!(r.ppp.as_ref().unwrap().keys().collect::<Vec<_>>(), ["ppp:l2tp:alice"]);
        assert!(!r.ppp.as_ref().unwrap().values().any(|v| v.contains("203.0.113.25")), "caller addresses stay out of alert texts");
        assert_eq!(r.wg.as_ref().unwrap().len(), 4);
        let peers = r.wg.unwrap();
        // fresh: only the 1-minute handshake connects
        assert_eq!(wg_connected(None, &peers).keys().collect::<Vec<_>>(), ["wg:wg0:AAAA"]);
        // already connected: 5 minutes idle is still connected, 11 minutes is gone
        let before: BTreeMap<String, String> = ["wg:wg0:BBBB", "wg:wg0:EEEE"].iter().map(|k| (k.to_string(), String::new())).collect();
        assert_eq!(wg_connected(Some(&before), &peers).keys().collect::<Vec<_>>(), ["wg:wg0:AAAA", "wg:wg0:BBBB"]);
        let (up, down) = vpn_changes(&[("a".to_string(), "A".to_string())].into(), &[("b".to_string(), "B".to_string())].into());
        assert_eq!((up, down), (vec!["B".to_string()], vec!["A".to_string()]));
    }
}
