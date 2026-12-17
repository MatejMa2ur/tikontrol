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

/// Rogue DHCP servers: (interface, MAC) for every unknown server an enabled `/ip/dhcp-server/alert`
/// reports. None when the router gave no alert table (not polled, or the query failed).
pub fn rogue_dhcp(snap: &Value) -> Option<Vec<(String, String)>> {
    let rows = snap["dhcpAlerts"].as_array()?;
    let mut out = BTreeSet::new();
    for r in rows.iter().filter(|r| !truthy(&r["disabled"])) {
        let valid: BTreeSet<String> = list(&r["valid-server"]).iter().map(|m| m.to_ascii_uppercase()).collect();
        for m in list(&r["unknown-server"]).iter().filter_map(|m| mac(&Value::String(m.clone()))) {
            if !valid.contains(&m) {
                out.insert((s(&r["interface"]).to_string(), m));
            }
        }
    }
    Some(out.into_iter().collect())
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

/// Ranges of the pools an enabled DHCP server hands out from.
fn dhcp_ranges(snap: &Value) -> Vec<(u32, u32)> {
    let used: BTreeSet<&str> = snap["dhcpServers"].as_array().into_iter().flatten().filter(|d| !truthy(&d["disabled"])).map(|d| s(&d["address-pool"])).collect();
    snap["pools"].as_array().into_iter().flatten().filter(|p| used.contains(s(&p["name"]))).flat_map(|p| list(&p["ranges"])).filter_map(|r| range(&r)).collect()
}

/// An ARP entry that shows the device is there now. `stale` entries linger after a device left or its
/// lease moved on, so they would raise false conflicts; a static (non-dynamic) entry always counts.
fn fresh_arp(a: &Value) -> bool {
    !truthy(&a["disabled"]) && (matches!(s(&a["status"]), "reachable" | "delay" | "probe" | "permanent") || a["dynamic"] == Value::Bool(false) || s(&a["dynamic"]) == "false")
}

/// IP conflicts: (address, description). Two kinds:
/// - one address seen with two or more MACs across ARP and bound DHCP leases;
/// - a device on an address inside a DHCP pool without any lease for it (a fixed address set on
///   the device, or a static ARP entry), which the DHCP server can hand to someone else.
///
/// None when neither ARP nor leases were read.
pub fn ip_conflicts(snap: &Value) -> Option<Vec<(String, String)>> {
    let (arp, leases) = (snap["arp"].as_array(), snap["leases"].as_array());
    if arp.is_none() && leases.is_none() {
        return None;
    }
    let mut seen: BTreeMap<Ipv4Addr, BTreeSet<String>> = BTreeMap::new();
    let mut add = |ip: &Value, m: &Value| {
        if let (Ok(ip), Some(m)) = (s(ip).parse::<Ipv4Addr>(), mac(m)) {
            seen.entry(ip).or_default().insert(m);
        }
    };
    let live_arp: Vec<&Value> = arp.into_iter().flatten().filter(|a| fresh_arp(a)).collect();
    for a in &live_arp {
        add(&a["address"], &a["mac-address"]);
    }
    for l in leases.into_iter().flatten().filter(|l| s(&l["status"]) == "bound") {
        add(&l["address"], &l["mac-address"]);
    }
    let mut out: BTreeMap<Ipv4Addr, String> = BTreeMap::new();
    for (ip, macs) in &seen {
        if macs.len() > 1 {
            out.insert(*ip, format!("{ip} is used by {} devices ({})", macs.len(), macs.iter().cloned().collect::<Vec<_>>().join(", ")));
        }
    }
    let leased: BTreeSet<Ipv4Addr> = leases.into_iter().flatten().filter_map(|l| s(&l["address"]).parse().ok()).collect();
    let pools = dhcp_ranges(snap);
    for a in live_arp {
        let (Ok(ip), Some(m)) = (s(&a["address"]).parse::<Ipv4Addr>(), mac(&a["mac-address"])) else { continue };
        let n = u32::from(ip);
        if out.contains_key(&ip) || leased.contains(&ip) || !pools.iter().any(|(lo, hi)| (*lo..=*hi).contains(&n)) {
            continue;
        }
        let what = if a["dynamic"] == Value::Bool(false) || s(&a["dynamic"]) == "false" { "has a static ARP entry" } else { "uses a fixed address" };
        out.insert(ip, format!("{m} {what} {ip} inside the DHCP pool; the DHCP server can hand it to another device"));
    }
    Some(out.into_iter().map(|(ip, t)| (ip.to_string(), t)).collect())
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

/// PoE ports reporting a fault: (port, status). None when there is no PoE monitor data.
pub fn poe_faults(snap: &Value) -> Option<Vec<(String, String)>> {
    let rows = snap["poeMon"].as_array()?;
    Some(rows.iter().filter(|r| POE_FAULTS.contains(&s(&r["poe-out-status"]))).map(|r| (s(&r["name"]).to_string(), s(&r["poe-out-status"]).to_string())).collect())
}

/// Connected VPN sessions: key -> label. PPP (L2TP, SSTP, OpenVPN, PPTP, PPPoE server) from
/// `/ppp/active`, WireGuard peers with a recent handshake. None when neither was read.
pub fn vpn_sessions(snap: &Value) -> Option<BTreeMap<String, String>> {
    let (ppp, wg) = (snap["pppActive"].as_array(), snap["wgPeers"].as_array());
    if ppp.is_none() && wg.is_none() {
        return None;
    }
    let mut out = BTreeMap::new();
    for p in ppp.into_iter().flatten() {
        let name = s(&p["name"]);
        if name.is_empty() {
            continue;
        }
        let svc = s(&p["service"]);
        let label = if svc.is_empty() { name.to_string() } else { format!("{name} ({svc})") };
        out.insert(format!("ppp:{svc}:{name}"), label);
    }
    for p in wg.into_iter().flatten().filter(|p| !truthy(&p["disabled"])) {
        let Some(age) = secs(s(&p["last-handshake"])) else { continue };
        if age > WG_FRESH_SECS {
            continue;
        }
        let id = [&p["public-key"], &p["name"], &p[".id"]].into_iter().map(s).find(|x| !x.is_empty()).unwrap_or("");
        let shown = [&p["name"], &p["comment"]].into_iter().map(s).find(|x| !x.is_empty()).unwrap_or("peer");
        out.insert(format!("wg:{}:{id}", s(&p["interface"])), format!("{shown} (WireGuard {})", s(&p["interface"])));
    }
    Some(out)
}

/// What changed between two VPN session sets: (connected, disconnected), as labels.
pub fn vpn_changes(before: &BTreeMap<String, String>, now: &BTreeMap<String, String>) -> (Vec<String>, Vec<String>) {
    let up = now.iter().filter(|(k, _)| !before.contains_key(*k)).map(|(_, v)| v.clone()).collect();
    let down = before.iter().filter(|(k, _)| !now.contains_key(*k)).map(|(_, v)| v.clone()).collect();
    (up, down)
}

/// Updates waiting: (key, text). RouterOS from `/system/package/update` (only what the router
/// already knows: tikontrol never starts a check-for-updates, which would call MikroTik), and the
/// RouterBOOT firmware that the installed RouterOS carries but the board doesn't run yet.
pub fn updates(snap: &Value) -> Vec<(String, String)> {
    let mut out = vec![];
    let u = &snap["update"];
    let (inst, latest) = (s(&u["installed-version"]), s(&u["latest-version"]));
    if !inst.is_empty() && !latest.is_empty() && inst != latest {
        out.push((latest.to_string(), format!("RouterOS {latest} is available (installed {inst})")));
    }
    let rb = &snap["routerboard"];
    let (cur, up) = (s(&rb["current-firmware"]), s(&rb["upgrade-firmware"]));
    if !cur.is_empty() && !up.is_empty() && cur != up {
        out.push((format!("firmware:{up}"), format!("RouterBOOT firmware {up} is ready to install (running {cur}; upgrade and reboot to apply)")));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
    fn rogue_dhcp_lists_unknown_servers_only() {
        assert_eq!(rogue_dhcp(&json!({})), None);
        let s = json!({ "dhcpAlerts": [
            { "interface": "bridge", "valid-server": ["02:00:00:00:00:01"], "unknown-server": ["02:00:00:00:00:99", "02:00:00:00:00:01"], "disabled": false },
            { "interface": "vlan30", "valid-server": "02:00:00:00:00:02", "unknown-server": "02:00:00:00:00:aa", "disabled": false },
            { "interface": "vlan40", "unknown-server": ["02:00:00:00:00:bb"], "disabled": true },
            { "interface": "vlan50", "unknown-server": ["not a mac; /system/reboot"] },
        ]});
        assert_eq!(rogue_dhcp(&s).unwrap(), [("bridge".into(), "02:00:00:00:00:99".into()), ("vlan30".into(), "02:00:00:00:00:AA".into())]);
        let s = json!({ "dhcpServers": [{ "interface": "bridge" }, { "interface": "vlan30" }, { "interface": "vlan9", "disabled": true }], "dhcpAlerts": [{ "interface": "bridge" }] });
        assert_eq!(dhcp_alert_gaps(&s), ["vlan30"]);
    }

    #[test]
    fn ip_conflicts_two_macs_and_fixed_addresses_in_the_pool() {
        assert_eq!(ip_conflicts(&json!({})), None);
        let s = json!({
            "pools": [{ "name": "lan", "ranges": ["192.0.2.100-192.0.2.200"] }, { "name": "unused", "ranges": ["198.51.100.0/24"] }],
            "dhcpServers": [{ "name": "lan", "address-pool": "lan", "interface": "bridge" }],
            "arp": [
                { "address": "192.0.2.150", "mac-address": "02:00:00:00:00:01", "status": "reachable", "dynamic": true },
                { "address": "192.0.2.120", "mac-address": "02:00:00:00:00:03", "status": "delay", "dynamic": true },
                { "address": "192.0.2.121", "mac-address": "02:00:00:00:00:0A", "status": "stale", "dynamic": true },
                { "address": "192.0.2.130", "mac-address": "02:00:00:00:00:04", "status": "permanent", "dynamic": false },
                { "address": "192.0.2.140", "mac-address": "02:00:00:00:00:05", "status": "failed", "dynamic": true },
                { "address": "192.0.2.10", "mac-address": "02:00:00:00:00:06", "status": "reachable", "dynamic": true },
                { "address": "198.51.100.7", "mac-address": "02:00:00:00:00:07", "status": "reachable", "dynamic": true },
                { "address": "192.0.2.111", "mac-address": "02:00:00:00:00:08", "status": "reachable", "dynamic": true },
            ],
            "leases": [
                { "address": "192.0.2.150", "mac-address": "02:00:00:00:00:02", "status": "bound" },
                { "address": "192.0.2.111", "mac-address": "02:00:00:00:00:08", "status": "bound" },
                { "address": "192.0.2.160", "mac-address": "02:00:00:00:00:09", "status": "waiting" },
            ],
        });
        let c = ip_conflicts(&s).unwrap();
        let ips: Vec<&str> = c.iter().map(|x| x.0.as_str()).collect();
        assert_eq!(ips, ["192.0.2.120", "192.0.2.130", "192.0.2.150"], "{c:?}");
        assert!(c[0].1.contains("fixed address"));
        assert!(c[1].1.contains("static ARP entry"));
        assert!(c[2].1.contains("2 devices") && c[2].1.contains("02:00:00:00:00:01") && c[2].1.contains("02:00:00:00:00:02"));
        // a disabled DHCP server's pool doesn't count
        let mut off = s.clone();
        off["dhcpServers"][0]["disabled"] = json!(true);
        assert_eq!(ip_conflicts(&off).unwrap().len(), 1);
    }

    #[test]
    fn loops_poe_and_updates() {
        assert_eq!(loops(&json!({ "ethernet": [{ "name": "ether1" }] })), None, "no loop protection on this RouterOS");
        let e = json!({ "ethernet": [{ "name": "ether1", "loop-protect-status": "on" }, { "name": "ether2", "loop-protect-status": "disable" }, { "name": "ether3", "loop-protect-status": "off" }] });
        assert_eq!(loops(&e).unwrap(), ["ether2"]);
        assert_eq!(poe_faults(&json!({})), None);
        let p = json!({ "poeMon": [{ "name": "ether2", "poe-out-status": "powered-on" }, { "name": "ether3", "poe-out-status": "short-circuit" }, { "name": "ether4", "poe-out-status": "overload" }, { "name": "ether5", "poe-out-status": "waiting-for-load" }] });
        assert_eq!(poe_faults(&p).unwrap(), [("ether3".into(), "short-circuit".into()), ("ether4".into(), "overload".into())]);
        assert!(updates(&json!({ "update": { "installed-version": "7.20", "latest-version": "7.20" } })).is_empty());
        let u = updates(&json!({ "update": { "installed-version": "7.20", "latest-version": "7.21" }, "routerboard": { "current-firmware": "7.19", "upgrade-firmware": "7.20" } }));
        assert_eq!(u.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(), ["7.21", "firmware:7.20"]);
        assert!(updates(&json!({ "update": { "installed-version": "7.20" } })).is_empty(), "no latest version known: nothing");
    }

    #[test]
    fn vpn_sessions_and_changes() {
        assert_eq!(vpn_sessions(&json!({})), None);
        let s = json!({
            "pppActive": [{ "name": "alice", "service": "l2tp", "caller-id": "203.0.113.25" }],
            "wgPeers": [
                { "interface": "wg0", "name": "phone", "public-key": "AAAA", "last-handshake": "1m10s" },
                { "interface": "wg0", "name": "laptop", "public-key": "BBBB", "last-handshake": "2h" },
                { "interface": "wg0", "name": "never", "public-key": "CCCC" },
                { "interface": "wg0", "name": "off", "public-key": "DDDD", "last-handshake": "5s", "disabled": true },
            ],
        });
        let now = vpn_sessions(&s).unwrap();
        assert_eq!(now.keys().collect::<Vec<_>>(), ["ppp:l2tp:alice", "wg:wg0:AAAA"]);
        assert!(!now.values().any(|v| v.contains("203.0.113.25")), "caller addresses stay out of alert texts");
        let before: BTreeMap<String, String> = [("wg:wg0:BBBB".to_string(), "laptop (WireGuard wg0)".to_string()), ("wg:wg0:AAAA".to_string(), "phone (WireGuard wg0)".to_string())].into();
        let (up, down) = vpn_changes(&before, &now);
        assert_eq!(up, ["alice (l2tp)"]);
        assert_eq!(down, ["laptop (WireGuard wg0)"]);
    }
}
