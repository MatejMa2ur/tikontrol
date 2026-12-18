//! Adopted devices (docs/research/multi_device.md §4): switches, APs and caps inside one site. Each is a
//! site entry with a `parent` (store.rs), read with its own least-privilege reader over API-SSL like any
//! router, and read only in tikontrol. This module merges their snapshots into the gateway's view:
//!
//! 1. each device is found in the gateway's neighbour table by one of its MACs (or its identity), which
//!    gives the gateway port it hangs off;
//! 2. its bridge hosts become clients on its own ports, minus its uplink port and minus ports that lead to
//!    another adopted device (so a client behind a chain of switches sits at the deepest one, once);
//! 3. each client is named from the gateway's DHCP leases, then its ARP table, matched by MAC.
//!
//! Pure: no router access, the snapshots come from each site's poller. Everything read here was announced
//! by other devices (identities, host names, comments): it is returned as data and escaped by the UI.

use crate::apply::norm_mac;
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// One adopted device as the merge sees it.
pub struct Child<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub data: Option<&'a Value>,
    pub error: Option<&'a str>,
}

fn arr<'a>(d: &'a Value, k: &str) -> &'a [Value] {
    d[k].as_array().map(Vec::as_slice).unwrap_or_default()
}

fn mac(v: &Value) -> Option<String> {
    v.as_str().and_then(|m| norm_mac(m).ok())
}

fn port(v: &Value) -> Option<String> {
    v.as_str().map(|i| i.split(',').next().unwrap_or(i).to_string()).filter(|p| !p.is_empty())
}

/// Every MAC a device owns (interfaces and ethernet ports, current and original).
fn own_macs(d: &Value) -> BTreeSet<String> {
    let mut m = BTreeSet::new();
    for r in arr(d, "interfaces").iter().chain(arr(d, "ethernet")) {
        m.extend(["mac-address", "orig-mac-address"].iter().filter_map(|k| mac(&r[*k])));
    }
    m
}

/// The port a device reaches its gateway through: the neighbour heard at the default gateway, or the bridge port
/// that learned the gateway's MAC (ARP). Shared with the Devices client count (sites.rs).
pub fn uplink(d: &Value) -> Option<String> {
    let on = |x: &Value| x["disabled"] != true && x["disabled"] != "true";
    let gw = arr(d, "routes").iter().find(|r| r["dst-address"] == "0.0.0.0/0" && on(r) && r["active"] != false && r["active"] != "false")
        .and_then(|r| r["gateway"].as_str().map(|g| g.split('%').next().unwrap_or(g).to_string()))?;
    let heard = arr(d, "neighbors").iter().find(|n| n["address"] == gw.as_str()).and_then(|n| port(&n["interface"]));
    heard.or_else(|| {
        let m = arr(d, "arp").iter().find(|a| a["address"] == gw.as_str()).and_then(|a| mac(&a["mac-address"]))?;
        arr(d, "bridgeHosts").iter().find(|h| mac(&h["mac-address"]).as_ref() == Some(&m)).and_then(|h| port(&h["on-interface"]))
    })
}

/// The gateway's name and address for a MAC: lease comment, then host name; lease address, then ARP.
fn named(g: &Value, m: &str) -> (Option<String>, Option<String>) {
    let lease = arr(g, "leases").iter().find(|l| mac(&l["mac-address"]).as_deref() == Some(m));
    let text = |v: &Value| v.as_str().map(str::trim).filter(|s| !s.is_empty()).map(|s| s.chars().take(64).collect::<String>());
    let name = lease.and_then(|l| text(&l["comment"]).or_else(|| text(&l["host-name"])));
    let ip = lease.and_then(|l| text(&l["address"])).or_else(|| arr(g, "arp").iter().find(|a| mac(&a["mac-address"]).as_deref() == Some(m)).and_then(|a| text(&a["address"])));
    (name, ip)
}

/// The merged view of a site: its adopted devices (with the gateway port each hangs off) and the clients seen on
/// them, named from the gateway.
pub fn merge(g: &Value, children: &[Child]) -> Value {
    let macs: Vec<BTreeSet<String>> = children.iter().map(|c| c.data.map(own_macs).unwrap_or_default()).collect();
    let identity = |d: Option<&Value>| d.and_then(|d| d["identity"].as_str()).map(str::to_string);
    let mut seen = BTreeSet::new();
    let mut clients = vec![];
    let mut devices = vec![];
    for (i, c) in children.iter().enumerate() {
        let id_of = identity(c.data);
        // the gateway's neighbour row for this device: by MAC first; by identity only when exactly one row has it
        let by_ident = |n: &&Value| id_of.is_some() && n["identity"].as_str() == id_of.as_deref();
        let nb = arr(g, "neighbors").iter().find(|n| mac(&n["mac-address"]).is_some_and(|m| macs[i].contains(&m)))
            .or_else(|| (arr(g, "neighbors").iter().filter(by_ident).count() == 1).then(|| arr(g, "neighbors").iter().find(by_ident)).flatten());
        let Some(d) = c.data else {
            devices.push(json!({ "id": c.id, "name": c.name, "identity": null, "board": null, "model": null, "version": null, "gatewayPort": nb.and_then(|n| port(&n["interface"])), "gatewayMac": nb.and_then(|n| mac(&n["mac-address"])), "uplinkPort": null, "ports": [], "clients": 0, "error": c.error.unwrap_or("no data yet") }));
            continue;
        };
        let up = uplink(d);
        // ports where this device hears another adopted device: those clients belong to the deeper one
        let deeper: BTreeSet<String> = arr(d, "neighbors").iter()
            .filter(|n| mac(&n["mac-address"]).is_some_and(|m| macs.iter().enumerate().any(|(j, s)| j != i && s.contains(&m))))
            .filter_map(|n| port(&n["interface"])).collect();
        let mut count = 0;
        for h in arr(d, "bridgeHosts") {
            let (Some(m), Some(p)) = (mac(&h["mac-address"]), port(&h["on-interface"])) else { continue };
            if h["local"] == true || h["local"] == "true" || up.as_deref() == Some(p.as_str()) || deeper.contains(&p) || macs.iter().any(|s| s.contains(&m)) {
                continue;
            }
            if !seen.insert(m.clone()) {
                continue;
            }
            count += 1;
            let (name, ip) = named(g, &m);
            clients.push(json!({ "mac": m, "device": c.id, "deviceName": c.name, "port": p, "ip": ip, "name": name }));
        }
        // for the port drawing (DeviceFace): name, default-name and link state only
        let ports: Vec<Value> = arr(d, "ethernet").iter().filter(|e| e["name"].is_string()).map(|e| json!({ "name": e["name"], "default-name": e["default-name"], "running": e["running"] })).collect();
        let r = &d["resource"];
        devices.push(json!({
            "id": c.id, "name": c.name, "identity": id_of, "board": r["board-name"], "model": d["routerboard"]["model"], "version": r["version"],
            "gatewayPort": nb.and_then(|n| port(&n["interface"])), "gatewayMac": nb.and_then(|n| mac(&n["mac-address"])), "uplinkPort": up, "ports": ports, "clients": count, "error": c.error,
        }));
    }
    json!({ "devices": devices, "clients": clients })
}

#[cfg(test)]
mod tests {
    use super::*;

    // made-up gateway, switch and AP (RFC 5737 addresses, locally administered MACs)
    fn gw() -> Value {
        json!({
            "neighbors": [
                { "interface": "ether3,bridge", "mac-address": "02:00:00:00:0a:01", "identity": "Switch", "address": "192.0.2.2" },
                { "interface": "ether4", "mac-address": "02:00:00:00:ff:ff", "identity": "Other" }
            ],
            "leases": [
                { "mac-address": "02:00:00:00:00:01", "address": "192.0.2.50", "host-name": "laptop", "comment": "" },
                { "mac-address": "02:00:00:00:00:02", "address": "192.0.2.51", "host-name": "tv", "comment": "Living room TV" }
            ],
            "arp": [{ "mac-address": "02:00:00:00:00:03", "address": "192.0.2.52" }]
        })
    }

    fn switch() -> Value {
        json!({
            "identity": "Switch", "resource": { "board-name": "RB750", "version": "7.18" },
            "interfaces": [{ "name": "bridge", "mac-address": "02:00:00:00:0a:01" }],
            "ethernet": [{ "name": "ether1", "mac-address": "02:00:00:00:0a:01" }, { "name": "ether2", "mac-address": "02:00:00:00:0a:02" }, { "name": "ether5", "mac-address": "02:00:00:00:0a:05" }],
            "routes": [{ "dst-address": "0.0.0.0/0", "gateway": "192.0.2.1", "active": true }],
            "neighbors": [{ "address": "192.0.2.1", "interface": "ether1,bridge", "mac-address": "02:00:00:00:00:aa" }, { "interface": "ether5,bridge", "mac-address": "02:00:00:00:0b:01", "identity": "AP" }],
            "bridgeHosts": [
                { "mac-address": "02:00:00:00:00:aa", "on-interface": "ether1", "local": false },
                { "mac-address": "02:00:00:00:00:01", "on-interface": "ether2", "local": false },
                { "mac-address": "02:00:00:00:00:02", "on-interface": "ether5", "local": false },
                { "mac-address": "02:00:00:00:0b:01", "on-interface": "ether5", "local": false },
                { "mac-address": "02:00:00:00:0a:01", "on-interface": "bridge", "local": true },
                { "mac-address": "not-a-mac", "on-interface": "ether2", "local": false }
            ]
        })
    }

    fn ap() -> Value {
        json!({
            "identity": "AP", "resource": { "board-name": "cAP ac" },
            "interfaces": [{ "name": "bridge", "mac-address": "02:00:00:00:0b:01" }],
            "routes": [{ "dst-address": "0.0.0.0/0", "gateway": "192.0.2.1", "active": "true" }],
            "arp": [{ "address": "192.0.2.1", "mac-address": "02:00:00:00:00:aa" }],
            "bridgeHosts": [
                { "mac-address": "02:00:00:00:00:aa", "on-interface": "ether1", "local": false },
                { "mac-address": "02:00:00:00:00:02", "on-interface": "wlan1", "local": false },
                { "mac-address": "02:00:00:00:00:03", "on-interface": "wlan1", "local": false }
            ]
        })
    }

    #[test]
    fn clients_sit_at_the_deepest_device_named_from_the_gateway() {
        let (g, s, a) = (gw(), switch(), ap());
        let v = merge(&g, &[Child { id: "s1", name: "Switch", data: Some(&s), error: None }, Child { id: "a1", name: "AP", data: Some(&a), error: None }]);
        assert_eq!(v["devices"][0]["gatewayPort"], "ether3");
        assert_eq!(v["devices"][0]["gatewayMac"], "02:00:00:00:0A:01", "the neighbour node it is drawn as");
        assert_eq!(v["devices"][0]["uplinkPort"], "ether1");
        assert_eq!(v["devices"][0]["ports"][1], json!({ "name": "ether2", "default-name": null, "running": null }));
        assert_eq!(v["devices"][0]["ports"].as_array().unwrap().len(), 3);
        assert_eq!(v["devices"][1]["uplinkPort"], "ether1", "ARP + bridge host fallback without discovery");
        assert_eq!(v["devices"][1]["gatewayPort"], Value::Null, "the gateway doesn't hear the AP directly");
        assert_eq!(v["clients"], json!([
            { "mac": "02:00:00:00:00:01", "device": "s1", "deviceName": "Switch", "port": "ether2", "ip": "192.0.2.50", "name": "laptop" },
            { "mac": "02:00:00:00:00:02", "device": "a1", "deviceName": "AP", "port": "wlan1", "ip": "192.0.2.51", "name": "Living room TV" },
            { "mac": "02:00:00:00:00:03", "device": "a1", "deviceName": "AP", "port": "wlan1", "ip": "192.0.2.52", "name": null },
        ]), "the TV is on the AP, not on the switch's port towards it; the uplink and the AP itself are no clients");
        assert_eq!((v["devices"][0]["clients"].as_u64(), v["devices"][1]["clients"].as_u64()), (Some(1), Some(2)));
    }

    #[test]
    fn identity_matches_only_when_unique_and_devices_without_data_still_list() {
        let g = json!({ "neighbors": [{ "interface": "ether2", "identity": "AP" }, { "interface": "ether7", "identity": "Twin" }, { "interface": "ether8", "identity": "Twin" }] });
        let (a, t) = (json!({ "identity": "AP" }), json!({ "identity": "Twin" }));
        let v = merge(&g, &[Child { id: "a", name: "AP", data: Some(&a), error: None }, Child { id: "t", name: "T", data: Some(&t), error: None }, Child { id: "x", name: "Down", data: None, error: Some("timeout") }]);
        assert_eq!(v["devices"][0]["gatewayPort"], "ether2");
        assert_eq!(v["devices"][1]["gatewayPort"], Value::Null, "two rows announce the same identity: not guessed");
        assert_eq!(v["devices"][2]["error"], "timeout");
        assert_eq!(v["clients"], json!([]));
    }
}
