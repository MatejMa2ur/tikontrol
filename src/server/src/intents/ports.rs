//! Ports: advanced switching (docs/FEATURES.md "Ports"): port mirroring, link aggregation (bonding),
//! STP / loop protection, storm control, 802.1X port auth and LLDP / neighbour discovery.
//!
//! Everything is feature-detected on the router first: a switch chip without mirroring or storm
//! control answers without those fields, and the intent refuses with an explanation instead of
//! sending a command the chip ignores. Settings read their current values so the inverse restores
//! exactly them; objects we create carry `comment=tik:<kind>:<key>`.
//!
//! Port lock (`lock-port`) is two bridge filter rules tagged `tik:portlock:<port>`: frames entering the port
//! from any other source MAC are dropped in `forward` (to other bridge ports) and `input` (to the router,
//! which also covers routed traffic: it is addressed to the bridge MAC). Bridge filter, not `learn=no` and
//! static hosts, so the port's own settings stay untouched and the undo is just removing two rules.
//! ponytail: tikontrol can't see which port its own session enters through, so every change that can cut
//! a port off is High risk with a "your management port" warning; detect the ingress port if this bites.

use super::networks::{first_rule, ifname, print, remove, truthy};
use crate::apply::{norm_mac, plan, yn, Op, Plan, Risk};
use crate::ros::conn::{Router, Row};
use serde::Deserialize;

const SWITCH: &str = "/interface/ethernet/switch";
const SWITCH_PORT: &str = "/interface/ethernet/switch/port";
const ETHER: &str = "/interface/ethernet";
const BOND: &str = "/interface/bonding";
const BRIDGE: &str = "/interface/bridge";
const BPORT: &str = "/interface/bridge/port";
const DOT1X: &str = "/interface/dot1x/server";
const DISCOVERY: &str = "/ip/neighbor/discovery-settings";
const BHOST: &str = "/interface/bridge/host";
const BFILTER: &str = "/interface/bridge/filter";

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum P {
    SetPortMirror { source: String, target: String },
    RemovePortMirror {},
    CreateBond { name: String, slaves: Vec<String>, #[serde(default = "lacp")] mode: String },
    RemoveBond { name: String },
    SetBridgeStp { bridge: String, protocol_mode: String },
    SetPortStp { interface: String, edge: String, bpdu_guard: bool },
    SetStormRate { interface: String, percent: u8 },
    AddDot1xPort { interface: String },
    RemoveDot1xPort { interface: String },
    SetDiscovery { interface_list: String, #[serde(default)] protocols: Option<Vec<String>>, #[serde(default)] voice_vlan: Option<u16> },
    LockPort { interface: String, mac: String },
    UnlockPort { interface: String },
}

fn lacp() -> String {
    "802.3ad".into()
}

pub const KINDS: &[&str] = &["set-port-mirror", "remove-port-mirror", "create-bond", "remove-bond", "set-bridge-stp", "set-port-stp", "set-storm-rate", "add-dot1x-port", "remove-dot1x-port", "set-discovery", "lock-port", "unlock-port"];
const BOND_MODES: &[&str] = &["802.3ad", "active-backup", "balance-rr", "balance-xor", "balance-tlb", "balance-alb", "broadcast"];
const STP_MODES: &[&str] = &["none", "stp", "rstp", "mstp"];
const EDGE: &[&str] = &["auto", "yes", "no", "no-discover", "yes-discover"];
const DISCOVERY_PROTOS: &[&str] = &["cdp", "lldp", "mndp"];

pub fn compile(v: &serde_json::Value, r: &mut dyn Router) -> Option<Result<Plan, String>> {
    let kind = v.get("kind")?.as_str()?;
    if !KINDS.contains(&kind) {
        return None;
    }
    Some(serde_json::from_value::<P>(v.clone()).map_err(|e| format!("invalid {kind} intent: {e}")).and_then(|i| build(&i, r)))
}

fn set_on(path: &'static str, k: &'static str, v: &str, args: Vec<(&'static str, String)>) -> Op {
    Op::on(path, "set", k, v, args)
}

fn set(path: &'static str, args: Vec<(&'static str, String)>) -> Op {
    Op { path, verb: "set", find: None, args }
}

fn mgmt(ifn: &str) -> String {
    format!("High risk: if tikontrol or this browser reaches the router through {ifn}, this change can cut you off until it reverts in 5 minutes.")
}

/// An existing ethernet port, by name.
fn ether(r: &mut dyn Router, s: &str) -> Result<String, String> {
    let n = ifname(s)?;
    if print(r, ETHER, &["name"], Some(("name", &n)))?.is_empty() {
        return Err(format!("{n} is not an ethernet port on this router"));
    }
    Ok(n)
}

/// The (first) switch chip, if its menu reports mirroring.
fn mirror_switch(r: &mut dyn Router) -> Result<Row, String> {
    let sw = print(r, SWITCH, &["name", "type", "mirror-source", "mirror-target"], None)?.into_iter().next();
    sw.filter(|s| s.contains_key("mirror-source")).ok_or_else(|| "this router's switch chip has no port mirroring: RouterOS reports no mirror-source for it. Use /tool/sniffer instead (CPU-based).".into())
}

fn build(i: &P, r: &mut dyn Router) -> Result<Plan, String> {
    use P::*;
    Ok(match i {
        SetPortMirror { source, target } => {
            let (src, tgt) = (ether(r, source)?, ether(r, target)?);
            if src == tgt {
                return Err("source and target must be different ports".into());
            }
            let sw = mirror_switch(r)?;
            let name = sw.get("name").cloned().unwrap_or_else(|| "switch1".into());
            let was = |k: &str| sw.get(k).cloned().filter(|v| !v.is_empty()).unwrap_or_else(|| "none".into());
            let mut p = plan(
                format!("Mirror {src} to {tgt}"),
                Risk::High,
                vec![set_on(SWITCH, "name", &name, vec![("mirror-source", src.clone()), ("mirror-target", tgt.clone())])],
                vec![set_on(SWITCH, "name", &name, vec![("mirror-source", was("mirror-source")), ("mirror-target", was("mirror-target"))])],
            );
            p.warnings.push(format!("{tgt} receives a copy of all of {src}'s traffic: plug only a capture machine you trust into it. Mirroring works in the switch chip, so only between ports of the same chip."));
            p.warnings.push(mgmt(&tgt));
            p
        }
        RemovePortMirror {} => {
            let sw = mirror_switch(r)?;
            let name = sw.get("name").cloned().unwrap_or_else(|| "switch1".into());
            let was = |k: &str| sw.get(k).cloned().filter(|v| !v.is_empty()).unwrap_or_else(|| "none".into());
            plan(
                "Stop port mirroring".into(),
                Risk::Low,
                vec![set_on(SWITCH, "name", &name, vec![("mirror-source", "none".into()), ("mirror-target", "none".into())])],
                vec![set_on(SWITCH, "name", &name, vec![("mirror-source", was("mirror-source")), ("mirror-target", was("mirror-target"))])],
            )
        }
        CreateBond { name, slaves, mode } => {
            let name = ifname(name)?;
            if !BOND_MODES.contains(&mode.as_str()) {
                return Err(format!("mode must be one of {}", BOND_MODES.join(", ")));
            }
            if !(2..=4).contains(&slaves.len()) {
                return Err("a bond takes 2 to 4 ports".into());
            }
            let slaves = slaves.iter().map(|s| ether(r, s)).collect::<Result<Vec<_>, _>>()?;
            if slaves.iter().enumerate().any(|(i, s)| slaves[..i].contains(s)) {
                return Err("each port can be in the bond once".into());
            }
            if !print(r, "/interface", &["name"], Some(("name", &name)))?.is_empty() {
                return Err(format!("an interface named {name} already exists"));
            }
            let c = format!("tik:bond:{name}");
            // slaves must leave the bridge first; the bond takes their place with the first port's VLAN
            let (mut ops, mut undo) = (vec![], vec![]);
            let mut bridge: Option<(String, String)> = None;
            for s in &slaves {
                if let Some(bp) = print(r, BPORT, &["bridge", "pvid", "frame-types"], Some(("interface", s)))?.into_iter().next() {
                    let b = bp.get("bridge").cloned().unwrap_or_default();
                    let pvid = bp.get("pvid").cloned().unwrap_or_else(|| "1".into());
                    bridge.get_or_insert((b.clone(), pvid.clone()));
                    ops.push(Op::on(BPORT, "remove", "interface", s, vec![]));
                    undo.insert(0, Op::add(BPORT, vec![("bridge", b), ("interface", s.clone()), ("pvid", pvid), ("frame-types", bp.get("frame-types").cloned().unwrap_or_else(|| "admit-all".into()))]));
                }
            }
            ops.push(Op::add(BOND, vec![("name", name.clone()), ("slaves", slaves.join(",")), ("mode", mode.clone()), ("comment", c.clone())]));
            undo.insert(0, remove(BOND, &c));
            if let Some((b, pvid)) = bridge {
                ops.push(Op::add(BPORT, vec![("bridge", b), ("interface", name.clone()), ("pvid", pvid), ("comment", c.clone())]));
                undo.insert(0, remove(BPORT, &c));
            }
            let mut p = plan(format!("Bond {} as {name} ({mode})", slaves.join(" + ")), Risk::High, ops, undo);
            if mode == "802.3ad" {
                p.warnings.push("LACP (802.3ad) needs the other end configured as a LACP group on the same ports, or the link stays down.".into());
            }
            p.warnings.push(mgmt(&slaves.join(", ")));
            p.warnings.push("Undo puts the ports back in the bridge with their VLAN and frame types; other bridge-port settings (horizon, edge, cost) return to defaults.".into());
            p
        }
        RemoveBond { name } => {
            let name = ifname(name)?;
            let c = format!("tik:bond:{name}");
            let b = print(r, BOND, &["name", "slaves", "mode", "comment"], Some(("name", &name)))?.into_iter().next().filter(|b| b.get("comment") == Some(&c));
            let b = b.ok_or("only bonds created by tikontrol can be removed here")?;
            let slaves: Vec<String> = b.get("slaves").map(|s| s.split(',').filter(|x| !x.is_empty()).map(String::from).collect()).unwrap_or_default();
            let bp = print(r, BPORT, &["bridge", "pvid"], Some(("interface", &name)))?.into_iter().next();
            let (mut ops, mut undo) = (vec![], vec![]);
            if let Some(bp) = &bp {
                ops.push(Op::on(BPORT, "remove", "interface", &name, vec![]));
                undo.push(Op::add(BPORT, vec![("bridge", bp.get("bridge").cloned().unwrap_or_default()), ("interface", name.clone()), ("pvid", bp.get("pvid").cloned().unwrap_or_else(|| "1".into())), ("comment", c.clone())]));
            }
            ops.push(remove(BOND, &c));
            undo.insert(0, Op::add(BOND, vec![("name", name.clone()), ("slaves", slaves.join(",")), ("mode", b.get("mode").cloned().unwrap_or_else(lacp)), ("comment", c.clone())]));
            if let Some(bp) = &bp {
                for s in &slaves {
                    ops.push(Op::add(BPORT, vec![("bridge", bp.get("bridge").cloned().unwrap_or_default()), ("interface", s.clone()), ("pvid", bp.get("pvid").cloned().unwrap_or_else(|| "1".into()))]));
                    undo.insert(0, Op::on(BPORT, "remove", "interface", s, vec![]));
                }
            }
            let mut p = plan(format!("Remove bond {name}"), Risk::High, ops, undo);
            p.warnings.push(mgmt(&slaves.join(", ")));
            p
        }
        SetBridgeStp { bridge, protocol_mode } => {
            let bridge = ifname(bridge)?;
            if !STP_MODES.contains(&protocol_mode.as_str()) {
                return Err(format!("protocol_mode must be one of {}", STP_MODES.join(", ")));
            }
            let was = print(r, BRIDGE, &["protocol-mode", "vlan-filtering"], Some(("name", &bridge)))?.into_iter().next().ok_or("no such bridge")?;
            if protocol_mode == "mstp" && !was.get("vlan-filtering").is_some_and(|v| v == "true" || v == "yes") {
                return Err("MSTP needs VLAN filtering on the bridge: turn that on first (Networks), or use RSTP".into());
            }
            let was = was.get("protocol-mode").cloned().unwrap_or_else(|| "rstp".into());
            let mut p = plan(format!("Bridge {bridge}: loop protection {protocol_mode}"), Risk::High, vec![set_on(BRIDGE, "name", &bridge, vec![("protocol-mode", protocol_mode.clone())])], vec![set_on(BRIDGE, "name", &bridge, vec![("protocol-mode", was)])]);
            p.warnings.push("All bridge ports re-converge: traffic can pause for a few seconds (up to 30 s with classic STP).".into());
            if protocol_mode == "none" {
                p.warnings.push("Without STP a cable plugged back into the same network (a loop) floods it and can take everything down.".into());
            }
            p.warnings.push(mgmt(&bridge));
            p
        }
        SetPortStp { interface, edge, bpdu_guard } => {
            let ifn = ifname(interface)?;
            if !EDGE.contains(&edge.as_str()) {
                return Err(format!("edge must be one of {}", EDGE.join(", ")));
            }
            let was = print(r, BPORT, &["edge", "bpdu-guard"], Some(("interface", &ifn)))?.into_iter().next().ok_or_else(|| format!("{ifn} is not a bridge port"))?;
            let mut p = plan(
                format!("Port {ifn}: edge {edge}, BPDU guard {}", if *bpdu_guard { "on" } else { "off" }),
                if *bpdu_guard { Risk::High } else { Risk::Medium },
                vec![set_on(BPORT, "interface", &ifn, vec![("edge", edge.clone()), ("bpdu-guard", yn(*bpdu_guard))])],
                vec![set_on(BPORT, "interface", &ifn, vec![("edge", was.get("edge").cloned().unwrap_or_else(|| "auto".into())), ("bpdu-guard", yn(truthy(was.get("bpdu-guard"))))])],
            );
            if *bpdu_guard {
                p.warnings.push(format!("BPDU guard disables {ifn} as soon as a switch or bridge is plugged into it. Use it on ports for end devices only."));
                p.warnings.push(mgmt(&ifn));
            }
            p
        }
        SetStormRate { interface, percent } => {
            let ifn = ifname(interface)?;
            if *percent > 100 {
                return Err("percent must be 0-100".into());
            }
            let was = print(r, SWITCH_PORT, &["name", "storm-rate"], Some(("name", &ifn)))?.into_iter().next();
            let was = was.and_then(|w| w.get("storm-rate").cloned()).ok_or("this router's switch chip has no storm control: RouterOS reports no storm-rate for its ports (it exists on CRS3xx switches)")?;
            let mut p = plan(format!("Port {ifn}: limit broadcast/unknown traffic to {percent}%"), Risk::Medium, vec![set_on(SWITCH_PORT, "name", &ifn, vec![("storm-rate", percent.to_string())])], vec![set_on(SWITCH_PORT, "name", &ifn, vec![("storm-rate", was)])]);
            if *percent < 5 {
                p.warnings.push("A very low storm rate also drops normal broadcasts (ARP, DHCP): devices on this port may fail to get an address.".into());
            }
            p
        }
        AddDot1xPort { interface } => {
            let ifn = ifname(interface)?;
            let radius = print(r, "/radius", &["service", "disabled"], None)?;
            if !radius.iter().any(|x| x.get("service").is_some_and(|s| s.split(',').any(|v| v == "dot1x")) && !truthy(x.get("disabled"))) {
                return Err("802.1X needs a RADIUS server with service=dot1x under /radius first; tikontrol doesn't handle RADIUS secrets".into());
            }
            if !print(r, DOT1X, &["interface"], Some(("interface", &ifn)))?.is_empty() {
                return Err(format!("{ifn} already has 802.1X"));
            }
            let c = format!("tik:dot1x:{ifn}");
            let mut p = plan(format!("Require 802.1X login on {ifn}"), Risk::High, vec![Op::add(DOT1X, vec![("interface", ifn.clone()), ("auth-types", "dot1x".into()), ("comment", c.clone())])], vec![remove(DOT1X, &c)]);
            p.warnings.push(format!("Devices on {ifn} get no network until they log in through RADIUS (printers, consoles and cameras often can't)."));
            p.warnings.push(mgmt(&ifn));
            p
        }
        RemoveDot1xPort { interface } => {
            let ifn = ifname(interface)?;
            let c = format!("tik:dot1x:{ifn}");
            if print(r, DOT1X, &["interface", "comment"], Some(("comment", &c)))?.is_empty() {
                return Err("only 802.1X set up by tikontrol can be removed here".into());
            }
            plan(format!("Stop 802.1X on {ifn}"), Risk::Medium, vec![remove(DOT1X, &c)], vec![Op::add(DOT1X, vec![("interface", ifn.clone()), ("auth-types", "dot1x".into()), ("comment", c)])])
        }
        SetDiscovery { interface_list, protocols, voice_vlan } => {
            let list = ifname(interface_list)?;
            let was = print(r, DISCOVERY, &["discover-interface-list", "protocol", "lldp-med-net-policy-vlan"], None)?.into_iter().next().unwrap_or_default();
            let mut args = vec![("discover-interface-list", list.clone())];
            let mut back = vec![("discover-interface-list", was.get("discover-interface-list").cloned().unwrap_or_else(|| "all".into()))];
            if let Some(ps) = protocols {
                if ps.iter().any(|x| !DISCOVERY_PROTOS.contains(&x.as_str())) {
                    return Err(format!("protocols: any of {}", DISCOVERY_PROTOS.join(", ")));
                }
                let old = was.get("protocol").ok_or("this RouterOS version can't choose discovery protocols (7.7+)")?;
                args.push(("protocol", ps.join(",")));
                back.push(("protocol", old.clone()));
            }
            if let Some(v) = voice_vlan {
                if *v > 4094 {
                    return Err("voice VLAN must be 1-4094 (0 = off)".into());
                }
                let old = was.get("lldp-med-net-policy-vlan").ok_or("this RouterOS version has no LLDP-MED voice VLAN")?;
                args.push(("lldp-med-net-policy-vlan", if *v == 0 { "disabled".into() } else { v.to_string() }));
                back.push(("lldp-med-net-policy-vlan", old.clone()));
            }
            let mut p = plan(format!("Neighbour discovery on {list}"), Risk::Low, vec![set(DISCOVERY, args)], vec![set(DISCOVERY, back)]);
            p.warnings.push("WinBox finds the router by MNDP: turning discovery off on the LAN only hides it from the neighbour list, access stays.".into());
            p
        }
        LockPort { interface, mac } => {
            let ifn = ether(r, interface)?;
            let mac = norm_mac(mac)?;
            if print(r, BPORT, &["interface"], Some(("interface", &ifn)))?.is_empty() {
                return Err(format!("{ifn} is not a bridge port: only LAN ports in a bridge can be locked"));
            }
            let c = format!("tik:portlock:{ifn}");
            if !print(r, BFILTER, &[".id"], Some(("comment", &c)))?.is_empty() {
                return Err(format!("{ifn} is already locked: unlock it first"));
            }
            // lock only to the one device the bridge sees on the port now, and never to an absent one (that cuts off
            // the one that is there). This is not proof there is nothing else: the bridge host table only lists hosts
            // that sent frames recently, so a quiet device behind an unmanaged switch can be missing (see the warning)
            let seen: Vec<String> = print(r, BHOST, &["mac-address", "on-interface", "local"], Some(("on-interface", &ifn)))?
                .iter()
                .filter(|h| h.get("on-interface") == Some(&ifn) && !truthy(h.get("local")))
                .filter_map(|h| h.get("mac-address").map(|m| m.to_ascii_uppercase()))
                .collect();
            if seen.is_empty() || seen.iter().any(|m| *m != mac) {
                return Err(format!("{ifn} can only be locked to the one device the router sees on it now ({} seen)", seen.len()));
            }
            let mut ops = vec![];
            for chain in ["forward", "input"] {
                let mut a = vec![("chain", chain.to_string()), ("in-interface", ifn.clone()), ("src-mac-address", format!("!{mac}/FF:FF:FF:FF:FF:FF")), ("action", "drop".into())];
                if let Some(id) = first_rule(r, BFILTER, chain)? {
                    a.push(("place-before", id));
                }
                a.push(("comment", c.clone()));
                ops.push(Op::add(BFILTER, a));
            }
            let mut p = plan(format!("Lock {ifn} to {mac}"), Risk::High, ops, vec![remove(BFILTER, &c)]);
            p.warnings.push(mgmt(&ifn));
            p.warnings.push(format!("If {ifn} leads to a switch, every other device behind it is cut off too: the router only lists devices that were active recently, so a quiet one behind an unmanaged switch may not show up here."));
            p.warnings.push(format!("Any other device plugged into {ifn} gets no network at all (no address, no internet, no LAN), also a switch or access point you add later."));
            p.warnings.push("A MAC address can be copied: this stops mistakes and casual plugging-in, not a determined attacker (that needs 802.1X).".into());
            p.warnings.push("Bridge filters only see traffic the CPU handles: on ports with hardware offloading, traffic switched between two local ports can bypass the lock; traffic to the router and the internet cannot.".into());
            p
        }
        UnlockPort { interface } => {
            let ifn = ifname(interface)?;
            let c = format!("tik:portlock:{ifn}");
            let undo = rebuild_on_top(r, &c)?;
            if undo.is_empty() {
                return Err(format!("{ifn} is not locked by tikontrol"));
            }
            plan(format!("Unlock {ifn}"), Risk::Low, vec![remove(BFILTER, &c)], undo)
        }
    })
}

/// The inverse of removing the port lock rules tagged `c`: each re-created at the top of its chain, where lock-port
/// put it (at the end, an earlier accept rule would let other devices through). One print of the whole (short) table.
fn rebuild_on_top(r: &mut dyn Router, c: &str) -> Result<Vec<Op>, String> {
    const FIELDS: [&str; 4] = ["chain", "in-interface", "src-mac-address", "action"];
    let rows = print(r, BFILTER, &[".id", "comment", "chain", "in-interface", "src-mac-address", "action"], None)?;
    let ours = |x: &Row| x.get("comment").is_some_and(|v| v == c);
    Ok(rows
        .iter()
        .filter(|x| ours(x))
        .map(|row| {
            let chain = row.get("chain");
            let mut a: Vec<(&'static str, String)> = FIELDS.iter().filter_map(|k| row.get(*k).filter(|v| !v.is_empty()).map(|v| (*k, v.clone()))).collect();
            // the first other rule of the chain; another tikontrol rule by its tag, since it may get a new .id first
            let first = rows.iter().find(|x| !ours(x) && x.get("chain") == chain);
            if let Some((k, v)) = first.and_then(|x| match x.get("comment") {
                Some(t) if t.starts_with("tik:") => Some((crate::apply::PLACE_BEFORE_TAG, t.clone())),
                _ => x.get(".id").map(|id| ("place-before", id.clone())),
            }) {
                a.push((k, v));
            }
            a.push(("comment", c.to_string()));
            Op::add(BFILTER, a)
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ros::queries::tests::{row, Fake};
    use serde_json::json;

    #[test]
    fn ports_compile_undo_and_reject_hostile_input() {
        let mut f = Fake::default();
        f.answers.insert("/interface/ethernet/print".into(), Ok(vec![row(&[("name", "ether2")])]));
        f.answers.insert("/interface/ethernet/switch/print".into(), Ok(vec![row(&[("name", "switch1"), ("mirror-source", "none"), ("mirror-target", "none")])]));
        f.answers.insert("/interface/bridge/port/print".into(), Ok(vec![row(&[("bridge", "bridge"), ("pvid", "1"), ("frame-types", "admit-all"), ("edge", "auto"), ("bpdu-guard", "false")])]));
        // the fake answers every name lookup with ether2, so mirror source/target differ only by input
        let go = |v: serde_json::Value, f: &mut Fake| compile(&v, f).expect("own kind");
        let p = go(json!({"kind":"set-port-mirror","source":"ether2","target":"ether5"}), &mut f).unwrap();
        assert_eq!(p.cli(), [r#"/interface/ethernet/switch/set [find name="switch1"] mirror-source=ether2 mirror-target=ether5"#]);
        assert_eq!(p.undo_cli(), [r#"/interface/ethernet/switch/set [find name="switch1"] mirror-source=none mirror-target=none"#]);
        assert_eq!(p.risk, Risk::High);

        let p = go(json!({"kind":"set-port-stp","interface":"ether2","edge":"yes","bpdu_guard":true}), &mut f).unwrap();
        assert_eq!(p.undo_cli(), [r#"/interface/bridge/port/set [find interface="ether2"] edge=auto bpdu-guard=no"#]);
        assert!(p.warnings.iter().any(|w| w.contains("reaches the router through ether2")));

        f.answers.insert("/interface/print".into(), Ok(vec![]));
        let p = go(json!({"kind":"create-bond","name":"bond1","slaves":["ether2","ether3"]}), &mut f).unwrap();
        assert_eq!(p.cli()[0], r#"/interface/bridge/port/remove [find interface="ether2"]"#);
        assert!(p.cli().contains(&"/interface/bonding/add name=bond1 slaves=ether2,ether3 mode=802.3ad comment=tik:bond:bond1".into()));
        assert_eq!(p.undo_cli()[0], r#"/interface/bridge/port/remove [find comment="tik:bond:bond1"]"#);
        assert!(p.undo_cli().last().unwrap().starts_with("/interface/bridge/port/add bridge=bridge interface=ether2"));

        // switch chip without storm control / mirroring, no RADIUS: refused with a reason
        let mut bare = Fake::default();
        bare.answers.insert("/interface/ethernet/print".into(), Ok(vec![row(&[("name", "ether2")])]));
        assert!(go(json!({"kind":"set-storm-rate","interface":"ether2","percent":10}), &mut bare).unwrap_err().contains("no storm control"));
        assert!(go(json!({"kind":"set-port-mirror","source":"ether2","target":"ether3"}), &mut bare).unwrap_err().contains("no port mirroring"));
        assert!(go(json!({"kind":"add-dot1x-port","interface":"ether2"}), &mut bare).unwrap_err().contains("RADIUS"));
        for bad in [
            json!({"kind":"set-port-mirror","source":"ether2\"; /system/reboot","target":"ether5"}),
            json!({"kind":"set-port-mirror","source":"ether2","target":"ether2"}),
            json!({"kind":"create-bond","name":"bond1","slaves":["ether2"]}),
            json!({"kind":"create-bond","name":"bond1","slaves":["ether2","ether2"]}),
            json!({"kind":"create-bond","name":"bond1","slaves":["ether2","ether3"],"mode":"evil"}),
            json!({"kind":"remove-bond","name":"bond1"}),
            json!({"kind":"set-bridge-stp","bridge":"bridge","protocol_mode":"off"}),
            json!({"kind":"set-port-stp","interface":"ether2","edge":"maybe","bpdu_guard":false}),
            json!({"kind":"set-storm-rate","interface":"ether2","percent":101}),
            json!({"kind":"set-discovery","interface_list":"LAN","protocols":["ssh"]}),
            json!({"kind":"set-discovery","interface_list":"LAN","extra":1}),
        ] {
            assert!(go(bad.clone(), &mut f).is_err(), "{bad}");
        }
        assert!(compile(&json!({"kind":"reboot"}), &mut f).is_none());
    }

    #[test]
    fn port_lock_compiles_undoes_and_refuses_unsafe_locks() {
        let go = |v: serde_json::Value, f: &mut Fake| compile(&v, f).expect("own kind");
        let mut f = Fake::default();
        f.answers.insert("/interface/ethernet/print".into(), Ok(vec![row(&[("name", "ether3")])]));
        f.answers.insert("/interface/bridge/port/print".into(), Ok(vec![row(&[("interface", "ether3")])]));
        f.answers.insert("/interface/bridge/host/print".into(), Ok(vec![row(&[("mac-address", "02:00:00:00:00:0A"), ("on-interface", "ether3"), ("local", "false")]), row(&[("mac-address", "02:00:00:00:00:01"), ("on-interface", "ether3"), ("local", "true")])]));
        f.answers.insert("/interface/bridge/filter/print".into(), Ok(vec![]));
        let lock = json!({"kind":"lock-port","interface":"ether3","mac":"02-00-00-00-00-0a"});
        let p = go(lock.clone(), &mut f).unwrap();
        assert_eq!(p.risk, Risk::High);
        assert!(p.warnings.iter().any(|w| w.contains("reaches the router through ether3")));
        assert!(p.warnings.iter().any(|w| w.contains("unmanaged switch")));
        assert_eq!(p.cli(), [
            r#"/interface/bridge/filter/add chain=forward in-interface=ether3 src-mac-address="!02:00:00:00:00:0A/FF:FF:FF:FF:FF:FF" action=drop comment=tik:portlock:ether3"#,
            r#"/interface/bridge/filter/add chain=input in-interface=ether3 src-mac-address="!02:00:00:00:00:0A/FF:FF:FF:FF:FF:FF" action=drop comment=tik:portlock:ether3"#,
        ]);
        assert_eq!(p.undo_cli(), [r#"/interface/bridge/filter/remove [find comment="tik:portlock:ether3"]"#]);
        assert!(p.warnings.iter().any(|w| w.contains("gets no network")));
        assert!(crate::apply::revert_script("l1", &p).is_ok());

        // already locked (the fake answers the tag lookup with a row)
        f.answers.insert("/interface/bridge/filter/print".into(), Ok(vec![row(&[(".id", "*3")])]));
        assert!(go(lock.clone(), &mut f).unwrap_err().contains("already locked"));
        f.answers.insert("/interface/bridge/filter/print".into(), Ok(vec![]));

        // unlock re-creates exactly the two rules, each back at the top of its chain (another port's lock by its tag)
        let mut u = Fake::default();
        let c = ("comment", "tik:portlock:ether3");
        u.answers.insert("/interface/bridge/filter/print".into(), Ok(vec![
            row(&[(".id", "*1"), ("chain", "forward"), ("in-interface", "ether3"), ("src-mac-address", "!02:00:00:00:00:0A/FF:FF:FF:FF:FF:FF"), ("action", "drop"), c]),
            row(&[(".id", "*2"), ("chain", "input"), ("in-interface", "ether3"), ("src-mac-address", "!02:00:00:00:00:0A/FF:FF:FF:FF:FF:FF"), ("action", "drop"), c]),
            row(&[(".id", "*7"), ("chain", "forward"), ("action", "accept")]),
            row(&[(".id", "*8"), ("chain", "input"), ("in-interface", "ether4"), ("action", "drop"), ("comment", "tik:portlock:ether4")]),
            row(&[(".id", "*9"), ("chain", "input"), ("action", "accept")]),
        ]));
        let p = go(json!({"kind":"unlock-port","interface":"ether3"}), &mut u).unwrap();
        assert_eq!(p.risk, Risk::Low);
        assert_eq!(p.cli(), [r#"/interface/bridge/filter/remove [find comment="tik:portlock:ether3"]"#]);
        assert_eq!(p.undo_cli(), [
            r#"/interface/bridge/filter/add chain=forward in-interface=ether3 src-mac-address="!02:00:00:00:00:0A/FF:FF:FF:FF:FF:FF" action=drop place-before=*7 comment=tik:portlock:ether3"#,
            r#"/interface/bridge/filter/add chain=input in-interface=ether3 src-mac-address="!02:00:00:00:00:0A/FF:FF:FF:FF:FF:FF" action=drop place-before=[:pick [/interface/bridge/filter/find comment="tik:portlock:ether4"] 0] comment=tik:portlock:ether3"#,
        ]);
        assert!(crate::apply::revert_script("u1", &p).is_ok());
        assert!(go(json!({"kind":"unlock-port","interface":"ether3"}), &mut Fake::default()).unwrap_err().contains("not locked"));

        // a second device on the port (a switch behind it), a device that isn't there, or no bridge port: refused
        let mut two = Fake { answers: f.answers.clone(), ..Default::default() };
        two.answers.insert("/interface/bridge/host/print".into(), Ok(vec![row(&[("mac-address", "02:00:00:00:00:0A"), ("on-interface", "ether3")]), row(&[("mac-address", "02:00:00:00:00:0B"), ("on-interface", "ether3")])]));
        assert!(go(lock.clone(), &mut two).unwrap_err().contains("2 seen"));
        assert!(go(json!({"kind":"lock-port","interface":"ether3","mac":"02:00:00:00:00:0C"}), &mut f).is_err());
        let mut nb = Fake::default();
        nb.answers.insert("/interface/ethernet/print".into(), Ok(vec![row(&[("name", "ether1")])]));
        assert!(go(json!({"kind":"lock-port","interface":"ether1","mac":"02:00:00:00:00:0A"}), &mut nb).unwrap_err().contains("not a bridge port"));
        for bad in [
            json!({"kind":"lock-port","interface":"ether3\"; /system/reboot","mac":"02:00:00:00:00:0A"}),
            json!({"kind":"lock-port","interface":"ether3","mac":"02:00:00:00:00:0A\" action=accept"}),
            json!({"kind":"lock-port","interface":"ether3","mac":"nope"}),
            json!({"kind":"lock-port","interface":"ether3"}),
            json!({"kind":"lock-port","interface":"ether3","mac":"02:00:00:00:00:0A","action":"accept"}),
            json!({"kind":"unlock-port","interface":"ether3 x"}),
        ] {
            assert!(go(bad.clone(), &mut f).is_err(), "{bad}");
        }
    }
}
