//! DHCP Guarding (docs/FEATURES.md, Networks): the bridge drops DHCP offers that arrive on ports not marked
//! trusted, so a rogue DHCP server (a misconfigured home router plugged into a wall socket) can't hand out
//! addresses. RouterOS: `/interface/bridge set <bridge> dhcp-snooping=yes` and `trusted=yes` on the bridge
//! ports toward the real DHCP server (uplinks).
//!
//! The intent sets exactly the trusted flags it is given on that bridge's ports (true for the listed ones,
//! false for the rest) and turns snooping on; the undo puts back every flag and the bridge setting as read.
//! Turning it off only sets `dhcp-snooping=no`, the trusted flags stay as they are. Both directions are
//! feature-detected: a RouterOS that reports no `dhcp-snooping` on the bridge is refused.

use super::networks::{ifname, print, truthy};
use crate::apply::{plan, yn, Op, Plan, Risk};
use crate::ros::conn::Router;
use serde::Deserialize;

const BRIDGE: &str = "/interface/bridge";
const BPORT: &str = "/interface/bridge/port";
const MAX_TRUSTED: usize = 64;

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum G {
    DhcpSnooping {
        bridge: String,
        enabled: bool,
        #[serde(default)]
        trusted: Vec<String>,
    },
}

pub fn compile(v: &serde_json::Value, r: &mut dyn Router) -> Option<Result<Plan, String>> {
    let kind = v.get("kind")?.as_str()?;
    if kind != "dhcp-snooping" {
        return None;
    }
    Some(serde_json::from_value::<G>(v.clone()).map_err(|e| format!("invalid {kind} intent: {e}")).and_then(|g| build(g, r)))
}

/// Whether this router serves DHCP itself on the bridge, directly or on a VLAN interface on top of it.
fn serves_dhcp(r: &mut dyn Router, bridge: &str) -> Result<bool, String> {
    let mut ifaces = vec![bridge.to_string()];
    ifaces.extend(print(r, "/interface/vlan", &["name", "interface"], Some(("interface", bridge)))?.into_iter().filter(|v| v.get("interface").is_some_and(|i| i == bridge)).filter_map(|v| v.get("name").cloned()));
    Ok(print(r, "/ip/dhcp-server", &["interface", "disabled"], None)?.iter().any(|s| !truthy(s.get("disabled")) && s.get("interface").is_some_and(|i| ifaces.contains(i))))
}

fn build(g: G, r: &mut dyn Router) -> Result<Plan, String> {
    let G::DhcpSnooping { bridge, enabled, trusted } = g;
    let bridge = ifname(&bridge)?;
    let row = print(r, BRIDGE, &["name", "dhcp-snooping"], Some(("name", &bridge)))?.into_iter().find(|b| b.get("name") == Some(&bridge)).ok_or_else(|| format!("no bridge named {bridge}"))?;
    let was_on = truthy(row.get("dhcp-snooping"));
    if !row.contains_key("dhcp-snooping") {
        return Err("this RouterOS reports no dhcp-snooping setting on the bridge, so DHCP Guarding isn't available".into());
    }
    let set_bridge = |on: bool| Op::on(BRIDGE, "set", "name", &bridge, vec![("dhcp-snooping", yn(on))]);

    if !enabled {
        if !was_on || !trusted.is_empty() {
            return Err(if was_on { "give no trusted ports when turning DHCP Guarding off".into() } else { format!("DHCP Guarding is already off on {bridge}") });
        }
        let mut p = plan(format!("DHCP Guarding off on {bridge}"), Risk::Medium, vec![set_bridge(false)], vec![set_bridge(true)]);
        p.warnings.push(format!("Any device on {bridge} can answer DHCP again: a rogue DHCP server could hand out wrong addresses, gateways or DNS."));
        return Ok(p);
    }

    if trusted.len() > MAX_TRUSTED {
        return Err(format!("at most {MAX_TRUSTED} trusted ports"));
    }
    let mut want: Vec<String> = vec![];
    for t in &trusted {
        let t = ifname(t)?;
        if !want.contains(&t) {
            want.push(t);
        }
    }
    // the bridge's ports as they are now; compared here too, so a query the router (or a test double) ignores can't pull in other bridges
    let ports: Vec<(String, bool)> = print(r, BPORT, &["interface", "bridge", "trusted"], Some(("bridge", &bridge)))?
        .into_iter()
        .filter(|p| p.get("bridge") == Some(&bridge))
        .filter_map(|p| Some((p.get("interface")?.clone(), truthy(p.get("trusted")))))
        .collect();
    if ports.is_empty() {
        return Err(format!("{bridge} has no ports"));
    }
    if let Some(bad) = want.iter().find(|w| !ports.iter().any(|(i, _)| i == *w)) {
        return Err(format!("{bad} is not a port of {bridge}"));
    }
    let local = serves_dhcp(r, &bridge)?;
    if want.is_empty() && !local {
        return Err(format!("this router serves no DHCP on {bridge} and no port is trusted: every device would lose DHCP. Mark the port toward your DHCP server trusted."));
    }

    let (mut ops, mut undo) = (vec![], vec![]);
    for (ifn, was) in &ports {
        let now = want.contains(ifn);
        if now != *was {
            ops.push(Op::on(BPORT, "set", "interface", ifn, vec![("trusted", yn(now))]));
            undo.insert(0, Op::on(BPORT, "set", "interface", ifn, vec![("trusted", yn(*was))]));
        }
    }
    if !was_on {
        // trust first, then guard: the DHCP server's port is never untrusted while snooping is on
        ops.push(set_bridge(true));
        undo.insert(0, set_bridge(false));
    }
    if ops.is_empty() {
        return Err(format!("DHCP Guarding on {bridge} already trusts exactly these ports"));
    }
    let list = if want.is_empty() { "no ports".to_string() } else { want.join(", ") };
    let mut p = plan(format!("DHCP Guarding on {bridge}: trust {list}"), Risk::High, ops, undo);
    p.warnings.push(format!("High risk: {bridge} drops DHCP offers that arrive on an untrusted port. If your DHCP server is behind a port that isn't trusted, devices stop getting addresses (new devices at once, the others when their lease runs out)."));
    if !local {
        p.warnings.push(format!("This router serves no DHCP on {bridge}: the addresses come from another router behind {list}. Check that this is the port toward it."));
    } else if want.is_empty() {
        p.warnings.push("Only this router's own DHCP server is answered; offers from every port are dropped.".into());
    }
    p.warnings.push("A switch chip that can't snoop DHCP in hardware may send this bridge's traffic through the CPU: check the throughput afterwards.".into());
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ros::queries::tests::{row, Fake};
    use serde_json::json;

    fn fake(snooping: &str) -> Fake {
        let mut f = Fake::default();
        f.answers.insert("/interface/bridge/print".into(), Ok(vec![row(&[("name", "bridge"), ("dhcp-snooping", snooping)]), row(&[("name", "other"), ("dhcp-snooping", "false")])]));
        f.answers.insert(
            "/interface/bridge/port/print".into(),
            Ok(vec![
                row(&[("interface", "ether1"), ("bridge", "bridge"), ("trusted", "false")]),
                row(&[("interface", "ether2"), ("bridge", "bridge"), ("trusted", "true")]),
                row(&[("interface", "ether3"), ("bridge", "bridge"), ("trusted", "false")]),
                row(&[("interface", "ether9"), ("bridge", "other"), ("trusted", "false")]),
            ]),
        );
        f
    }

    #[test]
    fn turns_on_with_trusted_ports_and_undoes_exactly() {
        let mut f = fake("false");
        let p = compile(&json!({"kind":"dhcp-snooping","bridge":"bridge","enabled":true,"trusted":["ether1"]}), &mut f).unwrap().unwrap();
        assert_eq!(p.risk, Risk::High);
        assert_eq!(
            p.cli(),
            [
                r#"/interface/bridge/port/set [find interface="ether1"] trusted=yes"#,
                r#"/interface/bridge/port/set [find interface="ether2"] trusted=no"#,
                r#"/interface/bridge/set [find name="bridge"] dhcp-snooping=yes"#,
            ]
        );
        assert_eq!(
            p.undo_cli(),
            [
                r#"/interface/bridge/set [find name="bridge"] dhcp-snooping=no"#,
                r#"/interface/bridge/port/set [find interface="ether2"] trusted=yes"#,
                r#"/interface/bridge/port/set [find interface="ether1"] trusted=no"#,
            ]
        );
        assert!(p.warnings.iter().any(|w| w.contains("serves no DHCP")), "no local server: point at the uplink");
        assert!(p.warnings[0].starts_with("High risk"));

        // nothing to change
        let mut f = fake("true");
        assert!(compile(&json!({"kind":"dhcp-snooping","bridge":"bridge","enabled":true,"trusted":["ether2"]}), &mut f).unwrap().is_err());
    }

    #[test]
    fn needs_a_dhcp_server_or_a_trusted_port() {
        let mut f = fake("false");
        let e = compile(&json!({"kind":"dhcp-snooping","bridge":"bridge","enabled":true,"trusted":[]}), &mut f).unwrap().unwrap_err();
        assert!(e.contains("lose DHCP"), "{e}");
        // the router serves DHCP on a VLAN on the bridge: no trusted port is fine
        f.answers.insert("/interface/vlan/print".into(), Ok(vec![row(&[("name", "vlan10"), ("interface", "bridge")])]));
        f.answers.insert("/ip/dhcp-server/print".into(), Ok(vec![row(&[("interface", "vlan10"), ("disabled", "false")])]));
        let p = compile(&json!({"kind":"dhcp-snooping","bridge":"bridge","enabled":true}), &mut f).unwrap().unwrap();
        assert_eq!(p.cli()[0], r#"/interface/bridge/port/set [find interface="ether2"] trusted=no"#);
        assert!(p.warnings.iter().any(|w| w.contains("own DHCP server")));
    }

    #[test]
    fn off_is_exact_and_feature_detected() {
        let mut f = fake("true");
        let p = compile(&json!({"kind":"dhcp-snooping","bridge":"bridge","enabled":false}), &mut f).unwrap().unwrap();
        assert_eq!(p.cli(), [r#"/interface/bridge/set [find name="bridge"] dhcp-snooping=no"#]);
        assert_eq!(p.undo_cli(), [r#"/interface/bridge/set [find name="bridge"] dhcp-snooping=yes"#]);
        assert!(compile(&json!({"kind":"dhcp-snooping","bridge":"bridge","enabled":false}), &mut fake("false")).unwrap().is_err(), "already off");

        let mut old = Fake::default();
        old.answers.insert("/interface/bridge/print".into(), Ok(vec![row(&[("name", "bridge")])]));
        assert!(compile(&json!({"kind":"dhcp-snooping","bridge":"bridge","enabled":true,"trusted":["ether1"]}), &mut old).unwrap().unwrap_err().contains("no dhcp-snooping"));
    }

    #[test]
    fn rejects_hostile_or_foreign_input() {
        for bad in [
            json!({"kind":"dhcp-snooping","bridge":"bridge\"; /system/reboot","enabled":true,"trusted":["ether1"]}),
            json!({"kind":"dhcp-snooping","bridge":"bridge","enabled":true,"trusted":["ether1 trusted=no"]}),
            json!({"kind":"dhcp-snooping","bridge":"bridge","enabled":true,"trusted":["ether9"]}),
            json!({"kind":"dhcp-snooping","bridge":"nope","enabled":true,"trusted":["ether1"]}),
            json!({"kind":"dhcp-snooping","bridge":"bridge","enabled":true,"trusted":["ether1"],"option82":true}),
            json!({"kind":"dhcp-snooping","bridge":"bridge","enabled":false,"trusted":["ether1"]}),
            json!({"kind":"dhcp-snooping","bridge":"bridge"}),
        ] {
            assert!(compile(&bad, &mut fake("true")).unwrap().is_err(), "{bad}");
        }
    }
}
