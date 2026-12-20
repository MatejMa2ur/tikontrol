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

/// The bridge and the VLAN interfaces on top of it.
fn on_bridge(r: &mut dyn Router, bridge: &str) -> Result<Vec<String>, String> {
    let mut ifaces = vec![bridge.to_string()];
    ifaces.extend(print(r, "/interface/vlan", &["name", "interface"], Some(("interface", bridge)))?.into_iter().filter(|v| v.get("interface").is_some_and(|i| i == bridge)).filter_map(|v| v.get("name").cloned()));
    Ok(ifaces)
}

/// Enabled rows of `path` (DHCP servers or clients) on one of `ifaces`.
fn running_on(r: &mut dyn Router, path: &str, extra: &[&str], ifaces: &[String]) -> Result<Vec<crate::ros::conn::Row>, String> {
    let mut props = vec!["interface", "disabled"];
    props.extend_from_slice(extra);
    Ok(print(r, path, &props, None)?.into_iter().filter(|s| !truthy(s.get("disabled")) && s.get("interface").is_some_and(|i| ifaces.contains(i))).collect())
}

/// The bridge port this router's DHCP gateway was learned on: gateway → ARP → bridge host table.
fn gateway_port(r: &mut dyn Router, gateway: &str) -> Result<Option<String>, String> {
    if gateway.is_empty() {
        return Ok(None);
    }
    let arp = print(r, "/ip/arp", &["address", "mac-address"], Some(("address", gateway)))?;
    let Some(mac) = arp.iter().find(|a| a.get("address").is_some_and(|x| x == gateway)).and_then(|a| a.get("mac-address")).map(|m| m.to_ascii_uppercase()) else { return Ok(None) };
    let hosts = print(r, "/interface/bridge/host", &["mac-address", "on-interface", "local"], Some(("mac-address", &mac)))?;
    Ok(hosts.iter().find(|h| h.get("mac-address").is_some_and(|m| m.eq_ignore_ascii_case(&mac)) && !truthy(h.get("local"))).and_then(|h| h.get("on-interface")).cloned())
}

struct Port {
    id: String,
    name: String,
    trusted: bool,
    hw: bool,
    disabled: bool,
}

fn build(g: G, r: &mut dyn Router) -> Result<Plan, String> {
    let G::DhcpSnooping { bridge, enabled, trusted } = g;
    let bridge = ifname(&bridge)?;
    let row = print(r, BRIDGE, &["name", "dhcp-snooping"], Some(("name", &bridge)))?.into_iter().find(|b| b.get("name") == Some(&bridge)).ok_or_else(|| format!("no bridge named {bridge}"))?;
    if !row.contains_key("dhcp-snooping") {
        return Err("this RouterOS reports no dhcp-snooping setting on the bridge, so DHCP Guarding isn't available".into());
    }
    let was_on = truthy(row.get("dhcp-snooping"));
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
    // the bridge's ports as they are now; compared here too, so a query the router (or a test double) ignores can't
    // pull in other bridges. Dynamic ports (added by RouterOS, e.g. CAPsMAN or wifi) are left out of the change.
    let rows: Vec<_> = print(r, BPORT, &[".id", "interface", "bridge", "trusted", "hw", "dynamic", "disabled"], Some(("bridge", &bridge)))?.into_iter().filter(|p| p.get("bridge") == Some(&bridge)).collect();
    if let Some(d) = want.iter().find(|w| rows.iter().any(|p| p.get("interface") == Some(*w) && truthy(p.get("dynamic")))) {
        return Err(format!("{d} is a dynamic port (RouterOS manages it): it can't be marked trusted"));
    }
    let ports: Vec<Port> = rows
        .iter()
        .filter(|p| !truthy(p.get("dynamic")))
        .filter_map(|p| Some(Port { id: p.get(".id")?.clone(), name: p.get("interface")?.clone(), trusted: truthy(p.get("trusted")), hw: truthy(p.get("hw")), disabled: truthy(p.get("disabled")) }))
        .collect();
    if ports.is_empty() {
        return Err(format!("{bridge} has no ports"));
    }
    if let Some(bad) = want.iter().find(|w| !ports.iter().any(|p| p.name == **w)) {
        return Err(format!("{bad} is not a port of {bridge}"));
    }
    let ifaces = on_bridge(r, &bridge)?;
    let local = !running_on(r, "/ip/dhcp-server", &[], &ifaces)?.is_empty();
    // this router gets its own address by DHCP on the bridge: its server is behind a port, which must be trusted
    let clients = running_on(r, "/ip/dhcp-client", &["gateway", "dhcp-server"], &ifaces)?;
    // unless this router gave out that address itself: a container's veth on the bridge (tikontrol's own, for one) is
    // listed as a DHCP client too, and its server is not behind any port
    let own: Vec<String> = if clients.is_empty() { vec![] } else { print(r, "/ip/address", &["address"], None)?.iter().filter_map(|a| a.get("address")?.split('/').next().map(String::from)).collect() };
    let client = clients.into_iter().find(|c| !c.get("dhcp-server").is_some_and(|s| own.contains(s)));
    let gw_port = match &client {
        Some(c) => gateway_port(r, c.get("gateway").map_or("", String::as_str))?,
        None => None,
    };
    if want.is_empty() {
        if let Some(c) = &client {
            let on = c.get("interface").map_or(bridge.as_str(), String::as_str);
            return Err(match &gw_port {
                Some(gp) => format!("this router gets its address by DHCP on {on}: trust {gp}, the port its gateway is on, or the router loses its own address"),
                None => format!("this router gets its address by DHCP on {on}: trust the port toward its DHCP server, or the router loses its own address"),
            });
        }
        if !local {
            return Err(format!("this router serves no DHCP on {bridge} and no port is trusted: every device would lose DHCP. Mark the port toward your DHCP server trusted."));
        }
    }
    if !local && client.is_none() && !want.is_empty() && ports.iter().filter(|p| want.contains(&p.name)).all(|p| p.disabled) {
        return Err("every trusted port is disabled: DHCP offers could come in nowhere".into());
    }

    let (mut ops, mut undo) = (vec![], vec![]);
    for p in &ports {
        let now = want.contains(&p.name);
        if now != p.trusted {
            // keyed on the row's .id: exact, even if the interface is renamed in the meantime
            ops.push(Op::on(BPORT, "set", ".id", &p.id, vec![("trusted", yn(now))]));
            undo.insert(0, Op::on(BPORT, "set", ".id", &p.id, vec![("trusted", yn(p.trusted))]));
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
    p.warnings.push("Before you keep this change, renew a DHCP client (or plug in a new device) and check it gets an address: leases last longer than the 5-minute rollback window, so a mistake may only show later.".into());
    if let Some(gp) = gw_port.as_ref().filter(|gp| !want.contains(gp)) {
        p.warnings.push(format!("This router's own DHCP gateway is on {gp}, which you didn't trust: the router may lose its address at renewal."));
    }
    if !local && client.is_none() {
        p.warnings.push(format!("This router serves no DHCP on {bridge}: the addresses come from another router behind {list}. Check that this is the port toward it."));
    } else if want.is_empty() {
        p.warnings.push("Only this router's own DHCP server is answered; offers from every port are dropped.".into());
    }
    p.warnings.push("DHCP packets that already carry Option 82 (added by a switch or relay) may be dropped when they arrive on an untrusted port.".into());
    let hw: Vec<&str> = ports.iter().filter(|p| p.hw).map(|p| p.name.as_str()).collect();
    if !hw.is_empty() {
        p.warnings.push(format!("{} use{} hardware offload (hw=yes): a switch chip that can't snoop DHCP in hardware may send their traffic through the CPU. Check the throughput afterwards.", hw.join(", "), if hw.len() == 1 { "s" } else { "" }));
    }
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
                row(&[(".id", "*1"), ("interface", "ether1"), ("bridge", "bridge"), ("trusted", "false"), ("hw", "true")]),
                row(&[(".id", "*2"), ("interface", "ether2"), ("bridge", "bridge"), ("trusted", "true"), ("hw", "true")]),
                row(&[(".id", "*3"), ("interface", "ether3"), ("bridge", "bridge"), ("trusted", "false")]),
                row(&[(".id", "*4"), ("interface", "wifi1"), ("bridge", "bridge"), ("trusted", "true"), ("dynamic", "true")]),
                row(&[(".id", "*9"), ("interface", "ether9"), ("bridge", "other"), ("trusted", "false")]),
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
                r#"/interface/bridge/port/set [find .id="*1"] trusted=yes"#,
                r#"/interface/bridge/port/set [find .id="*2"] trusted=no"#,
                r#"/interface/bridge/set [find name="bridge"] dhcp-snooping=yes"#,
            ],
            "the dynamic wifi1 port is left alone"
        );
        assert_eq!(
            p.undo_cli(),
            [
                r#"/interface/bridge/set [find name="bridge"] dhcp-snooping=no"#,
                r#"/interface/bridge/port/set [find .id="*2"] trusted=yes"#,
                r#"/interface/bridge/port/set [find .id="*1"] trusted=no"#,
            ]
        );
        assert!(p.warnings.iter().any(|w| w.contains("serves no DHCP")), "no local server: point at the uplink");
        assert!(p.warnings.iter().any(|w| w.contains("renew a DHCP client")));
        assert!(p.warnings.iter().any(|w| w.contains("Option 82")));
        assert!(p.warnings.iter().any(|w| w.starts_with("ether1, ether2 use hardware offload")));
        assert!(p.warnings[0].starts_with("High risk"));

        // nothing to change
        let mut f = fake("true");
        assert!(compile(&json!({"kind":"dhcp-snooping","bridge":"bridge","enabled":true,"trusted":["ether2"]}), &mut f).unwrap().is_err());
        // a dynamic port can't be trusted
        let e = compile(&json!({"kind":"dhcp-snooping","bridge":"bridge","enabled":true,"trusted":["wifi1"]}), &mut fake("false")).unwrap().unwrap_err();
        assert!(e.contains("dynamic"), "{e}");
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
        assert_eq!(p.cli()[0], r#"/interface/bridge/port/set [find .id="*2"] trusted=no"#);
        assert!(p.warnings.iter().any(|w| w.contains("own DHCP server")));
    }

    #[test]
    fn a_dhcp_client_on_the_bridge_needs_its_gateway_port_trusted() {
        let mut f = fake("false");
        f.answers.insert("/ip/dhcp-client/print".into(), Ok(vec![row(&[("interface", "bridge"), ("disabled", "false"), ("gateway", "192.0.2.1")])]));
        f.answers.insert("/ip/arp/print".into(), Ok(vec![row(&[("address", "192.0.2.1"), ("mac-address", "02:00:00:00:00:01")])]));
        f.answers.insert("/interface/bridge/host/print".into(), Ok(vec![row(&[("mac-address", "02:00:00:00:00:01"), ("on-interface", "ether3")])]));
        // even with a DHCP server of its own on the bridge
        f.answers.insert("/ip/dhcp-server/print".into(), Ok(vec![row(&[("interface", "bridge"), ("disabled", "false")])]));
        let e = compile(&json!({"kind":"dhcp-snooping","bridge":"bridge","enabled":true,"trusted":[]}), &mut f).unwrap().unwrap_err();
        assert!(e.contains("trust ether3"), "{e}");
        let p = compile(&json!({"kind":"dhcp-snooping","bridge":"bridge","enabled":true,"trusted":["ether1"]}), &mut f).unwrap().unwrap();
        assert!(p.warnings.iter().any(|w| w.contains("gateway is on ether3")));
        // a container on the bridge that got its address from this router doesn't count, another server's client still does
        f.answers.insert("/ip/address/print".into(), Ok(vec![row(&[("address", "192.0.2.254/24")])]));
        let local = row(&[("interface", "bridge"), ("disabled", "false"), ("gateway", "192.0.2.254"), ("dhcp-server", "192.0.2.254")]);
        f.answers.insert("/ip/dhcp-client/print".into(), Ok(vec![local.clone()]));
        assert!(compile(&json!({"kind":"dhcp-snooping","bridge":"bridge","enabled":true,"trusted":[]}), &mut f).unwrap().is_ok());
        f.answers.insert("/ip/dhcp-client/print".into(), Ok(vec![local, row(&[("interface", "bridge"), ("disabled", "false"), ("gateway", "192.0.2.1"), ("dhcp-server", "192.0.2.1")])]));
        assert!(compile(&json!({"kind":"dhcp-snooping","bridge":"bridge","enabled":true,"trusted":[]}), &mut f).unwrap().unwrap_err().contains("trust ether3"));
        // a disabled client doesn't count
        f.answers.insert("/ip/dhcp-client/print".into(), Ok(vec![row(&[("interface", "bridge"), ("disabled", "true")])]));
        assert!(compile(&json!({"kind":"dhcp-snooping","bridge":"bridge","enabled":true,"trusted":[]}), &mut f).unwrap().is_ok());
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
