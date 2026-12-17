//! Wireless uplink between access points (docs/FEATURES.md "Wireless meshing"): this router gets a hidden uplink SSID
//! in its LAN bridge, and a second MikroTik AP joins it as a station-bridge (the UI gives a script for that AP:
//! src/ui/src/lib/meshlink.ts). tikontrol only changes the router it is connected to.
//!
//! Package detected on the router. Legacy `wireless`: a virtual AP with its own WPA2 security profile and a bridge
//! port. `wifi`: a virtual AP joined to the bridge through `datapath.bridge`. Everything carries `tik:mesh`, so the
//! undo removes exactly that. The passphrase is generated in the browser, sent once and never read back.

use crate::apply::{plan, Op, Plan, Risk};
use crate::intents::wifi::{detect, ifname, Pkg};
use crate::ros::cmd::Cmd;
use crate::ros::conn::Router;
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum M {
    /// A hidden uplink SSID on `radio` (a physical radio in a bridge) for a remote AP in station-bridge mode.
    WifiMeshUplink { radio: String, ssid: String, passphrase: String },
    RemoveWifiMeshUplink {},
}

const KINDS: &[&str] = &["wifi-mesh-uplink", "remove-wifi-mesh-uplink"];
pub const MESH_TAG: &str = "tik:mesh";
/// The uplink's interface (and, on legacy wireless, its security profile).
pub const MESH_IFACE: &str = "tik-mesh";
const PROF: &str = "/interface/wireless/security-profiles";
const PORT: &str = "/interface/bridge/port";

pub fn compile(v: &Value, r: &mut dyn Router) -> Option<Result<Plan, String>> {
    let kind = v.get("kind")?.as_str()?;
    if !KINDS.contains(&kind) {
        return None;
    }
    Some(serde_json::from_value::<M>(v.clone()).map_err(|e| format!("invalid {kind} intent: {e}")).and_then(|m| build(m, r)))
}

/// The uplink SSID goes into a script the user pastes on another router: letters, digits, `.`, `_` and `-` only.
pub fn uplink_ssid(s: &str) -> Result<String, String> {
    let ok = (1..=32).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    ok.then(|| s.to_string()).ok_or_else(|| "uplink SSID must be 1-32 letters, digits, '.', '_' or '-'".into())
}

/// Generated in the browser: 20-63 letters and digits (about 119 bits or more), safe inside a RouterOS script.
pub fn uplink_passphrase(s: &str) -> Result<String, String> {
    let ok = (20..=63).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric());
    ok.then(|| s.to_string()).ok_or_else(|| "uplink passphrase must be 20-63 letters and digits (use the generated one)".into())
}

fn is_true(v: &str) -> bool {
    v == "true" || v == "yes"
}

fn ours(r: &mut dyn Router, path: &str) -> Result<bool, String> {
    Ok(r.run(&Cmd::new(&format!("{path}/print")).proplist(&["comment"]).query("comment", MESH_TAG))?.iter().any(|x| x.get("comment").map(String::as_str) == Some(MESH_TAG)))
}

fn build(m: M, r: &mut dyn Router) -> Result<Plan, String> {
    match m {
        M::WifiMeshUplink { radio, ssid, passphrase } => {
            let (radio, ssid, pass) = (ifname(&radio)?, uplink_ssid(&ssid)?, uplink_passphrase(&passphrase)?);
            let pkg = detect(r)?;
            let w = pkg.path();
            if ours(r, w)? {
                return Err("a wireless uplink from tikontrol already exists: more access points can join the same one".into());
            }
            let (ssid_key, mode_key) = match pkg {
                Pkg::Wireless => ("ssid", "mode"),
                Pkg::Wifi => ("configuration.ssid", "configuration.mode"),
            };
            // every interface, compared in code (queries aren't trusted to filter)
            let mut keys = vec!["name", "master-interface", "disabled", ssid_key, mode_key];
            if pkg == Pkg::Wifi {
                keys.push("datapath.bridge");
            }
            let all = r.run(&Cmd::new(&format!("{w}/print")).proplist(&keys))?;
            if all.iter().any(|x| x.get("name").map(String::as_str) == Some(MESH_IFACE)) {
                return Err(format!("an interface named {MESH_IFACE} already exists: rename or remove it first"));
            }
            if all.iter().any(|x| x.get(ssid_key) == Some(&ssid)) {
                return Err(format!("{ssid} is already broadcast here: the uplink needs an SSID of its own"));
            }
            let row = all.iter().find(|x| x.get("name") == Some(&radio)).ok_or_else(|| format!("this router has no Wi-Fi interface {radio}"))?;
            if row.get("master-interface").is_some_and(|m| !m.is_empty()) {
                return Err(format!("{radio} is a virtual interface: pick a radio (a master interface)"));
            }
            if row.get(mode_key).is_some_and(|m| m.contains("station")) {
                return Err(format!("{radio} is a station (it joins another network): pick a radio that is an access point"));
            }
            let off = row.get("disabled").is_some_and(|v| is_true(v));
            let ports = r.run(&Cmd::new(&format!("{PORT}/print")).proplist(&["interface", "bridge"]).query("interface", &radio))?;
            let bridge = ports
                .iter()
                .find(|x| x.get("interface") == Some(&radio))
                .and_then(|x| x.get("bridge").cloned())
                .or_else(|| row.get("datapath.bridge").filter(|b| !b.is_empty()).cloned())
                .ok_or_else(|| format!("{radio} is not in a bridge: the uplink would not reach your LAN"))?;
            let bridge = ifname(&bridge)?;
            let mut ops = vec![];
            let mut undo = vec![];
            match pkg {
                Pkg::Wireless => {
                    ops.push(Op::add(PROF, vec![("name", MESH_IFACE.into()), ("mode", "dynamic-keys".into()), ("authentication-types", "wpa2-psk".into()), ("wpa2-pre-shared-key", pass), ("comment", MESH_TAG.into())]));
                    ops.push(Op::add(w, vec![("master-interface", radio.clone()), ("name", MESH_IFACE.into()), ("ssid", ssid.clone()), ("security-profile", MESH_IFACE.into()), ("hide-ssid", "yes".into()), ("default-forwarding", "yes".into()), ("disabled", "no".into()), ("comment", MESH_TAG.into())]));
                    ops.push(Op::add(PORT, vec![("bridge", bridge.clone()), ("interface", MESH_IFACE.into()), ("comment", MESH_TAG.into())]));
                    undo.push(Op::on(PORT, "remove", "comment", MESH_TAG, vec![]));
                    undo.push(Op::on(w, "remove", "comment", MESH_TAG, vec![]));
                    undo.push(Op::on(PROF, "remove", "comment", MESH_TAG, vec![]));
                }
                Pkg::Wifi => {
                    ops.push(Op::add(w, vec![("master-interface", radio.clone()), ("name", MESH_IFACE.into()), ("configuration.ssid", ssid.clone()), ("configuration.hide-ssid", "yes".into()), ("security.authentication-types", "wpa2-psk,wpa3-psk".into()), ("security.passphrase", pass), ("datapath.bridge", bridge.clone()), ("disabled", "no".into()), ("comment", MESH_TAG.into())]));
                    undo.push(Op::on(w, "remove", "comment", MESH_TAG, vec![]));
                }
            }
            let mut p = plan(format!("Wireless uplink {ssid} on {radio} for another access point"), Risk::High, ops, undo);
            p.warnings.push(format!("High risk: a device with this passphrase joins your LAN bridge {bridge} as if it were plugged in by cable, past client isolation and guest rules. Keep the script for the other access point private."));
            p.warnings.push(format!("tikontrol only changes this router. Run the script on the other access point yourself; it must be a MikroTik with the same Wi-Fi package ({}). Station-bridge does not work with other brands.", if pkg == Pkg::Wifi { "wifi" } else { "wireless" }));
            p.warnings.push(format!("{radio} restarts briefly and its clients reconnect. The uplink shares {radio}'s channel and airtime with its clients: each wireless hop roughly halves the speed."));
            p.warnings.push("Connect the other access point by cable to its own LAN only through this uplink, never also by cable to this network: two paths make a loop.".into());
            if off {
                p.warnings.push(format!("{radio} is turned off: the uplink only works once the radio is on."));
            }
            Ok(p)
        }
        M::RemoveWifiMeshUplink {} => {
            let pkg = detect(r)?;
            if !ours(r, pkg.path())? {
                return Err("only a wireless uplink set up by tikontrol can be removed here".into());
            }
            let mut ops = vec![];
            if ours(r, PORT)? {
                ops.push(Op::on(PORT, "remove", "comment", MESH_TAG, vec![]));
            }
            ops.push(Op::on(pkg.path(), "remove", "comment", MESH_TAG, vec![]));
            if pkg == Pkg::Wireless && ours(r, PROF)? {
                ops.push(Op::on(PROF, "remove", "comment", MESH_TAG, vec![]));
            }
            Ok(Plan {
                title: "Remove the wireless uplink for other access points".into(),
                risk: Risk::High,
                warnings: vec![
                    "Access points that reach your network through this uplink lose their connection, with every client on them.".into(),
                    "This can't be undone automatically: tikontrol never reads Wi-Fi passwords. Set the uplink up again (with a new passphrase, and the new script on each access point) to bring it back.".into(),
                ],
                ops,
                undo: vec![],
                revertible: false,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apply::{compile_value, revert_script};
    use crate::ros::queries::tests::{row, Fake};
    use serde_json::json;

    const PASS: &str = "Ab3dEf6hIj9kLm2nOp5qRs8t";

    fn legacy() -> Fake {
        let mut f = Fake::default();
        f.answers.insert("/interface/wireless/print".into(), Ok(vec![row(&[("name", "wlan1"), ("ssid", "Home"), ("mode", "ap-bridge"), ("disabled", "false")]), row(&[("name", "wlan2"), ("ssid", "Home"), ("mode", "ap-bridge"), ("disabled", "false")]), row(&[("name", "wlan3"), ("master-interface", "wlan2"), ("ssid", "Guest")])]));
        f.answers.insert("/interface/bridge/port/print".into(), Ok(vec![row(&[("interface", "ether2"), ("bridge", "bridge")]), row(&[("interface", "wlan2"), ("bridge", "bridge")])]));
        f
    }

    fn new_pkg() -> Fake {
        let mut f = Fake::default();
        f.answers.insert("/interface/wireless/print".into(), Err("no such command prefix".into()));
        f.answers.insert("/interface/wifi/print".into(), Ok(vec![row(&[("name", "wifi1"), ("configuration.ssid", "Home"), ("configuration.mode", "ap"), ("datapath.bridge", "bridge"), ("disabled", "true")]), row(&[("name", "wifi2"), ("configuration.mode", "station")])]));
        f
    }

    fn go(v: Value, f: &mut Fake) -> Result<Plan, String> {
        compile_value(&v, f)
    }

    #[test]
    fn legacy_uplink_adds_profile_virtual_ap_and_port_and_undo_removes_exactly_them() {
        let mut f = legacy();
        let p = go(json!({"kind": "wifi-mesh-uplink", "radio": "wlan2", "ssid": "tik-uplink", "passphrase": PASS}), &mut f).unwrap();
        assert_eq!(p.cli(), [
            r#"/interface/wireless/security-profiles/add name=tik-mesh mode=dynamic-keys authentication-types=wpa2-psk wpa2-pre-shared-key="********" comment=tik:mesh"#,
            "/interface/wireless/add master-interface=wlan2 name=tik-mesh ssid=tik-uplink security-profile=tik-mesh hide-ssid=yes default-forwarding=yes disabled=no comment=tik:mesh",
            "/interface/bridge/port/add bridge=bridge interface=tik-mesh comment=tik:mesh",
        ]);
        assert_eq!(p.undo_cli(), [
            r#"/interface/bridge/port/remove [find comment="tik:mesh"]"#,
            r#"/interface/wireless/remove [find comment="tik:mesh"]"#,
            r#"/interface/wireless/security-profiles/remove [find comment="tik:mesh"]"#,
        ]);
        assert_eq!(p.risk, Risk::High);
        assert!(p.revertible);
        assert!(!revert_script("m", &p).unwrap().contains(PASS));
        assert!(!p.cli().join(" ").contains(PASS));
        assert!(p.warnings[0].contains("bridge"));
    }

    #[test]
    fn wifi_package_uplink_joins_the_bridge_through_datapath() {
        let mut f = new_pkg();
        let p = go(json!({"kind": "wifi-mesh-uplink", "radio": "wifi1", "ssid": "uplink.5", "passphrase": PASS}), &mut f).unwrap();
        assert_eq!(p.cli(), [r#"/interface/wifi/add master-interface=wifi1 name=tik-mesh configuration.ssid=uplink.5 configuration.hide-ssid=yes security.authentication-types=wpa2-psk,wpa3-psk security.passphrase="********" datapath.bridge=bridge disabled=no comment=tik:mesh"#]);
        assert_eq!(p.undo_cli(), [r#"/interface/wifi/remove [find comment="tik:mesh"]"#]);
        assert!(p.warnings.iter().any(|w| w.contains("turned off")), "wifi1 is disabled");
        assert!(go(json!({"kind": "wifi-mesh-uplink", "radio": "wifi2", "ssid": "u", "passphrase": PASS}), &mut f).unwrap_err().contains("station"));
    }

    #[test]
    fn uplink_refuses_bad_input_and_unsafe_radios() {
        let mut f = legacy();
        let bad = |v: Value, f: &mut Fake| go(v, f).unwrap_err();
        for s in ["", "with space", "quote\"", "a;b", "x$y", &"a".repeat(33)] {
            assert!(bad(json!({"kind": "wifi-mesh-uplink", "radio": "wlan2", "ssid": s, "passphrase": PASS}), &mut f).contains("uplink SSID"), "{s}");
        }
        for p in ["short", "has space in it 1234567", "Ab3dEf6hIj9kLm2nOp5q\"", &"a".repeat(64)] {
            assert!(bad(json!({"kind": "wifi-mesh-uplink", "radio": "wlan2", "ssid": "up", "passphrase": p}), &mut f).contains("passphrase"), "{p}");
        }
        assert!(bad(json!({"kind": "wifi-mesh-uplink", "radio": "wlan3", "ssid": "up", "passphrase": PASS}), &mut f).contains("virtual"));
        assert!(bad(json!({"kind": "wifi-mesh-uplink", "radio": "wlan1", "ssid": "up", "passphrase": PASS}), &mut f).contains("not in a bridge"));
        assert!(bad(json!({"kind": "wifi-mesh-uplink", "radio": "wlan9", "ssid": "up", "passphrase": PASS}), &mut f).contains("no Wi-Fi interface"));
        assert!(bad(json!({"kind": "wifi-mesh-uplink", "radio": "wlan2", "ssid": "Guest", "passphrase": PASS}), &mut f).contains("already broadcast"));
        assert!(bad(json!({"kind": "wifi-mesh-uplink", "radio": "wlan2", "ssid": "up", "passphrase": PASS, "extra": 1}), &mut f).contains("invalid"));
        // only one uplink: more access points join the same one
        f.answers.insert("/interface/wireless/print".into(), Ok(vec![row(&[("name", "tik-mesh"), ("comment", "tik:mesh")]), row(&[("name", "wlan2")])]));
        assert!(bad(json!({"kind": "wifi-mesh-uplink", "radio": "wlan2", "ssid": "up", "passphrase": PASS}), &mut f).contains("already exists"));
        // someone else's interface with our name
        f.answers.insert("/interface/wireless/print".into(), Ok(vec![row(&[("name", "tik-mesh")]), row(&[("name", "wlan2")])]));
        assert!(bad(json!({"kind": "wifi-mesh-uplink", "radio": "wlan2", "ssid": "up", "passphrase": PASS}), &mut f).contains("named tik-mesh"));
        // no Wi-Fi at all
        let mut none = Fake::default();
        none.answers.insert("/interface/wireless/print".into(), Err("no such command prefix".into()));
        assert!(bad(json!({"kind": "wifi-mesh-uplink", "radio": "wlan2", "ssid": "up", "passphrase": PASS}), &mut none).contains("no Wi-Fi"));
    }

    #[test]
    fn remove_is_one_shot_and_only_ours() {
        let mut f = legacy();
        assert!(go(json!({"kind": "remove-wifi-mesh-uplink"}), &mut f).unwrap_err().contains("only a wireless uplink"));
        f.answers.insert("/interface/wireless/print".into(), Ok(vec![row(&[("name", "tik-mesh"), ("comment", "tik:mesh")]), row(&[("name", "wlan2")])]));
        f.answers.insert("/interface/bridge/port/print".into(), Ok(vec![row(&[("comment", "tik:mesh")])]));
        f.answers.insert("/interface/wireless/security-profiles/print".into(), Ok(vec![row(&[("comment", "tik:mesh")])]));
        let p = go(json!({"kind": "remove-wifi-mesh-uplink"}), &mut f).unwrap();
        assert_eq!(p.cli(), [
            r#"/interface/bridge/port/remove [find comment="tik:mesh"]"#,
            r#"/interface/wireless/remove [find comment="tik:mesh"]"#,
            r#"/interface/wireless/security-profiles/remove [find comment="tik:mesh"]"#,
        ]);
        assert!(!p.revertible && p.undo.is_empty());
        assert_eq!(p.risk, Risk::High);
    }

    #[test]
    fn other_kinds_are_not_ours() {
        assert!(compile(&json!({"kind": "wifi-guest"}), &mut Fake::default()).is_none());
    }
}
