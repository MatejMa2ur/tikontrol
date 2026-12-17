//! Wi-Fi access control beyond the SSID editor (docs/FEATURES.md "Lock client to AP" and "WPA2/WPA3-Enterprise").
//! Both Wi-Fi packages, detected on the router like the per-client intents in wifi.rs.
//!
//! - `wifi-ap-lock`: a client may only join one interface (an access point or radio): an accept entry for its MAC on
//!   that interface and a reject entry for the same MAC everywhere else, both tagged `tik:aplock:<MAC>`, on top of the
//!   access list (first match wins). The undo removes them and puts back any earlier lock exactly.
//! - `wifi-enterprise`: interfaces switch to 802.1X (WPA2/WPA3-Enterprise) against a RADIUS server, and the VLAN
//!   comes from the RADIUS reply. The RADIUS shared secret is written to `/radius` only: it is masked in every CLI
//!   rendering (SECRET_KEYS), never read back, never in the undo, and MCP refuses intents that carry it.

use crate::apply::{ipv4, norm_mac, plan, Op, Plan, Risk};
use crate::intents::wifi::{acl_keys, detect, ifname, readd, set_fields, Pkg};
use crate::ros::cmd::{valid_value, Cmd};
use crate::ros::conn::{Router, Row};
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum S {
    /// Pin a Wi-Fi client to one interface (AP or radio).
    WifiApLock { mac: String, interface: String },
    RemoveWifiApLock { mac: String },
    /// WPA2/WPA3-Enterprise on these interfaces. `secret` is needed only when the router has no RADIUS entry for
    /// `radius` with service wireless yet; `vlan` is the VLAN for users the RADIUS reply gives none.
    WifiEnterprise {
        interfaces: Vec<String>,
        radius: String,
        #[serde(default)]
        secret: Option<String>,
        #[serde(default)]
        vlan: Option<u16>,
    },
    /// Back to a pre-shared key: legacy interfaces take `security_profile` (an existing profile), the wifi package
    /// takes `security` (wpa2, wpa2-wpa3 or wpa3; the passphrase already stored on the interface is used again).
    RemoveWifiEnterprise {
        interfaces: Vec<String>,
        #[serde(default)]
        security_profile: Option<String>,
        #[serde(default)]
        security: Option<String>,
    },
}

const KINDS: &[&str] = &["wifi-ap-lock", "remove-wifi-ap-lock", "wifi-enterprise", "remove-wifi-enterprise"];

pub fn compile(v: &Value, r: &mut dyn Router) -> Option<Result<Plan, String>> {
    let kind = v.get("kind")?.as_str()?;
    if !KINDS.contains(&kind) {
        return None;
    }
    Some(serde_json::from_value::<S>(v.clone()).map_err(|e| format!("invalid {kind} intent: {e}")).and_then(|s| build(s, r)))
}

/// The tag of a client's AP lock.
pub fn lock_tag(mac: &str) -> String {
    format!("tik:aplock:{mac}")
}

/// Legacy security profile used by every Enterprise interface (no key in it: the keys come from RADIUS).
pub const EAP_PROFILE: &str = "tik-eap";
const EAP_TAG: &str = "tik:eap";
const PROFILES: &str = "/interface/wireless/security-profiles";

fn secret(s: &str) -> Result<String, String> {
    let ok = (8..=64).contains(&s.len()) && valid_value(s) && s.bytes().all(|b| (0x20..0x7f).contains(&b));
    ok.then(|| s.to_string()).ok_or_else(|| "the RADIUS secret must be 8-64 printable ASCII characters".into())
}

fn psk_types(sec: &str) -> Result<&'static str, String> {
    match sec {
        "wpa2" => Ok("wpa2-psk"),
        "wpa2-wpa3" => Ok("wpa2-psk,wpa3-psk"),
        "wpa3" => Ok("wpa3-psk"),
        _ => Err("security must be wpa2, wpa2-wpa3 or wpa3".into()),
    }
}

fn names(r: &mut dyn Router, pkg: Pkg) -> Result<Vec<String>, String> {
    Ok(r.run(&Cmd::new(&format!("{}/print", pkg.path())).proplist(&["name"]))?.into_iter().filter_map(|x| x.get("name").cloned()).collect())
}

fn interfaces(r: &mut dyn Router, pkg: Pkg, ifs: &[String]) -> Result<Vec<String>, String> {
    if ifs.is_empty() || ifs.len() > 8 {
        return Err("pick 1-8 Wi-Fi interfaces".into());
    }
    let have = names(r, pkg)?;
    let mut out: Vec<String> = vec![];
    for i in ifs {
        let i = ifname(i)?;
        if !have.contains(&i) {
            return Err(format!("this router has no Wi-Fi interface {i} ({})", pkg.path()));
        }
        if !out.contains(&i) {
            out.push(i);
        }
    }
    Ok(out)
}

/// Access-list rows tagged `c`, compared in code (a query filter is not trusted to have applied).
fn tagged(r: &mut dyn Router, pkg: Pkg, keys: &[&str], c: &str) -> Result<Vec<Row>, String> {
    let mut k = keys.to_vec();
    if !k.contains(&"comment") {
        k.push("comment");
    }
    Ok(r.run(&Cmd::new(&format!("{}/print", pkg.acl())).proplist(&k).query("comment", c))?.into_iter().filter(|x| x.get("comment").map(String::as_str) == Some(c)).collect())
}

/// The first access-list row that is not one of ours: new entries go before it (first match wins).
fn anchor(r: &mut dyn Router, pkg: Pkg, c: &str) -> Result<Option<String>, String> {
    let rows = r.run(&Cmd::new(&format!("{}/print", pkg.acl())).proplist(&[".id", "comment"]))?;
    Ok(rows.into_iter().find(|x| x.get("comment").map(String::as_str) != Some(c)).and_then(|x| x.get(".id").cloned()))
}

fn verdict(pkg: Pkg, ok: bool) -> Vec<(&'static str, String)> {
    let yn = crate::apply::yn;
    match pkg {
        Pkg::Wireless => vec![("authentication", yn(ok)), ("forwarding", yn(ok))],
        Pkg::Wifi => vec![("action", if ok { "accept" } else { "reject" }.into())],
    }
}

/// The two access-list entries of an AP lock, in order: accept on `ifn`, then reject everywhere else.
pub fn lock_entries(pkg: Pkg, mac: &str, ifn: &str, before: Option<&str>) -> Vec<Op> {
    let c = lock_tag(mac);
    let mut accept = vec![("mac-address", mac.to_string()), ("interface", ifn.to_string())];
    accept.extend(verdict(pkg, true));
    accept.push(("comment", c.clone()));
    let mut reject = vec![("mac-address", mac.to_string())];
    reject.extend(verdict(pkg, false));
    reject.push(("comment", c));
    if let Some(id) = before {
        accept.push(("place-before", id.to_string()));
        reject.push(("place-before", id.to_string()));
    }
    vec![Op::add(pkg.acl(), accept), Op::add(pkg.acl(), reject)]
}

fn build(s: S, r: &mut dyn Router) -> Result<Plan, String> {
    match s {
        S::WifiApLock { mac, interface } => {
            let (mac, ifn) = (norm_mac(&mac)?, ifname(&interface)?);
            let pkg = detect(r)?;
            if !names(r, pkg)?.contains(&ifn) {
                return Err(format!("this router has no Wi-Fi interface {ifn} ({})", pkg.path()));
            }
            // first match wins: another tikontrol entry for the device would hide the lock, or be hidden by it
            for (tag, what) in [("vlan", "a VLAN override"), ("acl", "an allow/deny rule"), ("ppsk", "its own password")] {
                if !tagged(r, pkg, &["mac-address"], &format!("tik:{tag}:{mac}"))?.is_empty() {
                    return Err(format!("{mac} already has {what} from tikontrol: remove it first (the router only uses the first matching access-list entry)"));
                }
            }
            let c = lock_tag(&mac);
            let keys = acl_keys(pkg);
            let old = tagged(r, pkg, &keys, &c)?;
            let before = anchor(r, pkg, &c)?;
            let mut ops = vec![Op::on(pkg.acl(), "remove", "comment", &c, vec![])];
            ops.extend(lock_entries(pkg, &mac, &ifn, before.as_deref()));
            let mut undo = vec![Op::on(pkg.acl(), "remove", "comment", &c, vec![])];
            undo.extend(readd(pkg.acl(), &keys, &old));
            let mut p = plan(format!("Lock {mac} to {ifn}"), Risk::Medium, ops, undo);
            p.warnings.push(format!("{mac} can only join {ifn}: it is refused on every other radio, band and virtual AP of this router, even where its signal is better. Out of {ifn}'s range it has no Wi-Fi."));
            p.warnings.push("Devices that randomise their Wi-Fi MAC per network (private addresses) get a new MAC and are not locked: turn that off for this network on the device.".into());
            if pkg == Pkg::Wifi {
                p.warnings.push("On a CAPsMAN controller the access list applies to the managed APs too; other APs that manage their own Wi-Fi are not affected.".into());
            }
            Ok(p)
        }
        S::RemoveWifiApLock { mac } => {
            let mac = norm_mac(&mac)?;
            let pkg = detect(r)?;
            let c = lock_tag(&mac);
            let keys = acl_keys(pkg);
            let old = tagged(r, pkg, &keys, &c)?;
            if old.is_empty() {
                return Err(format!("{mac} is not locked to an access point by tikontrol"));
            }
            Ok(plan(format!("Unlock {mac} from its access point"), Risk::Low, vec![Op::on(pkg.acl(), "remove", "comment", &c, vec![])], readd(pkg.acl(), &keys, &old)))
        }
        S::WifiEnterprise { interfaces: ifs, radius, secret: sec, vlan } => {
            let addr = ipv4(&radius)?.to_string();
            if let Some(v) = vlan {
                if !(1..=4094).contains(&v) {
                    return Err("VLAN ID must be 1-4094".into());
                }
            }
            let sec = sec.filter(|s| !s.is_empty()).map(|s| secret(&s)).transpose()?;
            let pkg = detect(r)?;
            let ifs = interfaces(r, pkg, &ifs)?;
            let (mut ops, mut undo) = (vec![], vec![]);
            let mut warnings = vec![];
            // RADIUS: use the router's entry for this server if it serves Wi-Fi already, else add one (needs the secret)
            let rad = r.run(&Cmd::new("/radius/print").proplist(&["address", "service", "disabled", "comment"]))?;
            let on = |x: &Row| x.get("address").map(String::as_str) == Some(addr.as_str());
            let serves = rad.iter().filter(|x| on(x)).any(|x| x.get("service").is_some_and(|s| s.split(',').any(|v| v == "wireless")) && !x.get("disabled").is_some_and(|d| d == "true" || d == "yes"));
            let c = format!("tik:radius:{addr}");
            if !serves {
                if rad.iter().any(on) {
                    return Err(format!("the router has a RADIUS entry for {addr} that doesn't serve Wi-Fi: add the wireless service to it, or use another server"));
                }
                let sec = sec.ok_or("give the RADIUS shared secret: the router has no RADIUS server at that address for Wi-Fi yet")?;
                ops.push(Op::add("/radius", vec![("address", addr.clone()), ("secret", sec), ("service", "wireless".into()), ("comment", c.clone())]));
                warnings.push("The shared secret goes to the router only: tikontrol doesn't store it, show it or put it in the revert job.".into());
            } else if sec.is_some() {
                warnings.push(format!("The router already has a RADIUS server {addr} for Wi-Fi: its own secret is kept, the one given here is not used."));
            }
            match pkg {
                Pkg::Wireless => {
                    // one shared profile without keys; created once, left alone when it is there
                    let have = r.run(&Cmd::new(&format!("{PROFILES}/print")).proplist(&["name"]))?.iter().any(|x| x.get("name").map(String::as_str) == Some(EAP_PROFILE));
                    if !have {
                        ops.push(Op::add(PROFILES, vec![("name", EAP_PROFILE.into()), ("mode", "dynamic-keys".into()), ("authentication-types", "wpa2-eap".into()), ("eap-methods", "passthrough".into()), ("comment", EAP_TAG.into())]));
                    }
                    let mut back = vec![];
                    for i in &ifs {
                        let mut f = vec![("security-profile", Some(EAP_PROFILE.to_string())), ("vlan-mode", Some("use-tag".to_string()))];
                        if let Some(v) = vlan {
                            f.push(("vlan-id", Some(v.to_string())));
                        }
                        let (o, u) = set_fields(r, "/interface/wireless", i, f)?;
                        ops.extend(o);
                        back.extend(u);
                    }
                    undo.extend(back);
                    if !have {
                        undo.push(Op::on(PROFILES, "remove", "comment", EAP_TAG, vec![]));
                    }
                    warnings.push("Legacy wireless offers WPA2-Enterprise only (no WPA3-Enterprise). The VLAN comes from the Mikrotik-Wireless-VLANID attribute in the RADIUS reply.".into());
                }
                Pkg::Wifi => {
                    let mut no_bridge = vec![];
                    for i in &ifs {
                        let cur = r.run(&Cmd::new("/interface/wifi/print").proplist(&["name", "datapath.bridge"]).query("name", i))?;
                        if cur.iter().find(|x| x.get("name") == Some(i)).and_then(|x| x.get("datapath.bridge")).is_none_or(|b| b.is_empty()) {
                            no_bridge.push(i.clone());
                        }
                        let mut f = vec![("security.authentication-types", Some("wpa2-eap,wpa3-eap".to_string()))];
                        if let Some(v) = vlan {
                            f.push(("datapath.vlan-id", Some(v.to_string())));
                        }
                        let (o, u) = set_fields(r, "/interface/wifi", i, f)?;
                        ops.extend(o);
                        undo.extend(u);
                    }
                    if !no_bridge.is_empty() {
                        warnings.push(format!("{} has no datapath bridge: the wifi package only applies a RADIUS VLAN to a dynamic bridge port, so set datapath.bridge for it first.", no_bridge.join(", ")));
                    }
                    warnings.push("The VLAN comes from the RADIUS reply (Tunnel-Private-Group-ID or Mikrotik-Wireless-VLANID).".into());
                }
            }
            if !serves {
                undo.push(Op::on("/radius", "remove", "comment", &c, vec![]));
            }
            warnings.insert(0, format!("High risk: every client on {} disconnects and can only join again with a username and password (or certificate) the RADIUS server at {addr} accepts. If the server doesn't answer, nobody joins.", ifs.join(", ")));
            warnings.push(match vlan {
                Some(v) => format!("Users the RADIUS reply gives no VLAN land on VLAN {v}. Every VLAN the server hands out needs a network (address and DHCP) and bridge VLAN filtering, tagged on the Wi-Fi interface; otherwise those users get no address."),
                None => "Users the RADIUS reply gives no VLAN stay on the interface's own network. Every VLAN the server hands out needs a network (address and DHCP) and bridge VLAN filtering, tagged on the Wi-Fi interface.".into(),
            });
            let mut p = plan(format!("WPA-Enterprise on {} (RADIUS {addr})", ifs.join(", ")), Risk::High, ops, undo);
            p.warnings = warnings;
            Ok(p)
        }
        S::RemoveWifiEnterprise { interfaces: ifs, security_profile, security } => {
            let pkg = detect(r)?;
            let ifs = interfaces(r, pkg, &ifs)?;
            let (mut ops, mut undo) = (vec![], vec![]);
            match pkg {
                Pkg::Wireless => {
                    let prof = ifname(security_profile.as_deref().unwrap_or_default()).map_err(|_| "pick the security profile (with the Wi-Fi password) to go back to".to_string())?;
                    if prof == EAP_PROFILE || !r.run(&Cmd::new(&format!("{PROFILES}/print")).proplist(&["name"]))?.iter().any(|x| x.get("name") == Some(&prof)) {
                        return Err(format!("no security profile {prof} to go back to"));
                    }
                    for i in &ifs {
                        let (o, u) = set_fields(r, "/interface/wireless", i, vec![("security-profile", Some(prof.clone()))])?;
                        ops.extend(o);
                        undo.extend(u);
                    }
                }
                Pkg::Wifi => {
                    let t = psk_types(security.as_deref().unwrap_or_default())?;
                    for i in &ifs {
                        let (o, u) = set_fields(r, "/interface/wifi", i, vec![("security.authentication-types", Some(t.to_string()))])?;
                        ops.extend(o);
                        undo.extend(u);
                    }
                }
            }
            let mut p = plan(format!("Wi-Fi password instead of Enterprise on {}", ifs.join(", ")), Risk::High, ops, undo);
            p.warnings.push("High risk: every client disconnects and must join with the Wi-Fi password. The password is the one already stored on the router; tikontrol never reads it, so check you know it.".into());
            p.warnings.push("The RADIUS server entry stays (remove it under Profiles → RADIUS if nothing else uses it).".into());
            Ok(p)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apply::{compile_value, revert_script};
    use crate::ros::queries::tests::{row, Fake};
    use serde_json::json;

    fn go(v: Value, f: &mut Fake) -> Result<Plan, String> {
        compile_value(&v, f)
    }

    fn legacy() -> Fake {
        let mut f = Fake::default();
        f.answers.insert("/interface/wireless/print".into(), Ok(vec![row(&[("name", "wlan1"), ("security-profile", "home"), ("vlan-mode", "no-tag"), ("vlan-id", "1")])]));
        f
    }

    fn new_pkg() -> Fake {
        let mut f = Fake::default();
        f.answers.insert("/interface/wireless/print".into(), Err("no such command prefix".into()));
        f.answers.insert("/interface/wifi/print".into(), Ok(vec![row(&[("name", "wifi1"), ("security.authentication-types", "wpa2-psk,wpa3-psk"), ("datapath.bridge", "bridge")])]));
        f
    }

    #[test]
    fn ap_lock_accepts_on_one_interface_and_rejects_elsewhere_on_both_packages() {
        let v = json!({"kind": "wifi-ap-lock", "mac": "02:00:00:aa:bb:01", "interface": "wlan1"});
        let mut f = legacy();
        f.answers.insert("/interface/wireless/access-list/print".into(), Ok(vec![row(&[(".id", "*7"), ("comment", "user rule")])]));
        let p = go(v, &mut f).unwrap();
        assert_eq!(p.cli(), [
            r#"/interface/wireless/access-list/remove [find comment="tik:aplock:02:00:00:AA:BB:01"]"#,
            "/interface/wireless/access-list/add mac-address=02:00:00:AA:BB:01 interface=wlan1 authentication=yes forwarding=yes comment=tik:aplock:02:00:00:AA:BB:01 place-before=*7",
            "/interface/wireless/access-list/add mac-address=02:00:00:AA:BB:01 authentication=no forwarding=no comment=tik:aplock:02:00:00:AA:BB:01 place-before=*7",
        ]);
        assert_eq!(p.undo_cli(), [r#"/interface/wireless/access-list/remove [find comment="tik:aplock:02:00:00:AA:BB:01"]"#]);
        assert_eq!(p.risk, Risk::Medium);
        let p = go(json!({"kind": "wifi-ap-lock", "mac": "02:00:00:aa:bb:01", "interface": "wifi1"}), &mut new_pkg()).unwrap();
        assert_eq!(p.cli()[1..], [
            "/interface/wifi/access-list/add mac-address=02:00:00:AA:BB:01 interface=wifi1 action=accept comment=tik:aplock:02:00:00:AA:BB:01",
            "/interface/wifi/access-list/add mac-address=02:00:00:AA:BB:01 action=reject comment=tik:aplock:02:00:00:AA:BB:01",
        ]);
    }

    #[test]
    fn ap_lock_restores_an_earlier_lock_exactly_and_refuses_bad_input() {
        let mut f = new_pkg();
        // an earlier lock to another interface (the Fake ignores the comment query: rows are compared in code)
        f.answers.insert("/interface/wifi/access-list/print".into(), Ok(vec![
            row(&[(".id", "*1"), ("mac-address", "02:00:00:AA:BB:01"), ("interface", "wifi2"), ("action", "accept"), ("comment", "tik:aplock:02:00:00:AA:BB:01")]),
            row(&[(".id", "*2"), ("mac-address", "02:00:00:AA:BB:01"), ("action", "reject"), ("comment", "tik:aplock:02:00:00:AA:BB:01")]),
            row(&[(".id", "*3"), ("mac-address", "02:00:00:AA:BB:09"), ("action", "accept"), ("comment", "")]),
        ]));
        let p = go(json!({"kind": "wifi-ap-lock", "mac": "02-00-00-aa-bb-01", "interface": "wifi1"}), &mut f).unwrap();
        // anchored before the first row that isn't ours (ours are removed first)
        assert!(p.cli()[1].ends_with("place-before=*3"), "{:?}", p.cli());
        assert_eq!(p.undo_cli()[1..], [
            "/interface/wifi/access-list/add mac-address=02:00:00:AA:BB:01 interface=wifi2 action=accept comment=tik:aplock:02:00:00:AA:BB:01",
            "/interface/wifi/access-list/add mac-address=02:00:00:AA:BB:01 action=reject comment=tik:aplock:02:00:00:AA:BB:01",
        ]);
        let p = go(json!({"kind": "remove-wifi-ap-lock", "mac": "02:00:00:aa:bb:01"}), &mut f).unwrap();
        assert_eq!(p.undo.len(), 2);
        assert!(go(json!({"kind": "remove-wifi-ap-lock", "mac": "02:00:00:aa:bb:01"}), &mut new_pkg()).unwrap_err().contains("not locked"));
        assert!(go(json!({"kind": "wifi-ap-lock", "mac": "02:00:00:aa:bb:01", "interface": "wifi9"}), &mut new_pkg()).unwrap_err().contains("no Wi-Fi interface wifi9"));
        assert!(go(json!({"kind": "wifi-ap-lock", "mac": "nope", "interface": "wifi1"}), &mut new_pkg()).is_err());
        assert!(go(json!({"kind": "wifi-ap-lock", "mac": "02:00:00:aa:bb:01", "interface": "wifi1\"; /system/reset"}), &mut new_pkg()).is_err());
        let mut g = new_pkg();
        g.answers.insert("/interface/wifi/access-list/print".into(), Ok(vec![row(&[("mac-address", "02:00:00:AA:BB:01"), ("comment", "tik:ppsk:02:00:00:AA:BB:01")])]));
        assert!(go(json!({"kind": "wifi-ap-lock", "mac": "02:00:00:aa:bb:01", "interface": "wifi1"}), &mut g).unwrap_err().contains("remove it first"));
    }

    #[test]
    fn enterprise_on_the_wifi_package_masks_the_secret_and_undoes_exactly() {
        let v = json!({"kind": "wifi-enterprise", "interfaces": ["wifi1"], "radius": "192.0.2.10", "secret": "radius shared 42", "vlan": 20});
        let p = go(v, &mut new_pkg()).unwrap();
        assert_eq!(p.cli(), [
            r#"/radius/add address=192.0.2.10 secret="********" service=wireless comment=tik:radius:192.0.2.10"#,
            "/interface/wifi/set [find name=\"wifi1\"] security.authentication-types=wpa2-eap,wpa3-eap datapath.vlan-id=20",
        ]);
        assert_eq!(p.undo_cli(), [
            "/interface/wifi/set [find name=\"wifi1\"] security.authentication-types=wpa2-psk,wpa3-psk",
            "/interface/wifi/unset [find name=\"wifi1\"] value-name=datapath.vlan-id",
            r#"/radius/remove [find comment="tik:radius:192.0.2.10"]"#,
        ]);
        assert_eq!(p.risk, Risk::High);
        let script = revert_script("p", &p).unwrap();
        assert!(!script.contains("radius shared 42"));
        assert!(!format!("{:?}{:?}", p.cli(), p.warnings).contains("radius shared 42"));
        assert!(p.ops[0].args.iter().any(|(_, v)| v == "radius shared 42"), "the secret reaches the router");
        // no secret and no RADIUS entry yet: refused
        assert!(go(json!({"kind": "wifi-enterprise", "interfaces": ["wifi1"], "radius": "192.0.2.10"}), &mut new_pkg()).unwrap_err().contains("secret"));
    }

    #[test]
    fn enterprise_on_legacy_uses_a_passthrough_profile_and_an_existing_radius_entry() {
        let mut f = legacy();
        f.answers.insert("/radius/print".into(), Ok(vec![row(&[("address", "192.0.2.10"), ("service", "wireless,dot1x"), ("disabled", "false")])]));
        let p = go(json!({"kind": "wifi-enterprise", "interfaces": ["wlan1"], "radius": "192.0.2.10"}), &mut f).unwrap();
        assert_eq!(p.cli(), [
            "/interface/wireless/security-profiles/add name=tik-eap mode=dynamic-keys authentication-types=wpa2-eap eap-methods=passthrough comment=tik:eap",
            "/interface/wireless/set [find name=\"wlan1\"] security-profile=tik-eap vlan-mode=use-tag",
        ]);
        assert_eq!(p.undo_cli(), [
            "/interface/wireless/set [find name=\"wlan1\"] security-profile=home vlan-mode=no-tag",
            r#"/interface/wireless/security-profiles/remove [find comment="tik:eap"]"#,
        ]);
        // a RADIUS entry for that address without the wireless service is not changed behind the user's back
        let mut g = legacy();
        g.answers.insert("/radius/print".into(), Ok(vec![row(&[("address", "192.0.2.10"), ("service", "ppp")])]));
        assert!(go(json!({"kind": "wifi-enterprise", "interfaces": ["wlan1"], "radius": "192.0.2.10", "secret": "radius shared 42"}), &mut g).unwrap_err().contains("doesn't serve Wi-Fi"));
        for bad in [
            json!({"kind": "wifi-enterprise", "interfaces": ["wlan1"], "radius": "not-an-ip", "secret": "radius shared 42"}),
            json!({"kind": "wifi-enterprise", "interfaces": ["wlan1"], "radius": "192.0.2.10", "secret": "short"}),
            json!({"kind": "wifi-enterprise", "interfaces": ["wlan1"], "radius": "192.0.2.10", "secret": "radius shared 42", "vlan": 5000}),
            json!({"kind": "wifi-enterprise", "interfaces": [], "radius": "192.0.2.10", "secret": "radius shared 42"}),
            json!({"kind": "wifi-enterprise", "interfaces": ["wlan9"], "radius": "192.0.2.10", "secret": "radius shared 42"}),
        ] {
            assert!(go(bad.clone(), &mut legacy()).is_err(), "{bad}");
        }
    }

    #[test]
    fn back_to_a_password_restores_the_enterprise_setting_on_undo() {
        let mut f = legacy();
        f.answers.insert("/interface/wireless/print".into(), Ok(vec![row(&[("name", "wlan1"), ("security-profile", "tik-eap")])]));
        f.answers.insert("/interface/wireless/security-profiles/print".into(), Ok(vec![row(&[("name", "home")]), row(&[("name", "tik-eap")])]));
        let p = go(json!({"kind": "remove-wifi-enterprise", "interfaces": ["wlan1"], "security_profile": "home"}), &mut f).unwrap();
        assert_eq!(p.cli(), ["/interface/wireless/set [find name=\"wlan1\"] security-profile=home"]);
        assert_eq!(p.undo_cli(), ["/interface/wireless/set [find name=\"wlan1\"] security-profile=tik-eap"]);
        assert!(go(json!({"kind": "remove-wifi-enterprise", "interfaces": ["wlan1"], "security_profile": "tik-eap"}), &mut f).is_err());
        let mut g = new_pkg();
        g.answers.insert("/interface/wifi/print".into(), Ok(vec![row(&[("name", "wifi1"), ("security.authentication-types", "wpa2-eap,wpa3-eap")])]));
        let p = go(json!({"kind": "remove-wifi-enterprise", "interfaces": ["wifi1"], "security": "wpa2-wpa3"}), &mut g).unwrap();
        assert_eq!(p.cli(), ["/interface/wifi/set [find name=\"wifi1\"] security.authentication-types=wpa2-psk,wpa3-psk"]);
        assert_eq!(p.undo_cli(), ["/interface/wifi/set [find name=\"wifi1\"] security.authentication-types=wpa2-eap,wpa3-eap"]);
        assert!(go(json!({"kind": "remove-wifi-enterprise", "interfaces": ["wifi1"], "security": "open"}), &mut g).is_err());
    }
}
