//! DNS policies (docs/FEATURES.md "Gaps from the December 2026 audit"): `/ip/dns/static` records beyond the plain
//! A record of `dns-record` — CNAME, MX, TXT, SRV and FWD (forward a domain to another DNS server). Records are tagged
//! `comment=tik:dnsp:<TYPE>:<name>`; only those can be removed here, and the inverse re-adds exactly what was there.

use crate::apply::{dns_name, ipv4, plan, yn, Op, Plan, Risk};
use crate::ros::cmd::Cmd;
use crate::ros::conn::Router;
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum D {
    DnsPolicy {
        name: String,
        #[serde(rename = "type")]
        rtype: String,
        value: String,
        #[serde(default)]
        priority: Option<u16>,
        #[serde(default)]
        weight: Option<u16>,
        #[serde(default)]
        port: Option<u16>,
        /// also answer for every name under `name` (RouterOS `match-subdomain`)
        #[serde(default)]
        subdomains: bool,
    },
    RemoveDnsPolicy {
        comment: String,
    },
}

const KINDS: &[&str] = &["dns-policy", "remove-dns-policy"];
const STATIC: &str = "/ip/dns/static";
const KEYS: [&str; 16] = ["name", "regexp", "address-list", "ttl", "type", "cname", "mx-exchange", "mx-preference", "text", "srv-target", "srv-port", "srv-priority", "srv-weight", "forward-to", "match-subdomain", "disabled"];

pub fn compile(v: &Value, r: &mut dyn Router) -> Option<Result<Plan, String>> {
    let kind = v.get("kind")?.as_str()?;
    if !KINDS.contains(&kind) {
        return None;
    }
    Some(serde_json::from_value::<D>(v.clone()).map_err(|e| format!("invalid {kind} intent: {e}")).and_then(|x| build(x, r)))
}

/// TXT text: 1-255 bytes, no control or invisible format characters (it is shown in the UI and answered to clients).
fn txt(s: &str) -> Result<String, String> {
    let ok = !s.is_empty() && s.len() <= 255 && !s.chars().any(|c| c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'));
    ok.then(|| s.to_string()).ok_or_else(|| "TXT text: 1-255 bytes of printable characters".into())
}

/// SRV owner names look like `_service._proto.domain` (RFC 2782).
fn srv_name(n: &str) -> bool {
    let mut l = n.split('.');
    matches!((l.next(), l.next()), (Some(s), Some(p)) if s.starts_with('_') && s.len() > 1 && (p == "_tcp" || p == "_udp" || p == "_tls"))
}

/// A name whose first labels may start with `_` (`_dmarc.example.lan`, `sel._domainkey.example.lan`,
/// `_acme-challenge.example.lan`), as TXT and CNAME records use; the rest is checked like any DNS name.
fn underscore_name(n: &str) -> Result<String, String> {
    let labels: Vec<&str> = n.split('.').collect();
    let k = labels.iter().rposition(|l| l.starts_with('_')).map_or(0, |i| i + 1);
    let lead_ok = labels[..k].iter().all(|l| { let t = l.trim_start_matches('_'); l.len() <= 63 && !t.is_empty() && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') });
    if !lead_ok || k == labels.len() {
        return Err("invalid DNS name".into());
    }
    let rest = dns_name(&labels[k..].join("."))?;
    Ok(if k == 0 { rest } else { format!("{}.{rest}", labels[..k].join(".")) })
}

fn build(x: D, r: &mut dyn Router) -> Result<Plan, String> {
    match x {
        D::DnsPolicy { name, rtype, value, priority, weight, port, subdomains } => {
            // SRV names start with underscores, which dns_name refuses: check the labels after them the same way
            let t = rtype.trim().to_ascii_uppercase();
            let raw = name.trim().trim_end_matches('.').to_ascii_lowercase();
            let name = if t == "SRV" {
                if !srv_name(&raw) {
                    return Err("an SRV name looks like _service._tcp.example.lan".into());
                }
                let rest: Vec<&str> = raw.splitn(3, '.').collect();
                let tail = rest.get(2).ok_or("an SRV name needs a domain after _service._proto")?;
                let svc = rest[0][1..].to_string();
                if svc.is_empty() || svc.len() > 62 || !svc.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                    return Err("invalid SRV service label".into());
                }
                format!("{}.{}.{}", rest[0], rest[1], dns_name(tail)?)
            } else if t == "TXT" || t == "CNAME" {
                underscore_name(&raw)?
            } else {
                dns_name(&raw)?
            };
            let mut args: Vec<(&'static str, String)> = vec![("name", name.clone()), ("type", t.clone())];
            let (what, risk) = match t.as_str() {
                "CNAME" => {
                    let target = dns_name(&value)?;
                    if target == name {
                        return Err("a CNAME can't point to itself".into());
                    }
                    args.push(("cname", target.clone()));
                    (format!("{name} → alias of {target}"), Risk::Low)
                }
                "MX" => {
                    args.push(("mx-exchange", dns_name(&value)?));
                    args.push(("mx-preference", priority.unwrap_or(10).to_string()));
                    (format!("mail for {name} → {}", value.trim()), Risk::Low)
                }
                "TXT" => {
                    args.push(("text", txt(&value)?));
                    (format!("TXT on {name}"), Risk::Low)
                }
                "SRV" => {
                    let port = port.filter(|p| *p > 0).ok_or("an SRV record needs a port of 1-65535")?;
                    args.push(("srv-target", dns_name(&value)?));
                    args.push(("srv-port", port.to_string()));
                    args.push(("srv-priority", priority.unwrap_or(0).to_string()));
                    args.push(("srv-weight", weight.unwrap_or(0).to_string()));
                    (format!("{name} → {}:{port}", value.trim()), Risk::Low)
                }
                "FWD" => {
                    let server = ipv4(&value)?;
                    if server.is_unspecified() || server.is_broadcast() || server.is_multicast() || server.is_loopback() || server.is_link_local() {
                        return Err("forward to a real DNS server address (not this router itself)".into());
                    }
                    args.push(("forward-to", server.to_string()));
                    // a whole top-level domain, or everything under a name, reaches far more than a local domain
                    (format!("questions for {name} → {server}"), if !name.contains('.') || subdomains { Risk::High } else { Risk::Medium })
                }
                _ => return Err("type must be CNAME, MX, TXT, SRV or FWD (use the plain DNS record for A)".into()),
            };
            args.push(("match-subdomain", yn(subdomains)));
            let c = format!("tik:dnsp:{t}:{name}");
            if !r.run(&Cmd::new(&format!("{STATIC}/print")).proplist(&["name"]).query("comment", &c))?.is_empty() {
                return Err(format!("tikontrol already has a {t} record for {name}: remove it first"));
            }
            // records for the same name made elsewhere: a CNAME can't share its name (RFC 1034), others may shadow
            let same: Vec<String> = r.run(&Cmd::new(&format!("{STATIC}/print")).proplist(&["name", "type", "comment"]).query("name", &name))?
                .iter()
                .filter(|x| x.get("name").is_some_and(|n| n.eq_ignore_ascii_case(&name)))
                .map(|x| x.get("type").filter(|v| !v.is_empty()).cloned().unwrap_or_else(|| "A".into()))
                .collect();
            if !same.is_empty() && (t == "CNAME" || same.iter().any(|x| x == "CNAME")) {
                return Err(format!("{name} already has a {} record, and a CNAME can't share its name with other records", same.join(", ")));
            }
            let clash = same.contains(&t);
            args.push(("comment", c.clone()));
            let mut p = plan(format!("DNS {t}: {what}"), risk, vec![Op::add(STATIC, args)], vec![Op::on(STATIC, "remove", "comment", &c, vec![])]);
            if clash {
                p.warnings.push(format!("The router already has a {t} record for {name} made outside tikontrol; both are answered."));
            }
            if t == "FWD" {
                p.warnings.push(format!(
                    "Every question for {name}{} goes to that server: it sees those names and decides where they point, so it can send your devices anywhere. Use it only for a local domain of another network or VPN you trust.",
                    if subdomains { " and every name under it" } else { "" }
                ));
            }
            Ok(p)
        }
        D::RemoveDnsPolicy { comment } => {
            if !comment.starts_with("tik:dnsp:") || comment.len() > 300 {
                return Err("only DNS policies created by tikontrol can be removed here".into());
            }
            let rows = r.run(&Cmd::new(&format!("{STATIC}/print")).proplist(&KEYS).query("comment", &comment))?;
            let old = rows.first().ok_or("no such DNS policy")?;
            let bools = ["match-subdomain", "disabled"];
            // the remove takes every row with that comment, so the undo puts every one of them back
            let undo = rows
                .iter()
                .map(|row| {
                    let mut back: Vec<(&'static str, String)> = KEYS
                        .iter()
                        .filter_map(|k| row.get(*k).filter(|v| !v.is_empty()).map(|v| (*k, if bools.contains(k) { yn(v == "true" || v == "yes") } else { v.clone() })))
                        .collect();
                    back.push(("comment", comment.clone()));
                    Op::add(STATIC, back)
                })
                .collect();
            let name = old.get("name").cloned().unwrap_or_default();
            Ok(plan(format!("Remove DNS {} record {name}", old.get("type").cloned().unwrap_or_default()), Risk::Low, vec![Op::on(STATIC, "remove", "comment", &comment, vec![])], undo))
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::apply::compile_value;
    use crate::ros::queries::tests::{row, Fake};
    use serde_json::json;

    #[test]
    fn dns_policies_are_validated_tagged_and_undone() {
        let mut f = Fake::default();
        let ok = |v: serde_json::Value, f: &mut Fake| compile_value(&v, f).map(|p| p.cli());
        assert_eq!(ok(json!({"kind": "dns-policy", "name": "nas.lan", "type": "cname", "value": "storage.lan"}), &mut f).unwrap(), ["/ip/dns/static/add name=nas.lan type=CNAME cname=storage.lan match-subdomain=no comment=tik:dnsp:CNAME:nas.lan"]);
        assert_eq!(ok(json!({"kind": "dns-policy", "name": "example.lan", "type": "MX", "value": "mail.example.lan", "priority": 5}), &mut f).unwrap(), ["/ip/dns/static/add name=example.lan type=MX mx-exchange=mail.example.lan mx-preference=5 match-subdomain=no comment=tik:dnsp:MX:example.lan"]);
        assert_eq!(ok(json!({"kind": "dns-policy", "name": "_sip._udp.example.lan", "type": "SRV", "value": "pbx.example.lan", "port": 5060}), &mut f).unwrap(), ["/ip/dns/static/add name=_sip._udp.example.lan type=SRV srv-target=pbx.example.lan srv-port=5060 srv-priority=0 srv-weight=0 match-subdomain=no comment=tik:dnsp:SRV:_sip._udp.example.lan"]);
        let p = compile_value(&json!({"kind": "dns-policy", "name": "office.lan", "type": "FWD", "value": "10.9.0.1", "subdomains": true}), &mut f).unwrap();
        assert_eq!(p.cli(), ["/ip/dns/static/add name=office.lan type=FWD forward-to=10.9.0.1 match-subdomain=yes comment=tik:dnsp:FWD:office.lan"]);
        assert_eq!(p.undo_cli(), [r#"/ip/dns/static/remove [find comment="tik:dnsp:FWD:office.lan"]"#]);
        assert!(!p.warnings.is_empty());
        let txt = compile_value(&json!({"kind": "dns-policy", "name": "example.lan", "type": "TXT", "value": "v=spf1 -all"}), &mut f).unwrap();
        assert!(txt.cli()[0].contains(r#"text="v=spf1 -all""#), "{}", txt.cli()[0]);
        for bad in [
            json!({"kind": "dns-policy", "name": "a b", "type": "CNAME", "value": "x.lan"}),
            json!({"kind": "dns-policy", "name": "x.lan", "type": "CNAME", "value": "x.lan"}),
            json!({"kind": "dns-policy", "name": "x.lan", "type": "A", "value": "10.0.0.1"}),
            json!({"kind": "dns-policy", "name": "x.lan", "type": "TXT", "value": "a\nb"}),
            json!({"kind": "dns-policy", "name": "x.lan", "type": "TXT", "value": "a\u{202e}b"}),
            json!({"kind": "dns-policy", "name": "x.lan", "type": "TXT", "value": "x".repeat(256)}),
            json!({"kind": "dns-policy", "name": "x.lan", "type": "TXT", "value": ""}),
            json!({"kind": "dns-policy", "name": "sip.example.lan", "type": "SRV", "value": "pbx.lan", "port": 5060}),
            json!({"kind": "dns-policy", "name": "_sip._udp.example.lan", "type": "SRV", "value": "pbx.lan"}),
            json!({"kind": "dns-policy", "name": "_s;x._udp.example.lan", "type": "SRV", "value": "pbx.lan", "port": 1}),
            json!({"kind": "dns-policy", "name": "x.lan", "type": "FWD", "value": "0.0.0.0"}),
            json!({"kind": "dns-policy", "name": "x.lan", "type": "FWD", "value": "10.0.0.1; /system/reboot"}),
            json!({"kind": "dns-policy", "name": "x.lan", "type": "MX", "value": "mail.lan", "extra": 1}),
            json!({"kind": "remove-dns-policy", "comment": "defconf"}),
            json!({"kind": "dns-policy", "name": "x.lan", "type": "FWD", "value": "127.0.0.1"}),
            json!({"kind": "dns-policy", "name": "_.lan", "type": "TXT", "value": "x"}),
            json!({"kind": "dns-policy", "name": "_dmarc", "type": "TXT", "value": "x"}),
            json!({"kind": "dns-policy", "name": "_a;b.x.lan", "type": "TXT", "value": "x"}),
        ] {
            assert!(compile_value(&bad, &mut f).is_err(), "{bad}");
        }
        // underscore labels for TXT and CNAME; a whole TLD forwarded is high risk
        let dmarc = compile_value(&json!({"kind": "dns-policy", "name": "_dmarc.example.lan", "type": "TXT", "value": "v=DMARC1; p=none"}), &mut f).unwrap();
        assert!(dmarc.cli()[0].contains("name=_dmarc.example.lan"));
        assert!(compile_value(&json!({"kind": "dns-policy", "name": "sel._domainkey.example.lan", "type": "TXT", "value": "k=rsa"}), &mut f).is_ok());
        assert!(compile_value(&json!({"kind": "dns-policy", "name": "_dmarc.example.lan", "type": "MX", "value": "m.lan"}), &mut f).is_err());
        let tld = compile_value(&json!({"kind": "dns-policy", "name": "com", "type": "FWD", "value": "10.9.0.1"}), &mut f).unwrap();
        assert!(matches!(tld.risk, crate::apply::Risk::High), "{:?}", tld.risk);
        assert!(tld.warnings.iter().any(|w| w.contains("send your devices anywhere")));
        // one tikontrol record per type and name
        f.answers.insert("/ip/dns/static/print".into(), Ok(vec![row(&[("name", "nas.lan")])]));
        assert!(compile_value(&json!({"kind": "dns-policy", "name": "nas.lan", "type": "CNAME", "value": "storage.lan"}), &mut f).is_err());
        f.answers.insert("/ip/dns/static/print".into(), Ok(vec![row(&[("name", "office.lan"), ("type", "FWD"), ("forward-to", "10.9.0.1"), ("match-subdomain", "true"), ("disabled", "false")])]));
        let p = compile_value(&json!({"kind": "remove-dns-policy", "comment": "tik:dnsp:FWD:office.lan"}), &mut f).unwrap();
        assert_eq!(p.cli(), [r#"/ip/dns/static/remove [find comment="tik:dnsp:FWD:office.lan"]"#]);
        assert_eq!(p.undo_cli(), ["/ip/dns/static/add name=office.lan type=FWD forward-to=10.9.0.1 match-subdomain=yes disabled=no comment=tik:dnsp:FWD:office.lan"]);
        // two rows with the same tag (a batch, or a copy made by hand): both come back
        let two = row(&[("name", "office.lan"), ("type", "FWD"), ("forward-to", "10.9.0.1")]);
        f.answers.insert("/ip/dns/static/print".into(), Ok(vec![two.clone(), two]));
        assert_eq!(compile_value(&json!({"kind": "remove-dns-policy", "comment": "tik:dnsp:FWD:office.lan"}), &mut f).unwrap().undo_cli().len(), 2);
        // a CNAME can't join another record of the same name
        f.answers.insert("/ip/dns/static/print".into(), Ok(vec![row(&[("name", "files.lan"), ("type", "")])]));
        let e = compile_value(&json!({"kind": "dns-policy", "name": "files.lan", "type": "CNAME", "value": "nas.lan"}), &mut f);
        assert!(e.is_err());
    }
}
