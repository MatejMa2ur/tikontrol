//! Traffic logging (docs/FEATURES.md, System Log / Events): log the packets one firewall filter rule
//! matches, zone rules (`tik:zone:*`) included. `log=yes` and `log-prefix=tik-<name>` on that rule; RouterOS
//! writes each match to its log (topic `firewall`), tikontrol shows the `tik-` lines in Events, and a remote
//! syslog action that takes the `firewall` (or `info`) topic sends them on to a SIEM.
//!
//! The rule is picked by its `.id` (filter rules have no other stable key); the undo sets `log` and
//! `log-prefix` back to exactly what was read. Turning logging off only touches rules carrying a `tik-` prefix.

use super::networks::{print, slug, truthy};
use crate::apply::{plan, yn, Op, Plan, Risk};
use crate::ros::conn::Router;
use serde::Deserialize;

const FILTER: &str = "/ip/firewall/filter";
pub const PREFIX: &str = "tik-";

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum L {
    FirewallLog {
        /// the rule's `.id`, e.g. `*1A`
        id: String,
        enabled: bool,
        /// short label: the log prefix becomes `tik-<name>`
        #[serde(default)]
        name: String,
    },
}

pub fn compile(v: &serde_json::Value, r: &mut dyn Router) -> Option<Result<Plan, String>> {
    let kind = v.get("kind")?.as_str()?;
    if kind != "firewall-log" {
        return None;
    }
    Some(serde_json::from_value::<L>(v.clone()).map_err(|e| format!("invalid {kind} intent: {e}")).and_then(|l| build(l, r)))
}

/// A RouterOS item id: `*` and 1-8 hex digits.
fn rule_id(s: &str) -> Result<String, String> {
    let s = s.trim();
    let ok = s.len() >= 2 && s.len() <= 9 && s.starts_with('*') && s[1..].bytes().all(|b| b.is_ascii_hexdigit());
    ok.then(|| s.to_ascii_uppercase()).ok_or_else(|| format!("invalid rule id {s:?}"))
}

fn build(l: L, r: &mut dyn Router) -> Result<Plan, String> {
    let L::FirewallLog { id, enabled, name } = l;
    let id = rule_id(&id)?;
    // compared here too: a query the router (or a test double) ignores must never pick another rule
    let rule = print(r, FILTER, &[".id", "chain", "action", "comment", "log", "log-prefix", "dynamic"], Some((".id", &id)))?.into_iter().find(|x| x.get(".id").is_some_and(|i| i.eq_ignore_ascii_case(&id))).ok_or("that firewall rule is gone: reload and pick it again")?;
    if truthy(rule.get("dynamic")) {
        return Err("RouterOS manages that rule itself (dynamic): it can't log".into());
    }
    let was_log = truthy(rule.get("log"));
    let was_prefix = rule.get("log-prefix").cloned().unwrap_or_default();
    let what = format!("{} rule ({}{})", rule.get("chain").map_or("filter", String::as_str), rule.get("action").map_or("?", String::as_str), rule.get("comment").filter(|c| !c.is_empty()).map(|c| format!(", {}", c.chars().filter(|c| !c.is_control()).take(48).collect::<String>())).unwrap_or_default());
    let set = |log: bool, prefix: &str| Op::on(FILTER, "set", ".id", &id, vec![("log", yn(log)), ("log-prefix", prefix.to_string())]);
    let undo = vec![set(was_log, &was_prefix)];

    if !enabled {
        if !was_prefix.starts_with(PREFIX) {
            return Err("only logging turned on by tikontrol (log prefix tik-…) can be turned off here".into());
        }
        let mut p = plan(format!("Stop logging {what}"), Risk::Low, vec![set(false, "")], undo);
        p.warnings.push("Matches of this rule are no longer logged, so they no longer reach Events or a SIEM.".into());
        return Ok(p);
    }
    let n = slug(&name)?.to_ascii_lowercase();
    if n.len() > 16 {
        return Err("name: at most 16 characters".into());
    }
    let prefix = format!("{PREFIX}{n}");
    if was_log && was_prefix == prefix {
        return Err("this rule already logs with that prefix".into());
    }
    let taken = print(r, FILTER, &[".id", "log-prefix"], Some(("log-prefix", &prefix)))?.into_iter().any(|x| x.get("log-prefix") == Some(&prefix) && x.get(".id").is_none_or(|i| !i.eq_ignore_ascii_case(&id)));
    if taken {
        return Err(format!("another rule already logs as {prefix}: pick another name"));
    }
    let mut p = plan(format!("Log {what} as {prefix}"), Risk::Low, vec![set(true, &prefix)], undo);
    p.warnings.push("Every packet this rule matches is written to the router's log. A busy rule (accept established, fasttrack) can flood the log and cost CPU: log drop rules or narrow ones.".into());
    p.warnings.push(format!("Lines appear in Events as {prefix}. A remote syslog action that takes the firewall (or info) topic sends them to your SIEM."));
    if was_log && !was_prefix.is_empty() {
        p.warnings.push(format!("Replaces the rule's own log prefix {was_prefix:?}; the undo puts it back."));
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ros::queries::tests::{row, Fake};
    use serde_json::json;

    fn fake() -> Fake {
        let mut f = Fake::default();
        f.answers.insert(
            "/ip/firewall/filter/print".into(),
            Ok(vec![
                row(&[(".id", "*1"), ("chain", "forward"), ("action", "fasttrack-connection"), ("dynamic", "true")]),
                row(&[(".id", "*A"), ("chain", "forward"), ("action", "drop"), ("comment", "tik:zone:IoT:LAN"), ("log", "false"), ("log-prefix", "")]),
                row(&[(".id", "*B"), ("chain", "input"), ("action", "drop"), ("log", "true"), ("log-prefix", "tik-ssh")]),
                row(&[(".id", "*C"), ("chain", "input"), ("action", "accept"), ("log", "true"), ("log-prefix", "mine")]),
            ]),
        );
        f
    }

    #[test]
    fn logs_a_rule_and_undoes_exactly() {
        let p = compile(&json!({"kind":"firewall-log","id":"*a","enabled":true,"name":"IoT-lan"}), &mut fake()).unwrap().unwrap();
        assert_eq!(p.cli(), [r#"/ip/firewall/filter/set [find .id="*A"] log=yes log-prefix=tik-iot-lan"#]);
        assert_eq!(p.undo_cli(), [r#"/ip/firewall/filter/set [find .id="*A"] log=no log-prefix="""#]);
        assert!(p.title.contains("tik:zone:IoT:LAN"));

        // the user's own prefix comes back on undo
        let p = compile(&json!({"kind":"firewall-log","id":"*C","enabled":true,"name":"web"}), &mut fake()).unwrap().unwrap();
        assert_eq!(p.undo_cli(), [r#"/ip/firewall/filter/set [find .id="*C"] log=yes log-prefix=mine"#]);

        let p = compile(&json!({"kind":"firewall-log","id":"*B","enabled":false}), &mut fake()).unwrap().unwrap();
        assert_eq!(p.cli(), [r#"/ip/firewall/filter/set [find .id="*B"] log=no log-prefix="""#]);
        assert_eq!(p.undo_cli(), [r#"/ip/firewall/filter/set [find .id="*B"] log=yes log-prefix=tik-ssh"#]);
    }

    #[test]
    fn refuses_what_it_should() {
        for (bad, why) in [
            (json!({"kind":"firewall-log","id":"*A","enabled":true,"name":"ssh"}), "taken"),
            (json!({"kind":"firewall-log","id":"*1","enabled":true,"name":"x"}), "dynamic"),
            (json!({"kind":"firewall-log","id":"*C","enabled":false}), "not ours"),
            (json!({"kind":"firewall-log","id":"*F","enabled":true,"name":"x"}), "gone"),
            (json!({"kind":"firewall-log","id":"*B","enabled":true,"name":"ssh"}), "unchanged"),
            (json!({"kind":"firewall-log","id":"1; /system/reboot","enabled":true,"name":"x"}), "id"),
            (json!({"kind":"firewall-log","id":"*A","enabled":true,"name":"a b\" log=no"}), "name"),
            (json!({"kind":"firewall-log","id":"*A","enabled":true,"name":"abcdefghijklmnopq"}), "long"),
            (json!({"kind":"firewall-log","id":"*A","enabled":true}), "no name"),
            (json!({"kind":"firewall-log","id":"*A","enabled":true,"name":"x","chain":"input"}), "unknown field"),
        ] {
            assert!(compile(&bad, &mut fake()).unwrap().is_err(), "{why}: {bad}");
        }
    }
}
