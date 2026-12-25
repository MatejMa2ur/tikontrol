//! Safe apply (docs/PLAN.md §3). Every write is a typed intent, validated here at the trust boundary,
//! compiled to RouterOS operations plus their exact inverse, and applied like this:
//!
//! 1. preview: the browser shows the commands and warnings;
//! 2. arm: a one-shot `/system/scheduler` job on the router runs the inverse in 5 minutes;
//! 3. apply the operations over the writer connection (any failure undoes at once);
//! 4. keep: the browser must confirm within the window, which removes the job. No confirmation,
//!    no keep: the router reverts by itself, even if tikontrol is down or cut off.
//!
//! Objects we create carry `comment=tik:<kind>:<key>` so the inverse can find exactly them.

use crate::ros::cmd::{cli_quote, valid_arg, valid_value, Cmd};
use crate::ros::conn::Router;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

pub const WINDOW_SECS: u64 = 300;

/// One RouterOS operation. `find` selects existing rows (resolved to `.id`s over the API,
/// rendered as `[find k="v"]` in CLI and in the revert script).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Op {
    pub path: &'static str,
    pub verb: &'static str,
    pub find: Option<(&'static str, String)>,
    pub args: Vec<(&'static str, String)>,
}

impl Op {
    pub fn add(path: &'static str, args: Vec<(&'static str, String)>) -> Op {
        Op { path, verb: "add", find: None, args }
    }
    pub fn on(path: &'static str, verb: &'static str, k: &'static str, v: &str, args: Vec<(&'static str, String)>) -> Op {
        Op { path, verb, find: Some((k, v.to_string())), args }
    }

    pub fn to_cli(&self) -> String {
        let mut s = format!("{}/{}", self.path, self.verb);
        if let Some((k, v)) = &self.find {
            // since 7.2x the menu also lists open connections under the service's name; those can't be set
            let one = if self.path == "/ip/service" { format!(" [find where {k}={} and !dynamic]", quoted(v)) } else { format!(" [find {k}={}]", quoted(v)) };
            s.push_str(&one);
        }
        for (k, v) in &self.args {
            // secrets never reach the browser, the audit log or error messages
            if *k == PLACE_BEFORE_TAG {
                s.push_str(&format!(" place-before=[:pick [{}/find comment={}] 0]", self.path, quoted(v)));
            } else if SECRET_KEYS.contains(k) {
                s.push_str(&format!(" {k}=\"********\""));
            } else if BARE.contains(k) {
                s.push_str(&format!(" {k}"));
            } else {
                s.push_str(&format!(" {k}={}", cli_quote(v)));
            }
        }
        s
    }

    /// True when the op carries a secret: such ops may run, but never in an inverse (the revert
    /// script is rendered from CLI text, where secrets are masked).
    pub fn has_secret(&self) -> bool {
        self.args.iter().any(|(k, _)| SECRET_KEYS.contains(k))
    }

    /// The op with a `PLACE_BEFORE_TAG` anchor looked up now: the first row with that comment, or none (appended).
    fn resolved(&self, r: &mut dyn Router) -> Result<Op, String> {
        let mut op = self.clone();
        op.args.clear();
        for (k, v) in &self.args {
            if *k == PLACE_BEFORE_TAG {
                let rows = r.run(&Cmd::new(&format!("{}/print", self.path)).proplist(&[".id"]).query("comment", v))?;
                if let Some(id) = rows.first().and_then(|x| x.get(".id")) {
                    op.args.push(("place-before", id.clone()));
                }
            } else {
                op.args.push((k, v.clone()));
            }
        }
        Ok(op)
    }

    /// The same op without its anchor: what the revert script falls back to when the anchor is gone.
    fn unanchored(&self) -> Option<Op> {
        let anchored = |k: &&str| *k == "place-before" || *k == PLACE_BEFORE_TAG;
        (self.verb == "add" && self.args.iter().any(|(k, _)| anchored(k))).then(|| Op { args: self.args.iter().filter(|(k, _)| !anchored(k)).cloned().collect(), ..self.clone() })
    }

    fn valid(&self) -> bool {
        self.args.iter().all(|(k, v)| valid_arg(k, v)) && self.find.as_ref().is_none_or(|(_, v)| valid_value(v))
    }

    /// Runs the operation over the API. Returns how many rows it touched.
    pub fn run(&self, r: &mut dyn Router) -> Result<usize, String> {
        let full = format!("{}/{}", self.path, self.verb);
        let with_args = |mut c: Cmd| {
            for (k, v) in &self.args {
                c = c.arg(k, v);
            }
            c
        };
        if self.args.iter().any(|(k, _)| *k == PLACE_BEFORE_TAG) {
            return self.resolved(r)?.run(r);
        }
        match &self.find {
            None if self.verb == "add" && self.args.iter().any(|(k, _)| *k == "place-before") => {
                // the anchor may be gone (removed and re-added in the same batch): the rule still goes in, at the end
                r.run(&with_args(Cmd::new(&full))).or_else(|_| {
                    let mut c = Cmd::new(&full);
                    for (k, v) in self.args.iter().filter(|(k, _)| *k != "place-before") {
                        c = c.arg(k, v);
                    }
                    r.run(&c)
                }).map(|_| 1)
            }
            None => r.run(&with_args(Cmd::new(&full))).map(|_| 1),
            Some((k, v)) => {
                let props: &[&str] = if self.path == "/ip/service" { &[".id", "dynamic"] } else { &[".id"] };
                let rows = r.run(&Cmd::new(&format!("{}/print", self.path)).proplist(props).query(k, v))?;
                let ids: Vec<&String> = rows.iter().filter(|x| !(self.path == "/ip/service" && x.get("dynamic").is_some_and(|d| d == "true"))).filter_map(|row| row.get(".id")).collect();
                if ids.is_empty() {
                    return Ok(0);
                }
                let list = ids.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(",");
                // `run` (scripts) and `sign` (certificates, refuses `numbers` on 7.25: seen on CHR) name their one
                // target `number`; every other verb takes `numbers`
                let key = if matches!(self.verb, "run" | "sign") { "number" } else { "numbers" };
                let mut res = r.run(&with_args(Cmd::new(&full).arg(key, &list)));
                // a certificate imported a moment ago isn't selectable in /ip/service yet (seen on CHR 7.26:
                // "input does not match any value of certificate" for well under a second)
                for _ in 0..10 {
                    if !(self.path == "/ip/service" && res.as_ref().is_err_and(|e| e.contains("any value of certificate"))) {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(300));
                    res = r.run(&with_args(Cmd::new(&full).arg(key, &list)));
                }
                res.map(|_| ids.len())
            }
        }
    }
}

/// Internal argument: put the new row before the first row with this comment, looked up when the op runs
/// (rendered as `place-before=[:pick [find comment=...] 0]`). For anchors that a batch removes and re-adds,
/// whose `.id` would be stale by then.
pub const PLACE_BEFORE_TAG: &str = "place-before-tag";

/// Flags the command line takes as a bare word: `blackhole=yes` or `fib=""` is a syntax error there, and one such error
/// stops the whole revert script. Only ever added when set; the API takes them with any value and prints them empty.
const BARE: &[&str] = &["blackhole", "fib"];

/// Argument names whose values are secrets: masked in every CLI rendering and never allowed in an inverse.
pub const SECRET_KEYS: &[&str] = &["password", "secret", "wpa-pre-shared-key", "wpa2-pre-shared-key", "wpa3-pre-shared-key", "private-pre-shared-key", "security.passphrase", "passphrase", "private-key", "preshared-key", "ipsec-secret", "key-passphrase", "export-passphrase"];

/// Always-quoted string for `[find k="v"]`, escaping like `cli_quote`.
fn quoted(v: &str) -> String {
    let q = cli_quote(v);
    if q.starts_with('"') { q } else { format!("\"{q}\"") }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Serialize)]
pub struct Plan {
    pub title: String,
    pub risk: Risk,
    pub warnings: Vec<String>,
    pub ops: Vec<Op>,
    pub undo: Vec<Op>,
    /// false for actions with nothing to restore (kicking a Wi-Fi client)
    pub revertible: bool,
}

impl Plan {
    pub fn cli(&self) -> Vec<String> {
        self.ops.iter().map(Op::to_cli).collect()
    }
    pub fn undo_cli(&self) -> Vec<String> {
        self.undo.iter().map(Op::to_cli).collect()
    }
}

/// What the browser (or an approved MCP proposal) asks for. Unknown fields are rejected.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Intent {
    BlockClient { mac: String },
    UnblockClient { mac: String },
    PauseClient { mac: String },
    ResumeClient { mac: String },
    LimitClient { mac: String, ip: String, down: String, up: String },
    UnlimitClient { mac: String },
    FixedIp { mac: String, #[serde(default)] address: String },
    ForgetClient { mac: String },
    SetService { name: String, enabled: bool },
    KickWifi { mac: String },
    DnsRecord { name: String, address: String },
    RemoveDnsRecord { name: String },
    PortForward { protocol: String, port: u16, to_ip: String, to_port: u16, #[serde(default)] name: String },
    RemovePortForward { protocol: String, port: u16 },
    StaticRoute { dst: String, gateway: String, #[serde(default = "one")] distance: u8 },
    RemoveStaticRoute { dst: String, gateway: String },
    SetUpnp { enabled: bool },
    SetAdlist { url: String, disabled: bool },
    DisableServices { names: Vec<String> },
    /// `internet_only`: the device reaches the internet and the router's DNS, nothing on the LAN or the router
    WireguardPeer { interface: String, name: String, public_key: String, allowed_address: String, #[serde(default)] internet_only: bool },
}

fn one() -> u8 {
    1
}

pub fn norm_mac(m: &str) -> Result<String, String> {
    let m = m.trim().to_ascii_uppercase().replace('-', ":");
    let ok = m.len() == 17 && m.split(':').all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()));
    ok.then_some(m).ok_or_else(|| "invalid MAC address".into())
}

pub fn ipv4(s: &str) -> Result<Ipv4Addr, String> {
    s.trim().parse::<Ipv4Addr>().map_err(|_| format!("invalid IPv4 address {s:?}"))
}

pub fn cidr(s: &str) -> Result<String, String> {
    let (a, n) = s.trim().split_once('/').unwrap_or((s.trim(), "32"));
    let n: u8 = n.parse().map_err(|_| "invalid prefix length")?;
    if n > 32 {
        return Err("invalid prefix length".into());
    }
    Ok(format!("{}/{n}", ipv4(a)?))
}

/// "10M", "500k", "1G", or a plain number of bits per second.
pub fn rate(s: &str) -> Result<String, String> {
    let s = s.trim();
    let digits = s.trim_end_matches(['k', 'M', 'G']);
    let ok = !digits.is_empty() && digits.len() <= 6 && digits.bytes().all(|b| b.is_ascii_digit()) && s.len() - digits.len() <= 1 && digits.bytes().any(|b| b != b'0');
    ok.then(|| s.to_string()).ok_or_else(|| format!("invalid rate {s:?} (e.g. 10M)"))
}

pub fn dns_name(s: &str) -> Result<String, String> {
    let s = s.trim().trim_end_matches('.').to_ascii_lowercase();
    let ok = !s.is_empty() && s.len() <= 253 && s.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') && !l.starts_with('-'));
    ok.then_some(s).ok_or_else(|| "invalid DNS name".into())
}

pub fn ros_name(s: &str) -> Result<String, String> {
    let s = s.trim();
    let ok = !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_. ".contains(&b));
    ok.then(|| s.to_string()).ok_or_else(|| "invalid name (letters, digits, - _ . and spaces)".into())
}

pub fn wg_key(s: &str) -> Result<String, String> {
    let s = s.trim();
    let ok = s.len() == 44 && s.ends_with('=') && s[..43].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/');
    ok.then(|| s.to_string()).ok_or_else(|| "invalid WireGuard public key".into())
}

pub fn yn(b: bool) -> String {
    if b { "yes" } else { "no" }.into()
}

const FILTER: &str = "/ip/firewall/filter";

/// Drop rule for a MAC, placed before the first forward rule so FastTrack and "accept established"
/// can't let its traffic through. Over the API `place-before` takes an `.id`, not a position.
fn drop_mac(current: &mut dyn Router, mac: &str, comment: &str) -> Result<Op, String> {
    let first = current.run(&Cmd::new("/ip/firewall/filter/print").proplist(&[".id"]).query("chain", "forward"))?;
    let mut args = vec![("chain", "forward".into()), ("src-mac-address", mac.to_string()), ("action", "drop".into()), ("comment", comment.to_string())];
    if let Some(id) = first.first().and_then(|r| r.get(".id")) {
        args.push(("place-before", id.clone()));
    }
    Ok(Op::add(FILTER, args))
}
const NAT: &str = "/ip/firewall/nat";

/// Builds the plan. `current` reads present values for intents whose inverse needs them.
pub fn compile(i: &Intent, current: &mut dyn Router) -> Result<Plan, String> {
    use Intent::*;
    let p = |title: String, risk, ops: Vec<Op>, undo: Vec<Op>| Plan { title, risk, warnings: vec![], ops, undo, revertible: true };
    let plan = match i {
        BlockClient { mac } | PauseClient { mac } => {
            let mac = norm_mac(mac)?;
            let (kind, verb) = if matches!(i, BlockClient { .. }) { ("block", "Block") } else { ("pause", "Pause internet for") };
            let c = format!("tik:{kind}:{mac}");
            let ops = vec![drop_mac(current, &mac, &c)?];
            p(format!("{verb} {mac}"), Risk::Low, ops, vec![Op::on(FILTER, "remove", "comment", &c, vec![])])
        }
        UnblockClient { mac } | ResumeClient { mac } => {
            let mac = norm_mac(mac)?;
            let kind = if matches!(i, UnblockClient { .. }) { "block" } else { "pause" };
            let c = format!("tik:{kind}:{mac}");
            // nothing to undo: refuse, or the revert would add a drop rule that was never there
            if current.run(&Cmd::new("/ip/firewall/filter/print").proplist(&["comment"]).query("comment", &c))?.is_empty() {
                return Err(format!("{mac} is not {}", if kind == "block" { "blocked" } else { "paused" }));
            }
            let mut undo = vec![drop_mac(current, &mac, &c)?];
            // in the revert script an `.id` from now may be gone; append instead
            undo[0].args.retain(|(k, _)| *k != "place-before");
            p(format!("{} {mac}", if kind == "block" { "Unblock" } else { "Resume internet for" }), Risk::Low, vec![Op::on(FILTER, "remove", "comment", &c, vec![])], undo)
        }
        LimitClient { mac, ip, down, up } => {
            let (mac, ip, down, up) = (norm_mac(mac)?, ipv4(ip)?, rate(down)?, rate(up)?);
            let c = format!("tik:limit:{mac}");
            let name = format!("tik-limit-{}", mac.replace(':', ""));
            // simple queue max-limit is upload/download from the client's point of view
            let ops = vec![
                Op::on("/queue/simple", "remove", "comment", &c, vec![]),
                Op::add("/queue/simple", vec![("name", name), ("target", format!("{ip}/32")), ("max-limit", format!("{up}/{down}")), ("comment", c.clone())]),
            ];
            let mut pl = p(format!("Limit {mac} to {down} down / {up} up"), Risk::Low, ops, vec![Op::on("/queue/simple", "remove", "comment", &c, vec![])]);
            pl.warnings.push("Queues don't see FastTracked traffic: the limit may not apply to established connections while FastTrack is on.".into());
            pl
        }
        UnlimitClient { mac } => {
            let mac = norm_mac(mac)?;
            let c = format!("tik:limit:{mac}");
            let rows = current.run(&Cmd::new("/queue/simple/print").proplist(&["name", "target", "max-limit"]).query("comment", &c))?;
            let undo = rows.iter().map(|r| Op::add("/queue/simple", vec![("name", r.get("name").cloned().unwrap_or_default()), ("target", r.get("target").cloned().unwrap_or_default()), ("max-limit", r.get("max-limit").cloned().unwrap_or_default()), ("comment", c.clone())])).collect();
            p(format!("Remove the speed limit for {mac}"), Risk::Low, vec![Op::on("/queue/simple", "remove", "comment", &c, vec![])], undo)
        }
        FixedIp { mac, address } => {
            let mac = norm_mac(mac)?;
            let lease = "/ip/dhcp-server/lease";
            // `find` matching nothing would "succeed" without a change, and the undo removes the lease,
            // so an already static one (maybe made by hand) would be deleted on revert
            let leases = current.run(&Cmd::new("/ip/dhcp-server/lease/print").proplist(&["dynamic"]).query("mac-address", &mac))?;
            if leases.is_empty() {
                return Err(format!("{mac} has no DHCP lease on this router, so there is no address to fix"));
            }
            if leases.iter().any(|l| l.get("dynamic").map(String::as_str) != Some("true")) {
                return Err(format!("{mac} already has a fixed IP"));
            }
            let c = format!("tik:fixed:{mac}");
            let mut set = vec![("comment", c.clone())];
            if !address.trim().is_empty() {
                set.push(("address", ipv4(address)?.to_string()));
            }
            let ops = vec![Op::on(lease, "make-static", "mac-address", &mac, vec![]), Op::on(lease, "set", "mac-address", &mac, set)];
            // removing the static lease lets the client get a dynamic one again
            p(format!("Give {mac} a fixed IP"), Risk::Low, ops, vec![Op::on(lease, "remove", "comment", &c, vec![])])
        }
        ForgetClient { mac } => {
            let mac = norm_mac(mac)?;
            // only what the router learned by itself: a fixed IP or static ARP entry is the user's own config
            let leases = current.run(&Cmd::new("/ip/dhcp-server/lease/print").proplist(&["dynamic"]).query("mac-address", &mac))?;
            let arp = current.run(&Cmd::new("/ip/arp/print").proplist(&["dynamic"]).query("mac-address", &mac))?;
            if leases.iter().chain(&arp).any(|r| r.get("dynamic").map(String::as_str) != Some("true")) {
                return Err(format!("{mac} has a fixed IP or a static ARP entry: remove those first"));
            }
            if leases.is_empty() && arp.is_empty() {
                return Err(format!("the router has nothing remembered for {mac}"));
            }
            let mut ops = vec![];
            if !arp.is_empty() {
                ops.push(Op::on("/ip/arp", "remove", "mac-address", &mac, vec![]));
            }
            if !leases.is_empty() {
                ops.push(Op::on("/ip/dhcp-server/lease", "remove", "mac-address", &mac, vec![]));
            }
            Plan { title: format!("Forget {mac}"), risk: Risk::Low, warnings: vec!["The device gets a new address the next time it connects.".into()], ops, undo: vec![], revertible: false }
        }
        SetService { name, enabled } => {
            // api-ssl is tikontrol's own connection; switching it off here would cut tikontrol off mid-change
            const ALLOWED: &[&str] = &["telnet", "ftp", "www", "www-ssl", "ssh", "winbox", "api"];
            if !ALLOWED.contains(&name.as_str()) {
                return Err(format!("only {} can be switched here", ALLOWED.join(", ")));
            }
            let rows = current.run(&Cmd::new("/ip/service/print").proplist(&["disabled"]).query("name", name))?;
            let was = rows.first().ok_or("no such service")?.get("disabled").is_some_and(|v| v == "true" || v == "yes");
            let op = |off: bool| Op::on("/ip/service", "set", "name", name, vec![("disabled", yn(off))]);
            let mut pl = p(format!("{} {name}", if *enabled { "Enable" } else { "Disable" }), Risk::High, vec![op(!enabled)], vec![op(was)]);
            pl.warnings.push("High risk: changes management access (/ip/service). Make sure you can still reach the router another way before keeping it.".into());
            if *enabled && matches!(name.as_str(), "telnet" | "ftp" | "www" | "api") {
                pl.warnings.push(format!("{name} sends passwords unencrypted. Limit it with available-from, or prefer an encrypted service."));
            }
            pl
        }
        KickWifi { mac } => {
            let mac = norm_mac(mac)?;
            // legacy `wireless` (hAP ac²) or the newer `wifi` package: use whichever lists the client
            let path = ["/interface/wireless/registration-table", "/interface/wifi/registration-table"]
                .into_iter()
                .find(|p| current.run(&Cmd::new(&format!("{p}/print")).proplist(&["mac-address"]).query("mac-address", &mac)).is_ok_and(|r| !r.is_empty()))
                .ok_or_else(|| format!("{mac} is not connected over Wi-Fi to this router"))?;
            let ops = vec![Op::on(path, "remove", "mac-address", &mac, vec![])];
            Plan { title: format!("Reconnect {mac}"), risk: Risk::Low, warnings: vec![], ops, undo: vec![], revertible: false }
        }
        DnsRecord { name, address } => {
            let (name, address) = (dns_name(name)?, ipv4(address)?);
            let c = format!("tik:dns:{name}");
            let ops = vec![Op::add("/ip/dns/static", vec![("name", name.clone()), ("address", address.to_string()), ("comment", c.clone())])];
            p(format!("Add DNS record {name} → {address}"), Risk::Low, ops, vec![Op::on("/ip/dns/static", "remove", "comment", &c, vec![])])
        }
        RemoveDnsRecord { name } => {
            let name = dns_name(name)?;
            let c = format!("tik:dns:{name}");
            let rows = current.run(&Cmd::new("/ip/dns/static/print").proplist(&["name", "address"]).query("comment", &c))?;
            if rows.is_empty() {
                return Err("only records created by tikontrol can be removed here".into());
            }
            let undo = rows.iter().map(|r| Op::add("/ip/dns/static", vec![("name", r.get("name").cloned().unwrap_or_default()), ("address", r.get("address").cloned().unwrap_or_default()), ("comment", c.clone())])).collect();
            p(format!("Remove DNS record {name}"), Risk::Low, vec![Op::on("/ip/dns/static", "remove", "comment", &c, vec![])], undo)
        }
        PortForward { protocol, port, to_ip, to_port, name } => {
            let proto = match protocol.as_str() {
                "tcp" | "udp" => protocol.clone(),
                _ => return Err("protocol must be tcp or udp".into()),
            };
            if *port == 0 || *to_port == 0 {
                return Err("ports must be 1-65535".into());
            }
            let to_ip = ipv4(to_ip)?;
            if !to_ip.is_private() {
                return Err("port forwards must point at a private LAN address".into());
            }
            let label = if name.is_empty() { String::new() } else { ros_name(name)? };
            let c = format!("tik:pf:{proto}:{port}");
            let ops = vec![Op::add(NAT, vec![("chain", "dstnat".into()), ("action", "dst-nat".into()), ("protocol", proto.clone()), ("dst-port", port.to_string()), ("in-interface-list", "WAN".into()), ("to-addresses", to_ip.to_string()), ("to-ports", to_port.to_string()), ("comment", c.clone())])];
            let mut pl = p(format!("Forward {proto} {port} to {to_ip}:{to_port}{}", if label.is_empty() { String::new() } else { format!(" ({label})") }), Risk::Medium, ops, vec![Op::on(NAT, "remove", "comment", &c, vec![])]);
            pl.warnings.push(format!("This exposes {to_ip}:{to_port} to the whole internet. Only forward to devices that are kept up to date."));
            pl.warnings.push("Uses the WAN interface list: your WAN interface must be in it (it is in the default config).".into());
            pl
        }
        RemovePortForward { protocol, port } => {
            let c = format!("tik:pf:{protocol}:{port}");
            if !matches!(protocol.as_str(), "tcp" | "udp") {
                return Err("protocol must be tcp or udp".into());
            }
            let keys = ["chain", "action", "protocol", "dst-port", "in-interface-list", "to-addresses", "to-ports"];
            let rows = current.run(&Cmd::new("/ip/firewall/nat/print").proplist(&keys).query("comment", &c))?;
            if rows.is_empty() {
                return Err("only port forwards created by tikontrol can be removed here".into());
            }
            let mut undo: Vec<Op> = rows.iter().map(|r| Op::add(NAT, keys.iter().map(|k| (*k, r.get(*k).cloned().unwrap_or_default())).filter(|(_, v)| !v.is_empty()).chain([("comment", c.clone())]).collect())).collect();
            // its NAT loopback goes with it (removed first, restored after the forward), so none is left pointing nowhere
            let (mut ops, back) = crate::intents::nat::loopback_removal(current, protocol, *port)?;
            ops.push(Op::on(NAT, "remove", "comment", &c, vec![]));
            undo.extend(back);
            p(format!("Remove port forward {protocol} {port}"), Risk::Low, ops, undo)
        }
        StaticRoute { dst, gateway, distance } => {
            let (dst, gw) = (cidr(dst)?, ipv4(gateway)?);
            if dst == "0.0.0.0/0" {
                return Err("changing the default route is not supported here: it can cut off the internet and tikontrol".into());
            }
            let c = format!("tik:route:{dst}:{gw}");
            let ops = vec![Op::add("/ip/route", vec![("dst-address", dst.clone()), ("gateway", gw.to_string()), ("distance", distance.to_string()), ("comment", c.clone())])];
            let mut pl = p(format!("Route {dst} via {gw}"), Risk::Medium, ops, vec![Op::on("/ip/route", "remove", "comment", &c, vec![])]);
            pl.warnings.push("A wrong route can make parts of the network unreachable until it reverts.".into());
            pl
        }
        RemoveStaticRoute { dst, gateway } => {
            let (dst, gw) = (cidr(dst)?, ipv4(gateway)?);
            let c = format!("tik:route:{dst}:{gw}");
            let rows = current.run(&Cmd::new("/ip/route/print").proplist(&["distance"]).query("comment", &c))?;
            let d = rows.first().ok_or("only routes created by tikontrol can be removed here")?.get("distance").cloned().unwrap_or_else(|| "1".into());
            let undo = vec![Op::add("/ip/route", vec![("dst-address", dst.clone()), ("gateway", gw.to_string()), ("distance", d), ("comment", c.clone())])];
            p(format!("Remove route {dst} via {gw}"), Risk::Medium, vec![Op::on("/ip/route", "remove", "comment", &c, vec![])], undo)
        }
        SetUpnp { enabled } => {
            let before = current.run(&Cmd::new("/ip/upnp/print").proplist(&["enabled"]))?;
            let was = before.first().and_then(|r| r.get("enabled")).is_some_and(|v| v == "true" || v == "yes");
            let mut pl = p(format!("{} UPnP", if *enabled { "Enable" } else { "Disable" }), Risk::Low, vec![Op { path: "/ip/upnp", verb: "set", find: None, args: vec![("enabled", yn(*enabled))] }], vec![Op { path: "/ip/upnp", verb: "set", find: None, args: vec![("enabled", yn(was))] }]);
            if *enabled {
                pl.warnings.push("UPnP lets any device on the LAN open ports to the internet. It also needs UPnP interfaces set (external/internal) to work.".into());
            }
            pl
        }
        SetAdlist { url, disabled } => {
            if url.len() > 512 || !url.starts_with("https://") || !valid_value(url) {
                return Err("adlist URL must be https:// and at most 512 characters".into());
            }
            let before = current.run(&Cmd::new("/ip/dns/adlist/print").proplist(&["disabled"]).query("url", url))?;
            let Some(was) = before.first().and_then(|r| r.get("disabled")) else { return Err("no such adlist".into()) };
            let was = was == "true" || was == "yes";
            let path = "/ip/dns/adlist";
            p(format!("{} ad-block list", if *disabled { "Disable" } else { "Enable" }), Risk::Low, vec![Op::on(path, "set", "url", url, vec![("disabled", yn(*disabled))])], vec![Op::on(path, "set", "url", url, vec![("disabled", yn(was))])])
        }
        DisableServices { names } => {
            const ALLOWED: &[&str] = &["telnet", "ftp", "www", "api"];
            if names.is_empty() || names.iter().any(|n| !ALLOWED.contains(&n.as_str())) {
                return Err("only telnet, ftp, www and api can be disabled here".into());
            }
            let mut ops = vec![];
            let mut undo = vec![];
            for n in names {
                let rows = current.run(&Cmd::new("/ip/service/print").proplist(&["disabled"]).query("name", n))?;
                let was = rows.first().and_then(|r| r.get("disabled")).is_some_and(|v| v == "true" || v == "yes");
                ops.push(Op::on("/ip/service", "set", "name", n, vec![("disabled", "yes".into())]));
                undo.push(Op::on("/ip/service", "set", "name", n, vec![("disabled", yn(was))]));
            }
            let mut pl = p(format!("Disable {}", names.join(", ")), Risk::High, ops, undo);
            pl.warnings.push("High risk: changes management access (/ip/service). Make sure you can still reach the router with WinBox, SSH or WebFig over HTTPS before keeping it.".into());
            if names.iter().any(|n| n == "www") {
                pl.warnings.push("Disabling www turns off plain-HTTP WebFig; use www-ssl instead.".into());
            }
            pl
        }
        WireguardPeer { interface, name, public_key, allowed_address, internet_only } => {
            let (ifn, name, key, allowed) = (ros_name(interface)?, ros_name(name)?, wg_key(public_key)?, cidr(allowed_address)?);
            // one device, one address: a /32 inside the server's subnet that no other peer routes, so a peer can't
            // take over another device's traffic, and the same key can't be added twice
            let ip = allowed.strip_suffix("/32").ok_or("a VPN device gets one address: use a /32")?;
            let peers = current.run(&Cmd::new("/interface/wireguard/peers/print").proplist(&["allowed-address", "public-key"]).query("interface", &ifn))?;
            if peers.iter().any(|r| r.get("public-key") == Some(&key)) {
                return Err("this key is already a peer on that interface".into());
            }
            if peers.iter().any(|r| r.get("allowed-address").is_some_and(|a| a.split(',').any(|x| x.trim().split('/').next() == Some(ip)))) {
                return Err(format!("{ip} is already used by another peer"));
            }
            let own = current.run(&Cmd::new("/ip/address/print").proplist(&["address"]).query("interface", &ifn))?;
            if let Some(a) = own.iter().filter_map(|r| r.get("address")).find(|a| a.contains('/')) {
                let bits = a.split('/').nth(1).unwrap_or("32");
                if crate::intents::vpn::network(&format!("{ip}/{bits}")) != crate::intents::vpn::network(a) || a.split('/').next() == Some(ip) {
                    return Err(format!("{ip} is not a free address in {ifn}'s subnet {}", crate::intents::vpn::network(a)));
                }
            }
            let c = format!("tik:wg:{key}");
            let mut ops = vec![Op::add("/interface/wireguard/peers", vec![("interface", ifn.clone()), ("name", name.clone()), ("public-key", key.clone()), ("allowed-address", allowed.clone()), ("comment", c.clone())])];
            let mut undo = vec![Op::on("/interface/wireguard/peers", "remove", "comment", &c, vec![])];
            if *internet_only {
                // the rules first, so the device is never connected without them
                let addr: std::net::Ipv4Addr = ip.parse().map_err(|_| "invalid address")?;
                let mut rules = crate::intents::vpn::internet_only_ops(current, addr, &key)?;
                rules.append(&mut ops);
                ops = rules;
                undo.push(Op::on("/ip/firewall/filter", "remove", "comment", &crate::intents::vpn::internet_only_tag(&key), vec![]));
            }
            let what = if *internet_only { ", internet only" } else { ", with LAN access" };
            p(format!("Add WireGuard peer {name} ({allowed}{what}) on {ifn}"), Risk::Medium, ops, undo)
        }
    };
    if !plan.ops.iter().chain(&plan.undo).all(Op::valid) {
        return Err("a value contains characters RouterOS commands can't carry".into());
    }
    Ok(plan)
}

/// Intents from feature areas live in `crate::intents::*`. Each area parses the JSON intent (its own
/// `kind`s) and returns None when the kind isn't its own. Add an area with one line here.
pub type Area = fn(&serde_json::Value, &mut dyn Router) -> Option<Result<Plan, String>>;
pub const AREAS: &[Area] = &[
    crate::intents::system::compile,
    crate::intents::networks::compile,
    crate::intents::security::compile,
    crate::intents::traffic::compile,
    crate::intents::internet::compile,
    crate::intents::multiwan::compile,
    crate::intents::profiles::compile,
    crate::intents::hotspot::compile,
    crate::intents::wifi::compile,
    crate::intents::wifisec::compile,
    crate::intents::wifimesh::compile,
    crate::intents::ports::compile,
    crate::intents::vpn::compile,
    crate::intents::routing::compile,
    crate::intents::nat::compile,
    crate::intents::dns::compile,
    crate::intents::domainroute::compile,
    crate::intents::users::compile,
    crate::intents::cmr::compile,
    crate::intents::switchmode::compile,
    crate::intents::webfig::compile,
    crate::intents::guard::compile,
    crate::intents::fwlog::compile,
    crate::intents::sitemagic::compile,
];

/// Entry point for the API: a batch, the areas, then the core intents. Unknown kinds are rejected.
/// Every plan, whatever compiled it, passes the same final checks.
pub fn compile_value(v: &serde_json::Value, r: &mut dyn Router) -> Result<Plan, String> {
    let p = compile_one(v, r, true)?;
    if !p.ops.iter().chain(&p.undo).all(Op::valid) {
        return Err("a value contains characters RouterOS commands can't carry".into());
    }
    if p.undo.iter().any(Op::has_secret) {
        return Err("internal: an inverse must not carry a secret".into());
    }
    Ok(p)
}

/// Most intents one batch may hold: one form's worth (client settings), not a whole config.
pub const BATCH_MAX: usize = 8;

fn compile_one(v: &serde_json::Value, r: &mut dyn Router, top: bool) -> Result<Plan, String> {
    let kind = v.get("kind").and_then(|k| k.as_str()).ok_or("intent needs a kind")?;
    if kind == "batch" {
        return batch(v, r, top);
    }
    for area in AREAS {
        if let Some(p) = area(v, r) {
            return p;
        }
    }
    let i: Intent = serde_json::from_value(v.clone()).map_err(|e| format!("invalid {kind} intent: {e}"))?;
    compile(&i, r)
}

/// Several intents applied as one change: ops in order, undo in reverse (the last change is undone first).
/// Revertible only if every part is; risk and warnings are the highest and the union of the parts.
fn batch(v: &serde_json::Value, r: &mut dyn Router, top: bool) -> Result<Plan, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct B {
        #[allow(dead_code)]
        kind: String,
        title: String,
        intents: Vec<serde_json::Value>,
    }
    if !top {
        return Err("a batch can't contain another batch".into());
    }
    let b: B = serde_json::from_value(v.clone()).map_err(|e| format!("invalid batch: {e}"))?;
    if b.intents.is_empty() || b.intents.len() > BATCH_MAX {
        return Err(format!("a batch holds 1-{BATCH_MAX} changes"));
    }
    let title = b.title.trim();
    if title.is_empty() || title.len() > 120 || title.chars().any(char::is_control) {
        return Err("invalid batch title".into());
    }
    let parts = b.intents.iter().map(|i| compile_one(i, r, false)).collect::<Result<Vec<_>, _>>()?;
    // one part without an undo takes the automatic revert from all of them: never from a change that can lock people out
    if parts.iter().any(|p| !p.revertible) && parts.iter().any(|p| p.revertible && p.risk == Risk::High) {
        return Err("a high-risk change can't be combined with one that has no undo, because it would lose its automatic revert: apply them one after the other".into());
    }
    let mut plan = Plan { title: title.to_string(), risk: Risk::Low, warnings: vec![], ops: vec![], undo: vec![], revertible: true };
    for p in &parts {
        plan.risk = plan.risk.max(p.risk);
        plan.revertible &= p.revertible;
        plan.ops.extend(p.ops.iter().cloned());
        plan.warnings.extend(p.warnings.iter().filter(|w| !plan.warnings.contains(w)).cloned().collect::<Vec<_>>());
    }
    for p in parts.iter().rev() {
        plan.undo.extend(p.undo.iter().cloned());
    }
    if !plan.revertible {
        plan.undo.clear();
    }
    Ok(plan)
}

/// Shorthand for areas.
pub fn plan(title: String, risk: Risk, ops: Vec<Op>, undo: Vec<Op>) -> Plan {
    Plan { title, risk, warnings: vec![], ops, undo, revertible: true }
}

/// RouterOS clock → start-date/start-time `secs` later, in the same date format the router used.
/// Handles both `2026-01-15` (7.10+) and `jan/15/2026`.
pub fn later(date: &str, time: &str, secs: u64) -> Option<(String, String)> {
    const MON: [&str; 12] = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
    let (y, m, d, iso) = if let Some((y, rest)) = date.split_once('-') {
        let (m, d) = rest.split_once('-')?;
        (y.parse::<i64>().ok()?, m.parse::<i64>().ok()?, d.parse::<i64>().ok()?, true)
    } else {
        let mut it = date.split('/');
        let mon = it.next()?.to_ascii_lowercase();
        let m = MON.iter().position(|x| *x == mon)? as i64 + 1;
        let d: i64 = it.next()?.parse().ok()?;
        (it.next()?.parse().ok()?, m, d, false)
    };
    let mut t = time.split(':').map(|x| x.parse::<i64>().ok());
    let (hh, mm, ss) = (t.next()??, t.next()??, t.next()??);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 59 {
        return None;
    }
    // days from civil (Howard Hinnant), so month and year rollovers are exact
    let days = |y: i64, m: i64, d: i64| {
        let y = if m <= 2 { y - 1 } else { y };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
        era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy
    };
    let total = days(y, m, d) * 86400 + hh * 3600 + mm * 60 + ss + secs as i64;
    let (z, rem) = (total.div_euclid(86400), total.rem_euclid(86400));
    // `days` counts from 0000-03-01, which is what the inverse below expects
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d2 = doy - (153 * mp + 2) / 5 + 1;
    let m2 = if mp < 10 { mp + 3 } else { mp - 9 };
    let y2 = yoe + era * 400 + if m2 <= 2 { 1 } else { 0 };
    let date = if iso { format!("{y2:04}-{m2:02}-{d2:02}") } else { format!("{}/{d2:02}/{y2:04}", MON[(m2 - 1) as usize]) };
    Some((date, format!("{:02}:{:02}:{:02}", rem / 3600, rem % 3600 / 60, rem % 60)))
}

/// The revert job: removes itself first, then runs the inverse, then logs.
pub fn revert_script(id: &str, plan: &Plan) -> Result<String, String> {
    let mut parts = vec![format!("/system/scheduler/remove [find name=\"tik-revert-{id}\"]")];
    // each inverse in its own :do so one failure doesn't stop the rest
    // an add whose anchor is gone is still made, at the end, rather than lost
    parts.extend(plan.undo.iter().map(|op| match op.unanchored() {
        Some(plain) => format!(":do {{ {} }} on-error={{ :do {{ {} }} on-error={{}} }}", op.to_cli(), plain.to_cli()),
        None => format!(":do {{ {} }} on-error={{}}", op.to_cli()),
    }));
    parts.push(format!(":log warning \"tikontrol: change {id} was not confirmed and has been reverted\""));
    let s = parts.join("; ");
    if !valid_value(&s) {
        return Err("revert script too long: split the change into smaller ones".into());
    }
    Ok(s)
}

pub fn arm_cmd(id: &str, plan: &Plan, clock: (&str, &str), policy: &str) -> Result<Cmd, String> {
    let (date, time) = later(clock.0, clock.1, WINDOW_SECS).ok_or("cannot read the router clock")?;
    Ok(Cmd::new("/system/scheduler/add")
        .arg("name", &format!("tik-revert-{id}"))
        .arg("start-date", &date)
        .arg("start-time", &time)
        // not 0s: a one-shot job whose time passed while the router was down or hung never runs, and the change
        // stays. With an interval RouterOS runs it at the next minute after boot; the script removes itself first.
        .arg("interval", "1m")
        .arg("policy", policy)
        .arg("comment", "tikontrol Safe apply: reverts this change unless it is confirmed")
        .arg("on-event", &revert_script(id, plan)?))
}

/// What the revert job may do: as little as its undo needs. Seen on CHR 7.25: router users and their SSH keys need
/// `policy`, and a schedule or script can only be edited by a job that has every policy the schedule or script has.
/// RouterOS refuses that edit to a user without those policies too, so this never gives anyone more than they had.
fn job_policy(r: &mut dyn Router, plan: &Plan) -> Result<String, String> {
    let mut all: Vec<String> = ["read", "write", "test"].map(String::from).to_vec();
    let mut need = |list: &str| {
        for x in list.split(',').map(str::trim).filter(|x| !x.is_empty() && x.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')) {
            if !all.iter().any(|a| a == x) {
                all.push(x.to_string());
            }
        }
    };
    let jobs = |op: &&Op| matches!(op.path, "/system/scheduler" | "/system/script");
    for op in plan.ops.iter().chain(&plan.undo).filter(jobs) {
        op.args.iter().filter(|(k, _)| *k == "policy").for_each(|(_, v)| need(v));
    }
    for op in &plan.undo {
        if op.path.starts_with("/user/") {
            need("policy");
        }
        if let (true, Some((k, v))) = (jobs(&op), &op.find) {
            for row in r.run(&Cmd::new(&format!("{}/print", op.path)).proplist(&["policy"]).query(k, v))? {
                need(row.get("policy").map_or("", String::as_str));
            }
        }
    }
    Ok(all.join(","))
}

pub fn disarm(r: &mut dyn Router, id: &str) -> Result<usize, String> {
    Op::on("/system/scheduler", "remove", "name", &format!("tik-revert-{id}"), vec![]).run(r)
}

pub fn undo_now(r: &mut dyn Router, plan: &Plan) -> Vec<String> {
    plan.undo.iter().filter_map(|op| op.run(r).err().map(|e| format!("{}: {e}", op.to_cli()))).collect()
}

/// Why a change was not applied. `pending`: the revert job may still be on the router and will run at its time.
#[derive(Debug)]
pub struct Failed {
    pub msg: String,
    pub pending: bool,
}

impl From<String> for Failed {
    fn from(msg: String) -> Self {
        Failed { msg, pending: false }
    }
}

/// Arms the revert, then applies. On any failure it undoes what ran and removes the job. When the connection itself
/// broke, a command may still be running on the router: then nothing is undone from here and the armed job does it.
pub fn start(r: &mut dyn Router, id: &str, plan: &Plan) -> Result<(), Failed> {
    if plan.revertible {
        let clock = r.run(&Cmd::new("/system/clock/print").proplist(&["date", "time"]))?;
        let c = clock.first().ok_or_else(|| "cannot read the router clock".to_string())?;
        let arm = arm_cmd(id, plan, (c.get("date").map_or("", |s| s), c.get("time").map_or("", |s| s)), &job_policy(r, plan)?)?;
        if let Err(e) = r.run(&arm) {
            let hint = if r.broken() { "" } else { " (the scheduler is unavailable in home device-mode)" };
            return Err(Failed { msg: format!("could not arm the automatic revert, nothing was changed: {e}{hint}"), pending: r.broken() });
        }
    }
    for op in &plan.ops {
        // a `set` or `remove` on one row by its .id that finds nothing would "succeed" without changing anything:
        // the row was removed or replaced since the preview, so the change is not what was reviewed
        let res = op.run(r).and_then(|n| if n == 0 && op.find.as_ref().is_some_and(|(k, _)| *k == ".id") { Err("matched nothing: that row is gone, reload and try again".into()) } else { Ok(n) });
        if let Err(e) = res {
            if !plan.revertible {
                return Err(format!("{} failed: {e}. This change has no undo: what ran before it stays", op.to_cli()).into());
            }
            let left = if r.broken() { vec![] } else { undo_now(r, plan) };
            if r.broken() || disarm(r, id).is_err() {
                let msg = format!("{} failed: {e}. The router undoes this change by itself within 6 minutes; wait for that before you try again", op.to_cli());
                return Err(Failed { msg, pending: true });
            }
            return Err(format!("{} failed: {e}. Undone{}", op.to_cli(), if left.is_empty() { String::new() } else { format!(" except: {}", left.join("; ")) }).into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ros::queries::tests::{row, Fake};

    fn plan(i: Intent) -> Plan {
        compile(&i, &mut Fake::default()).unwrap()
    }

    #[test]
    fn block_compiles_with_its_inverse() {
        let p = plan(Intent::BlockClient { mac: "aa-bb-cc-dd-ee-ff".into() });
        assert_eq!(p.cli(), [r#"/ip/firewall/filter/add chain=forward src-mac-address=AA:BB:CC:DD:EE:FF action=drop comment=tik:block:AA:BB:CC:DD:EE:FF"#]);
        let mut f = Fake::default();
        f.answers.insert("/ip/firewall/filter/print".into(), Ok(vec![row(&[(".id", "*2A")])]));
        let p = compile(&Intent::BlockClient { mac: "AA:BB:CC:DD:EE:FF".into() }, &mut f).unwrap();
        assert!(p.cli()[0].ends_with("place-before=*2A"));
        assert_eq!(p.undo_cli(), [r#"/ip/firewall/filter/remove [find comment="tik:block:AA:BB:CC:DD:EE:FF"]"#]);
    }

    #[test]
    fn the_command_line_takes_flags_as_bare_words() {
        // `blackhole=yes` and `fib=""` are syntax errors on the router's command line, and one stops the whole revert script
        let op = Op::add("/ip/route", vec![("dst-address", "192.0.2.0/24".into()), ("blackhole", "yes".into()), ("comment", "x".into())]);
        assert_eq!(op.to_cli(), "/ip/route/add dst-address=192.0.2.0/24 blackhole comment=x");
        assert_eq!(Op::add("/routing/table", vec![("name", "t".into()), ("fib", String::new())]).to_cli(), "/routing/table/add name=t fib");
    }

    #[test]
    fn the_revert_job_gets_only_the_policies_its_undo_needs() {
        let mut f = Fake::default();
        f.answers.insert("/system/scheduler/print".into(), Ok(vec![row(&[("policy", "ftp,reboot,read,write")])]));
        let with = |ops: Vec<Op>, op: Op| Plan { title: String::new(), risk: Risk::Low, warnings: vec![], ops, undo: vec![op], revertible: true };
        let on = |path| Op::on(path, "remove", "comment", "x", vec![]);
        assert_eq!(job_policy(&mut f, &with(vec![], on("/user/ssh-keys"))).unwrap(), "read,write,test,policy");
        for p in ["/ip/route", "/user-manager/user", "/ip/service"] {
            assert_eq!(job_policy(&mut f, &with(vec![], on(p))).unwrap(), "read,write,test", "{p}");
        }
        // an existing schedule: all of its own policies, or the job can't touch it
        assert_eq!(job_policy(&mut f, &with(vec![], on("/system/scheduler"))).unwrap(), "read,write,test,ftp,reboot");
        // one this change creates isn't on the router yet
        let add = Op::add("/system/script", vec![("name", "x".into()), ("policy", "read,reboot".into())]);
        assert_eq!(job_policy(&mut Fake::default(), &with(vec![add], on("/system/script"))).unwrap(), "read,write,test,reboot");
        // not known: refused, never armed with an undo that can't work
        f.answers.insert("/system/scheduler/print".into(), Err("timeout".into()));
        assert!(job_policy(&mut f, &with(vec![], on("/system/scheduler"))).is_err());
    }

    #[test]
    fn a_service_change_skips_its_open_connections() {
        let mut f = Fake::default();
        f.answers.insert("/ip/service/print".into(), Ok(vec![row(&[(".id", "*4"), ("dynamic", "false")]), row(&[(".id", "*C"), ("dynamic", "true")])]));
        f.answers.insert("/ip/service/set".into(), Ok(vec![]));
        assert_eq!(Op::on("/ip/service", "set", "name", "ssh", vec![("disabled", "yes".into())]).run(&mut f).unwrap(), 1);
    }

    #[test]
    fn forget_and_services_protect_user_config() {
        let m = "AA:BB:CC:DD:EE:FF";
        let mut f = Fake::default();
        assert!(compile(&Intent::ForgetClient { mac: m.into() }, &mut f).unwrap_err().contains("nothing remembered"));
        f.answers.insert("/ip/arp/print".into(), Ok(vec![row(&[("dynamic", "false")])]));
        assert!(compile(&Intent::ForgetClient { mac: m.into() }, &mut f).unwrap_err().contains("static ARP"));
        f.answers.insert("/ip/arp/print".into(), Ok(vec![row(&[("dynamic", "true")])]));
        let p = compile(&Intent::ForgetClient { mac: m.into() }, &mut f).unwrap();
        assert_eq!(p.cli(), [format!("/ip/arp/remove [find mac-address=\"{m}\"]")]);
        assert!(!p.revertible);
        let off = |n: &str| compile(&Intent::SetService { name: n.into(), enabled: false }, &mut Fake::default());
        assert!(off("api-ssl").is_err(), "tikontrol's own link");
        let mut f = Fake::default();
        f.answers.insert("/ip/service/print".into(), Ok(vec![row(&[("disabled", "true")])]));
        let p = compile(&Intent::SetService { name: "ssh".into(), enabled: true }, &mut f).unwrap();
        assert_eq!((p.cli()[0].as_str(), p.undo_cli()[0].as_str()), (r#"/ip/service/set [find where name="ssh" and !dynamic] disabled=no"#, r#"/ip/service/set [find where name="ssh" and !dynamic] disabled=yes"#));
    }

    #[test]
    fn update_and_backup_intents() {
        let c = |v: serde_json::Value, f: &mut Fake| compile_value(&v, f);
        let mut f = Fake::default();
        assert!(c(serde_json::json!({"kind": "install-update"}), &mut f).unwrap_err().contains("check for updates first"));
        f.answers.insert("/system/package/update/print".into(), Ok(vec![row(&[("installed-version", "7.25"), ("latest-version", "7.25.1")])]));
        let p = c(serde_json::json!({"kind": "install-update"}), &mut f).unwrap();
        assert_eq!((p.risk, p.revertible), (Risk::High, false));
        let p = c(serde_json::json!({"kind": "backup-schedule", "enabled": true}), &mut Fake::default()).unwrap();
        assert!(p.cli()[0].starts_with("/system/scheduler/add name=tik-backup interval=7d"));
        assert_eq!(p.undo_cli(), [r#"/system/scheduler/remove [find name="tik-backup"]"#]);
        let mut f = Fake::default();
        f.answers.insert("/system/scheduler/print".into(), Ok(vec![row(&[("interval", "1d")])]));
        let p = c(serde_json::json!({"kind": "backup-schedule", "enabled": false}), &mut f).unwrap();
        assert!(p.undo_cli()[0].contains("interval=1d"), "turning it off can be undone with the same interval");
        // ... and the same start, or every later run would shift to the time of the revert (seen on CHR)
        f.answers.insert("/system/scheduler/print".into(), Ok(vec![row(&[("interval", "1w"), ("start-date", "2026-01-05"), ("start-time", "03:10:00")])]));
        let p = c(serde_json::json!({"kind": "backup-schedule", "enabled": false}), &mut f).unwrap();
        assert!(p.undo_cli()[0].ends_with("start-date=2026-01-05 start-time=03:10:00"), "{:?}", p.undo_cli());
        assert!(c(serde_json::json!({"kind": "backup-schedule", "enabled": true, "interval": "5m"}), &mut Fake::default()).is_err());
        assert!(c(serde_json::json!({"kind": "restore-backup", "name": "x.rsc"}), &mut Fake::default()).is_err());
        assert!(c(serde_json::json!({"kind": "restore-backup", "name": "x.backup"}), &mut Fake::default()).unwrap_err().contains("no such file"));
    }

    /// A high-risk change keeps its automatic revert: it can't be bundled with something that has no undo.
    #[test]
    fn a_batch_never_takes_the_revert_from_a_high_risk_change() {
        let b = |parts: serde_json::Value| compile_value(&serde_json::json!({ "kind": "batch", "title": "t", "intents": parts }), &mut Fake::default());
        let input = serde_json::json!({ "kind": "input-rule", "name": "x", "action": "drop", "src": "10.0.0.5" });
        let reboot = serde_json::json!({ "kind": "reboot" });
        assert!(b(serde_json::json!([reboot, input])).unwrap_err().contains("automatic revert"));
        assert!(b(serde_json::json!([input])).unwrap().revertible);
        assert!(!b(serde_json::json!([reboot])).unwrap().revertible);
    }

    #[test]
    fn a_batch_applies_in_order_and_undoes_in_reverse() {
        let v = serde_json::json!({ "kind": "batch", "title": "Settings for TV", "intents": [
            { "kind": "dns-record", "name": "tv.lan", "address": "10.0.0.5" },
            { "kind": "block-client", "mac": "AA:BB:CC:DD:EE:FF" },
        ]});
        let p = compile_value(&v, &mut Fake::default()).unwrap();
        assert_eq!(p.title, "Settings for TV");
        assert!(p.cli()[0].starts_with("/ip/dns/static/add") && p.cli()[1].starts_with("/ip/firewall/filter/add"));
        assert!(p.undo_cli()[0].starts_with("/ip/firewall/filter/remove") && p.undo_cli()[1].starts_with("/ip/dns/static/remove"));
        let nested = serde_json::json!({ "kind": "batch", "title": "x", "intents": [v] });
        assert!(compile_value(&nested, &mut Fake::default()).unwrap_err().contains("another batch"));
        let empty = serde_json::json!({ "kind": "batch", "title": "x", "intents": [] });
        assert!(compile_value(&empty, &mut Fake::default()).is_err());
        let bad = serde_json::json!({ "kind": "batch", "title": "x", "intents": [{ "kind": "dns-record", "name": "a b", "address": "10.0.0.5" }] });
        assert!(compile_value(&bad, &mut Fake::default()).is_err(), "each part is validated");
    }

    #[test]
    fn client_actions_need_the_client_on_the_router() {
        let m = "AA:BB:CC:DD:EE:FF";
        // found on CHR: with no lease / no Wi-Fi registration these used to "succeed" without a change
        assert!(compile(&Intent::FixedIp { mac: m.into(), address: String::new() }, &mut Fake::default()).unwrap_err().contains("no DHCP lease"));
        assert!(compile(&Intent::KickWifi { mac: m.into() }, &mut Fake::default()).unwrap_err().contains("not connected over Wi-Fi"));
        let mut f = Fake::default();
        f.answers.insert("/ip/dhcp-server/lease/print".into(), Ok(vec![row(&[("dynamic", "false")])]));
        assert!(compile(&Intent::FixedIp { mac: m.into(), address: String::new() }, &mut f).unwrap_err().contains("already has a fixed IP"), "undo would delete a static lease");
        f.answers.insert("/ip/dhcp-server/lease/print".into(), Ok(vec![row(&[("dynamic", "true")])]));
        f.answers.insert("/interface/wireless/registration-table/print".into(), Err("no such command prefix".into()));
        f.answers.insert("/interface/wifi/registration-table/print".into(), Ok(vec![row(&[("mac-address", m)])]));
        assert!(compile(&Intent::FixedIp { mac: m.into(), address: String::new() }, &mut f).unwrap().cli()[0].starts_with("/ip/dhcp-server/lease/make-static"));
        assert!(compile(&Intent::KickWifi { mac: m.into() }, &mut f).unwrap().cli()[0].starts_with("/interface/wifi/registration-table/remove"));
    }

    #[test]
    fn input_is_validated_at_the_boundary() {
        let bad = [
            Intent::BlockClient { mac: "nope".into() },
            Intent::DnsRecord { name: "a b".into(), address: "10.0.0.1".into() },
            Intent::DnsRecord { name: "ok.lan".into(), address: "10.0.0.1; /system/reboot".into() },
            Intent::PortForward { protocol: "icmp".into(), port: 80, to_ip: "10.0.0.2".into(), to_port: 80, name: String::new() },
            Intent::PortForward { protocol: "tcp".into(), port: 80, to_ip: "8.8.8.8".into(), to_port: 80, name: String::new() },
            Intent::StaticRoute { dst: "0.0.0.0/0".into(), gateway: "10.0.0.1".into(), distance: 1 },
            Intent::LimitClient { mac: "AA:BB:CC:DD:EE:FF".into(), ip: "10.0.0.5".into(), down: "10M; x".into(), up: "1M".into() },
            Intent::DisableServices { names: vec!["ssh".into()] },
            Intent::WireguardPeer { interface: "wg0".into(), name: "x".into(), public_key: "short".into(), allowed_address: "10.1.0.2/32".into(), internet_only: false },
            Intent::SetAdlist { url: "http://x".into(), disabled: true },
        ];
        for b in bad {
            assert!(compile(&b, &mut Fake::default()).is_err(), "{b:?}");
        }
    }

    #[test]
    fn untrusted_values_are_quoted_in_cli_and_scripts() {
        let mut f = Fake::default();
        f.answers.insert("/ip/dns/static/print".into(), Ok(vec![row(&[("name", "x.lan"), ("address", "10.0.0.9\"; /system/reboot; \"")])]));
        let p = compile(&Intent::RemoveDnsRecord { name: "x.lan".into() }, &mut f).unwrap();
        let s = revert_script("ab12", &p).unwrap();
        assert!(s.contains(r#"address="10.0.0.9\"; /system/reboot; \"""#), "{s}");
    }

    #[test]
    fn the_revert_job_still_runs_after_its_time_was_missed() {
        let p = compile(&Intent::RemoveDnsRecord { name: "x.lan".into() }, &mut {
            let mut f = Fake::default();
            f.answers.insert("/ip/dns/static/print".into(), Ok(vec![row(&[("name", "x.lan"), ("address", "10.0.0.9")])]));
            f
        })
        .unwrap();
        let w = arm_cmd("ab12", &p, ("2026-11-09", "23:58:00"), "read,write,test").unwrap().words().unwrap().to_vec();
        // a one-shot (0s) job missed while the router was down never runs; an interval job runs at the next slot
        assert!(w.contains(&"=interval=1m".to_string()), "{w:?}");
        assert!(w.iter().any(|x| x.starts_with("=on-event=/system/scheduler/remove [find name=\"tik-revert-ab12\"]")), "removes itself first: {w:?}");
    }

    #[test]
    fn port_forward_warns() {
        let p = plan(Intent::PortForward { protocol: "tcp".into(), port: 443, to_ip: "192.168.88.10".into(), to_port: 8443, name: "NAS".into() });
        assert_eq!(p.risk, Risk::Medium);
        assert!(p.warnings[0].contains("whole internet"));
        assert!(p.cli()[0].contains("in-interface-list=WAN"));
    }

    #[test]
    fn disabling_services_is_high_risk_and_restores_previous_state() {
        let mut f = Fake::default();
        f.answers.insert("/ip/service/print".into(), Ok(vec![row(&[("disabled", "false")])]));
        let p = compile(&Intent::DisableServices { names: vec!["telnet".into()] }, &mut f).unwrap();
        assert_eq!(p.risk, Risk::High);
        assert_eq!(p.undo_cli(), [r#"/ip/service/set [find where name="telnet" and !dynamic] disabled=no"#]);
    }

    #[test]
    fn later_rolls_over_days_months_and_years() {
        assert_eq!(later("2026-01-15", "12:00:00", 300), Some(("2026-01-15".into(), "12:05:00".into())));
        assert_eq!(later("2026-12-31", "23:58:00", 300), Some(("2027-01-01".into(), "00:03:00".into())));
        assert_eq!(later("2028-02-28", "23:59:00", 300), Some(("2028-02-29".into(), "00:04:00".into())));
        assert_eq!(later("jan/31/2026", "23:59:59", 300), Some(("feb/01/2026".into(), "00:04:59".into())));
        assert_eq!(later("garbage", "12:00:00", 1), None);
        assert_eq!(later("2026-13-01", "12:00:00", 1), None);
    }

    #[test]
    fn start_arms_before_applying_and_undoes_on_failure() {
        let mut f = Fake::default();
        f.answers.insert("/system/clock/print".into(), Ok(vec![row(&[("date", "2026-01-15"), ("time", "10:00:00")])]));
        f.answers.insert("/ip/dns/static/add".into(), Err("failure: entry already exists".into()));
        f.answers.insert("/ip/dns/static/print".into(), Ok(vec![row(&[(".id", "*9")])]));
        f.answers.insert("/system/scheduler/print".into(), Ok(vec![row(&[(".id", "*A")])]));
        let p = plan(Intent::DnsRecord { name: "nas.lan".into(), address: "10.0.0.4".into() });
        let e = start(&mut f, "id1", &p).unwrap_err();
        assert!(e.msg.contains("Undone") && !e.pending);
        let paths: Vec<&str> = f.seen.iter().map(|w| w[0].as_str()).collect();
        let arm = paths.iter().position(|p| *p == "/system/scheduler/add").unwrap();
        let add = paths.iter().position(|p| *p == "/ip/dns/static/add").unwrap();
        assert!(arm < add, "revert is armed first: {paths:?}");
        assert!(paths.contains(&"/ip/dns/static/remove"));
        assert!(paths.contains(&"/system/scheduler/remove"));
        let sched = &f.seen[arm];
        assert!(sched.contains(&"=start-time=10:05:00".to_string()));
        assert!(sched.iter().any(|w| w.starts_with("=on-event=/system/scheduler/remove [find name=\"tik-revert-id1\"]")));
    }

    /// Answers like `Fake` until a command under `at` is sent, then the connection is gone.
    struct Drops(Fake, &'static str, bool);
    impl Router for Drops {
        fn run(&mut self, cmd: &Cmd) -> Result<Vec<crate::ros::conn::Row>, String> {
            self.2 |= cmd.path() == self.1;
            if self.2 { Err("router read failed: timed out".into()) } else { self.0.run(cmd) }
        }
        fn broken(&self) -> bool {
            self.2
        }
    }

    #[test]
    fn a_change_that_times_out_is_left_to_the_routers_revert_job() {
        let run = |at| {
            let mut f = Fake::default();
            f.answers.insert("/system/clock/print".into(), Ok(vec![row(&[("date", "2026-01-15"), ("time", "10:00:00")])]));
            let p = plan(Intent::DnsRecord { name: "nas.lan".into(), address: "10.0.0.4".into() });
            start(&mut Drops(f, at, false), "id1", &p).unwrap_err()
        };
        let e = run("/ip/dns/static/add");
        assert!(e.pending && e.msg.contains("by itself") && !e.msg.contains("Undone"), "{e:?}");
        assert!(run("/system/scheduler/add").pending, "the job may have been made before the answer got lost");
        assert!(!run("/system/clock/print").pending, "nothing was sent that could be undone later");
    }

    #[test]
    fn no_scheduler_means_no_change() {
        let mut f = Fake::default();
        f.answers.insert("/system/clock/print".into(), Ok(vec![row(&[("date", "2026-01-15"), ("time", "10:00:00")])]));
        f.answers.insert("/system/scheduler/add".into(), Err("not allowed by device-mode".into()));
        let p = plan(Intent::BlockClient { mac: "AA:BB:CC:DD:EE:FF".into() });
        assert!(start(&mut f, "x", &p).unwrap_err().msg.contains("nothing was changed"));
        assert!(!f.seen.iter().any(|w| w[0] == "/ip/firewall/filter/add"));
    }

    #[test]
    fn secrets_are_masked_in_cli() {
        let op = Op::add("/radius", vec![("address", "10.0.0.1".into()), ("secret", "topsecret".into())]);
        assert_eq!(op.to_cli(), r#"/radius/add address=10.0.0.1 secret="********""#);
    }

    #[test]
    fn areas_are_reached_through_compile_value() {
        let v = serde_json::json!({"kind": "block-domain", "domain": "example.com"});
        assert!(compile_value(&v, &mut Fake::default()).unwrap().title.contains("example.com"));
        assert!(compile_value(&serde_json::json!({"kind": "nope"}), &mut Fake::default()).is_err());
    }

    #[test]
    fn anchors_are_looked_up_when_run_and_a_gone_anchor_still_adds() {
        let op = Op::add("/ip/firewall/filter", vec![("chain", "forward".into()), (PLACE_BEFORE_TAG, "tik:app:b".into()), ("comment", "tik:app:a".into())]);
        let mut f = Fake::default();
        f.answers.insert("/ip/firewall/filter/print".into(), Ok(vec![row(&[(".id", "*9")])]));
        op.run(&mut f).unwrap();
        assert_eq!(f.seen[0], ["/ip/firewall/filter/print", "=.proplist=.id", "?comment=tik:app:b"]);
        assert_eq!(f.seen[1], ["/ip/firewall/filter/add", "=chain=forward", "=place-before=*9", "=comment=tik:app:a"]);
        // no such rule any more: appended
        let mut f = Fake::default();
        op.run(&mut f).unwrap();
        assert_eq!(f.seen[1], ["/ip/firewall/filter/add", "=chain=forward", "=comment=tik:app:a"]);
        // a stale .id: the router refuses it, the rule is added at the end instead
        struct Stale(Vec<Vec<String>>);
        impl Router for Stale {
            fn run(&mut self, cmd: &Cmd) -> Result<Vec<crate::ros::conn::Row>, String> {
                let w = cmd.words()?.to_vec();
                let bad = w.iter().any(|x| x.starts_with("=place-before="));
                self.0.push(w);
                if bad { Err("no such item".into()) } else { Ok(vec![]) }
            }
        }
        let mut s = Stale(vec![]);
        Op::add("/ip/firewall/filter", vec![("chain", "forward".into()), ("place-before", "*7".into())]).run(&mut s).unwrap();
        assert_eq!(s.0.last().unwrap(), &["/ip/firewall/filter/add", "=chain=forward"]);
    }

    #[test]
    fn sign_and_run_name_their_target_number_other_verbs_numbers() {
        for (verb, key) in [("sign", "=number=*5"), ("run", "=number=*5"), ("remove", "=numbers=*5"), ("export-certificate", "=numbers=*5")] {
            let mut f = Fake::default();
            f.answers.insert("/certificate/print".into(), Ok(vec![row(&[(".id", "*5")])]));
            Op::on("/certificate", verb, "name", "tik-ovpn-ca", vec![]).run(&mut f).unwrap();
            assert_eq!(f.seen[1], [format!("/certificate/{verb}"), key.to_string()], "{verb}");
        }
    }

    #[test]
    fn unblock_and_resume_need_something_to_undo() {
        // a no-op unblock must not be accepted: its revert would block the client
        let mut f = Fake::default();
        for k in ["unblock-client", "resume-client"] {
            let e = compile_value(&serde_json::json!({"kind": k, "mac": "02:00:00:AA:BB:01"}), &mut f).unwrap_err();
            assert!(e.contains("is not"), "{e}");
        }
        f.answers.insert("/ip/firewall/filter/print".into(), Ok(vec![crate::ros::queries::tests::row(&[("comment", "tik:block:02:00:00:AA:BB:01")])]));
        let p = compile_value(&serde_json::json!({"kind": "unblock-client", "mac": "02:00:00:AA:BB:01"}), &mut f).unwrap();
        assert_eq!(p.cli(), [r#"/ip/firewall/filter/remove [find comment="tik:block:02:00:00:AA:BB:01"]"#]);
    }

    #[test]
    fn intents_reject_unknown_fields() {
        assert!(serde_json::from_str::<Intent>(r#"{"kind":"block-client","mac":"AA:BB:CC:DD:EE:FF","extra":1}"#).is_err());
        assert!(serde_json::from_str::<Intent>(r#"{"kind":"run-script","source":"x"}"#).is_err());
        assert!(serde_json::from_str::<Intent>(r#"{"kind":"block-client","mac":"AA:BB:CC:DD:EE:FF"}"#).is_ok());
    }
}
