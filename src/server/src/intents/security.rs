//! Security / CyberSecure (docs/FEATURES.md): custom forward rules, zone policy over interface lists,
//! IP groups, app/domain blocking, ad and content lists, region and threat feeds, per-device isolation.
//!
//! Custom rules live in the forward chain. The input chain (traffic to the router itself, so also
//! management access) is only touched by the explicit high-risk `input-rule` kind.

use super::networks::{first_rule, print, rebuild, remove, slug, undo_adds, FILTER};
use crate::apply::{cidr, dns_name, ipv4, norm_mac, plan, ros_name, Op, Plan, Risk};
use crate::ros::conn::Router;
use serde::Deserialize;

const ALIST: &str = "/ip/firewall/address-list";
const RAW: &str = "/ip/firewall/raw";
const STATIC: &str = "/ip/dns/static";
const ADLIST: &str = "/ip/dns/adlist";
const SCRIPT: &str = "/system/script";
const SCHED: &str = "/system/scheduler";
const BFILTER: &str = "/interface/bridge/filter";

const RULE_FIELDS: &[&str] = &["chain", "action", "protocol", "src-address", "src-address-list", "dst-address", "dst-address-list", "dst-port", "in-interface-list", "out-interface-list", "connection-state"];

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum S {
    FirewallRule {
        name: String,
        action: String,
        #[serde(default)]
        protocol: String,
        #[serde(default)]
        src: String,
        #[serde(default)]
        src_list: String,
        #[serde(default)]
        dst: String,
        #[serde(default)]
        dst_list: String,
        #[serde(default)]
        dst_port: String,
    },
    RemoveFirewallRule { name: String },
    InputRule {
        name: String,
        action: String,
        #[serde(default)]
        protocol: String,
        #[serde(default)]
        src: String,
        #[serde(default)]
        src_list: String,
        #[serde(default)]
        dst_port: String,
    },
    RemoveInputRule { name: String },
    /// allow | block | default (= remove our rule)
    ZonePolicy { from: String, to: String, policy: String },
    AddressGroup { name: String, addresses: Vec<String> },
    RemoveAddressGroup { name: String },
    BlockDomain {
        domain: String,
        #[serde(default)]
        tls: bool,
    },
    UnblockDomain { domain: String },
    AddAdlist { url: String },
    /// One of [`ADLIST_PRESETS`] by id: the server picks the URL, the browser never sends one.
    AddAdlistPreset { preset: String },
    RemoveAdlist { url: String },
    RegionBlock { country: String, url: String },
    RemoveRegionBlock { country: String },
    ThreatFeed { name: String, url: String },
    RemoveThreatFeed { name: String },
    /// An IP group filled daily from an https list (UniFi "Network Lists" from a URL): no rules of its own.
    UrlGroup { name: String, url: String },
    RemoveUrlGroup { name: String },
    IsolateDevice { mac: String },
    UnisolateDevice { mac: String },
    /// SafeSearch for the whole router: search engines answer with their filtered results. `youtube` is
    /// off, moderate or strict (YouTube Restricted Mode). Replaces any earlier SafeSearch setting.
    SafeSearch { youtube: String },
    RemoveSafeSearch {},
    /// Stop devices on the LAN list from skipping the router's DNS: plain DNS to other servers is answered by the
    /// router, DNS over TLS/QUIC and well-known DNS-over-HTTPS resolvers are blocked.
    ForceLocalDns {},
    RemoveForceLocalDns {},
}

const KINDS: &[&str] = &[
    "firewall-rule",
    "remove-firewall-rule",
    "input-rule",
    "remove-input-rule",
    "zone-policy",
    "address-group",
    "remove-address-group",
    "block-domain",
    "unblock-domain",
    "add-adlist",
    "add-adlist-preset",
    "remove-adlist",
    "region-block",
    "remove-region-block",
    "threat-feed",
    "remove-threat-feed",
    "url-group",
    "remove-url-group",
    "isolate-device",
    "unisolate-device",
    "safe-search",
    "remove-safe-search",
    "force-local-dns",
    "remove-force-local-dns",
];

const NAT: &str = "/ip/firewall/nat";
const SAFE: &str = "tik:safesearch";
const GUARD: &str = "tik:dnsguard";
const DOH_LIST: &str = "tik-doh";
/// Fields of a `/ip/dns/static` row that SafeSearch and the DNS guard create, for undo.
const STATIC_FIELDS: &[&str] = &["name", "regexp", "type", "cname", "match-subdomain"];
/// Every Google search country domain: google.de, google.co.uk, google.com.au ...
const GOOGLE_CC: &str = r"^(www\.)?google\.([a-z][a-z]|com?\.[a-z][a-z])$";

/// (name, CNAME target) per search engine; YouTube is added by level.
const SAFE_NAMES: &[(&str, &str)] = &[
    ("google.com", "forcesafesearch.google.com"),
    ("www.google.com", "forcesafesearch.google.com"),
    ("www.bing.com", "strict.bing.com"),
    ("duckduckgo.com", "safe.duckduckgo.com"),
    ("www.duckduckgo.com", "safe.duckduckgo.com"),
];
const YOUTUBE_NAMES: &[&str] = &["www.youtube.com", "m.youtube.com", "youtubei.googleapis.com", "youtube.googleapis.com", "www.youtube-nocookie.com"];

/// Public DNS-over-HTTPS resolvers blocked on 443 by the DNS guard (IPv4). Browsers fall back to the system DNS
/// (the router) when these can't be reached. Not complete: any HTTPS server can also answer DNS.
pub const DOH_RESOLVERS: &[&str] = &[
    "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3", // Cloudflare
    "8.8.8.8", "8.8.4.4", // Google
    "9.9.9.9", "149.112.112.112", "9.9.9.11", "149.112.112.11", // Quad9
    "208.67.222.222", "208.67.220.220", // OpenDNS
    "94.140.14.14", "94.140.15.15", // AdGuard
    "185.228.168.9", "185.228.169.9", // CleanBrowsing
    "194.242.2.2", // Mullvad
    "86.54.11.1", "86.54.11.100", // DNS4EU
    "45.90.28.0/24", "45.90.30.0/24", // NextDNS
    "76.76.2.0/24", "76.76.10.0/24", // Control D
];

/// Content filter presets: (id, label, URL). Well-known public hosts lists the router downloads itself from a third
/// party (GitHub), so adding one is opt-in and says so. Each StevenBlack "alternates" list is the unified ads + malware
/// list plus its extension. Mirrored for display in src/ui/src/pages/settings/Security.svelte; this list is the authority.
pub const ADLIST_PRESETS: &[(&str, &str, &str)] = &[
    ("adult", "Adult content", "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn/hosts"),
    ("gambling", "Gambling", "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling/hosts"),
    ("family", "Family (adult content and gambling)", "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling-porn/hosts"),
];

/// The preset's (label, URL); unknown ids are refused.
pub fn adlist_preset(id: &str) -> Result<(&'static str, &'static str), String> {
    ADLIST_PRESETS.iter().find(|(k, _, _)| *k == id).map(|(_, l, u)| (*l, *u)).ok_or_else(|| "unknown preset: choose adult, gambling or family".into())
}

fn add_adlist(r: &mut dyn Router, url: &str, title: String) -> Result<Plan, String> {
    let u = https_url(url)?;
    if !print(r, ADLIST, &["url"], Some(("url", &u)))?.is_empty() {
        return Err("this list is already added".into());
    }
    let mut p = plan(title, Risk::Low, vec![Op::add(ADLIST, vec![("url", u.clone()), ("ssl-verify", "yes".into())])], vec![Op::on(ADLIST, "remove", "url", &u, vec![])]);
    p.warnings.push("Large lists need a bigger DNS cache (/ip/dns cache-size); names that don't fit are not blocked.".into());
    Ok(p)
}

pub fn compile(v: &serde_json::Value, r: &mut dyn Router) -> Option<Result<Plan, String>> {
    let kind = v.get("kind")?.as_str()?;
    if !KINDS.contains(&kind) {
        return None;
    }
    Some(serde_json::from_value::<S>(v.clone()).map_err(|e| format!("invalid {kind} intent: {e}")).and_then(|i| build(&i, r)))
}

/// IPv4 address, `a/n` or `a-b`.
fn addr(s: &str) -> Result<String, String> {
    let s = s.trim();
    if let Some((a, b)) = s.split_once('-') {
        let (a, b) = (ipv4(a)?, ipv4(b)?);
        if u32::from(a) > u32::from(b) {
            return Err("address range must be ordered".into());
        }
        return Ok(format!("{a}-{b}"));
    }
    if s.contains('/') { cidr(s) } else { ipv4(s).map(|a| a.to_string()) }
}

/// `80`, `8000-8100`, `80,443` (at most 15 parts).
fn ports(s: &str) -> Result<String, String> {
    let bad = || format!("invalid port list {s:?}");
    let parts: Vec<&str> = s.split(',').map(str::trim).collect();
    if parts.len() > 15 {
        return Err(bad());
    }
    let one = |p: &str| p.parse::<u16>().ok().filter(|n| *n > 0);
    for p in &parts {
        let ok = match p.split_once('-') {
            Some((a, b)) => matches!((one(a), one(b)), (Some(a), Some(b)) if a <= b),
            None => one(p).is_some(),
        };
        if !ok {
            return Err(bad());
        }
    }
    Ok(parts.join(","))
}

fn https_url(u: &str) -> Result<String, String> {
    let u = u.trim();
    let host_ok = u.strip_prefix("https://").is_some_and(|rest| !rest.is_empty() && !rest.split('/').next().unwrap_or("").contains('@'));
    let ok = host_ok && u.len() <= 512 && u.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~/:%&=+,".contains(&b));
    // no '?', '$', quotes or backslashes: the URL goes into a RouterOS script; no user:pass@ either
    ok.then(|| u.to_string()).ok_or_else(|| "the URL must be https://, without credentials or a query string (letters, digits and - . _ ~ / : % & = + , only)".into())
}

struct Match<'a> {
    protocol: &'a str,
    src: &'a str,
    src_list: &'a str,
    dst: &'a str,
    dst_list: &'a str,
    dst_port: &'a str,
}

fn rule_args(chain: &str, action: &str, m: &Match) -> Result<Vec<(&'static str, String)>, String> {
    if !matches!(action, "accept" | "drop" | "reject") {
        return Err("action must be accept, drop or reject".into());
    }
    let mut a = vec![("chain", chain.to_string()), ("action", action.to_string())];
    match m.protocol {
        "" => {}
        "tcp" | "udp" | "icmp" => a.push(("protocol", m.protocol.into())),
        _ => return Err("protocol must be tcp, udp or icmp".into()),
    }
    for (addr_v, list_v, ka, kl) in [(m.src, m.src_list, "src-address", "src-address-list"), (m.dst, m.dst_list, "dst-address", "dst-address-list")] {
        match (addr_v.trim().is_empty(), list_v.trim().is_empty()) {
            (false, false) => return Err("give an address or a group, not both".into()),
            (false, true) => a.push((ka, addr(addr_v)?)),
            (true, false) => a.push((kl, super::networks::ifname(list_v)?)),
            _ => {}
        }
    }
    if !m.dst_port.trim().is_empty() {
        if !matches!(m.protocol, "tcp" | "udp") {
            return Err("a port needs protocol tcp or udp".into());
        }
        a.push(("dst-port", ports(m.dst_port)?));
    }
    if action == "reject" {
        a.push(("reject-with", if m.protocol == "tcp" { "tcp-reset" } else { "icmp-network-unreachable" }.into()));
    }
    Ok(a)
}

/// A drop or reject rule on the input chain that matches everything would cut off tikontrol and everyone else.
fn no_lockout(action: &str, src: &str, src_list: &str, dst_port: &str) -> Result<(), String> {
    // written out in full, "everyone" and "every port" are still everything
    let anyone = src_list.trim().is_empty() && (src.trim().is_empty() || src.trim().ends_with("/0") || src.trim().ends_with("-255.255.255.255") && src.trim().starts_with("0."));
    let any_port = dst_port.trim().is_empty() || dst_port.split(',').any(|p| matches!(p.trim().split_once('-'), Some(("0" | "1", "65535"))));
    if action != "accept" && anyone && any_port {
        return Err("an input drop rule needs a source or a port: dropping everything locks you out".into());
    }
    Ok(())
}

/// Like `rebuild` for filter rules tagged `c` in `chain`, but the re-created rules go back where they
/// were (before the rule that followed them), not to the end of the chain. Order matters: an input
/// `accept` re-added after "drop all not coming from LAN" would never match.
fn rebuild_in_place(r: &mut dyn Router, chain: &str, fields: &[&'static str], c: &str) -> Result<Vec<Op>, String> {
    anchored(r, FILTER, Some(("chain", chain)), fields, c)
}

/// `rebuild` of the rows tagged `c` in `path` (within `scope`), each put back before the row that followed them.
/// Order matters for firewall rules and for overlapping DNS static entries (match-subdomain).
pub(crate) fn anchored(r: &mut dyn Router, path: &'static str, scope: Option<(&str, &str)>, fields: &[&'static str], c: &str) -> Result<Vec<Op>, String> {
    let mut undo = rebuild(r, path, fields, c)?;
    let rows = print(r, path, &[".id", "comment"], scope)?;
    let ours = |x: &crate::ros::conn::Row| x.get("comment").is_some_and(|v| v == c);
    let next = rows.iter().rposition(ours).and_then(|i| rows[i + 1..].iter().find(|x| !ours(x)));
    // a tikontrol rule next in line may be removed and re-added in the same batch, with a new .id by the
    // time this undo runs (seen on CHR): anchor on its tag, looked up then. Other rules by their .id.
    let anchor = next.and_then(|x| match x.get("comment") {
        Some(t) if t.starts_with("tik:") => Some((crate::apply::PLACE_BEFORE_TAG, t.clone())),
        _ => x.get(".id").map(|id| ("place-before", id.clone())),
    });
    if let Some((k, v)) = anchor {
        for op in &mut undo {
            let at = op.args.len().saturating_sub(1); // keep `comment` last, like `tagged`
            op.args.insert(at, (k, v.clone()));
        }
    }
    Ok(undo)
}

fn tagged(mut a: Vec<(&'static str, String)>, c: &str, before: &Option<String>) -> Vec<(&'static str, String)> {
    if let Some(id) = before {
        a.push(("place-before", id.clone()));
    }
    a.push(("comment", c.to_string()));
    a
}

/// A user's IP group name: a slug that doesn't start with `tik-`, which names tikontrol's own lists (region blocks,
/// threat feeds) and scripts; a group of that name would mix with or be replaced by them.
fn group_name(s: &str) -> Result<String, String> {
    let n = slug(s)?;
    if n.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("tik-")) {
        return Err(format!("group names starting with tik- are reserved for tikontrol's own lists: pick another name than {n}"));
    }
    Ok(n)
}

fn exists(r: &mut dyn Router, path: &str, c: &str) -> Result<bool, String> {
    Ok(!print(r, path, &[".id"], Some(("comment", c)))?.is_empty())
}

/// Address list filled from an https feed by a daily script `name`, plus raw drop rules both ways when `drop`.
fn feed(name: &str, list: &str, url: &str, c: &str, drop: bool) -> Vec<Op> {
    let src = format!(
        ":do {{ :local r [/tool/fetch url=\"{url}\" check-certificate=yes output=user as-value]; :if (($r->\"status\") = \"finished\") do={{ /ip/firewall/address-list/remove [find comment=\"{c}\"]; :local d ($r->\"data\"); :while ([:len $d] > 0) do={{ :local e [:find $d \"\\n\"]; :if ([:typeof $e] = \"nil\") do={{ :set e [:len $d] }}; :local l [:pick $d 0 $e]; :foreach x in={{\";\";\" \";\"\\r\";\"\\t\"}} do={{ :local s [:find $l $x]; :if ([:typeof $s] != \"nil\") do={{ :set l [:pick $l 0 $s] }} }}; :if ([:len $l] > 6 && [:pick $l 0 1] != \"#\") do={{ :do {{ /ip/firewall/address-list/add list=\"{list}\" address=$l comment=\"{c}\" }} on-error={{}} }}; :set d [:pick $d ($e + 1) [:len $d]] }} }} }} on-error={{ :log warning \"tikontrol: feed {list} could not be updated\" }}"
    );
    let mut ops = vec![
        Op::add(SCRIPT, vec![("name", name.to_string()), ("policy", "read,write,test".into()), ("source", src), ("comment", c.to_string())]),
        Op::add(SCHED, vec![("name", name.to_string()), ("start-time", "startup".into()), ("interval", "1d".into()), ("policy", "read,write,test".into()), ("on-event", format!("/system/script/run {name}")), ("comment", c.to_string())]),
    ];
    if drop {
        ops.push(Op::add(RAW, vec![("chain", "prerouting".into()), ("src-address-list", list.to_string()), ("action", "drop".into()), ("comment", c.to_string())]));
        ops.push(Op::add(RAW, vec![("chain", "prerouting".into()), ("dst-address-list", list.to_string()), ("action", "drop".into()), ("comment", c.to_string())]));
    }
    ops.push(Op::on(SCRIPT, "run", "name", name, vec![]));
    ops
}

fn feed_undo(c: &str, drop: bool) -> Vec<Op> {
    // entries the script added carry the same tag
    let mut v = vec![remove(SCHED, c), remove(SCRIPT, c)];
    if drop {
        v.push(remove(RAW, c));
    }
    v.push(remove(ALIST, c));
    v
}

fn feed_plan(title: String, list: &str, url: &str, c: &str) -> Plan {
    let mut p = plan(title, Risk::Medium, feed(list, list, url, c, true), feed_undo(c, true));
    p.warnings.push(format!("The router downloads {url} now and once a day. Only use a feed you trust: every address in it gets blocked, in both directions."));
    p.warnings.push("Very large lists can exceed what /tool/fetch keeps in memory; the script then logs a warning and keeps the old list.".into());
    p
}

/// The inverse of `feed(name, list, ..., drop)`, with the URL read back from the router's script.
fn remove_feed(r: &mut dyn Router, title: String, name: &str, list: &str, c: &str, drop: bool) -> Result<Plan, String> {
    let rows = print(r, SCRIPT, &["source"], Some(("comment", c)))?;
    let src = rows.first().and_then(|x| x.get("source")).ok_or("only feeds created by tikontrol can be removed here")?;
    let url = src.split_once("url=\"").and_then(|(_, rest)| rest.split_once('"')).map(|(u, _)| u).ok_or("cannot read the feed URL")?;
    let url = https_url(url)?;
    Ok(plan(title, Risk::Low, feed_undo(c, drop), feed(name, list, &url, c, drop)))
}

fn build(i: &S, r: &mut dyn Router) -> Result<Plan, String> {
    use S::*;
    Ok(match i {
        FirewallRule { name, action, protocol, src, src_list, dst, dst_list, dst_port } => {
            let name = ros_name(name)?;
            let c = format!("tik:fw:{name}");
            let args = rule_args("forward", action, &Match { protocol, src, src_list, dst, dst_list, dst_port })?;
            if exists(r, FILTER, &c)? {
                return Err(format!("a rule named {name} already exists"));
            }
            let before = first_rule(r, FILTER, "forward")?;
            let mut p = plan(format!("Firewall rule {name}: {action}"), Risk::Medium, vec![Op::add(FILTER, tagged(args, &c, &before))], vec![remove(FILTER, &c)]);
            p.warnings.push("The rule goes first in the forward chain, before FastTrack and \"accept established\", so it also matches open connections.".into());
            p
        }
        RemoveFirewallRule { name } | RemoveInputRule { name } => {
            let name = ros_name(name)?;
            let input = matches!(i, RemoveInputRule { .. });
            let c = format!("tik:{}:{name}", if input { "input" } else { "fw" });
            let mut fields = RULE_FIELDS.to_vec();
            fields.push("reject-with");
            let undo = rebuild_in_place(r, if input { "input" } else { "forward" }, &fields, &c)?;
            if undo.is_empty() {
                return Err("only rules created by tikontrol can be removed here".into());
            }
            let mut p = plan(format!("Remove {}rule {name}", if input { "input " } else { "firewall " }), if input { Risk::High } else { Risk::Low }, vec![remove(FILTER, &c)], undo);
            if input {
                p.warnings.push("High risk: changes access to the router itself (input chain). Make sure you can still reach it before keeping.".into());
            }
            p
        }
        InputRule { name, action, protocol, src, src_list, dst_port } => {
            let name = ros_name(name)?;
            let c = format!("tik:input:{name}");
            let args = rule_args("input", action, &Match { protocol, src, src_list, dst: "", dst_list: "", dst_port })?;
            no_lockout(action, src, src_list, dst_port)?;
            if exists(r, FILTER, &c)? {
                return Err(format!("a rule named {name} already exists"));
            }
            let before = first_rule(r, FILTER, "input")?;
            let mut p = plan(format!("Router access rule {name}: {action}"), Risk::High, vec![Op::add(FILTER, tagged(args, &c, &before))], vec![remove(FILTER, &c)]);
            p.warnings.push("High risk: input rules control access to the router itself, including WinBox, SSH, WebFig and the API tikontrol uses. A wrong rule locks you and tikontrol out.".into());
            p.warnings.push("If you are cut off, do nothing: the router removes the rule by itself in 5 minutes.".into());
            p
        }
        ZonePolicy { from, to, policy } => {
            let (a, b) = (super::networks::ifname(from)?, super::networks::ifname(to)?);
            if a == b {
                return Err("pick two different zones".into());
            }
            if !matches!(policy.as_str(), "allow" | "block" | "default") {
                return Err("policy must be allow, block or default".into());
            }
            for z in [&a, &b] {
                if print(r, "/interface/list", &["name"], Some(("name", z)))?.is_empty() {
                    return Err(format!("no interface list named {z}"));
                }
            }
            let c = format!("tik:zone:{a}:{b}");
            let mut undo = rebuild_in_place(r, "forward", RULE_FIELDS, &c)?;
            let mut ops = vec![remove(FILTER, &c)];
            if policy != "default" {
                let before = first_rule(r, FILTER, "forward")?;
                let mut args = vec![("chain", "forward".to_string()), ("in-interface-list", a.clone()), ("out-interface-list", b.clone())];
                if policy == "block" {
                    // replies to connections opened from `b` still pass
                    args.push(("connection-state", "new".into()));
                    args.push(("action", "drop".into()));
                } else {
                    args.push(("action", "accept".into()));
                }
                ops.push(Op::add(FILTER, tagged(args, &c, &before)));
                undo.insert(0, remove(FILTER, &c));
            }
            let mut p = plan(format!("Zone {a} → {b}: {policy}"), Risk::Medium, ops, undo);
            p.warnings.push("Zone rules go first in the forward chain. Your own hand-written rules further down still apply after them.".into());
            p
        }
        AddressGroup { name, addresses } => {
            let name = group_name(name)?;
            if addresses.is_empty() || addresses.len() > 256 {
                return Err("a group needs 1-256 addresses".into());
            }
            let c = format!("tik:group:{name}");
            if exists(r, ALIST, &c)? || exists(r, SCRIPT, &format!("tik:urlgroup:{name}"))? {
                return Err(format!("group {name} already exists"));
            }
            let ops = addresses.iter().map(|a| addr(a).map(|a| Op::add(ALIST, vec![("list", name.clone()), ("address", a), ("comment", c.clone())]))).collect::<Result<Vec<_>, _>>()?;
            plan(format!("IP group {name} ({} addresses)", ops.len()), Risk::Low, ops, vec![remove(ALIST, &c)])
        }
        RemoveAddressGroup { name } => {
            let name = slug(name)?;
            let c = format!("tik:group:{name}");
            let undo = rebuild(r, ALIST, &["list", "address"], &c)?;
            if undo.is_empty() {
                return Err("only groups created by tikontrol can be removed here".into());
            }
            let mut p = plan(format!("Remove IP group {name}"), Risk::Low, vec![remove(ALIST, &c)], undo);
            p.warnings.push("Rules that use this group stop matching anything.".into());
            p
        }
        BlockDomain { domain, tls } => {
            let d = dns_name(domain)?;
            if !d.contains('.') {
                return Err("give a full domain, e.g. example.com".into());
            }
            let c = format!("tik:app:{d}");
            if exists(r, STATIC, &c)? {
                return Err(format!("{d} is already blocked"));
            }
            let mut ops = vec![Op::add(STATIC, vec![("name", d.clone()), ("type", "NXDOMAIN".into()), ("match-subdomain", "yes".into()), ("comment", c.clone())])];
            if *tls {
                let before = first_rule(r, FILTER, "forward")?;
                for host in [d.clone(), format!("*.{d}")] {
                    let args = vec![("chain", "forward".to_string()), ("protocol", "tcp".into()), ("dst-port", "443".into()), ("tls-host", host), ("action", "reject".into()), ("reject-with", "tcp-reset".into())];
                    ops.push(Op::add(FILTER, tagged(args, &c, &before)));
                }
            }
            let undo = undo_adds(&ops, &c);
            let mut p = plan(format!("Block {d}"), Risk::Low, ops, undo);
            p.warnings.push("Devices that use their own DNS (DNS over HTTPS, hard-coded resolvers) can get around DNS blocking.".into());
            if *tls {
                p.warnings.push("TLS-host matching is checked by the CPU on every new HTTPS connection and misses encrypted ClientHello (ECH).".into());
            }
            p
        }
        UnblockDomain { domain } => {
            let d = dns_name(domain)?;
            let c = format!("tik:app:{d}");
            let mut undo = anchored(r, STATIC, None, &["name", "type", "match-subdomain"], &c)?;
            if undo.is_empty() {
                return Err("only domains blocked by tikontrol can be unblocked here".into());
            }
            undo.extend(rebuild_in_place(r, "forward", &["chain", "protocol", "dst-port", "tls-host", "action", "reject-with"], &c)?);
            plan(format!("Unblock {d}"), Risk::Low, vec![remove(FILTER, &c), remove(STATIC, &c)], undo)
        }
        AddAdlist { url } => add_adlist(r, url, "Add content filter list".into())?,
        AddAdlistPreset { preset } => {
            let (label, url) = adlist_preset(preset)?;
            let mut p = add_adlist(r, url, format!("Add content filter: {label}"))?;
            p.warnings.push("Third-party list: the router downloads it from raw.githubusercontent.com (the StevenBlack/hosts project on GitHub), which sees the router's public IP. It also blocks ads and malware.".into());
            p.warnings.push("DNS filtering is easy to bypass: devices using DNS over HTTPS or another resolver are not filtered.".into());
            p
        }
        RemoveAdlist { url } => {
            let u = https_url(url)?;
            let Some(row) = print(r, ADLIST, &["url", "ssl-verify", "disabled"], Some(("url", &u)))?.into_iter().next() else {
                return Err("no such list".into());
            };
            // the undo puts it back as it was: a disabled list stays disabled (seen on CHR)
            let yn = |k: &str, default: bool| if row.get(k).map_or(default, |v| v == "true" || v == "yes") { "yes" } else { "no" }.to_string();
            let back = Op::add(ADLIST, vec![("url", u.clone()), ("ssl-verify", yn("ssl-verify", true)), ("disabled", yn("disabled", false))]);
            plan("Remove content filter list".into(), Risk::Low, vec![Op::on(ADLIST, "remove", "url", &u, vec![])], vec![back])
        }
        RegionBlock { country, url } => {
            let cc = country.trim().to_ascii_uppercase();
            if cc.len() != 2 || !cc.bytes().all(|b| b.is_ascii_uppercase()) {
                return Err("country must be a two-letter ISO code".into());
            }
            let u = https_url(url)?;
            let c = format!("tik:geo:{cc}");
            if exists(r, SCRIPT, &c)? {
                return Err(format!("{cc} is already blocked"));
            }
            feed_plan(format!("Block region {cc}"), &format!("tik-geo-{cc}"), &u, &c)
        }
        RemoveRegionBlock { country } => {
            let cc = country.trim().to_ascii_uppercase();
            if cc.len() != 2 || !cc.bytes().all(|b| b.is_ascii_uppercase()) {
                return Err("country must be a two-letter ISO code".into());
            }
            let list = format!("tik-geo-{cc}");
            remove_feed(r, format!("Unblock region {cc}"), &list, &list, &format!("tik:geo:{cc}"), true)?
        }
        ThreatFeed { name, url } => {
            let n = slug(name)?;
            let u = https_url(url)?;
            let c = format!("tik:threat:{n}");
            if exists(r, SCRIPT, &c)? {
                return Err(format!("feed {n} already exists"));
            }
            feed_plan(format!("Threat feed {n}"), &format!("tik-threat-{n}"), &u, &c)
        }
        RemoveThreatFeed { name } => {
            let n = slug(name)?;
            let list = format!("tik-threat-{n}");
            remove_feed(r, format!("Remove threat feed {n}"), &list, &list, &format!("tik:threat:{n}"), true)?
        }
        UrlGroup { name, url } => {
            let n = group_name(name)?;
            let u = https_url(url)?;
            let c = format!("tik:urlgroup:{n}");
            // one name, one list: refuse a tikontrol group, a URL group or anyone's address list of that name
            if exists(r, SCRIPT, &c)? || exists(r, ALIST, &format!("tik:group:{n}"))? || !print(r, ALIST, &[".id"], Some(("list", &n)))?.is_empty() {
                return Err(format!("an IP group or address list named {n} already exists"));
            }
            let script = format!("tik-urlgroup-{n}");
            if !print(r, SCRIPT, &[".id"], Some(("name", &script)))?.is_empty() || !print(r, SCHED, &[".id"], Some(("name", &script)))?.is_empty() {
                return Err(format!("a script or schedule named {script} already exists"));
            }
            let mut p = plan(format!("IP group {n} from a URL"), Risk::Low, feed(&script, &n, &u, &c, false), feed_undo(&c, false));
            p.warnings.push(format!("Third-party list: the router downloads {u} now and once a day, and that server sees the router's public IP. Rules and routes using group {n} follow whatever the list contains."));
            p.warnings.push("Very large lists can exceed what /tool/fetch keeps in memory; the script then logs a warning and keeps the old list.".into());
            p
        }
        RemoveUrlGroup { name } => {
            let n = slug(name)?;
            let mut p = remove_feed(r, format!("Remove IP group {n}"), &format!("tik-urlgroup-{n}"), &n, &format!("tik:urlgroup:{n}"), false)?;
            p.warnings.push("Rules that use this group stop matching anything.".into());
            p
        }
        IsolateDevice { mac } => {
            let mac = norm_mac(mac)?;
            let c = format!("tik:isolate:{mac}");
            let ops = vec![
                Op::add(BFILTER, vec![("chain", "forward".into()), ("src-mac-address", format!("{mac}/FF:FF:FF:FF:FF:FF")), ("action", "drop".into()), ("comment", c.clone())]),
                Op::add(BFILTER, vec![("chain", "forward".into()), ("dst-mac-address", format!("{mac}/FF:FF:FF:FF:FF:FF")), ("action", "drop".into()), ("comment", c.clone())]),
            ];
            let mut p = plan(format!("Isolate {mac} from the LAN"), Risk::Low, ops, vec![remove(BFILTER, &c)]);
            p.warnings.push("The device keeps internet access through the router but can't reach other devices on the same bridge.".into());
            p.warnings.push("Bridge filters only see traffic the CPU handles: on ports with hardware offloading, switched traffic between two local ports can bypass them.".into());
            p
        }
        SafeSearch { youtube } => {
            let yt = match youtube.as_str() {
                "off" => None,
                "moderate" => Some("restrictmoderate.youtube.com"),
                "strict" => Some("restrict.youtube.com"),
                _ => return Err("youtube must be off, moderate or strict".into()),
            };
            let cname = |name: &str, target: &str| Op::add(STATIC, vec![("name", name.to_string()), ("type", "CNAME".into()), ("cname", target.to_string()), ("comment", SAFE.to_string())]);
            let mut ops = vec![remove(STATIC, SAFE)];
            ops.extend(SAFE_NAMES.iter().map(|(n, t)| cname(n, t)));
            ops.push(Op::add(STATIC, vec![("regexp", GOOGLE_CC.to_string()), ("type", "CNAME".into()), ("cname", "forcesafesearch.google.com".into()), ("comment", SAFE.to_string())]));
            if let Some(t) = yt {
                ops.extend(YOUTUBE_NAMES.iter().map(|n| cname(n, t)));
            }
            let mut undo = vec![remove(STATIC, SAFE)];
            undo.extend(anchored(r, STATIC, None, STATIC_FIELDS, SAFE)?);
            // records for the same names made outside tikontrol: a CNAME can't share its name with them
            let names: Vec<&str> = SAFE_NAMES.iter().map(|(n, _)| *n).chain(if yt.is_some() { YOUTUBE_NAMES.to_vec() } else { vec![] }).collect();
            // an exact name, or a block of a parent domain (tik:app:youtube.com, match-subdomain) that would answer first
            let covers = |n: &str, m: &str, sub: bool| n.eq_ignore_ascii_case(m) || (sub && m.to_ascii_lowercase().ends_with(&format!(".{}", n.to_ascii_lowercase())));
            let clash: Vec<String> = print(r, STATIC, &["name", "match-subdomain", "comment"], None)?
                .iter()
                .filter(|x| x.get("comment").is_none_or(|c| !c.starts_with("tik:safesearch")))
                .filter(|x| x.get("name").is_some_and(|n| names.iter().any(|m| covers(n, m, x.get("match-subdomain").is_some_and(|v| v == "true" || v == "yes")))))
                .filter_map(|x| x.get("name").cloned())
                .collect();
            let level = match youtube.as_str() { "off" => "YouTube unrestricted", "moderate" => "YouTube moderate", _ => "YouTube strict" };
            let mut p = plan(format!("SafeSearch on ({level})"), Risk::Low, ops, undo);
            if !clash.is_empty() {
                p.warnings.push(format!("The router already has DNS records for {} made outside tikontrol; remove them, or SafeSearch may not apply to those names.", clash.join(", ")));
            }
            p.warnings.push("SafeSearch applies to every device that uses this router for DNS. Devices with their own DNS or DNS over HTTPS skip it: turn on \"Stop DNS bypass\" too.".into());
            p
        }
        RemoveSafeSearch {} => {
            let undo = anchored(r, STATIC, None, STATIC_FIELDS, SAFE)?;
            if undo.is_empty() {
                return Err("SafeSearch is not on".into());
            }
            plan("SafeSearch off".into(), Risk::Low, vec![remove(STATIC, SAFE)], undo)
        }
        ForceLocalDns {} => {
            let on = |r: &mut dyn Router, path| -> Result<bool, String> { Ok(print(r, path, &["comment"], Some(("comment", GUARD)))?.iter().any(|x| x.get("comment").is_some_and(|v| v == GUARD))) };
            if on(r, NAT)? || on(r, FILTER)? || on(r, ALIST)? || on(r, STATIC)? {
                return Err("Stop DNS bypass is already on (or partly: turn it off first)".into());
            }
            if print(r, "/interface/list", &["name"], Some(("name", "LAN")))?.iter().all(|x| x.get("name").is_none_or(|n| n != "LAN")) {
                return Err("this needs the LAN interface list (RouterOS default setup) to know which devices to guard".into());
            }
            let dns = print(r, "/ip/dns", &["allow-remote-requests", "servers", "dynamic-servers"], None)?;
            let dns = dns.first().cloned().unwrap_or_default();
            if !dns.get("allow-remote-requests").is_some_and(|v| v == "true" || v == "yes") {
                return Err("the router doesn't answer DNS for devices (/ip/dns allow-remote-requests is off): turn that on first".into());
            }
            // a DNS server on the LAN (Pi-hole, AdGuard Home) that the router itself asks: its own questions out must
            // not be sent back to the router, or every lookup goes round in a loop
            let upstream: Vec<std::net::Ipv4Addr> = ["servers", "dynamic-servers"]
                .iter()
                .filter_map(|k| dns.get(*k))
                .flat_map(|v| v.split(',').map(str::trim).filter_map(|a| a.parse::<std::net::Ipv4Addr>().ok()).collect::<Vec<_>>())
                .filter(|a| a.is_private())
                .collect();
            let mut exempt: Vec<String> = upstream.iter().map(ToString::to_string).fold(vec![], |mut v, a| { if !v.contains(&a) { v.push(a) } v });
            // resolvers DHCP hands out on purpose (a family-safe resolver per network): left alone
            let router_ips: Vec<String> = print(r, "/ip/address", &["address"], None)?.iter().filter_map(|x| x.get("address").and_then(|a| a.split('/').next()).map(String::from)).collect();
            let mut allowed: Vec<String> = vec![];
            for n in print(r, "/ip/dhcp-server/network", &["dns-server"], None)? {
                for d in n.get("dns-server").map(|v| v.split(',').map(str::trim).map(String::from).collect::<Vec<_>>()).unwrap_or_default() {
                    let Ok(a) = d.parse::<std::net::Ipv4Addr>() else { continue };
                    if router_ips.contains(&d) || allowed.contains(&d) {
                        continue;
                    }
                    // a Pi-hole or AdGuard Home on the LAN asks its own servers (root servers, DoT, DoH): let it
                    if a.is_private() && !exempt.contains(&d) {
                        exempt.push(d.clone());
                    }
                    allowed.push(d);
                }
            }
            // a port forward or redirect for DNS made elsewhere would be overridden by ours
            // (enabled rules that can see LAN traffic: no in-interface, or the LAN list; ranges like 1-1000 count)
            let has53 = |p: &str| p.split(',').any(|q| match q.trim().split_once('-') {
                Some((a, b)) => a.trim().parse::<u16>().is_ok_and(|a| a <= 53) && b.trim().parse::<u16>().is_ok_and(|b| 53 <= b),
                None => q.trim() == "53",
            });
            let other53 = print(r, NAT, &["chain", "dst-port", "in-interface", "in-interface-list", "disabled", "comment"], Some(("chain", "dstnat")))?
                .iter()
                .any(|x| {
                    let get = |k: &str| x.get(k).map(String::as_str).unwrap_or("");
                    get("chain") == "dstnat" && has53(get("dst-port")) && !matches!(get("disabled"), "true" | "yes") && get("in-interface").is_empty() && matches!(get("in-interface-list"), "" | "LAN") && !get("comment").starts_with("tik:dnsguard")
                });
            if other53 {
                return Err("the router already has a destination NAT rule for DNS (port 53): Stop DNS bypass would override it, so it is not turned on".into());
            }
            let guard = |mut a: Vec<(&'static str, String)>, dst_allowed: bool| {
                a.insert(1, ("in-interface-list", "LAN".to_string()));
                if !exempt.is_empty() {
                    a.insert(2, ("src-address-list", "!tik-dns-exempt".to_string()));
                }
                if dst_allowed && !allowed.is_empty() {
                    a.push(("dst-address-list", "!tik-dns-allowed".to_string()));
                }
                a
            };
            let entry = |list: &str, a: &str| Op::add(ALIST, vec![("list", list.to_string()), ("address", a.to_string()), ("comment", GUARD.to_string())]);
            let nat_first = first_rule(r, NAT, "dstnat")?;
            let fw_first = first_rule(r, FILTER, "forward")?;
            let mut ops: Vec<Op> = DOH_RESOLVERS.iter().filter(|a| !allowed.iter().any(|x| x == *a)).map(|a| entry(DOH_LIST, a)).collect();
            ops.extend(exempt.iter().map(|a| entry("tik-dns-exempt", a)));
            ops.extend(allowed.iter().map(|a| entry("tik-dns-allowed", a)));
            for proto in ["udp", "tcp"] {
                let mut a = guard(vec![("chain", "dstnat".into()), ("protocol", proto.into()), ("dst-port", "53".into()), ("dst-address-type", "!local".into())], true);
                a.extend([("action", "redirect".to_string()), ("to-ports", "53".into())]);
                ops.push(Op::add(NAT, tagged(a, GUARD, &nat_first)));
            }
            for (proto, doh) in [("tcp", false), ("udp", false), ("tcp", true), ("udp", true)] {
                let mut a = guard(vec![("chain", "forward".into()), ("protocol", proto.into())], !doh);
                if doh {
                    a.push(("dst-address-list", DOH_LIST.into()));
                }
                a.push(("dst-port", if doh { "443" } else { "853" }.into()));
                if proto == "tcp" {
                    a.extend([("action", "reject".to_string()), ("reject-with", "tcp-reset".into())]);
                } else {
                    a.push(("action", "drop".into()));
                }
                ops.push(Op::add(FILTER, tagged(a, GUARD, &fw_first)));
            }
            // Firefox turns its own DNS over HTTPS off on networks where this name doesn't exist
            ops.push(Op::add(STATIC, vec![("name", "use-application-dns.net".into()), ("type", "NXDOMAIN".into()), ("comment", GUARD.into())]));
            let undo = vec![remove(STATIC, GUARD), remove(FILTER, GUARD), remove(NAT, GUARD), remove(ALIST, GUARD)];
            let mut p = plan("Stop DNS bypass".into(), Risk::Medium, ops, undo);
            p.warnings.push("Devices on the LAN list can only use the router for DNS: questions sent to any other DNS server are answered by the router instead, and DNS over TLS and well-known DNS-over-HTTPS servers are blocked.".into());
            if !exempt.is_empty() {
                p.warnings.push(format!("{} on your LAN answer DNS, so they may still ask their own servers.", exempt.join(", ")));
            }
            p.warnings.push("Which DNS servers are left alone is decided now: if you later change the router's DNS servers or what DHCP hands out, turn this off and on again. A LAN DNS server outside the private ranges (e.g. 100.64.0.0/10) is not recognised.".into());
            if !allowed.is_empty() {
                p.warnings.push(format!("DHCP hands out {} as DNS server, so devices may still use {}.", allowed.join(", "), if allowed.len() == 1 { "it" } else { "them" }));
            }
            // networks with a router address that aren't on the LAN list are not guarded
            let members: Vec<String> = print(r, "/interface/list/member", &["list", "interface"], None)?.iter().filter(|m| m.get("list").is_some_and(|l| l == "LAN" || l == "WAN")).filter_map(|m| m.get("interface").cloned()).collect();
            let static_addr = |x: &crate::ros::conn::Row| !["dynamic", "disabled"].iter().any(|k| x.get(*k).is_some_and(|v| v == "true" || v == "yes"));
            let mut outside: Vec<String> = print(r, "/ip/address", &["interface", "dynamic", "disabled"], None)?.iter().filter(|x| static_addr(x)).filter_map(|x| x.get("interface").cloned()).filter(|i| !members.contains(i)).collect();
            outside.sort();
            outside.dedup();
            if !outside.is_empty() {
                p.warnings.push(format!("Not guarded, not on the LAN list: {}.", outside.join(", ")));
            }
            p.warnings.push("Not complete: IPv6 is not covered at all (DNS and DNS over HTTPS over IPv6 still get through), and apps can hide DNS inside any HTTPS connection or a VPN.".into());
            p.warnings.push("Pages and apps of those DNS providers on the same addresses (e.g. the 1.1.1.1 website) stop working from the LAN.".into());
            p
        }
        RemoveForceLocalDns {} => {
            let nat_fields = &["chain", "in-interface-list", "src-address-list", "protocol", "dst-port", "dst-address-type", "dst-address-list", "action", "to-ports"];
            let fw_fields = &["chain", "in-interface-list", "src-address-list", "protocol", "dst-address-list", "dst-port", "action", "reject-with"];
            let mut undo = rebuild(r, ALIST, &["list", "address"], GUARD)?;
            undo.extend(anchored(r, NAT, Some(("chain", "dstnat")), nat_fields, GUARD)?);
            undo.extend(rebuild_in_place(r, "forward", fw_fields, GUARD)?);
            undo.extend(anchored(r, STATIC, None, STATIC_FIELDS, GUARD)?);
            if undo.is_empty() {
                return Err("Stop DNS bypass is not on".into());
            }
            plan("Allow DNS bypass again".into(), Risk::Low, vec![remove(STATIC, GUARD), remove(FILTER, GUARD), remove(NAT, GUARD), remove(ALIST, GUARD)], undo)
        }
        UnisolateDevice { mac } => {
            let mac = norm_mac(mac)?;
            let c = format!("tik:isolate:{mac}");
            let undo = rebuild(r, BFILTER, &["chain", "src-mac-address", "dst-mac-address", "action"], &c)?;
            if undo.is_empty() {
                return Err("this device is not isolated by tikontrol".into());
            }
            plan(format!("End isolation for {mac}"), Risk::Low, vec![remove(BFILTER, &c)], undo)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ros::queries::tests::{row, Fake};
    use serde_json::json;

    fn go(v: serde_json::Value, f: &mut Fake) -> Result<Plan, String> {
        compile(&v, f).expect("own kind")
    }
    fn fake() -> Fake {
        let mut f = Fake::default();
        f.answers.insert("/ip/firewall/filter/print".into(), Ok(vec![]));
        f
    }

    /// Tables (filter, DNS static) that honour `?k=v` queries, which `Fake` ignores.
    struct Rules(Vec<crate::ros::conn::Row>, Vec<crate::ros::conn::Row>);
    impl Router for Rules {
        fn run(&mut self, cmd: &crate::ros::cmd::Cmd) -> Result<Vec<crate::ros::conn::Row>, String> {
            let w = cmd.words()?;
            let q: Vec<(&str, &str)> = w.iter().filter_map(|x| x.strip_prefix('?')).filter_map(|x| x.split_once('=')).collect();
            let rows = if cmd.path().starts_with(STATIC) { &self.1 } else { &self.0 };
            Ok(rows.iter().filter(|r| q.iter().all(|(k, v)| r.get(*k).map(String::as_str) == Some(*v))).cloned().collect())
        }
    }

    #[test]
    fn everything_written_out_still_counts_as_a_lockout() {
        for (src, list, port) in [("", "", ""), ("0.0.0.0/0", "", ""), ("0.0.0.0-255.255.255.255", "", "1-65535"), ("", "", "22,0-65535")] {
            assert!(no_lockout("drop", src, list, port).is_err(), "{src} {port}");
            assert!(no_lockout("accept", src, list, port).is_ok());
        }
        for (src, list, port) in [("10.0.0.5", "", ""), ("", "guests", ""), ("", "", "8291")] {
            assert!(no_lockout("reject", src, list, port).is_ok(), "{src} {list} {port}");
        }
    }

    #[test]
    fn unblocking_two_neighbours_in_one_batch_anchors_on_the_tag() {
        let rule = |id: &str, c: &str, host: &str| row(&[(".id", id), ("chain", "forward"), ("comment", c), ("protocol", "tcp"), ("dst-port", "443"), ("tls-host", host), ("action", "reject"), ("reject-with", "tcp-reset")]);
        let mut r = Rules(vec![
            rule("*1", "tik:app:app.example", "app.example"),
            rule("*2", "tik:app:app.example", "*.app.example"),
            rule("*3", "tik:app:cdn.example", "cdn.example"),
            rule("*4", "tik:app:cdn.example", "*.cdn.example"),
            row(&[(".id", "*5"), ("chain", "forward"), ("comment", "defconf: fasttrack")]),
        ], vec![
            row(&[(".id", "*A"), ("name", "app.example"), ("type", "NXDOMAIN"), ("comment", "tik:app:app.example")]),
            row(&[(".id", "*B"), ("name", "cdn.example"), ("type", "NXDOMAIN"), ("comment", "tik:app:cdn.example")]),
            row(&[(".id", "*C"), ("name", "nas.lan"), ("address", "192.0.2.9")]),
        ]);
        let p = go(json!({"kind": "unblock-domain", "domain": "app.example"}), &mut Fake::default());
        assert!(p.is_err(), "nothing blocked on an empty router");
        let app = compile(&json!({"kind": "unblock-domain", "domain": "app.example"}), &mut r).unwrap().unwrap();
        let cdn = compile(&json!({"kind": "unblock-domain", "domain": "cdn.example"}), &mut r).unwrap().unwrap();
        // the next rule after app.example's is cdn.example's, which the same batch removes: by tag, looked up later
        assert!(app.undo_cli().iter().any(|c| c.contains(r#"place-before=[:pick [/ip/firewall/filter/find comment="tik:app:cdn.example"] 0]"#)), "{:?}", app.undo_cli());
        // a rule that isn't ours stays where it is: its .id is fine
        assert!(cdn.undo_cli().iter().any(|c| c.contains("place-before=*5")), "{:?}", cdn.undo_cli());
        // DNS static entries keep their order the same way (overlapping match-subdomain names depend on it)
        assert!(app.undo_cli()[0].starts_with("/ip/dns/static/add name=app.example") && app.undo_cli()[0].contains(r#"place-before=[:pick [/ip/dns/static/find comment="tik:app:cdn.example"] 0]"#), "{:?}", app.undo_cli());
        assert!(cdn.undo_cli()[0].contains("place-before=*C"), "{:?}", cdn.undo_cli());
        // the revert script still adds the rule, at the end, if the anchor is gone
        let script = crate::apply::revert_script("x", &app).unwrap();
        assert!(script.contains(r#"on-error={ :do { /ip/firewall/filter/add chain=forward protocol=tcp dst-port=443 tls-host=app.example action=reject reject-with=tcp-reset comment=tik:app:app.example } on-error={} }"#), "{script}");
    }

    #[test]
    fn removing_a_disabled_adlist_puts_it_back_disabled() {
        let mut f = Fake::default();
        f.answers.insert("/ip/dns/adlist/print".into(), Ok(vec![row(&[("url", "https://example.com/h.txt"), ("ssl-verify", "true"), ("disabled", "true")])]));
        let p = go(json!({"kind": "remove-adlist", "url": "https://example.com/h.txt"}), &mut f).unwrap();
        assert_eq!(p.undo_cli(), ["/ip/dns/adlist/add url=https://example.com/h.txt ssl-verify=yes disabled=yes"]);
        assert!(go(json!({"kind": "remove-adlist", "url": "https://example.com/h.txt"}), &mut Fake::default()).is_err());
    }

    #[test]
    fn firewall_rule_compiles_and_reverses() {
        let mut f = Fake::default();
        f.answers.insert("/ip/firewall/filter/print".into(), Ok(vec![]));
        let p = go(json!({"kind":"firewall-rule","name":"no-nas","action":"drop","protocol":"tcp","src_list":"kids","dst":"10.0.0.5","dst_port":"445,139"}), &mut f).unwrap();
        assert_eq!(p.cli(), ["/ip/firewall/filter/add chain=forward action=drop protocol=tcp src-address-list=kids dst-address=10.0.0.5 dst-port=445,139 comment=tik:fw:no-nas"]);
        assert_eq!(p.undo_cli(), [r#"/ip/firewall/filter/remove [find comment="tik:fw:no-nas"]"#]);
        assert_eq!(p.risk, Risk::Medium);
    }

    #[test]
    fn validation_rejects_bad_input() {
        for bad in [
            json!({"kind":"firewall-rule","name":"x","action":"jump"}),
            json!({"kind":"firewall-rule","name":"x","action":"drop","dst_port":"80"}),
            json!({"kind":"firewall-rule","name":"x","action":"drop","protocol":"tcp","dst_port":"0"}),
            json!({"kind":"firewall-rule","name":"x","action":"drop","src":"10.0.0.1","src_list":"g"}),
            json!({"kind":"firewall-rule","name":"x","action":"drop","src":"10.0.0.1; /system/reboot"}),
            json!({"kind":"firewall-rule","name":"x","action":"drop","chain":"input"}),
            json!({"kind":"input-rule","name":"x","action":"drop"}),
            json!({"kind":"region-block","country":"XYZ","url":"https://example.org/x.zone"}),
            json!({"kind":"region-block","country":"XX","url":"http://example.org/x.zone"}),
            json!({"kind":"threat-feed","name":"f","url":"https://user:pw@example.org/drop.txt"}),
            json!({"kind":"threat-feed","name":"f","url":"https://example.org/drop.txt?token=abc"}),
            json!({"kind":"threat-feed","name":"f","url":"https://example.org/\"; /system/reboot"}),
            json!({"kind":"add-adlist","url":"http://example.org/hosts"}),
            json!({"kind":"block-domain","domain":"com"}),
            json!({"kind":"address-group","name":"g","addresses":["10.0.0.300"]}),
            json!({"kind":"isolate-device","mac":"nope"}),
            json!({"kind":"zone-policy","from":"LAN","to":"LAN","policy":"block"}),
        ] {
            assert!(go(bad.clone(), &mut fake()).is_err(), "{bad}");
        }
        assert!(compile(&json!({"kind":"create-network"}), &mut fake()).is_none());
    }

    #[test]
    fn input_rules_are_high_risk() {
        let mut f = Fake::default();
        f.answers.insert("/ip/firewall/filter/print".into(), Ok(vec![row(&[(".id", "*1")])]));
        f.answers.insert("/ip/firewall/filter/print".into(), Ok(vec![]));
        let p = go(json!({"kind":"input-rule","name":"winbox-lan","action":"accept","protocol":"tcp","src":"10.0.0.0/24","dst_port":"8291"}), &mut f).unwrap();
        assert_eq!(p.risk, Risk::High);
        assert!(p.warnings[0].contains("locks you"));
        assert!(p.cli()[0].starts_with("/ip/firewall/filter/add chain=input"));
    }

    #[test]
    fn removed_rules_come_back_in_place() {
        // the fake answers every filter print with these rows: ours, then defconf's drop
        let mut f = Fake::default();
        f.answers.insert(
            "/ip/firewall/filter/print".into(),
            Ok(vec![
                row(&[(".id", "*7"), ("chain", "input"), ("action", "accept"), ("protocol", "tcp"), ("dst-port", "8291"), ("comment", "tik:input:winbox-wan")]),
                row(&[(".id", "*8"), ("chain", "input"), ("action", "drop"), ("in-interface-list", "!LAN"), ("comment", "defconf: drop all not coming from LAN")]),
            ]),
        );
        let p = go(json!({"kind":"remove-input-rule","name":"winbox-wan"}), &mut f).unwrap();
        assert_eq!(p.risk, Risk::High);
        assert_eq!(p.cli(), [r#"/ip/firewall/filter/remove [find comment="tik:input:winbox-wan"]"#]);
        assert_eq!(p.undo_cli()[0], "/ip/firewall/filter/add chain=input action=accept protocol=tcp dst-port=8291 place-before=*8 comment=tik:input:winbox-wan");
        assert!(crate::apply::revert_script("t3", &p).is_ok());

        // last in the chain: nothing to place before, the rule goes back to the end
        f.answers.insert("/ip/firewall/filter/print".into(), Ok(vec![row(&[(".id", "*9"), ("chain", "forward"), ("action", "drop"), ("comment", "tik:fw:no-nas")])]));
        let p = go(json!({"kind":"remove-firewall-rule","name":"no-nas"}), &mut f).unwrap();
        assert_eq!(p.undo_cli(), ["/ip/firewall/filter/add chain=forward action=drop comment=tik:fw:no-nas"]);

        // only tikontrol's rules
        let e = go(json!({"kind":"remove-firewall-rule","name":"defconf"}), &mut fake()).unwrap_err();
        assert!(e.contains("only rules created by tikontrol"), "{e}");
    }

    #[test]
    fn zone_policy_replaces_and_restores() {
        let mut f = Fake::default();
        f.answers.insert("/interface/list/print".into(), Ok(vec![row(&[("name", "x")])]));
        f.answers.insert("/ip/firewall/filter/print".into(), Ok(vec![row(&[(".id", "*4"), ("chain", "forward"), ("in-interface-list", "IoT"), ("out-interface-list", "LAN"), ("action", "accept"), ("comment", "tik:zone:IoT:LAN")]), row(&[(".id", "*5"), ("chain", "forward"), ("action", "accept")])]));
        let p = go(json!({"kind":"zone-policy","from":"IoT","to":"LAN","policy":"block"}), &mut f).unwrap();
        assert_eq!(p.cli()[0], r#"/ip/firewall/filter/remove [find comment="tik:zone:IoT:LAN"]"#);
        assert!(p.cli()[1].contains("connection-state=new action=drop place-before=*4 comment=tik:zone:IoT:LAN"), "{}", p.cli()[1]);
        assert_eq!(p.undo_cli()[0], r#"/ip/firewall/filter/remove [find comment="tik:zone:IoT:LAN"]"#);
        assert!(p.undo_cli()[1].starts_with("/ip/firewall/filter/add chain=forward action=accept"));
    }

    #[test]
    fn domain_block_and_feeds() {
        let p = go(json!({"kind":"block-domain","domain":"Example.COM","tls":true}), &mut fake()).unwrap();
        assert_eq!(p.cli()[0], "/ip/dns/static/add name=example.com type=NXDOMAIN match-subdomain=yes comment=tik:app:example.com");
        assert_eq!(p.cli().len(), 3);
        assert_eq!(p.undo.iter().map(|o| o.path).collect::<Vec<_>>(), [FILTER, STATIC]);

        let p = go(json!({"kind":"region-block","country":"xx","url":"https://example.org/xx.zone"}), &mut fake()).unwrap();
        assert_eq!(p.risk, Risk::Medium);
        assert!(p.ops[0].args.iter().any(|(k, v)| *k == "source" && v.contains("url=\"https://example.org/xx.zone\"")));
        assert_eq!(p.undo.iter().map(|o| o.path).collect::<Vec<_>>(), [SCHED, SCRIPT, RAW, ALIST]);
        let s = crate::apply::revert_script("t1", &p).unwrap();
        assert!(s.contains("tik:geo:XX"));

        let mut f = Fake::default();
        f.answers.insert("/system/script/print".into(), Ok(vec![row(&[("source", p.ops[0].args[2].1.as_str())])]));
        let r = go(json!({"kind":"remove-region-block","country":"XX"}), &mut f).unwrap();
        assert_eq!(r.undo.len(), 5);
        assert!(crate::apply::revert_script("t2", &r).is_ok(), "undo fits in a revert script");
    }

    #[test]
    fn url_groups_fill_a_plain_list_without_drop_rules() {
        let p = go(json!({"kind":"url-group","name":"cdn-ranges","url":"https://example.org/ranges.txt"}), &mut fake()).unwrap();
        assert_eq!(p.risk, Risk::Low);
        // the list is named exactly like the group, so rules (src_list/dst_list) can use it; no raw rules
        assert_eq!(p.ops.iter().map(|o| (o.path, o.verb)).collect::<Vec<_>>(), [(SCRIPT, "add"), (SCHED, "add"), (SCRIPT, "run")]);
        let src = &p.ops[0].args.iter().find(|(k, _)| *k == "source").unwrap().1;
        assert!(src.contains(r#"url="https://example.org/ranges.txt""#) && src.contains(r#"list="cdn-ranges""#) && src.contains(r#"comment="tik:urlgroup:cdn-ranges""#), "{src}");
        assert!(p.cli()[0].starts_with("/system/script/add name=tik-urlgroup-cdn-ranges "), "{}", p.cli()[0]);
        assert_eq!(p.cli()[2], r#"/system/script/run [find name="tik-urlgroup-cdn-ranges"]"#);
        assert_eq!(p.undo.iter().map(|o| o.path).collect::<Vec<_>>(), [SCHED, SCRIPT, ALIST]);
        assert!(p.warnings.iter().any(|w| w.contains("Third-party") && w.contains("public IP")));
        assert!(crate::apply::revert_script("u1", &p).unwrap().contains("tik:urlgroup:cdn-ranges"));

        // removing reads the URL back from the script and the undo re-creates the same group
        let mut f = Fake::default();
        f.answers.insert("/system/script/print".into(), Ok(vec![row(&[("source", src.as_str())])]));
        let r = go(json!({"kind":"remove-url-group","name":"cdn-ranges"}), &mut f).unwrap();
        assert_eq!(r.cli(), p.undo_cli());
        assert_eq!(r.undo_cli(), p.cli());
        assert!(crate::apply::revert_script("u2", &r).is_ok(), "undo fits in a revert script");
        assert!(go(json!({"kind":"remove-url-group","name":"cdn-ranges"}), &mut fake()).unwrap_err().contains("only"));

        // a name already taken by a group, a URL group or another list is refused
        let mut f = fake();
        f.answers.insert("/ip/firewall/address-list/print".into(), Ok(vec![row(&[(".id", "*1")])]));
        assert!(go(json!({"kind":"url-group","name":"cdn-ranges","url":"https://example.org/r.txt"}), &mut f).unwrap_err().contains("already exists"));
        let mut f = fake();
        f.answers.insert("/system/script/print".into(), Ok(vec![row(&[(".id", "*1")])]));
        assert!(go(json!({"kind":"url-group","name":"cdn-ranges","url":"https://example.org/r.txt"}), &mut f).unwrap_err().contains("already exists"));
        assert!(go(json!({"kind":"address-group","name":"cdn-ranges","addresses":["10.0.0.1"]}), &mut f).unwrap_err().contains("already exists"));

        for bad in [
            json!({"kind":"url-group","name":"g","url":"http://example.org/r.txt"}),
            json!({"kind":"url-group","name":"g","url":"https://example.org/r.txt?key=1"}),
            json!({"kind":"url-group","name":"g","url":"https://example.org/\"; /system/reboot; \""}),
            json!({"kind":"url-group","name":"g","url":"https://example.org/$x"}),
            json!({"kind":"url-group","name":"g","url":"https://user:pw@example.org/r.txt"}),
            json!({"kind":"url-group","name":"g\"; /system/reboot","url":"https://example.org/r.txt"}),
            json!({"kind":"url-group","name":"a b","url":"https://example.org/r.txt"}),
            json!({"kind":"url-group","name":"g","url":"https://example.org/r.txt","drop":true}),
            json!({"kind":"remove-url-group","name":"../g"}),
            json!({"kind":"url-group","name":"tik-threat-x","url":"https://example.org/r.txt"}),
            json!({"kind":"url-group","name":"TIK-geo-XX","url":"https://example.org/r.txt"}),
            json!({"kind":"address-group","name":"tik-geo-XX","addresses":["10.0.0.1"]}),
        ] {
            assert!(go(bad.clone(), &mut fake()).is_err(), "{bad}");
        }
    }

    #[test]
    fn device_isolation_and_groups() {
        let p = go(json!({"kind":"isolate-device","mac":"aa-bb-cc-dd-ee-ff"}), &mut fake()).unwrap();
        assert!(p.cli()[0].starts_with("/interface/bridge/filter/add chain=forward src-mac-address=AA:BB:CC:DD:EE:FF/FF:FF:FF:FF:FF:FF action=drop"));
        let p = go(json!({"kind":"address-group","name":"servers","addresses":["10.0.0.2","10.0.1.0/24","10.0.2.1-10.0.2.9"]}), &mut fake()).unwrap();
        assert_eq!(p.ops.len(), 3);
        assert!(go(json!({"kind":"address-group","name":"tik-threat-feed","addresses":["10.0.0.1"]}), &mut fake()).unwrap_err().contains("reserved"));
        assert!(go(json!({"kind":"address-group","name":"tikka","addresses":["10.0.0.1"]}), &mut fake()).is_ok(), "only the tik- prefix");
        assert_eq!(p.undo_cli(), [r#"/ip/firewall/address-list/remove [find comment="tik:group:servers"]"#]);
    }

    #[test]
    fn adlist_presets_map_to_fixed_https_urls() {
        for (id, _, url) in ADLIST_PRESETS {
            let p = go(json!({"kind":"add-adlist-preset","preset":id}), &mut fake()).unwrap();
            assert_eq!(p.cli(), [format!("/ip/dns/adlist/add url={url} ssl-verify=yes")]);
            assert_eq!(p.undo_cli(), [format!(r#"/ip/dns/adlist/remove [find url="{url}"]"#)]);
            assert!(url.starts_with("https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/"), "{url}");
            assert!(p.warnings.iter().any(|w| w.contains("Third-party")) && p.warnings.iter().any(|w| w.contains("bypass")));
        }
        assert!(go(json!({"kind":"add-adlist-preset","preset":"family"}), &mut fake()).unwrap().cli()[0].contains("alternates/gambling-porn/hosts"));
        // unknown ids, a URL in place of an id and extra fields are refused
        for bad in [
            json!({"kind":"add-adlist-preset","preset":"news"}),
            json!({"kind":"add-adlist-preset","preset":"Adult"}),
            json!({"kind":"add-adlist-preset","preset":""}),
            json!({"kind":"add-adlist-preset"}),
            json!({"kind":"add-adlist-preset","preset":"https://example.org/hosts"}),
            json!({"kind":"add-adlist-preset","preset":"adult","url":"https://example.org/hosts"}),
        ] {
            assert!(go(bad.clone(), &mut fake()).is_err(), "{bad}");
        }
        // already on the router
        let mut f = fake();
        f.answers.insert("/ip/dns/adlist/print".into(), Ok(vec![row(&[("url", ADLIST_PRESETS[0].2)])]));
        assert!(go(json!({"kind":"add-adlist-preset","preset":"adult"}), &mut f).unwrap_err().contains("already"));
    }

    #[test]
    fn safe_search_points_search_engines_at_their_filtered_names() {
        let p = go(json!({"kind":"safe-search","youtube":"moderate"}), &mut fake()).unwrap();
        let cli = p.cli();
        assert_eq!(cli[0], r#"/ip/dns/static/remove [find comment="tik:safesearch"]"#);
        assert!(cli.contains(&"/ip/dns/static/add name=www.google.com type=CNAME cname=forcesafesearch.google.com comment=tik:safesearch".to_string()));
        assert_eq!(GOOGLE_CC, r"^(www\.)?google\.([a-z][a-z]|com?\.[a-z][a-z])$");
        assert!(cli.contains(&format!("/ip/dns/static/add regexp={} type=CNAME cname=forcesafesearch.google.com comment=tik:safesearch", crate::ros::cmd::cli_quote(GOOGLE_CC))), "{cli:?}");
        assert!(cli.iter().any(|c| c.contains("name=www.youtube.com") && c.contains("cname=restrictmoderate.youtube.com")));
        assert_eq!(p.undo_cli(), [r#"/ip/dns/static/remove [find comment="tik:safesearch"]"#]);
        // YouTube off leaves it alone; strict uses restrict.youtube.com
        assert!(!go(json!({"kind":"safe-search","youtube":"off"}), &mut fake()).unwrap().cli().iter().any(|c| c.contains("youtube")));
        assert!(go(json!({"kind":"safe-search","youtube":"strict"}), &mut fake()).unwrap().cli().iter().any(|c| c.contains("cname=restrict.youtube.com")));
        for bad in [json!({"kind":"safe-search","youtube":"on"}), json!({"kind":"safe-search"}), json!({"kind":"safe-search","youtube":"off","x":1})] {
            assert!(go(bad.clone(), &mut fake()).is_err(), "{bad}");
        }
        // changing the level puts the old records back on undo; a record made by hand is warned about
        let mut f = fake();
        f.answers.insert("/ip/dns/static/print".into(), Ok(vec![
            row(&[("name", "www.youtube.com"), ("type", "CNAME"), ("cname", "restrict.youtube.com"), ("comment", "tik:safesearch")]),
            row(&[("name", "www.bing.com"), ("type", "A")]),
        ]));
        let p = go(json!({"kind":"safe-search","youtube":"off"}), &mut f).unwrap();
        assert_eq!(p.undo_cli()[1], "/ip/dns/static/add name=www.youtube.com type=CNAME cname=restrict.youtube.com comment=tik:safesearch");
        assert!(p.warnings.iter().any(|w| w.contains("www.bing.com")));
        let off = go(json!({"kind":"remove-safe-search"}), &mut f).unwrap();
        assert_eq!(off.cli(), [r#"/ip/dns/static/remove [find comment="tik:safesearch"]"#]);
        assert!(go(json!({"kind":"remove-safe-search"}), &mut fake()).is_err());
    }

    fn guard_ready() -> Fake {
        let mut f = fake();
        f.answers.insert("/interface/list/print".into(), Ok(vec![row(&[("name", "LAN")])]));
        f.answers.insert("/ip/dns/print".into(), Ok(vec![row(&[("allow-remote-requests", "yes"), ("servers", "9.9.9.9")])]));
        f.answers.insert("/ip/firewall/filter/print".into(), Ok(vec![row(&[(".id", "*7"), ("chain", "forward")])]));
        f.answers.insert("/ip/firewall/nat/print".into(), Ok(vec![row(&[(".id", "*3"), ("chain", "dstnat"), ("dst-port", "8080")])]));
        f.answers.insert("/ip/address/print".into(), Ok(vec![row(&[("address", "192.168.88.1/24"), ("interface", "bridge")])]));
        f.answers.insert("/interface/list/member/print".into(), Ok(vec![row(&[("list", "LAN"), ("interface", "bridge")])]));
        f.answers.insert("/ip/dhcp-server/network/print".into(), Ok(vec![row(&[("dns-server", "192.168.88.1")])]));
        f
    }

    #[test]
    fn dns_guard_redirects_dns_and_blocks_encrypted_dns() {
        let p = go(json!({"kind":"force-local-dns"}), &mut guard_ready()).unwrap();
        let cli = p.cli();
        assert_eq!(cli.iter().filter(|c| c.starts_with("/ip/firewall/address-list/add list=tik-doh")).count(), DOH_RESOLVERS.len());
        assert!(cli.contains(&r#"/ip/firewall/nat/add chain=dstnat in-interface-list=LAN protocol=udp dst-port=53 dst-address-type="!local" action=redirect to-ports=53 place-before=*3 comment=tik:dnsguard"#.to_string()), "{cli:?}");
        assert!(cli.contains(&"/ip/firewall/filter/add chain=forward in-interface-list=LAN protocol=tcp dst-port=853 action=reject reject-with=tcp-reset place-before=*7 comment=tik:dnsguard".to_string()), "{cli:?}");
        assert!(cli.contains(&"/ip/firewall/filter/add chain=forward in-interface-list=LAN protocol=udp dst-address-list=tik-doh dst-port=443 action=drop place-before=*7 comment=tik:dnsguard".to_string()), "{cli:?}");
        assert!(cli.last().unwrap().contains("use-application-dns.net type=NXDOMAIN"));
        assert_eq!(p.undo_cli().len(), 4);
        assert!(matches!(p.risk, Risk::Medium));
        assert!(!cli.iter().any(|c| c.contains("tik-dns-exempt") || c.contains("tik-dns-allowed")));
        assert!(p.warnings.iter().any(|w| w.contains("IPv6 is not covered")));
    }

    #[test]
    fn dns_guard_leaves_lan_resolvers_and_chosen_resolvers_alone() {
        // the router asks a Pi-hole on the LAN: its own questions out must not loop back to the router
        let mut f = guard_ready();
        f.answers.insert("/ip/dns/print".into(), Ok(vec![row(&[("allow-remote-requests", "true"), ("servers", "192.168.88.5"), ("dynamic-servers", "")])]));
        let cli = go(json!({"kind":"force-local-dns"}), &mut f).unwrap().cli();
        assert!(cli.contains(&"/ip/firewall/address-list/add list=tik-dns-exempt address=192.168.88.5 comment=tik:dnsguard".to_string()));
        assert!(cli.iter().filter(|c| c.contains("/nat/add") || c.contains("/filter/add")).all(|c| c.contains(r#"src-address-list="!tik-dns-exempt""#)), "{cli:?}");
        // a family-safe resolver handed out by DHCP keeps working, and is not on the blocked DoH list
        let mut f = guard_ready();
        f.answers.insert("/ip/dhcp-server/network/print".into(), Ok(vec![row(&[("dns-server", "1.1.1.3,1.0.0.3")])]));
        let p = go(json!({"kind":"force-local-dns"}), &mut f).unwrap();
        let cli = p.cli();
        assert!(cli.contains(&"/ip/firewall/address-list/add list=tik-dns-allowed address=1.1.1.3 comment=tik:dnsguard".to_string()));
        assert!(!cli.contains(&"/ip/firewall/address-list/add list=tik-doh address=1.1.1.3 comment=tik:dnsguard".to_string()));
        assert!(cli.iter().filter(|c| c.contains("/nat/add") || c.contains("dst-port=853")).all(|c| c.contains(r#"dst-address-list="!tik-dns-allowed""#)), "{cli:?}");
        assert!(p.warnings.iter().any(|w| w.contains("1.1.1.3")));
        // a Pi-hole handed out by DHCP (the router doesn't ask it): exempt as a source too
        let mut f = guard_ready();
        f.answers.insert("/ip/dhcp-server/network/print".into(), Ok(vec![row(&[("dns-server", "192.168.88.5")])]));
        let cli = go(json!({"kind":"force-local-dns"}), &mut f).unwrap().cli();
        assert!(cli.contains(&"/ip/firewall/address-list/add list=tik-dns-exempt address=192.168.88.5 comment=tik:dnsguard".to_string()));
        assert!(cli.contains(&"/ip/firewall/address-list/add list=tik-dns-allowed address=192.168.88.5 comment=tik:dnsguard".to_string()));
        assert!(cli.iter().filter(|c| c.contains("/nat/add") || c.contains("/filter/add")).all(|c| c.contains(r#"src-address-list="!tik-dns-exempt""#)), "{cli:?}");
        // an interface with an address outside LAN and WAN is named
        let mut f = guard_ready();
        f.answers.insert("/ip/address/print".into(), Ok(vec![row(&[("address", "10.0.30.1/24"), ("interface", "vlan30")])]));
        assert!(go(json!({"kind":"force-local-dns"}), &mut f).unwrap().warnings.iter().any(|w| w.contains("vlan30")));
    }

    #[test]
    fn dns_guard_refuses_what_it_would_break() {
        let mut f = guard_ready();
        f.answers.insert("/interface/list/print".into(), Ok(vec![row(&[("name", "WAN")])]));
        assert!(go(json!({"kind":"force-local-dns"}), &mut f).unwrap_err().contains("LAN"));
        for off in [vec![row(&[("allow-remote-requests", "false")])], vec![row(&[])], vec![]] {
            let mut f = guard_ready();
            f.answers.insert("/ip/dns/print".into(), Ok(off));
            assert!(go(json!({"kind":"force-local-dns"}), &mut f).unwrap_err().contains("allow-remote-requests"));
        }
        // a DNS port forward made elsewhere would be overridden (also inside a range); a disabled one or a WAN-only one is not
        for (port, extra, refused) in [("1-1000", None, true), ("53", Some(("disabled", "true")), false), ("53", Some(("in-interface-list", "WAN")), false)] {
            let mut f = guard_ready();
            let mut r0 = row(&[(".id", "*3"), ("chain", "dstnat"), ("dst-port", port)]);
            if let Some((k, v)) = extra {
                r0.insert(k.into(), v.into());
            }
            f.answers.insert("/ip/firewall/nat/print".into(), Ok(vec![r0]));
            assert_eq!(go(json!({"kind":"force-local-dns"}), &mut f).is_err(), refused, "{port} {extra:?}");
        }
        let mut f = guard_ready();
        f.answers.insert("/ip/firewall/nat/print".into(), Ok(vec![row(&[(".id", "*3"), ("chain", "dstnat"), ("dst-port", "53"), ("comment", "to pihole")])]));
        assert!(go(json!({"kind":"force-local-dns"}), &mut f).unwrap_err().contains("port 53"));
        // already on, or partly
        let mut f = guard_ready();
        f.answers.insert("/ip/firewall/address-list/print".into(), Ok(vec![row(&[("comment", "tik:dnsguard")])]));
        assert!(go(json!({"kind":"force-local-dns"}), &mut f).unwrap_err().contains("already"));
        assert!(go(json!({"kind":"remove-force-local-dns"}), &mut fake()).is_err());
    }

    #[test]
    fn dns_guard_off_puts_every_part_back_in_place() {
        let mut f = fake();
        f.answers.insert("/ip/firewall/address-list/print".into(), Ok(vec![row(&[("list", "tik-doh"), ("address", "1.1.1.1"), ("comment", "tik:dnsguard")])]));
        f.answers.insert("/ip/firewall/nat/print".into(), Ok(vec![
            row(&[(".id", "*1"), ("chain", "dstnat"), ("in-interface-list", "LAN"), ("protocol", "udp"), ("dst-port", "53"), ("dst-address-type", "!local"), ("action", "redirect"), ("to-ports", "53"), ("comment", "tik:dnsguard")]),
            row(&[(".id", "*2"), ("chain", "dstnat"), ("dst-port", "8080")]),
        ]));
        f.answers.insert("/ip/firewall/filter/print".into(), Ok(vec![
            row(&[(".id", "*5"), ("chain", "forward"), ("in-interface-list", "LAN"), ("protocol", "tcp"), ("dst-port", "853"), ("action", "reject"), ("reject-with", "tcp-reset"), ("comment", "tik:dnsguard")]),
            row(&[(".id", "*6"), ("chain", "forward"), ("comment", "defconf: fasttrack")]),
        ]));
        f.answers.insert("/ip/dns/static/print".into(), Ok(vec![row(&[("name", "use-application-dns.net"), ("type", "NXDOMAIN"), ("comment", "tik:dnsguard")])]));
        let off = go(json!({"kind":"remove-force-local-dns"}), &mut f).unwrap();
        assert_eq!(off.cli().len(), 4);
        let u = off.undo_cli();
        assert!(u.iter().any(|c| c.starts_with("/ip/firewall/address-list/add list=tik-doh address=1.1.1.1")));
        assert!(u.iter().any(|c| c.starts_with("/ip/firewall/nat/add") && c.contains("place-before=*2")), "{u:?}");
        assert!(u.iter().any(|c| c.starts_with("/ip/firewall/filter/add") && c.contains("place-before=*6")), "{u:?}");
        assert!(u.iter().any(|c| c.contains("use-application-dns.net")));
    }

    #[test]
    fn every_kind_is_routed_here() {
        for k in KINDS {
            let e = go(json!({"kind": k}), &mut fake()).unwrap_err();
            assert!(!e.contains("unknown variant"), "{k}: {e}");
        }
    }
}
