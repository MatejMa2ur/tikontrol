//! The router snapshot, read over the binary API in the same JSON shape as
//! `src/scripts/snapshot.py`, so the UI (`src/ui/src/lib/data.ts`) reads either one.
//!
//! Every read names its fields (`.proplist`): keys, passphrases, script bodies and the
//! Back To Home private key are never requested, so they can't leak even by mistake.

use super::cmd::Cmd;
use super::conn::{Router, Row};
use serde_json::{json, Map, Value};

#[derive(Clone, Copy)]
enum Shape {
    List,
    One,
}

struct Q {
    key: &'static str,
    path: &'static str,
    props: &'static [&'static str],
    args: &'static [(&'static str, &'static str)],
    query: &'static [(&'static str, &'static str)],
    shape: Shape,
    /// fields RouterOS returns as comma-separated lists; `:serialize` gives them as arrays
    arrays: &'static [&'static str],
}

const fn q(key: &'static str, path: &'static str, props: &'static [&'static str]) -> Q {
    Q { key, path, props, args: &[], query: &[], shape: Shape::List, arrays: &[] }
}
const fn one(key: &'static str, path: &'static str, props: &'static [&'static str]) -> Q {
    Q { key, path, props, args: &[], query: &[], shape: Shape::One, arrays: &[] }
}

impl Q {
    const fn arrays(mut self, a: &'static [&'static str]) -> Q {
        self.arrays = a;
        self
    }
    const fn args(mut self, a: &'static [(&'static str, &'static str)]) -> Q {
        self.args = a;
        self
    }
    const fn query(mut self, a: &'static [(&'static str, &'static str)]) -> Q {
        self.query = a;
        self
    }
}

const QUERIES: &[Q] = &[
    one("resource", "/system/resource/print", &["uptime", "version", "build-time", "free-memory", "total-memory", "cpu", "cpu-count", "cpu-frequency", "cpu-load", "free-hdd-space", "total-hdd-space", "architecture-name", "board-name", "platform"]),
    one("routerboard", "/system/routerboard/print", &["model", "current-firmware", "upgrade-firmware"]),
    one("update", "/system/package/update/print", &["channel", "installed-version", "latest-version"]),
    q("wan", "/ip/dhcp-client/print", &["interface", "address", "gateway", "dhcp-server", "status", "dhcp-options"]).arrays(&["dhcp-options"]),
    q("dhcpClientOptions", "/ip/dhcp-client/option/print", &["name", "code", "value", "comment"]),
    q("pppoe", "/interface/pppoe-client/print", &["name", "interface", "max-mtu", "max-mru", "running", "disabled"]),
    q("mangle", "/ip/firewall/mangle/print", &["chain", "action", "protocol", "out-interface", "new-mss", "per-connection-classifier", "new-connection-mark", "disabled", "dynamic", "comment"]),
    q("igmpProxy", "/routing/igmp-proxy/interface/print", &["interface", "upstream", "comment"]),
    // never without a proplist: /ip/cloud also holds the Back To Home private key
    one("cloud", "/ip/cloud/print", &["public-address", "dns-name", "back-to-home-vpn", "ddns-enabled"]),
    q("interfaces", "/interface/print", &["name", "type", "running", "disabled", "rx-byte", "tx-byte", "comment", "mac-address"]),
    // mtu, l2mtu, max-l2mtu and flow control back the jumbo frames / flow control settings (intents/ports.rs)
    q("ethernet", "/interface/ethernet/print", &["name", "running", "disabled", "mac-address", "orig-mac-address", "default-name", "mtu", "l2mtu", "max-l2mtu", "rx-flow-control", "tx-flow-control", "loop-protect", "loop-protect-status"]),
    q("wifi", "/interface/wireless/print", &["name", "ssid", "band", "frequency", "channel-width", "running", "disabled", "mode", "master-interface", "security-profile", "hide-ssid", "default-forwarding", "default-ap-tx-limit", "default-client-tx-limit", "multicast-helper", "rate-set", "basic-rates-b", "supported-rates-b", "basic-rates-a/g", "supported-rates-a/g", "wps-mode", "comment"]).arrays(&["basic-rates-b", "supported-rates-b", "basic-rates-a/g", "supported-rates-a/g"]),
    q("stations", "/interface/wireless/registration-table/print", &["interface", "mac-address", "signal-strength", "tx-rate", "rx-rate", "uptime", "bytes", "last-ip"]),
    q("leases", "/ip/dhcp-server/lease/print", &["address", "mac-address", "host-name", "comment", "status", "dynamic", "last-seen", "class-id", "expires-after", "server"]),
    q("arp", "/ip/arp/print", &["address", "mac-address", "interface", "status", "dynamic"]),
    q("bridgeHosts", "/interface/bridge/host/print", &["mac-address", "interface", "on-interface", "local"]),
    one("dns", "/ip/dns/print", &["cache-size", "cache-used"]),
    q("adlist", "/ip/dns/adlist/print", &["url", "name-count", "match-count", "disabled"]),
    q("filter", "/ip/firewall/filter/print", &[".id", "dynamic", "log", "log-prefix", "chain", "action", "comment", "disabled", "in-interface-list", "connection-state", "src-mac-address", "src-address", "src-address-list", "protocol", "tls-host", "time", "out-interface-list", "dst-address", "dst-address-list", "dst-port", "bytes", "packets"]).arrays(&["connection-state"]),
    q("nat", "/ip/firewall/nat/print", &["chain", "action", "protocol", "src-address", "dst-address", "dst-address-type", "dst-port", "in-interface", "in-interface-list", "out-interface", "out-interface-list", "to-addresses", "to-ports", "comment", "disabled", "bytes", "packets"]),
    q("addresses", "/ip/address/print", &["address", "interface", "comment"]),
    q("linkQuality", "/interface/wireless/registration-table/print", &["mac-address", "tx-ccq", "p-throughput"]),
    // ponytail: dotted proplist names are unverified over the API (docs/NEXT_STEPS.md)
    q("wifiNew", "/interface/wifi/print", &["name", "channel.band", "channel.frequency", "channel.width", "configuration.ssid", "running", "disabled", "master-interface", "configuration.hide-ssid", "datapath.client-isolation", "security.authentication-types", "security.ft", "steering.rrm", "steering.wnm", "interworking", "security.management-protection", "security.group-key-update", "configuration.dtim-period", "configuration.multicast-enhance", "security.wps", "configuration.mode", "comment"]).arrays(&["security.authentication-types"]),
    // Wi-Fi 7: MLO lives on /interface/wifi/network; a radio that can do it reports an ml-group
    q("wifiNetworks", "/interface/wifi/network/print", &["name", "ssid", "mlo", "disabled"]),
    q("wifiRadios", "/interface/wifi/radio/print", &["name", "ml-group"]),
    // no passphrase: private PSKs are never read
    q("accessListNew", "/interface/wifi/access-list/print", &["mac-address", "interface", "signal-range", "action", "vlan-id", "comment"]),
    q("stationsNew", "/interface/wifi/registration-table/print", &["interface", "mac-address", "signal", "tx-rate", "rx-rate", "uptime", "bytes", "last-ip", "band", "ssid"]),
    q("wireguard", "/interface/wireguard/print", &["name", "listen-port", "mtu", "running", "disabled", "comment", "public-key"]),
    q("wgPeers", "/interface/wireguard/peers/print", &["interface", "name", "allowed-address", "endpoint-address", "endpoint-port", "last-handshake", "rx", "tx", "comment", "disabled", "public-key"]).arrays(&["allowed-address"]),
    // no private-key: Back To Home users carry their WireGuard keys
    q("bthUsers", "/ip/cloud/back-to-home-users/print", &["name", "allow-lan", "disabled", "comment", "expires"]),
    q("routingRules", "/routing/rule/print", &["src-address", "dst-address", "action", "table", "interface", "routing-mark", "disabled", "comment"]),
    q("routingTables", "/routing/table/print", &["name", "fib", "comment"]),
    // read-only views; no BGP tcp-md5-key or OSPF auth keys
    q("ospfInstances", "/routing/ospf/instance/print", &["name", "version", "router-id", "disabled"]),
    q("ospfNeighbors", "/routing/ospf/neighbor/print", &["instance", "address", "router-id", "state", "adjacency"]),
    q("bgpSessions", "/routing/bgp/session/print", &["name", "remote.address", "remote.as", "local.as", "established", "uptime", "prefix-count"]),
    q("routes", "/ip/route/print", &["dst-address", "gateway", "distance", "routing-table", "active", "dynamic", "static", "comment", "disabled", "check-gateway"]),
    q("dnsStatic", "/ip/dns/static/print", &["name", "regexp", "address", "type", "cname", "mx-exchange", "text", "mx-preference", "srv-target", "srv-port", "srv-priority", "srv-weight", "ttl", "forward-to", "match-subdomain", "address-list", "comment", "disabled"]),
    one("dnsCfg", "/ip/dns/print", &["servers", "use-doh-server", "allow-remote-requests", "mdns-repeat-ifaces"]).arrays(&["servers", "mdns-repeat-ifaces"]),
    // DNS servers learned from DHCP/PPPoE: state, not config, so its own key (drift.rs ignores it)
    one("dnsDyn", "/ip/dns/print", &["dynamic-servers"]).arrays(&["dynamic-servers"]),
    q("dnsCache", "/ip/dns/cache/print", &["name", "type", "data", "ttl"]),
    q("queues", "/queue/simple/print", &["name", "target", "max-limit", "disabled", "comment", "time"]).arrays(&["target"]),
    // speed profiles and QoS rules are queue tree entries (tik:profile:<group>, tik:qos:<name>)
    q("queueTree", "/queue/tree/print", &["name", "parent", "packet-mark", "queue", "priority", "max-limit", "comment", "disabled"]),
    q("queueTypes", "/queue/type/print", &["name", "kind", "pcq-rate"]).query(&[("kind", "pcq")]),
    q("hotspot", "/ip/hotspot/print", &["name", "interface", "address-pool", "profile", "disabled"]),
    q("hotspotActive", "/ip/hotspot/active/print", &["server", "user", "address", "mac-address", "login-by", "uptime", "session-time-left", "bytes-in", "bytes-out"]),
    q("hotspotProfiles", "/ip/hotspot/profile/print", &["name", "hotspot-address", "login-by", "html-directory", "trial-uptime-limit", "use-radius", "radius-accounting", "ssl-certificate", "dns-name"]).arrays(&["login-by"]),
    q("hotspotUserProfiles", "/ip/hotspot/user/profile/print", &["name", "session-timeout", "rate-limit", "shared-users"]),
    // vouchers: never the password field
    q("hotspotUsers", "/ip/hotspot/user/print", &["name", "profile", "limit-uptime", "limit-bytes-total", "uptime", "comment", "disabled"]),
    // pre-login access (walled garden): RouterOS adds dynamic entries for its own hotspot pages
    q("walledGarden", "/ip/hotspot/walled-garden/print", &["dst-host", "action", "server", "comment", "disabled", "dynamic"]),
    q("walledGardenIp", "/ip/hotspot/walled-garden/ip/print", &["dst-address", "dst-address-list", "action", "server", "comment", "disabled", "dynamic"]),
    q("users", "/user/print", &["name", "group", "last-logged-in", "disabled", "comment"]),
    // fingerprints only, never the key itself (public, but not needed)
    q("sshKeys", "/user/ssh-keys/print", &["user", "key-type", "bits", "info", "fingerprint", "comment"]),
    q("userGroups","/user/group/print", &["name", "policy"]).arrays(&["policy"]),
    // no on-event: script bodies can hold secrets
    q("scheduler", "/system/scheduler/print", &["name", "start-time", "interval", "disabled", "next-run", "comment"]),
    one("clock", "/system/clock/print", &["time-zone-name", "date", "time"]),
    one("ntp", "/system/ntp/client/print", &["enabled", "servers"]).arrays(&["servers"]),
    one("ntpServer", "/system/ntp/server/print", &["enabled"]),
    one("snmp", "/snmp/print", &["enabled", "contact", "location"]),
    one("upnp", "/ip/upnp/print", &["enabled"]),
    q("pools", "/ip/pool/print", &["name", "ranges"]).arrays(&["ranges"]),
    q("dhcpServers", "/ip/dhcp-server/print", &["name", "interface", "address-pool", "lease-time", "conflict-detection", "disabled"]),
    // rogue DHCP detection (read-only): unknown-server lists the MACs of DHCP servers that answered and aren't valid-server
    q("dhcpAlerts", "/ip/dhcp-server/alert/print", &["interface", "valid-server", "unknown-server", "alert-timeout", "disabled", "comment"]).arrays(&["valid-server", "unknown-server"]),
    q("dhcpRelays", "/ip/dhcp-relay/print", &["name", "interface", "dhcp-server", "local-address", "comment", "disabled"]),
    q("dhcpNetworks", "/ip/dhcp-server/network/print", &["address", "gateway", "dns-server", "domain", "dhcp-option", "ntp-server", "comment"]).arrays(&["gateway", "dhcp-option", "ntp-server"]),
    q("dhcpOptions", "/ip/dhcp-server/option/print", &["name", "code", "value", "comment"]),
    q("vlans", "/interface/vlan/print", &["name", "vlan-id", "interface", "comment"]),
    q("bridges", "/interface/bridge/print", &["name", "vlan-filtering", "protocol-mode", "igmp-snooping", "dhcp-snooping", "comment"]),
    // device isolation (tik:isolate:<mac>) lives here
    q("bridgeFilter", "/interface/bridge/filter/print", &["chain", "action", "src-mac-address", "dst-mac-address", "disabled", "comment"]),
    q("bridgePorts", "/interface/bridge/port/print", &["interface", "bridge", "pvid", "frame-types", "hw", "disabled", "comment", "edge", "bpdu-guard", "trusted", "dynamic"]),
    // STP state, not config (drift.rs ignores it): the topology change alarm compares port roles between polls
    // ponytail: `role` on a bridge port print is unverified over the API; without it the alarm is not evaluated
    q("stp", "/interface/bridge/port/print", &["interface", "bridge", "role"]),
    // Ports advanced: each menu only answers when the router / switch chip has it (feature detection)
    q("bonds", "/interface/bonding/print", &["name", "slaves", "mode", "running", "disabled", "comment"]).arrays(&["slaves"]),
    q("switches", "/interface/ethernet/switch/print", &["name", "type", "mirror-source", "mirror-target"]),
    q("switchPorts", "/interface/ethernet/switch/port/print", &["name", "storm-rate"]),
    // optional: only boards with PoE-out have this menu; the others report an error (or nothing) for this key
    q("poe", "/interface/ethernet/poe/print", &["name", "poe-out", "poe-priority", "poe-voltage"]),
    q("dot1x", "/interface/dot1x/server/print", &["interface", "auth-types", "disabled", "comment"]).arrays(&["auth-types"]),
    // never the RADIUS secret
    q("radius", "/radius/print", &["address", "service", "comment", "disabled"]).arrays(&["service"]),
    one("discovery", "/ip/neighbor/discovery-settings/print", &["discover-interface-list", "protocol", "lldp-med-net-policy-vlan"]).arrays(&["protocol"]),
    q("bridgeVlans", "/interface/bridge/vlan/print", &["bridge", "vlan-ids", "tagged", "untagged", "current-tagged", "current-untagged", "disabled", "dynamic"]).arrays(&["vlan-ids", "tagged", "untagged", "current-tagged", "current-untagged"]),
    q("listMembers", "/interface/list/member/print", &["list", "interface", "comment"]),
    q("netwatch", "/tool/netwatch/print", &["host", "status", "since", "interval", "type", "port", "loss-percent", "rtt-avg", "tcp-conn-time", "thr-loss-percent", "thr-avg", "thr-tcp-conn-time", "disabled", "comment"]),
    q("loggingRules", "/system/logging/print", &["topics", "action", "disabled"]).arrays(&["topics"]),
    q("neighbors", "/ip/neighbor/print", &["interface", "address", "mac-address", "identity", "platform", "board", "version", "uptime", "interface-name"]),
    // no wpa/wpa2 pre-shared keys
    q("secProfiles", "/interface/wireless/security-profiles/print", &["name", "mode", "authentication-types", "management-protection", "group-key-update"]).arrays(&["authentication-types"]),
    q("accessList", "/interface/wireless/access-list/print", &["mac-address", "interface", "signal-range", "authentication", "forwarding", "vlan-id", "comment"]),
    // optional: boards without sensors return nothing (or an error) for this key
    q("health", "/system/health/print", &["name", "value", "type"]),
    one("trafficFlow", "/ip/traffic-flow/print", &["enabled"]),
    // 7.17+ lists several servers with `disabled`; older versions have one with `enabled`
    // auth, cipher and mode shape the client profile the VPN page builds
    q("ovpn", "/interface/ovpn-server/server/print", &["name", "disabled", "enabled", "port", "protocol", "certificate", "auth", "cipher", "mode", "require-client-certificate"]).arrays(&["auth", "cipher"]),
    // names and dates only (never key material); the VPN page looks for tikontrol's tik-ovpn-* pair
    q("certificates", "/certificate/print", &["name", "common-name", "invalid-after", "trusted", "comment"]),
    // never ipsec-secret
    one("l2tp", "/interface/l2tp-server/server/print", &["enabled", "use-ipsec"]),
    // connected L2TP/OpenVPN users; names and caller-id come from remote devices: plain text only
    q("pppActive", "/ppp/active/print", &["name", "service", "caller-id", "address", "uptime", "encoding"]),
    // never password
    q("pppSecrets", "/ppp/secret/print", &["name", "service", "profile", "remote-address", "disabled", "comment"]),
    q("pppProfiles", "/ppp/profile/print", &["name"]),
    q("backups", "/file/print", &["name", "type", "size", "last-modified"]).query(&[("type", "backup")]),
    // tikontrol's text exports (tik-*.rsc); RouterOS lists .rsc files as type "script"
    q("exports", "/file/print", &["name", "type", "size", "last-modified"]).query(&[("type", "script")]),
    // RouterOS package files on the router's storage (firmware rollback: routeros-<version>-<arch>.npk); trim() keeps *.npk
    // ponytail: the "package" file type is from WinBox, unverified over the API
    q("npk", "/file/print", &["name", "type", "size"]).query(&[("type", "package")]),
    q("addressLists", "/ip/firewall/address-list/print", &["list", "address", "dynamic", "comment"]),
    q("etherStats", "/interface/print", &["name", "rx-byte", "tx-byte", "rx-error", "tx-error", "rx-drop", "tx-drop"]).args(&[("stats", "")]).query(&[("type", "ether")]),
    one("ipv6", "/ipv6/settings/print", &["disable-ipv6"]),
    q("ipv6Pools", "/ipv6/pool/print", &["name", "prefix", "prefix-length"]),
    q("ipv6Addresses", "/ipv6/address/print", &["address", "interface", "from-pool", "advertise", "dynamic", "comment"]),
    // the ISP side of IPv6 (lib/ipv6.ts): is a prefix requested and handed out?
    q("ipv6Dhcp", "/ipv6/dhcp-client/print", &["interface", "status", "prefix", "address", "request", "disabled", "comment"]).arrays(&["request"]),
    // which device a browser reaching tikontrol over IPv6 is (Move to network warns before moving it)
    q("ipv6Neighbors", "/ipv6/neighbor/print", &["address", "mac-address", "interface"]),
    q("ipv6DhcpServers", "/ipv6/dhcp-server/print", &["name", "interface", "address-pool", "disabled", "comment"]),
    // optional: the `ups` package; without it the key is missing and the UPS check reads "unknown" (lib/resilience.ts)
    q("ups", "/system/ups/print", &["name", "port", "disabled", "offline-time", "min-runtime", "alarm-setting", "comment"]),
    q("kidControl", "/ip/kid-control/print", &["name", "rate-limit", "disabled"]),
    q("services", "/ip/service/print", &["name", "port", "disabled", "address", "certificate", "dynamic"]),
    q("log", "/log/print", &["time", "topics", "message"]).arrays(&["topics"]),
    // optional: MikroTik CMR (7.26+, `cmr` package). Routers without it just report an error for this key.
    // ponytail: field names from the CMR manual, unverified over the API
    q("cmrDevices", "/cmr/device/print", &["name", "identity", "model", "version", "state", "address", "labels"]).arrays(&["labels"]),
];

/// Fields that are text even when they look like numbers (a host named "1234" stays a string).
const TEXT: &[&str] = &["sfp-vendor-name", "sfp-vendor-part-number", "name", "comment", "host-name", "ssid", "identity", "message", "address", "version", "board", "url", "list", "contact", "location", "configuration.ssid", "target", "max-limit", "rate-limit", "dst-port", "to-ports", "vlan-ids"];

/// RouterOS API values are all strings; convert them the way `:serialize to=json` does.
pub fn typed(key: &str, v: &str, arrays: &[&str]) -> Value {
    if arrays.contains(&key) {
        return Value::Array(v.split(',').filter(|s| !s.is_empty()).map(|s| Value::String(s.into())).collect());
    }
    if TEXT.contains(&key) {
        return Value::String(v.into());
    }
    match v {
        "true" | "yes" => return Value::Bool(true),
        "false" | "no" => return Value::Bool(false),
        _ => {}
    }
    let digits = v.strip_prefix('-').unwrap_or(v);
    if !digits.is_empty() && digits.len() < 18 && digits.bytes().all(|b| b.is_ascii_digit()) && (digits == "0" || !digits.starts_with('0')) {
        if let Ok(n) = v.parse::<i64>() {
            return json!(n);
        }
    }
    Value::String(v.into())
}

fn row_json(r: &Row, arrays: &[&str]) -> Value {
    Value::Object(r.iter().map(|(k, v)| (k.clone(), typed(k, v, arrays))).collect())
}

pub fn rows_json(rows: &[Row], arrays: &[&str]) -> Value {
    Value::Array(rows.iter().map(|r| row_json(r, arrays)).collect())
}

fn build(q: &Q) -> Cmd {
    let mut c = Cmd::new(q.path);
    for (k, v) in q.args {
        c = c.arg(k, v);
    }
    c = c.proplist(q.props);
    for (k, v) in q.query {
        c = c.query(k, v);
    }
    c
}

/// Demo mode (ros/demo.rs): the snapshot keys a plain `print` of `path` was read into, with the
/// fixed filter each one was read with. Reads with extra arguments (`stats`) are left out.
pub fn keys_for(path: &str) -> Vec<(&'static str, &'static [(&'static str, &'static str)])> {
    QUERIES.iter().filter(|q| q.path == path && q.args.is_empty()).map(|q| (q.key, q.query)).collect()
}

/// Console (read-only): a RouterOS command is accepted only if it is the `print` of a menu the snapshot
/// already reads, or a one-shot monitor of a named interface. It runs with the snapshot's vetted
/// proplist, so no field outside it (keys, secrets, script bodies) can be asked for. Returns the command
/// and the fields to show.
pub fn console(line: &str) -> Result<(Cmd, &'static [&'static str]), String> {
    const MON: &[&str] = &["name", "rx-bits-per-second", "tx-bits-per-second"];
    const ETH: &[&str] = &["name", "status", "rate", "full-duplex", "auto-negotiation"];
    let w: Vec<&str> = line.split_whitespace().collect();
    let path = match w.as_slice() {
        [p] => p.to_string(),
        [p, "print"] => format!("{}/print", p.trim_end_matches('/')),
        [p @ ("/interface/monitor-traffic" | "/interface/ethernet/monitor"), name, "once"] => {
            let n = crate::apply::ros_name(name)?;
            let props = if p.ends_with("monitor-traffic") { MON } else { ETH };
            let key = if props == MON { "interface" } else { "numbers" };
            return Ok((Cmd::new(p).arg(key, &n).arg("once", "").proplist(props), props));
        }
        _ => return Err("one command, no arguments: a menu's print (e.g. /ip/route/print) or /interface/monitor-traffic <name> once".into()),
    };
    let q = QUERIES.iter().find(|q| q.path == path && q.args.is_empty()).ok_or_else(|| format!("{path} isn't on the console's read-only list"))?;
    Ok((build(q), q.props))
}

/// The commands the console accepts, for the UI's suggestions.
pub fn console_commands() -> Vec<&'static str> {
    let mut v: Vec<&str> = QUERIES.iter().filter(|q| q.args.is_empty()).map(|q| q.path).collect();
    v.dedup();
    v
}

/// Parses `/ping` timings like "17ms800us" into milliseconds.
pub fn rtt_ms(v: &str) -> Option<f64> {
    let mut ms = 0.0;
    let mut num = String::new();
    let mut any = false;
    let mut chars = v.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_ascii_digit() || c == '.' {
            num.push(c);
            continue;
        }
        let n: f64 = num.parse().ok()?;
        num.clear();
        any = true;
        match c {
            'm' if chars.peek() == Some(&'s') => {
                chars.next();
                ms += n
            }
            'u' if chars.peek() == Some(&'s') => {
                chars.next();
                ms += n / 1000.0
            }
            's' => ms += n * 1000.0,
            _ => return None,
        }
    }
    if !num.is_empty() {
        return None;
    }
    any.then_some((ms * 10.0).round() / 10.0)
}

pub const RESOLVERS: &[(&str, &str)] = &[("Cloudflare", "1.1.1.1"), ("Google", "8.8.8.8"), ("Quad9", "9.9.9.9")];

/// Reads the full snapshot. One failing query (missing package, older RouterOS) only drops its key
/// and adds a note to `_errors`, like `snapshot.py` warns and carries on.
pub fn snapshot(r: &mut dyn Router, with_latency: bool) -> Value {
    let mut out = Map::new();
    let mut errors = Vec::new();
    let mut run = |out: &mut Map<String, Value>, key: &str, cmd: Cmd, shape: Shape, arrays: &[&str]| match r.run(&cmd) {
        Ok(rows) => {
            let v = match shape {
                Shape::List => rows_json(&rows, arrays),
                Shape::One => rows.first().map_or(Value::Object(Map::new()), |row| row_json(row, arrays)),
            };
            out.insert(key.into(), v);
        }
        Err(e) => errors.push(json!({ "key": key, "error": e })),
    };

    run(&mut out, "identityRow", Cmd::new("/system/identity/print").proplist(&["name"]), Shape::One, &[]);
    let id = out.remove("identityRow").and_then(|v| v.get("name").cloned()).unwrap_or(Value::String("router".into()));
    out.insert("identity".into(), id);
    for q in QUERIES {
        run(&mut out, q.key, build(q), q.shape, q.arrays);
    }

    // queries that depend on what was read above
    let wan_if = out.get("wan").and_then(|w| w.get(0)).and_then(|w| w["interface"].as_str()).unwrap_or("ether1").to_string();
    run(&mut out, "wanTraffic", Cmd::new("/interface/monitor-traffic").arg("interface", &wan_if).arg("once", "").proplist(&["name", "rx-bits-per-second", "tx-bits-per-second"]), Shape::One, &[]);
    run(&mut out, "wanStats", Cmd::new("/interface/print").arg("stats", "").proplist(&["name", "rx-byte", "tx-byte"]).query("name", &wan_if), Shape::List, &[]);
    let names = |key: &str| -> Vec<String> {
        out.get(key).and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x["name"].as_str().map(String::from)).collect()).unwrap_or_default()
    };
    let (eth, wl, wn, poe) = (names("ethernet"), names("wifi"), names("wifiNew"), names("poe"));
    if !eth.is_empty() {
        run(&mut out, "etherMon", Cmd::new("/interface/ethernet/monitor").arg("numbers", &eth.join(",")).arg("once", "").proplist(&["name", "status", "rate", "full-duplex", "auto-negotiation"]), Shape::List, &[]);
    }
    // by default-name: a renamed cage ("uplink") is still an SFP port
    let sfp: Vec<String> = out
        .get("ethernet")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|x| Some((x["name"].as_str()?, x["default-name"].as_str()))).filter(|(n, d)| is_sfp(d.unwrap_or(n))).map(|(n, _)| n.to_string()).collect())
        .unwrap_or_default();
    if !sfp.is_empty() {
        // transceiver details, SFP cages only (a copper port has no sfp-* fields). No serial number: it identifies the module
        // ponytail: field names from the ethernet manual, unverified over the API; missing ones are just absent
        run(&mut out, "sfpMon", Cmd::new("/interface/ethernet/monitor").arg("numbers", &sfp.join(",")).arg("once", "").proplist(SFP_FIELDS), Shape::List, &[]);
        // and in code too: the module serial (or anything else) never leaves even if RouterOS ignored the proplist
        if let Some(Value::Array(rows)) = out.get_mut("sfpMon") {
            for r in rows.iter_mut().filter_map(Value::as_object_mut) {
                r.retain(|k, _| SFP_FIELDS.contains(&k.as_str()));
            }
        }
    }
    if !poe.is_empty() {
        // ponytail: field names from the PoE-out manual, unverified over the API; missing ones are just absent
        run(&mut out, "poeMon", Cmd::new("/interface/ethernet/poe/monitor").arg("numbers", &poe.join(",")).arg("once", "").proplist(&["name", "poe-out-status", "poe-out-voltage", "poe-out-current", "poe-out-power"]), Shape::List, &[]);
    }
    if !wl.is_empty() {
        run(&mut out, "radios", Cmd::new("/interface/wireless/monitor").arg("numbers", &wl.join(",")).arg("once", "").proplist(&["channel", "noise-floor", "overall-tx-ccq", "registered-clients", "status"]), Shape::List, &[]);
    }
    if !wn.is_empty() {
        // ponytail: field names from the wifi manual, unverified over the API; missing ones are just absent
        run(&mut out, "radiosNew", Cmd::new("/interface/wifi/monitor").arg("numbers", &wn.join(",")).arg("once", "").proplist(&["channel", "state", "registered-peers", "tx-power"]), Shape::List, &[]);
    }

    trim(&mut out);
    if with_latency {
        let mut lat = Map::new();
        for (name, ip) in RESOLVERS {
            let v = match r.run(&Cmd::new("/ping").arg("address", ip).arg("count", "3")) {
                Ok(rows) => {
                    let last = rows.last();
                    let ms = last.and_then(|x| x.get("avg-rtt")).and_then(|v| rtt_ms(v));
                    let loss = last.and_then(|x| x.get("packet-loss")).and_then(|v| v.parse::<i64>().ok());
                    json!({ "ms": ms, "loss": loss })
                }
                Err(_) => json!({ "ms": null, "loss": null }),
            };
            lat.insert((*name).into(), v);
        }
        out.insert("latency".into(), Value::Object(lat));
    }
    if !errors.is_empty() {
        out.insert("_errors".into(), Value::Array(errors));
    }
    Value::Object(out)
}

/// SFP monitor fields (Ports page, `src/ui/src/lib/sfp.ts`).
pub const SFP_FIELDS: &[&str] = &["name", "sfp-module-present", "sfp-type", "sfp-vendor-name", "sfp-vendor-part-number", "sfp-wavelength", "sfp-temperature", "sfp-supply-voltage", "sfp-tx-power", "sfp-rx-power"];

/// SFP, SFP+, SFP28 and QSFP cages and combo ports have default names like sfp1, sfp-sfpplus1, sfp28-1, qsfp28-1-1,
/// combo1. Pass the port's `default-name` (the name only when RouterOS reports none: ports can be renamed).
pub fn is_sfp(default_name: &str) -> bool {
    is_cage(default_name) || default_name.to_ascii_lowercase().starts_with("combo")
}

/// An SFP-only cage (not a combo port, which can also run on its copper jack).
pub fn is_cage(default_name: &str) -> bool {
    default_name.to_ascii_lowercase().contains("sfp")
}

const MAX_FW_LOG: usize = 100;

/// A firewall log line written by a rule tikontrol set to log (`log-prefix=tik-…`).
fn is_fw_line(l: &Value) -> bool {
    l["topics"].as_array().is_some_and(|t| t.iter().any(|x| x == "firewall")) && l["message"].as_str().is_some_and(|m| m.starts_with(crate::intents::fwlog::PREFIX))
}

/// Same trimming as snapshot.py: keep the UI payload small.
fn trim(out: &mut Map<String, Value>) {
    if let Some(Value::Array(log)) = out.get_mut("log") {
        // drop the API session noise (tikontrol's own polling logs in and out every few seconds), keep every login
        // failure and other logins: they are admin activity and security events
        log.retain(|l| l["message"].as_str().is_some_and(|m| !m.contains("publickey accepted") && !(m.contains("via api") && (m.contains(" logged in ") || m.contains(" logged out ")))));
        // traffic logging (intents/fwlog.rs): `tik-` firewall lines get their own list, so a busy rule can't push
        // the admin and security events out of the 40 kept here
        let fw: Vec<Value> = log.iter().filter(|l| is_fw_line(l)).cloned().collect();
        log.retain(|l| !is_fw_line(l));
        let skip = fw.len().saturating_sub(MAX_FW_LOG);
        out.insert("fwLog".into(), Value::Array(fw.into_iter().skip(skip).collect()));
        if let Some(Value::Array(log)) = out.get_mut("log") {
            let n = log.len().saturating_sub(40);
            log.drain(..n);
        }
    }
    if let Some(Value::Array(f)) = out.get_mut("npk") {
        f.retain(|x| x["name"].as_str().is_some_and(|n| n.ends_with(".npk")));
    }
    if let Some(Value::Array(c)) = out.get_mut("dnsCache") {
        c.retain(|x| matches!(x["type"].as_str(), Some("A" | "AAAA")));
        c.truncate(300);
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::collections::HashMap;

    /// Fake router: answers by command path, records every command it saw.
    #[derive(Default)]
    pub struct Fake {
        pub answers: HashMap<String, Result<Vec<Row>, String>>,
        pub seen: Vec<Vec<String>>,
    }
    pub fn row(kv: &[(&str, &str)]) -> Row {
        kv.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }
    impl Router for Fake {
        fn run(&mut self, cmd: &Cmd) -> Result<Vec<Row>, String> {
            let words = cmd.words()?.to_vec();
            // like RouterOS, a print with .proplist returns only the fields it names
            let keep: Option<Vec<String>> = words.iter().find_map(|w| w.strip_prefix("=.proplist=")).map(|l| l.split(',').map(String::from).collect());
            self.seen.push(words);
            let rows = self.answers.get(cmd.path()).cloned().unwrap_or(Ok(vec![]))?;
            Ok(match keep {
                Some(k) => rows.into_iter().map(|r| r.into_iter().filter(|(f, _)| k.contains(f)).collect()).collect(),
                None => rows,
            })
        }
    }

    #[test]
    fn typed_matches_serialize() {
        assert_eq!(typed("running", "true", &[]), json!(true));
        assert_eq!(typed("cpu-load", "7", &[]), json!(7));
        assert_eq!(typed("signal", "-61", &[]), json!(-61));
        assert_eq!(typed("version", "7.20", &[]), json!("7.20"));
        assert_eq!(typed("mac-address", "00:11:22:33:44:55", &[]), json!("00:11:22:33:44:55"));
        assert_eq!(typed("name", "1234", &[]), json!("1234"));
        assert_eq!(typed("comment", "true", &[]), json!("true"));
        assert_eq!(typed("pvid", "007", &[]), json!("007"));
        assert_eq!(typed("topics", "wireless,info", &["topics"]), json!(["wireless", "info"]));
        assert_eq!(typed("servers", "", &["servers"]), json!([]));
    }

    #[test]
    fn console_only_runs_vetted_reads() {
        let (c, _) = console("/ip/route print").unwrap();
        assert_eq!(c.words().unwrap()[0], "/ip/route/print");
        let (c, _) = console("/ip/cloud/print").unwrap();
        assert_eq!(c.words().unwrap()[1], "=.proplist=public-address,dns-name,back-to-home-vpn,ddns-enabled");
        assert!(console("/interface/monitor-traffic ether1 once").is_ok());
        for bad in ["/system/reboot", "/ip/route/print; /system/reboot", "/ip/route/print detail", "/system/script/print", "/interface/wireguard/peers/print where name=x", "/interface/monitor-traffic a;b once", "/interface/monitor-traffic ether1", "/ip/address/add address=1.2.3.4", ""] {
            assert!(console(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rtt_parses_routeros_durations() {
        assert_eq!(rtt_ms("17ms800us"), Some(17.8));
        assert_eq!(rtt_ms("8ms"), Some(8.0));
        assert_eq!(rtt_ms("950us"), Some(1.0));
        assert_eq!(rtt_ms("1s5ms"), Some(1005.0));
        assert_eq!(rtt_ms(""), None);
        assert_eq!(rtt_ms("12"), None);
        assert_eq!(rtt_ms("x"), None);
    }

    /// A read that fails drops only its key: the WAN query failing once crashed the whole server.
    #[test]
    fn snapshot_survives_any_failing_read() {
        struct Dead;
        impl Router for Dead {
            fn run(&mut self, _: &Cmd) -> Result<Vec<Row>, String> {
                Err("no such item".into())
            }
        }
        let s = snapshot(&mut Dead, true);
        assert!(s.get("wan").is_none());
        assert!(s["_errors"].as_array().unwrap().iter().any(|e| e["key"] == "wan"));
    }

    #[test]
    fn every_read_has_an_explicit_proplist() {
        let mut f = Fake::default();
        f.answers.insert("/interface/ethernet/print".into(), Ok(vec![row(&[("name", "ether1")])]));
        f.answers.insert("/interface/wireless/print".into(), Ok(vec![row(&[("name", "wlan1")])]));
        snapshot(&mut f, true);
        for w in &f.seen {
            if w[0] == "/ping" {
                continue;
            }
            assert!(w.iter().any(|x| x.starts_with("=.proplist=")), "{w:?}");
        }
        let cloud = f.seen.iter().find(|w| w[0] == "/ip/cloud/print").unwrap();
        assert_eq!(cloud[1], "=.proplist=public-address,dns-name,back-to-home-vpn,ddns-enabled");
        assert!(!f.seen.iter().flatten().any(|w| w.contains("private-key") || w.contains("on-event") || w.contains("passphrase")));
        // PPP passwords and the L2TP IPsec secret are never asked for
        let props = |p: &str| f.seen.iter().find(|w| w[0] == p).unwrap()[1].clone();
        assert_eq!(props("/ppp/secret/print"), "=.proplist=name,service,profile,remote-address,disabled,comment");
        assert_eq!(props("/interface/l2tp-server/server/print"), "=.proplist=enabled,use-ipsec");
        assert_eq!(props("/ppp/active/print"), "=.proplist=name,service,caller-id,address,uptime,encoding");
    }

    #[test]
    fn poe_is_optional_and_monitored_only_where_present() {
        let mut f = Fake::default();
        f.answers.insert("/interface/ethernet/poe/print".into(), Err("no such command prefix".into()));
        let s = snapshot(&mut f, false);
        assert!(s.get("poe").is_none() && s.get("poeMon").is_none());
        assert!(s["_errors"].as_array().unwrap().iter().any(|e| e["key"] == "poe"));
        assert!(s.get("resource").is_some(), "a board without PoE still gets the rest of the snapshot");
        assert!(!f.seen.iter().any(|w| w[0] == "/interface/ethernet/poe/monitor"));

        let mut f = Fake::default();
        f.answers.insert("/interface/ethernet/poe/print".into(), Ok(vec![row(&[("name", "ether2"), ("poe-out", "auto-on")]), row(&[("name", "ether3"), ("poe-out", "off")])]));
        f.answers.insert("/interface/ethernet/poe/monitor".into(), Ok(vec![row(&[("name", "ether2"), ("poe-out-status", "powered-on"), ("poe-out-power", "3.2")])]));
        let s = snapshot(&mut f, false);
        assert_eq!(s["poe"][1]["poe-out"], "off");
        assert_eq!(s["poeMon"][0]["poe-out-status"], "powered-on");
        let mon = f.seen.iter().find(|w| w[0] == "/interface/ethernet/poe/monitor").unwrap();
        assert!(mon.contains(&"=numbers=ether2,ether3".to_string()), "{mon:?}");
        // RADIUS secret and hotspot user passwords are never asked for
        for path in ["/radius/print", "/ip/hotspot/user/print"] {
            let w = f.seen.iter().find(|w| w[0] == path).unwrap();
            assert!(!w[1].contains("secret") && !w[1].contains("password"), "{w:?}");
        }
    }

    #[test]
    fn sfp_details_are_read_for_sfp_ports_only() {
        let mut f = Fake::default();
        f.answers.insert("/interface/ethernet/print".into(), Ok(vec![row(&[("name", "ether1")]), row(&[("name", "sfp-sfpplus1")]), row(&[("name", "combo1")]), row(&[("name", "uplink"), ("default-name", "sfp2")]), row(&[("name", "sfp-ish"), ("default-name", "ether2")])]));
        f.answers.insert("/interface/ethernet/monitor".into(), Ok(vec![row(&[("name", "sfp-sfpplus1"), ("sfp-vendor-part-number", "1234"), ("sfp-rx-power", "-7.5"), ("sfp-vendor-serial", "X1")])]));
        let s = snapshot(&mut f, false);
        let mon: Vec<&Vec<String>> = f.seen.iter().filter(|w| w[0] == "/interface/ethernet/monitor").collect();
        let sfp = mon.iter().find(|w| w.iter().any(|x| x.contains("sfp-rx-power"))).unwrap();
        assert!(sfp.contains(&"=numbers=sfp-sfpplus1,combo1,uplink".to_string()), "{sfp:?}");
        assert!(!sfp.iter().any(|x| x.contains("serial")), "no module serial numbers");
        assert_eq!(s["sfpMon"][0]["sfp-vendor-part-number"], "1234");
        assert!(s["sfpMon"][0].get("sfp-vendor-serial").is_none());
        // copper-only boards don't send the read at all
        let mut c = Fake::default();
        c.answers.insert("/interface/ethernet/print".into(), Ok(vec![row(&[("name", "ether1")])]));
        let s = snapshot(&mut c, false);
        assert!(s.get("sfpMon").is_none());
        assert_eq!(c.seen.iter().filter(|w| w[0] == "/interface/ethernet/monitor").count(), 1);
        assert!(is_sfp("qsfp28-1-1") && is_sfp("SFP1") && is_sfp("combo1") && !is_sfp("ether5"));
        assert!(is_cage("sfp28-1") && !is_cage("combo1"));
        // a router that ignores .proplist: the serial is still dropped in code
        struct Loose(Fake);
        impl Router for Loose {
            fn run(&mut self, cmd: &Cmd) -> Result<Vec<Row>, String> {
                if cmd.path() == "/interface/ethernet/monitor" {
                    return Ok(vec![row(&[("name", "sfp1"), ("sfp-rx-power", "-3"), ("sfp-vendor-serial", "X1"), ("sfp-vendor-revision", "A")])]);
                }
                self.0.run(cmd)
            }
        }
        let mut l = Loose(Fake::default());
        l.0.answers.insert("/interface/ethernet/print".into(), Ok(vec![row(&[("name", "sfp1")])]));
        let s = snapshot(&mut l, false);
        assert_eq!(s["sfpMon"], json!([{ "name": "sfp1", "sfp-rx-power": -3 }]));
    }

    #[test]
    fn resilience_reads_are_optional_and_named() {
        let mut f = Fake::default();
        f.answers.insert("/system/ups/print".into(), Err("no such command prefix".into()));
        f.answers.insert("/ipv6/dhcp-client/print".into(), Ok(vec![row(&[("interface", "ether1"), ("status", "searching..."), ("request", "address,prefix")])]));
        let s = snapshot(&mut f, false);
        assert!(s.get("ups").is_none() && s["_errors"].as_array().unwrap().iter().any(|e| e["key"] == "ups"));
        assert_eq!(s["ipv6Dhcp"][0]["request"], json!(["address", "prefix"]));
        let props = |p: &str| f.seen.iter().filter(|w| w[0] == p).map(|w| w[1].clone()).collect::<Vec<_>>();
        assert_eq!(props("/ipv6/dhcp-client/print"), ["=.proplist=interface,status,prefix,address,request,disabled,comment"]);
        assert!(props("/ip/dns/print").contains(&"=.proplist=dynamic-servers".to_string()));
        assert!(props("/ip/route/print")[0].ends_with(",check-gateway"));
        assert!(props("/system/ups/print")[0].contains(",offline-time,min-runtime,alarm-setting,"));
    }

    #[test]
    fn npk_files_are_listed_by_name_type_and_size_only() {
        let mut f = Fake::default();
        f.answers.insert("/file/print".into(), Ok(vec![row(&[("name", "routeros-7.19.4-arm64.npk"), ("type", "package"), ("size", "13000000")]), row(&[("name", "flash/skins"), ("type", "directory")])]));
        let s = snapshot(&mut f, false);
        assert_eq!(s["npk"], json!([{ "name": "routeros-7.19.4-arm64.npk", "type": "package", "size": 13000000 }]));
        let w = f.seen.iter().find(|w| w.contains(&"?type=package".to_string())).unwrap();
        assert_eq!(w[1], "=.proplist=name,type,size");
    }

    #[test]
    fn snapshot_has_the_ui_shape() {
        let mut f = Fake::default();
        f.answers.insert("/system/identity/print".into(), Ok(vec![row(&[("name", "Router")])]));
        f.answers.insert("/system/resource/print".into(), Ok(vec![row(&[("cpu-load", "3"), ("board-name", "hAP ac^2")])]));
        f.answers.insert("/ip/dhcp-client/print".into(), Ok(vec![row(&[("interface", "ether1"), ("address", "10.0.0.2/24")])]));
        f.answers.insert("/log/print".into(), Ok(vec![row(&[("message", "user tikontrol-read logged in from 10.0.0.9 via api"), ("topics", "system,info,account")]), row(&[("message", "login failure for user admin from 10.0.0.9 via api"), ("topics", "system,error,critical")]), row(&[("message", "x"), ("topics", "dhcp,info")]), row(&[("message", "tik-iot forward: in:bridge out:ether1, proto TCP, 10.0.0.5:5000->192.0.2.1:443"), ("topics", "firewall,info")])]));
        f.answers.insert("/interface/wireless/print".into(), Err("no such command prefix".into()));
        f.answers.insert("/ping".into(), Ok(vec![row(&[("avg-rtt", "9ms"), ("packet-loss", "0")])]));
        let s = snapshot(&mut f, true);
        assert_eq!(s["identity"], "Router");
        assert_eq!(s["resource"]["cpu-load"], 3);
        assert_eq!(s["wan"][0]["interface"], "ether1");
        assert_eq!(s["log"].as_array().unwrap().len(), 2);
        assert_eq!(s["log"][1]["topics"], json!(["dhcp", "info"]));
        assert_eq!(s["fwLog"].as_array().unwrap().len(), 1, "tik- firewall lines get their own list");
        assert!(s["fwLog"][0]["message"].as_str().unwrap().starts_with("tik-iot "));
        assert_eq!(s["latency"]["Quad9"]["ms"], 9.0);
        assert!(s.get("wifi").is_none());
        assert_eq!(s["_errors"][0]["key"], "wifi");
        assert!(s["routerboard"].is_object());
    }
}
