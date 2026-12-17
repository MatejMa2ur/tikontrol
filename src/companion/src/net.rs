//! This computer's connection: default gateway (and its MAC, which says whether we're at home), Wi-Fi details and
//! latency. Read with the OS's own tools; the parsers are pure functions so they can be tested on any OS.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Wifi {
    pub ssid: String,
    pub signal: String,
    pub band: String,
    pub rate: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Link {
    pub gateway: Option<Ipv4Addr>,
    /// Upper case, colon separated.
    pub gateway_mac: Option<String>,
    pub wifi: Option<Wifi>,
}

/// Runs a program with separate arguments (never through a shell) and returns its output, or None.
pub fn run(prog: &str, args: &[&str]) -> Option<String> {
    let mut c = std::process::Command::new(prog);
    c.args(args).stdin(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW: no console flashing up
    }
    let o = c.output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).into_owned())
}

/// Runs a program like `run` and returns only its exit code (None if it couldn't start).
#[cfg_attr(not(windows), allow(dead_code))]
pub fn code(prog: &str, args: &[&str]) -> Option<i32> {
    let mut c = std::process::Command::new(prog);
    c.args(args).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    c.status().ok()?.code()
}

/// "aa-bb-cc-dd-ee-ff" or "a:b:c:d:e:f" (macOS drops leading zeros) → "AA:BB:CC:DD:EE:FF".
pub fn norm_mac(m: &str) -> Option<String> {
    let parts: Vec<&str> = m.split([':', '-']).collect();
    if parts.len() != 6 || parts.iter().any(|p| p.is_empty() || p.len() > 2 || !p.bytes().all(|b| b.is_ascii_hexdigit())) {
        return None;
    }
    Some(parts.iter().map(|p| format!("{:0>2}", p.to_ascii_uppercase())).collect::<Vec<_>>().join(":"))
}

/// Linux `ip -4 route show default`: "default via 192.168.88.1 dev wlan0 proto dhcp metric 600".
pub fn gw_linux(out: &str) -> Option<Ipv4Addr> {
    out.lines().find_map(|l| l.split_whitespace().skip_while(|w| *w != "via").nth(1)?.parse().ok())
}

/// macOS `route -n get default`: "    gateway: 192.168.88.1".
pub fn gw_macos(out: &str) -> Option<Ipv4Addr> {
    out.lines().find_map(|l| l.trim().strip_prefix("gateway:")?.trim().parse().ok())
}

/// Windows `route print -4 0.0.0.0`: "0.0.0.0  0.0.0.0  192.168.88.1  192.168.88.20  25" (the lowest metric wins;
/// "On-link" rows are tunnels).
pub fn gw_windows(out: &str) -> Option<Ipv4Addr> {
    out.lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            (w.len() == 5 && w[0] == "0.0.0.0" && w[1] == "0.0.0.0").then(|| Some((w[2].parse::<Ipv4Addr>().ok()?, w[4].parse::<u32>().ok()?)))?
        })
        .min_by_key(|(_, m)| *m)
        .map(|(g, _)| g)
}

/// The MAC next to `ip` in `ip neigh` ("… lladdr aa:bb:…"), `arp -n` ("… at a:b:… on en0") or `arp -a`
/// ("  192.168.88.1   aa-bb-cc-dd-ee-ff   dynamic").
pub fn mac_of(out: &str, ip: Ipv4Addr) -> Option<String> {
    let ip = ip.to_string();
    out.lines()
        .filter(|l| l.split_whitespace().any(|w| w.trim_matches(|c| c == '(' || c == ')') == ip))
        .find_map(|l| l.split_whitespace().find_map(norm_mac))
}

/// Linux `nmcli -t -f ACTIVE,SSID,FREQ,SIGNAL,RATE dev wifi` (":" separates, "\:" is a literal colon).
pub fn wifi_nmcli(out: &str) -> Option<Wifi> {
    out.lines().find_map(|l| {
        let mut f = Vec::new();
        let mut cur = String::new();
        let mut esc = false;
        for c in l.chars() {
            match (esc, c) {
                (true, c) => { cur.push(c); esc = false }
                (false, '\\') => esc = true,
                (false, ':') => f.push(std::mem::take(&mut cur)),
                (false, c) => cur.push(c),
            }
        }
        f.push(cur);
        (f.len() == 5 && f[0] == "yes").then(|| {
            let mhz: u32 = f[2].split_whitespace().next().and_then(|m| m.parse().ok()).unwrap_or(0);
            Wifi { ssid: f[1].clone(), signal: format!("{}%", f[3]), band: band(mhz), rate: f[4].clone() }
        })
    })
}

fn band(mhz: u32) -> String {
    match mhz {
        2400..=2500 => "2.4 GHz",
        4900..=5900 => "5 GHz",
        5925..=7125 => "6 GHz",
        _ => "",
    }
    .into()
}

/// Windows `netsh wlan show interfaces` ("    SSID                   : Home"). English labels only; other languages
/// show no Wi-Fi details rather than wrong ones.
pub fn wifi_netsh(out: &str) -> Option<Wifi> {
    let get = |k: &str| out.lines().find_map(|l| { let (a, b) = l.split_once(':')?; (a.trim() == k).then(|| b.trim().to_string()) });
    let state = get("State")?;
    (state == "connected").then(|| Wifi {
        ssid: get("SSID").unwrap_or_default(),
        signal: get("Signal").unwrap_or_default(),
        band: get("Band").unwrap_or_default(),
        rate: get("Receive rate (Mbps)").map(|r| format!("{r} Mbit/s")).unwrap_or_default(),
    })
}

/// macOS `system_profiler SPAirPortDataType -json`. Newer macOS hides the network name without location access.
pub fn wifi_macos(out: &str) -> Option<Wifi> {
    let v: serde_json::Value = serde_json::from_str(out).ok()?;
    let ifs = v["SPAirPortDataType"][0]["spairport_airport_interfaces"].as_array()?;
    let n = ifs.iter().find_map(|i| i.get("spairport_current_network_information"))?;
    let s = |k: &str| n[k].as_str().unwrap_or_default().to_string();
    let ch = s("spairport_network_channel");
    Some(Wifi {
        ssid: s("_name"),
        signal: s("spairport_signal_noise").split('/').next().unwrap_or_default().trim().to_string(),
        band: ch.split(['(', ',']).nth(1).unwrap_or_default().trim().replace("GHz", " GHz"),
        rate: n["spairport_network_rate"].as_u64().map(|r| format!("{r} Mbit/s")).unwrap_or_default(),
    })
}

/// Reads the link with this OS's tools.
/// The gateway and its MAC (cheap), and the Wi-Fi only when `wifi` (system_profiler on macOS takes a second or two).
pub fn read(wifi: bool) -> Link {
    let (gateway, neigh, wifi) = if cfg!(target_os = "linux") {
        let gw = run("ip", &["-4", "route", "show", "default"]).as_deref().and_then(gw_linux);
        (gw, gw.and_then(|g| run("ip", &["neigh", "show", &g.to_string()])), if wifi { run("nmcli", &["-t", "-f", "ACTIVE,SSID,FREQ,SIGNAL,RATE", "dev", "wifi", "list", "--rescan", "no"]).as_deref().and_then(wifi_nmcli) } else { None })
    } else if cfg!(target_os = "macos") {
        let gw = run("route", &["-n", "get", "default"]).as_deref().and_then(gw_macos);
        (gw, gw.and_then(|g| run("arp", &["-n", &g.to_string()])), if wifi { run("system_profiler", &["SPAirPortDataType", "-json"]).as_deref().and_then(wifi_macos) } else { None })
    } else {
        let gw = run("route", &["print", "-4", "0.0.0.0"]).as_deref().and_then(gw_windows);
        (gw, gw.and_then(|g| run("arp", &["-a", &g.to_string()])), if wifi { run("netsh", &["wlan", "show", "interfaces"]).as_deref().and_then(wifi_netsh) } else { None })
    };
    Link { gateway, gateway_mac: gateway.zip(neigh).and_then(|(g, n)| mac_of(&n, g)), wifi }
}

/// Round trip of a TCP connection attempt. With `refused_ok` a refused port counts as an answer (the router needs no
/// open port for its delay to be measured); without it only an open port counts (tikontrol is up).
pub fn latency(addr: SocketAddr, refused_ok: bool) -> Option<Duration> {
    let t = Instant::now();
    match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
        Ok(_) => Some(t.elapsed()),
        Err(e) if refused_ok && e.kind() == std::io::ErrorKind::ConnectionRefused => Some(t.elapsed()),
        Err(_) => None,
    }
}

/// tikontrol's host and port from its URL ("https://192.168.88.2:8443/" → ("192.168.88.2", 8443)), syntax only: no DNS
/// lookup, so checking a URL never sends a query anywhere. Only http(s) URLs.
pub fn url_parts(url: &str) -> Option<(String, u16)> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let port = match scheme { "https" => 443, "http" => 80, _ => return None };
    let host = rest.split(['/', '?', '#']).next()?;
    if host.contains('@') || host.is_empty() {
        return None;
    }
    let (h, p) = match host.rsplit_once(':') {
        Some((h, _)) if !h.ends_with(']') && h.contains(':') => (host, port), // bare IPv6 without a port
        Some((h, p)) => (h, p.parse().ok()?),
        None => (host, port),
    };
    let h = h.trim_matches(|c| c == '[' || c == ']');
    let name = !h.is_empty() && h.len() <= 253 && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    (name || h.parse::<IpAddr>().is_ok()).then(|| (h.to_string(), p))
}

/// The address to measure: an IP as is, a name looked up (only here, in the background worker).
pub fn url_addr(url: &str) -> Option<SocketAddr> {
    let (h, p) = url_parts(url)?;
    if let Ok(ip) = h.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, p));
    }
    (h.as_str(), p).to_socket_addrs().ok()?.next()
}

/// VRRP and HSRP virtual MACs are shared by many unrelated networks, so they can't identify home.
pub fn shared_mac(m: &str) -> bool {
    m.starts_with("00:00:5E:00:01:") || m.starts_with("00:00:5E:00:02:") || m.starts_with("00:00:0C:07:AC:")
}

/// Whether the VPN should go up (Some(true)), down (Some(false)) or be left alone. Away from home it connects,
/// at home it disconnects; a manual choice holds until the network changes.
pub fn auto_vpn(auto: bool, home: Option<bool>, up: bool, manual_since_change: bool) -> Option<bool> {
    match (auto && !manual_since_change, home) {
        (true, Some(false)) if !up => Some(true),
        (true, Some(true)) if up => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateways_are_read_on_every_os() {
        assert_eq!(gw_linux("default via 192.168.88.1 dev wlan0 proto dhcp src 192.168.88.20 metric 600\n"), Some(Ipv4Addr::new(192, 168, 88, 1)));
        assert_eq!(gw_linux("default dev wg0 scope link\n"), None);
        assert_eq!(gw_macos("   route to: default\ndestination: default\n    gateway: 10.0.0.1\n  interface: en0\n"), Some(Ipv4Addr::new(10, 0, 0, 1)));
        let win = "IPv4 Route Table\n===\nActive Routes:\nNetwork Destination        Netmask          Gateway       Interface  Metric\n          0.0.0.0          0.0.0.0     192.168.1.1    192.168.1.20     50\n          0.0.0.0          0.0.0.0     192.168.88.1   192.168.88.20     25\n          0.0.0.0          0.0.0.0         On-link        10.66.0.20      5\n";
        assert_eq!(gw_windows(win), Some(Ipv4Addr::new(192, 168, 88, 1)));
    }

    #[test]
    fn gateway_macs_are_read_and_normalised() {
        let g = Ipv4Addr::new(192, 168, 88, 1);
        assert_eq!(mac_of("192.168.88.1 dev wlan0 lladdr 02:00:00:aa:bb:01 REACHABLE\n", g).as_deref(), Some("02:00:00:AA:BB:01"));
        assert_eq!(mac_of("? (192.168.88.1) at 2:0:0:aa:bb:1 on en0 ifscope [ethernet]\n", g).as_deref(), Some("02:00:00:AA:BB:01"));
        assert_eq!(mac_of("\nInterface: 192.168.88.20 --- 0x5\n  Internet Address      Physical Address      Type\n  192.168.88.1          02-00-00-aa-bb-01     dynamic\n", g).as_deref(), Some("02:00:00:AA:BB:01"));
        assert_eq!(mac_of("192.168.88.10 dev wlan0 lladdr 02:00:00:aa:bb:02 STALE\n", g), None, "another address");
        assert_eq!(mac_of("192.168.88.1 dev wlan0 FAILED\n", g), None);
    }

    #[test]
    fn wifi_details_are_read_on_every_os() {
        let w = wifi_nmcli("no:Neighbour:2412 MHz:40:54 Mbit/s\nyes:Home\\:5G:5180 MHz:78:866 Mbit/s\n").unwrap();
        assert_eq!(w, Wifi { ssid: "Home:5G".into(), signal: "78%".into(), band: "5 GHz".into(), rate: "866 Mbit/s".into() });
        assert_eq!(wifi_nmcli("no:Other:2412 MHz:40:54 Mbit/s\n"), None);
        let netsh = "    Name                   : Wi-Fi\n    State                  : connected\n    SSID                   : Home\n    BSSID                  : 02:00:00:00:00:01\n    Band                   : 5 GHz\n    Receive rate (Mbps)    : 866.7\n    Signal                 : 91%\n";
        assert_eq!(wifi_netsh(netsh).unwrap(), Wifi { ssid: "Home".into(), signal: "91%".into(), band: "5 GHz".into(), rate: "866.7 Mbit/s".into() });
        assert_eq!(wifi_netsh("    State                  : disconnected\n"), None);
        let mac = r#"{"SPAirPortDataType":[{"spairport_airport_interfaces":[{"_name":"en0","spairport_current_network_information":{"_name":"Home","spairport_network_channel":"36 (5GHz, 80MHz)","spairport_network_rate":866,"spairport_signal_noise":"-55 dBm / -92 dBm"}}]}]}"#;
        assert_eq!(wifi_macos(mac).unwrap(), Wifi { ssid: "Home".into(), signal: "-55 dBm".into(), band: "5 GHz".into(), rate: "866 Mbit/s".into() });
        assert_eq!(wifi_macos(r#"{"SPAirPortDataType":[{"spairport_airport_interfaces":[{"_name":"en0"}]}]}"#), None);
    }

    #[test]
    fn shared_virtual_macs_are_not_homes() {
        assert!(shared_mac("00:00:5E:00:01:0A") && shared_mac("00:00:0C:07:AC:01") && !shared_mac("02:00:00:00:00:01"));
    }

    #[test]
    fn urls_are_checked_without_dns() {
        assert_eq!(url_parts("https://tikontrol.lan:8443/"), Some(("tikontrol.lan".into(), 8443)));
        assert_eq!(url_parts("https://bad_host!/"), None);
    }

    #[test]
    fn tikontrol_urls_become_addresses() {
        assert_eq!(url_addr("https://192.168.88.2:8443/#/dashboard"), Some("192.168.88.2:8443".parse().unwrap()));
        assert_eq!(url_addr("https://192.168.88.2"), Some("192.168.88.2:443".parse().unwrap()));
        assert_eq!(url_addr("https://[fd00::2]:8443/"), Some("[fd00::2]:8443".parse().unwrap()));
        for bad in ["ftp://x", "javascript:alert(1)", "https://user@evil:1/", "https://", "https://h:99999/"] {
            assert_eq!(url_addr(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_vpn_follows_where_the_computer_is_unless_the_user_chose() {
        assert_eq!(auto_vpn(true, Some(false), false, false), Some(true), "away: connect");
        assert_eq!(auto_vpn(true, Some(true), true, false), Some(false), "home: disconnect");
        assert_eq!(auto_vpn(true, Some(false), true, false), None);
        assert_eq!(auto_vpn(true, None, false, false), None, "unknown network: leave it");
        assert_eq!(auto_vpn(true, Some(false), false, true), None, "the user turned it off here");
        assert_eq!(auto_vpn(false, Some(false), false, false), None, "auto off");
    }
}
