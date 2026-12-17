//! Nearby MikroTik devices from their neighbour discovery broadcasts (MNDP, UDP 5678). Everything in a packet is
//! untrusted: any device on the LAN can send one, so text is cleaned and capped before it is shown.

use std::net::{Ipv4Addr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const PORT: u16 = 5678;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Neighbour {
    pub mac: String,
    pub identity: String,
    pub board: String,
    pub version: String,
    pub address: Option<Ipv4Addr>,
}

/// Shown text: printable characters only, at most 64.
fn text(v: &[u8]) -> String {
    String::from_utf8_lossy(v).chars().filter(|c| !c.is_control() && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')).take(64).collect()
}

/// One packet: a 4-byte header, then type-length-value fields (16-bit big-endian type and length).
pub fn parse(p: &[u8]) -> Option<Neighbour> {
    let mut n = Neighbour::default();
    let mut i = 4;
    while i + 4 <= p.len() {
        let (t, l) = (u16::from_be_bytes([p[i], p[i + 1]]), u16::from_be_bytes([p[i + 2], p[i + 3]]) as usize);
        let v = p.get(i + 4..i + 4 + l)?;
        match t {
            1 if l == 6 => n.mac = v.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":"),
            5 => n.identity = text(v),
            7 => n.version = text(v),
            12 => n.board = text(v),
            17 if l == 4 => n.address = Some(Ipv4Addr::new(v[0], v[1], v[2], v[3])),
            _ => {}
        }
        i += 4 + l;
    }
    (!n.mac.is_empty()).then_some(n)
}

/// What the listener has heard, newest first, forgetting devices silent for 3 minutes. At most 64 kept.
#[derive(Default)]
pub struct Seen(Vec<(Neighbour, Instant)>);

impl Seen {
    pub fn add(&mut self, n: Neighbour, now: Instant) {
        self.0.retain(|(o, at)| o.mac != n.mac && now.duration_since(*at) < Duration::from_secs(180));
        self.0.insert(0, (n, now));
        self.0.truncate(64);
    }
    pub fn list(&self) -> Vec<Neighbour> {
        self.0.iter().map(|(n, _)| n.clone()).collect()
    }
}

/// Listens on UDP 5678 and asks once a minute (an empty discovery packet to the broadcast address, which MikroTik
/// devices answer). Fails quietly when the port is taken, for example by WinBox.
pub fn listen(seen: Arc<Mutex<Seen>>) -> Result<(), String> {
    let s = UdpSocket::bind(("0.0.0.0", PORT)).map_err(|e| format!("can't listen for nearby routers: {e}"))?;
    s.set_broadcast(true).ok();
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    std::thread::spawn(move || {
        let mut asked = Instant::now() - Duration::from_secs(3600);
        let mut buf = [0u8; 1500];
        loop {
            if asked.elapsed() > Duration::from_secs(60) {
                let _ = s.send_to(&[0, 0, 0, 0], (Ipv4Addr::BROADCAST, PORT));
                asked = Instant::now();
            }
            if let Ok((len, _)) = s.recv_from(&mut buf) {
                if let Some(n) = parse(&buf[..len]) {
                    if let Ok(mut s) = seen.lock() {
                        s.add(n, Instant::now());
                    }
                }
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(t: u16, v: &[u8]) -> Vec<u8> {
        [&t.to_be_bytes()[..], &(v.len() as u16).to_be_bytes(), v].concat()
    }

    #[test]
    fn a_router_announcement_is_read() {
        let p = [vec![0, 0, 0, 1], tlv(1, &[0x02, 0, 0, 0, 0, 0x01]), tlv(5, b"Router"), tlv(7, b"7.20 (stable)"), tlv(12, b"RB-test"), tlv(17, &[192, 168, 88, 1]), tlv(99, b"ignored")].concat();
        let n = parse(&p).unwrap();
        assert_eq!(n, Neighbour { mac: "02:00:00:00:00:01".into(), identity: "Router".into(), board: "RB-test".into(), version: "7.20 (stable)".into(), address: Some(Ipv4Addr::new(192, 168, 88, 1)) });
    }

    #[test]
    fn hostile_packets_are_cleaned_or_dropped() {
        let p = [vec![0; 4], tlv(1, &[2, 0, 0, 0, 0, 2]), tlv(5, "a\u{1b}[31mb\u{202e}c\n".as_bytes())].concat();
        assert_eq!(parse(&p).unwrap().identity, "a[31mbc");
        let long = [vec![0; 4], tlv(1, &[2, 0, 0, 0, 0, 2]), tlv(5, &[b'x'; 500])].concat();
        assert_eq!(parse(&long).unwrap().identity.len(), 64);
        assert!(parse(&[vec![0; 4], tlv(5, b"no mac")].concat()).is_none());
        let mut cut = [vec![0; 4], tlv(1, &[2, 0, 0, 0, 0, 2]), tlv(5, b"Router")].concat();
        cut.truncate(cut.len() - 2);
        assert!(parse(&cut).is_none(), "a field longer than the packet");
        assert!(parse(&[]).is_none());
    }

    #[test]
    fn the_list_keeps_one_row_per_device_and_forgets_silent_ones() {
        let (mut s, t) = (Seen::default(), Instant::now());
        let n = |m: &str| Neighbour { mac: m.into(), ..Default::default() };
        s.add(n("A"), t);
        s.add(n("B"), t + Duration::from_secs(10));
        s.add(n("A"), t + Duration::from_secs(20));
        assert_eq!(s.list().iter().map(|n| n.mac.as_str()).collect::<Vec<_>>(), ["A", "B"]);
        s.add(n("C"), t + Duration::from_secs(400));
        assert_eq!(s.list().len(), 1);
    }
}
