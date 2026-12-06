//! ICMP echo över en gränssnittsbunden socket.
//!
//! `SOCK_DGRAM` + `IPPROTO_ICMP` fungerar utan root på macOS, så appen behöver
//! aldrig förhöjda rättigheter.
//!
//! Två saker varierar mellan kärnor och hanteras därför defensivt:
//!   * ID-fältet kan skrivas om av kärnan. Svar matchas på en magisk sekvens
//!     plus måladressen i nyttolasten, aldrig på ID.
//!   * Mottagna paket kan levereras med eller utan IP-huvud. Huvudet upptäcks
//!     på versionsnibbeln och hoppas över när det finns.

use std::collections::HashMap;
use std::mem::MaybeUninit;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use anyhow::Result;
use socket2::{SockAddr, Socket};

const MAGIC: &[u8; 8] = b"GS108LOG";
const ECHO_REQUEST: u8 = 8;
const ECHO_REPLY: u8 = 0;
/// 8 byte ICMP-huvud + magi + 4 byte måladress
const PACKET_LEN: usize = 8 + 8 + 4;

pub struct Pinger {
    sock: Socket,
    id: u16,
}

impl Pinger {
    pub fn on_interface(if_index: u32) -> Result<Self> {
        let sock = crate::bound::icmp(if_index)?;
        sock.set_read_timeout(Some(Duration::from_millis(100)))?;
        Ok(Self {
            sock,
            id: (std::process::id() & 0xffff) as u16,
        })
    }

    /// Skickar echo till alla mål och samlar svar tills tiden är ute.
    /// Returnerar rundtid per adress som svarade.
    pub fn sweep(
        &self,
        targets: &[Ipv4Addr],
        wait: Duration,
    ) -> Result<HashMap<Ipv4Addr, Duration>> {
        let mut sent_at: HashMap<Ipv4Addr, Instant> = HashMap::new();

        for (seq, ip) in targets.iter().enumerate() {
            let packet = self.echo_request(*ip, seq as u16);
            let addr: SockAddr = SocketAddr::from(SocketAddrV4::new(*ip, 0)).into();
            // Under isolering är ENETUNREACH/EHOSTUNREACH förväntat.
            if self.sock.send_to(&packet, &addr).is_ok() {
                sent_at.insert(*ip, Instant::now());
            }
        }

        let mut replies = HashMap::new();
        let deadline = Instant::now() + wait;
        let mut buf = [MaybeUninit::<u8>::uninit(); 1600];

        while Instant::now() < deadline {
            let n = match self.sock.recv(&mut buf) {
                Ok(n) => n,
                // Timeout på läsningen är normalt; fortsätt tills deadline.
                Err(_) => continue,
            };
            let data = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, n) };

            if let Some(target) = parse_echo_reply(data) {
                if let Some(start) = sent_at.get(&target) {
                    replies.entry(target).or_insert_with(|| start.elapsed());
                }
            }
        }

        Ok(replies)
    }

    /// Enskild adress, för den löpande övervakningen av gruppen.
    pub fn ping(&self, target: Ipv4Addr, wait: Duration) -> Result<Option<Duration>> {
        Ok(self.sweep(&[target], wait)?.remove(&target))
    }

    fn echo_request(&self, target: Ipv4Addr, seq: u16) -> [u8; PACKET_LEN] {
        let mut p = [0u8; PACKET_LEN];
        p[0] = ECHO_REQUEST;
        p[1] = 0;
        // 2..4 = checksumma, fylls sist
        p[4..6].copy_from_slice(&self.id.to_be_bytes());
        p[6..8].copy_from_slice(&seq.to_be_bytes());
        p[8..16].copy_from_slice(MAGIC);
        p[16..20].copy_from_slice(&target.octets());
        let sum = checksum(&p);
        p[2..4].copy_from_slice(&sum.to_be_bytes());
        p
    }
}

/// Plockar ut måladressen ur ett echo-svar, om paketet är ett av våra.
fn parse_echo_reply(data: &[u8]) -> Option<Ipv4Addr> {
    let icmp = strip_ip_header(data)?;
    if *icmp.first()? != ECHO_REPLY {
        return None;
    }
    let payload = icmp.get(8..)?;
    if !payload.starts_with(MAGIC) {
        return None;
    }
    let octets: [u8; 4] = payload.get(8..12)?.try_into().ok()?;
    Some(Ipv4Addr::from(octets))
}

/// Levereras paketet med IP-huvud börjar det på versionsnibbel 4.
fn strip_ip_header(data: &[u8]) -> Option<&[u8]> {
    let first = *data.first()?;
    if first >> 4 == 4 {
        let ihl = ((first & 0x0f) as usize) * 4;
        if ihl < 20 {
            return None;
        }
        data.get(ihl..)
    } else {
        Some(data)
    }
}

/// Internetchecksumma enligt RFC 1071.
fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < bytes.len() {
        sum += u32::from(u16::from_be_bytes([bytes[i], bytes[i + 1]]));
        i += 2;
    }
    if i < bytes.len() {
        sum += u32::from(bytes[i]) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_of_known_packet() {
        // Ett paket med korrekt checksumma summerar till noll vid kontroll.
        let mut p = [0u8; PACKET_LEN];
        p[0] = ECHO_REQUEST;
        p[8..16].copy_from_slice(MAGIC);
        let sum = checksum(&p);
        p[2..4].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(checksum(&p), 0);
    }

    #[test]
    fn reads_reply_with_ip_header() {
        let mut packet = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        packet.extend_from_slice(&[ECHO_REPLY, 0, 0, 0, 0, 0, 0, 0]);
        packet.extend_from_slice(MAGIC);
        packet.extend_from_slice(&[192, 168, 1, 97]);
        assert_eq!(
            parse_echo_reply(&packet).unwrap(),
            Ipv4Addr::new(192, 168, 1, 97)
        );
    }

    #[test]
    fn reads_reply_without_ip_header() {
        let mut packet = vec![ECHO_REPLY, 0, 0, 0, 0, 0, 0, 0];
        packet.extend_from_slice(MAGIC);
        packet.extend_from_slice(&[192, 168, 1, 212]);
        assert_eq!(
            parse_echo_reply(&packet).unwrap(),
            Ipv4Addr::new(192, 168, 1, 212)
        );
    }

    #[test]
    fn ignores_foreign_traffic() {
        // Någon annans ping, utan vår magi
        let mut packet = vec![ECHO_REPLY, 0, 0, 0, 0, 0, 0, 0];
        packet.extend_from_slice(b"notours!");
        packet.extend_from_slice(&[192, 168, 1, 1]);
        assert!(parse_echo_reply(&packet).is_none());

        // Echo request, inte reply
        let mut req = vec![ECHO_REQUEST, 0, 0, 0, 0, 0, 0, 0];
        req.extend_from_slice(MAGIC);
        req.extend_from_slice(&[192, 168, 1, 1]);
        assert!(parse_echo_reply(&req).is_none());
    }
}
