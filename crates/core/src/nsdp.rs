//! NSDP — Netgear Switch Discovery Protocol.
//!
//! Netgears "Plus"- och Smart-switchar (GS108E, GS108PE, GS308EP …) svarar på
//! en broadcast även när de saknar IP-adress. En helt ohanterad GS108 gör det
//! inte. Testet kostar några millisekunder och är värt att göra först: svarar
//! switchen behövs varken kabeldragning eller partitionstest.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use anyhow::Result;
use serde::Serialize;
use socket2::SockAddr;

/// Värden skickar till 63322 och lyssnar på 63321. Nyare modeller använder
/// 63324/63323, så båda paren prövas.
const PORT_PAIRS: [(u16, u16); 2] = [(63322, 63321), (63324, 63323)];
const SIGNATURE: &[u8; 4] = b"NSDP";
const OP_READ_REQUEST: u8 = 1;
const OP_READ_RESPONSE: u8 = 2;
const HEADER_LEN: usize = 32;

/// De fält som är värda att fråga efter.
const TLV_MODEL: u16 = 0x0001;
const TLV_NAME: u16 = 0x0003;
const TLV_MAC: u16 = 0x0004;
const TLV_IP: u16 = 0x0006;
const TLV_FIRMWARE: u16 = 0x000d;
const TLV_PORT_STATUS: u16 = 0x0c00;
const TLV_END: u16 = 0xffff;

#[derive(Debug, Clone, Default, Serialize)]
pub struct Switch {
    pub model: Option<String>,
    pub name: Option<String>,
    pub mac: Option<String>,
    pub ip: Option<Ipv4Addr>,
    pub firmware: Option<String>,
    pub from: Option<Ipv4Addr>,
}

/// Lyssnar efter Netgear-switchar på ett gränssnitt.
///
/// Tom lista betyder "ingen svarade" — vilket är exakt vad en äkta,
/// ohanterad GS108 gör.
pub fn discover(if_index: u32, wait: Duration) -> Result<Vec<Switch>> {
    let mut found: Vec<Switch> = Vec::new();

    for (send_port, listen_port) in PORT_PAIRS {
        let sock = crate::bound::udp(if_index)?;
        sock.set_reuse_address(true).ok();
        sock.set_read_timeout(Some(Duration::from_millis(100)))?;

        let bind: SockAddr =
            SocketAddr::from(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, listen_port)).into();
        if sock.bind(&bind).is_err() {
            continue; // porten upptagen av något annat; prova nästa par
        }

        let request = read_request();
        let target: SockAddr =
            SocketAddr::from(SocketAddrV4::new(Ipv4Addr::BROADCAST, send_port)).into();
        if sock.send_to(&request, &target).is_err() {
            continue;
        }

        let deadline = Instant::now() + wait;
        let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); 1500];

        while Instant::now() < deadline {
            let Ok((n, from)) = sock.recv_from(&mut buf) else {
                continue;
            };
            let data = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, n) };

            if let Some(mut s) = parse_response(data) {
                s.from = from.as_socket_ipv4().map(|a| *a.ip());
                if !found.iter().any(|existing| existing.mac == s.mac) {
                    found.push(s);
                }
            }
        }
    }

    Ok(found)
}

fn read_request() -> Vec<u8> {
    let mut p = vec![0u8; HEADER_LEN];
    p[0] = 1; // version
    p[1] = OP_READ_REQUEST;
    // Egen MAC skulle stå på 8..14. Den är redigerad av macOS, och switchen
    // svarar ändå till broadcast, så fältet lämnas tomt.
    p[22..24].copy_from_slice(&1u16.to_be_bytes()); // sekvensnummer
    p[24..28].copy_from_slice(SIGNATURE);

    for tlv in [
        TLV_MODEL,
        TLV_NAME,
        TLV_MAC,
        TLV_IP,
        TLV_FIRMWARE,
        TLV_PORT_STATUS,
    ] {
        p.extend_from_slice(&tlv.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes()); // tom längd = "berätta"
    }
    p.extend_from_slice(&TLV_END.to_be_bytes());
    p.extend_from_slice(&0u16.to_be_bytes());
    p
}

fn parse_response(data: &[u8]) -> Option<Switch> {
    if data.len() < HEADER_LEN || &data[24..28] != SIGNATURE || data[1] != OP_READ_RESPONSE {
        return None;
    }

    let mut s = Switch::default();
    let mut i = HEADER_LEN;

    while i + 4 <= data.len() {
        let tag = u16::from_be_bytes([data[i], data[i + 1]]);
        let len = u16::from_be_bytes([data[i + 2], data[i + 3]]) as usize;
        i += 4;
        if tag == TLV_END || i + len > data.len() {
            break;
        }
        let value = &data[i..i + len];
        i += len;

        match tag {
            TLV_MODEL => s.model = text(value),
            TLV_NAME => s.name = text(value),
            TLV_MAC if len == 6 => {
                s.mac = Some(
                    value
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<Vec<_>>()
                        .join(":"),
                )
            }
            TLV_IP if len == 4 => {
                s.ip = Some(Ipv4Addr::new(value[0], value[1], value[2], value[3]))
            }
            TLV_FIRMWARE => s.firmware = text(value),
            _ => {}
        }
    }

    Some(s)
}

fn text(value: &[u8]) -> Option<String> {
    let s = String::from_utf8_lossy(value)
        .trim_end_matches('\0')
        .trim()
        .to_string();
    (!s.is_empty()).then_some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response_with(tlvs: &[(u16, &[u8])]) -> Vec<u8> {
        let mut p = vec![0u8; HEADER_LEN];
        p[0] = 1;
        p[1] = OP_READ_RESPONSE;
        p[24..28].copy_from_slice(SIGNATURE);
        for (tag, value) in tlvs {
            p.extend_from_slice(&tag.to_be_bytes());
            p.extend_from_slice(&(value.len() as u16).to_be_bytes());
            p.extend_from_slice(value);
        }
        p.extend_from_slice(&TLV_END.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p
    }

    #[test]
    fn reads_a_plus_switch_response() {
        let packet = response_with(&[
            (TLV_MODEL, b"GS108Ev3"),
            (TLV_NAME, b"vardagsrum"),
            (TLV_MAC, &[0x4c, 0x56, 0xdf, 0x00, 0x00, 0x01]),
            (TLV_IP, &[192, 168, 1, 5]),
            (TLV_FIRMWARE, b"V2.06.24"),
        ]);
        let s = parse_response(&packet).unwrap();
        assert_eq!(s.model.as_deref(), Some("GS108Ev3"));
        assert_eq!(s.name.as_deref(), Some("vardagsrum"));
        assert_eq!(s.mac.as_deref(), Some("4c:56:df:00:00:01"));
        assert_eq!(s.ip.unwrap().to_string(), "192.168.1.5");
    }

    #[test]
    fn ignores_foreign_packets() {
        assert!(parse_response(b"inte nsdp").is_none());

        // Rätt längd men fel signatur
        let mut p = vec![0u8; HEADER_LEN];
        p[1] = OP_READ_RESPONSE;
        p[24..28].copy_from_slice(b"XXXX");
        assert!(parse_response(&p).is_none());

        // Vår egen förfrågan ska inte tolkas som ett svar
        assert!(parse_response(&read_request()).is_none());
    }

    #[test]
    fn request_is_well_formed() {
        let r = read_request();
        assert_eq!(r[0], 1);
        assert_eq!(r[1], OP_READ_REQUEST);
        assert_eq!(&r[24..28], SIGNATURE);
        assert!(r.len() > HEADER_LEN, "förfrågan måste bära TLV-fält");
    }
}
