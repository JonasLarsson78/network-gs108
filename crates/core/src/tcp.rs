//! TCP-sondering som komplement till ICMP.
//!
//! Avgörande detalj: ett `RST` (connection refused) bevisar att enheten lever
//! lika starkt som ett lyckat `SYN-ACK`. Enheter som tystar ICMP svarar nästan
//! alltid med RST på en stängd port, så det här fångar upp det ICMP missar.
//! Timeout betyder *inte* död — bara att vi inte fick veta.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use anyhow::Result;
use serde::Serialize;
use socket2::SockAddr;

/// Portar valda för att träffa vanlig hemmaelektronik: ssh, webb, SMB,
/// Synology/UPnP, AirPlay, alternativ webb.
pub const DEFAULT_PORTS: &[u16] = &[80, 443, 22, 445, 5000, 7000, 8080];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum TcpResult {
    /// Porten svarade — enheten lever
    Open(u16),
    /// Porten nekade — enheten lever
    Refused(u16),
    /// Inget svar på någon port — vet inget
    Silent,
}

impl TcpResult {
    pub fn proves_alive(&self) -> bool {
        !matches!(self, TcpResult::Silent)
    }

    pub fn port(&self) -> Option<u16> {
        match self {
            TcpResult::Open(p) | TcpResult::Refused(p) => Some(*p),
            TcpResult::Silent => None,
        }
    }
}

pub fn probe(
    if_index: u32,
    target: Ipv4Addr,
    ports: &[u16],
    per_port: Duration,
) -> Result<TcpResult> {
    for port in ports {
        let sock = crate::bound::tcp(if_index)?;
        let addr: SockAddr = SocketAddr::from(SocketAddrV4::new(target, *port)).into();

        match sock.connect_timeout(&addr, per_port) {
            Ok(()) => return Ok(TcpResult::Open(*port)),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                return Ok(TcpResult::Refused(*port))
            }
            // TimedOut, HostUnreachable, NetworkUnreachable: ingen slutsats
            Err(_) => continue,
        }
    }
    Ok(TcpResult::Silent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refused_counts_as_alive() {
        assert!(TcpResult::Refused(80).proves_alive());
        assert!(TcpResult::Open(443).proves_alive());
        assert!(!TcpResult::Silent.proves_alive());
    }
}
