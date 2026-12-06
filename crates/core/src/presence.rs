//! ARP-närvaro utan att läsa granntabellen.
//!
//! En enhet kan tiga på ICMP och sakna öppna portar men ändå vara i full
//! drift — en accesspunkt som serverar wifi är ett typexempel. Det enda den
//! inte kan vägra är ARP: utan att svara där går den inte att nå alls.
//!
//! Granntabellen är det naturliga stället att läsa det, men macOS lämnar inte
//! ut den till appen. Den här modulen mäter samma sak indirekt:
//!
//!   1. En *ansluten* UDP-socket per adress. Första `send()` triggar ARP.
//!   2. Misslyckas uppslagningen rapporterar kärnan `EHOSTDOWN` eller
//!      `EHOSTUNREACH` på en senare `send()` — men först efter sina omförsök.
//!   3. Uteblivet fel när budgeten är slut betyder att adressen gick att lösa,
//!      alltså att enheten finns på segmentet.
//!
//! Uppmätt på macOS: tomma adresser rapporteras efter 3,5–4,9 sekunder.
//! Budgeten är satt med marginal över det. Inget av detta kräver root.
//!
//! `ECONNREFUSED` är ett bonussvar: det betyder ICMP port unreachable, vilket
//! bara en levande värd skickar.

use std::collections::HashSet;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use anyhow::Result;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

/// Tiden kärnan behöver för att ge upp på en adress som inte finns.
pub const DEFAULT_BUDGET: Duration = Duration::from_millis(6500);
const POKE_INTERVAL: Duration = Duration::from_millis(600);

/// Sant när felet betyder "adressen går inte att nå på segmentet".
fn means_absent(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EHOSTDOWN) | Some(libc::EHOSTUNREACH) | Some(libc::ENETUNREACH)
    )
}

/// Sant när felet i själva verket bevisar att värden lever.
fn means_present(err: &io::Error) -> bool {
    err.raw_os_error() == Some(libc::ECONNREFUSED)
}

/// Vilka adresser som besvarar ARP, alltså faktiskt finns på segmentet.
pub fn arp_present(
    if_index: u32,
    targets: &[Ipv4Addr],
    budget: Duration,
) -> Result<HashSet<Ipv4Addr>> {
    let mut pending: Vec<(Ipv4Addr, Socket)> = Vec::with_capacity(targets.len());

    for ip in targets {
        let Ok(sock) = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) else {
            continue;
        };
        // Bindningen är frivillig: utan den väljer systemet ben åt oss, och
        // mätningen är fortfarande giltig.
        let _ = crate::bound::bind_to_interface(&sock, if_index);
        sock.set_nonblocking(true).ok();

        let addr: SockAddr = SocketAddr::from(SocketAddrV4::new(*ip, 9)).into();
        if sock.connect(&addr).is_err() {
            continue;
        }
        let _ = sock.send(b"\0"); // triggar ARP-uppslagningen
        pending.push((*ip, sock));
    }

    let mut present: HashSet<Ipv4Addr> = HashSet::new();
    let deadline = Instant::now() + budget;

    while Instant::now() < deadline && !pending.is_empty() {
        std::thread::sleep(POKE_INTERVAL);

        pending.retain(|(ip, sock)| match sock.send(b"\0") {
            Ok(_) => true,
            Err(e) if means_present(&e) => {
                present.insert(*ip);
                false
            }
            // Avsändarbufferten full är inget besked om värden
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => true,
            Err(e) if means_absent(&e) => false,
            Err(_) => true,
        });
    }

    // Det som aldrig rapporterades som onåbart gick att lösa.
    present.extend(pending.into_iter().map(|(ip, _)| ip));
    Ok(present)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unreachable_errors_mean_the_address_is_empty() {
        for code in [libc::EHOSTDOWN, libc::EHOSTUNREACH, libc::ENETUNREACH] {
            assert!(means_absent(&io::Error::from_raw_os_error(code)));
        }
    }

    #[test]
    fn a_refusal_proves_the_host_is_alive() {
        let refused = io::Error::from_raw_os_error(libc::ECONNREFUSED);
        assert!(means_present(&refused));
        assert!(!means_absent(&refused), "nekat är inte frånvarande");
    }

    #[test]
    fn a_full_send_buffer_is_not_a_verdict() {
        let again = io::Error::from_raw_os_error(libc::EAGAIN);
        assert!(!means_absent(&again));
        assert!(!means_present(&again));
    }

    #[test]
    fn budget_covers_the_measured_worst_case() {
        // Tomma adresser rapporterades efter 4,9 s i mätningen
        assert!(DEFAULT_BUDGET > Duration::from_millis(4900));
    }
}
