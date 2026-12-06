//! Gränssnittsbundna sockets — grundbulten i hela appen.
//!
//! MacBooken har två ben på samma subnät (Wi-Fi `en0` och dockan `en8`), och
//! dockan är primärt gränssnitt. `bind()` till en källadress räcker INTE: macOS
//! route-scoping kan ändå välja det primära benet. Utgående trafik måste därför
//! styras med `IP_BOUND_IF`, samma mekanism som `ifscope`-posterna i
//! routingtabellen bygger på.
//!
//! Utan det här är partitionstestet icke-deterministiskt och appen saknar grund.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

/// Tvingar utgående trafik ut genom ett bestämt gränssnitt.
/// Mekanismen skiljer sig mellan systemen och ligger i `platform`:
/// `IP_BOUND_IF` på macOS, `SO_BINDTODEVICE` på Linux.
pub fn bind_to_interface(sock: &Socket, if_index: u32) -> Result<()> {
    crate::platform::bind_to_interface(sock, if_index)
}

/// Binder om det går, annars inte.
///
/// Bindningen är avgörande bara för partitionstestet, som skannar två ben
/// samtidigt. Ett vanligt svep från ett ben fungerar utan. På Linux kräver
/// `SO_BINDTODEVICE` dessutom CAP_NET_RAW, och då ska appen inte vägra göra
/// det den faktiskt kan — `diagnostics` mäter om bindningen fungerar, och
/// partitionstestet vägrar starta när den inte gör det.
fn bind_if_possible(sock: &Socket, if_index: u32) -> bool {
    bind_to_interface(sock, if_index).is_ok()
}

pub fn udp(if_index: u32) -> Result<Socket> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    bind_if_possible(&s, if_index);
    s.set_broadcast(true).ok();
    Ok(s)
}

/// ICMP via `SOCK_DGRAM` kräver inte root på macOS.
pub fn icmp(if_index: u32) -> Result<Socket> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4))
        .context("kunde inte öppna ICMP-socket (SOCK_DGRAM)")?;
    bind_if_possible(&s, if_index);
    Ok(s)
}

pub fn tcp(if_index: u32) -> Result<Socket> {
    let s = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    bind_if_possible(&s, if_index);
    Ok(s)
}

/// Bevisar att bindningen fungerar, utan att röra en kabel.
///
/// En UDP-socket `connect`:as mot målet och `getsockname()` avslöjar vilken
/// källadress kärnan valde — alltså vilket gränssnitt rutten gick ut genom.
/// Stämmer den med gränssnittets egen IP har `IP_BOUND_IF` haft effekt.
pub fn source_address_via(if_index: u32, target: Ipv4Addr) -> Result<Ipv4Addr> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    // Här måste bindningen lyckas: mätningen finns just för att avgöra om den
    // har effekt, och en tyst miss skulle se ut som ett godkänt resultat.
    bind_to_interface(&s, if_index)?;
    connected_source(&s, target)
}

/// Samma mätning utan bindning: visar vilket ben macOS väljer av sig själv.
/// Negativ kontroll till `source_address_via`.
pub fn source_address_unbound(target: Ipv4Addr) -> Result<Ipv4Addr> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    connected_source(&s, target)
}

fn connected_source(sock: &Socket, target: Ipv4Addr) -> Result<Ipv4Addr> {
    let addr: SockAddr = SocketAddr::from(SocketAddrV4::new(target, 9)).into();
    sock.connect(&addr)
        .with_context(|| format!("connect mot {target} misslyckades"))?;
    let local = sock
        .local_addr()?
        .as_socket_ipv4()
        .ok_or_else(|| anyhow!("fick ingen IPv4-källadress tillbaka"))?;
    Ok(*local.ip())
}

/// Skickar ett tomt datagram till varje adress för att tvinga ARP-resolution.
/// Svaret är ointressant — poängen är att kärnan måste lösa L2-adressen,
/// vilket fyller ARP-cachen så att MAC-adresser kan läsas ut efteråt.
pub fn prime_arp(if_index: u32, targets: &[Ipv4Addr]) -> Result<usize> {
    let sock = udp(if_index)?;
    sock.set_write_timeout(Some(Duration::from_millis(50))).ok();
    let payload = [0u8; 1];
    let mut sent = 0;

    for ip in targets {
        let addr: SockAddr = SocketAddr::from(SocketAddrV4::new(*ip, 9)).into();
        // ENETUNREACH/EHOSTDOWN är normalt och förväntat under isolering.
        if sock.send_to(&payload, &addr).is_ok() {
            sent += 1;
        }
    }

    Ok(sent)
}
