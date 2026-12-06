//! Linux-implementationen.
//!
//! Till skillnad från macOS läser Linux ut nätverkstillståndet ur `/proc` och
//! `/sys` utan att dölja något. Det betyder två saker för appen:
//!
//!   * MAC-adresser är läsbara. Enheter kan identifieras på MAC i stället för
//!     IP, så en DHCP-förnyelse inte längre får en enhet att se ut som ny.
//!   * Inga processer behöver startas för att läsa ARP eller routingtabell.
//!
//! Priset är `SO_BINDTODEVICE`, som kräver `CAP_NET_RAW`. Det behövs bara för
//! partitionstestet, som skannar två ben samtidigt.

use std::ffi::CStr;
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::path::PathBuf;

use anyhow::{anyhow, Context, Result};
use socket2::Socket;

use crate::arp::ArpEntry;
use crate::interfaces::Interface;

pub fn data_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("gs108-logger");
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".local/share/gs108-logger")
}

/// Alla gränssnitt: namnen ur `/sys/class/net`, adresserna ur `getifaddrs`.
pub fn list_interfaces() -> Result<Vec<Interface>> {
    let addrs = ipv4_addresses()?;
    let mut out = Vec::new();

    let entries = std::fs::read_dir("/sys/class/net").context("kunde inte läsa /sys/class/net")?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let base = entry.path();

        let mac = std::fs::read_to_string(base.join("address"))
            .ok()
            .and_then(|raw| crate::normalize_mac(raw.trim()));
        let operstate = std::fs::read_to_string(base.join("operstate")).unwrap_or_default();
        let running = operstate.trim() == "up" || name == "lo";
        let (ipv4, netmask) = addrs.get(&name).copied().unzip();

        out.push(Interface {
            name: name.clone(),
            index: crate::interfaces::index_of(&name).unwrap_or(0),
            mac,
            // Linux redigerar inte hårdvaruadresser
            mac_redacted: false,
            ipv4,
            netmask,
            running,
        });
    }

    out.sort_by(|a, b| a.index.cmp(&b.index));
    Ok(out)
}

/// IPv4-adress och nätmask per gränssnittsnamn.
fn ipv4_addresses() -> Result<std::collections::HashMap<String, (Ipv4Addr, Ipv4Addr)>> {
    let mut map = std::collections::HashMap::new();
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();

    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(std::io::Error::last_os_error()).context("getifaddrs misslyckades");
    }

    let mut cursor = list;
    while !cursor.is_null() {
        let ifa = unsafe { &*cursor };
        cursor = ifa.ifa_next;

        if ifa.ifa_addr.is_null() || ifa.ifa_netmask.is_null() {
            continue;
        }
        if unsafe { (*ifa.ifa_addr).sa_family } != libc::AF_INET as libc::sa_family_t {
            continue;
        }

        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
            .to_string_lossy()
            .to_string();
        // Första adressen per gränssnitt vinner, som på macOS-sidan.
        map.entry(name).or_insert_with(|| {
            (
                sockaddr_to_ipv4(ifa.ifa_addr),
                sockaddr_to_ipv4(ifa.ifa_netmask),
            )
        });
    }

    unsafe { libc::freeifaddrs(list) };
    Ok(map)
}

fn sockaddr_to_ipv4(addr: *const libc::sockaddr) -> Ipv4Addr {
    let sin = addr as *const libc::sockaddr_in;
    Ipv4Addr::from(u32::from_be(unsafe { (*sin).sin_addr.s_addr }))
}

/// Granntabellen ur `/proc/net/arp` — ingen process behöver startas.
pub fn neighbours() -> Result<Vec<ArpEntry>> {
    let text = std::fs::read_to_string("/proc/net/arp").context("kunde inte läsa /proc/net/arp")?;
    Ok(parse_proc_net_arp(&text))
}

pub fn parse_proc_net_arp(text: &str) -> Vec<ArpEntry> {
    let mut out = Vec::new();

    // IP address  HW type  Flags  HW address         Mask  Device
    // 192.168.1.1 0x1      0x2    4c:c4:49:00:00:03  *     enp3s0
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 6 {
            continue;
        }
        let Ok(ip) = f[0].parse::<Ipv4Addr>() else {
            continue;
        };

        // Flagga 0x0 betyder ofullständig post: adressen är inte löst.
        let complete = f[2] != "0x0";
        out.push(ArpEntry {
            ip,
            mac: complete.then(|| crate::normalize_mac(f[3])).flatten(),
            iface: f[5].to_string(),
            // Linux markerar permanenta poster med flaggan 0x4
            permanent: u32::from_str_radix(f[2].trim_start_matches("0x"), 16)
                .map(|flags| flags & 0x4 != 0)
                .unwrap_or(false),
        });
    }

    out
}

/// Linux behöver ingen import — `/proc/net/arp` är läsbar för alla.
pub fn imported_macs() -> crate::arp::Imported {
    crate::arp::Imported::default()
}

pub fn default_gateway() -> Result<Ipv4Addr> {
    let text =
        std::fs::read_to_string("/proc/net/route").context("kunde inte läsa /proc/net/route")?;
    parse_proc_net_route(&text).ok_or_else(|| anyhow!("hittade ingen default-gateway"))
}

pub fn parse_proc_net_route(text: &str) -> Option<Ipv4Addr> {
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 3 || f[1] != "00000000" {
            continue;
        }
        // Adressen står som hexadecimal i little endian
        if let Ok(raw) = u32::from_str_radix(f[2], 16) {
            if raw != 0 {
                return Some(Ipv4Addr::from(raw.swap_bytes()));
            }
        }
    }
    None
}

/// Tvingar utgående trafik ut genom ett bestämt gränssnitt.
///
/// `SO_BINDTODEVICE` kräver `CAP_NET_RAW`. Felet formuleras så att det går att
/// åtgärda utan att leta: det är den vanligaste orsaken till att
/// partitionstestet inte går att köra på Linux.
pub fn bind_to_interface(sock: &Socket, if_index: u32) -> Result<()> {
    let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
    if unsafe { libc::if_indextoname(if_index, buf.as_mut_ptr()) }.is_null() {
        return Err(anyhow!("okänt gränssnittsindex {if_index}"));
    }
    let name = unsafe { CStr::from_ptr(buf.as_ptr()) };
    let bytes = name.to_bytes();

    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            bytes.as_ptr() as *const libc::c_void,
            bytes.len() as libc::socklen_t,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(anyhow!(
            "SO_BINDTODEVICE misslyckades för {}: {err}. Det kräver CAP_NET_RAW — \
             kör som root, eller ge binären rättigheten med \
             `sudo setcap cap_net_raw+ep <binär>`",
            name.to_string_lossy()
        ));
    }
    Ok(())
}

/// Vad som behöver åtgärdas när nätverksinsynen är begränsad.
pub fn permission_hint() -> &'static str {
    "Kör som root eller ge binären CAP_NET_RAW med `sudo setcap cap_net_raw+ep <binär>`. \
     Fungerar inte ICMP utan root behöver `net.ipv4.ping_group_range` omfatta din \
     grupp: `sudo sysctl -w net.ipv4.ping_group_range=\"0 2147483647\"`."
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARP: &str = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         4c:c4:49:00:00:03     *        enp3s0
192.168.1.97     0x1         0x2         98:17:3c:0:0:2      *        enp3s0
192.168.1.5      0x1         0x0         00:00:00:00:00:00     *        enp3s0
";

    #[test]
    fn reads_the_neighbour_table() {
        let entries = parse_proc_net_arp(ARP);
        assert_eq!(entries.len(), 3);
        let gw = &entries[0];
        assert_eq!(gw.mac.as_deref(), Some("4c:c4:49:00:00:03"));
        assert_eq!(gw.iface, "enp3s0");
    }

    #[test]
    fn normalises_short_octets_like_macos_does() {
        let entries = parse_proc_net_arp(ARP);
        assert_eq!(entries[1].mac.as_deref(), Some("98:17:3c:00:00:02"));
    }

    #[test]
    fn incomplete_entry_has_no_mac() {
        let entries = parse_proc_net_arp(ARP);
        assert!(entries[2].mac.is_none(), "flagga 0x0 = adressen inte löst");
    }

    #[test]
    fn reads_default_gateway_in_little_endian() {
        let route = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
enp3s0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
enp3s0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";
        assert_eq!(
            parse_proc_net_route(route).unwrap().to_string(),
            "192.168.1.1"
        );
    }

    #[test]
    fn no_default_route_is_not_a_crash() {
        let route = "Iface\tDestination\tGateway\tFlags\nenp3s0\t0001A8C0\t00000000\t0001\n";
        assert!(parse_proc_net_route(route).is_none());
    }
}
