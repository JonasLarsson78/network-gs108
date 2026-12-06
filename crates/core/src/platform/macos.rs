//! macOS-implementationen.
//!
//! Till skillnad från Linux döljer macOS hårdvaruadresser för processer utan
//! rätt behörighet: ARP-tabellen lämnas inte ut alls och egna gränssnitt
//! rapporterar `02:00:00:00:00:00`. Det sker utan felkod, så `diagnostics`
//! mäter det explicit. Enheterna identifieras då på IP i stället för MAC.

use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::process::Command;

use anyhow::{anyhow, Context, Result};
use socket2::Socket;

use crate::arp::ArpEntry;
use crate::interfaces::{Interface, REDACTED_MAC};

/// `IP_BOUND_IF` ur Darwins `netinet/in.h`.
pub const IP_BOUND_IF: libc::c_int = 25;

pub fn data_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join("Library/Application Support/GS108Logger")
}

/// Läser `ifconfig -a`. Formatet är stabilt på macOS och ger namn, MAC,
/// IPv4 och nätmask i ett svep.
pub fn list_interfaces() -> Result<Vec<Interface>> {
    let out = Command::new("/sbin/ifconfig")
        .arg("-a")
        .output()
        .context("kunde inte köra /sbin/ifconfig")?;
    if !out.status.success() {
        return Err(anyhow!("ifconfig misslyckades: {}", out.status));
    }
    Ok(parse_ifconfig(&String::from_utf8_lossy(&out.stdout)))
}

pub fn parse_ifconfig(text: &str) -> Vec<Interface> {
    let mut out: Vec<Interface> = Vec::new();

    for line in text.lines() {
        let is_header = !line.starts_with(|c: char| c.is_whitespace()) && line.contains(": flags=");

        if is_header {
            let name = line.split(':').next().unwrap_or_default().to_string();
            let running = line.contains("RUNNING");
            let index = crate::interfaces::index_of(&name).unwrap_or(0);
            out.push(Interface {
                name,
                index,
                mac: None,
                mac_redacted: false,
                ipv4: None,
                netmask: None,
                running,
            });
            continue;
        }

        let Some(current) = out.last_mut() else {
            continue;
        };
        let fields: Vec<&str> = line.split_whitespace().collect();

        match fields.first().copied() {
            Some("ether") => {
                if let Some(mac) = fields.get(1).and_then(|raw| crate::normalize_mac(raw)) {
                    if mac == REDACTED_MAC {
                        current.mac_redacted = true;
                    } else {
                        current.mac = Some(mac);
                    }
                }
            }
            // `inet 192.168.1.212 netmask 0xffffff00 broadcast 192.168.1.255`
            Some("inet") => {
                if let Some(addr) = fields.get(1).and_then(|a| a.parse::<Ipv4Addr>().ok()) {
                    // Ett gränssnitt kan ha flera inet-rader; första vinner.
                    if current.ipv4.is_none() {
                        current.ipv4 = Some(addr);
                        current.netmask = fields
                            .iter()
                            .position(|f| *f == "netmask")
                            .and_then(|p| fields.get(p + 1))
                            .and_then(parse_hex_mask);
                    }
                }
            }
            _ => {}
        }
    }

    out
}

fn parse_hex_mask(raw: &&str) -> Option<Ipv4Addr> {
    let hex = raw.strip_prefix("0x").unwrap_or(raw);
    u32::from_str_radix(hex, 16).ok().map(Ipv4Addr::from)
}

/// Filen en terminal kan fylla åt appen när systemet nekar den själv.
pub const ARP_IMPORT: &str = "arp-import.txt";

pub fn neighbours() -> Result<Vec<ArpEntry>> {
    let out = Command::new("/usr/sbin/arp")
        .arg("-an")
        .output()
        .context("kunde inte köra /usr/sbin/arp")?;
    if !out.status.success() {
        return Err(anyhow!("arp misslyckades: {}", out.status));
    }

    Ok(parse_arp(&String::from_utf8_lossy(&out.stdout)))
}

/// MAC-adresser ur filen en terminal kan fylla åt appen:
///
/// ```sh
/// arp -an > "~/Library/Application Support/GS108Logger/arp-import.txt"
/// ```
///
/// macOS lämnar inte ut granntabellen till processer utan rätt kodidentitet,
/// och gör det tyst. Terminalen har åtkomsten, så den kan låna ut den.
///
/// Filen är en ögonblicksbild och åldras, så dess ålder följer med. En färsk
/// fil får räknas som närvaro — den enda ledtråden till enheter som varken
/// svarar på ICMP eller har en öppen port. En gammal fil bidrar bara med
/// adresser; annars skulle en avstängd enhet se vilande ut för alltid.
pub fn imported_macs() -> crate::arp::Imported {
    let path = data_dir().join(ARP_IMPORT);
    let Ok(text) = std::fs::read_to_string(&path) else {
        return crate::arp::Imported::default();
    };

    let age = std::fs::metadata(&path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok());

    crate::arp::Imported {
        macs: parse_arp(&text)
            .into_iter()
            .filter_map(|e| e.mac.map(|m| (e.ip, m)))
            .collect(),
        age,
    }
}

pub fn parse_arp(text: &str) -> Vec<ArpEntry> {
    let mut out = Vec::new();

    for line in text.lines() {
        // ? (192.168.1.1) at 4c:c4:49:00:00:03 on en0 ifscope [ethernet]
        // ? (192.168.1.5) at (incomplete) on en8 [ethernet]
        let fields: Vec<&str> = line.split_whitespace().collect();
        let Some(ip) = fields
            .iter()
            .find(|f| f.starts_with('(') && f.ends_with(')'))
            .and_then(|f| {
                f.trim_matches(|c| c == '(' || c == ')')
                    .parse::<Ipv4Addr>()
                    .ok()
            })
        else {
            continue;
        };

        let Some(iface) = fields
            .iter()
            .position(|f| *f == "on")
            .and_then(|p| fields.get(p + 1))
        else {
            continue;
        };

        let mac = fields
            .iter()
            .position(|f| *f == "at")
            .and_then(|p| fields.get(p + 1))
            .and_then(|m| crate::normalize_mac(m));

        out.push(ArpEntry {
            ip,
            mac,
            iface: (*iface).to_string(),
            permanent: line.contains("permanent"),
        });
    }

    out
}

pub fn default_gateway() -> Result<Ipv4Addr> {
    let out = Command::new("/usr/sbin/netstat")
        .args(["-rn", "-f", "inet"])
        .output()
        .context("kunde inte köra netstat")?;
    let text = String::from_utf8_lossy(&out.stdout);

    text.lines()
        .filter(|l| l.split_whitespace().next() == Some("default"))
        .filter_map(|l| l.split_whitespace().nth(1))
        .find_map(|g| g.parse::<Ipv4Addr>().ok())
        .ok_or_else(|| anyhow!("hittade ingen default-gateway"))
}

/// Tvingar utgående trafik ut genom ett bestämt gränssnitt.
///
/// `bind()` till en källadress räcker inte när två ben ligger på samma
/// subnät — route-scoping kan ändå välja det primära. `IP_BOUND_IF` är samma
/// mekanism som `ifscope`-posterna i routingtabellen bygger på.
pub fn bind_to_interface(sock: &Socket, if_index: u32) -> Result<()> {
    let idx = if_index as libc::c_int;
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_IP,
            IP_BOUND_IF,
            &idx as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("IP_BOUND_IF misslyckades för index {if_index}"));
    }
    Ok(())
}

pub fn permission_hint() -> &'static str {
    "Signera appen med en Developer ID och godkänn den under Systeminställningar → \
     Integritet och säkerhet → Lokalt nätverk. Utan det lämnar macOS varken ut \
     ARP-tabellen eller riktiga hårdvaruadresser."
}

#[cfg(test)]
mod tests {
    use super::*;

    const IFCONFIG: &str = "\
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 5a:00:00:00:00:04
\tinet6 fe80::1%en0 prefixlen 64 scopeid 0xe
\tinet 192.168.1.226 netmask 0xffffff00 broadcast 192.168.1.255
en8: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 4c:56:df:00:00:01
\tinet 192.168.1.212 netmask 0xffffff00 broadcast 192.168.1.255
en4: flags=8822<BROADCAST,SMART,SIMPLEX,MULTICAST> mtu 1500
\tether 00:24:9b:00:00:07
";

    const ARP: &str = "\
? (192.168.1.1) at 4c:c4:49:00:00:03 on en0 ifscope [ethernet]
? (192.168.1.1) at 4c:c4:49:00:00:03 on en8 ifscope [ethernet]
? (192.168.1.97) at 98:17:3c:0:0:2 on en8 ifscope [ethernet]
? (192.168.1.212) at 4c:56:df:00:00:01 on en8 permanent [ethernet]
? (192.168.1.5) at (incomplete) on en8 [ethernet]
";

    #[test]
    fn parses_the_real_layout() {
        let ifaces = parse_ifconfig(IFCONFIG);
        let en8 = ifaces.iter().find(|i| i.name == "en8").unwrap();
        assert_eq!(en8.ipv4.unwrap().to_string(), "192.168.1.212");
        assert_eq!(en8.mac.as_deref(), Some("4c:56:df:00:00:01"));
        assert_eq!(en8.prefix_len(), Some(24));
        assert!(en8.is_scannable());
    }

    #[test]
    fn skips_inet6_when_reading_netmask() {
        let ifaces = parse_ifconfig(IFCONFIG);
        let en0 = ifaces.iter().find(|i| i.name == "en0").unwrap();
        assert_eq!(en0.netmask.unwrap().to_string(), "255.255.255.0");
    }

    #[test]
    fn undocked_interface_is_not_scannable() {
        let ifaces = parse_ifconfig(IFCONFIG);
        let en4 = ifaces.iter().find(|i| i.name == "en4").unwrap();
        assert!(!en4.is_scannable(), "en4 saknar IP och är inte RUNNING");
    }

    #[test]
    fn redacted_mac_is_not_treated_as_an_address() {
        let text = "\
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 02:00:00:00:00:00
\tinet 192.168.1.226 netmask 0xffffff00 broadcast 192.168.1.255
";
        let ifaces = parse_ifconfig(text);
        assert!(ifaces[0].mac.is_none(), "placeholdern får inte lagras som MAC");
        assert!(ifaces[0].mac_redacted);
    }

    #[test]
    fn parses_arp_entries_including_short_octets() {
        let entries = parse_arp(ARP);
        assert_eq!(entries.len(), 5);
        let e = entries.iter().find(|e| e.ip.to_string() == "192.168.1.97").unwrap();
        assert_eq!(e.mac.as_deref(), Some("98:17:3c:00:00:02"));
        assert_eq!(e.iface, "en8");
    }

    #[test]
    fn incomplete_entry_has_no_mac() {
        let entries = parse_arp(ARP);
        let e = entries.iter().find(|e| e.ip.to_string() == "192.168.1.5").unwrap();
        assert!(e.mac.is_none());
    }

    #[test]
    fn same_host_can_appear_on_both_interfaces() {
        let entries = parse_arp(ARP);
        let gw: Vec<_> = entries.iter().filter(|e| e.ip.to_string() == "192.168.1.1").collect();
        assert_eq!(gw.len(), 2, "gatewayen är löst på både en0 och en8");
    }

    #[test]
    fn flags_permanent_entries() {
        let entries = parse_arp(ARP);
        let own = entries.iter().find(|e| e.ip.to_string() == "192.168.1.212").unwrap();
        assert!(own.permanent);
    }
}
