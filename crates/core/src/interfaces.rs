//! Nätverksgränssnitt — den plattformsoberoende delen.
//!
//! Hur listan hämtas skiljer sig mellan macOS och Linux och ligger i
//! `platform`. Allt annat här är ren aritmetik och fungerar likadant överallt.

use std::net::Ipv4Addr;

use anyhow::{anyhow, Context, Result};
use serde::Serialize;

/// macOS lämnar ut den här adressen i stället för den riktiga till processer
/// som saknar behörighet att se hårdvaruadresser. Den får aldrig behandlas
/// som en MAC-adress — den matchar varje gränssnitt på maskinen.
pub const REDACTED_MAC: &str = "02:00:00:00:00:00";

#[derive(Debug, Clone, Serialize)]
pub struct Interface {
    pub name: String,
    pub index: u32,
    pub mac: Option<String>,
    /// Sant när systemet gav oss `02:00:00:00:00:00` i stället för adressen.
    pub mac_redacted: bool,
    pub ipv4: Option<Ipv4Addr>,
    pub netmask: Option<Ipv4Addr>,
    pub running: bool,
}

impl Interface {
    pub fn prefix_len(&self) -> Option<u8> {
        self.netmask.map(|m| u32::from(m).count_ones() as u8)
    }

    /// Alla adresser i prefixet utom nät- och broadcastadress.
    /// Vägrar prefix större än /16 — ett svep där vore meningslöst långsamt.
    pub fn hosts(&self) -> Vec<Ipv4Addr> {
        let (Some(ip), Some(mask)) = (self.ipv4, self.netmask) else {
            return Vec::new();
        };
        let (ip, mask) = (u32::from(ip), u32::from(mask));
        let net = ip & mask;
        let broadcast = net | !mask;
        if broadcast.saturating_sub(net) > 65_536 {
            return Vec::new();
        }
        (net.saturating_add(1)..broadcast)
            .map(Ipv4Addr::from)
            .collect()
    }

    /// Ligger adressen i det här gränssnittets nät?
    pub fn contains(&self, addr: Ipv4Addr) -> bool {
        let (Some(ip), Some(mask)) = (self.ipv4, self.netmask) else {
            return false;
        };
        (u32::from(ip) & u32::from(mask)) == (u32::from(addr) & u32::from(mask))
    }

    /// Virtuella gränssnitt som aldrig leder till riktiga enheter.
    ///
    /// Dockerbryggor har IPv4 och är uppe, så de ser ut som dugliga ben och
    /// hamnade i urvalslistan. Ett svep av 172.18.0.0/16 hittar ingenting
    /// och ser ut som ett tomt nätverk.
    pub fn is_virtual(&self) -> bool {
        const PREFIXES: &[&str] = &[
            "lo", "docker", "br-", "veth", "virbr", "vmnet", "tun", "tap", "wg", "zt",
            // macOS: brygga, VPN-tunnlar, AirDrop, trådlös direktlänk
            "bridge", "utun", "awdl", "llw", "anpi", "ap", "nan", "gif", "stf",
        ];
        PREFIXES.iter().any(|p| self.name.starts_with(p))
    }

    /// Kan användas som skanningsben: riktigt gränssnitt, uppe, med IPv4.
    pub fn is_scannable(&self) -> bool {
        self.running && self.ipv4.is_some() && self.netmask.is_some() && !self.is_virtual()
    }
}

pub fn list() -> Result<Vec<Interface>> {
    crate::platform::list_interfaces()
}

pub fn by_name(name: &str) -> Result<Interface> {
    list()?
        .into_iter()
        .find(|i| i.name == name)
        .ok_or_else(|| anyhow!("hittade inget gränssnitt som heter {name}"))
}

/// Interface-index, som gränssnittsbindningen behöver. Portabelt.
pub fn index_of(name: &str) -> Result<u32> {
    let c = std::ffi::CString::new(name).context("gränssnittsnamn med nolltecken")?;
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    if idx == 0 {
        return Err(anyhow!("okänt gränssnitt: {name}"));
    }
    Ok(idx)
}

/// Default-gateway ur systemets routingtabell.
///
/// Används av partitionstestets självkontroll: är routern nåbar från
/// switch-benet under isoleringen sitter uplink-kabeln kvar. Används också
/// för att känna igen vilken port som är uplinken.
pub fn default_gateway() -> Result<Ipv4Addr> {
    crate::platform::default_gateway()
}

/// Alla egna IPv4-adresser och MAC-adresser, så att maskinen själv aldrig
/// rapporteras som ett mystiskt fynd.
pub fn own_addresses(ifaces: &[Interface]) -> (Vec<Ipv4Addr>, Vec<String>) {
    let ips = ifaces.iter().filter_map(|i| i.ipv4).collect();
    // `mac` är redan None för redigerade adresser, så placeholdern kan inte
    // smyga in och matcha allt.
    let macs = ifaces.iter().filter_map(|i| i.mac.clone()).collect();
    (ips, macs)
}

/// Sant när minst ett gränssnitt fick sin adress redigerad. Då saknar
/// processen behörighet att se hårdvaruadresser, och identiteten måste vila
/// på IP i stället för MAC. Förekommer på macOS, inte på Linux.
pub fn macs_are_redacted(ifaces: &[Interface]) -> bool {
    ifaces.iter().any(|i| i.mac_redacted)
}

/// Skanningsben, bäst först.
///
/// Det ben vars nät innehåller default-gatewayen är det som leder till
/// riktiga enheter. Att gissa på namn fungerar inte: gränssnitt heter `en8`
/// på macOS och `enx803f5dd09645` på Linux, och en dockerbrygga ser lika
/// giltig ut som ett nätverkskort.
pub fn scanning_legs() -> Result<Vec<Interface>> {
    let gateway = default_gateway().ok();
    let mut legs: Vec<Interface> = list()?.into_iter().filter(|i| i.is_scannable()).collect();

    legs.sort_by_key(|i| {
        let reaches_gateway = gateway.map(|gw| i.contains(gw)).unwrap_or(false);
        (!reaches_gateway, i.index)
    });
    Ok(legs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str, ip: Option<&str>, mask: Option<&str>, running: bool) -> Interface {
        Interface {
            name: name.to_string(),
            index: 1,
            mac: None,
            mac_redacted: false,
            ipv4: ip.map(|a| a.parse().unwrap()),
            netmask: mask.map(|m| m.parse().unwrap()),
            running,
        }
    }

    #[test]
    fn host_list_excludes_network_and_broadcast() {
        let hosts = iface("en8", Some("192.168.1.212"), Some("255.255.255.0"), true).hosts();
        assert_eq!(hosts.len(), 254);
        assert_eq!(hosts[0].to_string(), "192.168.1.1");
        assert_eq!(hosts[253].to_string(), "192.168.1.254");
    }

    #[test]
    fn refuses_to_sweep_an_absurd_prefix() {
        let huge = iface("en0", Some("10.0.0.1"), Some("255.0.0.0"), true);
        assert!(huge.hosts().is_empty(), "/8 är inte värt att svepa");
    }

    #[test]
    fn prefix_length_from_netmask() {
        assert_eq!(
            iface("en0", Some("192.168.1.1"), Some("255.255.255.0"), true).prefix_len(),
            Some(24)
        );
    }

    #[test]
    fn loopback_is_never_a_scanning_leg() {
        // macOS kallar den lo0, Linux lo
        assert!(!iface("lo0", Some("127.0.0.1"), Some("255.0.0.0"), true).is_scannable());
        assert!(!iface("lo", Some("127.0.0.1"), Some("255.0.0.0"), true).is_scannable());
    }

    #[test]
    fn virtual_interfaces_are_never_scanning_legs() {
        // Dockerbryggor har IPv4 och är uppe, men leder ingenstans
        for name in ["docker0", "br-206e0f20b705", "veth1a2b", "virbr0", "utun4", "bridge0"] {
            let i = iface(name, Some("172.18.0.1"), Some("255.255.0.0"), true);
            assert!(!i.is_scannable(), "{name} ska inte duga som ben");
        }
    }

    #[test]
    fn a_real_nic_is_a_scanning_leg() {
        // USB-nätverkskort på Linux heter efter sin MAC
        let i = iface("enx803f5dd09645", Some("192.168.1.215"), Some("255.255.255.0"), true);
        assert!(i.is_scannable());
        assert!(!i.is_virtual());
    }

    #[test]
    fn network_membership_decides_which_leg_reaches_the_gateway() {
        let real = iface("enx803f5dd09645", Some("192.168.1.215"), Some("255.255.255.0"), true);
        let docker = iface("br-206e0f20b705", Some("172.18.0.1"), Some("255.255.0.0"), true);
        let gw: Ipv4Addr = "192.168.1.1".parse().unwrap();

        assert!(real.contains(gw));
        assert!(!docker.contains(gw));
    }

    #[test]
    fn interface_without_address_is_not_scannable() {
        assert!(!iface("en4", None, None, true).is_scannable());
        assert!(!iface("en4", Some("192.168.1.9"), Some("255.255.255.0"), false).is_scannable());
    }

    #[test]
    fn redacted_mac_never_becomes_an_own_address() {
        let mut i = iface("en0", Some("192.168.1.226"), Some("255.255.255.0"), true);
        i.mac_redacted = true;
        let ifaces = vec![i];
        assert!(macs_are_redacted(&ifaces));
        let (ips, macs) = own_addresses(&ifaces);
        assert_eq!(ips.len(), 1);
        assert!(macs.is_empty(), "placeholdern skulle matcha varje gränssnitt");
    }
}
