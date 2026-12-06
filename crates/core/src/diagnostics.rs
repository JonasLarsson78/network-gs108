//! Självdiagnos vid start.
//!
//! Finns därför att macOS begränsar nätverksinsyn *tyst*. En app utan rätt
//! behörighet får inte ett felmeddelande — den får en tom ARP-tabell,
//! `02:00:00:00:00:00` i stället för MAC-adresser, och i värsta fall noll
//! svarande enheter. Resultatet ser ut som ett trasigt nätverk i stället för
//! en nekad behörighet, och det är den enskilt mest sannolika orsaken till
//! att appen verkar "inte fungera".
//!
//! Varje begränsning mäts därför explicit, och appen säger vad den kan och
//! inte kan innan användaren hinner dra fel slutsats.

use std::net::Ipv4Addr;

use anyhow::Result;
use serde::Serialize;

use crate::interfaces::Interface;

/// Vad enheternas identitet kan vila på.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum IdentitySource {
    /// MAC-adress: stabil över tid och över IP-byten. Att föredra.
    Mac,
    /// IP-adress: fungerar för partitionstestet, men en DHCP-förnyelse kan
    /// göra att en enhet ser ut som en ny.
    IpOnly,
}

#[derive(Debug, Clone, Serialize)]
pub struct Diagnosis {
    /// Kärnan lämnar ut ARP-tabellen
    pub arp_visible: bool,
    /// Våra egna gränssnitt visar riktiga hårdvaruadresser
    pub own_macs_visible: bool,
    /// ICMP-socket kunde öppnas utan root
    pub icmp_available: bool,
    /// Gränssnittsbindningen styr faktiskt vilket ben trafiken lämnar
    pub bound_if_works: bool,
    /// Antal gränssnitt som kan användas som skanningsben
    pub scannable_legs: usize,
    pub identity: IdentitySource,
    pub notes: Vec<String>,
}

impl Diagnosis {
    /// Kan partitionstestet köras alls?
    pub fn partition_possible(&self) -> bool {
        self.icmp_available && self.bound_if_works && self.scannable_legs >= 2
    }

    pub fn ok(&self) -> bool {
        self.partition_possible() && self.arp_visible
    }
}

pub fn run() -> Result<Diagnosis> {
    let ifaces = crate::interfaces::list()?;
    let legs: Vec<&Interface> = ifaces.iter().filter(|i| i.is_scannable()).collect();

    let arp_visible = !crate::arp::table().map(|t| t.is_empty()).unwrap_or(true);
    let own_macs_visible = !crate::interfaces::macs_are_redacted(&ifaces)
        && ifaces.iter().any(|i| i.mac.is_some());

    let icmp_available = legs
        .first()
        .map(|i| crate::icmp::Pinger::on_interface(i.index).is_ok())
        .unwrap_or(false);

    let bound_if_works = check_bound_if(&legs);

    let identity = if arp_visible && own_macs_visible {
        IdentitySource::Mac
    } else {
        IdentitySource::IpOnly
    };

    let mut notes = Vec::new();

    if !arp_visible {
        notes.push(format!(
            "Systemet lämnar inte ut granntabellen till den här processen. \
             MAC-adresser går inte att läsa, så enheter identifieras på IP. \
             {}",
            crate::platform::permission_hint()
        ));
    }
    if !own_macs_visible {
        notes.push(format!(
            "Egna gränssnitt rapporterar {} i stället för riktiga adresser — samma \
             behörighetsvägg.",
            crate::interfaces::REDACTED_MAC
        ));
    }
    if !icmp_available {
        notes.push(format!(
            "ICMP-socket kunde inte öppnas, så svartider saknas. Enheter hittas \
             ändå via ARP och TCP. {}",
            crate::platform::permission_hint()
        ));
    }
    if !bound_if_works {
        notes.push(
            format!(
                "Gränssnittsbindningen styrde inte rutten. Partitionstestet går inte \
                 att lita på, eftersom båda benen kan hamna på samma gränssnitt. {}",
                crate::platform::permission_hint()
            ),
        );
    }
    if legs.len() < 2 {
        notes.push(
            "Bara ett skanningsben hittades. Partitionstestet kräver två: ett till \
             switchen och ett som når resten av nätet. Är MacBooken dockad och \
             Wi-Fi påslaget?"
                .to_string(),
        );
    }
    if notes.is_empty() {
        notes.push("Inga begränsningar hittade.".to_string());
    }

    Ok(Diagnosis {
        arp_visible,
        own_macs_visible,
        icmp_available,
        bound_if_works,
        scannable_legs: legs.len(),
        identity,
        notes,
    })
}

/// Varje ben ska välja sin egen källadress när det är bundet. Gör de inte det
/// styr inte bindningen rutten, och mätningen är meningslös.
fn check_bound_if(legs: &[&Interface]) -> bool {
    let Ok(gateway) = crate::interfaces::default_gateway() else {
        return false;
    };
    if legs.len() < 2 {
        // Kan inte avgöras med ett ben: en enda rutt ser korrekt ut ändå.
        return false;
    }

    let mut chosen: Vec<Ipv4Addr> = Vec::new();
    for leg in legs {
        match crate::bound::source_address_via(leg.index, gateway) {
            Ok(src) if Some(src) == leg.ipv4 => chosen.push(src),
            _ => return false,
        }
    }

    // Olika ben måste ge olika källadresser, annars gick allt ut samma väg.
    chosen.sort();
    chosen.dedup();
    chosen.len() == legs.len()
}
