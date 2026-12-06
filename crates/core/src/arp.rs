//! Kärnans granntabell (ARP).
//!
//! VIKTIGT: en ARP-post är *inte* bevis på att enheten lever. Posten lever kvar
//! i minuter efter att enheten försvunnit, och under partitionstestet står
//! switch-benet fullt av inaktuella poster. ARP används därför till två saker,
//! aldrig fler:
//!   1. att hämta MAC-adressen till en IP vi redan bevisat lever
//!   2. att skilja "vilande" från "offline" i den löpande övervakningen
//!
//! Interface-kolumnen är lockande men säger ingenting om topologi: båda benen
//! ligger på samma L2-segment, så vilket gränssnitt som löste en adress styrs
//! av routing och timing. Den får inte användas som bevis.

use std::collections::HashMap;
use std::net::Ipv4Addr;

use anyhow::Result;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ArpEntry {
    pub ip: Ipv4Addr,
    pub mac: Option<String>,
    pub iface: String,
    pub permanent: bool,
}

pub fn table() -> Result<Vec<ArpEntry>> {
    crate::platform::neighbours()
}

/// En importerad ögonblicksbild av granntabellen, med sin ålder.
#[derive(Debug, Clone, Default)]
pub struct Imported {
    pub macs: HashMap<Ipv4Addr, String>,
    pub age: Option<std::time::Duration>,
}

impl Imported {
    /// Hur färsk en ögonblicksbild får vara för att duga som närvarobevis.
    /// Kortare än ARP-cachens egen livslängd, så den aldrig påstår mer än
    /// systemet självt skulle göra.
    pub const FRESH: std::time::Duration = std::time::Duration::from_secs(600);

    pub fn is_fresh(&self) -> bool {
        self.age.map(|a| a < Self::FRESH).unwrap_or(false)
    }
}

/// Granntabellen som en terminal lånat ut, när systemet inte lämnar ut den
/// levande. Färsk nog räknas den som närvaro; gammal bara som adresser.
pub fn imported() -> Imported {
    crate::platform::imported_macs()
}

/// MAC per IP ur den **levande** tabellen, begränsat till ett gränssnitt.
pub fn macs_on(iface: &str) -> Result<HashMap<Ipv4Addr, String>> {
    Ok(table()?
        .into_iter()
        .filter(|e| e.iface == iface)
        .filter_map(|e| e.mac.map(|m| (e.ip, m)))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn imported(age: Option<Duration>) -> Imported {
        Imported {
            macs: HashMap::new(),
            age,
        }
    }

    #[test]
    fn a_fresh_snapshot_counts_as_presence() {
        assert!(imported(Some(Duration::from_secs(60))).is_fresh());
    }

    #[test]
    fn a_stale_snapshot_does_not() {
        // Regression: en gammal ögonblicksbild fick avstängda enheter att
        // visas som vilande i stället för offline.
        assert!(!imported(Some(Duration::from_secs(3600))).is_fresh());
        assert!(!imported(Some(Imported::FRESH)).is_fresh());
    }

    #[test]
    fn unknown_age_is_never_trusted() {
        assert!(!imported(None).is_fresh());
    }
}
