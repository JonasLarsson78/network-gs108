//! Kärnan i GS108 Logger: all nätverkslogik, utan UI och utan root.
//!
//! Modulerna är medvetet synkrona. Partitionstestet behöver två gränssnitt
//! skannade *parallellt* men i övrigt är arbetet så litet (ett /24, sju
//! intressanta enheter) att trådar är enklare och mer förutsägbart än async.

pub mod arp;
pub mod bound;
pub mod cable;
pub mod diagnostics;
pub mod group;
pub mod icmp;
pub mod interfaces;
pub mod names;
pub mod nsdp;
pub mod oui;
pub mod partition;
pub mod platform;
pub mod presence;
pub mod sweep;
pub mod tcp;

/// `arp -an` skriver oktetter utan ledande nolla (`98:17:3c:0:0:2`).
/// Allt som jämförs eller lagras måste gå genom den här först, annars
/// blir samma enhet två rader i databasen.
pub fn normalize_mac(raw: &str) -> Option<String> {
    let parts: Vec<&str> = raw.trim().split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = String::with_capacity(17);
    for (i, p) in parts.iter().enumerate() {
        let byte = u8::from_str_radix(p, 16).ok()?;
        if i > 0 {
            out.push(':');
        }
        out.push_str(&format!("{byte:02x}"));
    }
    Some(out)
}

/// Andra biten i första oktetten satt = lokalt administrerad adress.
/// macOS privata Wi-Fi-adresser och många virtuella gränssnitt ser ut så,
/// och de går aldrig att slå upp i IEEE:s register.
pub fn is_locally_administered(mac: &str) -> bool {
    mac.split(':')
        .next()
        .and_then(|o| u8::from_str_radix(o, 16).ok())
        .map(|b| b & 0b10 != 0)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_short_octets() {
        assert_eq!(
            normalize_mac("98:17:3c:0:0:2").unwrap(),
            "98:17:3c:00:00:02"
        );
        assert_eq!(
            normalize_mac("4C:56:DF:00:00:01").unwrap(),
            "4c:56:df:00:00:01"
        );
    }

    #[test]
    fn rejects_garbage() {
        assert!(normalize_mac("(incomplete)").is_none());
        assert!(normalize_mac("1:2:3").is_none());
    }

    #[test]
    fn detects_private_wifi_address() {
        // en0 på den här maskinen
        assert!(is_locally_administered("5a:00:00:00:00:04"));
        // en8, dockans brända adress
        assert!(!is_locally_administered("4c:56:df:00:00:01"));
    }
}
