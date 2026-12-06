//! Tillverkare ur MAC-prefix.
//!
//! Registret laddas ner en gång och läses lokalt — appen slår aldrig upp
//! en MAC-adress över nätet vid körning. Saknas filen returneras `None`
//! i stället för att något går sönder; tillverkarnamn är trevligt, inte
//! nödvändigt för att appen ska fungera.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

pub const SOURCE_URL: &str = "https://standards-oui.ieee.org/oui/oui.csv";

#[derive(Debug, Default, Clone)]
pub struct OuiDb {
    prefixes: HashMap<String, String>,
}

impl OuiDb {
    /// Tom databas — allt fungerar, men utan tillverkarnamn.
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("kunde inte läsa OUI-registret: {}", path.display()))?;
        Ok(Self::parse_csv(&text))
    }

    /// Finns filen används den, annars en tom databas.
    pub fn load_or_empty(path: &Path) -> Self {
        Self::load(path).unwrap_or_else(|_| Self::empty())
    }

    /// IEEE:s format: `MA-L,4C56DF,Vendor Name,Address`
    pub fn parse_csv(text: &str) -> Self {
        let mut prefixes = HashMap::new();

        for line in text.lines().skip(1) {
            let mut fields = split_csv_line(line).into_iter();
            let (Some(_registry), Some(assignment), Some(name)) =
                (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            if assignment.len() != 6 {
                continue;
            }
            prefixes.insert(assignment.to_lowercase(), name.trim().to_string());
        }

        Self { prefixes }
    }

    pub fn len(&self) -> usize {
        self.prefixes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.prefixes.is_empty()
    }

    /// `None` för lokalt administrerade adresser — de finns inte i registret,
    /// och att leta efter dem skulle bara ge falska träffar.
    pub fn lookup(&self, mac: &str) -> Option<&str> {
        if crate::is_locally_administered(mac) {
            return None;
        }
        let key: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).take(6).collect();
        self.prefixes.get(&key.to_lowercase()).map(String::as_str)
    }

    /// Beskrivning som alltid går att visa i UI.
    pub fn describe(&self, mac: &str) -> String {
        match self.lookup(mac) {
            Some(v) => v.to_string(),
            None if crate::is_locally_administered(mac) => "privat adress".to_string(),
            None => "okänd tillverkare".to_string(),
        }
    }
}

/// Standardplats för registret, bredvid appens övriga data.
pub fn default_path() -> PathBuf {
    crate::group::data_dir().join("oui.csv")
}

/// Minimal CSV-delning: hanterar citerade fält, vilket IEEE:s adressfält har.
fn split_csv_line(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;

    for c in line.chars() {
        match c {
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => fields.push(std::mem::take(&mut current)),
            _ => current.push(c),
        }
    }
    fields.push(current);
    fields
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
Registry,Assignment,Organization Name,Organization Address
MA-L,4C56DF,Targus Group International,\"1211 North Miller Street, Anaheim CA\"
MA-L,4CC449,Zyxel Communications Corporation,Hsinchu Taiwan
MA-L,98173C,Nokia Shanghai Bell Co. Ltd.,Shanghai China
";

    #[test]
    fn looks_up_vendor_from_full_mac() {
        let db = OuiDb::parse_csv(SAMPLE);
        assert_eq!(db.len(), 3);
        assert_eq!(db.lookup("4c:56:df:00:00:01"), Some("Targus Group International"));
        assert_eq!(db.lookup("4c:c4:49:00:00:03"), Some("Zyxel Communications Corporation"));
    }

    #[test]
    fn quoted_address_does_not_break_parsing() {
        let db = OuiDb::parse_csv(SAMPLE);
        assert_eq!(db.lookup("98:17:3c:00:00:02"), Some("Nokia Shanghai Bell Co. Ltd."));
    }

    #[test]
    fn private_addresses_are_never_looked_up() {
        let db = OuiDb::parse_csv(SAMPLE);
        // en0:s privata Wi-Fi-adress
        assert_eq!(db.lookup("5a:00:00:00:00:04"), None);
        assert_eq!(db.describe("5a:00:00:00:00:04"), "privat adress");
    }

    #[test]
    fn missing_database_is_not_an_error() {
        let db = OuiDb::load_or_empty(Path::new("/finns/inte.csv"));
        assert!(db.is_empty());
        assert_eq!(db.describe("4c:56:df:00:00:01"), "okänd tillverkare");
    }
}
