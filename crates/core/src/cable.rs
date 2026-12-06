//! Inlärning en kabel i taget — den skonsamma metoden.
//!
//! Uplink-testet (se `partition`) svarar på allt i en enda mätning, men tar
//! ner varje enhet på switchen i tjugo sekunder. Den här metoden gör samma
//! sak portvis: du drar ur *en* enhets kabel, och bara den enheten påverkas.
//!
//! Den ger dessutom mer än uplink-testet: inte bara *att* enheten sitter på
//! GS108, utan i vilken port.
//!
//! Samma bevisregel gäller: en enhet som tystnar måste komma tillbaka när
//! kabeln sätts i igen. Utan den kontrollen pekas en enhet som råkade somna
//! mitt i mätningen ut som fynd.

use std::collections::HashMap;
use std::collections::HashSet;
use std::net::Ipv4Addr;

use anyhow::Result;
use serde::Serialize;

use crate::interfaces::Interface;
use crate::sweep::{self, SweepOptions};

#[derive(Debug, Clone, Serialize)]
pub struct Baseline {
    pub alive: Vec<Ipv4Addr>,
    pub names: HashMap<Ipv4Addr, String>,
}

/// Läget innan kabeln dras ur: alla som svarar just nu.
pub fn baseline(iface: &Interface, opts: &SweepOptions) -> Result<Baseline> {
    let result = sweep::run(iface, opts)?;
    Ok(Baseline {
        alive: result.alive().map(|o| o.ip).collect(),
        names: result
            .observations
            .iter()
            .filter_map(|o| o.name.clone().map(|n| (o.ip, n)))
            .collect(),
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct Candidate {
    pub ip: Ipv4Addr,
    pub name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub enum Detection {
    /// Precis en enhet tystnade — det är den som satt i kabeln
    Found(Candidate),
    /// Ingen tystnade: porten var tom, eller kabeln sitter kvar
    Nothing,
    /// Flera tystnade samtidigt. Kan inte avgöras; någon somnade troligen
    /// under mätningen
    Ambiguous(Vec<Candidate>),
}

/// Vem slutade svara?
///
/// Kräver tystnad i *alla* pass. Ett enstaka tappat ICMP-svar får inte peka
/// ut fel enhet, och billiga pass gör det gratis att ta flera.
pub fn detect(
    iface: &Interface,
    base: &Baseline,
    passes: usize,
    opts: &SweepOptions,
) -> Result<Detection> {
    let mut answered: HashSet<Ipv4Addr> = HashSet::new();

    for _ in 0..passes.max(1) {
        let result = sweep::run_targets(iface, &base.alive, opts)?;
        answered.extend(result.alive().map(|o| o.ip));
    }

    let gone: Vec<Candidate> = base
        .alive
        .iter()
        .filter(|ip| !answered.contains(ip))
        .map(|ip| Candidate {
            ip: *ip,
            name: base.names.get(ip).cloned(),
        })
        .collect();

    Ok(match gone.len() {
        0 => Detection::Nothing,
        1 => Detection::Found(gone.into_iter().next().unwrap()),
        _ => Detection::Ambiguous(gone),
    })
}

/// Kom enheten tillbaka när kabeln sattes i? Utan ett ja är fyndet värdelöst
/// — enheten kan ha stängts av i stället för att kopplas ur.
pub fn returned(
    iface: &Interface,
    ip: Ipv4Addr,
    passes: usize,
    opts: &SweepOptions,
) -> Result<bool> {
    for _ in 0..passes.max(1) {
        if sweep::run_targets(iface, &[ip], opts)?.is_alive(ip) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Snabba pass: bara ICMP, inga namn. Mätningen upprepas flera gånger och
/// användaren står och väntar med en kabel i handen.
pub fn probe_options() -> SweepOptions {
    SweepOptions::quick()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detection_shapes() {
        let c = |ip: &str| Candidate {
            ip: ip.parse().unwrap(),
            name: None,
        };
        assert!(matches!(Detection::Nothing, Detection::Nothing));
        assert!(matches!(
            Detection::Found(c("192.168.1.97")),
            Detection::Found(_)
        ));
        assert!(matches!(
            Detection::Ambiguous(vec![c("192.168.1.97"), c("192.168.1.98")]),
            Detection::Ambiguous(v) if v.len() == 2
        ));
    }
}
