//! Gruppen: de enheter som bevisats sitta på GS108.
//!
//! Gruppen är resultatet av ett partitionstest och sparas på disk, för det är
//! den enda kunskap appen inte kan härleda om igen utan att någon drar ur en
//! kabel. Allt annat mäts om vid varje start.
//!
//! Medlemskap är en färskvara: det finns ingen passiv väg att verifiera det
//! löpande, eftersom allt är nåbart genom en inkopplad uplink. Därför sparas
//! tidpunkten, och UI:t kan säga hur gammal kunskapen är.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::interfaces::Interface;
use crate::sweep::{self, SweepOptions};

/// En GS108 har åtta portar, varav en går till routern.
pub const SWITCH_PORTS: u8 = 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Member {
    /// MAC när den är läsbar, annars IP. Samma nyckel som partitionstestet gav.
    pub key: String,
    pub mac: Option<String>,
    pub ips: Vec<Ipv4Addr>,
    pub name: Option<String>,
    /// Egen etikett, när DNS-namnet inte duger
    pub label: Option<String>,
    /// Enheten har någon gång svarat på ICMP eller TCP.
    ///
    /// Avgörande för att en urdragen kabel ska synas: ARP-posten ligger kvar
    /// i kärnans cache i upp till tjugo minuter efteråt, så ARP-närvaro ensam
    /// håller en död enhet vid liv. För en enhet som brukar svara är tystnad
    /// därför besked nog. För en som aldrig svarar — en accesspunkt bakom
    /// brandvägg — är ARP det enda vi har.
    #[serde(default)]
    pub replies: bool,
    /// Port 1–8, när den kartlagts kabel för kabel
    pub port: Option<u8>,
}

impl Member {
    pub fn display_name(&self) -> String {
        if let Some(label) = &self.label {
            return label.clone();
        }
        if let Some(name) = &self.name {
            return crate::names::short(name).to_string();
        }
        self.ips
            .first()
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| self.key.clone())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Group {
    pub learned_unix: u64,
    pub switch_iface: String,
    pub control_iface: String,
    pub members: Vec<Member>,
}

impl Group {
    pub fn age(&self) -> Duration {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Duration::from_secs(now.saturating_sub(self.learned_unix))
    }
}

/// Avgör tillståndet av vad vi såg och vad enheten brukar göra.
///
/// En enhet som normalt svarar och plötsligt tiger är borta, även om
/// ARP-cachen fortfarande har kvar den. En som aldrig svarar bedöms på ARP,
/// för annars syns den aldrig alls.
pub fn resolve_state(answered: bool, on_segment: bool, replies_normally: bool) -> MemberState {
    // Svar räcker alltid. ARP-närvaro räcker bara för en enhet som aldrig
    // svarar — annars håller en kvarliggande cache-post den vid liv.
    let reachable = answered || (on_segment && !replies_normally);

    if reachable {
        MemberState::Online
    } else {
        MemberState::Offline
    }
}

/// Status för en gruppmedlem just nu.
///
/// Två tillstånd. Den som besvarar ARP är strömsatt och uppkopplad, alltså
/// online — oavsett om den dessutom svarar på ICMP. En sovande Apple TV
/// besvarar fortfarande ARP och ger därför inget falsklarm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemberState {
    Online,
    Offline,
}

impl MemberStatus {
    /// Enheten svarade på tilltal — ICMP eller TCP — till skillnad från att
    /// bara synas på segmentet.
    pub fn answered(&self) -> bool {
        self.state == MemberState::Online && !self.arp_only
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MemberStatus {
    pub key: String,
    pub name: String,
    pub ip: Option<Ipv4Addr>,
    pub mac: Option<String>,
    pub port: Option<u8>,
    pub state: MemberState,
    pub rtt_ms: Option<f64>,
    /// Syns bara genom ARP — ingen svarstid att visa
    pub arp_only: bool,
    /// Porten som går till routern. Kabeln sitter i switchen som vilken
    /// annan som helst och lampan lyser, men det är ingen av *dina* enheter
    /// och ska inte räknas som en.
    pub uplink: bool,
}

/// Uplinken känns igen på att enheten är nätets default-gateway. Då behöver
/// ingen markera den för hand.
pub fn is_uplink(member: &Member, gateway: Option<Ipv4Addr>) -> bool {
    match gateway {
        Some(gw) => member.ips.contains(&gw),
        None => false,
    }
}

pub fn data_dir() -> PathBuf {
    crate::platform::data_dir()
}

pub fn default_path() -> PathBuf {
    data_dir().join("group.json")
}

pub fn load(path: &Path) -> Result<Option<Group>> {
    if !path.exists() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("kunde inte läsa {}", path.display()))?;
    Ok(Some(serde_json::from_str(&text).context("gruppfilen är trasig")?))
}

pub fn save(path: &Path, group: &Group) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, serde_json::to_string_pretty(group)?)
        .with_context(|| format!("kunde inte skriva {}", path.display()))?;
    Ok(())
}

/// Status för varje medlem. Till skillnad från ett svep returneras en rad per
/// medlem även när den är tyst — en enhet som försvunnit är själva poängen
/// med att logga, och får inte bara falla ur listan.
pub fn check(
    iface: &Interface,
    group: &Group,
    gateway: Option<Ipv4Addr>,
    opts: &SweepOptions,
) -> Result<Vec<MemberStatus>> {
    let targets: Vec<Ipv4Addr> = group.members.iter().flat_map(|m| m.ips.clone()).collect();
    let result = sweep::run_targets(iface, &targets, opts)?;
    // Adresser får komma från den importerade ögonblicksbilden också. En
    // avstängd enhet observeras inte, men dess MAC är fortfarande densamma —
    // att dölja den vore att tappa information utan att vinna något.
    let imported = crate::arp::imported();

    Ok(group
        .members
        .iter()
        .map(|m| {
            let seen = m
                .ips
                .iter()
                .find_map(|ip| result.observations.iter().find(|o| o.ip == *ip));

            // Svepet har redan vägt in ARP. Plocka isär det igen: vad som
            // faktiskt svarade, och vad som bara syns på segmentet.
            let answered = seen.map(|o| o.alive() && !o.arp_only).unwrap_or(false);
            let on_segment = seen.map(|o| o.alive() && o.arp_only).unwrap_or(false);

            let state = resolve_state(answered, on_segment, m.replies);
            let rtt_ms = seen.and_then(|o| o.icmp_rtt_ms);
            let arp_only = state == MemberState::Online && !answered;
            let ip = seen.map(|o| o.ip).or_else(|| m.ips.first().copied());

            // Den färska observationen går före det sparade fältet. En enhet
            // som tilldelats för hand har ingen MAC lagrad, och systemet kan
            // dessutom ha börjat lämna ut granntabellen sedan dess.
            let mac = seen
                .and_then(|o| o.mac.clone())
                .or_else(|| m.mac.clone())
                .or_else(|| m.ips.iter().find_map(|i| imported.macs.get(i).cloned()));

            MemberStatus {
                key: m.key.clone(),
                name: m.display_name(),
                ip,
                mac,
                port: m.port,
                state,
                rtt_ms,
                arp_only,
                uplink: is_uplink(m, gateway),
            }
        })
        .collect())
}

/// Lägger till eller uppdaterar en enhet som lärts in en kabel i taget.
///
/// Nyckeln är MAC när den är läsbar, annars IP — samma regel som
/// partitionstestet, så de två metoderna kan blandas fritt i samma grupp.
pub fn upsert(
    group: &mut Group,
    ip: Ipv4Addr,
    name: Option<String>,
    port: Option<u8>,
    mac: Option<String>,
) {
    let key = ip.to_string();

    if let Some(existing) = group
        .members
        .iter_mut()
        .find(|m| m.key == key || m.ips.contains(&ip))
    {
        if !existing.ips.contains(&ip) {
            existing.ips.push(ip);
        }
        if name.is_some() {
            existing.name = name;
        }
        if port.is_some() {
            existing.port = port;
        }
        if mac.is_some() {
            existing.mac = mac;
        }
        return;
    }

    group.members.push(Member {
        key,
        mac,
        ips: vec![ip],
        name,
        label: None,
        replies: false,
        port,
    });
    group.members.sort_by_key(|m| (m.port.unwrap_or(u8::MAX), m.ips.first().copied()));
}

/// Sätter eller rensar ett eget namn på en enhet.
///
/// Tomt namn rensar etiketten, så enheten faller tillbaka på sitt
/// DNS/Bonjour-namn i stället för att fastna med en tom rad.
pub fn set_label(group: &mut Group, key: &str, label: Option<String>) -> bool {
    let Some(member) = group.members.iter_mut().find(|m| m.key == key) else {
        return false;
    };
    member.label = label
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty());
    true
}

/// Skriver tillbaka det en mätning lärde oss: MAC-adresser som blivit
/// läsbara, och vilka enheter som faktiskt svarar.
///
/// `replies` sätts bara till sant, aldrig tillbaka till falskt. En enhet som
/// svarat en gång kan svara igen; att den tiger just nu är besked om att den
/// är borta, inte om att den bytt natur.
///
/// Returnerar sant när något ändrades och gruppen behöver sparas.
pub fn learn_from(group: &mut Group, rows: &[MemberStatus]) -> bool {
    let mut changed = false;

    for row in rows {
        let Some(member) = group.members.iter_mut().find(|m| m.key == row.key) else {
            continue;
        };

        if let Some(mac) = &row.mac {
            if member.mac.as_deref() != Some(mac.as_str()) {
                member.mac = Some(mac.clone());
                changed = true;
            }
        }

        // Varje form av svar räknas, inte bara en ICMP-svarstid. En enhet
        // som bara öppnar en TCP-port skulle annars aldrig lära sig flaggan
        // och fick då ARP-behandlingen, som inte märker en urdragen kabel.
        if row.answered() && !member.replies {
            member.replies = true;
            changed = true;
        }
    }

    changed
}

/// Noterar att en enhet svarar, utan att vänta på nästa mätning.
///
/// Används när en enhet läggs till ur kandidatlistan: svarade den där, vet vi
/// redan att den brukar svara, och behöver inte gå omvägen via ARP nästa gång
/// den försvinner.
pub fn mark_replies(group: &mut Group, ip: Ipv4Addr) -> bool {
    let Some(member) = group.members.iter_mut().find(|m| m.ips.contains(&ip)) else {
        return false;
    };
    if member.replies {
        return false;
    }
    member.replies = true;
    true
}

/// Tar bort en enhet ur gruppen. Används när man kryssat i fel, eller när
/// en enhet flyttats till en annan switch.
pub fn remove(group: &mut Group, key: &str) {
    group.members.retain(|m| m.key != key);
}

/// En tom grupp att fylla på portvis.
pub fn empty(switch_iface: &str, control_iface: &str) -> Group {
    Group {
        learned_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        switch_iface: switch_iface.to_string(),
        control_iface: control_iface.to_string(),
        members: Vec::new(),
    }
}

/// Bygger gruppen av partitionstestets utslag. Bara enheter som bevisats
/// sitta på switch-benet tas med.
pub fn from_report(
    report: &crate::partition::PartitionReport,
    names: &std::collections::HashMap<Ipv4Addr, String>,
) -> Group {
    let members = report
        .on_switch()
        .map(|v| Member {
            key: v.key.clone(),
            mac: v.mac.clone(),
            ips: v.ips.clone(),
            name: v.ips.iter().find_map(|ip| names.get(ip).cloned()),
            label: None,
            replies: false,
            port: None,
        })
        .collect();

    Group {
        learned_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        switch_iface: report.switch_iface.clone(),
        control_iface: report.control_iface.clone(),
        members,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(key: &str, ip: &str, name: Option<&str>) -> Member {
        Member {
            key: key.to_string(),
            mac: None,
            ips: vec![ip.parse().unwrap()],
            name: name.map(String::from),
            label: None,
            replies: false,
            port: None,
        }
    }

    #[test]
    fn display_name_prefers_label_then_name_then_ip() {
        let mut m = member("192.168.1.97", "192.168.1.97", None);
        assert_eq!(m.display_name(), "192.168.1.97");

        m.name = Some("mediaspelare-vardagsrum.local".into());
        assert_eq!(m.display_name(), "mediaspelare-vardagsrum");

        m.label = Some("Apple TV".into());
        assert_eq!(m.display_name(), "Apple TV");
    }

    #[test]
    fn upsert_adds_then_updates_in_place() {
        let mut g = empty("en8", "en0");
        let ip: Ipv4Addr = "192.168.1.97".parse().unwrap();

        upsert(&mut g, ip, Some("fjarrkontroll".into()), Some(3), None);
        assert_eq!(g.members.len(), 1);
        assert_eq!(g.members[0].port, Some(3));

        // Samma enhet igen, nu bara med namn: porten får inte nollställas
        upsert(&mut g, ip, Some("fjarr-kontroll".into()), None, None);
        assert_eq!(g.members.len(), 1, "ingen dubblett");
        assert_eq!(g.members[0].port, Some(3));
        assert_eq!(g.members[0].name.as_deref(), Some("fjarr-kontroll"));
    }

    #[test]
    fn upsert_keeps_members_sorted_by_port() {
        let mut g = empty("en8", "en0");
        upsert(&mut g, "192.168.1.97".parse().unwrap(), None, Some(5), None);
        upsert(&mut g, "192.168.1.98".parse().unwrap(), None, Some(1), None);
        assert_eq!(g.members[0].port, Some(1));
        assert_eq!(g.members[1].port, Some(5));
    }

    fn status(key: &str, rtt: Option<f64>, mac: Option<&str>) -> MemberStatus {
        MemberStatus {
            key: key.to_string(),
            name: key.to_string(),
            ip: None,
            mac: mac.map(String::from),
            port: None,
            state: MemberState::Online,
            rtt_ms: rtt,
            arp_only: rtt.is_none(),
            uplink: false,
        }
    }

    #[test]
    fn a_tcp_only_device_also_learns_that_it_answers() {
        // Regression: flaggan sattes bara av en ICMP-svarstid, så en enhet
        // som bara öppnar en port fick ARP-behandling och syntes aldrig
        // försvinna när kabeln drogs ur.
        let mut g = empty("en8", "en0");
        let ip: Ipv4Addr = "192.168.1.82".parse().unwrap();
        upsert(&mut g, ip, None, Some(4), None);
        let key = g.members[0].key.clone();

        let mut row = status(&key, None, None);
        row.arp_only = false; // svarade på TCP, ingen svarstid uppmätt
        assert!(row.answered());
        assert!(learn_from(&mut g, &[row]));
        assert!(g.members[0].replies);
    }

    #[test]
    fn marking_replies_works_before_the_first_measurement() {
        let mut g = empty("en8", "en0");
        let ip: Ipv4Addr = "192.168.1.82".parse().unwrap();
        upsert(&mut g, ip, None, Some(4), None);

        assert!(mark_replies(&mut g, ip));
        assert!(g.members[0].replies);
        assert!(!mark_replies(&mut g, ip), "andra gången ändrar ingenting");
        assert!(!mark_replies(&mut g, "10.0.0.1".parse().unwrap()));
    }

    #[test]
    fn learning_records_who_answers_and_never_unlearns_it() {
        let mut g = empty("en8", "en0");
        let ip: Ipv4Addr = "192.168.1.82".parse().unwrap();
        upsert(&mut g, ip, Some("nas".into()), Some(4), None);
        let key = g.members[0].key.clone();

        assert!(!g.members[0].replies);
        assert!(learn_from(&mut g, &[status(&key, Some(1.2), None)]));
        assert!(g.members[0].replies, "svarstid betyder att den svarar");

        // Nästa mätning är tyst — kunskapen ska inte raderas, annars
        // skulle enheten se levande ut igen via ARP
        assert!(!learn_from(&mut g, &[status(&key, None, None)]));
        assert!(g.members[0].replies);
    }

    #[test]
    fn learning_picks_up_a_mac_that_became_readable() {
        let mut g = empty("en8", "en0");
        let ip: Ipv4Addr = "192.168.1.82".parse().unwrap();
        upsert(&mut g, ip, None, Some(4), None);
        let key = g.members[0].key.clone();

        assert!(learn_from(&mut g, &[status(&key, None, Some("a8:80:55:00:00:05"))]));
        assert_eq!(g.members[0].mac.as_deref(), Some("a8:80:55:00:00:05"));
    }

    #[test]
    fn a_device_that_normally_answers_goes_offline_when_it_stops() {
        // Precis det som händer när kabeln dras ur: ARP-posten ligger kvar
        // i cachen i tjugo minuter, men enheten är borta.
        assert_eq!(
            resolve_state(false, true, true),
            MemberState::Offline,
            "kvarliggande ARP-post får inte hålla en urdragen NAS vid liv"
        );
    }

    #[test]
    fn a_device_that_never_answers_is_judged_by_arp() {
        // Accesspunkt bakom brandvägg: ARP är enda livstecknet den ger
        assert_eq!(resolve_state(false, true, false), MemberState::Online);
        assert_eq!(resolve_state(false, false, false), MemberState::Offline);
    }

    #[test]
    fn an_answer_always_wins() {
        for normally in [true, false] {
            assert_eq!(resolve_state(true, false, normally), MemberState::Online);
            assert_eq!(resolve_state(true, true, normally), MemberState::Online);
        }
    }

    #[test]
    fn gateway_member_is_recognised_as_uplink() {
        let router = member("192.168.1.1", "192.168.1.1", None);
        let tv = member("192.168.1.151", "192.168.1.151", Some("mediaspelare"));
        let gw: Option<Ipv4Addr> = Some("192.168.1.1".parse().unwrap());

        assert!(is_uplink(&router, gw));
        assert!(!is_uplink(&tv, gw));
        // Utan känd gateway markeras ingenting — hellre tyst än fel
        assert!(!is_uplink(&router, None));
    }

    #[test]
    fn upsert_keeps_a_mac_once_one_is_known() {
        let mut g = empty("en8", "en0");
        let ip: Ipv4Addr = "192.168.1.82".parse().unwrap();

        // Manuell tilldelning: ingen MAC läsbar ännu
        upsert(&mut g, ip, Some("nas".into()), Some(4), None);
        assert!(g.members[0].mac.is_none());

        // Senare blir den läsbar — den ska fastna, inte nollas av nästa
        // uppdatering utan MAC
        upsert(&mut g, ip, None, None, Some("4c:56:df:00:00:01".into()));
        assert_eq!(g.members[0].mac.as_deref(), Some("4c:56:df:00:00:01"));
        upsert(&mut g, ip, Some("nas".into()), Some(4), None);
        assert_eq!(g.members[0].mac.as_deref(), Some("4c:56:df:00:00:01"));
    }

    #[test]
    fn label_overrides_then_clears() {
        let mut g = empty("en8", "en0");
        upsert(&mut g, "192.168.1.151".parse().unwrap(), Some("mediaspelare".into()), Some(3), None);
        let key = g.members[0].key.clone();

        assert!(set_label(&mut g, &key, Some("Apple TV vardagsrum".into())));
        assert_eq!(g.members[0].display_name(), "Apple TV vardagsrum");

        // Tomt namn rensar — enheten faller tillbaka på DNS-namnet
        assert!(set_label(&mut g, &key, Some("   ".into())));
        assert_eq!(g.members[0].display_name(), "mediaspelare");

        assert!(!set_label(&mut g, "finns-inte", Some("x".into())));
    }

    #[test]
    fn remove_takes_a_member_out() {
        let mut g = empty("en8", "en0");
        upsert(&mut g, "192.168.1.97".parse().unwrap(), None, Some(1), None);
        upsert(&mut g, "192.168.1.98".parse().unwrap(), None, Some(2), None);
        remove(&mut g, "192.168.1.97");
        assert_eq!(g.members.len(), 1);
        assert_eq!(g.members[0].key, "192.168.1.98");
    }

    #[test]
    fn group_survives_a_round_trip() {
        let dir = std::env::temp_dir().join("gs108-group-test");
        let path = dir.join("group.json");
        let _ = std::fs::remove_file(&path);

        assert!(load(&path).unwrap().is_none(), "ingen fil = ingen grupp");

        let group = Group {
            learned_unix: 1_764_000_000,
            switch_iface: "en8".into(),
            control_iface: "en0".into(),
            members: vec![member("a", "192.168.1.97", Some("fjarrkontroll"))],
        };
        save(&path, &group).unwrap();

        let back = load(&path).unwrap().unwrap();
        assert_eq!(back.members.len(), 1);
        assert_eq!(back.members[0].display_name(), "fjarrkontroll");
        assert_eq!(back.switch_iface, "en8");

        std::fs::remove_file(&path).ok();
    }
}
