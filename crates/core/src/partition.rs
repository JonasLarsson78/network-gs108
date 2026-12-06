//! Partitionstestet — det enda sättet att veta vad som sitter på en GS108.
//!
//! När uplink-kabeln mellan switchen och routern dras ur har switch-benet
//! (`en8`) fortfarande en giltig rutt till subnätet, eftersom länken till
//! dockan är kvar. Men den rutten leder nu *bara* till enheterna på switchen.
//! Kontrollbenet (`en0`, Wi-Fi) är opåverkat och når hela resten av nätet.
//!
//! Skannas båda parallellt blir varje enhet klassad på ett positivt svar:
//!
//! | switch-ben | kontrollben | slutsats          |
//! |------------|-------------|-------------------|
//! | ja         | nej         | på GS108          |
//! | nej        | ja          | någon annanstans  |
//! | ja         | ja          | uplinken sitter i |
//! | nej        | nej         | sover — gör om    |
//!
//! Testet validerar sig självt: svarar routern på switch-benet, eller svarar
//! många enheter på båda, var kabeln aldrig urdragen och körningen avbryts
//! hellre än att spara data som ser trovärdig ut men är fel.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use anyhow::{anyhow, Result};
use serde::Serialize;

use crate::interfaces::Interface;
use crate::sweep::{self, SweepOptions, SweepResult};

/// Mer än så här på båda benen kan inte förklaras med dubbelanslutna
/// enheter — då sitter kabeln kvar.
const MAX_PLAUSIBLE_DUAL_HOMED: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Membership {
    /// Svarade bara på switch-benet
    Gs108,
    /// Svarade bara på kontrollbenet
    Elsewhere,
    /// Svarade på båda — egen kabel + Wi-Fi, eller felaktig uppställning
    DualHomed,
    /// Syntes i baseline men svarade ingenstans under isoleringen
    Inconclusive,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceVerdict {
    pub key: String,
    pub mac: Option<String>,
    pub ips: Vec<Ipv4Addr>,
    pub on_switch_side: bool,
    pub on_control_side: bool,
    pub membership: Membership,
    /// Sätts av `verify_restore`: kom enheten tillbaka när kabeln sattes i?
    pub returned_after_restore: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub enum SelfCheck {
    Passed,
    Failed { reason: String },
}

impl SelfCheck {
    pub fn passed(&self) -> bool {
        matches!(self, SelfCheck::Passed)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PartitionReport {
    pub switch_iface: String,
    pub control_iface: String,
    pub passes: usize,
    pub gateway: Option<Ipv4Addr>,
    pub self_check: SelfCheck,
    pub verdicts: Vec<DeviceVerdict>,
}

impl PartitionReport {
    pub fn on_switch(&self) -> impl Iterator<Item = &DeviceVerdict> {
        self.verdicts
            .iter()
            .filter(|v| v.membership == Membership::Gs108)
    }

    pub fn count(&self, m: Membership) -> usize {
        self.verdicts.iter().filter(|v| v.membership == m).count()
    }
}

/// Egna adresser, så att maskinen inte klassar sig själv.
/// Macen sitter på nätet två gånger och skulle annars alltid bli "DualHomed".
#[derive(Debug, Clone, Default)]
pub struct OwnAddresses {
    pub ips: Vec<Ipv4Addr>,
    pub macs: Vec<String>,
}

impl OwnAddresses {
    pub fn detect() -> Result<Self> {
        let ifaces = crate::interfaces::list()?;
        let (ips, macs) = crate::interfaces::own_addresses(&ifaces);
        Ok(Self { ips, macs })
    }

    fn matches(&self, mac: Option<&String>, ips: &[Ipv4Addr]) -> bool {
        if let Some(m) = mac {
            if self.macs.iter().any(|own| own == m) {
                return true;
            }
        }
        ips.iter().any(|ip| self.ips.contains(ip))
    }
}

/// Steg 1: kandidatlistan, skannad från kontrollbenet innan kabeln dras ur.
pub fn baseline(control: &Interface, opts: &SweepOptions) -> Result<SweepResult> {
    sweep::run(control, opts)
}

/// Steg 3: isoleringsfasen. Båda benen skannas parallellt, flera pass, så att
/// en enstaka tappad ICMP inte avgör en enhets klassning.
pub fn isolate(
    switch: &Interface,
    control: &Interface,
    passes: usize,
    opts: &SweepOptions,
) -> Result<(Vec<SweepResult>, Vec<SweepResult>)> {
    let passes = passes.max(1);

    std::thread::scope(|scope| {
        let switch_side = scope.spawn(|| {
            (0..passes)
                .map(|_| sweep::run(switch, opts))
                .collect::<Result<Vec<_>>>()
        });
        let control_side = scope.spawn(|| {
            (0..passes)
                .map(|_| sweep::run(control, opts))
                .collect::<Result<Vec<_>>>()
        });

        let switch_side = switch_side
            .join()
            .map_err(|_| anyhow!("skanningstråden för switch-benet kraschade"))??;
        let control_side = control_side
            .join()
            .map_err(|_| anyhow!("skanningstråden för kontrollbenet kraschade"))??;

        Ok((switch_side, control_side))
    })
}

/// Steg 4: klassning och självkontroll. Ren funktion — testbar utan nätverk.
pub fn classify(
    switch_iface: &str,
    control_iface: &str,
    baseline: Option<&SweepResult>,
    switch_side: &[SweepResult],
    control_side: &[SweepResult],
    own: &OwnAddresses,
    gateway: Option<Ipv4Addr>,
) -> PartitionReport {
    #[derive(Default)]
    struct Agg {
        mac: Option<String>,
        ips: Vec<Ipv4Addr>,
        on_switch: bool,
        on_control: bool,
        in_baseline: bool,
    }

    let mut agg: BTreeMap<String, Agg> = BTreeMap::new();

    let mut record = |results: &[SweepResult], switch_side: bool, baseline: bool| {
        for result in results {
            for obs in result.observations.iter() {
                // Bara positiva svar räknas. ARP-poster är inte bevis.
                if !obs.alive() && !baseline {
                    continue;
                }
                let entry = agg.entry(obs.key()).or_default();
                if entry.mac.is_none() {
                    entry.mac = obs.mac.clone();
                }
                if !entry.ips.contains(&obs.ip) {
                    entry.ips.push(obs.ip);
                }
                if baseline {
                    entry.in_baseline = true;
                } else if obs.alive() {
                    if switch_side {
                        entry.on_switch = true;
                    } else {
                        entry.on_control = true;
                    }
                }
            }
        }
    };

    if let Some(b) = baseline {
        record(std::slice::from_ref(b), false, true);
    }
    record(switch_side, true, false);
    record(control_side, false, false);

    let mut verdicts: Vec<DeviceVerdict> = agg
        .into_iter()
        .filter(|(_, a)| !own.matches(a.mac.as_ref(), &a.ips))
        .filter(|(_, a)| a.in_baseline || a.on_switch || a.on_control)
        .map(|(key, a)| DeviceVerdict {
            key,
            mac: a.mac,
            ips: a.ips,
            on_switch_side: a.on_switch,
            on_control_side: a.on_control,
            membership: match (a.on_switch, a.on_control) {
                (true, false) => Membership::Gs108,
                (false, true) => Membership::Elsewhere,
                (true, true) => Membership::DualHomed,
                (false, false) => Membership::Inconclusive,
            },
            returned_after_restore: None,
        })
        .collect();

    verdicts.sort_by(|a, b| a.ips.first().cmp(&b.ips.first()));

    let dual = verdicts
        .iter()
        .filter(|v| v.membership == Membership::DualHomed)
        .count();
    let on_switch = verdicts
        .iter()
        .filter(|v| v.membership == Membership::Gs108)
        .count();

    let gateway_on_switch_side = gateway
        .map(|gw| switch_side.iter().any(|r| r.is_alive(gw)))
        .unwrap_or(false);

    let self_check = if gateway_on_switch_side {
        SelfCheck::Failed {
            reason: format!(
                "routern ({}) svarar fortfarande på {switch_iface} — uplink-kabeln \
                 verkar inte vara urdragen",
                gateway.map(|g| g.to_string()).unwrap_or_default()
            ),
        }
    } else if dual > MAX_PLAUSIBLE_DUAL_HOMED {
        SelfCheck::Failed {
            reason: format!(
                "{dual} enheter svarade på både {switch_iface} och {control_iface}. \
                 Så många kan inte vara dubbelanslutna — kabeln satt troligen i"
            ),
        }
    } else if on_switch == 0 && dual == 0 {
        SelfCheck::Failed {
            reason: format!(
                "inget svarade på {switch_iface}. Är MacBooken dockad och switchen \
                 strömsatt?"
            ),
        }
    } else {
        SelfCheck::Passed
    };

    PartitionReport {
        switch_iface: switch_iface.to_string(),
        control_iface: control_iface.to_string(),
        passes: switch_side.len(),
        gateway,
        self_check,
        verdicts,
    }
}

/// Steg 5: efter att kabeln satts tillbaka ska varje GS108-enhet vara nåbar
/// igen. Den som inte kommer tillbaka var inte bakom switchen — den slocknade
/// under mätningen, och utan den här kontrollen hade den smugit in i listan.
pub fn verify_restore(report: &mut PartitionReport, restore: &SweepResult) {
    for verdict in report.verdicts.iter_mut() {
        if verdict.membership != Membership::Gs108 {
            continue;
        }
        let back = verdict.ips.iter().any(|ip| restore.is_alive(*ip));
        verdict.returned_after_restore = Some(back);
        if !back {
            verdict.membership = Membership::Inconclusive;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sweep::{DeviceState, Observation};

    fn obs(ip: &str, mac: Option<&str>, online: bool) -> Observation {
        Observation {
            ip: ip.parse().unwrap(),
            mac: mac.map(String::from),
            name: None,
            state: if online {
                DeviceState::Online
            } else {
                DeviceState::Offline
            },
            icmp_rtt_ms: if online { Some(1.0) } else { None },
            tcp: None,
            arp_present: true,
            arp_only: false,
        }
    }

    fn result(iface: &str, observations: Vec<Observation>) -> SweepResult {
        SweepResult {
            iface: iface.to_string(),
            if_index: 1,
            source_ip: None,
            started_unix: 0,
            duration_ms: 10,
            primed: 254,
            observations,
        }
    }

    fn own() -> OwnAddresses {
        OwnAddresses {
            ips: vec!["192.168.1.226".parse().unwrap(), "192.168.1.212".parse().unwrap()],
            macs: vec![
                "5a:00:00:00:00:04".to_string(),
                "4c:56:df:00:00:01".to_string(),
            ],
        }
    }

    fn gw() -> Option<Ipv4Addr> {
        Some("192.168.1.1".parse().unwrap())
    }

    #[test]
    fn classifies_a_clean_partition() {
        let baseline = result(
            "en0",
            vec![
                obs("192.168.1.97", Some("98:17:3c:00:00:02"), true),
                obs("192.168.1.104", Some("a8:80:55:00:00:05"), true),
                obs("192.168.1.1", Some("4c:c4:49:00:00:03"), true),
            ],
        );
        let switch_side = vec![result(
            "en8",
            vec![obs("192.168.1.97", Some("98:17:3c:00:00:02"), true)],
        )];
        let control_side = vec![result(
            "en0",
            vec![
                obs("192.168.1.104", Some("a8:80:55:00:00:05"), true),
                obs("192.168.1.1", Some("4c:c4:49:00:00:03"), true),
            ],
        )];

        let report = classify(
            "en8",
            "en0",
            Some(&baseline),
            &switch_side,
            &control_side,
            &own(),
            gw(),
        );

        assert!(report.self_check.passed(), "{:?}", report.self_check);
        assert_eq!(report.count(Membership::Gs108), 1);
        assert_eq!(report.on_switch().next().unwrap().ips[0].to_string(), "192.168.1.97");
        assert_eq!(report.count(Membership::Elsewhere), 2);
    }

    #[test]
    fn gateway_on_switch_side_aborts() {
        // Kabeln satt kvar: routern svarar på switch-benet.
        let switch_side = vec![result(
            "en8",
            vec![
                obs("192.168.1.1", Some("4c:c4:49:00:00:03"), true),
                obs("192.168.1.97", Some("98:17:3c:00:00:02"), true),
            ],
        )];
        let control_side = vec![result("en0", vec![obs("192.168.1.1", Some("4c:c4:49:00:00:03"), true)])];

        let report = classify("en8", "en0", None, &switch_side, &control_side, &own(), gw());

        match report.self_check {
            SelfCheck::Failed { ref reason } => assert!(reason.contains("uplink")),
            SelfCheck::Passed => panic!("borde ha avbrutits"),
        }
    }

    #[test]
    fn too_many_dual_homed_aborts() {
        let both: Vec<Observation> = (10..20)
            .map(|n| obs(&format!("192.168.1.{n}"), Some(&format!("aa:bb:cc:00:00:{n:02x}")), true))
            .collect();
        let switch_side = vec![result("en8", both.clone())];
        let control_side = vec![result("en0", both)];

        let report = classify("en8", "en0", None, &switch_side, &control_side, &own(), None);
        assert!(!report.self_check.passed());
        assert_eq!(report.count(Membership::DualHomed), 10);
    }

    #[test]
    fn nothing_on_switch_side_aborts() {
        let switch_side = vec![result("en8", vec![])];
        let control_side = vec![result("en0", vec![obs("192.168.1.104", Some("a8:80:55:00:00:05"), true)])];

        let report = classify("en8", "en0", None, &switch_side, &control_side, &own(), gw());
        match report.self_check {
            SelfCheck::Failed { ref reason } => assert!(reason.contains("dockad")),
            SelfCheck::Passed => panic!("borde ha avbrutits"),
        }
    }

    #[test]
    fn own_interfaces_are_never_classified() {
        let switch_side = vec![result(
            "en8",
            vec![
                obs("192.168.1.212", Some("4c:56:df:00:00:01"), true),
                obs("192.168.1.97", Some("98:17:3c:00:00:02"), true),
            ],
        )];
        let control_side = vec![result(
            "en0",
            vec![obs("192.168.1.226", Some("5a:00:00:00:00:04"), true)],
        )];

        let report = classify("en8", "en0", None, &switch_side, &control_side, &own(), gw());
        assert_eq!(report.verdicts.len(), 1, "bara .97 ska finnas kvar");
        assert_eq!(report.verdicts[0].ips[0].to_string(), "192.168.1.97");
    }

    #[test]
    fn baseline_only_device_is_inconclusive() {
        // Skrivaren syntes i baseline men somnade innan isoleringen.
        let baseline = result("en0", vec![obs("192.168.1.131", Some("18:de:50:00:00:06"), true)]);
        let switch_side = vec![result("en8", vec![obs("192.168.1.97", Some("98:17:3c:00:00:02"), true)])];
        let control_side = vec![result("en0", vec![])];

        let report = classify("en8", "en0", Some(&baseline), &switch_side, &control_side, &own(), gw());
        let printer = report.verdicts.iter().find(|v| v.key == "18:de:50:00:00:06").unwrap();
        assert_eq!(printer.membership, Membership::Inconclusive);
    }

    #[test]
    fn device_that_never_returns_is_demoted() {
        let switch_side = vec![result("en8", vec![obs("192.168.1.97", Some("98:17:3c:00:00:02"), true)])];
        let control_side = vec![result("en0", vec![])];
        let mut report = classify("en8", "en0", None, &switch_side, &control_side, &own(), gw());
        assert_eq!(report.count(Membership::Gs108), 1);

        // Kabeln är tillbaka, men .97 svarar inte — den slocknade under testet.
        let restore = result("en0", vec![obs("192.168.1.104", Some("a8:80:55:00:00:05"), true)]);
        verify_restore(&mut report, &restore);

        assert_eq!(report.count(Membership::Gs108), 0);
        assert_eq!(report.verdicts[0].returned_after_restore, Some(false));
    }

    #[test]
    fn multiple_passes_union_their_results() {
        // .97 svarade bara i andra passet. En tappad ICMP får inte avgöra.
        let switch_side = vec![
            result("en8", vec![obs("192.168.1.97", Some("98:17:3c:00:00:02"), false)]),
            result("en8", vec![obs("192.168.1.97", Some("98:17:3c:00:00:02"), true)]),
        ];
        let control_side = vec![result("en0", vec![]), result("en0", vec![])];

        let report = classify("en8", "en0", None, &switch_side, &control_side, &own(), gw());
        assert_eq!(report.count(Membership::Gs108), 1);
    }
}
