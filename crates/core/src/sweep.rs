//! Ett skanningspass från ett bestämt gränssnitt.
//!
//! Ordningen är medveten:
//!   1. UDP-priming tvingar ARP-resolution, vilket ger MAC-adresser
//!   2. ICMP-svep ger billig liveness för de flesta enheter
//!   3. TCP-sondering fångar enheter som tystar ICMP
//!
//! `alive` sätts ALDRIG av en ARP-post. Under isoleringen står switch-benet
//! fullt av inaktuella poster, och den som litar på dem får fel svar.

use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use serde::Serialize;

use crate::interfaces::Interface;
use crate::tcp::TcpResult;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum DeviceState {
    /// Enheten finns: den svarade, eller besvarade ARP. Att besvara ARP
    /// kräver att den är strömsatt och uppkopplad — det *är* online, även
    /// om den tiger om allt annat. En switch lyser också på länk, inte
    /// på svar.
    Online,
    /// Inget tecken på att enheten är där
    Offline,
}

#[derive(Debug, Clone, Serialize)]
pub struct Observation {
    pub ip: Ipv4Addr,
    pub mac: Option<String>,
    /// Namn från DNS/Bonjour. Viktigare än vanligt här, eftersom MAC-adresser
    /// kan vara otillgängliga och IP flyttar med DHCP.
    pub name: Option<String>,
    pub state: DeviceState,
    pub icmp_rtt_ms: Option<f64>,
    pub tcp: Option<TcpResult>,
    pub arp_present: bool,
    /// Enheten syns bara genom att den besvarar ARP — ingen svarstid finns
    /// att visa. Säger något om enheten (brandvägg, sovläge), inte om
    /// huruvida den är där.
    pub arp_only: bool,
}

impl Observation {
    pub fn alive(&self) -> bool {
        self.state == DeviceState::Online
    }

    /// Nyckel för att slå samman observationer mellan pass och gränssnitt.
    /// MAC är stabil för kabelanslutna enheter; IP kan flytta med DHCP.
    pub fn key(&self) -> String {
        self.mac.clone().unwrap_or_else(|| self.ip.to_string())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SweepResult {
    pub iface: String,
    pub if_index: u32,
    pub source_ip: Option<Ipv4Addr>,
    pub started_unix: u64,
    pub duration_ms: u64,
    pub primed: usize,
    pub observations: Vec<Observation>,
}

impl SweepResult {
    pub fn alive(&self) -> impl Iterator<Item = &Observation> {
        self.observations.iter().filter(|o| o.alive())
    }

    pub fn alive_keys(&self) -> Vec<String> {
        self.alive().map(|o| o.key()).collect()
    }

    pub fn is_alive(&self, ip: Ipv4Addr) -> bool {
        self.observations.iter().any(|o| o.ip == ip && o.alive())
    }
}

#[derive(Debug, Clone)]
pub struct SweepOptions {
    pub icmp_wait: Duration,
    pub tcp_fallback: bool,
    pub tcp_ports: Vec<u16>,
    pub tcp_per_port: Duration,
    pub tcp_threads: usize,
    pub resolve_names: bool,
    pub name_budget: Duration,
    /// Mät ARP-närvaro för adresser som tiger. Kostar några sekunder, men är
    /// enda sättet att se enheter som varken svarar på ICMP eller har en
    /// öppen port — och enda vägen till närvaro när systemet döljer
    /// granntabellen.
    pub arp_presence: bool,
    pub presence_budget: Duration,
}

impl Default for SweepOptions {
    fn default() -> Self {
        Self {
            icmp_wait: Duration::from_millis(1200),
            tcp_fallback: true,
            tcp_ports: crate::tcp::DEFAULT_PORTS.to_vec(),
            tcp_per_port: Duration::from_millis(250),
            tcp_threads: 16,
            resolve_names: true,
            name_budget: Duration::from_secs(4),
            arp_presence: true,
            presence_budget: crate::presence::DEFAULT_BUDGET,
        }
    }
}

impl SweepOptions {
    /// Snabbt pass utan TCP, för de täta liveness-kontrollerna av en
    /// redan känd grupp.
    pub fn quick() -> Self {
        Self {
            icmp_wait: Duration::from_millis(600),
            tcp_fallback: false,
            resolve_names: false,
            arp_presence: false,
            ..Self::default()
        }
    }
}

pub fn run(iface: &Interface, opts: &SweepOptions) -> Result<SweepResult> {
    run_targets(iface, &iface.hosts(), opts)
}

pub fn run_targets(
    iface: &Interface,
    targets: &[Ipv4Addr],
    opts: &SweepOptions,
) -> Result<SweepResult> {
    let started = Instant::now();
    let started_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let source_ip = crate::interfaces::default_gateway()
        .ok()
        .and_then(|gw| crate::bound::source_address_via(iface.index, gw).ok());

    let primed = crate::bound::prime_arp(iface.index, targets)?;

    // ICMP utan root hänger på `net.ipv4.ping_group_range` på Linux, och den
    // varierar mellan distributioner. Den är ett av tre livstecken, inte det
    // enda — ARP-närvaro och TCP räcker långt. Att fälla hela svepet för att
    // ett av dem saknas vore att kasta bort det appen faktiskt kan göra.
    let replies = match crate::icmp::Pinger::on_interface(iface.index) {
        Ok(pinger) => pinger.sweep(targets, opts.icmp_wait)?,
        Err(_) => HashMap::new(),
    };

    // Den levande granntabellen.
    let arp = crate::arp::macs_on(&iface.name).unwrap_or_default();
    // En lånad ögonblicksbild bidrar bara med adresser. Närvaro mäts
    // i stället direkt, vilket varken åldras eller kräver en terminal.
    let imported = crate::arp::imported();

    // Vilka adresser som besvarar ARP. Det här är vad som gör tysta enheter
    // synliga: en accesspunkt i full drift kan sakna både ICMP-svar och
    // öppna portar, men kan inte vägra svara på ARP.
    let present = if opts.arp_presence {
        crate::presence::arp_present(iface.index, targets, opts.presence_budget)
            .unwrap_or_default()
    } else {
        Default::default()
    };

    // Allt som är värt att undersöka vidare: svarade, eller har en L2-adress.
    let mut candidates: BTreeMap<Ipv4Addr, Option<String>> = BTreeMap::new();
    for ip in replies.keys() {
        candidates.insert(*ip, arp.get(ip).cloned());
    }
    for (ip, mac) in &arp {
        if targets.contains(ip) {
            candidates.entry(*ip).or_insert_with(|| Some(mac.clone()));
        }
    }
    for ip in &present {
        candidates
            .entry(*ip)
            .or_insert_with(|| arp.get(ip).cloned().or_else(|| imported.macs.get(ip).cloned()));
    }

    let silent: Vec<Ipv4Addr> = candidates
        .keys()
        .copied()
        .filter(|ip| !replies.contains_key(ip))
        .collect();

    let tcp_results = if opts.tcp_fallback && !silent.is_empty() {
        probe_tcp_parallel(iface.index, &silent, opts)
    } else {
        HashMap::new()
    };

    let names: HashMap<Ipv4Addr, String> = if opts.resolve_names {
        let ips: Vec<Ipv4Addr> = candidates.keys().copied().collect();
        crate::names::resolve_many(&ips, opts.name_budget)
            .into_iter()
            .collect()
    } else {
        HashMap::new()
    };

    let observations = candidates
        .into_iter()
        .map(|(ip, mac)| {
            let icmp_rtt_ms = replies.get(&ip).map(|d| d.as_secs_f64() * 1000.0);
            let tcp = tcp_results.get(&ip).copied();
            let answered = icmp_rtt_ms.is_some() || tcp.map(|t| t.proves_alive()).unwrap_or(false);
            // Att besvara ARP kräver ström och länk. Det räcker som bevis på
            // att enheten finns — resten är frågan om den vill prata med oss.
            let on_segment = arp.contains_key(&ip) || present.contains(&ip);
            let reachable = answered || on_segment;

            Observation {
                ip,
                mac: mac
                    .clone()
                    .or_else(|| arp.get(&ip).cloned())
                    .or_else(|| imported.macs.get(&ip).cloned()),
                name: names.get(&ip).cloned(),
                state: if reachable {
                    DeviceState::Online
                } else {
                    DeviceState::Offline
                },
                icmp_rtt_ms,
                tcp,
                arp_present: arp.contains_key(&ip),
                arp_only: reachable && !answered,
            }
        })
        .collect();

    Ok(SweepResult {
        iface: iface.name.clone(),
        if_index: iface.index,
        source_ip,
        started_unix,
        duration_ms: started.elapsed().as_millis() as u64,
        primed,
        observations,
    })
}

fn probe_tcp_parallel(
    if_index: u32,
    targets: &[Ipv4Addr],
    opts: &SweepOptions,
) -> HashMap<Ipv4Addr, TcpResult> {
    let chunk = targets.len().div_ceil(opts.tcp_threads.max(1)).max(1);
    let mut out = HashMap::new();

    std::thread::scope(|scope| {
        let handles: Vec<_> = targets
            .chunks(chunk)
            .map(|batch| {
                let ports = opts.tcp_ports.clone();
                let per_port = opts.tcp_per_port;
                scope.spawn(move || {
                    batch
                        .iter()
                        .filter_map(|ip| {
                            crate::tcp::probe(if_index, *ip, &ports, per_port)
                                .ok()
                                .map(|r| (*ip, r))
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();

        for h in handles {
            if let Ok(batch) = h.join() {
                out.extend(batch);
            }
        }
    });

    out
}
