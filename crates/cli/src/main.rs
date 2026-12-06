//! Valideringsverktyg för GS108 Logger.
//!
//! Finns för att bevisa att kärnan fungerar mot verklig hårdvara *innan* något
//! gränssnitt byggs. `bound-check` och `partition` är de två kommandon som
//! avgör om appen är möjlig överhuvudtaget.

use std::io::{self, Write};
use std::net::Ipv4Addr;

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};

use gs108_core::interfaces::{self, Interface};
use gs108_core::oui::OuiDb;
use gs108_core::partition::{self, Membership, OwnAddresses, SelfCheck};
use gs108_core::sweep::{self, SweepOptions};

#[derive(Parser)]
#[command(name = "gs108", about = "Nätverkskärna för GS108 Logger", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,

    /// Skriv resultatet som JSON i stället för tabell
    #[arg(long, global = true)]
    json: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Lista gränssnitt och peka ut vilka som kan användas som ben
    Ifaces,
    /// Visa kärnans ARP-cache
    Arp,
    /// Bevisa att gränssnittsbindningen faktiskt styr vilket ben trafiken lämnar
    BoundCheck,
    /// Skanna subnätet från ett bestämt gränssnitt
    Sweep {
        #[arg(long)]
        iface: String,
        /// Hoppa över TCP-sondering
        #[arg(long)]
        no_tcp: bool,
    },
    /// Partitionstestet: ta reda på vad som sitter på GS108
    Partition {
        /// Benet som går till GS108
        #[arg(long, default_value = "en8")]
        switch_iface: String,
        /// Benet som når resten av nätet, typiskt Wi-Fi
        #[arg(long, default_value = "en0")]
        control_iface: String,
        /// Antal pass under isoleringen
        #[arg(long, default_value_t = 3)]
        passes: usize,
        /// Kör utan att vänta på att någon drar ur kabeln (för torrkörning)
        #[arg(long)]
        no_prompt: bool,
    },
    /// Lär in en port i taget — skonsamt, bara en enhet påverkas
    LearnPort {
        /// Porten du tänker dra ur, 1–8
        #[arg(long)]
        port: u8,
        #[arg(long, default_value = "en8")]
        iface: String,
        #[arg(long, default_value = "en0")]
        control_iface: String,
    },
    /// Fråga efter Netgear-switchar på nätet (NSDP-broadcast)
    FindSwitch {
        #[arg(long, default_value = "en8")]
        iface: String,
    },
    /// Visa enheterna på GS108 och deras status
    Status,
    /// Kontrollera vad macOS släpper igenom innan något annat körs
    Doctor,
    /// Ladda ner IEEE:s OUI-register till lokal fil
    OuiUpdate,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match &cli.command {
        Command::Ifaces => cmd_ifaces(cli.json),
        Command::Arp => cmd_arp(cli.json),
        Command::BoundCheck => cmd_bound_check(cli.json),
        Command::Sweep { iface, no_tcp } => cmd_sweep(iface, *no_tcp, cli.json),
        Command::Partition {
            switch_iface,
            control_iface,
            passes,
            no_prompt,
        } => cmd_partition(switch_iface, control_iface, *passes, *no_prompt, cli.json),
        Command::LearnPort {
            port,
            iface,
            control_iface,
        } => cmd_learn_port(*port, iface, control_iface),
        Command::FindSwitch { iface } => cmd_find_switch(iface, cli.json),
        Command::Status => cmd_status(cli.json),
        Command::Doctor => cmd_doctor(cli.json),
        Command::OuiUpdate => cmd_oui_update(),
    }
}

fn cmd_ifaces(json: bool) -> Result<()> {
    let ifaces = interfaces::list()?;
    let gateway = interfaces::default_gateway().ok();

    if json {
        println!("{}", serde_json::to_string_pretty(&ifaces)?);
        return Ok(());
    }

    println!(
        "{:<10} {:>5}  {:<17}  {:<15}  {:<4}  SKANNINGSBART",
        "IFACE", "INDEX", "MAC", "IPV4", "PFX"
    );
    for i in ifaces.iter().filter(|i| i.mac.is_some() || i.ipv4.is_some()) {
        println!(
            "{:<10} {:>5}  {:<17}  {:<15}  {:<4}  {}",
            i.name,
            i.index,
            i.mac.as_deref().unwrap_or("-"),
            i.ipv4.map(|a| a.to_string()).unwrap_or_else(|| "-".into()),
            i.prefix_len().map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
            if i.is_scannable() { "ja" } else { "nej" }
        );
    }
    if let Some(gw) = gateway {
        println!("\nDefault-gateway: {gw}");
    }
    Ok(())
}

fn cmd_arp(json: bool) -> Result<()> {
    let table = gs108_core::arp::table()?;
    if json {
        println!("{}", serde_json::to_string_pretty(&table)?);
        return Ok(());
    }

    let db = OuiDb::load_or_empty(&gs108_core::oui::default_path());
    println!("{:<15}  {:<17}  {:<6}  TILLVERKARE", "IP", "MAC", "IFACE");
    for e in &table {
        println!(
            "{:<15}  {:<17}  {:<6}  {}",
            e.ip,
            e.mac.as_deref().unwrap_or("(incomplete)"),
            e.iface,
            e.mac.as_deref().map(|m| db.describe(m)).unwrap_or_default()
        );
    }
    println!("\nPåminnelse: en ARP-post är inte bevis på att enheten lever.");
    Ok(())
}

/// Bevisar `IP_BOUND_IF` utan att röra en kabel.
///
/// En UDP-socket connectas mot gatewayen och `getsockname()` avslöjar vilken
/// källadress kärnan valde. Stämmer den med gränssnittets egen IP styrde
/// bindningen rutten. Den obundna mätningen visar vad macOS väljer av sig
/// självt — är de olika har optionen bevisligen effekt.
fn cmd_bound_check(json: bool) -> Result<()> {
    let ifaces: Vec<Interface> = interfaces::list()?
        .into_iter()
        .filter(|i| i.is_scannable())
        .collect();
    let gateway = interfaces::default_gateway()?;
    let unbound = gs108_core::bound::source_address_unbound(gateway)?;

    let mut rows = Vec::new();
    for i in &ifaces {
        let chosen = gs108_core::bound::source_address_via(i.index, gateway);
        let expected = i.ipv4;
        let ok = matches!((&chosen, expected), (Ok(c), Some(e)) if *c == e);
        rows.push((i.name.clone(), i.index, expected, chosen, ok));
    }

    if json {
        let out: Vec<_> = rows
            .iter()
            .map(|(name, idx, expected, chosen, ok)| {
                serde_json::json!({
                    "iface": name,
                    "index": idx,
                    "interface_ip": expected.map(|a| a.to_string()),
                    "chosen_source": chosen.as_ref().ok().map(|a: &Ipv4Addr| a.to_string()),
                    "bound": ok,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "gateway": gateway.to_string(),
                "unbound_source": unbound.to_string(),
                "interfaces": out,
            }))?
        );
        return Ok(());
    }

    println!("Gateway: {gateway}");
    println!("Utan bindning väljer macOS källadress: {unbound}\n");
    println!("{:<10} {:>5}  {:<15}  {:<15}  BUNDEN", "IFACE", "INDEX", "EGEN IP", "VALD KÄLLA");
    for (name, idx, expected, chosen, ok) in &rows {
        println!(
            "{:<10} {:>5}  {:<15}  {:<15}  {}",
            name,
            idx,
            expected.map(|a| a.to_string()).unwrap_or_else(|| "-".into()),
            chosen
                .as_ref()
                .map(|a| a.to_string())
                .unwrap_or_else(|e| format!("fel: {e}")),
            if *ok { "JA" } else { "NEJ" }
        );
    }

    let all_bound = rows.iter().all(|r| r.4);
    let distinct = rows.iter().filter_map(|r| r.3.as_ref().ok()).collect::<std::collections::HashSet<_>>();

    println!();
    if all_bound && distinct.len() > 1 {
        println!("OK: varje ben valde sin egen källadress. Bindningen styr rutten.");
    } else if all_bound {
        println!("Delvis: bindningen stämmer, men bara ett ben hittades — koppla in dockan.");
    } else {
        println!("MISSLYCKAT: bindningen styrde inte rutten. Partitionstestet går inte att lita på.");
    }
    Ok(())
}

fn cmd_sweep(iface_name: &str, no_tcp: bool, json: bool) -> Result<()> {
    let iface = interfaces::by_name(iface_name)?;
    if !iface.is_scannable() {
        return Err(anyhow!(
            "{iface_name} har ingen IPv4 eller är nere — inget att skanna från"
        ));
    }
    let opts = SweepOptions {
        tcp_fallback: !no_tcp,
        ..SweepOptions::default()
    };

    let result = sweep::run(&iface, &opts)?;

    if json {
        println!("{}", serde_json::to_string_pretty(&result)?);
        return Ok(());
    }
    print_sweep(&result);
    Ok(())
}

fn print_sweep(result: &sweep::SweepResult) {
    let db = OuiDb::load_or_empty(&gs108_core::oui::default_path());
    println!(
        "Svep från {} (index {}, källa {})  {} adresser primade  {} ms",
        result.iface,
        result.if_index,
        result
            .source_ip
            .map(|a| a.to_string())
            .unwrap_or_else(|| "?".into()),
        result.primed,
        result.duration_ms
    );
    println!(
        "\n{:<22}  {:<15}  {:<8}  {:<8}  MAC/TILLVERKARE",
        "ENHET", "IP", "STATUS", "RTT"
    );
    for o in &result.observations {
        println!(
            "{:<22}  {:<15}  {:<8}  {:<8}  {}",
            o.name.as_deref().map(gs108_core::names::short).unwrap_or("-"),
            o.ip,
            if o.alive() { "online" } else { "offline" },
            o.icmp_rtt_ms
                .map(|r| format!("{r:.1}ms"))
                .or_else(|| o.tcp.and_then(|t| t.port()).map(|p| format!("tcp/{p}")))
                .unwrap_or_else(|| if o.arp_only { "ARP".into() } else { "-".into() }),
            o.mac.as_deref().map(|m| db.describe(m)).unwrap_or_default()
        );
    }
    let online = result.alive().count();
    println!("\n{online} svarade, {} totalt i listan", result.observations.len());
}

fn cmd_partition(
    switch_name: &str,
    control_name: &str,
    passes: usize,
    no_prompt: bool,
    json: bool,
) -> Result<()> {
    let switch = interfaces::by_name(switch_name)
        .with_context(|| format!("switch-benet {switch_name} saknas — är MacBooken dockad?"))?;
    let control = interfaces::by_name(control_name)?;

    for i in [&switch, &control] {
        if !i.is_scannable() {
            return Err(anyhow!("{} har ingen IPv4 eller är nere", i.name));
        }
    }
    if switch.name == control.name {
        return Err(anyhow!("switch-ben och kontrollben måste vara olika"));
    }

    let diagnosis = gs108_core::diagnostics::run()?;
    if !diagnosis.partition_possible() {
        eprintln!("Förutsättningarna saknas för ett partitionstest:");
        for note in &diagnosis.notes {
            eprintln!("  • {note}");
        }
        return Err(anyhow!("kör `gs108 doctor` och åtgärda först"));
    }
    if diagnosis.identity == gs108_core::diagnostics::IdentitySource::IpOnly {
        eprintln!(
            "OBS: MAC-adresser är inte läsbara, så enheterna identifieras på IP.\n                  Klassningen blir korrekt, men en DHCP-förnyelse kan göra att en enhet\n                  senare ser ut som en ny.\n"
        );
    }

    let own = OwnAddresses::detect()?;
    let gateway = interfaces::default_gateway().ok();
    let opts = SweepOptions::default();

    eprintln!("Switch-ben:   {} ({})", switch.name, fmt_ip(switch.ipv4));
    eprintln!("Kontrollben:  {} ({})", control.name, fmt_ip(control.ipv4));
    eprintln!("Gateway:      {}\n", gateway.map(|g| g.to_string()).unwrap_or_else(|| "?".into()));

    eprintln!("[1/5] Baseline från {}...", control.name);
    let baseline = partition::baseline(&control, &opts)?;
    eprintln!("      {} enheter svarade\n", baseline.alive().count());

    if !no_prompt {
        prompt(&format!(
            "[2/5] Dra UR kabeln mellan GS108 och routern.\n      \
             MacBooken behåller internet via {}. Tryck Enter när kabeln är ur.",
            control.name
        ))?;
    }

    eprintln!("\n[3/5] Isolering: {passes} pass parallellt på båda benen...");
    let (switch_side, control_side) = partition::isolate(&switch, &control, passes, &opts)?;
    eprintln!(
        "      {} svarade på {}, {} på {}\n",
        union_alive(&switch_side),
        switch.name,
        union_alive(&control_side),
        control.name
    );

    eprintln!("[4/5] Klassning...");
    let mut report = partition::classify(
        &switch.name,
        &control.name,
        Some(&baseline),
        &switch_side,
        &control_side,
        &own,
        gateway,
    );

    if let SelfCheck::Failed { reason } = &report.self_check {
        eprintln!("\nAVBRUTET — självkontrollen underkände körningen:\n  {reason}\n");
        if !no_prompt {
            prompt("Sätt tillbaka kabeln och tryck Enter.")?;
        }
        return Err(anyhow!("partitionstestet gav inget användbart resultat"));
    }

    if !no_prompt {
        prompt("[5/5] Sätt TILLBAKA kabeln. Tryck Enter när den sitter i.")?;
        eprintln!();
        let restore = sweep::run(&control, &opts)?;
        partition::verify_restore(&mut report, &restore);
    }

    // Gruppen är den enda kunskap appen inte kan härleda om igen utan att
    // någon drar ur en kabel. Därför sparas den direkt.
    if !no_prompt && report.count(Membership::Gs108) > 0 {
        let names: std::collections::HashMap<Ipv4Addr, String> = baseline
            .observations
            .iter()
            .filter_map(|o| o.name.clone().map(|n| (o.ip, n)))
            .collect();
        let group = gs108_core::group::from_report(&report, &names);
        let path = gs108_core::group::default_path();
        gs108_core::group::save(&path, &group)?;
        eprintln!("Gruppen sparad: {}\n", path.display());
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    print_report(&report);
    println!("\nKör `gs108 status` för att se bara de här enheterna.");
    Ok(())
}

fn print_report(report: &partition::PartitionReport) {
    let db = OuiDb::load_or_empty(&gs108_core::oui::default_path());

    println!("\n=== PÅ GS108 ===");
    if report.count(Membership::Gs108) == 0 {
        println!("(ingen enhet kunde beläggas)");
    }
    for v in report.on_switch() {
        println!(
            "  {:<15}  {:<17}  {}",
            v.ips.first().map(|i| i.to_string()).unwrap_or_default(),
            v.mac.as_deref().unwrap_or("-"),
            v.mac.as_deref().map(|m| db.describe(m)).unwrap_or_default()
        );
    }

    let others = [
        (Membership::Elsewhere, "Någon annanstans i nätet"),
        (Membership::DualHomed, "Dubbelanslutna — kräver manuellt beslut"),
        (Membership::Inconclusive, "Oklart — sov, eller kom inte tillbaka"),
    ];
    for (m, title) in others {
        let rows: Vec<_> = report.verdicts.iter().filter(|v| v.membership == m).collect();
        if rows.is_empty() {
            continue;
        }
        println!("\n{title}: {}", rows.len());
        for v in rows {
            println!(
                "  {:<15}  {}",
                v.ips.first().map(|i| i.to_string()).unwrap_or_default(),
                v.mac.as_deref().unwrap_or("-")
            );
        }
    }

    println!("\nSjälvkontroll: godkänd. {} pass per ben.", report.passes);
}

/// Svarar switchen på NSDP är den en Plus/Smart-modell, och då behövs
/// varken kabeldragning eller partitionstest.
fn cmd_find_switch(iface_name: &str, json: bool) -> Result<()> {
    let leg = interfaces::by_name(iface_name)?;
    let found = gs108_core::nsdp::discover(leg.index, std::time::Duration::from_secs(3))?;

    if json {
        println!("{}", serde_json::to_string_pretty(&found)?);
        return Ok(());
    }

    if found.is_empty() {
        println!("Ingen Netgear-switch svarade på {iface_name}.");
        println!("Det är precis vad en äkta, ohanterad GS108 gör — den har inget");
        println!("att svara med. Kontrollera etiketten: står det GS108E, GS108PE");
        println!("eller GS108Ev3 finns ett hanteringsgränssnitt att använda.");
        return Ok(());
    }

    for s in &found {
        println!("Modell:    {}", s.model.as_deref().unwrap_or("?"));
        println!("Namn:      {}", s.name.as_deref().unwrap_or("-"));
        println!("MAC:       {}", s.mac.as_deref().unwrap_or("-"));
        println!("IP:        {}", s.ip.map(|i| i.to_string()).unwrap_or_else(|| "ingen".into()));
        println!("Firmware:  {}", s.firmware.as_deref().unwrap_or("-"));
        println!();
    }
    println!("Den här switchen går att fråga direkt — ingen kabeldragning behövs.");
    Ok(())
}

/// Skonsam inlärning: bara den enhet vars kabel du drar ur påverkas, och du
/// får portnumret på köpet. Uplink-testet är snabbare men tar ner allt på
/// switchen i tjugo sekunder.
fn cmd_learn_port(port: u8, iface_name: &str, control_iface: &str) -> Result<()> {
    if !(1..=8).contains(&port) {
        return Err(anyhow!("porten måste vara 1–8"));
    }
    let leg = interfaces::by_name(iface_name)?;
    if !leg.is_scannable() {
        return Err(anyhow!("{iface_name} har ingen IPv4 eller är nere"));
    }

    eprintln!("Läser av vilka enheter som svarar just nu...");
    let base = gs108_core::cable::baseline(&leg, &SweepOptions::default())?;
    eprintln!("{} enheter svarar.\n", base.alive.len());

    prompt(&format!("Dra UR kabeln i port {port}. Tryck Enter när den är ur."))?;
    eprintln!("\nLetar efter vem som tystnade, tre pass...");

    let found = match gs108_core::cable::detect(
        &leg,
        &base,
        3,
        &gs108_core::cable::probe_options(),
    )? {
        gs108_core::cable::Detection::Found(c) => c,
        gs108_core::cable::Detection::Nothing => {
            prompt("Ingen enhet tystnade. Porten kan vara tom, eller kabeln satt kvar.\nSätt tillbaka kabeln och tryck Enter.")?;
            return Err(anyhow!("inget fynd"));
        }
        gs108_core::cable::Detection::Ambiguous(list) => {
            eprintln!("\n{} enheter tystnade samtidigt:", list.len());
            for c in &list {
                eprintln!("  {} {}", c.ip, c.name.as_deref().unwrap_or(""));
            }
            prompt("Någon somnade troligen mitt i mätningen.\nSätt tillbaka kabeln och tryck Enter.")?;
            return Err(anyhow!("tvetydigt resultat"));
        }
    };

    let label = found.name.as_deref().map(gs108_core::names::short).unwrap_or("okänd");
    eprintln!("\nPort {port}: {} ({label})", found.ip);

    prompt("Sätt TILLBAKA kabeln. Tryck Enter när den sitter i.")?;

    // Utan återkomst är fyndet värdelöst: enheten kan ha stängts av i
    // stället för att kopplas ur.
    if !gs108_core::cable::returned(&leg, found.ip, 4, &gs108_core::cable::probe_options())? {
        return Err(anyhow!(
            "{} kom inte tillbaka — enheten verkar ha stängts av i stället för \
             att kopplas ur. Ingenting sparades.",
            found.ip
        ));
    }

    let path = gs108_core::group::default_path();
    let mut group = gs108_core::group::load(&path)?
        .unwrap_or_else(|| gs108_core::group::empty(&leg.name, control_iface));
    gs108_core::group::upsert(&mut group, found.ip, found.name.clone(), Some(port), None);
    gs108_core::group::save(&path, &group)?;

    println!("\nPort {port} sparad: {} ({label})", found.ip);
    println!("{} av 8 portar inlärda. Kör `gs108 status` för att se gruppen.", group.members.len());
    Ok(())
}

/// Bara gruppen — inte hela nätet. Det är hela poängen med appen.
fn cmd_status(json: bool) -> Result<()> {
    let path = gs108_core::group::default_path();
    let Some(group) = gs108_core::group::load(&path)? else {
        return Err(anyhow!(
            "ingen grupp kartlagd än — kör `gs108 partition` först"
        ));
    };

    let ifaces = interfaces::list()?;
    let leg = ifaces
        .iter()
        .find(|i| i.name == group.switch_iface && i.is_scannable())
        .or_else(|| ifaces.iter().find(|i| i.is_scannable()))
        .ok_or_else(|| anyhow!("inget användbart gränssnitt"))?;

    let gateway = interfaces::default_gateway().ok();
    let mut group = group;
    let rows = gs108_core::group::check(leg, &group, gateway, &SweepOptions::default())?;
    if gs108_core::group::learn_from(&mut group, &rows) {
        gs108_core::group::save(&path, &group)?;
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }

    // Uplinken räknas inte som en av enheterna
    let devices: Vec<_> = rows.iter().filter(|r| !r.uplink).collect();
    let online = devices
        .iter()
        .filter(|r| r.state == gs108_core::group::MemberState::Online)
        .count();
    println!(
        "GS108 · {} enheter, {online} online · kartlagt via {}",
        devices.len(),
        group.switch_iface
    );
    println!("\n{:<4}  {:<22}  {:<15}  {:<9}  SVARSTID", "PORT", "ENHET", "IP", "STATUS");
    for r in &rows {
        println!(
            "{:<4}  {:<22}  {:<15}  {:<9}  {}",
            r.port.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
            if r.uplink { format!("{} (uplink)", r.name) } else { r.name.clone() },
            r.ip.map(|i| i.to_string()).unwrap_or_else(|| "-".into()),
            match r.state {
                gs108_core::group::MemberState::Online => "online",
                gs108_core::group::MemberState::Offline => "offline",
            },
            // Svarstid finns bara när enheten faktiskt svarade. Syns den
            // bara via ARP sägs det rakt ut i stället för ett streck.
            r.rtt_ms
                .map(|v| format!("{v:.1} ms"))
                .unwrap_or_else(|| if r.arp_only { "via ARP".into() } else { "-".into() })
        );
    }
    Ok(())
}

fn cmd_doctor(json: bool) -> Result<()> {
    let d = gs108_core::diagnostics::run()?;

    if json {
        println!("{}", serde_json::to_string_pretty(&d)?);
        return Ok(());
    }

    let yn = |b: bool| if b { "ja" } else { "NEJ" };
    println!("ARP-tabellen läsbar .......... {}", yn(d.arp_visible));
    println!("Egna MAC-adresser läsbara .... {}", yn(d.own_macs_visible));
    println!("ICMP utan root ............... {}", yn(d.icmp_available));
    println!("Bindning styr rutten .......... {}", yn(d.bound_if_works));
    println!("Skanningsben ................. {}", d.scannable_legs);
    println!(
        "Enhetsidentitet .............. {}",
        match d.identity {
            gs108_core::diagnostics::IdentitySource::Mac => "MAC (stabil)",
            gs108_core::diagnostics::IdentitySource::IpOnly => "IP (känslig för DHCP-byten)",
        }
    );
    println!(
        "\nPartitionstest möjligt ....... {}",
        yn(d.partition_possible())
    );
    println!();
    for note in &d.notes {
        println!("• {note}");
    }
    Ok(())
}

fn cmd_oui_update() -> Result<()> {
    let path = gs108_core::oui::default_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    eprintln!("Laddar ner {} ...", gs108_core::oui::SOURCE_URL);

    let status = std::process::Command::new("/usr/bin/curl")
        .args(["-fsSL", "-o"])
        .arg(&path)
        .arg(gs108_core::oui::SOURCE_URL)
        .status()
        .context("kunde inte köra curl")?;
    if !status.success() {
        return Err(anyhow!("nedladdningen misslyckades: {status}"));
    }

    let db = OuiDb::load(&path)?;
    println!("{} prefix sparade i {}", db.len(), path.display());
    Ok(())
}

fn union_alive(results: &[sweep::SweepResult]) -> usize {
    let mut keys = std::collections::HashSet::new();
    for r in results {
        keys.extend(r.alive_keys());
    }
    keys.len()
}

fn fmt_ip(ip: Option<Ipv4Addr>) -> String {
    ip.map(|a| a.to_string()).unwrap_or_else(|| "ingen IP".into())
}

fn prompt(message: &str) -> Result<()> {
    eprint!("{message} ");
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(())
}
