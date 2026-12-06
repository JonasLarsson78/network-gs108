// Fönsterappen. All nätverkslogik ligger i gs108-core; det här skiktet gör om
// kärnans funktioner till kommandon och håller reda på en pågående inlärning.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Mutex;

use serde::Serialize;
use tauri::State;

use gs108_core::cable::{self, Detection};
use gs108_core::diagnostics::Diagnosis;
use gs108_core::group::{Group, MemberStatus};
use gs108_core::interfaces::{self, Interface};
use gs108_core::partition::{self, PartitionReport};
use gs108_core::sweep::{Observation, SweepOptions, SweepResult};

/// En inlärning är flera steg med en kabeldragning emellan, så mellanläget
/// måste överleva mellan anropen.
#[derive(Default)]
struct Session {
    baseline: Option<SweepResult>,
    report: Option<PartitionReport>,
    /// Namn som setts under körningen, så gruppen får läsbara etiketter
    names: HashMap<Ipv4Addr, String>,
    /// Läget innan en kabel drogs ur, vid inlärning port för port
    cable: Option<cable::Baseline>,
}

#[derive(Default)]
struct AppState(Mutex<Session>);

/// Kärnan är synkron och ett svep tar drygt en sekund. Allt sådant måste till
/// en blockerande tråd, annars låser det runtime-tråden och fönstret slutar
/// svara mitt i en skanning.
async fn blocking<T, F>(work: F) -> Result<T, String>
where
    F: FnOnce() -> anyhow::Result<T> + Send + 'static,
    T: Send + 'static,
{
    tauri::async_runtime::spawn_blocking(work)
        .await
        .map_err(|e| format!("bakgrundstråden kraschade: {e}"))?
        .map_err(|e| format!("{e:#}"))
}

fn names_from(result: &SweepResult) -> HashMap<Ipv4Addr, String> {
    result
        .observations
        .iter()
        .filter_map(|o| o.name.clone().map(|n| (o.ip, n)))
        .collect()
}

#[tauri::command]
async fn diagnose() -> Result<Diagnosis, String> {
    blocking(gs108_core::diagnostics::run).await
}

#[tauri::command]
async fn list_interfaces() -> Result<Vec<Interface>, String> {
    blocking(interfaces::list).await
}

/// Bara gränssnitt som duger som skanningsben.
///
/// Urvalet hör hemma i kärnan, inte i frontend. Ett tidigare filter i
/// TypeScript släppte igenom loopback, som på Linux sorteras först och
/// därmed valdes — ett svep av 127.0.0.0/8 ger noll adresser och ser ut
/// som ett tomt nätverk.
#[tauri::command]
async fn legs() -> Result<Vec<Interface>, String> {
    blocking(interfaces::scanning_legs).await
}

/// Vad som behöver åtgärdas när nätverksinsynen är begränsad. Texten skiljer
/// sig mellan systemen, så den får inte skrivas in i gränssnittet.
#[tauri::command]
fn permission_hint() -> String {
    gs108_core::platform::permission_hint().to_string()
}

// ---------- Gruppen: enheterna på GS108 ----------

#[tauri::command]
async fn group_load() -> Result<Option<Group>, String> {
    blocking(|| gs108_core::group::load(&gs108_core::group::default_path())).await
}

/// Status för gruppens medlemmar. En rad per medlem även när den är tyst —
/// en enhet som försvunnit är själva poängen med att logga.
#[tauri::command]
async fn group_status() -> Result<Vec<MemberStatus>, String> {
    blocking(|| {
        let Some(mut group) = gs108_core::group::load(&gs108_core::group::default_path())? else {
            return Ok(Vec::new());
        };
        // Helst switch-benet: enheterna sitter på det, och svarstiden blir lägst.
        let ifaces = interfaces::list()?;
        let leg = ifaces
            .iter()
            .find(|i| i.name == group.switch_iface && i.is_scannable())
            .or_else(|| ifaces.iter().find(|i| i.is_scannable()))
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("inget användbart gränssnitt"))?;

        let gateway = interfaces::default_gateway().ok();
        let rows = gs108_core::group::check(&leg, &group, gateway, &SweepOptions::default())?;
        persist_new_macs(&mut group, &rows);
        write_group_status(&leg.name, &rows);
        Ok(rows)
    })
    .await
}

/// Skriver tillbaka MAC-adresser som blivit kända sedan gruppen skapades.
///
/// Enheter som tilldelats för hand sparades utan adress, och på macOS blev
/// den läsbar först efteråt. Utan det här steget skulle den hämtas om vid
/// varje start och försvinna så snart importen åldras.
fn persist_new_macs(group: &mut Group, rows: &[MemberStatus]) {
    let mut changed = false;

    for row in rows {
        let Some(mac) = &row.mac else { continue };
        if let Some(member) = group.members.iter_mut().find(|m| m.key == row.key) {
            if member.mac.as_deref() != Some(mac.as_str()) {
                member.mac = Some(mac.clone());
                changed = true;
            }
        }
    }

    if changed {
        let _ = gs108_core::group::save(&gs108_core::group::default_path(), group);
    }
}

/// Samma syfte som `write_scan_status`: göra appens tillstånd läsbart
/// utifrån, eftersom fönstret bara kan ses av den som sitter framför det.
fn write_group_status(iface: &str, rows: &[MemberStatus]) {
    let arp_visible = gs108_core::arp::table().map(|t| !t.is_empty()).unwrap_or(false);
    let imported = gs108_core::arp::imported();
    let status = serde_json::json!({
        "at": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        "iface": iface,
        "members": rows.len(),
        "online": rows.iter().filter(|r| r.state == gs108_core::group::MemberState::Online).count(),
        "with_mac": rows.iter().filter(|r| r.mac.is_some()).count(),
        "arp_table_visible": arp_visible,
        "imported_macs": imported.macs.len(),
        "imported_fresh": imported.is_fresh(),
    });

    let dir = gs108_core::group::data_dir();
    if std::fs::create_dir_all(&dir).is_ok() {
        let _ = std::fs::write(
            dir.join("last-status.json"),
            serde_json::to_string_pretty(&status).unwrap_or_default(),
        );
    }
}

#[tauri::command]
async fn group_forget() -> Result<(), String> {
    blocking(|| {
        let path = gs108_core::group::default_path();
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        Ok(())
    })
    .await
}

// ---------- Manuell tilldelning ----------
//
// Det enklaste sättet när switchen står framför en: titta på kablarna och
// kryssa i. Ingen mätning kan göras enklare än att se med egna ögon.

/// Alla enheter i nätet, med namn, att välja bland.
#[tauri::command]
async fn candidates(iface: String) -> Result<Vec<Observation>, String> {
    blocking(move || {
        let leg = interfaces::by_name(&iface)?;
        let result = gs108_core::sweep::run(&leg, &SweepOptions::default())?;
        write_scan_status(&result);
        Ok(result.observations)
    })
    .await
}

/// Skriver en rad om senaste svepet till appens datakatalog.
///
/// Appens allvarligaste fel är tyst: nekas lokalnätsåtkomst hittar den bara
/// sig själv och routern, och det ser ut som ett tomt nätverk. Fönstret kan
/// bara ses av den som sitter framför det — filen gör samma tillstånd läsbart
/// utifrån, vilket är enda sättet att felsöka det på distans.
fn write_scan_status(result: &SweepResult) {
    let status = serde_json::json!({
        "at": result.started_unix,
        "iface": result.iface,
        "source_ip": result.source_ip,
        "devices_found": result.observations.len(),
        "with_mac": result.observations.iter().filter(|o| o.mac.is_some()).count(),
        "with_name": result.observations.iter().filter(|o| o.name.is_some()).count(),
        "duration_ms": result.duration_ms,
        "local_network_blocked": result.observations.len() <= 2,
    });

    let dir = gs108_core::group::data_dir();
    if std::fs::create_dir_all(&dir).is_ok() {
        let _ = std::fs::write(
            dir.join("last-scan.json"),
            serde_json::to_string_pretty(&status).unwrap_or_default(),
        );
    }
}

#[tauri::command]
async fn group_assign(
    ip: String,
    port: Option<u8>,
    name: Option<String>,
    mac: Option<String>,
    iface: String,
    control_iface: String,
) -> Result<Group, String> {
    let target: Ipv4Addr = ip.parse().map_err(|_| format!("ogiltig adress: {ip}"))?;
    blocking(move || {
        let path = gs108_core::group::default_path();
        let mut group = gs108_core::group::load(&path)?
            .unwrap_or_else(|| gs108_core::group::empty(&iface, &control_iface));
        gs108_core::group::upsert(&mut group, target, name, port, mac);
        gs108_core::group::save(&path, &group)?;
        Ok(group)
    })
    .await
}

#[tauri::command]
async fn group_label(key: String, label: Option<String>) -> Result<Group, String> {
    blocking(move || {
        let path = gs108_core::group::default_path();
        let mut group = gs108_core::group::load(&path)?
            .ok_or_else(|| anyhow::anyhow!("ingen grupp att ändra"))?;
        if !gs108_core::group::set_label(&mut group, &key, label) {
            anyhow::bail!("hittade ingen enhet med nyckeln {key}");
        }
        gs108_core::group::save(&path, &group)?;
        Ok(group)
    })
    .await
}

#[tauri::command]
async fn group_remove(key: String) -> Result<Group, String> {
    blocking(move || {
        let path = gs108_core::group::default_path();
        let mut group = gs108_core::group::load(&path)?
            .ok_or_else(|| anyhow::anyhow!("ingen grupp att ändra"))?;
        gs108_core::group::remove(&mut group, &key);
        gs108_core::group::save(&path, &group)?;
        Ok(group)
    })
    .await
}

// ---------- Inlärningen: partitionstestet, steg för steg ----------

#[derive(Serialize)]
struct BaselineStep {
    discovered: usize,
}

#[tauri::command]
async fn learn_baseline(
    control_iface: String,
    state: State<'_, AppState>,
) -> Result<BaselineStep, String> {
    let baseline = blocking(move || {
        let control = interfaces::by_name(&control_iface)?;
        partition::baseline(&control, &SweepOptions::default())
    })
    .await?;

    let discovered = baseline.alive().count();
    let mut session = state.0.lock().unwrap();
    session.names.extend(names_from(&baseline));
    session.baseline = Some(baseline);
    Ok(BaselineStep { discovered })
}

/// Isoleringsfasen: båda benen skannas parallellt medan uplinken är ur.
/// Rapporten bär självkontrollen — frontend får aldrig spara en underkänd.
#[tauri::command]
async fn learn_isolate(
    switch_iface: String,
    control_iface: String,
    passes: usize,
    state: State<'_, AppState>,
) -> Result<PartitionReport, String> {
    let baseline = state.0.lock().unwrap().baseline.clone();

    let (report, names) = blocking(move || {
        let switch = interfaces::by_name(&switch_iface)?;
        let control = interfaces::by_name(&control_iface)?;
        let own = partition::OwnAddresses::detect()?;
        let gateway = interfaces::default_gateway().ok();
        let opts = SweepOptions::default();

        let (switch_side, control_side) =
            partition::isolate(&switch, &control, passes, &opts)?;

        let mut names = HashMap::new();
        for r in switch_side.iter().chain(control_side.iter()) {
            names.extend(names_from(r));
        }

        let report = partition::classify(
            &switch.name,
            &control.name,
            baseline.as_ref(),
            &switch_side,
            &control_side,
            &own,
            gateway,
        );
        Ok((report, names))
    })
    .await?;

    let mut session = state.0.lock().unwrap();
    session.names.extend(names);
    session.report = Some(report.clone());
    Ok(report)
}

/// Efter att kabeln satts tillbaka: varje bevisad enhet ska vara nåbar igen.
/// Den som inte kommer tillbaka slocknade under mätningen och får inte
/// smyga in i gruppen.
#[tauri::command]
async fn learn_restore(
    control_iface: String,
    state: State<'_, AppState>,
) -> Result<PartitionReport, String> {
    let mut report = state
        .0
        .lock()
        .unwrap()
        .report
        .clone()
        .ok_or_else(|| "ingen pågående inlärning".to_string())?;

    let restore = blocking(move || {
        let control = interfaces::by_name(&control_iface)?;
        gs108_core::sweep::run(&control, &SweepOptions::default())
    })
    .await?;

    partition::verify_restore(&mut report, &restore);

    let mut session = state.0.lock().unwrap();
    session.names.extend(names_from(&restore));
    session.report = Some(report.clone());
    Ok(report)
}

#[tauri::command]
async fn learn_commit(state: State<'_, AppState>) -> Result<Group, String> {
    let (report, names) = {
        let session = state.0.lock().unwrap();
        (
            session
                .report
                .clone()
                .ok_or_else(|| "ingen pågående inlärning".to_string())?,
            session.names.clone(),
        )
    };

    if !report.self_check.passed() {
        return Err("självkontrollen underkände körningen — gruppen sparas inte".into());
    }

    let group = gs108_core::group::from_report(&report, &names);
    let saved = group.clone();
    blocking(move || gs108_core::group::save(&gs108_core::group::default_path(), &saved)).await?;

    let mut session = state.0.lock().unwrap();
    *session = Session::default();
    Ok(group)
}

// ---------- Skonsam inlärning: en kabel i taget ----------
//
// Tar bara ner den enhet vars kabel du drar ur, i några sekunder. Ger
// dessutom portnumret, vilket uplink-testet inte gör.

#[derive(Serialize)]
struct CableBaselineStep {
    alive: usize,
}

#[tauri::command]
async fn cable_baseline(
    iface: String,
    state: State<'_, AppState>,
) -> Result<CableBaselineStep, String> {
    let base = blocking(move || {
        let leg = interfaces::by_name(&iface)?;
        cable::baseline(&leg, &SweepOptions::default())
    })
    .await?;

    let alive = base.alive.len();
    state.0.lock().unwrap().cable = Some(base);
    Ok(CableBaselineStep { alive })
}

#[tauri::command]
async fn cable_detect(iface: String, state: State<'_, AppState>) -> Result<Detection, String> {
    let base = state
        .0
        .lock()
        .unwrap()
        .cable
        .clone()
        .ok_or_else(|| "ingen pågående portinlärning".to_string())?;

    blocking(move || {
        let leg = interfaces::by_name(&iface)?;
        cable::detect(&leg, &base, 3, &cable::probe_options())
    })
    .await
}

/// Sparar fyndet — men bara om enheten kom tillbaka när kabeln sattes i.
/// En enhet som stängdes av i stället för att kopplas ur får inte bokföras
/// som switchens.
#[tauri::command]
async fn cable_confirm(
    iface: String,
    ip: String,
    port: u8,
    control_iface: String,
    state: State<'_, AppState>,
) -> Result<Group, String> {
    let target: Ipv4Addr = ip.parse().map_err(|_| format!("ogiltig adress: {ip}"))?;
    let name = state.0.lock().unwrap().cable.as_ref().and_then(|b| b.names.get(&target).cloned());

    let group = blocking(move || {
        let leg = interfaces::by_name(&iface)?;
        if !cable::returned(&leg, target, 4, &cable::probe_options())? {
            anyhow::bail!(
                "{target} kom inte tillbaka när kabeln sattes i — enheten verkar \
                 ha stängts av i stället för att kopplas ur. Ingenting sparades."
            );
        }

        let path = gs108_core::group::default_path();
        let mut group = gs108_core::group::load(&path)?
            .unwrap_or_else(|| gs108_core::group::empty(&leg.name, &control_iface));
        gs108_core::group::upsert(&mut group, target, name, Some(port), None);
        gs108_core::group::save(&path, &group)?;
        Ok(group)
    })
    .await?;

    state.0.lock().unwrap().cable = None;
    Ok(group)
}

#[tauri::command]
fn learn_cancel(state: State<'_, AppState>) {
    *state.0.lock().unwrap() = Session::default();
}

fn main() {
    tauri::Builder::default()
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            diagnose,
            list_interfaces,
            legs,
            permission_hint,
            group_load,
            group_status,
            group_forget,
            learn_baseline,
            learn_isolate,
            learn_restore,
            learn_commit,
            learn_cancel,
            cable_baseline,
            cable_detect,
            cable_confirm,
            candidates,
            group_assign,
            group_label,
            group_remove,
        ])
        .run(tauri::generate_context!())
        .expect("kunde inte starta GS108 Logger");
}
