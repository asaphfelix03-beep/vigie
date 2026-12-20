//! Service Windows de Vigie.
//!
//! Commandes (toutes en administrateur) : installer, desinstaller, normal, terminer, fini, essai.

mod guard;
mod setup;
mod vault;
mod watch;
mod win;

use guard::{Command, Guard, Msg};
use serde_json::{Value, json};
use std::error::Error;
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use watch::Tracker;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

type Res<T> = Result<T, Box<dyn Error>>;
type Log = Arc<Mutex<std::fs::File>>;

pub const NAME: &str = "Vigie";
/// Ordres envoyés au service ; Windows ne les accepte que d'un administrateur (voir setup.rs).
pub const CODES: [(u32, Command); 3] = [(128, Command::Mine), (129, Command::Kill), (130, Command::Over)];

const USAGE: &str = "vigie-service installer --sid <SID> <dossier>...
vigie-service desinstaller [--copies]   (--copies : supprime aussi les copies de secours)
vigie-service normal     « C'était moi » : relance les programmes gelés
vigie-service terminer   arrête définitivement les programmes gelés
vigie-service fini       l'attaque est terminée, reprendre la protection
vigie-service essai <dossier> <dossier des copies> <secondes> <journal>";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match args.as_slice() {
        ["service"] => service_dispatcher::start(NAME, ffi_service_main).map_err(Into::into),
        ["installer", "--sid", sid, folders @ ..] if !folders.is_empty() => setup::install(sid, folders),
        ["desinstaller"] => setup::uninstall(false),
        ["desinstaller", "--copies"] => setup::uninstall(true),
        ["normal"] => setup::order(128),
        ["terminer"] => setup::order(129),
        ["fini"] => setup::order(130),
        ["essai", folder, data, seconds, log] => trial(folder, data, seconds, log),
        _ => Err(USAGE.into()),
    };
    if let Err(e) = done {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

/// Surveille jusqu'à l'ordre d'arrêt. `inbox` reçoit de quoi envoyer des ordres.
fn watch_over(
    folders: Vec<PathBuf>,
    data: &Path,
    log: Option<Log>,
    ready: impl FnOnce(Sender<Msg>) -> Res<()>,
) -> Res<()> {
    let vault = vault::Vault::open(data, &folders, vault::MAX_BYTES, win::free_space)?;
    let lost = Arc::new(AtomicU32::new(0));
    let mut tracker = Tracker::new(&folders, win::devices(), std::process::id());
    let (mut guard, messages) = Guard::new(folders, data, vault, lost.clone())?;
    let (inbox, to_stop) = (guard.inbox(), guard.inbox());
    let stop = Arc::new(AtomicBool::new(false));
    let (stop_trace, trace_log) = (stop.clone(), log.clone());
    let tracing = std::thread::spawn(move || {
        let mut raw_seen = 0u32;
        let r = win::trace("Vigie-Fichiers", &watch::IDS, watch::KEYWORDS, &stop_trace, &lost, &mut |raw| {
            // Essai : les premiers événements bruts, pour vérifier ce que Windows envoie vraiment.
            if let Some(l) = &trace_log
                && raw_seen < 400
            {
                raw_seen += 1;
                let text = |at: usize| {
                    let units: Vec<u16> = raw
                        .data
                        .get(at..)
                        .unwrap_or_default()
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_le_bytes(*c))
                        .take_while(|&u| u != 0)
                        .take(200)
                        .collect();
                    String::from_utf16_lossy(&units)
                };
                write_line(
                    l,
                    &json!({ "op": "brut", "id": raw.id, "v": raw.version, "pid": raw.pid,
                                       "n": raw.data.len(), "t32": text(32), "t36": text(36), "t40": text(40) }),
                );
            }
            let late = tracker.overdue(raw.ts);
            for s in late.into_iter().chain(tracker.feed(&raw)) {
                if let Some(l) = &trace_log {
                    let e = &s.event;
                    let op = format!("{:?}", e.op);
                    write_line(
                        l,
                        &json!({ "op": op, "path": e.path, "dest": e.dest, "pid": e.pid, "ts": e.ts,
                                           "recu": vault::now(), "constate": s.sure }),
                    );
                }
                let _ = inbox.send(Msg::Seen(s));
            }
        });
        // Sans journal, plus de protection : le service s'arrête en erreur et Windows le relance.
        let _ = inbox.send(Msg::Stop);
        r
    });
    if let Some(l) = log {
        guard.log = Some(Box::new(move |v| write_line(&l, &v)));
    }
    ready(to_stop)?;
    guard.run(&messages);
    let asked = !tracing.is_finished();
    stop.store(true, Ordering::Relaxed);
    tracing.join().map_err(|_| "arrêt inattendu de la surveillance")??;
    if asked { Ok(()) } else { Err("Windows a interrompu la surveillance des fichiers".into()) }
}

fn write_line(log: &Log, v: &Value) {
    if let Ok(mut f) = log.lock() {
        let _ = writeln!(f, "{v}");
    }
}

/// Essai limité dans le temps, sans rien installer. Les programmes gelés le restent.
fn trial(folder: &str, data: &str, seconds: &str, log: &str) -> Res<()> {
    let folders = setup::check_folders(&[folder])?;
    let seconds: u64 = seconds.parse()?;
    let log: Log = Arc::new(Mutex::new(std::fs::File::create(log)?));
    std::fs::create_dir_all(data)?;
    let r = watch_over(folders, Path::new(data), Some(log.clone()), |inbox| {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(seconds));
            let _ = inbox.send(Msg::Stop);
        });
        Ok(())
    });
    write_line(&log, &json!({ "op": "fin", "erreur": r.as_ref().err().map(ToString::to_string) }));
    r
}

define_windows_service!(ffi_service_main, service_main);

fn service_main(_: Vec<OsString>) {
    if let Err(e) = serve() {
        let _ = std::fs::write(setup::data_dir().unwrap_or_default().join("erreur.txt"), e.to_string());
    }
}

fn serve() -> Res<()> {
    // Le gestionnaire doit être déclaré avant que la surveillance existe : il attend son adresse.
    let target: Arc<Mutex<Option<Sender<Msg>>>> = Arc::default();
    let to = target.clone();
    let status = service_control_handler::register(NAME, move |control| {
        let msg = match control {
            ServiceControl::Interrogate => return ServiceControlHandlerResult::NoError,
            ServiceControl::Stop | ServiceControl::Shutdown => Msg::Stop,
            ServiceControl::UserEvent(code) => match CODES.iter().find(|c| c.0 == code.to_raw()) {
                Some(&(_, command)) => Msg::Command(command),
                None => return ServiceControlHandlerResult::NotImplemented,
            },
            _ => return ServiceControlHandlerResult::NotImplemented,
        };
        if let Ok(guard) = to.lock()
            && let Some(inbox) = guard.as_ref()
        {
            let _ = inbox.send(msg);
        }
        ServiceControlHandlerResult::NoError
    })?;
    let report = |state, exit_code| {
        let running = state == ServiceState::Running;
        status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(exit_code),
            checkpoint: 0,
            wait_hint: Duration::from_secs(if running { 0 } else { 30 }),
            process_id: None,
        })
    };
    let data = setup::data_dir()?;
    let done = setup::configured(&data).and_then(|folders| {
        watch_over(folders, &data, None, |inbox| {
            *target.lock().map_err(|_| "verrou")? = Some(inbox);
            Ok(report(ServiceState::Running, 0)?)
        })
    });
    // 1066 : erreur propre au service. Windows le relance (voir setup.rs).
    report(ServiceState::Stopped, if done.is_ok() { 0 } else { 1066 })?;
    done
}
