//! Service de Vigie (« protection renforcée »).
//!
//! Commandes (toutes en administrateur) : installer, desinstaller, normal, terminer, fini, essai.
//!
//! Le gardien et les copies sont communs. Chaque système a son écoute des fichiers (`watch`), ses appels
//! directs (`sys`) et son installation (`setup`).

mod guard;
#[cfg_attr(unix, path = "setup_unix.rs")]
mod setup;
#[cfg_attr(windows, path = "win.rs")]
#[cfg_attr(unix, path = "unix.rs")]
mod sys;
mod vault;
#[cfg_attr(target_os = "linux", path = "watch_linux.rs")]
#[cfg_attr(target_os = "macos", path = "watch_macos.rs")]
mod watch;

use guard::{Command, Guard, Msg};
use serde_json::{Value, json};
use std::error::Error;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::Duration;

type Res<T> = Result<T, Box<dyn Error>>;
type Log = Arc<Mutex<std::fs::File>>;

const USAGE: &str = "vigie-service installer --sid <SID> <dossier>...   (Windows)
vigie-service installer --uid <numéro d'utilisateur> <dossier>...   (Linux, macOS)
vigie-service desinstaller [--copies]   (--copies : supprime aussi les copies de secours)
vigie-service normal     « C'était moi » : relance les programmes gelés
vigie-service terminer   arrête définitivement les programmes gelés
vigie-service fini       l'attaque est terminée, reprendre la protection
vigie-service essai <dossier> <dossier des copies> <secondes> <journal>";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match args.as_slice() {
        ["service"] => setup::serve(),
        ["installer", "--sid" | "--uid", user, folders @ ..] if !folders.is_empty() => setup::install(user, folders),
        ["desinstaller"] => setup::uninstall(false),
        ["desinstaller", "--copies"] => setup::uninstall(true),
        ["normal"] => setup::order(Command::Mine),
        ["terminer"] => setup::order(Command::Kill),
        ["fini"] => setup::order(Command::Over),
        ["essai", folder, data, seconds, log] => trial(folder, data, seconds, log),
        _ => Err(USAGE.into()),
    };
    if let Err(e) = done {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

/// Dossiers choisis à l'installation.
fn configured(data: &Path) -> Res<Vec<PathBuf>> {
    let config: Value = serde_json::from_slice(&std::fs::read(data.join("config.json"))?)?;
    let folders: Vec<&str> = config["dossiers"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    // Un dossier devenu absent (disque débranché) ne doit pas priver les autres de protection.
    let there: Vec<&str> = folders.into_iter().filter(|f| Path::new(f).is_dir()).collect();
    setup::check_folders(&there)
}

/// Surveille jusqu'à l'ordre d'arrêt. `inbox` reçoit de quoi envoyer des ordres.
fn watch_over(
    folders: Vec<PathBuf>,
    data: &Path,
    log: Option<Log>,
    ready: impl FnOnce(Sender<Msg>) -> Res<()>,
) -> Res<()> {
    let vault = vault::Vault::open(data, &folders, vault::MAX_BYTES, sys::free_space)?;
    let lost = Arc::new(AtomicU32::new(0));
    let roots = folders.clone();
    let (mut guard, messages) = Guard::new(folders, data, vault, lost.clone())?;
    let (inbox, to_stop) = (guard.inbox(), guard.inbox());
    let stop = Arc::new(AtomicBool::new(false));
    let (stop_trace, trace_log) = (stop.clone(), log.clone());
    let tracing = std::thread::spawn(move || {
        let r = watch::listen(&roots, &stop_trace, &lost, trace_log.as_ref(), &mut |s| {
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
        });
        // Sans journal, plus de protection : le service s'arrête en erreur et le système le relance.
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
    if asked { Ok(()) } else { Err("la surveillance des fichiers s'est interrompue".into()) }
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
