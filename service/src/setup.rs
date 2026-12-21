//! Service Windows : installation, exécution et ordres.

use crate::guard::{Command, Msg};
use crate::{Res, configured, sys as win, watch_over};
use serde_json::json;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceErrorControl,
    ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState,
    ServiceStatus, ServiceType, UserEventCode,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

const NAME: &str = "Vigie";
/// Ordres envoyés au service ; Windows ne les accepte que d'un administrateur (voir `RIGHTS`).
const CODES: [(u32, Command); 3] = [(128, Command::Mine), (129, Command::Kill), (130, Command::Over)];

/// Le système et les administrateurs commandent. Les autres peuvent seulement consulter l'état : par
/// défaut, Windows laisserait tout programme de la session envoyer « C'était moi ».
const RIGHTS: &str =
    "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLORC;;;IU)(A;;CCLCSWLORC;;;SU)";

fn program_dir() -> Res<PathBuf> {
    Ok(win::known_folder(&win::FOLDERID_ProgramFiles)?.join("Vigie"))
}

/// Dans Program Files, où seul un administrateur peut créer un dossier : personne n'a pu le
/// préparer d'avance, contrairement à ProgramData.
fn data_dir() -> Res<PathBuf> {
    Ok(program_dir()?.join("donnees"))
}

/// Emplacements réels des dossiers, ou la raison pour laquelle ils ne peuvent pas être protégés.
pub fn check_folders(folders: &[&str]) -> Res<Vec<PathBuf>> {
    let mut reserved = vec![program_dir()?];
    for id in [&win::FOLDERID_Windows, &win::FOLDERID_ProgramFiles, &win::FOLDERID_ProgramData] {
        reserved.push(win::known_folder(id)?);
    }
    let low = |p: &Path| PathBuf::from(p.to_string_lossy().to_lowercase());
    let mut out: Vec<PathBuf> = Vec::new();
    for f in folders {
        let p = win::plain(&Path::new(f).canonicalize().map_err(|_| format!("{f} : ce dossier n'existe pas"))?);
        if !p.is_dir() || p.parent().is_none() {
            return Err(format!("{f} : choisissez un dossier précis").into());
        }
        if p.to_string_lossy().starts_with(r"\\") {
            return Err(format!("{f} : un dossier du réseau ne peut pas être protégé").into());
        }
        if reserved.iter().any(|r| low(&p).starts_with(low(r)) || low(r).starts_with(low(&p))) {
            return Err(format!("{f} : ce dossier appartient à Windows ou à vos logiciels").into());
        }
        if !out.iter().any(|o| low(&p).starts_with(low(o))) {
            out.retain(|o| !low(o).starts_with(low(&p)));
            out.push(p);
        }
    }
    if out.is_empty() { Err("aucun dossier à protéger".into()) } else { Ok(out) }
}

fn system_tool(name: &str, args: &[&OsStr]) -> Res<()> {
    // Chemin complet : un faux « icacls.exe » posé à côté ne doit pas être lancé en administrateur.
    let exe = win::known_folder(&win::FOLDERID_System)?.join(name);
    let r = std::process::Command::new(exe).args(args).output()?;
    if r.status.success() {
        Ok(())
    } else {
        Err(format!("{name} : {}", String::from_utf8_lossy(&[r.stdout, r.stderr].concat()).trim()).into())
    }
}

fn is_sid(s: &str) -> bool {
    s.starts_with("S-1-5-21-") && s.len() < 100 && s[2..].bytes().all(|b| b.is_ascii_digit() || b == b'-')
}

pub fn install(sid: &str, folders: &[&str]) -> Res<()> {
    if !is_sid(sid) {
        return Err("identifiant d'utilisateur invalide".into());
    }
    let folders = check_folders(folders)?;
    let (dir, data) = (program_dir()?, data_dir()?);
    stop()?;
    fs::create_dir_all(&data)?;
    let user = format!("*{sid}:(OI)(CI)RX");
    let rights = ["/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", &user];
    let args: Vec<&OsStr> = std::iter::once(data.as_os_str()).chain(rights.iter().map(OsStr::new)).collect();
    system_tool("icacls.exe", &args)?;
    fs::write(data.join("config.json"), json!({ "dossiers": folders }).to_string())?;
    let _ = fs::remove_file(data.join("erreur.txt"));
    let exe = dir.join("vigie-service.exe");
    let me = std::env::current_exe()?;
    if me.canonicalize()? != exe.canonicalize().unwrap_or_default() {
        fs::copy(me, &exe)?;
    }

    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let info = ServiceInfo {
        name: NAME.into(),
        display_name: "Vigie, protection contre les rançongiciels".into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: vec![OsString::from("service")],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let service = match manager.open_service(NAME, ServiceAccess::ALL_ACCESS) {
        Ok(s) => {
            s.change_config(&info)?;
            s
        }
        Err(_) => manager.create_service(&info, ServiceAccess::ALL_ACCESS)?,
    };
    service.set_description("Surveille vos documents, gèle le programme qui les chiffre et garde des copies.")?;
    let restart = |s| ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(s) };
    service.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart(1), restart(10), restart(60)]),
    })?;
    service.set_failure_actions_on_non_crash_failures(true)?;
    system_tool("sc.exe", &["sdset", NAME, RIGHTS].map(OsStr::new))?;
    service.start::<&OsStr>(&[])?;
    for _ in 0..100 {
        match service.query_status()?.current_state {
            ServiceState::Running => return Ok(()),
            ServiceState::Stopped => break,
            _ => std::thread::sleep(Duration::from_millis(100)),
        }
    }
    let why = fs::read_to_string(data.join("erreur.txt")).unwrap_or_default();
    Err(format!("le service n'a pas démarré. {why}").into())
}

fn open(access: ServiceAccess) -> windows_service::Result<windows_service::service::Service> {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?.open_service(NAME, access)
}

/// Arrête le service s'il existe.
fn stop() -> Res<()> {
    let service = match open(ServiceAccess::STOP | ServiceAccess::QUERY_STATUS) {
        Ok(s) => s,
        // 1060 : pas encore installé
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if service.query_status()?.current_state != ServiceState::Stopped {
        service.stop()?;
    }
    for _ in 0..300 {
        if service.query_status()?.current_state == ServiceState::Stopped {
            // Le fichier du programme reste occupé un instant après l'arrêt.
            std::thread::sleep(Duration::from_millis(500));
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("le service ne s'arrête pas".into())
}

pub fn uninstall(with_copies: bool) -> Res<()> {
    stop()?;
    if let Ok(s) = open(ServiceAccess::DELETE) {
        s.delete()?;
    }
    let (dir, data) = (program_dir()?, data_dir()?);
    let _ = fs::remove_file(dir.join("vigie-service.exe"));
    if with_copies && data.exists() {
        fs::remove_dir_all(&data)?;
    }
    let _ = fs::remove_dir(&dir); // seulement s'il est vide
    Ok(())
}

pub fn order(command: Command) -> Res<()> {
    let code = CODES.iter().find(|c| c.1 == command).ok_or("ordre inconnu")?.0;
    let sent = open(ServiceAccess::USER_DEFINED_CONTROL).and_then(|s| {
        s.notify(UserEventCode::from_raw(code).map_err(|_| windows_service::Error::LaunchArgumentsNotSupported)?)
    });
    match sent {
        Ok(_) => Ok(()),
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(5) => {
            Err("refusé : seul un administrateur peut donner cet ordre".into())
        }
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => {
            Err("la protection renforcée n'est pas installée".into())
        }
        Err(e) => Err(e.into()),
    }
}

/// Point d'entrée quand Windows lance le service.
pub fn serve() -> Res<()> {
    Ok(service_dispatcher::start(NAME, ffi_service_main)?)
}

define_windows_service!(ffi_service_main, service_main);

fn service_main(_: Vec<OsString>) {
    if let Err(e) = run() {
        let _ = std::fs::write(data_dir().unwrap_or_default().join("erreur.txt"), e.to_string());
    }
}

fn run() -> Res<()> {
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
    let data = data_dir()?;
    let done = configured(&data).and_then(|folders| {
        watch_over(folders, &data, None, |inbox| {
            *target.lock().map_err(|_| "verrou")? = Some(inbox);
            Ok(report(ServiceState::Running, 0)?)
        })
    });
    // 1066 : erreur propre au service. Windows le relance (voir `install`).
    report(ServiceState::Stopped, if done.is_ok() { 0 } else { 1066 })?;
    done
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_unsafe_folders_and_identifiers() {
        let windows = win::known_folder(&win::FOLDERID_Windows).unwrap();
        for bad in [r"C:\", r"C:\Windows\System32", r"C:\Program Files", r"C:\n-existe-pas"] {
            assert!(check_folders(&[bad]).is_err(), "{bad}");
        }
        assert!(check_folders(&[]).is_err());
        assert!(windows.is_dir());
        let t = std::env::temp_dir();
        let sub = t.join("vigie-sous-dossier");
        fs::create_dir_all(&sub).unwrap();
        assert_eq!(check_folders(&[sub.to_str().unwrap(), t.to_str().unwrap()]).unwrap().len(), 1);
        fs::remove_dir(sub).unwrap();
        assert!(is_sid("S-1-5-21-1-2-3-1001"));
        assert!(!is_sid("S-1-5-21-1 /grant *S-1-1-0:F") && !is_sid("S-1-1-0"));
    }
}
