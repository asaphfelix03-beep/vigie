//! Service Linux (systemd) et macOS (launchd) : installation, exécution et ordres.

use crate::guard::{Command, Msg};
use crate::{Res, configured, sys, watch_over};
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(target_os = "linux")]
mod place {
    pub const PROGRAM: &str = "/usr/local/bin/vigie-service";
    pub const DATA: &str = "/var/lib/vigie";
    pub const UNIT: &str = "/etc/systemd/system/vigie.service";
    /// Le système lui-même empêche le service d'écrire ailleurs que dans ses copies, et d'aller sur le réseau.
    pub const UNIT_TEXT: &str = "[Unit]
Description=Vigie, protection contre les rançongiciels

[Service]
ExecStart=/usr/local/bin/vigie-service service
Restart=on-failure
RestartSec=2
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=/var/lib/vigie
PrivateNetwork=yes
CapabilityBoundingSet=CAP_SYS_ADMIN CAP_DAC_READ_SEARCH CAP_KILL CAP_SYS_PTRACE

[Install]
WantedBy=multi-user.target
";
    pub const RESERVED: [&str; 13] =
        ["/usr", "/etc", "/bin", "/sbin", "/lib", "/opt", "/var", "/boot", "/proc", "/sys", "/dev", "/run", "/root"];
}

#[cfg(target_os = "macos")]
mod place {
    // Pas /usr/local : Homebrew le donne à l'utilisateur, qui pourrait remplacer le programme.
    pub const PROGRAM: &str = "/Library/Application Support/Vigie/vigie-service";
    pub const DATA: &str = "/Library/Application Support/Vigie/donnees";
    pub const UNIT: &str = "/Library/LaunchDaemons/vigie.service.plist";
    pub const LABEL: &str = "system/vigie.service";
    pub const UNIT_TEXT: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>vigie.service</string>
<key>ProgramArguments</key><array>
<string>/Library/Application Support/Vigie/vigie-service</string><string>service</string></array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><true/>
<key>ThrottleInterval</key><integer>30</integer>
</dict></plist>
"#;
    pub const RESERVED: [&str; 9] =
        ["/System", "/Library", "/Applications", "/usr", "/bin", "/sbin", "/dev", "/private/etc", "/private/var/db"];
}

use place::{DATA, PROGRAM, RESERVED, UNIT, UNIT_TEXT};

const ORDERS: [(&str, Command); 3] = [("normal", Command::Mine), ("terminer", Command::Kill), ("fini", Command::Over)];

/// Emplacements réels des dossiers, ou la raison pour laquelle ils ne peuvent pas être protégés.
pub fn check_folders(folders: &[&str]) -> Res<Vec<PathBuf>> {
    let mut out: Vec<PathBuf> = Vec::new();
    for f in folders {
        let p = Path::new(f).canonicalize().map_err(|_| format!("{f} : ce dossier n'existe pas"))?;
        if !p.is_dir() || p.parent().is_none() {
            return Err(format!("{f} : choisissez un dossier précis").into());
        }
        if RESERVED.iter().any(|r| p.starts_with(r) || Path::new(r).starts_with(&p)) {
            return Err(format!("{f} : ce dossier appartient au système ou à vos logiciels").into());
        }
        if !out.iter().any(|o| p.starts_with(o)) {
            out.retain(|o| !o.starts_with(&p));
            out.push(p);
        }
    }
    if out.is_empty() { Err("aucun dossier à protéger".into()) } else { Ok(out) }
}

/// Outil du système, cherché dans ses seuls dossiers : un faux « systemctl » ne doit pas être lancé en administrateur.
fn tool(name: &str, args: &[&str]) -> Res<String> {
    let r = std::process::Command::new(name).env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin").args(args).output()?;
    if r.status.success() {
        Ok(String::from_utf8_lossy(&r.stdout).trim().to_owned())
    } else {
        Err(format!("{name} : {}", String::from_utf8_lossy(&[r.stdout, r.stderr].concat()).trim()).into())
    }
}

fn admin() -> Res<()> {
    if sys::is_root() { Ok(()) } else { Err("refusé : seul un administrateur peut donner cet ordre".into()) }
}

pub fn install(uid: &str, folders: &[&str]) -> Res<()> {
    admin()?;
    let uid: u32 = uid.parse().ok().filter(|&u| u != 0).ok_or("identifiant d'utilisateur invalide")?;
    let folders = check_folders(folders)?;
    for f in &folders {
        // Les copies sont lisibles par cet utilisateur : il ne doit pas y trouver les fichiers d'un autre.
        if fs::metadata(f)?.uid() != uid {
            return Err(format!("{} : ce dossier appartient à un autre utilisateur", f.display()).into());
        }
    }
    #[cfg(target_os = "linux")]
    {
        if !Path::new("/run/systemd/system").is_dir() {
            return Err("ce système Linux n'utilise pas systemd, nécessaire à la protection renforcée".into());
        }
        crate::watch::open(&folders)?;
    }
    stop();
    let data = Path::new(DATA);
    fs::create_dir_all(data)?;
    fs::set_permissions(data, fs::Permissions::from_mode(0o700))?;
    #[cfg(target_os = "linux")]
    sys::let_read(data, uid)?;
    #[cfg(target_os = "macos")]
    {
        let user = tool("id", &["-un", &uid.to_string()])?;
        tool("chmod", &["-N", DATA])?;
        tool("chmod", &["+a", &format!("user:{user} allow list,search,readattr,readextattr,readsecurity"), DATA])?;
    }
    fs::write(data.join("config.json"), json!({ "dossiers": folders }).to_string())?;
    let _ = fs::remove_file(data.join("erreur.txt"));

    let me = std::env::current_exe()?;
    let folder = Path::new(PROGRAM).parent().ok_or("emplacement du programme")?;
    fs::create_dir_all(folder)?;
    if fs::metadata(folder)?.mode() & 0o002 != 0 {
        return Err(format!("{} est modifiable par n'importe quel programme", folder.display()).into());
    }
    if me != Path::new(PROGRAM) {
        // Copié à côté puis renommé : l'ancien programme peut encore être en train de se fermer.
        let new = folder.join("vigie-service.nouveau");
        fs::copy(me, &new)?;
        fs::set_permissions(&new, fs::Permissions::from_mode(0o755))?;
        fs::rename(&new, PROGRAM)?;
    }
    fs::write(UNIT, UNIT_TEXT)?;
    let since = crate::vault::now();
    start()?;

    let running = || {
        let state: Option<Value> = fs::read(data.join("etat.json")).ok().and_then(|b| serde_json::from_slice(&b).ok());
        state.is_some_and(|s| s["actif"] == true && s["ts"].as_f64().is_some_and(|t| t > since))
    };
    let why = || fs::read_to_string(data.join("erreur.txt")).ok();
    let mut good = 0;
    for _ in 0..150 {
        std::thread::sleep(Duration::from_millis(100));
        if let Some(e) = why() {
            // macOS : installé, il démarrera de lui-même une fois l'autorisation donnée. L'application l'explique.
            return if e.starts_with("macOS attend votre autorisation") { Ok(()) } else { Err(e.into()) };
        }
        // Actif, et toujours là trois secondes plus tard.
        good += usize::from(running());
        if good > 30 {
            return Ok(());
        }
    }
    Err("le service n'a pas démarré".into())
}

#[cfg(target_os = "linux")]
fn start() -> Res<()> {
    tool("systemctl", &["daemon-reload"])?;
    tool("systemctl", &["reset-failed", "vigie.service"]).ok();
    tool("systemctl", &["enable", "--now", "vigie.service"]).map(|_| ())
}

#[cfg(target_os = "macos")]
fn start() -> Res<()> {
    tool("launchctl", &["enable", place::LABEL])?;
    tool("launchctl", &["bootstrap", "system", UNIT]).map(|_| ())
}

/// Sans effet si le service n'est pas installé.
fn stop() {
    #[cfg(target_os = "linux")]
    let _ = tool("systemctl", &["disable", "--now", "vigie.service"]);
    #[cfg(target_os = "macos")]
    {
        let _ = tool("launchctl", &["bootout", place::LABEL]);
        // L'arrêt se termine en arrière-plan ; une réinstallation immédiate échouerait.
        for _ in 0..50 {
            if tool("launchctl", &["print", place::LABEL]).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

pub fn uninstall(with_copies: bool) -> Res<()> {
    admin()?;
    stop();
    for f in [UNIT, PROGRAM] {
        if Path::new(f).exists() {
            fs::remove_file(f)?;
        }
    }
    #[cfg(target_os = "linux")]
    tool("systemctl", &["daemon-reload"])?;
    if with_copies && Path::new(DATA).exists() {
        fs::remove_dir_all(DATA)?;
    }
    #[cfg(target_os = "macos")]
    if let Some(folder) = Path::new(PROGRAM).parent() {
        let _ = fs::remove_dir(folder); // seulement s'il est vide
    }
    Ok(())
}

/// Un ordre est un fichier posé dans le dossier du service, où seul un administrateur peut écrire.
pub fn order(command: Command) -> Res<()> {
    admin()?;
    if !Path::new(PROGRAM).exists() {
        return Err("la protection renforcée n'est pas installée".into());
    }
    let (word, _) = ORDERS.iter().find(|o| o.1 == command).ok_or("ordre inconnu")?;
    let (file, tmp) = (Path::new(DATA).join("ordre"), Path::new(DATA).join("ordre.tmp"));
    fs::write(&tmp, word)?;
    fs::rename(&tmp, &file)?;
    for _ in 0..100 {
        if !file.exists() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = fs::remove_file(file);
    Err("le service ne répond pas".into())
}

/// Point d'entrée quand le système lance le service. Il s'arrête sans préparation : l'état et les copies
/// supportent une coupure.
pub fn serve() -> Res<()> {
    let data = Path::new(DATA);
    let done = configured(data).and_then(|folders| {
        watch_over(folders, data, None, |inbox| {
            std::thread::spawn(move || {
                let file = Path::new(DATA).join("ordre");
                loop {
                    if let Ok(word) = fs::read_to_string(&file) {
                        if let Some(&(_, command)) = ORDERS.iter().find(|o| o.0 == word) {
                            let _ = inbox.send(Msg::Command(command));
                        }
                        let _ = fs::remove_file(&file);
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
            });
            Ok(())
        })
    });
    if let Err(e) = &done {
        let _ = fs::write(data.join("erreur.txt"), e.to_string());
    }
    done
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_unsafe_folders() {
        for bad in ["/", "/etc", "/usr/bin", "/dev", "/n-existe-pas"] {
            assert!(check_folders(&[bad]).is_err(), "{bad}");
        }
        assert!(check_folders(&[]).is_err());
        let t = std::env::temp_dir().join(format!("vigie-dossiers-{}", std::process::id()));
        fs::create_dir_all(t.join("sous")).unwrap();
        let (sub, top) = (t.join("sous"), t.clone());
        assert_eq!(check_folders(&[sub.to_str().unwrap(), top.to_str().unwrap()]).unwrap().len(), 1);
        fs::remove_dir_all(t).unwrap();
        if !sys::is_root() {
            assert!(install("1000", &["/tmp"]).is_err() && order(Command::Mine).is_err());
        }
    }
}
