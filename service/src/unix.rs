//! Appels directs à Linux et macOS : l'équivalent de win.rs. Hors de ces deux fichiers, `unsafe` est interdit.
#![allow(unsafe_code)]

use std::ffi::CString;
use std::fs::{File, Metadata, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Erreur renvoyée quand le programme n'existe plus.
pub const GONE: i32 = libc::ESRCH;

fn check(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
}

fn c_path(path: &Path) -> io::Result<CString> {
    Ok(CString::new(path.as_os_str().as_bytes())?)
}

// --- Programmes -----------------------------------------------------------------------------

/// Un programme, reconnu à son numéro et à son instant de départ : un numéro réattribué n'est jamais visé.
pub struct Process {
    pub pid: u32,
    pub started: f64,
    pub image: PathBuf,
    id: u64,
}

struct Identity {
    /// Instant de départ, dans l'unité du système. Fixe pendant toute la vie du programme.
    id: u64,
    started: f64,
    /// Programme du noyau, ou premier programme du système.
    core: bool,
}

impl Process {
    pub fn open(pid: u32) -> io::Result<Self> {
        let who = identity(pid)?;
        let image = image(pid)?;
        Ok(Process { pid, started: who.started, image, id: who.id })
    }

    pub fn critical(&self) -> bool {
        identity(self.pid).is_ok_and(|w| w.core)
    }

    pub fn alive(&self) -> bool {
        identity(self.pid).is_ok_and(|w| w.id == self.id)
    }

    fn signal(&self, signal: libc::c_int) -> io::Result<()> {
        if !self.alive() {
            return Err(io::Error::from_raw_os_error(GONE));
        }
        // SAFETY: aucun pointeur ; numéro strictement positif, donc un seul programme visé.
        check(unsafe { libc::kill(i32::try_from(self.pid).map_err(io::Error::other)?, signal) }).map(|_| ())
    }

    pub fn suspend(&self) -> io::Result<()> {
        self.signal(libc::SIGSTOP)
    }

    /// Un seul signal suffit, même après plusieurs gels.
    pub fn resume(&self) -> io::Result<()> {
        self.signal(libc::SIGCONT)
    }

    pub fn kill(&self) -> io::Result<()> {
        self.signal(libc::SIGKILL)
    }
}

#[cfg(target_os = "linux")]
fn identity(pid: u32) -> io::Result<Identity> {
    let gone = || io::Error::from_raw_os_error(GONE);
    if pid == 0 {
        return Err(gone());
    }
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).map_err(|_| gone())?;
    // Le nom, entre parenthèses, peut contenir n'importe quoi : les champs commencent après la dernière.
    let fields: Vec<&str> = stat.rsplit_once(')').map(|s| s.1.split_whitespace().collect()).unwrap_or_default();
    let field = |i: usize| fields.get(i).copied().unwrap_or_default();
    if matches!(field(0), "" | "Z" | "X") {
        return Err(gone());
    }
    let ticks: u64 = field(19).parse().map_err(io::Error::other)?;
    // SAFETY: aucun pointeur.
    let per_second = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as f64;
    let mut up = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `up` est valide et à la bonne taille.
    check(unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &raw mut up) })?;
    let boot = crate::vault::now() - (up.tv_sec as f64 + up.tv_nsec as f64 / 1e9);
    Ok(Identity { id: ticks, started: boot + ticks as f64 / per_second, core: pid <= 2 || field(1) == "2" })
}

#[cfg(target_os = "linux")]
fn image(pid: u32) -> io::Result<PathBuf> {
    // Illisible : programme du noyau, ou terminé à l'instant.
    std::fs::read_link(format!("/proc/{pid}/exe")).map_err(|_| io::Error::from_raw_os_error(GONE))
}

#[cfg(target_os = "macos")]
fn identity(pid: u32) -> io::Result<Identity> {
    let gone = || io::Error::from_raw_os_error(GONE);
    let id = i32::try_from(pid).map_err(io::Error::other)?;
    // SAFETY: structure de simples nombres, pour laquelle zéro est une valeur valide.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: `info` est valide et `size` est sa taille exacte.
    let n = unsafe { libc::proc_pidinfo(id, libc::PROC_PIDTBSDINFO, 0, (&raw mut info).cast(), size) };
    if n != size || info.pbi_status == libc::SZOMB {
        return Err(gone());
    }
    let micros = info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec;
    Ok(Identity { id: micros, started: micros as f64 / 1e6, core: pid <= 1 })
}

#[cfg(target_os = "macos")]
fn image(pid: u32) -> io::Result<PathBuf> {
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: tampon valide, taille exacte.
    let n = unsafe { libc::proc_pidpath(pid as libc::c_int, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if n <= 0 {
        return Err(io::Error::from_raw_os_error(GONE));
    }
    Ok(std::ffi::OsStr::from_bytes(&buf[..n as usize]).into())
}

/// Bureau, affichage et ouverture de session : les geler rendrait l'ordinateur inutilisable.
#[cfg(target_os = "linux")]
const PROTECTED: [&str; 24] = [
    "/usr/bin/gnome-shell",
    "/usr/bin/kwin_x11",
    "/usr/bin/kwin_wayland",
    "/usr/bin/plasmashell",
    "/usr/bin/cinnamon",
    "/usr/bin/xfwm4",
    "/usr/bin/xfce4-session",
    "/usr/bin/marco",
    "/usr/bin/sway",
    "/usr/bin/Xwayland",
    "/usr/bin/Xorg",
    "/usr/lib/xorg/Xorg",
    "/usr/libexec/Xorg",
    "/usr/sbin/gdm3",
    "/usr/sbin/gdm",
    "/usr/sbin/lightdm",
    "/usr/bin/sddm",
    "/usr/bin/dbus-daemon",
    "/usr/bin/dbus-broker",
    "/usr/bin/dbus-broker-launch",
    "/usr/bin/login",
    "/usr/sbin/sshd",
    "/usr/sbin/NetworkManager",
    "/usr/lib/polkit-1/polkitd",
];

#[cfg(target_os = "linux")]
impl Process {
    pub fn protected(&self) -> bool {
        let known = self.image.starts_with("/usr/lib/systemd") || PROTECTED.iter().any(|p| self.image == Path::new(p));
        // Dans un espace isolé, un programme peut se donner n'importe quel emplacement : c'est le fichier qui compte.
        let same = |a: Metadata, b: Metadata| (a.dev(), a.ino()) == (b.dev(), b.ino());
        known
            && std::fs::metadata(format!("/proc/{}/exe", self.pid))
                .and_then(|a| Ok(same(a, std::fs::metadata(&self.image)?)))
                .unwrap_or(false)
    }
}

/// Dossiers que macOS interdit de modifier, même à un administrateur. Les interpréteurs (/bin, /usr/bin) n'y
/// sont pas : un rançongiciel écrit en script doit pouvoir être gelé.
#[cfg(target_os = "macos")]
const PROTECTED: [&str; 4] =
    ["/System/Library/CoreServices", "/System/Library/PrivateFrameworks", "/usr/libexec", "/usr/sbin"];

#[cfg(target_os = "macos")]
impl Process {
    pub fn protected(&self) -> bool {
        PROTECTED.iter().any(|p| self.image.starts_with(p))
    }
}

// --- Fichiers -------------------------------------------------------------------------------

pub fn modified(m: &Metadata) -> u64 {
    m.mtime().max(0) as u64 * 1_000_000_000 + m.mtime_nsec() as u64
}

/// macOS : fichier iCloud dont le contenu n'est pas sur le disque (SF_DATALESS).
#[cfg(target_os = "macos")]
pub fn cloud(m: &Metadata) -> bool {
    std::os::macos::fs::MetadataExt::st_flags(m) & 0x4000_0000 != 0
}

#[cfg(target_os = "linux")]
pub fn cloud(_: &Metadata) -> bool {
    false
}

/// Un vrai fichier, présent sur le disque.
pub fn ordinary(m: &Metadata) -> bool {
    m.is_file() && !cloud(m)
}

/// Fichier que le propriétaire du dossier `root` ne peut pas lire lui-même. Le service peut tout lire, et ses
/// copies sont lisibles par l'utilisateur : un lien vers /etc/shadow lui en donnerait le contenu.
pub fn foreign(m: &Metadata, root: &Path) -> bool {
    m.mode() & 0o004 == 0 && std::fs::metadata(root).map_or(true, |r| r.uid() != m.uid())
}

/// Refuse les liens, et n'attend pas si un tube a pris la place du fichier.
pub fn open_itself(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)
}

#[cfg(test)]
pub fn plain(path: &Path) -> PathBuf {
    path.to_path_buf()
}

/// Emplacement réel d'un fichier ouvert, une fois tous les liens suivis.
#[cfg(target_os = "linux")]
pub fn final_path(file: &impl std::os::fd::AsRawFd) -> io::Result<PathBuf> {
    std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

#[cfg(target_os = "macos")]
pub fn final_path(file: &impl std::os::fd::AsRawFd) -> io::Result<PathBuf> {
    let mut buf = [0u8; libc::PATH_MAX as usize];
    // SAFETY: F_GETPATH écrit au plus PATH_MAX octets, terminés par zéro.
    check(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETPATH, buf.as_mut_ptr()) })?;
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    Ok(std::ffi::OsStr::from_bytes(&buf[..end]).into())
}

/// Octets libres sur le disque ; 0 si le système ne répond pas : on ne remplit pas un disque inconnu.
pub fn free_space(path: &Path) -> u64 {
    let Ok(path) = c_path(path) else { return 0 };
    // SAFETY: structure de simples nombres, pour laquelle zéro est une valeur valide.
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: chemin terminé par zéro, `s` valide.
    if unsafe { libc::statvfs(path.as_ptr(), &raw mut s) } != 0 {
        return 0;
    }
    #[allow(clippy::unnecessary_cast)] // la taille de ces champs dépend du système
    let free = s.f_bavail as u64 * s.f_frsize as u64;
    free
}

pub fn is_root() -> bool {
    // SAFETY: aucun argument, ne peut pas échouer.
    unsafe { libc::geteuid() == 0 }
}

/// Réserve `dir` à l'administrateur, et le laisse lire à `uid`. L'utilisateur n'en est pas propriétaire :
/// il pourrait sinon s'y donner le droit d'écrire.
#[cfg(target_os = "linux")]
pub fn let_read(dir: &Path, uid: u32) -> io::Result<()> {
    // Droit nominatif, au format du noyau : version, puis (type, droits, qui) pour le propriétaire,
    // l'utilisateur, le groupe, le masque et les autres.
    let mut acl = 2u32.to_le_bytes().to_vec();
    for (tag, rights, who) in
        [(1u16, 7u16, u32::MAX), (2, 5, uid), (4, 0, u32::MAX), (0x10, 5, u32::MAX), (0x20, 0, u32::MAX)]
    {
        acl.extend(tag.to_le_bytes());
        acl.extend(rights.to_le_bytes());
        acl.extend(who.to_le_bytes());
    }
    let (path, name) = (c_path(dir)?, c"system.posix_acl_access");
    // SAFETY: chaînes terminées par zéro ; longueur exacte de `acl`.
    check(unsafe { libc::setxattr(path.as_ptr(), name.as_ptr(), acl.as_ptr().cast(), acl.len(), 0) }).map(|_| ())
}

// --- Écoute des fichiers (Linux) ------------------------------------------------------------

#[cfg(target_os = "linux")]
pub mod fanotify {
    use super::{c_path, check};
    use std::ffi::OsStr;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    pub use libc::{
        FAN_CLOSE_WRITE, FAN_CREATE, FAN_DELETE, FAN_MODIFY, FAN_ONDIR, FAN_Q_OVERFLOW, FAN_RENAME,
    };

    pub struct Change {
        pub mask: u64,
        pub pid: u32,
        /// `None` : hors des disques surveillés, ou dossier déjà supprimé.
        pub path: Option<PathBuf>,
        /// Nouveau nom d'un renommage.
        pub dest: Option<PathBuf>,
    }

    pub struct Watch {
        group: OwnedFd,
        /// (identifiant du disque, un dossier ouvert dessus)
        disks: Vec<([u8; 8], OwnedFd)>,
        buf: Vec<u8>,
    }

    fn open(path: &Path) -> io::Result<OwnedFd> {
        let path = c_path(path)?;
        // SAFETY: chemin terminé par zéro ; le descripteur rendu n'appartient qu'à nous.
        let fd = check(unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) })?;
        // SAFETY: descripteur valide, tout juste ouvert.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// Identifiant du disque, tel qu'il figure dans les événements.
    fn disk_id(fd: &OwnedFd) -> io::Result<[u8; 8]> {
        // SAFETY: structure de simples nombres, pour laquelle zéro est une valeur valide.
        let mut s: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: descripteur et pointeur valides.
        check(unsafe { libc::fstatfs(fd.as_raw_fd(), &raw mut s) })?;
        // SAFETY: `fsid_t` est exactement deux entiers de 32 bits.
        Ok(unsafe { std::mem::transmute::<libc::fsid_t, [u8; 8]>(s.f_fsid) })
    }

    impl Watch {
        /// Écoute les disques qui portent `roots`. Exige les droits administrateur et Linux 5.17.
        pub fn open(roots: &[PathBuf]) -> io::Result<Self> {
            let flags = libc::FAN_CLASS_NOTIF
                | libc::FAN_CLOEXEC
                | libc::FAN_NONBLOCK
                | libc::FAN_UNLIMITED_QUEUE
                | libc::FAN_REPORT_DFID_NAME;
            // SAFETY: aucun pointeur.
            let fd = check(unsafe { libc::fanotify_init(flags, libc::O_RDONLY as u32) })?;
            // SAFETY: descripteur valide, tout juste ouvert.
            let group = unsafe { OwnedFd::from_raw_fd(fd) };
            let mask = FAN_CLOSE_WRITE | FAN_MODIFY | FAN_CREATE | FAN_DELETE | FAN_RENAME | FAN_ONDIR;
            let mut disks = Vec::new();
            for root in roots {
                let dir = open(root)?;
                let id = disk_id(&dir)?;
                if disks.iter().any(|(d, _)| *d == id) {
                    continue;
                }
                let how = libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM;
                // SAFETY: descripteurs valides ; un chemin nul désigne `dir` lui-même.
                check(unsafe { libc::fanotify_mark(group.as_raw_fd(), how, mask, dir.as_raw_fd(), std::ptr::null()) })?;
                disks.push((id, dir));
            }
            Ok(Watch { group, disks, buf: vec![0; 256 << 10] })
        }

        /// Attend des événements, une demi-seconde au plus.
        pub fn read(&mut self, each: &mut dyn FnMut(Change)) -> io::Result<()> {
            let mut p = libc::pollfd { fd: self.group.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: un seul élément, valide.
            match check(unsafe { libc::poll(&raw mut p, 1, 500) }) {
                Ok(0) => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => return Ok(()),
                r => r?,
            };
            // SAFETY: tampon valide, taille exacte.
            let n = unsafe { libc::read(self.group.as_raw_fd(), self.buf.as_mut_ptr().cast(), self.buf.len()) };
            let Ok(n) = usize::try_from(n) else {
                let e = io::Error::last_os_error();
                return if e.kind() == io::ErrorKind::WouldBlock { Ok(()) } else { Err(e) };
            };
            let mut rest = &self.buf[..n];
            while let Some(event) = u32_at(rest, 0).and_then(|len| rest.get(..len as usize)).filter(|e| e.len() >= 24) {
                each(self.decode(event));
                rest = &rest[event.len()..];
            }
            Ok(())
        }

        /// En-tête (24 octets : longueur, version, réservé, longueur de l'en-tête, masque, descripteur, pid), puis
        /// des fiches : type (1), réservé (1), longueur (2), disque (8), identifiant du dossier, nom.
        fn decode(&self, event: &[u8]) -> Change {
            let mask = u64::from_ne_bytes(event[8..16].try_into().unwrap_or_default());
            let pid = u32_at(event, 20).unwrap_or(0);
            let (mut path, mut dest) = (None, None);
            let header = usize::from(u16::from_ne_bytes([event[6], event[7]]));
            let mut rest = event.get(header..).unwrap_or_default();
            while let [kind, _, a, b, ..] = *rest {
                let len = usize::from(u16::from_ne_bytes([a, b]));
                let Some(info) = rest.get(..len).filter(|i| i.len() >= 4) else { break };
                match kind {
                    libc::FAN_EVENT_INFO_TYPE_DFID_NAME | libc::FAN_EVENT_INFO_TYPE_OLD_DFID_NAME => {
                        path = self.locate(info);
                    }
                    libc::FAN_EVENT_INFO_TYPE_NEW_DFID_NAME => dest = self.locate(info),
                    _ => {}
                }
                rest = &rest[len..];
            }
            Change { mask, pid, path, dest }
        }

        fn locate(&self, info: &[u8]) -> Option<PathBuf> {
            let id: [u8; 8] = info.get(4..12)?.try_into().ok()?;
            let handle = info.get(12..)?;
            let name = handle.get(8 + u32_at(handle, 0)? as usize..)?;
            let name = OsStr::from_bytes(name.split(|&b| b == 0).next()?);
            // Recopié : le noyau attend une adresse alignée sur 4 octets.
            let mut aligned = vec![0u32; handle.len().div_ceil(4)];
            for (to, from) in aligned.iter_mut().zip(handle.chunks(4)) {
                let mut word = [0; 4];
                word[..from.len()].copy_from_slice(from);
                *to = u32::from_ne_bytes(word);
            }
            self.disks.iter().filter(|(d, _)| *d == id).find_map(|(_, disk)| {
                // SAFETY: `aligned` contient l'identifiant complet donné par le noyau, sa longueur en tête.
                let fd = unsafe {
                    libc::open_by_handle_at(
                        disk.as_raw_fd(),
                        aligned.as_mut_ptr().cast(),
                        libc::O_PATH | libc::O_CLOEXEC,
                    )
                };
                let fd: RawFd = check(fd).ok()?;
                // SAFETY: descripteur valide, tout juste ouvert.
                let dir = unsafe { OwnedFd::from_raw_fd(fd) };
                let dir = super::final_path(&dir).ok()?;
                Some(if name == "." || name.is_empty() { dir } else { dir.join(name) })
            })
        }
    }

    fn u32_at(d: &[u8], at: usize) -> Option<u32> {
        Some(u32::from_ne_bytes(d.get(at..at + 4)?.try_into().ok()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suspends_then_resumes_a_real_process() {
        let mut child = std::process::Command::new("sleep").arg("1").spawn().unwrap();
        let p = Process::open(child.id()).unwrap();
        assert!(p.image.is_file() && !p.critical() && !p.protected());
        assert!((crate::vault::now() - p.started).abs() < 1.0, "heure de départ fausse");
        p.suspend().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1800));
        assert!(child.try_wait().unwrap().is_none(), "gelé, il aurait dû rester en vie");
        p.resume().unwrap();
        child.wait().unwrap();
        assert!(!p.alive() && p.kill().is_err());
        assert!(Process::open(1).is_ok_and(|p| p.critical()) || !is_root());
    }

    #[test]
    fn hides_what_the_owner_could_not_read() {
        use std::os::unix::fs::PermissionsExt;
        let f = std::env::temp_dir().join(format!("vigie-droits-{}", std::process::id()));
        std::fs::write(&f, "x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        let m = std::fs::metadata(&f).unwrap();
        assert!(!foreign(&m, &f), "son propre fichier");
        assert_eq!(foreign(&m, Path::new("/etc")), !is_root(), "dossier d'un autre");
        assert!(ordinary(&m) && free_space(&f) > 0);
        assert_eq!(final_path(&open_itself(&f).unwrap()).unwrap(), f.canonicalize().unwrap());
        std::fs::remove_file(f).unwrap();
    }
}
